// Lệnh verify-chain (tuần 10 T5): người kiểm độc lập xác minh hash chain + digest của SIEM
// (SR-09, T9, S10/H9, RP6, CR-06). Chỉ thư viện chuẩn Go; không cần Vault hay token — chữ ký
// Ed25519 kiểm bằng public key vault-init đã công bố.
//
//	verify-chain [check|selftest] --events ev.ndjson --digests dg.ndjson --pubkey siem-digest.json \
//	    [--pubkey-history siem-digest.history.jsonl] [--chain-file <epoch>.jsonl] [--epoch E] \
//	    [--now RFC3339] [--max-gap 600]
//
// Cùng cờ và cùng câu chữ báo cáo với telemetry/chain_check.py (bản cài Python + openssl), để
// chain-test.sh đối chiếu được hai bản trên cùng dữ liệu. Mã thoát = số lỗi (tối đa 100);
// selftest: số kiểu sửa/xoá KHÔNG bị phát hiện. Cả hai bản được gọi qua `make verify-chain`.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"topic09-lab/telemetry/verify-chain/internal/canon"
	"topic09-lab/telemetry/verify-chain/internal/verify"
)

func main() {
	mode := "check"
	args := os.Args[1:]
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		mode, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet("verify-chain", flag.ExitOnError)
	events := fs.String("events", "", "NDJSON sự kiện (export topic09-events)")
	digests := fs.String("digests", "", "NDJSON digest (export topic09-digests)")
	pubkey := fs.String("pubkey", "", "file JSON của `vault read transit/keys/siem-digest` (khoá ghim)")
	history := fs.String("pubkey-history", "", "siem-digest.history.jsonl do vault-init ghi thêm")
	chainFile := fs.String("chain-file", "", "file <epoch>.jsonl của Vector để đối chiếu")
	epoch := fs.String("epoch", "", "chỉ kiểm một epoch")
	now := fs.String("now", "", "RFC 3339; có thì kiểm tuổi digest mới nhất")
	maxGap := fs.Int("max-gap", 600, "giây tối đa giữa hai digest")
	_ = fs.Parse(args)
	if (mode != "check" && mode != "selftest") || *events == "" || *digests == "" || *pubkey == "" {
		fmt.Fprintln(os.Stderr, "dùng: verify-chain [check|selftest] --events F --digests F --pubkey F [...]")
		os.Exit(2)
	}

	ev := mustNDJSON(*events)
	dg := mustNDJSON(*digests)
	pinned, err := loadPinned(*pubkey, *history)
	if err != nil {
		fmt.Fprintln(os.Stderr, "không đọc được public key:", err)
		os.Exit(2)
	}
	var chain []verify.ChainRec
	if *chainFile != "" {
		raw, err := os.ReadFile(*chainFile)
		if err == nil {
			chain, err = verify.ParseChain(strings.Split(string(raw), "\n"))
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "không đọc được file chuỗi:", err)
			os.Exit(2)
		}
	}

	if mode == "selftest" {
		os.Exit(min(verify.Selftest(os.Stdout, ev, dg, pinned, chain), 100))
	}
	o := verify.Options{OnlyEpoch: *epoch, MaxGap: float64(*maxGap)}
	if *now != "" {
		t, err := time.Parse(time.RFC3339Nano, *now)
		if err != nil {
			fmt.Fprintln(os.Stderr, "--now không phải RFC 3339")
			os.Exit(2)
		}
		o.Now = &t
	}
	r := verify.Check(ev, dg, pinned, chain, o)
	for _, l := range r.Info {
		fmt.Println("  " + l)
	}
	for i, e := range r.Errs {
		if i == 100 {
			break
		}
		fmt.Println("  [LỖI] " + e)
	}
	if len(r.Errs) == 0 {
		fmt.Println("Kết quả verify-chain: ĐẠT")
	} else {
		fmt.Printf("Kết quả verify-chain: %d lỗi\n", len(r.Errs))
	}
	os.Exit(min(len(r.Errs), 100))
}

func mustNDJSON(path string) []verify.Doc {
	f, err := os.Open(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "không mở được", path)
		os.Exit(2)
	}
	defer f.Close()
	var out []verify.Doc
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		d, err := canon.Parse([]byte(line))
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s dòng %d: không phải JSON object\n", path, n)
			os.Exit(2)
		}
		out = append(out, d)
	}
	if err := sc.Err(); err != nil {
		fmt.Fprintln(os.Stderr, "đọc", path, "lỗi:", err)
		os.Exit(2)
	}
	return out
}

// loadPinned: tập public key tin được = mọi version trong file vault-init ghi + lịch sử công bố.
// Ghim theo GIÁ TRỊ khoá (mỗi đời Vault đều bắt đầu từ v1), không theo số version.
func loadPinned(path, history string) (map[string]bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f struct {
		Data struct {
			Type string `json:"type"`
			Keys map[string]struct {
				PublicKey string `json:"public_key"`
			} `json:"keys"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &f); err != nil || f.Data.Type != "ed25519" {
		return nil, fmt.Errorf("file public key không phải ed25519")
	}
	keys := map[string]bool{}
	for _, k := range f.Data.Keys {
		keys[k.PublicKey] = true
	}
	if history != "" {
		h, err := os.ReadFile(history)
		if err != nil {
			return nil, err
		}
		for _, l := range strings.Split(string(h), "\n") {
			if strings.TrimSpace(l) == "" {
				continue
			}
			var e struct {
				PublicKey string `json:"public_key"`
			}
			if err := json.Unmarshal([]byte(l), &e); err != nil {
				return nil, err
			}
			keys[e.PublicKey] = true
		}
	}
	return keys, nil
}
