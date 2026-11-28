// Package verify kiểm hash chain + digest của SIEM từ BÊN NGOÀI (tuần 10, SR-09, T9, M6/M7, RP6,
// S10/H9). Đây là bản Go của telemetry/chain_check.py — cùng logic, cùng câu chữ của từng dòng
// báo cáo, để scripts/chain-test.sh so được hai bản cài độc lập trên cùng dữ liệu.
//
// Kiểm gì (mỗi lỗi một dòng):
//  1. event_hash của từng sự kiện = SHA-256(JSON chính tắc của sự kiện trừ event_hash) — canon.
//  2. chain_seq trong mỗi epoch: trùng bị báo; thiếu mà digest không khai = bị xoá (ở bước 4).
//  3. (file chuỗi) file <epoch>.jsonl của Vector khớp OpenSearch: cùng seq → cùng event_hash.
//  4. Mỗi digest: signed_payload = payload chính tắc; chữ ký Ed25519 hợp lệ với public key ĐÃ GHIM
//     (vault-init công bố) — không tin public key đi kèm digest; digest_seq liên tục;
//     prev_signature = chữ ký digest trước; prev_head/head = H tính lại từ sự kiện; gaps khớp.
//  5. Khoảng cách hai digest liền nhau và tuổi digest mới nhất ≤ MaxGap (mặc định 10 phút).
//
// Người kiểm chỉ cần: export sự kiện + digest, file chuỗi, public key đã công bố. Không cần Vault,
// không cần token: chữ ký kiểm bằng crypto/ed25519 với khoá công khai.
package verify

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"topic09-lab/telemetry/verify-chain/internal/canon"
)

// GenesisPrefix: H_0 = SHA-256(GenesisPrefix ‖ chain_epoch) — cùng hằng số với digester.
const GenesisPrefix = "topic09/hash-chain/v1|"

// PayloadOrder: thứ tự trường của payload đã ký (struct Payload của digester).
var PayloadOrder = []string{"v", "digest_seq", "created_at", "key", "chain_epoch", "first_seq",
	"last_seq", "prev_head", "head", "gaps", "prev_signature"}

// Doc là một tài liệu JSON đã Parse (số giữ nguyên văn).
type Doc = map[string]any

// ChainRec là một dòng file chuỗi của Vector.
type ChainRec struct {
	Epoch string
	Seq   int64
	Hash  string
}

// Options của một lần kiểm.
type Options struct {
	OnlyEpoch string     // rỗng = mọi epoch
	Now       *time.Time // có thì kiểm tuổi digest mới nhất
	MaxGap    float64    // giây; mặc định 600
}

// Result: danh sách lỗi + dòng thông tin, theo thứ tự in.
type Result struct {
	Errs []string
	Info []string
}

// Genesis = H_0 của một epoch.
func Genesis(epoch string) []byte {
	s := sha256.Sum256([]byte(GenesisPrefix + epoch))
	return s[:]
}

func str(d Doc, k string) string {
	if s, ok := d[k].(string); ok {
		return s
	}
	return ""
}

func num(d Doc, k string) (int64, bool) {
	switch v := d[k].(type) {
	case json.Number:
		n, err := v.Int64()
		return n, err == nil
	case string:
		n, err := strconv.ParseInt(v, 10, 64)
		return n, err == nil
	}
	return 0, false
}

// numText: số nguyên văn như str(d["key_version"]) của Python.
func numText(d Doc, k string) string {
	switch v := d[k].(type) {
	case json.Number:
		return string(v)
	case string:
		return v
	case nil:
		return "None"
	}
	return fmt.Sprint(d[k])
}

func parseGaps(v any) map[int64]bool {
	out := map[int64]bool{}
	list, _ := v.([]any)
	for _, g := range list {
		s, _ := g.(string)
		a, b, ok := strings.Cut(s, "-")
		if !ok {
			continue
		}
		x, e1 := strconv.ParseInt(a, 10, 64)
		y, e2 := strconv.ParseInt(b, 10, 64)
		if e1 != nil || e2 != nil {
			continue
		}
		for i := x; i <= y && i-x < 1_000_000; i++ {
			out[i] = true
		}
	}
	return out
}

func ts(s string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339Nano, s)
	return t, err == nil
}

// PayloadText dựng payload chính tắc của một digest: {"v":…,"digest_seq":…,…} theo PayloadOrder.
func PayloadText(d Doc) string {
	var b strings.Builder
	b.WriteByte('{')
	for i, k := range PayloadOrder {
		if i > 0 {
			b.WriteByte(',')
		}
		canon.Quote(&b, k)
		b.WriteByte(':')
		s, err := canon.Encode(d[k])
		if err != nil {
			s = "?"
		}
		b.WriteString(s)
	}
	b.WriteByte('}')
	return b.String()
}

func ed25519Verify(pubB64 string, msg []byte, sigB64 string) bool {
	pub, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pub), msg, sig)
}

// Check chạy 5 bước kiểm. pinned = tập public key (base64) vault-init đã công bố.
func Check(events, digests []Doc, pinned map[string]bool, chain []ChainRec, o Options) Result {
	if o.MaxGap == 0 {
		o.MaxGap = 600
	}
	var r Result
	errf := func(f string, a ...any) { r.Errs = append(r.Errs, fmt.Sprintf(f, a...)) }

	// --- 1–2. sự kiện theo epoch (giữ thứ tự xuất hiện như dict của Python)
	type epochEvents struct {
		order []int64
		bySeq map[int64][]Doc
	}
	var epochOrder []string
	byEpoch := map[string]*epochEvents{}
	for _, ev := range events {
		ep, okEp := ev["chain_epoch"].(string)
		seq, okSeq := num(ev, "chain_seq")
		_, hasHash := ev["event_hash"]
		if !okEp || !okSeq || !hasHash {
			continue // sự kiện trước tuần 9 (chưa có chuỗi)
		}
		if o.OnlyEpoch != "" && ep != o.OnlyEpoch {
			continue
		}
		e := byEpoch[ep]
		if e == nil {
			e = &epochEvents{bySeq: map[int64][]Doc{}}
			byEpoch[ep] = e
			epochOrder = append(epochOrder, ep)
		}
		if _, seen := e.bySeq[seq]; !seen {
			e.order = append(e.order, seq)
		}
		e.bySeq[seq] = append(e.bySeq[seq], ev)
	}
	hashes := map[string]map[int64]string{}
	for _, ep := range epochOrder {
		e := byEpoch[ep]
		hashes[ep] = map[int64]string{}
		bad := 0
		mn, mx := e.order[0], e.order[0]
		for _, seq := range e.order {
			evs := e.bySeq[seq]
			if len(evs) > 1 {
				errf("epoch %s seq %d: %d sự kiện trùng số thứ tự", ep, seq, len(evs))
			}
			ev := evs[0]
			h, err := canon.EventHash(ev)
			if err != nil || h != str(ev, "event_hash") {
				bad++
				errf("epoch %s seq %d (%s/%s): event_hash KHÔNG khớp nội dung — sự kiện bị sửa",
					ep, seq, pyStr(ev["source"]), pyStr(ev["event_type"]))
			}
			hashes[ep][seq] = str(ev, "event_hash")
			mn, mx = min(mn, seq), max(mx, seq)
		}
		r.Info = append(r.Info, fmt.Sprintf("epoch %s: %d sự kiện, seq %d..%d, %d hash sai", ep, len(e.order), mn, mx, bad))
	}

	// --- 3. đối chiếu file chuỗi của Vector
	ref := map[string]map[int64]string{}
	var refOrder []string
	for _, c := range chain {
		if ref[c.Epoch] == nil {
			ref[c.Epoch] = map[int64]string{}
			refOrder = append(refOrder, c.Epoch)
		}
		ref[c.Epoch][c.Seq] = c.Hash
	}
	for _, ep := range refOrder {
		if o.OnlyEpoch != "" && ep != o.OnlyEpoch {
			continue
		}
		m := ref[ep]
		seqs := make([]int64, 0, len(m))
		for s := range m {
			seqs = append(seqs, s)
		}
		sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
		have := hashes[ep]
		for _, s := range seqs {
			h, ok := have[s]
			switch {
			case !ok:
				errf("epoch %s seq %d: có trong file chuỗi của Vector nhưng KHÔNG có trong SIEM — bị xoá", ep, s)
			case h != m[s]:
				errf("epoch %s seq %d: event_hash trong SIEM khác file chuỗi của Vector — bị thay", ep, s)
			}
		}
		r.Info = append(r.Info, fmt.Sprintf("file chuỗi epoch %s: %d bản ghi đối chiếu", ep, len(m)))
	}

	// --- 4–5. digest
	ds := append([]Doc(nil), digests...)
	sort.SliceStable(ds, func(i, j int) bool {
		a, _ := num(ds[i], "digest_seq")
		b, _ := num(ds[j], "digest_seq")
		return a < b
	})
	type head struct {
		seq int64
		h   []byte
	}
	heads := map[string]head{}
	var prev Doc
	for _, d := range ds {
		ep := str(d, "chain_epoch")
		if o.OnlyEpoch != "" && ep != o.OnlyEpoch {
			prev = d
			continue
		}
		n, _ := num(d, "digest_seq")
		if prev != nil {
			pn, _ := num(prev, "digest_seq")
			if n != pn+1 {
				errf("digest %d: digest_seq nhảy từ %s — mất digest ở giữa", n, numText(prev, "digest_seq"))
			}
			if str(d, "prev_signature") != str(prev, "signature") {
				errf("digest %d: prev_signature ≠ chữ ký digest %s — đứt mắt xích", n, numText(prev, "digest_seq"))
			}
			t1, ok1 := ts(str(d, "created_at"))
			t0, ok0 := ts(str(prev, "created_at"))
			if ok0 && ok1 {
				if gap := t1.Sub(t0).Seconds(); gap > o.MaxGap {
					errf("digest %d: cách digest trước %.0f s > %d s — có thể mất digest (hoặc digester/Vault ngừng)", n, gap, int(o.MaxGap))
				}
			}
		} else if n != 1 && o.OnlyEpoch == "" {
			errf("digest đầu tiên có digest_seq %d ≠ 1 — mất digest ở đầu", n)
		}
		// chữ ký: payload chính tắc + public key đã ghim (không tin public key đi kèm digest)
		payload := PayloadText(d)
		signed, err := base64.StdEncoding.DecodeString(str(d, "signed_payload"))
		if err != nil || string(signed) != payload {
			errf("digest %d: signed_payload khác các trường của digest — trường bị sửa", n)
		}
		ver := numText(d, "key_version")
		pk := str(d, "public_key")
		sig := str(d, "signature")
		parts := strings.SplitN(sig, ":", 3)
		switch {
		case !pinned[pk]:
			errf("digest %d: public_key đi kèm KHÔNG nằm trong tập khoá vault-init đã công bố — chữ ký giả", n)
		case !strings.HasPrefix(sig, "vault:v"+ver+":") || len(parts) != 3 || !ed25519Verify(pk, signed, parts[2]):
			errf("digest %d: chữ ký Ed25519 KHÔNG hợp lệ", n)
		}
		// đầu chuỗi
		first, _ := num(d, "first_seq")
		last, _ := num(d, "last_seq")
		gaps := parseGaps(d["gaps"])
		hd, ok := heads[ep]
		if !ok {
			hd = head{0, Genesis(ep)}
		}
		h := hd.h
		if hd.seq != first-1 {
			// digest đầu tiên của epoch mà ta thấy không bắt đầu từ đầu: chỉ kiểm được từ prev_head
			h, _ = hex.DecodeString(str(d, "prev_head"))
		} else if hex.EncodeToString(h) != str(d, "prev_head") {
			errf("digest %d: prev_head ≠ H(%d) tính lại", n, first-1)
		}
		src := ref[ep]
		if len(src) == 0 {
			src = hashes[ep]
		}
		broken := false
		for s := first; s <= last; s++ {
			if gaps[s] {
				continue
			}
			eh, ok := src[s]
			ehb, err := hex.DecodeString(eh)
			if !ok || err != nil {
				errf("digest %d: thiếu sự kiện seq %d (digest không khai là khoảng thiếu) — bị xoá", n, s)
				broken = true
				break
			}
			sum := sha256.Sum256(append(append([]byte{}, h...), ehb...))
			h = sum[:]
		}
		if !broken {
			if hex.EncodeToString(h) != str(d, "head") {
				errf("digest %d: head đã ký ≠ H(%d) tính lại từ sự kiện — chuỗi bị sửa", n, last)
			}
			heads[ep] = head{last, h}
		}
		prev = d
	}
	if len(ds) > 0 {
		latest := ds[len(ds)-1]
		r.Info = append(r.Info, fmt.Sprintf("%d digest, mới nhất #%s lúc %s phủ %s..%s", len(ds),
			numText(latest, "digest_seq"), str(latest, "created_at"), numText(latest, "first_seq"), numText(latest, "last_seq")))
		if o.Now != nil {
			if t, ok := ts(str(latest, "created_at")); ok {
				if age := o.Now.Sub(t).Seconds(); age > o.MaxGap {
					errf("digest mới nhất đã %.0f s tuổi > %d s — digest bị xoá ở cuối hoặc digester ngừng", age, int(o.MaxGap))
				}
			}
		}
	}
	return r
}

// pyStr in giá trị như %s của Python (None khi thiếu).
func pyStr(v any) string {
	if v == nil {
		return "None"
	}
	if s, ok := v.(string); ok {
		return s
	}
	s, _ := canon.Encode(v)
	return s
}
