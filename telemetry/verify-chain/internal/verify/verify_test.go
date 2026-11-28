package verify

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"topic09-lab/telemetry/verify-chain/internal/canon"
)

const testEpoch = "20261128T060000Z-deadbeef"

// fixture: một epoch 8 sự kiện, 2 digest (1..4, 5..8) ký bằng khoá Ed25519 cố định của test.
type fixture struct {
	events, digests []Doc
	chain           []ChainRec
	pinned          map[string]bool
	priv            ed25519.PrivateKey
}

func mustParse(t *testing.T, s string) Doc {
	t.Helper()
	d, err := canon.Parse([]byte(s))
	if err != nil {
		t.Fatalf("%v: %s", err, s)
	}
	return d
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
	pub := base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))
	f := &fixture{pinned: map[string]bool{pub: true}, priv: priv}
	for i := 1; i <= 8; i++ {
		ev := mustParse(t, fmt.Sprintf(`{"chain_epoch":%q,"chain_seq":%d,"source":"envoy","event_type":"gateway_access","decision":"allow","duration_ms":1.50,"status_code":200}`, testEpoch, i))
		h, _ := canon.EventHash(ev)
		ev["event_hash"] = h
		f.events = append(f.events, ev)
		f.chain = append(f.chain, ChainRec{Epoch: testEpoch, Seq: int64(i), Hash: h})
	}
	h := Genesis(testEpoch)
	prevSig := ""
	t0 := time.Date(2026, 11, 28, 6, 0, 0, 0, time.UTC)
	for k, rng := range [][2]int{{1, 4}, {5, 8}} {
		prevHead := hex.EncodeToString(h)
		for s := rng[0]; s <= rng[1]; s++ {
			eb, _ := hex.DecodeString(f.chain[s-1].Hash)
			sum := sha256.Sum256(append(append([]byte{}, h...), eb...))
			h = sum[:]
		}
		d := mustParse(t, fmt.Sprintf(`{"v":1,"digest_seq":%d,"created_at":%q,"key":"siem-digest","chain_epoch":%q,"first_seq":%d,"last_seq":%d,"prev_head":%q,"head":%q,"gaps":[],"prev_signature":%q}`,
			k+1, t0.Add(time.Duration(k)*5*time.Minute).Format(time.RFC3339Nano), testEpoch, rng[0], rng[1], prevHead, hex.EncodeToString(h), prevSig))
		f.sign(d)
		f.digests = append(f.digests, d)
		prevSig = d["signature"].(string)
	}
	return f
}

// sign ký payload chính tắc của d và gắn signature/signed_payload/public_key/key_version như digester.
func (f *fixture) sign(d Doc) {
	p := PayloadText(d)
	d["signed_payload"] = base64.StdEncoding.EncodeToString([]byte(p))
	d["signature"] = "vault:v1:" + base64.StdEncoding.EncodeToString(ed25519.Sign(f.priv, []byte(p)))
	d["public_key"] = base64.StdEncoding.EncodeToString(f.priv.Public().(ed25519.PublicKey))
	d["key_version"] = json.Number("1")
}

func (f *fixture) check(o Options) Result { return Check(f.events, f.digests, f.pinned, f.chain, o) }

// Payload có đúng dạng struct Payload của digester (json.Marshal, thứ tự trường cố định).
func TestPayloadTextFormat(t *testing.T) {
	d := mustParse(t, `{"head":"bb","v":1,"digest_seq":2,"created_at":"2026-11-28T06:05:00Z","key":"siem-digest","chain_epoch":"E","first_seq":5,"last_seq":8,"prev_head":"aa","gaps":["6-7"],"prev_signature":"vault:v1:QUJD+/=="}`)
	want := `{"v":1,"digest_seq":2,"created_at":"2026-11-28T06:05:00Z","key":"siem-digest","chain_epoch":"E","first_seq":5,"last_seq":8,"prev_head":"aa","head":"bb","gaps":["6-7"],"prev_signature":"vault:v1:QUJD+/=="}`
	if got := PayloadText(d); got != want {
		t.Fatalf("\n got  %s\n want %s", got, want)
	}
}

func TestCleanChainPasses(t *testing.T) {
	f := newFixture(t)
	r := f.check(Options{})
	if len(r.Errs) != 0 {
		t.Fatalf("chuỗi sạch mà báo lỗi: %v", r.Errs)
	}
	if !strings.Contains(strings.Join(r.Info, "\n"), "epoch "+testEpoch+": 8 sự kiện, seq 1..8, 0 hash sai") {
		t.Fatalf("info = %v", r.Info)
	}
}

func TestTamperingIsDetected(t *testing.T) {
	cases := map[string]struct {
		mut  func(f *fixture)
		want string
	}{
		"sửa trường, giữ event_hash": {func(f *fixture) { f.events[2]["decision"] = "deny" }, "event_hash KHÔNG khớp"},
		"sửa trường + tính lại hash": {func(f *fixture) {
			f.events[2]["decision"] = "deny"
			f.events[2]["event_hash"], _ = canon.EventHash(f.events[2])
		}, "bị thay"},
		"sửa số 1.50 → 1.5 (giữ nguyên văn)": {func(f *fixture) { f.events[1]["duration_ms"] = json.Number("1.5") }, "event_hash KHÔNG khớp"},
		"xoá sự kiện (không file chuỗi)": {func(f *fixture) {
			f.events = append(f.events[:3], f.events[4:]...)
			f.chain = nil
		}, "thiếu sự kiện seq 4"},
		"xoá sự kiện (có file chuỗi)": {func(f *fixture) { f.events = append(f.events[:3], f.events[4:]...) }, "KHÔNG có trong SIEM — bị xoá"},
		"trùng seq":                   {func(f *fixture) { f.events = append(f.events, clone(f.events[0])) }, "trùng số thứ tự"},
		"sửa head của digest":         {func(f *fixture) { f.digests[1]["head"] = strings.Repeat("0", 64) }, "signed_payload khác"},
		"sửa head VÀ ký lại bằng khoá lạ": {func(f *fixture) {
			f.digests[1]["head"] = strings.Repeat("0", 64)
			f.priv = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
			f.sign(f.digests[1])
		}, "KHÔNG nằm trong tập khoá"},
		"chữ ký hỏng": {func(f *fixture) {
			f.digests[0]["signature"] = "vault:v1:" + base64.StdEncoding.EncodeToString(make([]byte, 64))
		}, "chữ ký Ed25519 KHÔNG hợp lệ"},
		"xoá digest đầu":     {func(f *fixture) { f.digests = f.digests[1:] }, "digest_seq 2 ≠ 1"},
		"đứt prev_signature": {func(f *fixture) { f.digests[1]["prev_signature"] = "vault:v1:AAAA"; f.sign(f.digests[1]) }, "đứt mắt xích"},
		"digest cách nhau quá lâu": {func(f *fixture) {
			f.digests[1]["created_at"] = "2026-11-28T06:30:00Z"
			f.sign(f.digests[1])
		}, "cách digest trước 1800 s > 600 s"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			c.mut(f)
			r := f.check(Options{})
			if len(r.Errs) == 0 || !strings.Contains(strings.Join(r.Errs, "\n"), c.want) {
				t.Fatalf("muốn lỗi chứa %q, được: %v", c.want, r.Errs)
			}
		})
	}
}

// Khoảng thiếu đã KHAI trong digest (gaps, ký kèm) thì không phải bị xoá.
func TestDeclaredGapIsAccepted(t *testing.T) {
	f := newFixture(t)
	f.events = append(f.events[:5], f.events[7:]...) // xoá seq 6, 7
	f.chain = nil
	f.digests[1]["gaps"] = []any{"6-7"}
	// head tính lại bỏ qua 6–7 → ký lại digest 2 (prev_signature vẫn = chữ ký digest 1)
	h, _ := hex.DecodeString(f.digests[1]["prev_head"].(string))
	for _, s := range []int{5, 8} {
		eb, _ := hex.DecodeString(f.events[map[int]int{5: 4, 8: 5}[s]]["event_hash"].(string))
		sum := sha256.Sum256(append(append([]byte{}, h...), eb...))
		h = sum[:]
	}
	f.digests[1]["head"] = hex.EncodeToString(h)
	f.sign(f.digests[1])
	if r := f.check(Options{}); len(r.Errs) != 0 {
		t.Fatalf("khoảng thiếu đã khai mà báo lỗi: %v", r.Errs)
	}
}

func TestStaleLatestDigest(t *testing.T) {
	f := newFixture(t)
	now := time.Date(2026, 11, 28, 7, 0, 0, 0, time.UTC)
	r := f.check(Options{Now: &now})
	if !strings.Contains(strings.Join(r.Errs, "\n"), "digest mới nhất đã 3300 s tuổi") {
		t.Fatalf("errs = %v", r.Errs)
	}
}

func TestSelftestDetectsAllSixKinds(t *testing.T) {
	f := newFixture(t)
	var out bytes.Buffer
	if missed := Selftest(&out, f.events, f.digests, f.pinned, f.chain); missed != 0 {
		t.Fatalf("selftest bỏ sót %d kiểu:\n%s", missed, out.String())
	}
	if n := strings.Count(out.String(), "[PASS]"); n != 6 {
		t.Fatalf("muốn 6 [PASS], được %d:\n%s", n, out.String())
	}
}
