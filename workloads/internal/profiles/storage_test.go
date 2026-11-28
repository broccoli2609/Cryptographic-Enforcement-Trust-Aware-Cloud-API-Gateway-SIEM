package profiles

// Test Secure Storage (tuần 10, SR-13, CR-08, M9): ciphertext trên đĩa, Vault lỗi → 503, ghi nguyên
// tử, chống tráo ciphertext giữa bản ghi, rewrap. Vault thật được kiểm đầu-cuối bằng
// scripts/storage-test.sh (ST1–ST4); ở đây dùng Vault giả để ép từng nhánh lỗi.

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"topic09-lab/workloads/internal/service"
	"topic09-lab/workloads/internal/transit"
)

// fakeVault mô phỏng Transit với khoá derived: "ciphertext" = vault:vN:hex((context‖0‖plaintext) XOR 0x5a).
// Giải mã với context khác → ErrIntegrity, như "message authentication failed" của Vault thật.
type fakeVault struct {
	mu      sync.Mutex
	version int   // version khoá hiện tại (rotate = tăng số này)
	err     error // ≠ nil: mọi lời gọi trả lỗi này (Vault sập, token sai…)
	calls   int
}

func xor(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		out[i] = c ^ 0x5a
	}
	return out
}

func (f *fakeVault) seal(v int, ctx, pt string) string {
	return fmt.Sprintf("vault:v%d:%s", v, hex.EncodeToString(xor([]byte(ctx+"\x00"+pt))))
}

func (f *fakeVault) open(ctx, ct string) (string, error) {
	if !transit.IsCiphertext(ct) {
		return "", transit.ErrIntegrity
	}
	raw, err := hex.DecodeString(ct[strings.LastIndex(ct, ":")+1:])
	if err != nil {
		return "", transit.ErrIntegrity
	}
	c, pt, ok := strings.Cut(string(xor(raw)), "\x00")
	if !ok || c != ctx {
		return "", transit.ErrIntegrity
	}
	return pt, nil
}

func (f *fakeVault) Encrypt(_ context.Context, in []transit.Field) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	out := make([]string, len(in))
	for i, x := range in {
		out[i] = f.seal(f.version, x.Context, x.Value)
	}
	return out, nil
}

func (f *fakeVault) Decrypt(_ context.Context, in []transit.Field) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	out := make([]string, len(in))
	for i, x := range in {
		pt, err := f.open(x.Context, x.Value)
		if err != nil {
			return nil, err
		}
		out[i] = pt
	}
	return out, nil
}

func (f *fakeVault) Rewrap(ctx context.Context, in []transit.Field) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	out := make([]string, len(in))
	for i, x := range in {
		pt, err := f.open(x.Context, x.Value)
		if err != nil {
			return nil, err
		}
		out[i] = f.seal(f.version, x.Context, pt)
	}
	return out, nil
}

func (f *fakeVault) fail(err error) { f.mu.Lock(); f.err = err; f.mu.Unlock() }

func (f *fakeVault) callCount() int { f.mu.Lock(); defer f.mu.Unlock(); return f.calls }

var plainSalary = regexp.MustCompile(`"salary_band":\s*"B[1-5]"`)

// readDisk đọc file dữ liệu dạng JSON thô.
func readDisk(t *testing.T, path string) (string, dataFile) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f dataFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return string(raw), f
}

// ST1 (mức unit): trên đĩa chỉ có ciphertext — không salary_band, không họ tên dạng rõ.
func TestDiskHoldsOnlyCiphertext(t *testing.T) {
	e := newEnv(t)
	e.do(t, carol, "PATCH", "/profile/alice-sub", `{"salary_band":"B4"}`) // ghi lại sau seed
	raw, f := readDisk(t, e.path)
	if f.Format != FileFormat || f.Key != "pii-enc" || len(f.Records) != 4 {
		t.Fatalf("file: format=%q key=%q records=%d", f.Format, f.Key, len(f.Records))
	}
	for _, r := range f.Records {
		if !transit.IsCiphertext(r.SalaryBand) || !transit.IsCiphertext(r.DisplayName) || r.KeyVersion != 1 {
			t.Fatalf("bản ghi %s không phải ciphertext có version: %+v", r.UserID, r)
		}
	}
	if plainSalary.MatchString(raw) {
		t.Fatal("file có salary_band dạng rõ")
	}
	for _, name := range []string{"Alice", "Bob", "Carol", "Dave"} {
		if strings.Contains(raw, name) {
			t.Fatalf("file có họ tên dạng rõ %q", name)
		}
	}
	if st, err := os.Stat(e.path); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("quyền file = %v, muốn 0600", st.Mode().Perm())
	}
	if m, _ := filepath.Glob(filepath.Join(filepath.Dir(e.path), ".profiles-*.tmp")); len(m) != 0 {
		t.Fatalf("còn file tạm: %v", m)
	}
}

// Khởi động lại: nạp từ file (không seed lại) → dữ liệu đã PATCH còn nguyên.
func TestRestartLoadsFromDisk(t *testing.T) {
	e := newEnv(t)
	if rr, _ := e.do(t, carol, "PATCH", "/profile/alice-sub", `{"title":"Senior Sales","salary_band":"B4"}`); rr.Code != 200 {
		t.Fatalf("PATCH = %d", rr.Code)
	}
	s, how, err := Open(context.Background(), e.path, []byte(`[]`), "pii-enc", e.vault)
	if err != nil || how != "loaded" {
		t.Fatalf("Open lần 2 = %q, %v (phải nạp từ file, không seed)", how, err)
	}
	e2 := newEnvFrom(t, s)
	rr, _ := e2.do(t, carol, "GET", "/profile/alice-sub", "")
	if m := fields(t, rr.Body.Bytes()); m["title"] != "Senior Sales" || m["salary_band"] != "B4" || m["display_name"] != "Alice" {
		t.Fatalf("sau khởi động lại: %v", m)
	}
}

// Vault lỗi (FI-4, ST3 ở mức unit): mọi đường cần giải mã/mã hoá → 503 storage_unavailable với mã
// lỗi cố định; không trả plaintext, không ghi file. Request bị chặn quyền vẫn 404 mà không gọi Vault.
func TestVaultFailureIsFailClosed(t *testing.T) {
	for _, vErr := range []error{transit.ErrUnavailable, transit.ErrDenied, transit.ErrNoToken} {
		t.Run(vErr.Error(), func(t *testing.T) {
			e := newEnv(t)
			before, _ := os.ReadFile(e.path)
			e.vault.fail(vErr)
			for _, c := range []struct {
				u            who
				method, path string
				body         string
			}{
				{carol, "GET", "/profile/alice-sub", ""},
				{alice, "GET", "/profile/me", ""},
				{dave, "GET", "/profile/alice-sub", ""},
				{carol, "PATCH", "/profile/alice-sub", `{"salary_band":"B5"}`},
				{carol, "PATCH", "/profile/alice-sub", `{"title":"X"}`},
			} {
				rr, log := e.do(t, c.u, c.method, c.path, c.body)
				if rr.Code != 503 || strings.TrimSpace(rr.Body.String()) != `{"error":"storage_unavailable"}` {
					t.Fatalf("%s %s = %d %s, muốn 503 storage_unavailable", c.method, c.path, rr.Code, rr.Body)
				}
				if log["storage_error"] != vErr.Error() || log["kms_calls"] != float64(1) || log["backend_object_authz"] != "allow" {
					t.Fatalf("log = %v", log)
				}
			}
			after, _ := os.ReadFile(e.path)
			if string(before) != string(after) {
				t.Fatal("file dữ liệu bị đổi khi Vault lỗi")
			}
			// Bị chặn quyền: 404 như cũ, không chạm Vault.
			n := e.vault.callCount()
			if rr, log := e.do(t, dave, "GET", "/profile/bob-sub", ""); rr.Code != 404 || log["kms_calls"] != nil {
				t.Fatalf("manager phòng khác khi Vault lỗi = %d, kms_calls=%v", rr.Code, log["kms_calls"])
			}
			if e.vault.callCount() != n {
				t.Fatal("request bị chặn quyền vẫn gọi Vault")
			}
			if strings.Contains(e.logs.String(), "vault:v") || strings.Contains(e.logs.String(), `"B2"`) {
				t.Fatal("log có ciphertext hoặc plaintext")
			}
		})
	}
}

// Ghi file lỗi → 503 write_failed, bộ nhớ không đổi (đọc lại vẫn là giá trị cũ).
func TestWriteFailureKeepsOldData(t *testing.T) {
	e := newEnv(t)
	dir := filepath.Dir(e.path)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if f, err := os.CreateTemp(dir, "probe"); err == nil { // chạy bằng root thì chmod không chặn được
		f.Close()
		os.Remove(f.Name())
		t.Skip("tiến trình test bỏ qua được quyền thư mục (root) — không thử được nhánh write_failed")
	}
	rr, log := e.do(t, carol, "PATCH", "/profile/alice-sub", `{"salary_band":"B5"}`)
	if rr.Code != 503 || log["storage_error"] != "write_failed" {
		t.Fatalf("= %d %v", rr.Code, log)
	}
	rr, _ = e.do(t, carol, "GET", "/profile/alice-sub", "")
	if m := fields(t, rr.Body.Bytes()); m["salary_band"] != "B2" {
		t.Fatalf("bộ nhớ đổi dù ghi file lỗi: %v", m)
	}
}

// Tráo ciphertext lương của alice và dave trên đĩa (kẻ tấn công A4 ghi được volume): file vẫn đúng
// dạng nên nạp được, nhưng context dẫn xuất khác → giải mã lỗi integrity_failed, không trả lương sai.
func TestSwappedCiphertextIsRejected(t *testing.T) {
	e := newEnv(t)
	_, f := readDisk(t, e.path)
	idx := map[string]int{}
	for i, r := range f.Records {
		idx[r.UserID] = i
	}
	a, d := idx["alice-sub"], idx["dave-sub"]
	f.Records[a].SalaryBand, f.Records[d].SalaryBand = f.Records[d].SalaryBand, f.Records[a].SalaryBand
	body, _ := json.Marshal(f)
	if err := os.WriteFile(e.path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	s, how, err := Open(context.Background(), e.path, nil, "pii-enc", e.vault)
	if err != nil || how != "loaded" {
		t.Fatalf("Open = %q, %v", how, err)
	}
	e2 := newEnvFrom(t, s)
	rr, log := e2.do(t, carol, "GET", "/profile/alice-sub", "")
	if rr.Code != 503 || log["storage_error"] != "integrity_failed" || strings.Contains(rr.Body.String(), "B4") {
		t.Fatalf("ciphertext bị tráo = %d %s %v", rr.Code, rr.Body, log["storage_error"])
	}
	// Trường không bị tráo vẫn đọc được (người không phải hr không cần salary_band).
	if rr, _ := e2.do(t, alice, "GET", "/profile/me", ""); rr.Code != 200 {
		t.Fatalf("display_name nguyên vẹn mà đọc lỗi: %d", rr.Code)
	}
}

// File có plaintext hoặc sai dạng → không khởi động (không bao giờ nạp dữ liệu rõ từ đĩa).
func TestOpenRejectsPlaintextOrCorruptFile(t *testing.T) {
	e := newEnv(t)
	_, good := readDisk(t, e.path)
	mut := map[string]func(f *dataFile){
		"salary_band dạng rõ":  func(f *dataFile) { f.Records[0].SalaryBand = "B5" },
		"display_name dạng rõ": func(f *dataFile) { f.Records[0].DisplayName = "Mallory" },
		"key_version lệch":     func(f *dataFile) { f.Records[0].KeyVersion = 7 },
		"sai khoá":             func(f *dataFile) { f.Key = "other-key" },
		"sai format":           func(f *dataFile) { f.Format = "v0" },
	}
	for name, m := range mut {
		t.Run(name, func(t *testing.T) {
			f := good
			f.Records = append([]record(nil), good.Records...)
			m(&f)
			body, _ := json.Marshal(f)
			p := filepath.Join(t.TempDir(), "profiles.json")
			if err := os.WriteFile(p, body, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, _, err := Open(context.Background(), p, []byte(seed), "pii-enc", e.vault); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("err = %v, muốn ErrCorrupt", err)
			}
		})
	}
	p := filepath.Join(t.TempDir(), "profiles.json")
	os.WriteFile(p, []byte(`{"format":"topic09-profiles/v1","key":"pii-enc","records":[],"extra":1}`), 0o600)
	if _, _, err := Open(context.Background(), p, []byte(seed), "pii-enc", e.vault); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("trường lạ: err = %v", err)
	}
}

// Seed mà Vault lỗi → không tạo file nào (không bao giờ ghi plaintext để "chữa cháy").
func TestSeedWithoutVaultWritesNothing(t *testing.T) {
	fv := &fakeVault{version: 1, err: transit.ErrUnavailable}
	p := filepath.Join(t.TempDir(), "profiles.json")
	if _, _, err := Open(context.Background(), p, []byte(seed), "pii-enc", fv); !errors.Is(err, transit.ErrUnavailable) {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("có file dữ liệu dù Vault lỗi")
	}
}

// ST2 (mức unit): xoay khoá → bản ghi cũ vẫn đọc được; rewrap → mọi ciphertext lên version mới,
// giá trị giữ nguyên.
func TestRotateThenRewrap(t *testing.T) {
	e := newEnv(t)
	e.vault.mu.Lock()
	e.vault.version = 2 // rotate
	e.vault.mu.Unlock()
	if rr, _ := e.do(t, carol, "GET", "/profile/dave-sub", ""); rr.Code != 200 {
		t.Fatalf("bản ghi v1 sau rotate = %d", rr.Code)
	}
	// PATCH sau rotate ghi ciphertext v2, key_version của bản ghi vẫn = 1 (display_name còn v1).
	_, log := e.do(t, carol, "PATCH", "/profile/alice-sub", `{"salary_band":"B3"}`)
	if log["kms_key_version"] != float64(2) {
		t.Fatalf("kms_key_version = %v, muốn 2", log["kms_key_version"])
	}
	before, after, err := Rewrap(context.Background(), e.path, "pii-enc", e.vault)
	if err != nil {
		t.Fatal(err)
	}
	if before.MinVersion != 1 || before.MaxVersion != 2 || after.MinVersion != 2 || after.MaxVersion != 2 || after.Fields != 8 {
		t.Fatalf("before=%+v after=%+v", before, after)
	}
	_, f := readDisk(t, e.path)
	for _, r := range f.Records {
		if r.KeyVersion != 2 {
			t.Fatalf("%s key_version = %d", r.UserID, r.KeyVersion)
		}
	}
	s, _, err := Open(context.Background(), e.path, nil, "pii-enc", e.vault)
	if err != nil {
		t.Fatal(err)
	}
	rr, _ := newEnvFrom(t, s).do(t, carol, "GET", "/profile/alice-sub", "")
	if m := fields(t, rr.Body.Bytes()); m["salary_band"] != "B3" || m["display_name"] != "Alice" {
		t.Fatalf("sau rewrap: %v", m)
	}
}

// Rewrap lỗi giữa chừng → file cũ còn nguyên.
func TestRewrapFailureKeepsFile(t *testing.T) {
	e := newEnv(t)
	before, _ := os.ReadFile(e.path)
	e.vault.fail(transit.ErrDenied)
	if _, _, err := Rewrap(context.Background(), e.path, "pii-enc", e.vault); !errors.Is(err, transit.ErrDenied) {
		t.Fatalf("err = %v", err)
	}
	if after, _ := os.ReadFile(e.path); string(after) != string(before) {
		t.Fatal("file bị đổi dù rewrap lỗi")
	}
}

// profile-api và lệnh -rewrap không cùng giữ thư mục dữ liệu.
func TestLockDataIsExclusive(t *testing.T) {
	dir := t.TempDir()
	unlock, err := LockData(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LockData(dir); err == nil {
		t.Fatal("khoá lần 2 phải lỗi khi lần 1 còn giữ")
	}
	unlock()
	u2, err := LockData(dir)
	if err != nil {
		t.Fatalf("sau unlock: %v", err)
	}
	u2()
}

// newEnvFrom bọc một Store có sẵn (sau khi Open lại) thành env để gọi HTTP.
func newEnvFrom(t *testing.T, s *Store) *env {
	t.Helper()
	var logs bytes.Buffer
	return &env{logs: &logs, h: service.NewHandler("profile-api", "/profile", service.NewLogger(&logs, "profile-api"), s.Register)}
}
