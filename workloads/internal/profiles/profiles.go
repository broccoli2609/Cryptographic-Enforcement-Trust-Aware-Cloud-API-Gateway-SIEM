// Package profiles là nghiệp vụ của profile-api: kiểm quyền MỨC THUỘC TÍNH (tuần 7, OWASP API3:2023)
// và lưu trữ an toàn (tuần 10, trụ Secure Storage — SR-13, CR-08, M9, luật 8).
//
// API3 có hai mặt, cả hai đều phải kiểm ở backend vì gateway chỉ thấy route, không thấy field:
//   - Đọc  (excessive data exposure): salary_band (tài sản #18, Mật) chỉ trả cho role hr. Manager
//     được xem hồ sơ nhân viên phòng mình (OPA cho qua) nhưng KHÔNG thấy salary_band.
//   - Ghi  (mass assignment): PATCH chỉ nhận các trường trong allow-list; user_id, dept,
//     display_name không sửa được qua API. salary_band chỉ hr ghi được, và hr không tự sửa
//     salary_band của chính mình (tách nhiệm vụ).
//
// Secure Storage (tuần 10):
//   - Hai trường nhạy cảm — salary_band và display_name (họ tên, thông tin cá nhân) — chỉ tồn tại ở
//     dạng ciphertext Vault Transit "vault:vN:…" (khoá pii-enc) trong bộ nhớ và trên đĩa
//     (/data/profiles.json, volume profile-data). Giải mã ngay trước khi trả response, và chỉ giải
//     mã salary_band khi người gọi là hr — người khác không bao giờ thấy, kể cả dạng ciphertext.
//   - Context dẫn xuất khoá = "topic09/profile/v1|<user_id>|<trường>": ciphertext bị tráo giữa hai
//     bản ghi hay hai trường thì Vault từ chối giải mã (integrity_failed).
//   - Vault lỗi/timeout/từ chối → 503 {"error":"storage_unavailable"}. Không có nhánh nào ghi hay
//     trả plaintext để "chữa cháy" (fail-closed, RP3, FI-4).
//   - Ghi file nguyên tử: file tạm cùng thư mục → fsync → rename → fsync thư mục. File có plaintext
//     hoặc sai dạng → profile-api từ chối khởi động (không bao giờ nạp dữ liệu rõ từ đĩa).
//   - Mỗi bản ghi lưu key_version (version nhỏ nhất của các ciphertext) để rewrap sau khi xoay khoá.
package profiles

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"topic09-lab/workloads/internal/service"
	"topic09-lab/workloads/internal/transit"
)

// Profile là hồ sơ DẠNG RÕ: chỉ dùng cho fixture lúc seed và cho giá trị vừa giải mã để trả về.
// Không bao giờ được ghi xuống đĩa hay giữ lâu trong bộ nhớ.
type Profile struct {
	UserID      string `json:"user_id"` // = claim sub
	DisplayName string `json:"display_name"`
	Dept        string `json:"dept"`
	Title       string `json:"title"`
	SalaryBand  string `json:"salary_band"`
}

// Tên trường nhạy cảm — cũng là phần cuối của context dẫn xuất khoá.
const (
	FieldDisplayName = "display_name"
	FieldSalaryBand  = "salary_band"
)

// FileFormat là giá trị "format" của file dữ liệu; đổi cấu trúc file thì tăng v.
const FileFormat = "topic09-profiles/v1"

// salaryBands là các giá trị hợp lệ của salary_band.
var salaryBands = []string{"B1", "B2", "B3", "B4", "B5"}

// record là bản ghi trong bộ nhớ và trên đĩa: trường nhạy cảm chỉ ở dạng ciphertext.
// user_id, dept, title để dạng rõ: cần cho kiểm quyền (canRead) mà không phải gọi Vault, và không
// phải thông tin cá nhân nhạy cảm (sub là UUID công khai trong realm JSON).
type record struct {
	UserID      string `json:"user_id"`
	Dept        string `json:"dept"`
	Title       string `json:"title"`
	DisplayName string `json:"display_name"` // vault:vN:… (context …|display_name)
	SalaryBand  string `json:"salary_band"`  // vault:vN:… (context …|salary_band)
	KeyVersion  int    `json:"key_version"`  // version nhỏ nhất trong các ciphertext của bản ghi
}

type dataFile struct {
	Format  string   `json:"format"`
	Key     string   `json:"key"`
	Records []record `json:"records"`
}

// Cipher là phần Vault Transit mà Store cần (transit.Client; unit test dùng bản giả).
type Cipher interface {
	Encrypt(ctx context.Context, in []transit.Field) ([]string, error)
	Decrypt(ctx context.Context, in []transit.Field) ([]string, error)
}

// Rewrapper: lệnh bảo trì -rewrap (token chỉ có quyền transit/rewrap/pii-enc).
type Rewrapper interface {
	Rewrap(ctx context.Context, in []transit.Field) ([]string, error)
}

// ErrWrite: ghi file dữ liệu thất bại (storage_error = write_failed).
var ErrWrite = errors.New("write_failed")

// ErrCorrupt: file dữ liệu sai dạng hoặc có plaintext — từ chối nạp.
var ErrCorrupt = errors.New("corrupt_record")

// Store giữ hồ sơ (đã mã hoá) trong bộ nhớ, khoá theo user_id, và đồng bộ ra file.
type Store struct {
	mu      sync.Mutex // giữ khi đọc/sửa map và khi ghi file
	records map[string]record
	cipher  Cipher
	path    string
	key     string
	timeout time.Duration // thời gian tối đa cho một lời gọi Vault trong request
}

// fieldContext là context dẫn xuất khoá của một ô dữ liệu.
func fieldContext(userID, field string) string {
	return "topic09/profile/v1|" + userID + "|" + field
}

// ParseSeed đọc fixture (JSON mảng Profile dạng rõ) và kiểm từng hồ sơ; fixture sai → lỗi.
func ParseSeed(seed []byte) ([]Profile, error) {
	var list []Profile
	dec := json.NewDecoder(bytes.NewReader(seed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&list); err != nil {
		return nil, fmt.Errorf("profiles: fixture: %w", err)
	}
	seen := map[string]bool{}
	for _, p := range list {
		switch {
		case p.UserID == "", !service.SafeAttr(p.Dept), !validText(p.DisplayName), !validText(p.Title),
			!slices.Contains(salaryBands, p.SalaryBand):
			return nil, fmt.Errorf("profiles: fixture: hồ sơ %q không hợp lệ", p.UserID)
		case seen[p.UserID]:
			return nil, fmt.Errorf("profiles: fixture: trùng user_id %q", p.UserID)
		}
		seen[p.UserID] = true
	}
	return list, nil
}

// Open nạp kho từ path. Chưa có file (lần khởi động đầu) → seed từ fixture: mã hoá trường nhạy cảm
// qua Vault TRƯỚC rồi mới ghi file. Trả "loaded" hoặc "seeded" để log.
func Open(ctx context.Context, path string, seed []byte, keyName string, c Cipher) (*Store, string, error) {
	s := &Store{records: map[string]record{}, cipher: c, path: path, key: keyName, timeout: 2 * time.Second}
	raw, err := os.ReadFile(path)
	switch {
	case err == nil:
		recs, err := decodeFile(raw, keyName)
		if err != nil {
			return nil, "", err
		}
		s.records = recs
		return s, "loaded", nil
	case !errors.Is(err, fs.ErrNotExist):
		return nil, "", fmt.Errorf("profiles: không đọc được file dữ liệu: %w", ErrWrite)
	}

	list, err := ParseSeed(seed)
	if err != nil {
		return nil, "", err
	}
	in := make([]transit.Field, 0, 2*len(list))
	for _, p := range list {
		in = append(in,
			transit.Field{Context: fieldContext(p.UserID, FieldDisplayName), Value: p.DisplayName},
			transit.Field{Context: fieldContext(p.UserID, FieldSalaryBand), Value: p.SalaryBand})
	}
	cts, err := c.Encrypt(ctx, in)
	if err != nil {
		return nil, "", err
	}
	for i, p := range list {
		rec := record{UserID: p.UserID, Dept: p.Dept, Title: p.Title, DisplayName: cts[2*i], SalaryBand: cts[2*i+1]}
		rec.KeyVersion = minVersion(rec)
		s.records[p.UserID] = rec
	}
	if err := writeFile(path, keyName, s.records); err != nil {
		return nil, "", err
	}
	return s, "seeded", nil
}

// decodeFile đọc và kiểm file dữ liệu. Bất kỳ trường nhạy cảm nào không phải ciphertext Transit
// (ví dụ ai đó ghi plaintext vào volume) → ErrCorrupt: profile-api không khởi động.
func decodeFile(raw []byte, keyName string) (map[string]record, error) {
	var f dataFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil || f.Format != FileFormat || f.Key != keyName {
		return nil, ErrCorrupt
	}
	recs := make(map[string]record, len(f.Records))
	for _, r := range f.Records {
		switch {
		case r.UserID == "", len(r.UserID) > 128, !service.SafeAttr(r.Dept), !validText(r.Title),
			!transit.IsCiphertext(r.DisplayName), !transit.IsCiphertext(r.SalaryBand),
			r.KeyVersion != minVersion(r), recs[r.UserID].UserID != "":
			return nil, ErrCorrupt
		}
		recs[r.UserID] = r
	}
	return recs, nil
}

func minVersion(r record) int {
	a, _ := transit.Version(r.DisplayName)
	b, _ := transit.Version(r.SalaryBand)
	return min(a, b)
}

// writeFile ghi toàn bộ kho NGUYÊN TỬ: không bao giờ có file viết dở (mất điện giữa chừng thì còn
// nguyên file cũ). Quyền 0600, chủ là uid 65532 của container.
func writeFile(path, keyName string, recs map[string]record) error {
	f := dataFile{Format: FileFormat, Key: keyName, Records: make([]record, 0, len(recs))}
	for _, r := range recs {
		f.Records = append(f.Records, r)
	}
	sort.Slice(f.Records, func(i, j int) bool { return f.Records[i].UserID < f.Records[j].UserID })
	body, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return ErrWrite
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".profiles-*.tmp")
	if err != nil {
		return ErrWrite
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmp.Name())
		}
	}()
	if _, err := tmp.Write(append(body, '\n')); err != nil {
		tmp.Close()
		return ErrWrite
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return ErrWrite
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return ErrWrite
	}
	if err := tmp.Close(); err != nil {
		return ErrWrite
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return ErrWrite
	}
	ok = true
	if d, err := os.Open(dir); err == nil { // fsync thư mục: tên mới chắc chắn nằm trên đĩa
		_ = d.Sync()
		d.Close()
	}
	return nil
}

// LockData giữ khoá độc quyền (flock) trên <dir>/.lock suốt đời tiến trình: profile-api đang chạy
// thì lệnh bảo trì -rewrap không ghi đè file được, và ngược lại.
func LockData(dir string) (func(), error) {
	f, err := os.OpenFile(filepath.Join(dir, ".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("data_locked")
	}
	return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); f.Close() }, nil
}

// RewrapStats mô tả version khoá của mọi ciphertext trong file (không có giá trị dữ liệu nào).
type RewrapStats struct {
	Records, Fields, MinVersion, MaxVersion int
}

func stats(recs map[string]record) RewrapStats {
	st := RewrapStats{Records: len(recs), MinVersion: -1}
	for _, r := range recs {
		for _, ct := range []string{r.DisplayName, r.SalaryBand} {
			v, _ := transit.Version(ct)
			st.Fields++
			if st.MinVersion < 0 || v < st.MinVersion {
				st.MinVersion = v
			}
			st.MaxVersion = max(st.MaxVersion, v)
		}
	}
	if st.MinVersion < 0 {
		st.MinVersion = 0
	}
	return st
}

// Rewrap (lệnh bảo trì, ST2, RP5): đưa mọi ciphertext trong file lên version khoá mới nhất bằng
// transit/rewrap — Vault giải mã và mã hoá lại BÊN TRONG Vault, plaintext không bao giờ tới đây.
// Gọi khi profile-api đã dừng (LockData). Lỗi giữa chừng → file cũ còn nguyên.
func Rewrap(ctx context.Context, path, keyName string, rw Rewrapper) (before, after RewrapStats, err error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return before, after, fmt.Errorf("profiles: không đọc được file dữ liệu: %w", ErrWrite)
	}
	recs, err := decodeFile(raw, keyName)
	if err != nil {
		return before, after, err
	}
	before = stats(recs)
	ids := slices.Sorted(maps.Keys(recs))
	in := make([]transit.Field, 0, 2*len(ids))
	for _, id := range ids {
		r := recs[id]
		in = append(in,
			transit.Field{Context: fieldContext(id, FieldDisplayName), Value: r.DisplayName},
			transit.Field{Context: fieldContext(id, FieldSalaryBand), Value: r.SalaryBand})
	}
	cts, err := rw.Rewrap(ctx, in)
	if err != nil {
		return before, after, err
	}
	for i, id := range ids {
		r := recs[id]
		r.DisplayName, r.SalaryBand = cts[2*i], cts[2*i+1]
		r.KeyVersion = minVersion(r)
		recs[id] = r
	}
	if err := writeFile(path, keyName, recs); err != nil {
		return before, after, err
	}
	return before, stats(recs), nil
}

// Register gắn route nghiệp vụ (bảng quyền ở gateway: policy/authz.rego).
//
//	GET   /profile/me     hồ sơ của chính người gọi   (OPA: employee)
//	GET   /profile/{id}   hồ sơ theo user_id          (OPA: hr, manager)
//	PATCH /profile/{id}   sửa title / salary_band     (OPA: hr)
func (s *Store) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /profile/me", s.me)
	mux.HandleFunc("GET /profile/{id}", s.read)
	mux.HandleFunc("PATCH /profile/{id}", s.update)
}

// ---------------------------------------------------------------- Luật

// canRead — mức đối tượng: ai được xem hồ sơ nào. Chỉ dùng trường dạng rõ (user_id, dept) → kiểm
// quyền KHÔNG cần gọi Vault: request bị chặn không chạm tới KMS, và Vault sập không đổi kết quả 404.
//
//	chính mình  ·  hr: mọi hồ sơ  ·  manager: hồ sơ cùng phòng ban (dept rỗng không bao giờ khớp)
func canRead(caller service.Identity, r record) (bool, string) {
	switch {
	case r.UserID == caller.Subject:
		return true, "self"
	case caller.Has("hr"):
		return true, "hr"
	case caller.Has("manager") && caller.Dept != "" && caller.Dept == r.Dept:
		return true, "dept_manager"
	}
	return false, "not_allowed"
}

// writableBy — mức thuộc tính khi GHI: trường nào cần role nào. Trường không có trong bảng
// (user_id, dept, display_name) không ai sửa được qua API — body chứa chúng bị ReadJSON từ chối.
var writableBy = map[string]string{
	"title":       "hr",
	"salary_band": "hr",
}

// publicView là allow-list ĐẦU RA cho người không phải hr: không có trường salary_band, nên
// không có cách nào vô tình serialize nó ra (khác với "lấy cả struct rồi xoá trường").
type publicView struct {
	UserID      string `json:"user_id"`
	DisplayName string `json:"display_name"`
	Dept        string `json:"dept"`
	Title       string `json:"title"`
}

// hrView = publicView + salary_band, chỉ dùng khi người gọi có role hr.
type hrView struct {
	publicView
	SalaryBand string `json:"salary_band"`
}

// view chọn allow-list đầu ra theo role — mức thuộc tính khi ĐỌC.
func view(r *http.Request, caller service.Identity, p Profile) any {
	pub := publicView{UserID: p.UserID, DisplayName: p.DisplayName, Dept: p.Dept, Title: p.Title}
	if caller.Has("hr") {
		return hrView{publicView: pub, SalaryBand: p.SalaryBand}
	}
	service.Redacted(r, "salary_band") // log: trường đã bị ẩn (bằng chứng property-level)
	return pub
}

// ---------------------------------------------------------------- Lưu trữ trong request

// storageFail trả 503 storage_unavailable và ghi mã lỗi cố định vào log (storage_error).
func storageFail(w http.ResponseWriter, r *http.Request, err error) {
	code := transit.ErrBadResponse.Error()
	for _, e := range []error{transit.ErrUnavailable, transit.ErrDenied, transit.ErrNoToken,
		transit.ErrBadResponse, transit.ErrIntegrity, ErrWrite} {
		if errors.Is(err, e) {
			code = e.Error()
			break
		}
	}
	service.StorageError(r, code)
	service.WriteError(w, http.StatusServiceUnavailable, "storage_unavailable")
}

// reveal giải mã các trường cần cho response: display_name luôn cần, salary_band chỉ khi
// withSalary (người gọi là hr). Một lời gọi Vault cho cả hai trường.
func (s *Store) reveal(r *http.Request, rec record, withSalary bool) (Profile, error) {
	in := []transit.Field{{Context: fieldContext(rec.UserID, FieldDisplayName), Value: rec.DisplayName}}
	if withSalary {
		in = append(in, transit.Field{Context: fieldContext(rec.UserID, FieldSalaryBand), Value: rec.SalaryBand})
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.timeout)
	defer cancel()
	service.KMSCalls(r, 1)
	out, err := s.cipher.Decrypt(ctx, in)
	if err != nil {
		return Profile{}, err
	}
	p := Profile{UserID: rec.UserID, DisplayName: out[0], Dept: rec.Dept, Title: rec.Title}
	if !validText(p.DisplayName) {
		return Profile{}, transit.ErrIntegrity
	}
	if withSalary {
		p.SalaryBand = out[1]
		if !slices.Contains(salaryBands, p.SalaryBand) {
			return Profile{}, transit.ErrIntegrity
		}
	}
	return p, nil
}

// ---------------------------------------------------------------- Handler

func notFound(w http.ResponseWriter) { service.WriteError(w, http.StatusNotFound, "not_found") }

func (s *Store) get(id string) (record, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[id]
	return rec, ok
}

func (s *Store) me(w http.ResponseWriter, r *http.Request) {
	caller, ok := service.RequireIdentity(w, r)
	if !ok {
		return
	}
	rec, found := s.get(caller.Subject)
	if !found {
		service.Deny(r, "not_found")
		notFound(w)
		return
	}
	service.Allow(r, "self")
	p, err := s.reveal(r, rec, caller.Has("hr"))
	if err != nil {
		storageFail(w, r, err)
		return
	}
	service.WriteJSON(w, http.StatusOK, view(r, caller, p))
}

func (s *Store) read(w http.ResponseWriter, r *http.Request) {
	caller, ok := service.RequireIdentity(w, r)
	if !ok {
		return
	}
	rec, found := s.get(r.PathValue("id"))
	if !found {
		service.Deny(r, "not_found")
		notFound(w)
		return
	}
	allowed, why := canRead(caller, rec)
	if !allowed {
		service.Deny(r, why) // manager phòng khác: OPA cho qua, backend chặn — cùng 404 với "không có"
		notFound(w)
		return
	}
	service.Allow(r, why)
	p, err := s.reveal(r, rec, caller.Has("hr"))
	if err != nil {
		storageFail(w, r, err)
		return
	}
	service.WriteJSON(w, http.StatusOK, view(r, caller, p))
}

// updateRequest: allow-list trường được GỬI khi sửa. Con trỏ để phân biệt "không gửi" với "gửi rỗng".
type updateRequest struct {
	Title      *string `json:"title"`
	SalaryBand *string `json:"salary_band"`
}

func (s *Store) update(w http.ResponseWriter, r *http.Request) {
	caller, ok := service.RequireIdentity(w, r)
	if !ok {
		return
	}
	// 1. Mức đối tượng TRƯỚC khi đọc body: hồ sơ không xem được thì coi như không tồn tại —
	//    kẻ tấn công không dò được gì qua thông báo lỗi của body.
	rec, found := s.get(r.PathValue("id"))
	if !found {
		service.Deny(r, "not_found")
		notFound(w)
		return
	}
	if allowed, why := canRead(caller, rec); !allowed {
		service.Deny(r, why)
		notFound(w)
		return
	}
	// 2. Mass assignment: chỉ trường trong allow-list.
	var in updateRequest
	if err := service.ReadJSON(w, r, &in); err != nil {
		if errors.Is(err, service.ErrUnknownField) {
			service.Deny(r, "unknown_field")
			service.WriteError(w, http.StatusBadRequest, "unknown_field")
			return
		}
		service.WriteError(w, http.StatusBadRequest, "invalid_body")
		return
	}
	var fields []string
	if in.Title != nil {
		fields = append(fields, "title")
	}
	if in.SalaryBand != nil {
		fields = append(fields, "salary_band")
	}
	if len(fields) == 0 {
		service.WriteError(w, http.StatusBadRequest, "empty_patch")
		return
	}
	// 3. Mức thuộc tính khi ghi: mỗi trường cần đúng role của nó.
	for _, f := range fields {
		if !caller.Has(writableBy[f]) {
			service.Deny(r, "forbidden_property")
			service.WriteError(w, http.StatusForbidden, "forbidden_property")
			return
		}
	}
	// 4. Tách nhiệm vụ: hr không tự đổi salary_band của mình. Gateway không thấy được điều này
	//    (OPA không so {id} trong URL với sub), chỉ backend biết hồ sơ là của ai.
	if in.SalaryBand != nil && rec.UserID == caller.Subject {
		service.Deny(r, "self_salary_change")
		service.WriteError(w, http.StatusForbidden, "forbidden")
		return
	}
	// 5. Giá trị hợp lệ.
	if (in.Title != nil && !validText(*in.Title)) || (in.SalaryBand != nil && !slices.Contains(salaryBands, *in.SalaryBand)) {
		service.WriteError(w, http.StatusBadRequest, "invalid_value")
		return
	}
	service.Allow(r, "hr_update") // quyết định phân quyền xong; lỗi lưu trữ sau đây vẫn ghi đúng "allow"
	// 6. Mật mã TRƯỚC khi ghi: giải mã trường cần cho response, mã hoá salary_band mới. Lỗi ở đây
	//    → 503, chưa có gì bị ghi (không bao giờ ghi plaintext để "chữa cháy").
	hr := caller.Has("hr")
	p, err := s.reveal(r, rec, hr && in.SalaryBand == nil)
	if err != nil {
		storageFail(w, r, err)
		return
	}
	newSalaryCT := ""
	if in.SalaryBand != nil {
		ctx, cancel := context.WithTimeout(r.Context(), s.timeout)
		service.KMSCalls(r, 1)
		cts, err := s.cipher.Encrypt(ctx, []transit.Field{{Context: fieldContext(rec.UserID, FieldSalaryBand), Value: *in.SalaryBand}})
		cancel()
		if err != nil {
			storageFail(w, r, err)
			return
		}
		newSalaryCT = cts[0]
		p.SalaryBand = *in.SalaryBand
	}
	// 7. Ghi: bản sao map có bản ghi mới → file nguyên tử → chỉ khi ghi xong mới thay map trong
	//    bộ nhớ. Ghi lỗi → 503 write_failed, dữ liệu cũ còn nguyên ở cả hai nơi.
	s.mu.Lock()
	cur, found := s.records[rec.UserID] // đọc lại dưới khoá: có thể vừa bị sửa
	if found {
		if in.Title != nil {
			cur.Title = *in.Title
		}
		if newSalaryCT != "" {
			cur.SalaryBand = newSalaryCT
		}
		cur.KeyVersion = minVersion(cur)
		snap := maps.Clone(s.records)
		snap[cur.UserID] = cur
		if err = writeFile(s.path, s.key, snap); err == nil {
			s.records = snap
		}
	}
	s.mu.Unlock()
	switch {
	case !found:
		service.Deny(r, "not_found")
		notFound(w)
		return
	case err != nil:
		storageFail(w, r, err)
		return
	}
	if v, ok := transit.Version(newSalaryCT); ok {
		service.KMSKeyVersion(r, v)
	}
	p.Title = cur.Title
	service.WriteJSON(w, http.StatusOK, view(r, caller, p))
}

// validText: 1–100 ký tự UTF-8, không ký tự điều khiển.
func validText(s string) bool {
	if !utf8.ValidString(s) || strings.TrimSpace(s) == "" || utf8.RuneCountInString(s) > 100 {
		return false
	}
	return !strings.ContainsFunc(s, unicode.IsControl)
}
