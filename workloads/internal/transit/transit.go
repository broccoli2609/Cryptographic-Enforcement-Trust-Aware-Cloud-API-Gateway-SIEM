// Package transit mã hoá, giải mã và rewrap các trường nhạy cảm của profile-api bằng Vault Transit
// (tuần 10 — Secure Storage, SR-13, CR-08, M9) qua net/http, không thư viện Vault (quyết định
// 2026-11-13).
//
// Khoá pii-enc là AES-256-GCM96 DẪN XUẤT (derived): mỗi lời gọi kèm một context, Vault dẫn ra khoá
// con riêng cho context đó. profile-api dùng context = "topic09/profile/v1|<user_id>|<trường>", nên
// ciphertext gắn chặt vào đúng ô dữ liệu: chép ciphertext lương của người này sang bản ghi khác (hay
// sang trường khác) thì Vault báo "message authentication failed" → ErrIntegrity.
//
// Khoá không bao giờ rời Vault; app chỉ thấy ciphertext "vault:vN:<base64>" (N = version khoá, để
// rewrap sau khi xoay khoá). Token đọc từ file Docker secret MỖI lần gọi (đổi token không cần khởi
// động lại) và không bao giờ vào log. Mọi lỗi trả về là một trong các mã cố định dưới đây — chúng
// trở thành trường storage_error của log, không kèm thông báo lỗi gốc của Vault.
package transit

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Mã lỗi — giá trị chuỗi trùng enum storage_error trong telemetry/schema.json.
var (
	ErrUnavailable = errors.New("vault_unavailable")   // không kết nối được / timeout / 5xx / sealed
	ErrDenied      = errors.New("vault_denied")        // 401/403: token sai, hết hạn, thiếu quyền (ST3)
	ErrNoToken     = errors.New("vault_token_missing") // không đọc được file token
	ErrBadResponse = errors.New("vault_bad_response")  // phản hồi sai dạng, hoặc encrypt bị từ chối 400
	ErrIntegrity   = errors.New("integrity_failed")    // decrypt/rewrap bị từ chối: ciphertext/context sai
)

// MaxBatch: số trường tối đa trong một lời gọi (profile-api có 4 hồ sơ × 2 trường).
const MaxBatch = 256

var ctRe = regexp.MustCompile(`^vault:v([1-9][0-9]{0,8}):[A-Za-z0-9+/]+={0,2}$`)

// Version trả version khoá trong tiền tố "vault:vN:" của ciphertext; ok = false nếu sai dạng.
func Version(ciphertext string) (int, bool) {
	m := ctRe.FindStringSubmatch(ciphertext)
	if m == nil {
		return 0, false
	}
	v, err := strconv.Atoi(m[1])
	return v, err == nil
}

// IsCiphertext: chuỗi có đúng dạng ciphertext Transit không (dùng khi nạp file — plaintext trên
// đĩa là lỗi, không bao giờ được chấp nhận).
func IsCiphertext(s string) bool { _, ok := Version(s); return ok }

// Field là một ô dữ liệu gửi cho Vault.
type Field struct {
	Context string // context dẫn xuất khoá, ví dụ "topic09/profile/v1|<user_id>|salary_band"
	Value   string // plaintext (Encrypt) hoặc ciphertext (Decrypt, Rewrap)
}

// Client gọi /v1/transit/{encrypt,decrypt,rewrap}/<Key>.
type Client struct {
	Addr      string // http://vault:8200 — ghi cứng trong compose, không lấy từ dữ liệu
	Key       string // pii-enc
	TokenFile string // /run/secrets/vault_token_profile (hoặc vault_token_rewrap cho -rewrap)
	HTTP      *http.Client
}

// NewHTTPClient — http.Client cho Vault: timeout ngắn, không proxy, không theo redirect (một
// redirect có thể dẫn token sang máy khác).
func NewHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:   timeout,
		Transport: &http.Transport{Proxy: nil, MaxIdleConns: 4, IdleConnTimeout: 30 * time.Second},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// Encrypt mã hoá từng Field.Value (plaintext) với context của nó; trả ciphertext theo đúng thứ tự.
func (c *Client) Encrypt(ctx context.Context, in []Field) ([]string, error) {
	return c.do(ctx, "encrypt", in)
}

// Decrypt giải mã từng Field.Value (ciphertext) với context của nó; trả plaintext theo đúng thứ tự.
func (c *Client) Decrypt(ctx context.Context, in []Field) ([]string, error) {
	return c.do(ctx, "decrypt", in)
}

// Rewrap nhờ Vault giải mã rồi mã hoá lại bằng version khoá MỚI NHẤT, ngay trong Vault — plaintext
// không ra khỏi Vault. Trả ciphertext mới theo đúng thứ tự.
func (c *Client) Rewrap(ctx context.Context, in []Field) ([]string, error) {
	return c.do(ctx, "rewrap", in)
}

type batchItem struct {
	Plaintext  string `json:"plaintext,omitempty"`
	Ciphertext string `json:"ciphertext,omitempty"`
	Context    string `json:"context"`
}

func (c *Client) do(ctx context.Context, op string, in []Field) ([]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	if len(in) > MaxBatch {
		return nil, ErrBadResponse
	}
	items := make([]batchItem, len(in))
	for i, f := range in {
		if f.Context == "" {
			return nil, ErrBadResponse // khoá derived bắt buộc có context
		}
		items[i].Context = base64.StdEncoding.EncodeToString([]byte(f.Context))
		if op == "encrypt" {
			items[i].Plaintext = base64.StdEncoding.EncodeToString([]byte(f.Value))
			continue
		}
		if !IsCiphertext(f.Value) {
			return nil, ErrIntegrity // dữ liệu trên đĩa không phải ciphertext Transit → không gửi đi
		}
		items[i].Ciphertext = f.Value
	}
	tok, err := os.ReadFile(c.TokenFile)
	if err != nil || len(bytes.TrimSpace(tok)) == 0 {
		return nil, ErrNoToken
	}
	body, _ := json.Marshal(map[string]any{"batch_input": items})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimRight(c.Addr, "/")+"/v1/transit/"+op+"/"+c.Key, bytes.NewReader(body))
	if err != nil {
		return nil, ErrUnavailable
	}
	req.Header.Set("X-Vault-Token", string(bytes.TrimSpace(tok)))
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, ErrUnavailable // timeout, từ chối kết nối, Vault bị pause…
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return nil, ErrDenied
	case resp.StatusCode == http.StatusBadRequest && op != "encrypt":
		return nil, ErrIntegrity // GCM tag sai / context sai / ciphertext hỏng
	case resp.StatusCode == http.StatusBadRequest:
		return nil, ErrBadResponse
	case resp.StatusCode != http.StatusOK:
		return nil, ErrUnavailable // 5xx, 503 sealed, 429
	}
	var out struct {
		Data struct {
			Results []struct {
				Plaintext  string `json:"plaintext"`
				Ciphertext string `json:"ciphertext"`
				Error      string `json:"error"`
			} `json:"batch_results"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || len(out.Data.Results) != len(in) {
		return nil, ErrBadResponse
	}
	res := make([]string, len(in))
	for i, r := range out.Data.Results {
		if r.Error != "" { // lỗi từng phần tử (Vault vẫn trả 200 khi chỉ một phần lỗi)
			if op == "encrypt" {
				return nil, ErrBadResponse
			}
			return nil, ErrIntegrity
		}
		if op == "decrypt" {
			b, err := base64.StdEncoding.DecodeString(r.Plaintext)
			if err != nil || !utf8.Valid(b) {
				return nil, ErrBadResponse
			}
			res[i] = string(b)
			continue
		}
		if !IsCiphertext(r.Ciphertext) {
			return nil, ErrBadResponse
		}
		res[i] = r.Ciphertext
	}
	return res, nil
}
