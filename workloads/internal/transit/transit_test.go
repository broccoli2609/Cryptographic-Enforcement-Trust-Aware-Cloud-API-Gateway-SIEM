package transit

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testToken = "t09-test-token-not-a-secret"

// fakeServer trả lời như /v1/transit/<op>/pii-enc; handler tuỳ ca test.
func newClient(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	tf := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tf, []byte(testToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return &Client{Addr: srv.URL, Key: "pii-enc", TokenFile: tf, HTTP: NewHTTPClient(500 * time.Millisecond)}
}

type gotReq struct {
	Path, Token string
	Batch       []map[string]string
}

func decodeReq(t *testing.T, r *http.Request) gotReq {
	var body struct {
		Batch []map[string]string `json:"batch_input"`
	}
	raw, _ := io.ReadAll(r.Body)
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Errorf("body không phải JSON: %v", err)
	}
	return gotReq{Path: r.URL.Path, Token: r.Header.Get("X-Vault-Token"), Batch: body.Batch}
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func TestEncryptSendsBatchWithContextAndToken(t *testing.T) {
	var got gotReq
	c := newClient(t, func(w http.ResponseWriter, r *http.Request) {
		got = decodeReq(t, r)
		w.Write([]byte(`{"data":{"batch_results":[{"ciphertext":"vault:v1:AAAA"},{"ciphertext":"vault:v3:BBBB"}]}}`))
	})
	out, err := c.Encrypt(context.Background(), []Field{{"ctx|a|salary_band", "B2"}, {"ctx|a|display_name", "Alice"}})
	if err != nil || len(out) != 2 || out[1] != "vault:v3:BBBB" {
		t.Fatalf("Encrypt = %v, %v", out, err)
	}
	if got.Path != "/v1/transit/encrypt/pii-enc" || got.Token != testToken {
		t.Fatalf("path=%q token đúng=%v", got.Path, got.Token == testToken)
	}
	if got.Batch[0]["plaintext"] != b64("B2") || got.Batch[0]["context"] != b64("ctx|a|salary_band") {
		t.Fatalf("batch_input = %v", got.Batch)
	}
}

func TestDecryptReturnsPlaintextInOrder(t *testing.T) {
	c := newClient(t, func(w http.ResponseWriter, r *http.Request) {
		got := decodeReq(t, r)
		if got.Path != "/v1/transit/decrypt/pii-enc" || got.Batch[0]["ciphertext"] != "vault:v1:AAAA" {
			t.Errorf("req = %+v", got)
		}
		w.Write([]byte(`{"data":{"batch_results":[{"plaintext":"` + b64("Alice") + `"},{"plaintext":"` + b64("B2") + `"}]}}`))
	})
	out, err := c.Decrypt(context.Background(), []Field{{"c1", "vault:v1:AAAA"}, {"c2", "vault:v2:BBBB"}})
	if err != nil || out[0] != "Alice" || out[1] != "B2" {
		t.Fatalf("Decrypt = %v, %v", out, err)
	}
}

func TestErrorMapping(t *testing.T) {
	cases := []struct {
		name   string
		op     string
		status int
		body   string
		want   error
	}{
		{"403 → denied (ST3)", "decrypt", 403, `{"errors":["permission denied"]}`, ErrDenied},
		{"401 → denied", "encrypt", 401, ``, ErrDenied},
		{"400 decrypt → integrity", "decrypt", 400, `{"errors":["cipher: message authentication failed"]}`, ErrIntegrity},
		{"400 rewrap → integrity", "rewrap", 400, ``, ErrIntegrity},
		{"400 encrypt → bad_response", "encrypt", 400, ``, ErrBadResponse},
		{"503 sealed → unavailable", "decrypt", 503, `{"errors":["Vault is sealed"]}`, ErrUnavailable},
		{"500 → unavailable", "encrypt", 500, ``, ErrUnavailable},
		{"200 sai dạng", "decrypt", 200, `{"data":{}}`, ErrBadResponse},
		{"200 thiếu phần tử", "decrypt", 200, `{"data":{"batch_results":[]}}`, ErrBadResponse},
		{"200 lỗi từng phần tử (decrypt)", "decrypt", 200, `{"data":{"batch_results":[{"error":"cipher: message authentication failed"}]}}`, ErrIntegrity},
		{"200 ciphertext sai dạng (encrypt)", "encrypt", 200, `{"data":{"batch_results":[{"ciphertext":"B2"}]}}`, ErrBadResponse},
		{"200 plaintext không phải base64", "decrypt", 200, `{"data":{"batch_results":[{"plaintext":"%%%"}]}}`, ErrBadResponse},
		{"302 không theo redirect", "decrypt", 302, ``, ErrUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := newClient(t, func(w http.ResponseWriter, r *http.Request) {
				if tc.status == 302 {
					w.Header().Set("Location", "http://evil.example/steal")
				}
				w.WriteHeader(tc.status)
				w.Write([]byte(tc.body))
			})
			in := []Field{{"ctx", "vault:v1:AAAA"}}
			if tc.op == "encrypt" {
				in = []Field{{"ctx", "B2"}}
			}
			_, err := c.do(context.Background(), tc.op, in)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, muốn %v", err, tc.want)
			}
			if err != nil && strings.Contains(err.Error(), testToken) {
				t.Fatal("lỗi chứa token")
			}
		})
	}
}

func TestTimeoutIsUnavailable(t *testing.T) {
	c := newClient(t, func(w http.ResponseWriter, r *http.Request) { time.Sleep(time.Second) })
	if _, err := c.Decrypt(context.Background(), []Field{{"ctx", "vault:v1:AAAA"}}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("err = %v", err)
	}
}

func TestConnectionRefusedIsUnavailable(t *testing.T) {
	tf := filepath.Join(t.TempDir(), "token")
	os.WriteFile(tf, []byte(testToken), 0o600)
	c := &Client{Addr: "http://127.0.0.1:1", Key: "pii-enc", TokenFile: tf, HTTP: NewHTTPClient(200 * time.Millisecond)}
	if _, err := c.Encrypt(context.Background(), []Field{{"ctx", "B2"}}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("err = %v", err)
	}
}

func TestMissingTokenFile(t *testing.T) {
	called := false
	c := newClient(t, func(w http.ResponseWriter, r *http.Request) { called = true })
	c.TokenFile = filepath.Join(t.TempDir(), "nope")
	if _, err := c.Encrypt(context.Background(), []Field{{"ctx", "B2"}}); !errors.Is(err, ErrNoToken) || called {
		t.Fatalf("err = %v, gọi Vault = %v", err, called)
	}
}

// Dữ liệu trên đĩa không phải ciphertext Transit (ví dụ ai đó ghi plaintext) → không gửi đi.
func TestPlaintextInputIsNeverSentToDecrypt(t *testing.T) {
	called := false
	c := newClient(t, func(w http.ResponseWriter, r *http.Request) { called = true })
	for _, v := range []string{"B2", "vault:v0:AAAA", "vault:vx:AAAA", "vault:v1:", "vault:v1:AA AA"} {
		if _, err := c.Decrypt(context.Background(), []Field{{"ctx", v}}); !errors.Is(err, ErrIntegrity) {
			t.Fatalf("%q: err = %v", v, err)
		}
	}
	if called {
		t.Fatal("đã gửi giá trị sai dạng tới Vault")
	}
}

func TestContextRequired(t *testing.T) {
	c := newClient(t, func(w http.ResponseWriter, r *http.Request) {})
	if _, err := c.Encrypt(context.Background(), []Field{{"", "B2"}}); !errors.Is(err, ErrBadResponse) {
		t.Fatalf("err = %v", err)
	}
}

func TestVersion(t *testing.T) {
	for in, want := range map[string]int{"vault:v1:AAAA": 1, "vault:v12:QUJD+/==": 12, "vault:v0:AAAA": 0, "B2": 0, "vault:v1:AAAA\n": 0} {
		if got, _ := Version(in); got != want {
			t.Errorf("Version(%q) = %d, muốn %d", in, got, want)
		}
	}
}
