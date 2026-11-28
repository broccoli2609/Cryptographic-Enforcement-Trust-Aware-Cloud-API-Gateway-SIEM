// Package canon dựng JSON CHÍNH TẮC của một sự kiện SIEM — đúng từng byte như hàm encode_json của
// VRL (Vector, bước chain_hash) và như telemetry/chain_check.py, để băm lại event_hash:
//
//   - khoá object sắp xếp theo BYTE (UTF-8), không khoảng trắng;
//   - số giữ NGUYÊN VĂN như trong _source của OpenSearch (2.0 không thành 2, -0.5e3 giữ nguyên) —
//     vì vậy đọc JSON bằng json.Decoder.UseNumber, không bao giờ qua float64;
//   - chuỗi thoát như serde_json: chỉ " \ và ký tự điều khiển < 0x20 (\b \f \n \r \t, còn lại
//     \u00xx chữ thường); ký tự ngoài ASCII (é, U+2028…) để nguyên. Không dùng json.Marshal vì nó
//     thoát thêm < > & và U+2028/U+2029 → băm ra khác.
package canon

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
)

// Parse đọc đúng MỘT object JSON (một dòng NDJSON), giữ số nguyên văn.
func Parse(b []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, errors.New("không phải object JSON")
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, errors.New("thừa dữ liệu sau object JSON")
	}
	return m, nil
}

// Encode trả JSON chính tắc của v (giá trị do Parse tạo ra: nil, bool, json.Number, string,
// []any, map[string]any).
func Encode(v any) (string, error) {
	var b strings.Builder
	if err := write(&b, v); err != nil {
		return "", err
	}
	return b.String(), nil
}

func write(b *strings.Builder, v any) error {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if x {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case json.Number:
		b.WriteString(string(x)) // nguyên văn
	case string:
		Quote(b, x)
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := write(b, e); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys) // so sánh chuỗi của Go = so sánh từng byte UTF-8
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			Quote(b, k)
			b.WriteByte(':')
			if err := write(b, x[k]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		return fmt.Errorf("canon: kiểu không hỗ trợ %T", v)
	}
	return nil
}

// Quote ghi chuỗi JSON theo luật thoát của serde_json / json.dumps(ensure_ascii=False).
func Quote(b *strings.Builder, s string) {
	const hexd = "0123456789abcdef"
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"':
			b.WriteString(`\"`)
		case c == '\\':
			b.WriteString(`\\`)
		case c == '\n':
			b.WriteString(`\n`)
		case c == '\r':
			b.WriteString(`\r`)
		case c == '\t':
			b.WriteString(`\t`)
		case c == '\b':
			b.WriteString(`\b`)
		case c == '\f':
			b.WriteString(`\f`)
		case c < 0x20:
			b.WriteString(`\u00`)
			b.WriteByte(hexd[c>>4])
			b.WriteByte(hexd[c&0xf])
		default:
			b.WriteByte(c) // byte UTF-8 nguyên văn
		}
	}
	b.WriteByte('"')
}

// EventHash = hex(SHA-256(JSON chính tắc của sự kiện, BỎ trường event_hash)).
func EventHash(ev map[string]any) (string, error) {
	e := make(map[string]any, len(ev))
	for k, v := range ev {
		if k != "event_hash" {
			e[k] = v
		}
	}
	s, err := Encode(e)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:]), nil
}
