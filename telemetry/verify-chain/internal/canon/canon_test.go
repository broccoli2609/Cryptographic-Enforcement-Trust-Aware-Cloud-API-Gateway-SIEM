package canon

import "testing"

// Đáp án tính bằng telemetry/chain_check.py (bản cài Python độc lập) ngày 2026-11-28.
const kaSource = `{"b":2.0,"a":"x\"y\\z\n\t\r\b\f\u0001\u001f é/<>& ","c":[1,null,true,false,{"z":1,"y":"q"}],"é":1,"Z":-0.5e3,"event_hash":"ignored","n":12345678901234567890}`

var kaCanon = `{"Z":-0.5e3,"a":"x\"y\\z\n\t\r\b\f\u0001\u001f é/<>&` + " " + `","b":2.0,"c":[1,null,true,false,{"y":"q","z":1}],"n":12345678901234567890,"é":1}`

const kaHash = "f61da3ff3d7aa86eae11d7c141044d751eef4e6be03f14d2127bdad82db5716f"

func TestCanonMatchesPythonImplementation(t *testing.T) {
	ev, err := Parse([]byte(kaSource))
	if err != nil {
		t.Fatal(err)
	}
	delete(ev, "event_hash")
	got, err := Encode(ev)
	if err != nil {
		t.Fatal(err)
	}
	if got != kaCanon {
		t.Fatalf("JSON chính tắc khác bản Python:\n got  %q\n want %q", got, kaCanon)
	}
}

func TestEventHashKnownAnswer(t *testing.T) {
	ev, _ := Parse([]byte(kaSource))
	h, err := EventHash(ev) // EventHash tự bỏ event_hash
	if err != nil || h != kaHash {
		t.Fatalf("EventHash = %s, %v; muốn %s", h, err, kaHash)
	}
}

// Số giữ nguyên văn: 2.0 ≠ 2 → hash khác (băm lại qua float64 sẽ sai).
func TestNumbersAreVerbatim(t *testing.T) {
	a, _ := Parse([]byte(`{"x":2.0}`))
	b, _ := Parse([]byte(`{"x":2}`))
	ha, _ := EventHash(a)
	hb, _ := EventHash(b)
	if ha == hb {
		t.Fatal("2.0 và 2 cho cùng hash — số không được giữ nguyên văn")
	}
}

func TestParseRejectsTrailingAndNonObject(t *testing.T) {
	for _, s := range []string{`{"a":1}{"b":2}`, `[1,2]`, `null`, `{"a":`} {
		if _, err := Parse([]byte(s)); err == nil {
			t.Errorf("Parse(%q) phải lỗi", s)
		}
	}
	if _, err := Parse([]byte("{\"a\":1}\n")); err != nil {
		t.Errorf("xuống dòng cuối dòng phải được chấp nhận: %v", err)
	}
}
