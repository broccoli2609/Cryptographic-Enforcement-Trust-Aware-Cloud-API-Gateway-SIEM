package verify

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"topic09-lab/telemetry/verify-chain/internal/canon"
)

// clone sao sâu một tài liệu (qua JSON chính tắc → Parse, giữ số nguyên văn).
func clone(d Doc) Doc {
	s, _ := canon.Encode(d)
	c, _ := canon.Parse([]byte(s))
	return c
}

func cloneAll(ds []Doc) []Doc {
	out := make([]Doc, len(ds))
	for i, d := range ds {
		out[i] = clone(d)
	}
	return out
}

func sameEvent(e Doc, epoch string, seq int64) bool {
	s, ok := num(e, "chain_seq")
	return ok && s == seq && str(e, "chain_epoch") == epoch
}

func flipDecision(e Doc) {
	if str(e, "decision") != "allow" {
		e["decision"] = "allow"
	} else {
		e["decision"] = "deny"
	}
}

// Selftest sửa thử trên BẢN SAO (trong bộ nhớ), mỗi kiểu một lần, và khẳng định lần nào cũng bị
// phát hiện — cùng 6 kiểu với chain_check.py selftest. In [PASS]/[FAIL] từng kiểu; trả số kiểu
// KHÔNG bị phát hiện.
func Selftest(w io.Writer, events, digests []Doc, pinned map[string]bool, chain []ChainRec) int {
	var covered []Doc
	for _, e := range events {
		if _, ok := e["event_hash"]; !ok {
			continue
		}
		seq, _ := num(e, "chain_seq")
		for _, d := range digests {
			f, _ := num(d, "first_seq")
			l, _ := num(d, "last_seq")
			if f <= seq && seq <= l && str(d, "chain_epoch") == str(e, "chain_epoch") {
				covered = append(covered, e)
				break
			}
		}
	}
	if len(covered) < 3 || len(digests) == 0 {
		fmt.Fprintln(w, "  selftest: cần ≥ 3 sự kiện đã được digest phủ")
		return 1
	}
	tgt := covered[len(covered)/2]
	ep := str(tgt, "chain_epoch")
	tseq, _ := num(tgt, "chain_seq")
	sub := func(ev, dg []Doc, ch []ChainRec) []string {
		return Check(ev, dg, pinned, ch, Options{OnlyEpoch: ep}).Errs
	}

	type tcase struct {
		name string
		errs []string
	}
	var cases []tcase

	ev1 := cloneAll(events)
	for _, e := range ev1 {
		if sameEvent(e, ep, tseq) {
			flipDecision(e)
		}
	}
	cases = append(cases, tcase{"sửa một trường của sự kiện (giữ event_hash cũ)", sub(ev1, digests, nil)})

	ev2 := cloneAll(events)
	for _, e := range ev2 {
		if sameEvent(e, ep, tseq) {
			flipDecision(e)
			h, _ := canon.EventHash(e)
			e["event_hash"] = h
		}
	}
	cases = append(cases, tcase{"sửa sự kiện VÀ tính lại event_hash", sub(ev2, digests, nil)})

	var ev3 []Doc
	for _, e := range events {
		if !sameEvent(e, ep, tseq) {
			ev3 = append(ev3, e)
		}
	}
	cases = append(cases, tcase{"xoá một sự kiện", sub(ev3, digests, nil)})
	if len(chain) > 0 {
		cases = append(cases, tcase{"xoá một sự kiện (đối chiếu file chuỗi của Vector)", sub(ev3, digests, chain)})
	} else {
		cases = append(cases, tcase{"xoá một sự kiện (đối chiếu file chuỗi của Vector)", []string{"bỏ qua"}})
	}

	d4 := cloneAll(digests)
	d4[len(d4)-1]["head"] = strings.Repeat("0", 64)
	cases = append(cases, tcase{"sửa head của digest", sub(events, d4, nil)})

	if len(digests) >= 2 {
		d5 := cloneAll(digests)
		// xoá digest có digest_seq nhỏ nhất (chain_check.py xoá phần tử đầu của danh sách đã sắp)
		minI := 0
		for i, d := range d5 {
			a, _ := num(d, "digest_seq")
			b, _ := num(d5[minI], "digest_seq")
			if a < b {
				minI = i
			}
		}
		d5 = append(d5[:minI], d5[minI+1:]...)
		cases = append(cases, tcase{"xoá một digest", Check(events, d5, pinned, nil, Options{}).Errs})
	}

	missed := 0
	for _, c := range cases {
		if len(c.errs) > 0 {
			first := []rune(c.errs[0])
			if len(first) > 90 {
				first = first[:90]
			}
			fmt.Fprintf(w, "  [PASS] %s → phát hiện: %s\n", c.name, string(first))
		} else {
			missed++
			fmt.Fprintf(w, "  [FAIL] %s → KHÔNG phát hiện\n", c.name)
		}
	}
	return missed
}

// ParseChain đọc file <epoch>.jsonl của Vector.
func ParseChain(lines []string) ([]ChainRec, error) {
	var out []ChainRec
	for i, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		var r struct {
			Epoch string      `json:"chain_epoch"`
			Seq   json.Number `json:"chain_seq"`
			Hash  string      `json:"event_hash"`
		}
		if err := json.Unmarshal([]byte(l), &r); err != nil {
			return nil, fmt.Errorf("file chuỗi dòng %d: %w", i+1, err)
		}
		s, err := r.Seq.Int64()
		if err != nil {
			return nil, fmt.Errorf("file chuỗi dòng %d: chain_seq sai", i+1)
		}
		out = append(out, ChainRec{Epoch: r.Epoch, Seq: s, Hash: r.Hash})
	}
	return out, nil
}
