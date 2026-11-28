#!/usr/bin/env python3
"""Nối file nhãn của generator (tests/scenarios/generate.sh) với sự kiện SIEM — tuần 10 T6, DS3.
Chỉ thư viện chuẩn. Nhãn KHÔNG được ghi ngược vào SIEM (làm hỏng hash chain): kết quả là một bản
dataset riêng, mỗi sự kiện thêm attack_id, attack_label (2 trường core mục 13.1) và label_via.

Gắn nhãn theo thứ tự ưu tiên:
  1. request_id      — sự kiện Envoy, auth-svc, backend của đúng request generator đã gửi
                       (request_id = x-request-id do Envoy sinh; S8 do generator tự đặt).
  2. opa_decision_id — sự kiện OPA: nối qua sự kiện auth-svc có cùng opa_decision_id.
  3. cửa sổ + nguồn  — cửa sổ có "sources" (S6: keycloak admin event, S9: vault audit): sự kiện của
                       nguồn đó trong [start, end].
  4. còn lại trong lượt → attack_id null, attack_label "background" (digester, vector, đăng nhập lấy
     token ở đầu lượt, audit của digester…).

  python3 tests/scenarios/label_join.py --labels dataset/labels-RUN.jsonl --events ev.ndjson \
      [--out dataset/labeled-RUN.ndjson]
In độ phủ (bao nhiêu request có nhãn tìm thấy sự kiện trong SIEM) theo từng kịch bản.
Mã thoát: 0 nếu mọi request có request_id đều tìm thấy ≥ 1 sự kiện; 1 nếu thiếu; 2 dùng sai.
"""
import argparse
import datetime as dt
import json
import sys


def t(s):
    s = s.rstrip("Z")
    if "." in s:
        a, b = s.split(".")
        s = a + "." + b[:6]
    return dt.datetime.fromisoformat(s)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--labels", required=True)
    ap.add_argument("--events", required=True)
    ap.add_argument("--out")
    a = ap.parse_args()

    reqs, wins = [], []
    for line in open(a.labels, encoding="utf-8"):
        if line.strip():
            d = json.loads(line)
            (reqs if d["kind"] == "request" else wins).append(d)
    by_rid = {r["request_id"]: r for r in reqs if r.get("request_id")}
    run = next((w for w in wins if w["attack_id"] == "ALL"), None)
    if run is None:
        sys.exit("file nhãn thiếu cửa sổ ALL (generator chưa chạy xong?)")
    lo, hi = t(run["start"]), t(run["end"]) + dt.timedelta(seconds=30)
    src_wins = [(t(w["start"]), t(w["end"]) + dt.timedelta(seconds=5), set(w["sources"]), w)
                for w in wins if w.get("sources")]

    raw = [l for l in open(a.events, encoding="utf-8") if l.strip()]
    events = [json.loads(l) for l in raw]
    by_dec = {}
    for e in events:
        r = by_rid.get(e.get("request_id"))
        if r and e.get("opa_decision_id"):
            by_dec[e["opa_decision_id"]] = r

    out, found, via_count = [], {}, {}
    for e in events:
        et = t(e["event_time"]) if e.get("event_time") else None
        if et is None or not (lo <= et <= hi):
            continue
        lab, via = None, None
        r = by_rid.get(e.get("request_id"))
        if r:
            lab, via = r, "request_id"
            found.setdefault(r["request_id"], set()).add(e["source"])
        elif e.get("opa_decision_id") in by_dec:
            lab, via = by_dec[e["opa_decision_id"]], "opa_decision_id"
        else:
            for s, en, srcs, w in src_wins:
                if e.get("source") in srcs and s <= et <= en:
                    lab, via = w, "window"
                    break
        e = dict(e)
        if lab:
            e["attack_id"], e["attack_label"], e["label_via"] = lab["attack_id"], lab["attack_label"], via
        else:
            e["attack_id"], e["attack_label"], e["label_via"] = None, "background", "none"
        key = (e["attack_id"] or "-", e["label_via"])
        via_count[key] = via_count.get(key, 0) + 1
        out.append(e)

    print("Nối nhãn run %s: %d request có nhãn, %d cửa sổ; %d sự kiện SIEM trong lượt" % (run["run_id"], len(reqs), len(wins), len(out)))
    print("  %-5s %8s %10s %12s   %s" % ("ID", "request", "có rid", "thấy ở SIEM", "nguồn sự kiện của request"))
    missing = 0
    ids = sorted({r["attack_id"] for r in reqs}, key=lambda x: int(x[1:]))
    for aid in ids:
        rs = [r for r in reqs if r["attack_id"] == aid]
        rid = [r for r in rs if r.get("request_id")]
        hit = [r for r in rid if r["request_id"] in found]
        missing += len(rid) - len(hit)
        srcs = sorted(set().union(*[found[r["request_id"]] for r in hit])) if hit else []
        print("  %-5s %8d %10d %12d   %s" % (aid, len(rs), len(rid), len(hit), ",".join(srcs)))
    print("  sự kiện theo (kịch bản, cách gắn):")
    for (aid, via), n in sorted(via_count.items(), key=lambda kv: (kv[0][0] == "-", kv[0])):
        print("    %-5s %-16s %6d" % (aid, via, n))
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            for e in out:
                f.write(json.dumps(e, ensure_ascii=False, sort_keys=True) + "\n")
        print("  đã ghi %d sự kiện có nhãn → %s" % (len(out), a.out))
    print("Kết quả nối nhãn: %s" % ("ĐỦ — mọi request có request_id đều thấy trong SIEM" if not missing else "THIẾU %d request" % missing))
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
