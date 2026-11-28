#!/usr/bin/env bash
# Tuần 10 T6 — chạy generator S0–S11 rồi kiểm nhãn nối được với SIEM và dataset sạch (DS3).
#   ./scripts/scenario-test.sh           đủ (gồm token hết hạn thật, ~7 phút)
#   ./scripts/scenario-test.sh --quick   bỏ ca hết hạn thật (~2 phút)
# Kết quả: dataset/labels-<run>.jsonl (nhãn) + dataset/labeled-<run>.ndjson (sự kiện SIEM có nhãn).
# Mã thoát = lệch kỳ vọng của generator + thiếu khi nối + scanner có phát hiện.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
RC=0
./tests/scenarios/generate.sh "$@" | tee "$TMP/gen.txt"
RC=$((RC + PIPESTATUS[0]))
LABELS=$(grep -o 'dataset/labels-[0-9A-Za-z-]*\.jsonl' "$TMP/gen.txt" | tail -1)
[ -n "$LABELS" ] && [ -s "$LABELS" ] || { echo "không thấy file nhãn"; exit 1; }
RUN=${LABELS#dataset/labels-}; RUN=${RUN%.jsonl}
read -r START END < <(python3 -c 'import json,sys; w=[json.loads(l) for l in open(sys.argv[1]) if "\"ALL\"" in l][-1]; print(w["start"], w["end"])' "$LABELS")
echo
echo "== Chờ Vector đẩy hết sự kiện rồi xuất SIEM trong cửa sổ $START … $END"
sleep 12
python3 telemetry/siem_export.py --index topic09-events --sort chain_seq --tiebreak event_hash \
  --query "{\"range\":{\"event_time\":{\"gte\":\"$START\",\"lte\":\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\"}}}" > "$TMP/ev.ndjson" 2>/dev/null
python3 tests/scenarios/label_join.py --labels "$LABELS" --events "$TMP/ev.ndjson" --out "dataset/labeled-$RUN.ndjson" || RC=$((RC + 1))
chmod 644 "dataset/labeled-$RUN.ndjson" 2>/dev/null
echo
echo "== Scanner trên dataset/ (SR-10: nhãn và sự kiện có nhãn không được có token, khoá, định danh thô)"
SECRET_ARGS=()
for s in secrets/siem/hmac.key secrets/vault/*.token; do [ -s "$s" ] && SECRET_ARGS+=(--secret-file "$s"); done
for f in "$LABELS" "dataset/labeled-$RUN.ndjson"; do
  python3 telemetry/secret_scan.py --env .env --realm idp/realm-topic09.json "${SECRET_ARGS[@]}" --label "$f" < "$f" > "$TMP/scan.txt"
  rc=$?
  echo "  ${f#dataset/}: $(tail -1 "$TMP/scan.txt")"
  [ $rc = 0 ] || { RC=$((RC + 1)); sed 's/^/    /' "$TMP/scan.txt"; }
done
echo
echo "Kết quả scenario-test: $([ $RC = 0 ] && echo ĐẠT || echo "$RC lỗi")"
exit $RC
