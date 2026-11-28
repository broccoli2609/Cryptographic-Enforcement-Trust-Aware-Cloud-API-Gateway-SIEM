#!/usr/bin/env bash
# Tuần 10 T5 — người kiểm độc lập xác minh hash chain + digest của SIEM bằng verify-chain (Go).
# Lấy: sự kiện của epoch (OpenSearch topic09-events), mọi digest (topic09-digests), file chuỗi của
# Vector (volume siem-chain, chỉ phần đã được digest phủ), public key vault-init đã công bố (volume
# kms-public). Không dùng Vault, không dùng token: chữ ký Ed25519 kiểm bằng khoá công khai.
#
#   ./scripts/verify-chain.sh                 epoch hiện tại của Vector: check + selftest
#   ./scripts/verify-chain.sh EPOCH           một epoch cụ thể
#   ./scripts/verify-chain.sh --keep DIR      giữ lại dữ liệu đã export trong DIR (để chạy tay)
#
# Mã thoát = số lỗi của check (0 = ĐẠT) + số kiểu sửa/xoá selftest KHÔNG phát hiện.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2
KEEP=""
EPOCH=""
while [ $# -gt 0 ]; do
  case "$1" in
    --keep) KEEP=$2; shift 2 ;;
    *) EPOCH=$1; shift ;;
  esac
done
if [ -n "$KEEP" ]; then mkdir -p "$KEEP"; D=$KEEP; else D=$(mktemp -d); trap 'rm -rf "$D"' EXIT; fi

# 1. build verify-chain (chỉ thư viện chuẩn, không cần mạng)
(cd telemetry/verify-chain && go build -trimpath -o "$D/verify-chain" ./cmd/verify-chain) || { echo "build verify-chain lỗi" >&2; exit 2; }

# 2. dữ liệu
[ -n "$EPOCH" ] || EPOCH=$(docker compose exec -T vector ls /var/lib/vector-chain | grep -E '^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}\.jsonl$' | sort | tail -1 | sed 's/\.jsonl$//')
[ -n "$EPOCH" ] || { echo "không tìm thấy epoch nào trong volume siem-chain" >&2; exit 2; }
python3 telemetry/siem_export.py --index topic09-events --sort chain_seq --query "{\"term\":{\"chain_epoch\":\"$EPOCH\"}}" > "$D/ev.ndjson" || exit 2
python3 telemetry/siem_export.py --index topic09-digests --sort digest_seq > "$D/dg.ndjson" || exit 2
docker run --rm --network none -v topic09-lab_kms-public:/k:ro busybox:1.37 cat /k/siem-digest.json > "$D/pub.json" || exit 2
docker run --rm --network none -v topic09-lab_kms-public:/k:ro busybox:1.37 cat /k/siem-digest.history.jsonl > "$D/pubhist.jsonl" 2>/dev/null
last=$(python3 -c 'import json,sys; L=[json.loads(l) for l in open(sys.argv[1]) if l.strip()]; print(max((d["last_seq"] for d in L if d["chain_epoch"]==sys.argv[2]), default=0))' "$D/dg.ndjson" "$EPOCH")
docker compose exec -T vector cat "/var/lib/vector-chain/$EPOCH.jsonl" |
  python3 -c 'import json,sys; n=int(sys.argv[1]); [sys.stdout.write(l) for l in sys.stdin if l.strip() and json.loads(l)["chain_seq"]<=n]' "$last" > "$D/chain.jsonl"
echo "verify-chain — epoch $EPOCH: $(wc -l < "$D/ev.ndjson") sự kiện, $(wc -l < "$D/dg.ndjson") digest, file chuỗi tới seq $last"
echo "  khoá ghim: $(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))["data"]["keys"]))' "$D/pub.json") version hiện tại + $(grep -c . "$D/pubhist.jsonl" 2>/dev/null || echo 0) khoá trong lịch sử công bố"

# 3. kiểm
ARGS=(--events "$D/ev.ndjson" --digests "$D/dg.ndjson" --pubkey "$D/pub.json" --pubkey-history "$D/pubhist.jsonl" --chain-file "$D/chain.jsonl")
echo "== check"
"$D/verify-chain" check "${ARGS[@]}" --epoch "$EPOCH"
rc=$?
echo "== selftest (sửa/xoá thử trên bản sao trong bộ nhớ)"
"$D/verify-chain" selftest "${ARGS[@]}"
st=$?
exit $((rc + st))
