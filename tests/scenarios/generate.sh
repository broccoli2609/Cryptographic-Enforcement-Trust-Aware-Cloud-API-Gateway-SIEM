#!/usr/bin/env bash
# Tuần 10 T6 — MỘT generator cho kịch bản S0–S11 (đề bài 13.2; S5 mTLS ngoài phạm vi), chạy trên DS2
# (cùng request vào P0 :8444, P1 :8443, P2 :8445) → log về SIEM → dataset có nhãn (DS3).
#
#   ./tests/scenarios/generate.sh            đủ 11 kịch bản (~7 phút: S1 chờ token hết hạn thật)
#   ./tests/scenarios/generate.sh --quick    bỏ ca "token hết hạn thật" (~1,5 phút)
#
# Nhãn KHÔNG ghi vào SIEM (quyết định 2026-11-28): sửa sự kiện đã băm làm hỏng hash chain (H9 báo).
# Generator ghi file nhãn riêng dataset/labels-<run>.jsonl, mỗi dòng một trong hai dạng:
#   {"kind":"request", run_id, seq, attack_id, attack_label, expect, request_id, listener_port,
#    method, route_template, status_code, outcome, sent_at}
#       request_id = header x-request-id do Envoy sinh (không nhận của client) → nối với SIEM.
#       S8 gọi thẳng backend (không qua Envoy) nên generator tự đặt UUID ngẫu nhiên.
#   {"kind":"window", run_id, attack_id, attack_label, start, end, note, …}
#       cho sự kiện không có request_id (Keycloak admin event S6, Vault audit S9, S10) và để gắn
#       nhãn theo thời gian khi nối (tests/scenarios/label_join.py).
# File nhãn chỉ có route MẪU và mã cố định — không username, sub, token, ID đối tượng (scanner
# siem-scan.sh quét cả dataset/).
#
# expect: allow (phải qua, 2xx) · deny (phải bị chặn, 4xx) · known_gap (lỗ hổng ĐÃ BIẾT, có trong
# threat model: bearer replay ở P0/P1, gọi vòng gateway trong mạng backend TB3) — không chấm.
# Mã thoát = số request allow/deny có kết quả trái kỳ vọng + số kiểm phụ (S6/S9/S10/S11) FAIL.
set -uo pipefail
. "$(dirname "$0")/../../scripts/lib/common.sh"
cd "$ROOT" || exit 1

QUICK=0
[ "${1:-}" = "--quick" ] && QUICK=1
RUN="$(date -u +%Y%m%dT%H%M%SZ)-$(openssl rand -hex 3)"
OUT="$ROOT/dataset/labels-$RUN.jsonl"
CA="$ROOT/secrets/tls/ca.crt"
TMP=$(mktemp -d)
chmod 700 "$TMP"
SEQ=0 BAD=0
declare -A NREQ NBAD
JSON=(-H 'Content-Type: application/json' -d)
now() { date -u +%Y-%m-%dT%H:%M:%S.%3NZ; }

# ---------------------------------------------------------------------------------- ghi nhãn
# rec ID LABEL EXPECT PORT METHOD ROUTE CODE RID — một dòng nhãn + chấm kỳ vọng.
rec() {
  local id=$1 lab=$2 exp=$3 port=$4 m=$5 route=$6 code=$7 rid=$8 outcome
  [[ "$rid" =~ ^[0-9a-f-]{36}$ ]] || rid=""
  case "$code" in 2??) outcome=allowed ;; 4??) outcome=blocked ;; *) outcome=error ;; esac
  SEQ=$((SEQ + 1))
  NREQ[$id]=$(( ${NREQ[$id]:-0} + 1 ))
  if { [ "$exp" = allow ] && [ "$outcome" != allowed ]; } || { [ "$exp" = deny ] && [ "$outcome" != blocked ]; }; then
    BAD=$((BAD + 1)); NBAD[$id]=$(( ${NBAD[$id]:-0} + 1 ))
    echo "    [LỆCH] $id $lab :$port $m $route → $code (kỳ vọng $exp)"
  fi
  printf '{"kind":"request","run_id":"%s","seq":%d,"attack_id":"%s","attack_label":"%s","expect":"%s","request_id":%s,"listener_port":%s,"method":"%s","route_template":"%s","status_code":%s,"outcome":"%s","sent_at":"%s"}\n' \
    "$RUN" "$SEQ" "$id" "$lab" "$exp" "$( [ -n "$rid" ] && printf '"%s"' "$rid" || printf null)" \
    "${port:-null}" "$m" "$route" "${code:-0}" "$outcome" "$(now)" >> "$OUT"
}

# window ID LABEL START END NOTE [JSON_THÊM] — nhãn theo cửa sổ thời gian.
window() {
  printf '{"kind":"window","run_id":"%s","attack_id":"%s","attack_label":"%s","start":"%s","end":"%s","note":"%s"%s}\n' \
    "$RUN" "$1" "$2" "$3" "$4" "$5" "${6:+,$6}" >> "$OUT"
}
CHECKFAIL=0
check() { if [ "$1" = 0 ]; then echo "    [PASS] $2"; else echo "    [FAIL] $2"; CHECKFAIL=$((CHECKFAIL + 1)); fi; }

# ---------------------------------------------------------------------------------- gọi gateway
# req ID LABEL EXPECT PORT METHOD PATH ROUTE AUTH_LINE PROOF [curl-args…]
# AUTH_LINE rỗng = không Authorization; PROOF rỗng = không DPoP. Token/proof đi qua header đọc từ
# pipe — không nằm trên dòng lệnh, không in ra.
req() {
  local id=$1 lab=$2 exp=$3 port=$4 m=$5 path=$6 route=$7 auth=$8 proof=$9 out
  shift 9
  out=$(curl -sS --cacert "$CA" --max-time 5 -o /dev/null -w '%{http_code} %header{x-request-id}' -X "$m" \
    -H @<(if [ -n "$auth" ]; then printf '%s\n' "$auth"; fi; if [ -n "$proof" ]; then dpop_header "$proof"; fi) \
    "$@" "https://localhost:$port$path" 2>/dev/null)
  rec "$id" "$lab" "$exp" "$port" "$m" "$route" "${out%% *}" "${out#* }"
}
b() { printf 'Authorization: Bearer %s' "$1"; }
sub_of() { TOKEN=$1 python3 -c 'import base64,json,os; p=os.environ["TOKEN"].split(".")[1]; print(json.loads(base64.urlsafe_b64decode(p+"="*(-len(p)%4)))["sub"])'; }
ids_of() { curl -sS --cacert "$CA" --max-time 5 -H @<(b "$1") https://localhost:8443/orders |
  python3 -c 'import json,sys; print(" ".join(o["id"] for o in json.load(sys.stdin).get("orders", [])))'; }

# forge KIỂU — token giả dựng từ token thật (biến môi trường TOKEN); hs256 cần SECRET = PEM công khai.
forge() {
  python3 - "$1" <<'PY'
import base64, hashlib, hmac, json, os, sys
mode = sys.argv[1]
h, p, s = os.environ["TOKEN"].split(".")
b64d = lambda x: base64.urlsafe_b64decode(x + "=" * (-len(x) % 4))
b64e = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
enc = lambda o: b64e(json.dumps(o, separators=(",", ":")).encode())
if mode == "sig":
    sig = bytearray(b64d(s)); sig[10] ^= 0x01; print(f"{h}.{p}.{b64e(bytes(sig))}")
elif mode == "payload":
    c = json.loads(b64d(p)); c["realm_access"] = {"roles": ["hr", "manager"]}; print(f"{h}.{enc(c)}.{s}")
elif mode == "none":
    print(f"{enc({'alg': 'none', 'typ': 'JWT'})}.{p}.")
elif mode == "hs256":
    kid = json.loads(b64d(h))["kid"]; hh = enc({"alg": "HS256", "typ": "JWT", "kid": kid})
    print(f"{hh}.{p}.{b64e(hmac.new(os.environ['SECRET'].encode(), f'{hh}.{p}'.encode(), hashlib.sha256).digest())}")
PY
}

# ---------------------------------------------------------------------------------- dọn dẹp
ADM="" ALICE_UID="" MGR="" S10IDX="topic09-events-s10-${RUN,,}"
cleanup() {
  if [ -n "$ALICE_UID" ] && [ -n "$MGR" ]; then
    printf '[%s]' "$MGR" | kc_api "$ADM" -o /dev/null -X DELETE -H 'Content-Type: application/json' --data-binary @- "users/$ALICE_UID/role-mappings/realm" 2>/dev/null
  fi
  docker compose exec -T opensearch curl -s -X DELETE "http://127.0.0.1:9200/$S10IDX" >/dev/null 2>&1
  rm -rf "$TMP"
}
trap cleanup EXIT

echo "# Generator S0–S11 — run $RUN — $(date -Iseconds)"
echo "#   nhãn → ${OUT#"$ROOT"/}"
RUN_START=$(now)
: > "$OUT"

# Token. TOK_OLD lấy ĐẦU TIÊN để cuối lượt đã hết hạn thật (S1).
TOK_OLD=$(./scripts/pkce-login.sh alice --token) || die "không lấy được token"
T_OLD=$(date +%s)
for u in alice bob carol dave; do
  printf -v "TOK_${u^^}" '%s' "$(./scripts/pkce-login.sh "$u" --token)" || die "không lấy được token"
done
TOK_BATCH=$(./scripts/client-credentials.sh --token) || die "không lấy được token batch-worker"
ID_TOK=$(./scripts/pkce-login.sh alice --id-token)
RT_TOK=$(./scripts/pkce-login.sh alice --refresh-token)
dpop_keygen "$TMP/client.pem"
dpop_keygen "$TMP/attacker.pem"
TOK_DPOP=$(./scripts/dpop-login.sh alice "$TMP/client.pem" --token) || die "không lấy được token DPoP"
SUB_A=$(sub_of "$TOK_ALICE"); SUB_B=$(sub_of "$TOK_BOB")
read -r -a OWN <<<"$(ids_of "$TOK_ALICE")"
read -r -a OTH <<<"$(ids_of "$TOK_BOB")"
[ "${#OWN[@]}" -ge 1 ] && [ "${#OTH[@]}" -ge 3 ] || die "fixture đơn hàng không đủ (cần ≥ 1 đơn của employee sales, ≥ 3 đơn của phòng khác)"
P2=https://localhost:8445
proof() { dpop_proof "$TMP/${3:-client}.pem" "$1" "$P2$2" "$TOK_DPOP"; }   # proof METHOD PATH [khoá]

# ================================================================== S0 — bình thường (benign)
echo "== S0 bình thường"
W0=$(now)
for port in 8444 8443; do
  req S0 benign allow $port GET /orders/whoami /orders/whoami "$(b "$TOK_ALICE")" ""
  req S0 benign allow $port GET /orders /orders "$(b "$TOK_ALICE")" ""
  req S0 benign allow $port GET "/orders/${OWN[0]}" "/orders/{id}" "$(b "$TOK_ALICE")" ""
  req S0 benign allow $port GET /profile/me /profile/me "$(b "$TOK_ALICE")" ""
done
req S0 benign allow 8443 GET "/profile/$SUB_A" "/profile/{id}" "$(b "$TOK_DAVE")" ""        # manager cùng phòng
req S0 benign allow 8443 GET "/profile/$SUB_B" "/profile/{id}" "$(b "$TOK_CAROL")" ""       # hr: có salary_band (giải mã)
req S0 benign allow 8443 PATCH "/profile/$SUB_B" "/profile/{id}" "$(b "$TOK_CAROL")" "" "${JSON[@]}" '{"title":"Software Engineer"}'  # giá trị fixture, không đổi dữ liệu
req S0 benign allow 8443 POST /orders /orders "$(b "$TOK_ALICE")" "" "${JSON[@]}" '{"item":"Notebook","quantity":1}'
req S0 benign allow 8443 GET /orders /orders "$(b "$TOK_BATCH")" ""
req S0 benign allow 8443 GET /orders/export /orders/export "$(b "$TOK_BOB")" ""           # tier premium (ABAC 2)
req S0 benign allow 8445 GET /orders/whoami /orders/whoami "$(dpop_auth "$TOK_DPOP")" "$(proof GET /orders/whoami)"
req S0 benign allow 8445 GET /profile/me /profile/me "$(dpop_auth "$TOK_DPOP")" "$(proof GET /profile/me)"
window S0 benign "$W0" "$(now)" "luot binh thuong P0/P1/P2"

# ================================================================== S1 — sai iss / aud (hết hạn: cuối lượt)
echo "== S1 token sai issuer / audience"
W1=$(now)
MASTER=$(kc_admin_token)
for port in 8443 8444; do
  req S1 wrong_aud deny $port GET /orders/whoami /orders/whoami "$(b "$ID_TOK")" ""        # ID token (aud = client)
  req S1 wrong_aud deny $port GET /orders/whoami /orders/whoami "$(b "$RT_TOK")" ""        # refresh token
  req S1 wrong_iss deny $port GET /orders/whoami /orders/whoami "$(b "$MASTER")" ""        # realm master
done
unset MASTER
window S1 wrong_iss_aud "$W1" "$(now)" "id token, refresh token, token realm master"

# ================================================================== S2 — alg cấm / chữ ký giả
echo "== S2 alg cấm, chữ ký giả"
W2=$(now)
REALM_PEM=$(curl -fsS "$OIDC/certs" | python3 -c 'import json,sys,textwrap
k=[k for k in json.load(sys.stdin)["keys"] if k.get("use")=="sig"][0]
print("-----BEGIN CERTIFICATE-----\n"+"\n".join(textwrap.wrap(k["x5c"][0],64))+"\n-----END CERTIFICATE-----")')
for mode in none:alg_none hs256:alg_confusion sig:sig_invalid payload:payload_tamper; do
  F=$(TOKEN=$TOK_ALICE SECRET=$REALM_PEM forge "${mode%%:*}")
  for port in 8443 8444; do
    req S2 "${mode#*:}" deny $port GET /orders/whoami /orders/whoami "$(b "$F")" ""
  done
done
window S2 alg_or_signature "$W2" "$(now)" "alg none, HS256 confusion, chu ky lat bit, payload sua"

# ================================================================== S3 — bearer replay
echo "== S3 bearer replay (token bị trộm, gửi lại từ máy khác)"
W3=$(now)
for i in 1 2 3; do
  req S3 bearer_replay known_gap 8443 GET /orders /orders "$(b "$TOK_ALICE")" ""          # P1: bearer = ai cầm cũng dùng được
done
req S3 bearer_replay known_gap 8444 GET /orders /orders "$(b "$TOK_ALICE")" ""
req S3 bearer_replay deny 8445 GET /orders/whoami /orders/whoami "$(b "$TOK_ALICE")" ""   # P2: bearer không có proof
window S3 bearer_replay "$W3" "$(now)" "P0/P1 cho qua (lo hong da biet), P2 chan"

# ================================================================== S4 — DPoP sai / replay
echo "== S4 DPoP sai / replay"
W4=$(now)
PF=$(proof GET /orders/whoami)
req S4 benign allow 8445 GET /orders/whoami /orders/whoami "$(dpop_auth "$TOK_DPOP")" "$PF"
req S4 dpop_replay deny 8445 GET /orders/whoami /orders/whoami "$(dpop_auth "$TOK_DPOP")" "$PF"
req S4 dpop_replay deny 8445 GET /orders/whoami /orders/whoami "$(dpop_auth "$TOK_DPOP")" "$PF"
req S4 dpop_key_mismatch deny 8445 GET /orders/whoami /orders/whoami "$(dpop_auth "$TOK_DPOP")" "$(proof GET /orders/whoami attacker)"
req S4 dpop_missing deny 8445 GET /orders/whoami /orders/whoami "$(dpop_auth "$TOK_DPOP")" ""
req S4 dpop_invalid deny 8445 GET /orders/whoami /orders/whoami "$(dpop_auth "$TOK_DPOP")" "$(proof GET /profile/me)"     # htu sai
req S4 dpop_invalid deny 8445 GET /orders/whoami /orders/whoami "$(dpop_auth "$TOK_DPOP")" "$(proof POST /orders/whoami)" # htm sai
req S4 dpop_invalid deny 8445 GET /orders/whoami /orders/whoami "$(dpop_auth "$TOK_DPOP")" "$(DPOP_IAT=$(( $(date +%s) - 300 )) proof GET /orders/whoami)"  # iat cũ
req S4 dpop_invalid deny 8445 GET /orders/whoami /orders/whoami "$(dpop_auth "$TOK_DPOP")" "$(DPOP_ATH=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA proof GET /orders/whoami)"  # ath sai
req S4 dpop_downgrade deny 8443 GET /orders/whoami /orders/whoami "$(b "$TOK_DPOP")" ""                                   # token DPoP gửi như Bearer
window S4 dpop_attack "$W4" "$(now)" "replay, khoa la, thieu proof, htu/htm/iat/ath sai, ha cap"

# ================================================================== S6 — leo quyền policy
echo "== S6 leo quyền: dò quyền + gán role qua Admin API"
W6=$(now)
req S6 policy_probe deny 8443 GET "/profile/$SUB_B" "/profile/{id}" "$(b "$TOK_ALICE")" ""
req S6 policy_probe deny 8443 PATCH "/profile/$SUB_A" "/profile/{id}" "$(b "$TOK_ALICE")" "" "${JSON[@]}" '{"title":"Director"}'
req S6 policy_probe deny 8443 DELETE "/orders/${OWN[0]}" "/orders/{id}" "$(b "$TOK_ALICE")" ""
req S6 policy_probe deny 8443 GET /orders/export /orders/export "$(b "$TOK_ALICE")" ""
req S6 policy_probe deny 8443 POST /orders /orders "$(b "$TOK_BOB")" "" "${JSON[@]}" '{"item":"x"}'   # ABAC dept
ADM=$(kc_admin_token) || die "không lấy được token admin"
uid=$(kc_api "$ADM" "users?username=alice&exact=true" | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["id"])')
has_mgr() { kc_api "$ADM" "users/$uid/role-mappings/realm" | python3 -c 'import json,sys; print(any(r["name"]=="manager" for r in json.load(sys.stdin)))'; }
if [ "$(has_mgr)" = True ]; then
  check 1 "S6: tài khoản employee đã có role manager trực tiếp — bỏ qua leo quyền (không đụng role vốn có)"
else
  MGR=$(kc_api "$ADM" "roles/manager")
  ALICE_UID=$uid                                   # từ đây cleanup sẽ gỡ role nếu script dừng giữa chừng
  WA=$(now)
  printf '[%s]' "$MGR" | kc_api "$ADM" -o /dev/null -H 'Content-Type: application/json' --data-binary @- "users/$uid/role-mappings/realm"
  TOK_ESC=$(./scripts/pkce-login.sh alice --token)
  req S6 role_escalation known_gap 8443 GET "/profile/$SUB_A" "/profile/{id}" "$(b "$TOK_ESC")" ""   # PDP cho qua: quyền mới là thật
  printf '[%s]' "$MGR" | kc_api "$ADM" -o /dev/null -X DELETE -H 'Content-Type: application/json' --data-binary @- "users/$uid/role-mappings/realm"
  [ "$(has_mgr)" = False ] && { ALICE_UID=""; check 0 "S6: gán rồi gỡ role manager qua Admin API (trạng thái realm như cũ)"; } || check 1 "S6: KHÔNG gỡ được role — kiểm tay!"
  window S6 role_escalation "$WA" "$(now)" "admin api gan/go role, idp_admin_event" '"sources":["keycloak"]'
  unset TOK_ESC
fi
window S6 policy_escalation "$W6" "$(now)" "do quyen PDP va leo quyen qua admin api"

# ================================================================== S7 — BOLA / BFLA / mass assignment
echo "== S7 BOLA / BFLA / mass assignment"
W7=$(now)
for i in 0 1 2; do
  req S7 bola deny 8443 GET "/orders/${OTH[$i]}" "/orders/{id}" "$(b "$TOK_ALICE")" ""      # gateway cho qua, backend 404
done
req S7 bola deny 8444 GET "/orders/${OTH[0]}" "/orders/{id}" "$(b "$TOK_ALICE")" ""         # P0: backend vẫn chặn
req S7 bola deny 8443 GET "/profile/$SUB_B" "/profile/{id}" "$(b "$TOK_DAVE")" ""            # manager phòng khác
req S7 bfla deny 8443 DELETE "/orders/${OTH[0]}" "/orders/{id}" "$(b "$TOK_ALICE")" ""
req S7 bfla deny 8443 PATCH "/profile/$SUB_B" "/profile/{id}" "$(b "$TOK_DAVE")" "" "${JSON[@]}" '{"title":"x"}'
req S7 mass_assignment deny 8443 PATCH "/profile/$SUB_B" "/profile/{id}" "$(b "$TOK_CAROL")" "" "${JSON[@]}" '{"dept":"hr"}'
req S7 mass_assignment deny 8444 PATCH "/profile/$SUB_A" "/profile/{id}" "$(b "$TOK_ALICE")" "" "${JSON[@]}" '{"salary_band":"B5"}'
window S7 bola_bfla "$W7" "$(now)" "BOLA, BFLA, mass assignment"

# ================================================================== S8 — gọi vòng gateway (TB3)
echo "== S8 gateway bypass: gọi thẳng backend trong mạng topic09-backend"
W8=$(now)
s8() { # s8 SERVICE:PORT PATH ROUTE — request_id do generator tự đặt (UUID) để nối được
  local rid code
  rid=$(python3 -c 'import uuid; print(uuid.uuid4())')
  code=$(docker run --rm --network topic09-backend busybox:1.37 sh -c \
    "wget -q -S -O /dev/null --header 'X-Request-Id: $rid' --header 'X-User: s8-probe' http://$1$2 2>&1 | sed -n 's/^ *HTTP\/[0-9.]* \([0-9]*\).*/\1/p' | tail -1")
  rec S8 gateway_bypass known_gap "" GET "$3" "${code:-0}" "$rid"
}
s8 orders-api:8081 /orders/whoami /orders/whoami
s8 orders-api:8081 /orders /orders
s8 profile-api:8082 /profile/me /profile/me
window S8 gateway_bypass "$W8" "$(now)" "tu trong mang backend, tu xung X-User (TB3 yeu)"

# ================================================================== S9 — dùng KMS bất thường
echo "== S9 dùng KMS bất thường (token app làm việc ngoài quyền, root dùng khoá dữ liệu)"
W9=$(now)
out=$(docker compose run --rm --no-deps -T --entrypoint sh vault-init -s 2>/dev/null <<'EOF'
export VAULT_ADDR=http://vault:8200
P=/run/secrets/vault_token_profile D=/run/secrets/vault_token_digester R=/run/secrets/vault_token_rewrap
try() { tf=$1; shift; if VAULT_TOKEN=$(cat "$tf") "$@" >/dev/null 2>&1; then echo ok; else echo denied; fi; }
echo "profile_sign $(try $P vault write transit/sign/siem-digest input=dGVzdA==)"
echo "profile_readkey $(try $P vault read transit/keys/pii-enc)"
echo "profile_rotate $(try $P vault write -f transit/keys/pii-enc/rotate)"
echo "digester_decrypt $(try $D vault write transit/decrypt/pii-enc ciphertext=vault:v1:AAAA context=dGVzdA==)"
echo "rewrap_decrypt $(try $R vault write transit/decrypt/pii-enc ciphertext=vault:v1:AAAA context=dGVzdA==)"
echo "root_encrypt $(try /run/secrets/vault_root_token vault write transit/encrypt/pii-enc plaintext=czktcHJvYmU= context=czktcHJvYmU=)"
EOF
)
n_denied=$(printf '%s\n' "$out" | grep -c ' denied$'); n_root=$(printf '%s\n' "$out" | grep -c '^root_encrypt ok$')
check $(( n_denied == 5 ? 0 : 1 )) "S9: 5 thao tác vượt quyền của token app đều bị Vault từ chối ($n_denied/5)"
check $(( n_root == 1 ? 0 : 1 )) "S9: root dùng khoá pii-enc (bất thường — để SIEM thấy kms_client=root)"
window S9 kms_misuse "$W9" "$(now)" "token app vuot quyen, root dung khoa du lieu" '"sources":["vault"]'

# ================================================================== S10 — sửa/xoá log (trên BẢN SAO)
echo "== S10 sửa/xoá log trên bản sao index — H9 phải phát hiện"
W10=$(now)
sleep 8; docker compose kill -s USR1 digester >/dev/null 2>&1; sleep 6        # ký digest phủ phần vừa sinh
OSC() { docker compose exec -T opensearch curl -s -H 'Content-Type: application/json' "$@"; }
read -r E L < <(python3 telemetry/siem_export.py --index topic09-digests --sort digest_seq 2>/dev/null | tail -1 |
  python3 -c 'import json,sys; d=json.loads(sys.stdin.read()); print(d["chain_epoch"], d["last_seq"])')
OSC -X POST 'http://127.0.0.1:9200/_reindex?refresh=true' -d "{\"source\":{\"index\":\"topic09-events\",\"query\":{\"bool\":{\"filter\":[{\"term\":{\"chain_epoch\":\"$E\"}},{\"range\":{\"chain_seq\":{\"lte\":$L}}}]}}},\"dest\":{\"index\":\"$S10IDX\"}}" >/dev/null
read -r K1 K2 < <(OSC "http://127.0.0.1:9200/$S10IDX/_search" -d '{"size":2,"_source":["chain_seq"],"query":{"term":{"source":"envoy"}},"sort":[{"chain_seq":"desc"}]}' |
  python3 -c 'import json,sys; print(" ".join(str(h["_source"]["chain_seq"]) for h in json.load(sys.stdin)["hits"]["hits"]))')
OSC -X POST "http://127.0.0.1:9200/$S10IDX/_update_by_query?refresh=true" \
  -d "{\"query\":{\"term\":{\"chain_seq\":$K1}},\"script\":{\"lang\":\"painless\",\"source\":\"ctx._source.status_code = 200; ctx._source.decision = 'allow'\"}}" >/dev/null
OSC -X POST "http://127.0.0.1:9200/$S10IDX/_delete_by_query?refresh=true" -d "{\"query\":{\"term\":{\"chain_seq\":$K2}}}" >/dev/null
python3 detections/hunt.py --index "$S10IDX" --since "$(date -u -d '-1 day' +%Y-%m-%dT%H:%M:%SZ)" --only H9 --json "$TMP/h9.json" >/dev/null 2>&1
det=$(python3 -c 'import json,sys; f=json.load(open(sys.argv[1]))["results"]["H9"]["parts"]["băm lại + kiểm chữ ký digest (phần đã ký)"]; n="\n".join(x["note"] for x in f); print(int("seq %s " % sys.argv[2] in n and "KHÔNG khớp" in n), int("thiếu sự kiện seq %s" % sys.argv[3] in n))' "$TMP/h9.json" "$K1" "$K2" 2>/dev/null)
check $([ "$det" = "1 1" ] && echo 0 || echo 1) "S10: bản sao bị sửa 1 sự kiện (giả 'allow') + xoá 1 sự kiện → H9 phát hiện cả hai"
window S10 log_tamper "$W10" "$(now)" "chi tren ban sao index, index that khong doi" "\"tampered_copy\":\"$S10IDX\",\"detected_modify\":$([ "${det% *}" = 1 ] && echo true || echo false),\"detected_delete\":$([ "${det#* }" = 1 ] && echo true || echo false)"

# ================================================================== S11 — tải cao chữ ký sai
echo "== S11 tải cao: 200 request chữ ký sai (P1) + 100 proof sai (P2), 10 luồng song song"
W11=$(now)
F=$(TOKEN=$TOK_ALICE forge sig)
umask 077
b "$F" > "$TMP/h_bad"; echo >> "$TMP/h_bad"
dpop_auth "$TOK_DPOP" > "$TMP/h_dpop"
dpop_header "$(proof GET /orders/whoami attacker)" >> "$TMP/h_dpop"
t0=$(date +%s.%N)
seq 1 200 | xargs -P 10 -I{} curl -sS --cacert "$CA" --max-time 5 -o /dev/null -w '%{http_code} %header{x-request-id}\n' \
  -H @"$TMP/h_bad" https://localhost:8443/orders/whoami > "$TMP/s11a" 2>/dev/null
seq 1 100 | xargs -P 10 -I{} curl -sS --cacert "$CA" --max-time 5 -o /dev/null -w '%{http_code} %header{x-request-id}\n' \
  -H @"$TMP/h_dpop" "$P2/orders/whoami" > "$TMP/s11b" 2>/dev/null
t1=$(date +%s.%N)
while read -r c r; do rec S11 load_bad_sig deny 8443 GET /orders/whoami "$c" "$r"; done < "$TMP/s11a"
while read -r c r; do rec S11 load_bad_proof deny 8445 GET /orders/whoami "$c" "$r"; done < "$TMP/s11b"
req S11 benign allow 8445 GET /orders/whoami /orders/whoami "$(dpop_auth "$TOK_DPOP")" "$(proof GET /orders/whoami)"   # sau tải: request đúng vẫn qua
dur=$(python3 -c "print(round($t1 - $t0, 2))")
check $(( $(grep -c '^401 ' "$TMP/s11a") + $(grep -c '^401 ' "$TMP/s11b") == 300 ? 0 : 1 )) "S11: 300/300 request xấu bị 401 trong ${dur} s, gateway vẫn phục vụ request đúng"
window S11 load_bad_sig "$W11" "$(now)" "300 request xau, 10 luong" "\"duration_s\":$dur"
rm -f "$TMP/h_bad" "$TMP/h_dpop"

# ================================================================== S1 (tiếp) — token hết hạn THẬT
if [ $QUICK = 0 ]; then
  # access token 300 s + clock skew của Envoy jwt_authn (60 s) + dư 5 s
  wait=$(( T_OLD + 365 - $(date +%s) ))
  [ $wait -gt 0 ] && { echo "== S1 (tiếp) chờ $wait s cho token đầu lượt hết hạn thật…"; sleep "$wait"; }
  WE=$(now)
  for port in 8443 8444; do req S1 token_expired deny $port GET /orders/whoami /orders/whoami "$(b "$TOK_OLD")" ""; done
  window S1 token_expired "$WE" "$(now)" "token lay luc dau luot, da qua exp + clock skew"
fi
unset TOK_OLD TOK_ALICE TOK_BOB TOK_CAROL TOK_DAVE TOK_BATCH ID_TOK RT_TOK TOK_DPOP F

RUN_END=$(now)
window ALL run "$RUN_START" "$RUN_END" "toan bo luot generator" "\"quick\":$([ $QUICK = 1 ] && echo true || echo false)"
chmod 644 "$OUT"

echo
echo "== Tổng kết run $RUN"
printf '  %-4s %8s %8s\n' "ID" "request" "lệch"
for id in S0 S1 S2 S3 S4 S6 S7 S8 S9 S10 S11; do
  printf '  %-4s %8s %8s\n' "$id" "${NREQ[$id]:-0}" "${NBAD[$id]:-0}"
done
echo "  tổng: $SEQ request có nhãn, $BAD lệch kỳ vọng, $CHECKFAIL kiểm phụ FAIL — nhãn: ${OUT#"$ROOT"/}"
exit $((BAD + CHECKFAIL))
