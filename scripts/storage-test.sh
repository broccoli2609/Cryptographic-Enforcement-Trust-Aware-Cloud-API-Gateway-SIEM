#!/usr/bin/env bash
# Tuần 10 T6 — Secure Storage đầu-cuối (SR-13, T12, RS1/RS2/RS4, RP3/RP5, CR-08, M9, luật 8):
# ST1–ST4 + FI-4 phần profile-api. Cần lab chạy đủ. Mã thoát = số mục FAIL. Mất ~3 phút.
#   A.   hạ tầng: profile-api chỉ ở backend + kms, /data là volume, token là Docker secret, uid 65532
#   ST1  volume profile-data, log profile-api, audit Vault, SIEM: không có salary_band/họ tên dạng rõ;
#        mọi trường nhạy cảm là "vault:vN:…"; mã hoá lại cùng giá trị ra ciphertext khác (nonce mới);
#        ciphertext bị TRÁO giữa 2 bản ghi trên đĩa → integrity_failed, không trả lương sai
#   P    bền vững: khởi động lại profile-api và Vault (sealed → vault-init unseal) → dữ liệu còn nguyên
#   FI-4 Vault treo → 503 storage_unavailable, không ghi file; request bị chặn quyền vẫn 404 (không chạm Vault)
#   ST3  token profile-api bị thu hồi / policy bị hạ quyền → Vault từ chối → 503, không lộ plaintext
#   ST2  xoay pii-enc → bản ghi cũ vẫn đọc được; rewrap (token riêng, lúc profile-api dừng) → mọi
#        ciphertext lên version mới, giá trị giữ nguyên; rewrap bị từ chối khi profile-api đang chạy
#   ST4  docker inspect mọi container: không secret nào trong biến môi trường hay tham số dòng lệnh
#        (ngoại lệ RS4: 2 mật khẩu bootstrap của keycloak)
# Mọi thay đổi (token, policy, file dữ liệu, Vault treo) được khôi phục trong trap — chạy lại được.
set -u
cd "$(dirname "$0")/.." || exit 1
. scripts/lib/common.sh
FAIL=0
pass() { echo "  [PASS] $*"; }
fail() { echo "  [FAIL] $*"; FAIL=$((FAIL + 1)); }
TMP=$(mktemp -d); chmod 700 "$TMP"
CA=secrets/tls/ca.crt
VOL=topic09-lab_profile-data
NAMES='Alice Nguyen|Bob Tran|Carol Le|Dave Pham'   # display_name trong fixture (dữ liệu giả)
CTRE='^vault:v[1-9][0-9]*:[A-Za-z0-9+/]+=*$'

vol_cat() { docker run --rm --network none -v "$VOL":/d:ro busybox:1.37 cat /d/profiles.json; }
vol_put() { docker run --rm -i --network none -v "$VOL":/d busybox:1.37 sh -c \
  'cat > /d/.st-tmp && chown 65532:65532 /d/.st-tmp && chmod 600 /d/.st-tmp && mv /d/.st-tmp /d/profiles.json'; }
vroot() { docker compose run --rm --no-deps -T --entrypoint sh vault-init -c \
  "export VAULT_ADDR=http://vault:8200 VAULT_TOKEN=\$(cat /run/secrets/vault_root_token); $1" 2>/dev/null; }
# vinit: chạy lại vault-init (unseal, cấp lại token, ghi lại policy) và CHỜ nó xong. Lỗi → in đầu ra.
vinit() {
  # Sau pause/unpause (FI-4) Docker có thể báo vault "unhealthy" thêm một lúc; vault-init phụ thuộc
  # vault healthy nên compose từ chối chạy ("dependency failed to start") — chờ healthy trước (đo 28/11).
  local w=0
  until [ "$(docker inspect -f '{{.State.Health.Status}}' "$(docker compose ps -q vault)" 2>/dev/null)" = healthy ] || [ $w -ge 90 ]; do
    sleep 2; w=$((w + 2))
  done
  [ $w -gt 0 ] && echo "    (chờ vault healthy lại: $w s)"
  docker compose up vault-init > "$TMP/vinit.txt" 2>&1
  local st; st=$(docker inspect -f '{{.State.Status}} {{.State.ExitCode}}' "$(docker compose ps -aq vault-init)" 2>/dev/null)
  if grep -q 'vault-init: xong' "$TMP/vinit.txt" && [ "$st" = "exited 0" ]; then return 0; fi
  echo "    (vault-init: trạng thái '$st'; 6 dòng cuối:)"
  grep -v 'SHA1\|on the wire\|of the more\|^ *$' "$TMP/vinit.txt" | tail -6 | sed 's/^/      /'
  return 1
}
# token_alive: token profile-api còn hợp lệ trong Vault không (root lookup, không in token).
token_alive() { vroot 'vault write -field=ttl auth/token/lookup token=@/run/secrets/vault_token_profile >/dev/null 2>&1 && echo yes || echo no'; }
tok() { ./scripts/pkce-login.sh "$1" --token; }
# api TOKEN METHOD PATH [BODY] → CODE, file $TMP/body
api() {
  local t=$1 m=$2 p=$3 body=${4:-}
  CODE=$(curl -sS --cacert "$CA" --max-time 8 -o "$TMP/body" -w '%{http_code}' -X "$m" -H @<(bearer "$t") \
    ${body:+-H 'Content-Type: application/json' --data-binary "$body"} "https://localhost:8443$p" 2>/dev/null)
}
jf() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get(sys.argv[2],""))' "$TMP/body" "$1" 2>/dev/null; }
# logsince T: mọi dòng log request của profile-api từ thời điểm T (không chỉ dòng cuối).
logsince() { docker compose logs --no-log-prefix --since "$1" profile-api 2>/dev/null | grep '"msg":"request"'; }
wait_healthy() { for _ in $(seq 1 30); do [ "$(docker inspect -f '{{.State.Health.Status}}' "$(docker compose ps -q "$1")" 2>/dev/null)" = healthy ] && return 0; sleep 1; done; return 1; }
sha() { vol_cat | sha256sum | cut -c1-16; }

cleanup() {
  docker compose unpause vault >/dev/null 2>&1
  if [ -s "$TMP/orig.json" ] && [ -n "${SWAPPED:-}" ]; then
    docker compose stop profile-api >/dev/null 2>&1; vol_put < "$TMP/orig.json"
  fi
  docker compose start profile-api >/dev/null 2>&1
  vinit >/dev/null 2>&1      # unseal nếu cần, tạo lại token, ghi lại policy từ kms/policies
  rm -rf "$TMP"
}
trap cleanup EXIT

T0=$(date -u +%Y-%m-%dT%H:%M:%SZ)
TC=$(tok carol); TA=$(tok alice); TD=$(tok dave)
SUB_A=$(TOKEN=$TA python3 -c 'import base64,json,os; p=os.environ["TOKEN"].split(".")[1]; print(json.loads(base64.urlsafe_b64decode(p+"="*(-len(p)%4)))["sub"])')
SUB_D=$(TOKEN=$TD python3 -c 'import base64,json,os; p=os.environ["TOKEN"].split(".")[1]; print(json.loads(base64.urlsafe_b64decode(p+"="*(-len(p)%4)))["sub"])')
SUB_B=$(python3 -c 'import json; print([u["id"] for u in json.load(open("idp/realm-topic09.json"))["users"] if u["username"]=="bob"][0])')

echo "== A. Hạ tầng profile-api"
cid=$(docker compose ps -q profile-api)
nets=$(docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$cid" | xargs -n1 | sort | xargs)
[ "$nets" = "topic09-backend topic09-kms" ] && pass "profile-api chỉ ở mạng: $nets (cả hai internal)" || fail "mạng của profile-api: $nets"
[ -z "$(docker port "$cid" 2>/dev/null)" ] && pass "profile-api không publish cổng" || fail "profile-api có cổng ra host"
mounts=$(docker inspect -f '{{range .Mounts}}{{.Type}}:{{.Destination}}={{.RW}} {{end}}' "$cid" | xargs -n1 | sort | xargs)
[ "$mounts" = "bind:/run/secrets/vault_token_profile=false volume:/data=true" ] && pass "mount: /data (volume, ghi) + token Docker secret (chỉ đọc) — $mounts" || fail "mount: $mounts"
ro=$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}} {{.Config.User}}' "$cid")
[ "$ro" = "true nonroot:nonroot" ] && pass "rootfs chỉ đọc, chạy user nonroot (65532)" || fail "ReadonlyRootfs/User: $ro"
own=$(docker run --rm --network none -v "$VOL":/d:ro busybox:1.37 sh -c 'stat -c "%u %a" /d /d/profiles.json | tr "\n" " "; ls -A /d | tr "\n" " "')
case "$own" in "65532 700 65532 600 .lock profiles.json ") pass "volume: /data 700, profiles.json 600, chủ 65532; chỉ có profiles.json + .lock (không file tạm)" ;; *) fail "volume: $own" ;; esac

echo "== ST1. Không có dữ liệu nhạy cảm dạng rõ"
vol_cat > "$TMP/orig.json"
python3 - "$TMP/orig.json" "$CTRE" "$NAMES" > "$TMP/st1.txt" <<'PY'
import json, re, sys
raw = open(sys.argv[1], encoding="utf-8").read(); d = json.loads(raw); ct = re.compile(sys.argv[2])
recs = d["records"]
ok_ct = all(ct.match(r["salary_band"]) and ct.match(r["display_name"]) for r in recs)
ver = sorted({r["key_version"] for r in recs})
plain = re.search(r'"salary_band"\s*:\s*"B[1-5]"', raw) or re.search(sys.argv[3], raw)
print("%d %s %s %s %s" % (len(recs), int(ok_ct), int(not plain), d["format"], ",".join(map(str, ver))))
PY
read -r n okct noplain fmt vers < "$TMP/st1.txt"
[ "$n" = 4 ] && [ "$okct" = 1 ] && pass "volume: $n hồ sơ ($fmt), mọi salary_band + display_name là ciphertext vault:vN: (key_version $vers)" || fail "volume: $n hồ sơ, ciphertext=$okct"
[ "$noplain" = 1 ] && pass "volume: không có salary_band B1–B5 hay họ tên nào dạng rõ" || fail "volume CÓ dữ liệu dạng rõ"
# Cùng giá trị B2 → mã hoá lại phải ra ciphertext KHÁC (nonce 96 bit ngẫu nhiên mỗi lần, CR-08).
ct0=$(python3 -c 'import json,sys; print([r for r in json.load(open(sys.argv[1]))["records"] if r["user_id"]==sys.argv[2]][0]["salary_band"])' "$TMP/orig.json" "$SUB_A")
api "$TC" PATCH "/profile/$SUB_A" '{"salary_band":"B4"}'; c1=$CODE; v1=$(jf salary_band)
api "$TC" PATCH "/profile/$SUB_A" '{"salary_band":"B2"}'; c2=$CODE
ct2=$(vol_cat | python3 -c 'import json,sys; print([r for r in json.load(sys.stdin)["records"] if r["user_id"]==sys.argv[1]][0]["salary_band"])' "$SUB_A")
[ "$c1 $v1 $c2" = "200 B4 200" ] && [ "$ct0" != "$ct2" ] && [[ "$ct2" =~ $CTRE ]] &&
  pass "PATCH B2→B4→B2: cùng giá trị B2 nhưng ciphertext trên đĩa khác lần trước (nonce mới), vẫn dạng vault:vN:" || fail "PATCH: $c1 $v1 $c2, ciphertext đổi=$([ "$ct0" != "$ct2" ] && echo có || echo không)"
api "$TC" GET "/profile/$SUB_A"; [ "$CODE $(jf salary_band)" = "200 B2" ] && pass "hr đọc lại salary_band = B2 (giải mã đúng)" || fail "hr đọc: $CODE $(jf salary_band)"
api "$TD" GET "/profile/$SUB_A"; grep -q 'salary_band\|vault:v' "$TMP/body" && fail "manager thấy salary_band (rõ hoặc ciphertext)" || pass "manager cùng phòng: 200, KHÔNG có salary_band — kể cả dạng ciphertext"
sleep 2
logs=$(docker compose logs --no-log-prefix profile-api 2>/dev/null)
if printf '%s' "$logs" | grep -qE "vault:v[0-9]|$NAMES|\"salary_band\":\"B"; then fail "log profile-api có ciphertext/plaintext"; else pass "log profile-api ($(printf '%s\n' "$logs" | wc -l) dòng): không ciphertext, không họ tên, không salary_band"; fi
printf '%s' "$logs" | grep '"msg":"request"' | grep -q '"kms_calls":1' && pass "log request có kms_calls (số lời gọi Transit) — không có giá trị dữ liệu" || fail "log thiếu kms_calls"
docker compose exec -T vault cat /vault/logs/audit.log > "$TMP/audit.log" 2>/dev/null
b64names=$(for x in "Alice Nguyen" "Bob Tran" "Carol Le" "Dave Pham" B1 B2 B3 B4 B5; do printf '%s' "$x" | base64; done | paste -sd'|')
if grep -qE "vault:v[0-9]+:|$b64names|$NAMES" "$TMP/audit.log"; then fail "audit Vault có ciphertext/plaintext thô"; else pass "audit Vault ($(wc -l < "$TMP/audit.log") dòng): plaintext/ciphertext/context chỉ ở dạng hmac-sha256, không giá trị thô"; fi
grep -c '"path":"transit/decrypt/pii-enc"' "$TMP/audit.log" | xargs -I{} echo "    (audit có {} dòng transit/decrypt/pii-enc)"

echo "== ST1b. Tráo ciphertext lương giữa 2 bản ghi trên đĩa (A4 ghi được volume)"
python3 - "$TMP/orig.json" "$SUB_A" "$SUB_D" > "$TMP/swapped.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); r = {x["user_id"]: x for x in d["records"]}
a, b = r[sys.argv[2]], r[sys.argv[3]]
a["salary_band"], b["salary_band"] = b["salary_band"], a["salary_band"]
a["key_version"] = min(int(a["display_name"].split(":")[1][1:]), int(a["salary_band"].split(":")[1][1:]))
b["key_version"] = min(int(b["display_name"].split(":")[1][1:]), int(b["salary_band"].split(":")[1][1:]))
print(json.dumps(d, indent=2))
PY
vol_cat > "$TMP/orig.json"   # bản mới nhất sau PATCH ở trên
docker compose stop profile-api >/dev/null 2>&1; SWAPPED=1; vol_put < "$TMP/swapped.json"
docker compose start profile-api >/dev/null 2>&1; wait_healthy profile-api
S=$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)
api "$TC" GET "/profile/$SUB_A"; ca=$CODE; ba=$(cat "$TMP/body")
api "$TC" GET "/profile/$SUB_D"; cd_=$CODE
api "$TA" GET /profile/me; cme=$CODE
sleep 1
[ "$ca $cd_" = "503 503" ] && ! grep -q 'B[1-5]' <<<"$ba" && pass "hr đọc 2 hồ sơ bị tráo lương → 503 storage_unavailable cả hai, không trả lương của người kia" || fail "bị tráo: $ca $cd_ $ba"
logsince "$S" | grep -q '"storage_error":"integrity_failed"' && pass "log: storage_error=integrity_failed (Vault từ chối vì context dẫn xuất khác)" || fail "log không có integrity_failed"
[ "$cme" = 200 ] && pass "trường KHÔNG bị tráo vẫn đọc được (employee /profile/me = 200)" || fail "/profile/me = $cme"
docker compose stop profile-api >/dev/null 2>&1; vol_put < "$TMP/orig.json"; SWAPPED=""
docker compose start profile-api >/dev/null 2>&1; wait_healthy profile-api
api "$TC" GET "/profile/$SUB_A"; [ "$CODE $(jf salary_band)" = "200 B2" ] && pass "khôi phục file gốc → đọc lại bình thường" || fail "sau khôi phục: $CODE"

echo "== P. Bền vững qua khởi động lại (lý do chọn Vault server mode)"
docker compose restart profile-api >/dev/null 2>&1; wait_healthy profile-api
docker compose logs --no-log-prefix --since 30s profile-api | grep -q '"store":"loaded"' && pass "profile-api khởi động lại → nạp từ file (store=loaded), không seed lại" || fail "không thấy store=loaded"
docker compose restart vault >/dev/null 2>&1; sleep 3
api "$TC" GET "/profile/$SUB_A"; cs=$CODE
vinit && pass "Vault khởi động lại ở trạng thái sealed → vault-init unseal bằng key trong volume vault-keys" || fail "vault-init không xong"
api "$TC" GET "/profile/$SUB_A"
[ "$cs" = 503 ] && [ "$CODE $(jf salary_band)" = "200 B2" ] && pass "Vault sealed → 503; sau unseal → 200 B2: khoá pii-enc sống qua restart (dev mode sẽ mất)" || fail "sealed=$cs, sau unseal=$CODE"

echo "== FI-4. Vault treo → profile-api fail-closed"
h0=$(sha)
docker compose pause vault >/dev/null
S=$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)
t0=$(date +%s%N); api "$TC" GET "/profile/$SUB_A"; t1=$(date +%s%N); cg=$CODE; bg=$(cat "$TMP/body")
api "$TC" PATCH "/profile/$SUB_A" '{"salary_band":"B5"}'; cp_=$CODE
api "$TD" GET "/profile/$SUB_B"; c404=$CODE
docker compose unpause vault >/dev/null
[ "$cg" = 503 ] && [ "$bg" = '{"error":"storage_unavailable"}' ] && pass "GET (hr) khi Vault treo → 503 {\"error\":\"storage_unavailable\"} sau $(( (t1 - t0) / 1000000 )) ms (timeout 2 s)" || fail "GET khi Vault treo: $cg $bg"
[ "$cp_" = 503 ] && [ "$(sha)" = "$h0" ] && pass "PATCH khi Vault treo → 503, file dữ liệu KHÔNG đổi (sha256 $h0…)" || fail "PATCH: $cp_, file đổi=$([ "$(sha)" = "$h0" ] && echo không || echo CÓ)"
[ "$c404" = 404 ] && pass "request bị chặn quyền (manager phòng khác) vẫn 404 — không chạm Vault" || fail "manager phòng khác: $c404"
sleep 1
docker compose logs --no-log-prefix --since "$S" profile-api | grep -q '"storage_error":"vault_unavailable"' && pass "log: storage_error=vault_unavailable" || fail "log thiếu vault_unavailable"
api "$TC" GET "/profile/$SUB_A"; [ "$CODE" = 200 ] && pass "Vault chạy lại → 200" || fail "sau unpause: $CODE"

echo "== ST3. Token sai / thiếu quyền → Vault từ chối → 503"
vroot 'vault write auth/token/revoke token=@/run/secrets/vault_token_profile >/dev/null && echo ok' | grep -q ok && echo "    (root thu hồi token profile-api)"
S=$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)
api "$TC" GET "/profile/$SUB_A"; c=$CODE; bd=$(cat "$TMP/body"); sleep 1
[ "$c" = 503 ] && ! grep -qE 'B[1-5]|vault:v' <<<"$bd" && logsince "$S" | grep -q '"storage_error":"vault_denied"' &&
  pass "token đã thu hồi → 503, storage_error=vault_denied, body không có dữ liệu" || fail "token thu hồi: $c $bd"
vinit && { api "$TC" GET "/profile/$SUB_A"; ta=$(token_alive); [ "$CODE $ta" = "200 yes" ] && pass "vault-init cấp lại token (cùng ID trong Docker secret): token hợp lệ lại, GET → 200" || fail "sau cấp lại: $CODE, token hợp lệ=$ta"; } || fail "vault-init lỗi"
vroot 'printf "path \"transit/encrypt/pii-enc\" { capabilities = [\"update\"] }\n" | vault policy write profile-api - >/dev/null && echo ok' | grep -q ok && echo "    (root hạ policy profile-api: bỏ quyền decrypt)"
S=$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)
api "$TC" GET "/profile/$SUB_A"; c=$CODE; sleep 1
[ "$(token_alive)" = yes ] || fail "token profile-api không hợp lệ lúc thử policy hạ quyền — phép thử dưới không đo đúng điều cần đo"
[ "$c" = 503 ] && logsince "$S" | grep -q '"storage_error":"vault_denied"' && pass "policy thiếu quyền decrypt (token VẪN hợp lệ) → 503 vault_denied" || fail "policy hạ quyền: $c"
vinit && { api "$TC" GET "/profile/$SUB_A"; [ "$CODE" = 200 ] && pass "vault-init ghi lại policy từ kms/policies/profile-api.hcl → 200" || fail "sau khôi phục policy: $CODE"; } || fail "vault-init lỗi"

echo "== ST2. Xoay khoá pii-enc + rewrap"
vb=$(vroot 'vault read -field=latest_version transit/keys/pii-enc')
vroot 'vault write -f transit/keys/pii-enc/rotate >/dev/null'
va=$(vroot 'vault read -field=latest_version transit/keys/pii-enc')
[ "$va" = $((vb + 1)) ] && pass "rotate (root): pii-enc v$vb → v$va" || fail "rotate: $vb → $va"
api "$TC" GET "/profile/$SUB_D"; [ "$CODE $(jf salary_band)" = "200 B4" ] && pass "bản ghi cũ (ciphertext v$vb) vẫn giải mã được sau rotate" || fail "đọc sau rotate: $CODE"
S=$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)
api "$TC" PATCH "/profile/$SUB_A" '{"salary_band":"B2"}'; sleep 1
logsince "$S" | grep -q "\"kms_key_version\":$va" && pass "PATCH sau rotate ghi ciphertext v$va (log kms_key_version=$va)" || fail "PATCH không ghi v$va"
docker compose run --rm -T profile-rewrap > "$TMP/rw0.txt" 2>&1
grep -q '"error":"data_locked"' "$TMP/rw0.txt" && pass "rewrap bị từ chối khi profile-api đang chạy (khoá /data/.lock) — không ghi đè lẫn nhau" || fail "rewrap không bị khoá: $(tail -1 "$TMP/rw0.txt")"
docker compose stop profile-api >/dev/null 2>&1
docker compose run --rm -T profile-rewrap > "$TMP/rw.txt" 2>&1
docker compose start profile-api >/dev/null 2>&1; wait_healthy profile-api
rw=$(grep '"msg":"rewrap done"' "$TMP/rw.txt" | python3 -c 'import json,sys; d=json.loads(sys.stdin.read()); print(d["fields"], d["version_before_min"], d["version_after_min"], d["version_after_max"])' 2>/dev/null)
[ "$rw" = "8 $vb $va $va" ] && pass "profile-rewrap (token chỉ rewrap): 8 trường, version nhỏ nhất v$vb → v$va, lớn nhất v$va" || fail "rewrap: '$rw' $(tail -1 "$TMP/rw.txt")"
kv=$(vol_cat | python3 -c 'import json,sys; print(",".join(sorted({str(r["key_version"]) for r in json.load(sys.stdin)["records"]})))')
[ "$kv" = "$va" ] && pass "trên đĩa: mọi bản ghi key_version = $va" || fail "key_version trên đĩa: $kv"
ok=1
for s in "$SUB_A:B2" "$SUB_D:B4" "$SUB_B:B3"; do api "$TC" GET "/profile/${s%%:*}"; [ "$CODE $(jf salary_band)" = "200 ${s#*:}" ] || ok=0; done
[ $ok = 1 ] && pass "sau rewrap: giá trị giữ nguyên (B2, B4, B3), giải mã bằng v$va" || fail "giá trị sau rewrap sai"
docker inspect -f '{{json .NetworkSettings.Networks}}' "$(docker compose ps -aq profile-rewrap 2>/dev/null | head -1)" >/dev/null 2>&1 && fail "còn container profile-rewrap sau --rm" || pass "profile-rewrap chạy một lần rồi bị xoá (--rm), không chạy cùng 'docker compose up'"

echo "== ST4. Không secret trong biến môi trường / tham số dòng lệnh"
{ for f in secrets/vault/*.token secrets/siem/hmac.key; do printf 'file\t%s\t%s\n' "${f##*/}" "$(cat "$f")"; done
  printf 'file\tunseal.key\t%s\n' "$(docker run --rm --network none -v topic09-lab_vault-keys:/k:ro busybox:1.37 cat /k/unseal.key)"
  for v in KC_ADMIN_PASSWORD LAB_USER_PASSWORD; do printf 'env\t%s\t%s\n' "$v" "$(env_get "$v")"; done; } > "$TMP/secrets.tsv"
for c in $(docker compose ps -aq); do docker inspect "$c"; done > "$TMP/inspect.json"
python3 - "$TMP/secrets.tsv" "$TMP/inspect.json" <<'PY'
import json, re, sys
sec = [l.rstrip("\n").split("\t") for l in open(sys.argv[1]) if l.strip()]
raw = open(sys.argv[2]).read()
dec = json.JSONDecoder(); objs = []; i = 0
while i < len(raw):
    while i < len(raw) and raw[i].isspace(): i += 1
    if i >= len(raw): break
    o, i = dec.raw_decode(raw, i); objs += o
bad = 0; n = 0
for c in objs:
    name = c["Config"]["Labels"].get("com.docker.compose.service", c["Name"])
    env = c["Config"].get("Env") or []
    argv = json.dumps([c.get("Path"), c.get("Args"), c["Config"].get("Cmd"), c["Config"].get("Entrypoint")])
    n += 1
    for kind, label, val in sec:
        if len(val) < 8: continue
        in_env = any(val in e for e in env); in_arg = val in argv
        allowed = name == "keycloak" and kind == "env"          # RS4: mật khẩu bootstrap Keycloak
        if (in_env or in_arg) and not allowed:
            bad += 1; print("  [FAIL] %s: giá trị %s nằm trong %s" % (name, label, "env" if in_env else "tham số"))
    for e in env:
        k = e.split("=", 1)[0]
        if re.search(r"SECRET|PASSWORD|HMAC|_KEY$|_TOKEN$", k.upper()) and name != "keycloak":
            bad += 1; print("  [FAIL] %s: biến môi trường tên bí mật %s" % (name, k))
print("  [%s] %d container: không giá trị nào trong %d secret (4 token Vault, khoá HMAC, unseal key, 2 mật khẩu .env) nằm trong env/tham số%s"
      % ("PASS" if not bad else "FAIL", n, len(sec), " — trừ ngoại lệ RS4 của keycloak (KC_BOOTSTRAP_ADMIN_PASSWORD, LAB_USER_PASSWORD)" if not bad else ""))
sys.exit(1 if bad else 0)
PY
[ $? = 0 ] || FAIL=$((FAIL + 1))
grep -q 'SIEM_HMAC_KEY' .env && fail ".env còn SIEM_HMAC_KEY" || pass ".env chỉ còn mật khẩu bootstrap Keycloak + LAB_USER_PASSWORD (không SIEM_HMAC_KEY, không token)"
git ls-files --error-unmatch secrets >/dev/null 2>&1 && fail "secrets/ bị git theo dõi" || pass "secrets/ không bị git theo dõi"

echo "== SIEM: dấu vết của các lỗi lưu trữ (FI-4/ST3/ST1b) — chỉ mã lỗi, không dữ liệu"
sleep 6
q="{\"size\":0,\"query\":{\"bool\":{\"filter\":[{\"term\":{\"source\":\"profile-api\"}},{\"exists\":{\"field\":\"storage_error\"}},{\"range\":{\"event_time\":{\"gte\":\"$T0\"}}}]}},\"aggs\":{\"e\":{\"terms\":{\"field\":\"storage_error\"}}}}"
docker compose exec -T opensearch curl -s -H 'Content-Type: application/json' 'http://127.0.0.1:9200/topic09-events/_search' -d "$q" > "$TMP/agg.json"
codes=$(python3 -c 'import json,sys; print(" ".join(sorted(b["key"] for b in json.load(open(sys.argv[1]))["aggregations"]["e"]["buckets"])))' "$TMP/agg.json")
[ "$codes" = "integrity_failed vault_denied vault_unavailable" ] && pass "SIEM có backend_request với storage_error: $codes" || fail "SIEM storage_error: '$codes'"
# _count không nhận "size" trong body. Token đã bị THU HỒI thì Vault ghi audit với auth rỗng (không
# biết là ai) — chỉ ca policy hạ quyền (token còn hợp lệ) mới có kms_client=token-profile-api.
q2="{\"query\":{\"bool\":{\"filter\":[{\"term\":{\"source\":\"vault\"}},{\"term\":{\"kms_client\":\"token-profile-api\"}},{\"term\":{\"decision\":\"deny\"}},{\"range\":{\"event_time\":{\"gte\":\"$T0\"}}}]}}}"
nd=$(docker compose exec -T opensearch curl -s -H 'Content-Type: application/json' 'http://127.0.0.1:9200/topic09-events/_count' -d "$q2" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("count", 0))')
[ "${nd:-0}" -ge 1 ] && pass "SIEM có $nd sự kiện Vault audit: token-profile-api bị từ chối vì thiếu quyền (ST3 nhìn thấy được, biết là token nào)" || fail "SIEM không có audit deny của token-profile-api"
./scripts/siem-scan.sh > "$TMP/scan.txt" 2>&1 && pass "siem-scan: $(tail -1 "$TMP/scan.txt")" || fail "siem-scan: $(tail -3 "$TMP/scan.txt" | tr '\n' ' ')"
python3 telemetry/siem_export.py --index topic09-events --sort chain_seq --tiebreak event_hash --query "{\"range\":{\"event_time\":{\"gte\":\"$T0\"}}}" 2>/dev/null > "$TMP/ev.ndjson"
grep -qE "vault:v[0-9]+:|$NAMES" "$TMP/ev.ndjson" && fail "SIEM có ciphertext hoặc họ tên" || pass "SIEM ($(wc -l < "$TMP/ev.ndjson") sự kiện trong lượt test): không ciphertext vault:vN:, không họ tên"

echo
echo "Kết quả: $FAIL FAIL"
exit "$FAIL"
