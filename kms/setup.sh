#!/bin/sh
# vault-init (tuần 9 T5, tuần 10 T5 đổi sang server mode): dựng cấu hình Vault cho lab. Chạy MỘT LẦN
# mỗi lần `docker compose up`, sau khi tiến trình vault chạy và trước digester/profile-api. Chạy lại
# bao nhiêu lần cũng được (idempotent): bước nào đã có thì bỏ qua.
#
#   0. init + unseal → lần đầu: `operator init` 1 unseal key, cất vào /vault/config/unseal.key
#                      (volume vault-keys — CHỈ vault-init gắn). Các lần sau: Vault khởi động ở trạng
#                      thái sealed → đưa unseal key vào. Root token ban đầu (ngẫu nhiên) chỉ nằm trong
#                      RAM của script, đổi sang root token có ID cố định (secrets/vault/root.token)
#                      rồi bị thu hồi ngay.
#   1. audit device  → file /vault/logs/audit.log (volume vault-audit, Vector đọc) — làm SỚM để mọi
#                      thao tác sau (kể cả của chính script này) đều có dấu vết (SR-08, SR-12)
#   2. Transit       → khoá siem-digest (ed25519, ký digest SIEM, tài sản #13)
#                      khoá pii-enc     (aes256-gcm96, mã hoá salary_band từ tuần 10, tài sản #20)
#                      cả hai: không export, không cho backup dạng rõ, không cho xoá
#   3. public key    → /vault/file/siem-digest.json (volume kms-public, digester đọc để ghi kèm digest)
#   4. policy        → kms/policies/{digester,profile-api,pii-rewrap}.hcl
#   5. token         → ID lấy từ Docker secret; orphan, không policy "default", hạn 720 giờ;
#                      còn < 7 ngày thì cấp lại (server mode giữ token qua các lần khởi động lại)
#
# Lưu ý đường dẫn trong container vault-init: /vault/file = volume kms-public, /vault/config = volume
# vault-keys (hai thư mục có sẵn trong image, thuộc user vault → volume mới tự có đúng chủ).
#
# Root token chỉ dùng ở đây và trong test quản trị; app không bao giờ có root token (luật telemetry).
# Giá trị token/khoá đi vào Vault bằng cú pháp key=@file của CLI — không nằm trên dòng lệnh.
set -eu
export VAULT_ADDR="${VAULT_ADDR:-http://vault:8200}"
ROOTFILE=/run/secrets/vault_root_token
UNSEAL=/vault/config/unseal.key
TTL=720h          # < 768h (max_lease_ttl mặc định)
RENEW_BELOW=604800  # giây (7 ngày): token còn ít hơn thì cấp lại

say() { echo "vault-init: $*"; }
die() { echo "vault-init: LỖI: $*" >&2; exit 1; }
# jfield TÊN — đọc một giá trị chuỗi/mảng-một-phần-tử từ JSON trên stdin (image không có jq).
jfield() { tr -d ' \n' | sed -n "s/.*\"$1\":\[*\"\([^\"]*\)\".*/\1/p"; }

# --- 0a. init (chỉ lần đầu, khi volume vault-data còn trống)
set +e; vault operator init -status >/dev/null 2>&1; rc=$?; set -e
ROOT0=
case $rc in
  0) say "Vault đã init (dữ liệu trong volume vault-data)" ;;
  2)
    umask 077
    out=$(vault operator init -key-shares=1 -key-threshold=1 -format=json) || die "operator init thất bại"
    key=$(printf '%s' "$out" | jfield unseal_keys_b64)
    ROOT0=$(printf '%s' "$out" | jfield root_token)
    [ -n "$key" ] && [ -n "$ROOT0" ] || die "không đọc được kết quả init"
    printf '%s' "$key" > "$UNSEAL.tmp"
    mv -f "$UNSEAL.tmp" "$UNSEAL"
    unset out key
    say "init Vault: 1 unseal key → volume vault-keys (quyền 600)"
    ;;
  *) die "không hỏi được trạng thái init của Vault ($VAULT_ADDR)" ;;
esac

# --- 0b. unseal (mỗi lần Vault khởi động lại đều sealed)
set +e; vault status >/dev/null 2>&1; rc=$?; set -e
case $rc in
  0) say "Vault đang unsealed" ;;
  2)
    [ -s "$UNSEAL" ] || die "Vault sealed nhưng thiếu unseal key (mất volume vault-keys?)"
    vault write sys/unseal key=@"$UNSEAL" >/dev/null || die "unseal thất bại"
    say "unseal Vault bằng key trong volume vault-keys"
    ;;
  *) die "không hỏi được trạng thái seal của Vault" ;;
esac
i=0
until vault status >/dev/null 2>&1; do
  i=$((i + 1)); [ $i -le 30 ] || die "Vault chưa active sau 30 s"; sleep 1
done

# --- 0c. root token cố định. Hợp lệ sẵn → dùng. Không thì cần một root token tạm: vừa init thì là
#         ROOT0; không thì sinh bằng unseal key (`generate-root`, đường "break-glass" của Vault —
#         dùng khi cấp lại root.token hoặc khi lần chạy trước dừng giữa chừng).
gen_root() {
  vault operator generate-root -cancel >/dev/null 2>&1 || true
  st=$(vault operator generate-root -init -format=json) || die "generate-root -init thất bại"
  nonce=$(printf '%s' "$st" | jfield nonce)
  otp=$(printf '%s' "$st" | jfield otp)
  enc=$(vault write -format=json sys/generate-root/update nonce="$nonce" key=@"$UNSEAL" | jfield encoded_token)
  [ -n "$enc" ] || die "generate-root không trả token"
  vault operator generate-root -decode="$enc" -otp="$otp"
}
if VAULT_TOKEN=$(cat "$ROOTFILE") vault token lookup >/dev/null 2>&1; then
  say "root token cố định (secrets/vault/root.token) hợp lệ"
else
  [ -n "$ROOT0" ] || { ROOT0=$(gen_root); say "sinh root token tạm bằng unseal key (generate-root)"; }
  VAULT_TOKEN=$ROOT0 vault write auth/token/create-orphan id=@"$ROOTFILE" policies=root \
    display_name=lab-root >/dev/null || die "không tạo được root token cố định"
  VAULT_TOKEN=$ROOT0 vault token revoke -self >/dev/null
  say "tạo root token cố định; root token tạm đã bị thu hồi"
fi
unset ROOT0
VAULT_TOKEN=$(cat "$ROOTFILE")
export VAULT_TOKEN

# --- 1. audit device. mode=0644: Vector đọc được (Vector bỏ mọi capability nên root trong Vector
#        cũng không vượt được quyền file). Vault mặc định HMAC mọi chuỗi bí mật trong audit log
#        (token, input/plaintext/ciphertext/signature) — không có giá trị thô nào trong file.
if vault audit list 2>/dev/null | grep -q '^file/'; then
  say "audit device file/ đã bật"
else
  vault audit enable -path=file file file_path=/vault/logs/audit.log mode=0644 >/dev/null
  say "bật audit device file/ → /vault/logs/audit.log"
fi

# --- 2. Transit + 2 khoá
if vault secrets list 2>/dev/null | grep -q '^transit/'; then
  say "secrets engine transit/ đã bật"
else
  vault secrets enable transit >/dev/null
  say "bật secrets engine transit/"
fi

mkkey() { # mkkey TÊN KIỂU DERIVED(true|false)
  if vault read transit/keys/"$1" >/dev/null 2>&1; then
    # derived chỉ đặt được lúc tạo khoá: khoá cũ khác kiểu thì DỪNG, không tự xoá khoá.
    d=$(vault read -field=derived transit/keys/"$1")
    [ "$d" = "$3" ] || die "khoá $1 có derived=$d, cần $3 — xem kms/README.md (tạo lại khoá chỉ khi chưa có dữ liệu)"
    say "khoá $1 đã có"
  else
    vault write -f transit/keys/"$1" type="$2" derived="$3" exportable=false allow_plaintext_backup=false >/dev/null
    say "tạo khoá $1 ($2, derived=$3, không export)"
  fi
  # deletion_allowed mặc định false; đặt lại cho chắc (T7: không ai xoá được khoá qua API).
  vault write transit/keys/"$1"/config deletion_allowed=false >/dev/null
}
mkkey siem-digest ed25519 false
# pii-enc là khoá DẪN XUẤT (tuần 10): mỗi lần gọi kèm context = "topic09/profile/v1|<user_id>|<trường>",
# Vault dẫn ra một khoá con riêng (HKDF) cho đúng ô dữ liệu đó → ciphertext bị gắn vào bản ghi và
# trường: chép ciphertext lương của người này sang người khác (hay sang trường khác) thì giải mã lỗi
# "message authentication failed". Không dùng associated_data (AAD) vì transit/rewrap không nhận
# AAD; context thì encrypt, decrypt và rewrap đều nhận (đã thử 2026-11-28).
mkkey pii-enc aes256-gcm96 true

# --- 3. public key của siem-digest (mọi version). Ghi file tạm rồi mv để digester không đọc phải file dở.
vault read -format=json transit/keys/siem-digest > /vault/file/.siem-digest.json.tmp
mv -f /vault/file/.siem-digest.json.tmp /vault/file/siem-digest.json
say "ghi public key siem-digest → kms-public/siem-digest.json"
#     Lịch sử (chỉ ghi thêm): mỗi "đời Vault" (dev ở tuần 9, server từ tuần 10) có khoá riêng nhưng
#     đều bắt đầu từ "v1". Người kiểm (chain_check, verify-chain) tin một public key nếu nó từng được
#     vault-init công bố ở đây — digest ký bằng khoá của đời Vault trước vẫn kiểm được.
H=/vault/file/siem-digest.history.jsonl
touch "$H"
for pk in $(grep -o '"public_key": *"[^"]*"' /vault/file/siem-digest.json | sed 's/.*: *"\(.*\)"/\1/'); do
  if ! grep -qF "\"$pk\"" "$H"; then
    printf '{"public_key":"%s","published":"%s"}\n' "$pk" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$H"
    say "thêm public key mới vào lịch sử siem-digest.history.jsonl"
  fi
done

# --- 4. policy
for p in digester profile-api pii-rewrap; do
  vault policy write "$p" /kms/policies/"$p".hcl >/dev/null
  say "policy $p ← kms/policies/$p.hcl"
done

# --- 5. token với ID cố định (đọc từ Docker secret)
mktoken() { # mktoken TÊN POLICY FILE_SECRET
  ttl=$(vault write -field=ttl auth/token/lookup token=@"$3" 2>/dev/null || true)
  if [ -n "$ttl" ] && [ "$ttl" -gt "$RENEW_BELOW" ]; then
    say "token $1 đã có (còn $((ttl / 3600)) giờ)"
    return
  fi
  if [ -n "$ttl" ]; then
    vault write auth/token/revoke token=@"$3" >/dev/null
    say "token $1 còn dưới 7 ngày → thu hồi, cấp lại"
  fi
  vault write auth/token/create-orphan id=@"$3" policies="$2" no_default_policy=true \
    display_name="$1" ttl="$TTL" explicit_max_ttl="$TTL" renewable=false >/dev/null
  say "tạo token $1 (policy $2, hạn $TTL)"
}
mktoken digester digester /run/secrets/vault_token_digester
mktoken profile-api profile-api /run/secrets/vault_token_profile
mktoken pii-rewrap pii-rewrap /run/secrets/vault_token_rewrap

say "xong"
