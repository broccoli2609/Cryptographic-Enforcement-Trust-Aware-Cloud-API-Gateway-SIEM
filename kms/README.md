# kms/ — Vault Transit của lab (tuần 9–10)

Vault 2.1.2 **server mode** (từ tuần 10; tuần 9 là dev mode) chỉ ở mạng `topic09-kms` (internal),
không có cổng ra host. Storage `file` trong volume `vault-data` (Vault tự mã hoá bằng barrier key),
nên khoá **sống qua các lần khởi động lại**. Giữ 2 khoá Transit **không export**, mỗi khoá một việc
(CR, "một khoá một mục đích"):

| Khoá | Kiểu | Dùng cho | Ai được dùng | Policy |
|---|---|---|---|---|
| `siem-digest` (tài sản #13) | ed25519 | ký digest của hash chain SIEM (M7, SR-09) | digester | `policies/digester.hcl` — chỉ `transit/sign/siem-digest` |
| `pii-enc` (tài sản #20) | aes256-gcm96, **derived** | mã hoá `salary_band` + `display_name` của profile-api (M9, SR-13) | profile-api | `policies/profile-api.hcl` — chỉ `transit/encrypt/pii-enc` + `transit/decrypt/pii-enc` |
| (cùng `pii-enc`) | | rewrap sau khi xoay khoá (ST2) | lệnh bảo trì `profile-rewrap` | `policies/pii-rewrap.hcl` — chỉ `transit/rewrap/pii-enc` |

Cả hai khoá: `exportable=false`, `allow_plaintext_backup=false`, `deletion_allowed=false` (kể cả root
cũng không xoá được qua API). Token của app tạo với `no_default_policy=true` — không có cả
`lookup-self`/`renew-self`.

**`pii-enc` là khoá dẫn xuất (derived)**: mỗi lời gọi kèm `context` = `topic09/profile/v1|<user_id>|<trường>`,
Vault dẫn ra khoá con riêng (HKDF) cho đúng ô dữ liệu. Chép ciphertext của người này sang bản ghi
khác (hay sang trường khác) thì Vault báo `message authentication failed` → profile-api trả 503
`integrity_failed`. Không dùng `associated_data` (AAD) vì `transit/rewrap` của Vault 2.1 không nhận
AAD (đã thử 28/11: 400); `context` thì encrypt, decrypt và rewrap đều nhận.

## File

| File | Việc |
|---|---|
| `vault.hcl` | cấu hình server mode: storage `file` (`/vault/file` = volume `vault-data`), listener 8200 không TLS (mạng internal), `disable_mlock` (container không có `IPC_LOCK`) |
| `setup.sh` | container `vault-init` (chạy một lần mỗi `make up`, idempotent): init/unseal → root token cố định → audit device → Transit + 2 khoá → public key → 3 policy → 3 token app |
| `policies/*.hcl` | 3 policy quyền tối thiểu (digester, profile-api, pii-rewrap) |

## Init, unseal, root token

- **Lần đầu** (volume `vault-data` trống): `vault operator init -key-shares=1 -key-threshold=1`. Unseal
  key ghi vào `/vault/config/unseal.key` của volume `vault-keys` (quyền 600, **chỉ `vault-init` gắn
  volume này**). Root token ngẫu nhiên do init sinh chỉ nằm trong RAM của script: dùng nó tạo root
  token có ID cố định (`secrets/vault/root.token`) rồi **thu hồi ngay**.
- **Mỗi lần Vault khởi động lại**: Vault ở trạng thái *sealed* — mọi lệnh Transit lỗi, digester và
  profile-api từ chối (fail-closed). `docker compose up vault-init` đưa unseal key vào.
- **Root token cố định không còn hợp lệ** (đổi `root.token` bằng `--rotate`, hoặc lần chạy trước dừng
  giữa chừng): `setup.sh` sinh root token tạm bằng unseal key (`operator generate-root`, đường
  "break-glass" của Vault), tạo lại root token cố định, thu hồi root token tạm.
- Healthcheck của `vault` coi *sealed* là healthy (`?sealedcode=200&uninitcode=200`): nếu không,
  `vault-init` (cần Vault healthy mới chạy) và việc unseal sẽ chờ nhau mãi.

## Secret (không bao giờ commit)

`./scripts/gen-vault-secrets.sh` (hoặc `make vault-secrets`) sinh 4 token ngẫu nhiên 192 bit vào
`secrets/vault/` (thư mục 700, file 644 — giống `envoy.key`, vì container chạy uid khác chủ file):
`root.token` (vault-init, test quản trị), `digester.token` (digester), `profile-api.token`
(profile-api), `rewrap.token` (profile-rewrap). Container đọc chúng ở `/run/secrets/…` (Docker
secrets) — **không** qua biến môi trường (luật 8, ST4). Container `vault` không nhận secret nào.

Token app tạo với **đúng ID trong file** (`auth/token/create-orphan id=@file`), hạn 720 giờ; server
mode giữ token qua restart, `setup.sh` cấp lại khi còn dưới 7 ngày. Đánh đổi: Vault cảnh báo token có
ID tự đặt được băm bằng SHA-1 (thay cho HMAC-SHA256) khi làm khoá tra cứu nội bộ — chấp nhận cho lab
(`decisions.md` 2026-11-21).

## Public key của `siem-digest`

`setup.sh` ghi `kms-public/siem-digest.json` (đầu ra `vault read transit/keys/siem-digest`) và **ghi
thêm** mọi public key mới vào `kms-public/siem-digest.history.jsonl`. Mỗi "đời Vault" (dev tuần 9,
server từ tuần 10) có khoá riêng nhưng đều bắt đầu từ `v1`; người kiểm (`telemetry/chain_check.py`,
`verify-chain`) tin một public key nếu nó từng được `vault-init` công bố — digest cũ vẫn kiểm được.

## Audit device

`file` → `/vault/logs/audit.log` (volume `vault-audit`, mode 0644), Vector đọc bằng source `file`
(`norm_vault`). Vault HMAC mọi chuỗi bí mật trước khi ghi (token, input, plaintext, ciphertext,
context, signature); Vector còn bỏ hẳn các khối đó, chỉ giữ ai / làm gì / kết quả:

| Trường SIEM | Lấy từ audit | Ghi chú |
|---|---|---|
| `kms_path` | `request.path` | ví dụ `transit/sign/siem-digest`, `transit/decrypt/pii-enc` |
| `kms_operation` | `request.operation` | `update`, `read`, `list`… |
| `kms_client` | `auth.display_name` | `token-digester`, `token-profile-api`, `token-pii-rewrap`, `token-lab-root` |
| `kms_policies` | `auth.token_policies` | nối bằng dấu phẩy |
| `decision` / `decision_reason` | `error` | `ok`, `permission_denied`, `invalid_token`, `vault_error` |
| `kms_calls` | — | 1 với `transit/…`, 0 với `sys/…`, `auth/…` |
| `kms_key_version` | `response.data.key_version` | chỉ khi có |

Stdout của Vault **không** vào SIEM (luật telemetry). Từ server mode, stdout không còn in root token
(chỉ có dòng `core: root token generated` lúc init, không có giá trị).

## Xoay `pii-enc` + rewrap (runbook, ST2)

```bash
# 1. xoay (người vận hành, root)
docker compose run --rm --no-deps --entrypoint sh vault-init -c \
  'VAULT_ADDR=http://vault:8200 VAULT_TOKEN=$(cat /run/secrets/vault_root_token) vault write -f transit/keys/pii-enc/rotate'
# 2. bản ghi cũ vẫn đọc được ngay (Vault giữ mọi version); bản ghi mới dùng version mới
# 3. rewrap trong cửa sổ bảo trì (token chỉ có quyền rewrap; profile-api đang chạy thì lệnh từ chối)
docker compose stop profile-api && docker compose run --rm profile-rewrap && docker compose start profile-api
```

## Kiểm

```bash
make kms-test       # 2 khoá đúng thuộc tính; token digester/profile-api chỉ làm được đúng việc của mình
make storage-test   # ST1–ST4 + FI-4 (tuần 10): ciphertext trên đĩa, tráo ciphertext, Vault sealed/treo,
                    # token thu hồi / policy hạ quyền → 503, rotate + rewrap, không secret trong env
```

## Giới hạn (residual risk)

- Unseal key (volume `vault-keys`) nằm cùng máy với dữ liệu đã mã hoá (`vault-data`): kẻ đọc được
  CẢ HAI volume (A4 có quyền Docker/root trên máy) giải được storage của Vault → lấy được `pii-enc`.
  Production: auto-unseal bằng KMS/HSM của cloud (AWS KMS, Azure Key Vault, GCP KMS — DS5), unseal key
  không bao giờ nằm cạnh dữ liệu. So với dev mode (khoá chỉ trong RAM), server mode đổi "mất dữ liệu
  khi restart" lấy "khoá nằm trên đĩa đã mã hoá".
- Listener không TLS: bảo vệ bằng mạng `topic09-kms` internal (cùng cách OPA, OpenSearch) — RC6.
- `disable_mlock`: bộ nhớ của Vault có thể bị swap ra đĩa.
- Ai có `secrets/vault/digester.token` ký được digest giả; ai có `profile-api.token` giải mã được
  `salary_band` — tới khi token bị thu hồi (`--rotate` + `vault token revoke`).
- `--rotate` cấp token mới nhưng token cũ còn hiệu lực tới khi hết hạn: thu hồi bằng root
  (`vault list auth/token/accessors` → `vault token revoke -accessor …`).
