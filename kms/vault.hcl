# Cấu hình Vault server mode (tuần 10 T5) — thay chế độ dev của tuần 9.
#
# Vì sao bỏ dev: Vault dev giữ mọi thứ trong RAM. Khoá pii-enc mất khi Vault khởi động lại thì mọi
# salary_band đã mã hoá trên volume profile-data KHÔNG giải mã được nữa (mất dữ liệu). Server mode
# lưu khoá (đã được Vault mã hoá bằng khoá gốc) vào volume vault-data; lúc khởi động Vault ở trạng
# thái "sealed" cho tới khi vault-init đưa unseal key vào (kms/setup.sh).
#
# Lab dùng Shamir 1 phần (1 unseal key) do vault-init cất trong volume vault-keys — production
# dùng auto-unseal bằng KMS/HSM của cloud (DS5), không để unseal key cùng máy với dữ liệu.

# Storage "file": mỗi mục là một file trong /vault/file (volume vault-data). Nội dung đã được Vault
# mã hoá bằng barrier key (AES-256-GCM) — đọc trộm volume không thấy khoá Transit dạng rõ.
storage "file" {
  path = "/vault/file"
}

# Chỉ nghe trong mạng topic09-kms (internal, không "ports"). Không TLS: cùng cách với OPA và
# OpenSearch (bảo vệ bằng vị trí mạng) — rủi ro còn lại của RC6, ghi trong báo cáo.
listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_disable = true
}

api_addr = "http://vault:8200"

# Container bỏ mọi capability (cap_drop: ALL) nên không có IPC_LOCK để khoá bộ nhớ (mlock).
# Hệ quả: bộ nhớ của Vault có thể bị swap ra đĩa — chấp nhận ở lab (WSL không bật swap file riêng).
disable_mlock = true

ui = false
