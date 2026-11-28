# Policy của việc rewrap (tuần 10 T5 — ST2, RP5, CR-08): CHỈ rewrap bằng khoá pii-enc.
#
# Rewrap = Vault giải mã ciphertext cũ và mã hoá lại bằng version khoá MỚI NHẤT, TRONG Vault —
# plaintext không bao giờ ra khỏi Vault, nên token này không đọc được salary_band.
# Dùng bởi lệnh bảo trì một lần `profile-api -rewrap` (runbook: dừng profile-api → rewrap → bật lại).
#
# Không có: encrypt/decrypt (không đọc được dữ liệu), rotate (việc của người vận hành bằng root),
# đọc cấu hình khoá, sys/*, auth/*. Tách khỏi policy profile-api để app đang chạy không có quyền này.
path "transit/rewrap/pii-enc" {
  capabilities = ["update"]
}
