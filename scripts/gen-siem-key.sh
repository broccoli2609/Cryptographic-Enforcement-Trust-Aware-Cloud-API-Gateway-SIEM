#!/usr/bin/env bash
# Tuần 10 T5 — khoá HMAC giả danh của SIEM (tài sản #14) thành Docker secret secrets/siem/hmac.key
# (luật 8, ST4, RS4): Vector đọc bằng secret backend "directory" (SECRET[siem.siem_hmac_key] trong
# VRL), không còn qua biến môi trường SIEM_HMAC_KEY.
#
#   - Đã có secrets/siem/hmac.key           → giữ nguyên.
#   - Chưa có, .env còn dòng SIEM_HMAC_KEY= → CHUYỂN đúng giá trị đó sang file (principal_hash cũ và
#                                              mới vẫn nối được với nhau), rồi xoá dòng khỏi .env.
#   - Chưa có cả hai (máy sạch, DS6)        → sinh 32 byte ngẫu nhiên (64 ký tự hex).
#
# Quyền 644 trong thư mục 700 như secrets/vault/ (Vector đọc secret qua bind mount).
# Không in giá trị khoá — chỉ in độ dài + 12 ký tự đầu của SHA-256 (redact).
set -euo pipefail
. "$(dirname "$0")/lib/common.sh"

DIR="$ROOT/secrets/siem"
F="$DIR/hmac.key"
mkdir -p "$DIR"
chmod 700 "$ROOT/secrets" "$DIR"

if [ -s "$F" ]; then
  echo "  giữ nguyên  secrets/siem/hmac.key ($(redact hmac "$(cat "$F")"))"
else
  tmp=$(mktemp "$DIR/.hmac.XXXXXX")
  old=$(grep -E '^SIEM_HMAC_KEY=' "$ROOT/.env" 2>/dev/null | tail -1 | cut -d= -f2- || true)
  if [ -n "$old" ]; then
    printf '%s' "$old" > "$tmp"
    how="chuyển từ .env"
  else
    printf '%s' "$(openssl rand -hex 32)" > "$tmp"
    how="sinh mới"
  fi
  # ≥ 32 ký tự (Vector bỏ sự kiện nếu ngắn hơn) và chỉ chữ-số/-/_ : Vector chèn khoá vào chuỗi VRL
  # lúc nạp cấu hình (SECRET[…]), dấu nháy hay \ trong khoá sẽ làm hỏng chương trình VRL.
  grep -qE '^[A-Za-z0-9_-]{32,}$' "$tmp" || { rm -f "$tmp"; die "khoá HMAC phải ≥ 32 ký tự chữ-số (-, _ được phép)"; }
  chmod 644 "$tmp"
  mv -f "$tmp" "$F"
  echo "  đã tạo      secrets/siem/hmac.key — $how ($(redact hmac "$(cat "$F")"))"
fi

# Dòng SIEM_HMAC_KEY trong .env không còn dùng → xoá (giữ quyền 600 của .env). Chỉ xoá khi giá trị
# trùng file — không bao giờ làm mất một khoá chưa được chép.
if grep -qE '^SIEM_HMAC_KEY=' "$ROOT/.env" 2>/dev/null; then
  if [ "$(grep -E '^SIEM_HMAC_KEY=' "$ROOT/.env" | tail -1 | cut -d= -f2-)" = "$(cat "$F")" ]; then
    tmp=$(mktemp "$ROOT/.env.XXXXXX")
    chmod 600 "$tmp"
    grep -vE '^SIEM_HMAC_KEY=' "$ROOT/.env" > "$tmp" || true
    mv -f "$tmp" "$ROOT/.env"
    echo "  đã xoá      dòng SIEM_HMAC_KEY khỏi .env (giá trị đã nằm trong secrets/siem/hmac.key)"
  else
    echo "  CẢNH BÁO    .env còn SIEM_HMAC_KEY KHÁC với secrets/siem/hmac.key — không tự xoá, hãy kiểm tay" >&2
  fi
fi
ls -l "$DIR" | sed 1d | awk '{print "  " $1, $NF}'
