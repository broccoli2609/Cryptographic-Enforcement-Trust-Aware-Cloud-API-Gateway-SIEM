# Một Dockerfile build cho cả hai backend; docker-compose truyền tên qua build arg SERVICE.

# Giai đoạn 1: biên dịch ra một file chạy tĩnh (không cần thư viện C).
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY . .
ARG SERVICE
RUN test -n "$SERVICE" \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/app ./cmd/${SERVICE} \
 && mkdir -p /out/data

# Giai đoạn 2: image chạy chỉ chứa file chạy — không shell, không trình quản lý gói,
# chạy bằng user không phải root. Ít thứ bên trong = ít thứ để kẻ tấn công lợi dụng.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/app /app
# Tuần 10 (Secure Storage): /data thuộc uid 65532 (nonroot), quyền 700. Volume profile-data gắn vào
# đây lần đầu sẽ COPY quyền này từ image — nếu không, volume thuộc root và profile-api (65532) không
# ghi được. Image orders-api cũng có thư mục rỗng này (dùng chung Dockerfile) — vô hại.
COPY --from=build --chown=65532:65532 --chmod=700 /out/data /data
USER nonroot:nonroot
ENTRYPOINT ["/app"]
