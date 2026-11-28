// Lệnh profile-api: backend hồ sơ nhân viên của lab Topic 09 (kiểm quyền mức thuộc tính từ tuần 7,
// Secure Storage từ tuần 10).
//
// Chạy server:            profile-api
// Kiểm sức khoẻ (Docker): profile-api -healthcheck
// Bảo trì sau khi xoay khoá pii-enc (ST2, runbook): dừng profile-api rồi
//
//	docker compose run --rm profile-rewrap        # = profile-api -rewrap, token CHỈ có quyền rewrap
//
// Cấu hình (biến môi trường, không có giá trị bí mật nào):
//
//	VAULT_ADDR        http://vault:8200 (ghi cứng trong compose)
//	VAULT_KEY_NAME    pii-enc
//	VAULT_TOKEN_FILE  /run/secrets/vault_token_profile (Docker secret — luật 8)
//	DATA_FILE         /data/profiles.json (volume profile-data)
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"topic09-lab/workloads/fixtures"
	"topic09-lab/workloads/internal/profiles"
	"topic09-lab/workloads/internal/service"
	"topic09-lab/workloads/internal/transit"
)

func main() {
	healthcheck := flag.Bool("healthcheck", false, "gọi /healthz rồi thoát với mã 0 (khoẻ) hoặc 1")
	rewrap := flag.Bool("rewrap", false, "bảo trì: rewrap mọi ciphertext lên version khoá pii-enc mới nhất rồi thoát")
	flag.Parse()

	cfg := service.ConfigFromEnv("profile-api", ":8082")
	if *healthcheck {
		os.Exit(service.Healthcheck(cfg.Addr))
	}
	logger := service.NewLogger(os.Stdout, cfg.Name)

	vc := &transit.Client{
		Addr:      os.Getenv("VAULT_ADDR"),
		Key:       os.Getenv("VAULT_KEY_NAME"),
		TokenFile: os.Getenv("VAULT_TOKEN_FILE"),
		HTTP:      transit.NewHTTPClient(2 * time.Second),
	}
	dataFile := os.Getenv("DATA_FILE")
	if vc.Addr == "" || vc.Key == "" || vc.TokenFile == "" || dataFile == "" {
		logger.Error("config invalid", "error", "missing VAULT_ADDR, VAULT_KEY_NAME, VAULT_TOKEN_FILE or DATA_FILE")
		os.Exit(1)
	}
	unlock, err := profiles.LockData(filepath.Dir(dataFile))
	if err != nil {
		logger.Error("data dir locked", "error", "data_locked") // profile-api khác hoặc -rewrap đang chạy
		os.Exit(1)
	}
	defer unlock()

	if *rewrap {
		code := runRewrap(logger, dataFile, vc)
		unlock()
		os.Exit(code)
	}

	// Lần khởi động đầu phải gọi Vault để seed; vault-init đã xong trước (depends_on) nhưng vẫn thử
	// lại ngắn khi Vault chưa sẵn sàng. Lỗi khác (bị từ chối, file hỏng) → dừng ngay.
	var store *profiles.Store
	var how string
	for attempt := 1; ; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		store, how, err = profiles.Open(ctx, dataFile, fixtures.Profiles, vc.Key, vc)
		cancel()
		if err == nil || !errors.Is(err, transit.ErrUnavailable) || attempt == 10 {
			break
		}
		time.Sleep(2 * time.Second)
	}
	if err != nil {
		logger.Error("store open failed", "error", errCode(err))
		unlock()
		os.Exit(1)
	}
	logger.Info("store ready", "store", how) // "seeded" (lần đầu) hoặc "loaded"
	if err := service.Run(cfg, service.NewHandler(cfg.Name, "/profile", logger, store.Register), logger); err != nil {
		logger.Error("server stopped", "error", err.Error())
		unlock()
		os.Exit(1)
	}
}

// runRewrap: lệnh bảo trì. Chỉ in số bản ghi và version khoá — không bao giờ in dữ liệu.
func runRewrap(logger *slog.Logger, dataFile string, rw profiles.Rewrapper) int {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	before, after, err := profiles.Rewrap(ctx, dataFile, os.Getenv("VAULT_KEY_NAME"), rw)
	if err != nil {
		logger.Error("rewrap failed", "error", errCode(err))
		return 1
	}
	logger.Info("rewrap done", "records", after.Records, "fields", after.Fields,
		"version_before_min", before.MinVersion, "version_before_max", before.MaxVersion,
		"version_after_min", after.MinVersion, "version_after_max", after.MaxVersion)
	return 0
}

// errCode: mã lỗi cố định cho log (không in thông báo lỗi gốc — giữ log gọn, ổn định cho SIEM).
func errCode(err error) string {
	for _, e := range []error{transit.ErrUnavailable, transit.ErrDenied, transit.ErrNoToken,
		transit.ErrBadResponse, transit.ErrIntegrity, profiles.ErrWrite, profiles.ErrCorrupt} {
		if errors.Is(err, e) {
			return e.Error()
		}
	}
	return "seed_invalid"
}
