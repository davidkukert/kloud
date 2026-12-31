package config

import (
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
)

const DefaultDevEncryptionKey = "kloud-dev-insecure-encryption-key-change-in-production"

// Config aggregates runtime configuration loaded from environment variables.
type Config struct {
	S3Addr             string
	ConsoleAddr        string
	S3PublicURL        string
	S3Domain           string
	Region             string
	DatabaseURL        string
	DataDir            string
	EncryptionKey      string
	CookieSecure       bool
	CORSAllowedOrigins string
	MaxUploadSize      int64
	RootUser           string
	RootEmail          string
	RootPassword       string
	RootAccessKey      string
	RootSecretKey      string
}

// Load reads configuration from environment variables with sensible defaults.
func Load() (*Config, error) {
	maxUpload, err := getEnvInt64("KLOUD_MAX_UPLOAD_SIZE", 5*1024*1024*1024)
	if err != nil {
		return nil, err
	}
	cookieSecure, err := getEnvBool("KLOUD_COOKIE_SECURE", false)
	if err != nil {
		return nil, err
	}

	encKey := strings.TrimSpace(os.Getenv("KLOUD_ENCRYPTION_KEY"))
	if encKey == "" {
		encKey = DefaultDevEncryptionKey
		slog.Warn("KLOUD_ENCRYPTION_KEY não definida; usando chave padrão de desenvolvimento")
	}

	cfg := &Config{
		S3Addr:             getEnv("KLOUD_S3_ADDR", ":9000"),
		ConsoleAddr:        getEnv("KLOUD_CONSOLE_ADDR", ":9001"),
		S3PublicURL:        strings.TrimRight(getEnv("KLOUD_S3_PUBLIC_URL", "http://localhost:9000"), "/"),
		S3Domain:           strings.ToLower(strings.Trim(getEnv("KLOUD_S3_DOMAIN", ""), ".")),
		Region:             getEnv("KLOUD_REGION", "us-east-1"),
		DatabaseURL:        getEnv("KLOUD_DATABASE_URL", "postgres://kloud:kloud@localhost:5432/kloud?sslmode=disable"),
		DataDir:            getEnv("KLOUD_DATA_DIR", "./data"),
		EncryptionKey:      encKey,
		CookieSecure:       cookieSecure,
		CORSAllowedOrigins: getEnv("KLOUD_CORS_ALLOWED_ORIGINS", "*"),
		MaxUploadSize:      maxUpload,
		RootUser:           getEnv("KLOUD_ROOT_USER", "admin"),
		RootEmail:          getEnv("KLOUD_ROOT_EMAIL", "admin@kloud.local"),
		RootPassword:       getEnv("KLOUD_ROOT_PASSWORD", "kloudadmin123"),
		RootAccessKey:      strings.TrimSpace(os.Getenv("KLOUD_ROOT_ACCESS_KEY")),
		RootSecretKey:      strings.TrimSpace(os.Getenv("KLOUD_ROOT_SECRET_KEY")),
	}

	if (cfg.RootAccessKey == "") != (cfg.RootSecretKey == "") {
		return nil, fmt.Errorf("KLOUD_ROOT_ACCESS_KEY e KLOUD_ROOT_SECRET_KEY devem ser definidas em conjunto")
	}

	return cfg, nil
}

func getEnv(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func getEnvInt64(key string, fallback int64) (int64, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v <= 0 {
		return 0, fmt.Errorf("variável %s inválida: %q", key, raw)
	}
	return v, nil
}

func getEnvBool(key string, fallback bool) (bool, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("variável %s inválida: %q", key, raw)
	}
	return v, nil
}
