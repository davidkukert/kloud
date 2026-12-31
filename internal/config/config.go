package config

import (
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"
)

const DefaultDevEncryptionKey = "kloud-dev-insecure-encryption-key-change-in-production"

// Config aggregates runtime configuration loaded from environment variables.
type Config struct {
	S3Addr             string
	ConsoleAddr        string
	S3PublicURL        string
	ConsolePublicURL   string
	S3Domain           string
	WebsiteDomain      string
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
	LifecycleInterval  time.Duration
	GCInterval         time.Duration
	GCGracePeriod      time.Duration
	ScrubInterval      time.Duration
	AuditRetentionDays int
	DefaultSSE         string
	DefaultCompression string
	DedupEnabled       bool
	MetricsEnabled     bool
	TrustedProxies     []string
	TLSCertFile        string
	TLSKeyFile         string
	ACMEDomains        []string
	ACMECacheDir       string
	ACMEEmail          string
	LoginMaxAttempts   int
	LoginWindow        time.Duration
	S3RateLimitRPS     float64
	S3RateLimitBurst   int
	OIDCIssuer            string
	OIDCClientID          string
	OIDCClientSecret      string
	OIDCRedirectURL       string
	OIDCPostLogoutURL     string
	OIDCProviderName      string
	OIDCOnly              bool
	OIDCAdminPermission   string
	OIDCAudience          string
	OIDCSessionTTL        time.Duration
	BillingCurrency       string
	BillingDueDays        int
	UsageSnapshotInterval time.Duration
	BillingCheckInterval  time.Duration
	BillingWebhookURL       string
	BillingWebhookSecret    string
	CustomDomainCNAMETarget string
	ACMEAutoCustomDomains   bool

	// Self-service & transactional mailer
	SignupEnabled            bool
	RequireEmailVerification bool
	MailDriver               string
	MailFrom                 string
	SMTPHost                 string
	SMTPPort                 int
	SMTPUser                 string
	SMTPPass                 string
	SMTPTLS                  string
	ResendAPIKey             string
	ResendBaseURL            string

	// Payment gateway (Pix / Card)
	PaymentProvider      string
	PaymentWebhookSecret string
	AsaasAPIKey          string
	AsaasBaseURL         string
	AsaasWebhookSecret   string
	StripeSecretKey      string
	StripeBaseURL        string
	StripeWebhookSecret  string
	PixMerchantKey       string
	PixMerchantName      string
	PixMerchantCity      string

	// Security & hardening
	AllowPrivateTargets   bool
	MetricsToken          string
	AllowInsecureDefaults bool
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
	lifecycleInterval, err := getEnvDuration("KLOUD_LIFECYCLE_INTERVAL", 15*time.Minute)
	if err != nil {
		return nil, err
	}
	gcInterval, err := getEnvDuration("KLOUD_GC_INTERVAL", 1*time.Hour)
	if err != nil {
		return nil, err
	}
	gcGracePeriod, err := getEnvDuration("KLOUD_GC_GRACE_PERIOD", 1*time.Hour)
	if err != nil {
		return nil, err
	}
	scrubInterval, err := getEnvDuration("KLOUD_SCRUB_INTERVAL", 24*time.Hour)
	if err != nil {
		return nil, err
	}
	auditRetentionDays, err := getEnvInt64("KLOUD_AUDIT_RETENTION_DAYS", 90)
	if err != nil {
		return nil, err
	}
	metricsEnabled, err := getEnvBool("KLOUD_METRICS_ENABLED", true)
	if err != nil {
		return nil, err
	}
	dedupEnabled, err := getEnvBool("KLOUD_DEDUP_ENABLED", false)
	if err != nil {
		return nil, err
	}
	loginMaxAttempts, err := getEnvInt64("KLOUD_LOGIN_MAX_ATTEMPTS", 10)
	if err != nil {
		return nil, err
	}
	loginWindow, err := getEnvDuration("KLOUD_LOGIN_WINDOW", 5*time.Minute)
	if err != nil {
		return nil, err
	}
	s3RPS, err := getEnvFloat("KLOUD_S3_RATE_LIMIT_RPS", 0)
	if err != nil {
		return nil, err
	}
	s3Burst, err := getEnvInt64("KLOUD_S3_RATE_LIMIT_BURST", 50)
	if err != nil {
		return nil, err
	}
	billingDueDays, err := getEnvInt64("KLOUD_BILLING_DUE_DAYS", 10)
	if err != nil {
		return nil, err
	}
	usageSnapshotInterval, err := getEnvDuration("KLOUD_USAGE_SNAPSHOT_INTERVAL", 1*time.Hour)
	if err != nil {
		return nil, err
	}
	billingCheckInterval, err := getEnvDuration("KLOUD_BILLING_CHECK_INTERVAL", 1*time.Hour)
	if err != nil {
		return nil, err
	}
	acmeAutoCustomDomains, err := getEnvBool("KLOUD_ACME_AUTO_CUSTOM_DOMAINS", false)
	if err != nil {
		return nil, err
	}
	signupEnabled, err := getEnvBool("KLOUD_SIGNUP_ENABLED", true)
	if err != nil {
		return nil, err
	}
	requireEmailVerification, err := getEnvBool("KLOUD_REQUIRE_EMAIL_VERIFICATION", false)
	if err != nil {
		return nil, err
	}
	smtpPort, err := getEnvInt64("KLOUD_SMTP_PORT", 587)
	if err != nil {
		return nil, err
	}

	defaultSSE := strings.TrimSpace(os.Getenv("KLOUD_DEFAULT_SSE"))
	if defaultSSE != "" && defaultSSE != "AES256" {
		return nil, fmt.Errorf("variável KLOUD_DEFAULT_SSE inválida: %q (use '' ou 'AES256')", defaultSSE)
	}
	defaultComp := strings.TrimSpace(os.Getenv("KLOUD_DEFAULT_COMPRESSION"))
	if defaultComp != "" && defaultComp != "zstd" {
		return nil, fmt.Errorf("variável KLOUD_DEFAULT_COMPRESSION inválida: %q (use '' ou 'zstd')", defaultComp)
	}

	smtpHost := strings.TrimSpace(os.Getenv("KLOUD_SMTP_HOST"))
	resendAPIKey := strings.TrimSpace(os.Getenv("KLOUD_RESEND_API_KEY"))
	mailDriver := strings.ToLower(strings.TrimSpace(os.Getenv("KLOUD_MAIL_DRIVER")))
	if mailDriver == "" {
		switch {
		case resendAPIKey != "":
			mailDriver = "resend"
		case smtpHost != "":
			mailDriver = "smtp"
		default:
			mailDriver = "log"
		}
	}
	switch mailDriver {
	case "log", "smtp", "resend":
	default:
		return nil, fmt.Errorf("variável KLOUD_MAIL_DRIVER inválida: %q (use 'log', 'smtp' ou 'resend')", mailDriver)
	}
	smtpTLS := strings.ToLower(getEnv("KLOUD_SMTP_TLS", "starttls"))
	switch smtpTLS {
	case "starttls", "tls", "none":
	default:
		return nil, fmt.Errorf("variável KLOUD_SMTP_TLS inválida: %q (use 'starttls', 'tls' ou 'none')", smtpTLS)
	}

	asaasAPIKey := strings.TrimSpace(os.Getenv("KLOUD_ASAAS_API_KEY"))
	stripeSecretKey := strings.TrimSpace(os.Getenv("KLOUD_STRIPE_SECRET_KEY"))
	paymentProvider := strings.ToLower(strings.TrimSpace(os.Getenv("KLOUD_PAYMENT_PROVIDER")))
	if paymentProvider == "" {
		switch {
		case asaasAPIKey != "":
			paymentProvider = "asaas"
		case stripeSecretKey != "":
			paymentProvider = "stripe"
		default:
			paymentProvider = "simulated"
		}
	}
	switch paymentProvider {
	case "simulated", "asaas", "stripe":
	default:
		return nil, fmt.Errorf("variável KLOUD_PAYMENT_PROVIDER inválida: %q (use 'simulated', 'asaas' ou 'stripe')", paymentProvider)
	}

	encKey := strings.TrimSpace(os.Getenv("KLOUD_ENCRYPTION_KEY"))
	if encKey == "" {
		encKey = DefaultDevEncryptionKey
		slog.Warn("KLOUD_ENCRYPTION_KEY não definida; usando chave padrão de desenvolvimento")
	}

	paymentWebhookSecret := strings.TrimSpace(os.Getenv("KLOUD_PAYMENT_WEBHOOK_SECRET"))
	if paymentWebhookSecret == "" && paymentProvider == "simulated" {
		paymentWebhookSecret = encKey + ":simulated-payments"
	}

	oidcSessionTTL, err := getEnvDuration("KLOUD_OIDC_SESSION_TTL", 8*time.Hour)
	if err != nil {
		return nil, err
	}
	oidcIssuer := strings.TrimRight(strings.TrimSpace(os.Getenv("KLOUD_OIDC_ISSUER")), "/")
	oidcClientID := strings.TrimSpace(os.Getenv("KLOUD_OIDC_CLIENT_ID"))
	oidcClientSecret := strings.TrimSpace(os.Getenv("KLOUD_OIDC_CLIENT_SECRET"))
	oidcEnabled := oidcIssuer != "" && oidcClientID != "" && oidcClientSecret != ""
	oidcOnly, err := getEnvBool("KLOUD_OIDC_ONLY", oidcEnabled)
	if err != nil {
		return nil, err
	}
	oidcAdminPerm := "kloud:admin"
	if raw, ok := os.LookupEnv("KLOUD_OIDC_ADMIN_PERMISSION"); ok {
		oidcAdminPerm = strings.TrimSpace(raw)
	}
	defaultOIDCName := "SSO"
	if strings.Contains(strings.ToLower(oidcIssuer), "auth.kukert.com") {
		defaultOIDCName = "Tifaages"
	}

	allowPrivateTargets, err := getEnvBool("KLOUD_ALLOW_PRIVATE_NETWORK_TARGETS", false)
	if err != nil {
		return nil, err
	}
	metricsToken := strings.TrimSpace(os.Getenv("KLOUD_METRICS_TOKEN"))
	asaasWebhookSecret := strings.TrimSpace(os.Getenv("KLOUD_ASAAS_WEBHOOK_SECRET"))
	stripeWebhookSecret := strings.TrimSpace(os.Getenv("KLOUD_STRIPE_WEBHOOK_SECRET"))
	s3PublicURL := strings.TrimRight(getEnv("KLOUD_S3_PUBLIC_URL", "http://localhost:9000"), "/")
	consolePublicURL := strings.TrimRight(getEnv("KLOUD_CONSOLE_PUBLIC_URL", "http://localhost:9001"), "/")
	isHTTPSPublic := strings.HasPrefix(strings.ToLower(consolePublicURL), "https://") || strings.HasPrefix(strings.ToLower(s3PublicURL), "https://")
	allowInsecureDefaults, err := getEnvBool("KLOUD_ALLOW_INSECURE_DEFAULTS", !isHTTPSPublic)
	if err != nil {
		return nil, err
	}

	cfg := &Config{
		S3Addr:                   getEnv("KLOUD_S3_ADDR", ":9000"),
		ConsoleAddr:              getEnv("KLOUD_CONSOLE_ADDR", ":9001"),
		S3PublicURL:              s3PublicURL,
		ConsolePublicURL:         consolePublicURL,
		S3Domain:                 strings.ToLower(strings.Trim(getEnv("KLOUD_S3_DOMAIN", ""), ".")),
		WebsiteDomain:            strings.ToLower(strings.Trim(getEnv("KLOUD_WEBSITE_DOMAIN", ""), ".")),
		Region:                   getEnv("KLOUD_REGION", "us-east-1"),
		DatabaseURL:              getEnv("KLOUD_DATABASE_URL", "postgres://kloud:kloud@localhost:5432/kloud?sslmode=disable"),
		DataDir:                  getEnv("KLOUD_DATA_DIR", "./data"),
		EncryptionKey:            encKey,
		CookieSecure:             cookieSecure,
		CORSAllowedOrigins:       getEnv("KLOUD_CORS_ALLOWED_ORIGINS", "*"),
		MaxUploadSize:            maxUpload,
		RootUser:                 getEnv("KLOUD_ROOT_USER", "admin"),
		RootEmail:                getEnv("KLOUD_ROOT_EMAIL", "admin@kloud.local"),
		RootPassword:             getEnv("KLOUD_ROOT_PASSWORD", "kloudadmin123"),
		RootAccessKey:            strings.TrimSpace(os.Getenv("KLOUD_ROOT_ACCESS_KEY")),
		RootSecretKey:            strings.TrimSpace(os.Getenv("KLOUD_ROOT_SECRET_KEY")),
		LifecycleInterval:        lifecycleInterval,
		GCInterval:               gcInterval,
		GCGracePeriod:            gcGracePeriod,
		ScrubInterval:            scrubInterval,
		AuditRetentionDays:       int(auditRetentionDays),
		DefaultSSE:               defaultSSE,
		DefaultCompression:       defaultComp,
		DedupEnabled:             dedupEnabled,
		MetricsEnabled:           metricsEnabled,
		TrustedProxies:           getEnvCSV("KLOUD_TRUSTED_PROXIES"),
		TLSCertFile:              strings.TrimSpace(os.Getenv("KLOUD_TLS_CERT")),
		TLSKeyFile:               strings.TrimSpace(os.Getenv("KLOUD_TLS_KEY")),
		ACMEDomains:              getEnvCSV("KLOUD_ACME_DOMAINS"),
		ACMECacheDir:             getEnv("KLOUD_ACME_CACHE_DIR", "./acme-cache"),
		ACMEEmail:                strings.TrimSpace(os.Getenv("KLOUD_ACME_EMAIL")),
		LoginMaxAttempts:         int(loginMaxAttempts),
		LoginWindow:              loginWindow,
		S3RateLimitRPS:           s3RPS,
		S3RateLimitBurst:         int(s3Burst),
		OIDCIssuer:               oidcIssuer,
		OIDCClientID:             oidcClientID,
		OIDCClientSecret:         oidcClientSecret,
		OIDCRedirectURL:          strings.TrimSpace(os.Getenv("KLOUD_OIDC_REDIRECT_URL")),
		OIDCPostLogoutURL:        strings.TrimSpace(os.Getenv("KLOUD_OIDC_POST_LOGOUT_URL")),
		OIDCProviderName:         getEnv("KLOUD_OIDC_PROVIDER_NAME", defaultOIDCName),
		OIDCOnly:                 oidcOnly,
		OIDCAdminPermission:      oidcAdminPerm,
		OIDCAudience:             strings.TrimSpace(os.Getenv("KLOUD_OIDC_AUDIENCE")),
		OIDCSessionTTL:           oidcSessionTTL,
		BillingCurrency:          strings.ToUpper(getEnv("KLOUD_BILLING_CURRENCY", "BRL")),
		BillingDueDays:           int(billingDueDays),
		UsageSnapshotInterval:    usageSnapshotInterval,
		BillingCheckInterval:     billingCheckInterval,
		BillingWebhookURL:        strings.TrimSpace(os.Getenv("KLOUD_BILLING_WEBHOOK_URL")),
		CustomDomainCNAMETarget:  strings.ToLower(strings.Trim(strings.TrimSpace(os.Getenv("KLOUD_CUSTOM_DOMAIN_CNAME_TARGET")), ".")),
		ACMEAutoCustomDomains:    acmeAutoCustomDomains,
		BillingWebhookSecret:     strings.TrimSpace(os.Getenv("KLOUD_BILLING_WEBHOOK_SECRET")),
		SignupEnabled:            signupEnabled,
		RequireEmailVerification: requireEmailVerification,
		MailDriver:               mailDriver,
		MailFrom:                 getEnv("KLOUD_MAIL_FROM", "Kloud <no-reply@kloud.local>"),
		SMTPHost:                 smtpHost,
		SMTPPort:                 int(smtpPort),
		SMTPUser:                 strings.TrimSpace(os.Getenv("KLOUD_SMTP_USER")),
		SMTPPass:                 os.Getenv("KLOUD_SMTP_PASS"),
		SMTPTLS:                  smtpTLS,
		ResendAPIKey:             resendAPIKey,
		ResendBaseURL:            strings.TrimRight(getEnv("KLOUD_RESEND_BASE_URL", "https://api.resend.com"), "/"),
		PaymentProvider:          paymentProvider,
		PaymentWebhookSecret:     paymentWebhookSecret,
		AsaasAPIKey:              asaasAPIKey,
		AsaasBaseURL:             strings.TrimRight(getEnv("KLOUD_ASAAS_BASE_URL", "https://api-sandbox.asaas.com/v3"), "/"),
		AsaasWebhookSecret:       asaasWebhookSecret,
		StripeSecretKey:          stripeSecretKey,
		StripeBaseURL:            strings.TrimRight(getEnv("KLOUD_STRIPE_BASE_URL", "https://api.stripe.com"), "/"),
		StripeWebhookSecret:      stripeWebhookSecret,
		PixMerchantKey:           getEnv("KLOUD_PIX_MERCHANT_KEY", "pix@kloud.local"),
		PixMerchantName:          getEnv("KLOUD_PIX_MERCHANT_NAME", "KLOUD STORAGE"),
		PixMerchantCity:          getEnv("KLOUD_PIX_MERCHANT_CITY", "SAO PAULO"),
		AllowPrivateTargets:      allowPrivateTargets,
		MetricsToken:             metricsToken,
		AllowInsecureDefaults:    allowInsecureDefaults,
	}

	if (cfg.RootAccessKey == "") != (cfg.RootSecretKey == "") {
		return nil, fmt.Errorf("KLOUD_ROOT_ACCESS_KEY e KLOUD_ROOT_SECRET_KEY devem ser definidas em conjunto")
	}
	if (cfg.TLSCertFile == "") != (cfg.TLSKeyFile == "") {
		return nil, fmt.Errorf("KLOUD_TLS_CERT e KLOUD_TLS_KEY devem ser definidas em conjunto")
	}
	if !cfg.AllowInsecureDefaults {
		if cfg.EncryptionKey == DefaultDevEncryptionKey {
			return nil, fmt.Errorf("KLOUD_ENCRYPTION_KEY obrigatória em ambiente HTTPS (ou defina KLOUD_ALLOW_INSECURE_DEFAULTS=true)")
		}
		if cfg.PaymentProvider == "simulated" {
			return nil, fmt.Errorf("KLOUD_PAYMENT_PROVIDER=simulated não é permitido em ambiente HTTPS (configure asaas/stripe ou defina KLOUD_ALLOW_INSECURE_DEFAULTS=true)")
		}
	}

	return cfg, nil
}

func (c *Config) OIDCEnabled() bool {
	return c.OIDCIssuer != "" && c.OIDCClientID != "" && c.OIDCClientSecret != ""
}

func (c *Config) OIDCOnlyMode() bool {
	return c.OIDCEnabled() && c.OIDCOnly
}

func (c *Config) OIDCEffectiveAudience() string {
	if c.OIDCAudience != "" {
		return c.OIDCAudience
	}
	if c.OIDCClientID != "" {
		return "api:" + c.OIDCClientID
	}
	return ""
}

func (c *Config) OIDCEffectiveRedirectURL() string {
	if c.OIDCRedirectURL != "" {
		return c.OIDCRedirectURL
	}
	return strings.TrimRight(c.ConsolePublicURL, "/") + "/api/v1/auth/oidc/callback"
}

func (c *Config) OIDCEffectivePostLogoutURL() string {
	if c.OIDCPostLogoutURL != "" {
		return c.OIDCPostLogoutURL
	}
	return strings.TrimRight(c.ConsolePublicURL, "/") + "/"
}

func (c *Config) OIDCEffectiveSessionTTL() time.Duration {
	if c.OIDCSessionTTL > 0 {
		return c.OIDCSessionTTL
	}
	return 8 * time.Hour
}

func getEnv(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func getEnvCSV(key string) []string {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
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

func getEnvFloat(key string, fallback float64) (float64, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil || v < 0 {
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

func getEnvDuration(key string, fallback time.Duration) (time.Duration, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	v, err := time.ParseDuration(raw)
	if err != nil || v <= 0 {
		return 0, fmt.Errorf("variável %s inválida: %q", key, raw)
	}
	return v, nil
}
