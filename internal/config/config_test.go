package config

import (
	"testing"
)

func TestLoadHTTPSRejectsInsecureDefaults(t *testing.T) {
	t.Setenv("KLOUD_CONSOLE_PUBLIC_URL", "https://kloud.example.com")
	t.Setenv("KLOUD_ENCRYPTION_KEY", "")
	t.Setenv("KLOUD_PAYMENT_PROVIDER", "simulated")
	t.Setenv("KLOUD_ALLOW_INSECURE_DEFAULTS", "")

	if _, err := Load(); err == nil {
		t.Fatal("expected Load() to fail on HTTPS with default encryption key")
	}

	t.Setenv("KLOUD_ENCRYPTION_KEY", "strong-production-secret-key-32b!")
	if _, err := Load(); err == nil {
		t.Fatal("expected Load() to fail on HTTPS with simulated payment provider")
	}

	t.Setenv("KLOUD_PAYMENT_PROVIDER", "stripe")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("expected Load() to succeed with strong key and stripe provider, got: %v", err)
	}
	if cfg.AllowInsecureDefaults {
		t.Fatal("expected AllowInsecureDefaults=false by default on HTTPS")
	}

	// Explicit override allows dev/staging HTTPS testing.
	t.Setenv("KLOUD_ENCRYPTION_KEY", "")
	t.Setenv("KLOUD_PAYMENT_PROVIDER", "simulated")
	t.Setenv("KLOUD_ALLOW_INSECURE_DEFAULTS", "true")
	if _, err := Load(); err != nil {
		t.Fatalf("expected Load() to succeed when KLOUD_ALLOW_INSECURE_DEFAULTS=true, got: %v", err)
	}
}

func TestLoadLocalHTTPAllowsDefaults(t *testing.T) {
	t.Setenv("KLOUD_CONSOLE_PUBLIC_URL", "http://localhost:9001")
	t.Setenv("KLOUD_S3_PUBLIC_URL", "http://localhost:9000")
	t.Setenv("KLOUD_ENCRYPTION_KEY", "")
	t.Setenv("KLOUD_PAYMENT_PROVIDER", "simulated")
	t.Setenv("KLOUD_ALLOW_INSECURE_DEFAULTS", "")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("expected Load() to allow defaults on http://localhost, got: %v", err)
	}
	if !cfg.AllowInsecureDefaults {
		t.Fatal("expected AllowInsecureDefaults=true on local HTTP")
	}
}
