package config

import (
	"os"
	"testing"
	"time"
)

func clearOIDCEnv(t *testing.T) {
	t.Helper()
	keys := []string{
		"KLOUD_OIDC_ISSUER",
		"KLOUD_OIDC_CLIENT_ID",
		"KLOUD_OIDC_CLIENT_SECRET",
		"KLOUD_OIDC_REDIRECT_URL",
		"KLOUD_OIDC_POST_LOGOUT_URL",
		"KLOUD_OIDC_PROVIDER_NAME",
		"KLOUD_OIDC_ONLY",
		"KLOUD_OIDC_ADMIN_PERMISSION",
		"KLOUD_OIDC_AUDIENCE",
		"KLOUD_OIDC_SESSION_TTL",
		"KLOUD_CONSOLE_PUBLIC_URL",
	}
	for _, k := range keys {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}
}

func TestOIDCConfigDefaultsUnconfigured(t *testing.T) {
	clearOIDCEnv(t)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.OIDCEnabled() {
		t.Fatalf("expected OIDCEnabled=false when unset")
	}
	if cfg.OIDCOnlyMode() {
		t.Fatalf("expected OIDCOnlyMode=false when unset")
	}
	if cfg.OIDCOnly {
		t.Fatalf("expected OIDCOnly default false when OIDC unset")
	}
	if cfg.OIDCProviderName != "SSO" {
		t.Fatalf("expected default provider name SSO, got %q", cfg.OIDCProviderName)
	}
	if cfg.OIDCAdminPermission != "kloud:admin" {
		t.Fatalf("expected default admin permission kloud:admin, got %q", cfg.OIDCAdminPermission)
	}
	if cfg.OIDCEffectiveAudience() != "" {
		t.Fatalf("expected empty effective audience when client id unset, got %q", cfg.OIDCEffectiveAudience())
	}
	if cfg.OIDCEffectiveSessionTTL() != 8*time.Hour {
		t.Fatalf("expected default session TTL 8h, got %v", cfg.OIDCEffectiveSessionTTL())
	}
}

func TestOIDCConfigDefaultsTifaages(t *testing.T) {
	clearOIDCEnv(t)
	t.Setenv("KLOUD_OIDC_ISSUER", "https://auth.kukert.com/")
	t.Setenv("KLOUD_OIDC_CLIENT_ID", "kloud-app")
	t.Setenv("KLOUD_OIDC_CLIENT_SECRET", "kloud-secret")
	t.Setenv("KLOUD_CONSOLE_PUBLIC_URL", "https://storage.kukert.com/")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.OIDCEnabled() {
		t.Fatalf("expected OIDCEnabled=true")
	}
	if !cfg.OIDCOnly || !cfg.OIDCOnlyMode() {
		t.Fatalf("expected OIDCOnlyMode=true by default when OIDC configured")
	}
	if cfg.OIDCIssuer != "https://auth.kukert.com" {
		t.Fatalf("expected trimmed issuer, got %q", cfg.OIDCIssuer)
	}
	if cfg.OIDCProviderName != "Tifaages" {
		t.Fatalf("expected provider name Tifaages for auth.kukert.com, got %q", cfg.OIDCProviderName)
	}
	if cfg.OIDCAdminPermission != "kloud:admin" {
		t.Fatalf("expected default admin permission kloud:admin, got %q", cfg.OIDCAdminPermission)
	}
	if got := cfg.OIDCEffectiveAudience(); got != "api:kloud-app" {
		t.Fatalf("expected default audience api:kloud-app, got %q", got)
	}
	if got := cfg.OIDCEffectiveRedirectURL(); got != "https://storage.kukert.com/api/v1/auth/oidc/callback" {
		t.Fatalf("unexpected redirect URL: %q", got)
	}
	if got := cfg.OIDCEffectivePostLogoutURL(); got != "https://storage.kukert.com/" {
		t.Fatalf("unexpected post-logout URL: %q", got)
	}
}

func TestOIDCConfigOverrides(t *testing.T) {
	clearOIDCEnv(t)
	t.Setenv("KLOUD_OIDC_ISSUER", "https://auth.kukert.com")
	t.Setenv("KLOUD_OIDC_CLIENT_ID", "kloud-app")
	t.Setenv("KLOUD_OIDC_CLIENT_SECRET", "kloud-secret")
	t.Setenv("KLOUD_OIDC_ONLY", "false")
	t.Setenv("KLOUD_OIDC_ADMIN_PERMISSION", "")
	t.Setenv("KLOUD_OIDC_AUDIENCE", "custom-api-aud")
	t.Setenv("KLOUD_OIDC_REDIRECT_URL", "https://custom.example/cb")
	t.Setenv("KLOUD_OIDC_POST_LOGOUT_URL", "https://custom.example/bye")
	t.Setenv("KLOUD_OIDC_PROVIDER_NAME", "Meu IdP")
	t.Setenv("KLOUD_OIDC_SESSION_TTL", "2h")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.OIDCEnabled() {
		t.Fatalf("expected OIDCEnabled=true")
	}
	if cfg.OIDCOnlyMode() {
		t.Fatalf("expected OIDCOnlyMode=false when explicitly disabled")
	}
	if cfg.OIDCAdminPermission != "" {
		t.Fatalf("expected empty admin permission to stay empty, got %q", cfg.OIDCAdminPermission)
	}
	if cfg.OIDCEffectiveAudience() != "custom-api-aud" {
		t.Fatalf("unexpected audience: %q", cfg.OIDCEffectiveAudience())
	}
	if cfg.OIDCEffectiveRedirectURL() != "https://custom.example/cb" {
		t.Fatalf("unexpected redirect URL: %q", cfg.OIDCEffectiveRedirectURL())
	}
	if cfg.OIDCEffectivePostLogoutURL() != "https://custom.example/bye" {
		t.Fatalf("unexpected post-logout URL: %q", cfg.OIDCEffectivePostLogoutURL())
	}
	if cfg.OIDCProviderName != "Meu IdP" {
		t.Fatalf("unexpected provider name: %q", cfg.OIDCProviderName)
	}
	if cfg.OIDCEffectiveSessionTTL() != 2*time.Hour {
		t.Fatalf("unexpected session TTL: %v", cfg.OIDCEffectiveSessionTTL())
	}
}
