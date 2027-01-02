package netutil

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestIsPrivateOrSpecialAddr(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"10.0.0.1",
		"172.16.5.4",
		"192.168.1.10",
		"169.254.169.254",
		"100.64.0.1",
		"0.0.0.0",
		"::1",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
		"fe80::1",
		"fc00::1",
		"fec0::1%eth0",
		"64:ff9b::7f00:1",
		"64:ff9b:1::a00:1",
		"::127.0.0.1",
		"2002:7f00:1::",
		"2001::1",
		"2001:10::1",
	}
	for _, raw := range blocked {
		addr := netip.MustParseAddr(raw)
		if !IsPrivateOrSpecialAddr(addr) {
			t.Errorf("expected %s to be blocked", raw)
		}
	}
	allowed := []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"}
	for _, raw := range allowed {
		addr := netip.MustParseAddr(raw)
		if IsPrivateOrSpecialAddr(addr) {
			t.Errorf("expected %s to be allowed", raw)
		}
	}
}

func TestValidateExternalURL(t *testing.T) {
	blocked := []string{
		"http://127.0.0.1:8080/hook",
		"http://169.254.169.254/latest/meta-data/",
		"http://10.0.0.5/internal",
		"http://[::1]:9000/",
		"http://[::ffff:127.0.0.1]/",
		"http://localhost/admin",
		"http://sub.localhost/admin",
		"http://metadata.google.internal/computeMetadata/v1/",
		"file:///etc/passwd",
		"ftp://example.com/a",
		"https://user:pass@example.com/hook",
	}
	for _, u := range blocked {
		if err := ValidateExternalURL(u, false); err == nil {
			t.Errorf("expected URL %q to be rejected", u)
		}
	}
	if err := ValidateExternalURL("https://hooks.example.com/kloud", false); err != nil {
		t.Fatalf("expected public HTTPS URL to pass, got: %v", err)
	}
	if err := ValidateExternalURL("http://127.0.0.1:9000", true); err != nil {
		t.Fatalf("expected private URL to pass when allowPrivate=true, got: %v", err)
	}
}

func TestSafeHTTPClientBlocksLoopbackAndRedirects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://example.com", http.StatusFound)
	}))
	defer srv.Close()

	strictClient := SafeHTTPClient(2*time.Second, false, false)
	if _, err := strictClient.Get(srv.URL); err == nil || !errors.Is(err, ErrBlockedTarget) {
		t.Fatalf("expected ErrBlockedTarget on loopback request, got: %v", err)
	}

	noRedirClient := SafeHTTPClient(2*time.Second, true, false)
	resp, err := noRedirClient.Get(srv.URL)
	if err != nil {
		t.Fatalf("expected allowed loopback request to return redirect response, got: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 without following redirect, got %d", resp.StatusCode)
	}
}
