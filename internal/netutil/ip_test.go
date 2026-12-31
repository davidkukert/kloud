package netutil

import (
	"net/http/httptest"
	"testing"
)

func TestRealClientIP(t *testing.T) {
	trusted := ParseCIDRs([]string{"10.0.0.0/8", "127.0.0.1"})

	// Untrusted peer spoofing X-Forwarded-For must be ignored.
	reqUntrusted := httptest.NewRequest("GET", "/", nil)
	reqUntrusted.RemoteAddr = "203.0.113.9:4321"
	reqUntrusted.Header.Set("X-Forwarded-For", "198.51.100.1")
	if got := RealClientIP(reqUntrusted, trusted); got != "203.0.113.9" {
		t.Fatalf("expected untrusted peer IP, got %s", got)
	}

	// Trusted proxy forwards real client IP.
	reqTrusted := httptest.NewRequest("GET", "/", nil)
	reqTrusted.RemoteAddr = "10.0.0.5:8080"
	reqTrusted.Header.Set("X-Forwarded-For", "198.51.100.7, 10.0.0.5")
	if got := RealClientIP(reqTrusted, trusted); got != "198.51.100.7" {
		t.Fatalf("expected forwarded client IP, got %s", got)
	}

	// Fallback to X-Real-IP when XFF absent.
	reqXRI := httptest.NewRequest("GET", "/", nil)
	reqXRI.RemoteAddr = "127.0.0.1:9999"
	reqXRI.Header.Set("X-Real-IP", "198.51.100.42")
	if got := RealClientIP(reqXRI, trusted); got != "198.51.100.42" {
		t.Fatalf("expected X-Real-IP, got %s", got)
	}
}
