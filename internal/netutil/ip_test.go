package netutil

import (
	"net/http/httptest"
	"testing"
)

func TestRealClientIPRightToLeftAndIPv4Mapped(t *testing.T) {
	trusted := ParseCIDRs([]string{"10.0.0.0/8", "::ffff:172.16.0.0/108"})

	// Untrusted direct peer must ignore X-Forwarded-For and X-Real-IP.
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "203.0.113.10:1234"
	req.Header.Set("X-Forwarded-For", "198.51.100.1")
	req.Header.Set("X-Real-IP", "198.51.100.2")
	if got := RealClientIP(req, trusted); got != "203.0.113.10" {
		t.Fatalf("untrusted peer: got %q want 203.0.113.10", got)
	}

	// Chained trusted proxies with spoofed leftmost XFF entry: must pick rightmost untrusted IP.
	req2 := httptest.NewRequest("GET", "/", nil)
	req2.RemoteAddr = "[::ffff:10.0.0.5]:443"
	req2.Header.Set("X-Forwarded-For", "1.2.3.4, 198.51.100.77, 10.1.2.3")
	if got := RealClientIP(req2, trusted); got != "198.51.100.77" {
		t.Fatalf("chained proxy XFF: got %q want 198.51.100.77", got)
	}

	// IPv4-mapped IPv6 CIDR normalized in ParseCIDRs matches IPv4 remote peer.
	if !IsTrustedProxy("172.16.1.1:9000", trusted) {
		t.Fatal("expected 172.16.1.1 to match normalized ::ffff:172.16.0.0/108")
	}
	if !IsTrustedProxy("[::ffff:10.9.8.7]:9000", trusted) {
		t.Fatal("expected ::ffff:10.9.8.7 to match 10.0.0.0/8")
	}
	// IPv4-mapped spoofed entry in XFF still unmaps cleanly.
	req3 := httptest.NewRequest("GET", "/", nil)
	req3.RemoteAddr = "10.0.0.1:8080"
	req3.Header.Set("X-Forwarded-For", "198.51.100.99, ::ffff:172.16.2.3")
	if got := RealClientIP(req3, trusted); got != "198.51.100.99" {
		t.Fatalf("mapped proxy in XFF: got %q want 198.51.100.99", got)
	}
}
