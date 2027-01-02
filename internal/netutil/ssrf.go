package netutil

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// ErrBlockedTarget is returned when an outbound URL or resolved IP violates SSRF policy.
var ErrBlockedTarget = errors.New("destination address is blocked by SSRF policy")

var specialBlockedPrefixes = mustParsePrefixes([]string{
	"0.0.0.0/8",
	"100.64.0.0/10",
	"192.0.0.0/24",
	"192.0.2.0/24",
	"198.18.0.0/15",
	"198.51.100.0/24",
	"203.0.113.0/24",
	"240.0.0.0/4",
	"255.255.255.255/32",
	"100::/64",
	"2001:db8::/32",
	"fec0::/10",
	"64:ff9b::/96",
	"64:ff9b:1::/48",
	"::/96",
	"::ffff:0:0:0/96",
	"2002::/16",
	"2001::/32",
	"2001:10::/28",
})

func mustParsePrefixes(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// IsPrivateOrSpecialAddr reports whether addr targets loopback, private, link-local,
// metadata, CGNAT, NAT64, multicast, unspecified, or reserved IP space.
func IsPrivateOrSpecialAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.WithZone("").Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() || addr.IsUnspecified() {
		return true
	}
	for _, pfx := range specialBlockedPrefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func isBlockedHostname(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return true
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	switch h {
	case "metadata", "metadata.google.internal", "metadata.internal":
		return true
	}
	return false
}

// ValidateExternalURL validates that rawURL is an http(s) URL without userinfo and,
// unless allowPrivate is true, does not target blocked hostnames or private/special IP literals.
func ValidateExternalURL(rawURL string, allowPrivate bool) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("URL scheme must be http or https")
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("URL hostname is required")
	}
	if u.User != nil {
		return fmt.Errorf("URL userinfo is not allowed")
	}
	if allowPrivate {
		return nil
	}
	if isBlockedHostname(host) {
		return ErrBlockedTarget
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if IsPrivateOrSpecialAddr(addr) {
			return ErrBlockedTarget
		}
	}
	return nil
}

// SafeDialContext returns a DialContext that resolves DNS and blocks private/special IPs
// before connecting directly to the validated IP (preventing DNS rebinding).
func SafeDialContext(allowPrivate bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	if allowPrivate {
		return dialer.DialContext
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		if isBlockedHostname(host) {
			return nil, ErrBlockedTarget
		}
		var addrs []netip.Addr
		if ip, perr := netip.ParseAddr(host); perr == nil {
			addrs = []netip.Addr{ip}
		} else {
			resolved, rerr := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if rerr != nil {
				return nil, rerr
			}
			addrs = resolved
		}
		if len(addrs) == 0 {
			return nil, ErrBlockedTarget
		}
		for _, ip := range addrs {
			if IsPrivateOrSpecialAddr(ip) {
				return nil, ErrBlockedTarget
			}
		}
		var lastErr error
		for _, ip := range addrs {
			target := net.JoinHostPort(ip.Unmap().String(), port)
			conn, derr := dialer.DialContext(ctx, network, target)
			if derr == nil {
				return conn, nil
			}
			lastErr = derr
		}
		return nil, lastErr
	}
}

// SafeHTTPClient creates an HTTP client guarded against SSRF and unsafe redirects.
func SafeHTTPClient(timeout time.Duration, allowPrivate bool, allowRedirects bool) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DialContext = SafeDialContext(allowPrivate)
	if !allowPrivate {
		tr.Proxy = nil
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if !allowRedirects {
				return http.ErrUseLastResponse
			}
			if len(via) >= 3 {
				return errors.New("stopped after 3 redirects")
			}
			return ValidateExternalURL(req.URL.String(), allowPrivate)
		},
	}
}
