package netutil

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// ParseCIDRs parses a list of CIDR ranges or bare IPs into netip.Prefix entries.
func ParseCIDRs(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, item := range raw {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if strings.Contains(item, "/") {
			if p, err := netip.ParsePrefix(item); err == nil {
				out = append(out, p)
			}
			continue
		}
		if addr, err := netip.ParseAddr(item); err == nil {
			out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return out
}

// RealClientIP returns the peer IP, consulting X-Forwarded-For / X-Real-IP ONLY when
// the immediate peer IP belongs to trustedProxies.
func RealClientIP(r *http.Request, trustedProxies []netip.Prefix) string {
	peer := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		peer = host
	}
	peerAddr, err := netip.ParseAddr(peer)
	if err != nil || len(trustedProxies) == 0 {
		return peer
	}
	trusted := false
	for _, pfx := range trustedProxies {
		if pfx.Contains(peerAddr) {
			trusted = true
			break
		}
	}
	if !trusted {
		return peer
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		first, _, _ := strings.Cut(xff, ",")
		candidate := strings.TrimSpace(first)
		if _, err := netip.ParseAddr(candidate); err == nil {
			return candidate
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		if _, err := netip.ParseAddr(xri); err == nil {
			return xri
		}
	}
	return peer
}
