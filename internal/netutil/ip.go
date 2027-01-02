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
				if p.Addr().Is4In6() && p.Bits() >= 96 {
					p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
				}
				out = append(out, p.Masked())
			}
			continue
		}
		if addr, err := netip.ParseAddr(item); err == nil {
			addr = addr.Unmap()
			out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return out
}

// IsTrustedProxy reports whether remoteAddr's host IP belongs to trustedProxies.
func IsTrustedProxy(remoteAddr string, trustedProxies []netip.Prefix) bool {
	if len(trustedProxies) == 0 {
		return false
	}
	peer := remoteAddr
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		peer = host
	}
	addr, err := netip.ParseAddr(peer)
	if err != nil {
		return false
	}
	addr = addr.WithZone("").Unmap()
	for _, pfx := range trustedProxies {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func isAddrInPrefixes(addr netip.Addr, prefixes []netip.Prefix) bool {
	addr = addr.WithZone("").Unmap()
	for _, pfx := range prefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// RealClientIP returns the peer IP, consulting X-Forwarded-For / X-Real-IP ONLY when
// the immediate peer IP belongs to trustedProxies. X-Forwarded-For is walked right-to-left
// across all X-Forwarded-For header lines to prevent spoofing via attacker-supplied leftmost entries.
func RealClientIP(r *http.Request, trustedProxies []netip.Prefix) string {
	peer := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		peer = host
	}
	peerAddr, err := netip.ParseAddr(peer)
	if err != nil {
		return peer
	}
	peerAddr = peerAddr.WithZone("").Unmap()
	if len(trustedProxies) == 0 || !isAddrInPrefixes(peerAddr, trustedProxies) {
		return peerAddr.String()
	}
	if xffVals := r.Header.Values("X-Forwarded-For"); len(xffVals) > 0 {
		parts := strings.Split(strings.Join(xffVals, ","), ",")
		var lastValid netip.Addr
		hasValid := false
		for i := len(parts) - 1; i >= 0; i-- {
			candidate := strings.TrimSpace(parts[i])
			if candidate == "" {
				continue
			}
			addr, perr := netip.ParseAddr(candidate)
			if perr != nil {
				break
			}
			addr = addr.WithZone("").Unmap()
			lastValid = addr
			hasValid = true
			if !isAddrInPrefixes(addr, trustedProxies) {
				return addr.String()
			}
		}
		if hasValid {
			return lastValid.String()
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		if addr, err := netip.ParseAddr(xri); err == nil {
			return addr.WithZone("").Unmap().String()
		}
	}
	return peerAddr.String()
}
