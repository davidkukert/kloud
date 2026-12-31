package service

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/davidkukert/kloud/internal/crypto"
	"github.com/davidkukert/kloud/internal/model"
	"github.com/google/uuid"
)

const domainCacheTTL = 5 * time.Second

var (
	ErrInvalidDomain     = errors.New("invalid domain")
	ErrDomainNotVerified = errors.New("domain not verified")

	fqdnRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
)

// DNSResolver abstracts TXT lookups so custom domain verification can be tested deterministically.
type DNSResolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

func (s *StorageService) dnsResolver() DNSResolver {
	if s.DNSResolver != nil {
		return s.DNSResolver
	}
	return net.DefaultResolver
}

// NormalizeDomain validates and normalizes a custom FQDN hostname (without scheme, path, port, wildcard, or IP).
func NormalizeDomain(raw string) (string, error) {
	d := strings.TrimSpace(strings.ToLower(raw))
	d = strings.TrimSuffix(d, ".")
	if d == "" {
		return "", fmt.Errorf("%w: informe um domínio válido (ex.: cdn.meusite.com.br)", ErrInvalidDomain)
	}
	if strings.Contains(d, "://") || strings.ContainsAny(d, "/\\?#@ ") {
		return "", fmt.Errorf("%w: informe apenas o hostname, sem http:// ou caminhos", ErrInvalidDomain)
	}
	if strings.Contains(d, ":") {
		return "", fmt.Errorf("%w: não inclua porta no domínio", ErrInvalidDomain)
	}
	if strings.Contains(d, "*") {
		return "", fmt.Errorf("%w: domínios curinga (*) não são suportados", ErrInvalidDomain)
	}
	if d == "localhost" || strings.HasSuffix(d, ".localhost") {
		return "", fmt.Errorf("%w: localhost não é permitido como domínio personalizado", ErrInvalidDomain)
	}
	if _, err := netip.ParseAddr(d); err == nil {
		return "", fmt.Errorf("%w: endereços IP não são permitidos como domínio personalizado", ErrInvalidDomain)
	}
	if len(d) > 253 || !fqdnRe.MatchString(d) {
		return "", fmt.Errorf("%w: formato FQDN inválido (%q)", ErrInvalidDomain, d)
	}
	return d, nil
}

// ValidateDomainNotReserved rejects collisions with Kloud's configured system domains or console host.
func (s *StorageService) ValidateDomainNotReserved(domain string) error {
	checkReserved := func(reserved, label string, matchSubdomains bool) error {
		r := strings.ToLower(strings.Trim(strings.TrimSpace(reserved), "."))
		if r == "" {
			return nil
		}
		if domain == r || (matchSubdomains && strings.HasSuffix(domain, "."+r)) {
			return fmt.Errorf("%w: o domínio %q conflita com %s (%s)", ErrInvalidDomain, domain, label, r)
		}
		return nil
	}
	if err := checkReserved(s.Cfg.S3Domain, "KLOUD_S3_DOMAIN", true); err != nil {
		return err
	}
	if err := checkReserved(s.Cfg.WebsiteDomain, "KLOUD_WEBSITE_DOMAIN", true); err != nil {
		return err
	}
	if u, err := url.Parse(s.Cfg.ConsolePublicURL); err == nil {
		if h := u.Hostname(); h != "" {
			if err := checkReserved(h, "KLOUD_CONSOLE_PUBLIC_URL", false); err != nil {
				return err
			}
		}
	}
	if u, err := url.Parse(s.Cfg.S3PublicURL); err == nil {
		if h := u.Hostname(); h != "" {
			if err := checkReserved(h, "KLOUD_S3_PUBLIC_URL", false); err != nil {
				return err
			}
		}
	}
	return nil
}

// NormalizeDomainPrefix cleans an optional bucket prefix and ensures a trailing slash when non-empty.
func NormalizeDomainPrefix(raw string) (string, error) {
	p := strings.TrimSpace(strings.TrimLeft(raw, "/"))
	if p == "" {
		return "", nil
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: prefixo não pode conter '..'", ErrInvalidInput)
		}
	}
	cleaned := strings.TrimPrefix(path.Clean("/"+p), "/")
	if cleaned == "" || cleaned == "." {
		return "", nil
	}
	if !strings.HasSuffix(cleaned, "/") {
		cleaned += "/"
	}
	return cleaned, nil
}

func normalizeDomainMode(raw string) (string, error) {
	m := strings.ToLower(strings.TrimSpace(raw))
	if m == "" {
		return model.DomainModeAuto, nil
	}
	switch m {
	case model.DomainModeAuto, model.DomainModeObjects, model.DomainModeWebsite:
		return m, nil
	default:
		return "", fmt.Errorf("%w: modo inválido %q (use auto, objects ou website)", ErrInvalidInput, m)
	}
}

// CustomDomainCNAMETarget returns the configured CNAME target or derives it from S3PublicURL.
func (s *StorageService) CustomDomainCNAMETarget() string {
	if t := strings.Trim(strings.TrimSpace(s.Cfg.CustomDomainCNAMETarget), "."); t != "" {
		return strings.ToLower(t)
	}
	if u, err := url.Parse(s.Cfg.S3PublicURL); err == nil && u.Hostname() != "" {
		return strings.ToLower(u.Hostname())
	}
	return "localhost"
}

// PopulateDomainHints fills DNS instruction fields returned to the console UI and API clients.
func (s *StorageService) PopulateDomainHints(d *model.BucketDomain) {
	if d == nil {
		return
	}
	d.VerifyRecordName = "_kloud-verify." + d.Domain
	d.CNAMETarget = s.CustomDomainCNAMETarget()
}

func (s *StorageService) CreateBucketDomain(ctx context.Context, bucket *model.Bucket, rawDomain, rawPrefix, rawMode, cacheControl string, forceHTTPS bool) (*model.BucketDomain, error) {
	domain, err := NormalizeDomain(rawDomain)
	if err != nil {
		return nil, err
	}
	if err := s.ValidateDomainNotReserved(domain); err != nil {
		return nil, err
	}
	prefix, err := NormalizeDomainPrefix(rawPrefix)
	if err != nil {
		return nil, err
	}
	mode, err := normalizeDomainMode(rawMode)
	if err != nil {
		return nil, err
	}
	tok, err := crypto.GenerateToken()
	if err != nil {
		return nil, err
	}

	d := &model.BucketDomain{
		ID:                uuid.New(),
		BucketID:          bucket.ID,
		BucketName:        bucket.Name,
		Domain:            domain,
		Prefix:            prefix,
		Mode:              mode,
		CacheControl:      strings.TrimSpace(cacheControl),
		ForceHTTPS:        forceHTTPS,
		VerificationToken: "kloud-verify=" + tok[:32],
		IsVerified:        false,
	}
	if err := s.Domains.CreateDomain(ctx, d); err != nil {
		return nil, err
	}
	s.PopulateDomainHints(d)
	s.InvalidateDomainCache()
	return d, nil
}

func (s *StorageService) UpdateBucketDomain(ctx context.Context, id uuid.UUID, rawPrefix, rawMode, cacheControl string, forceHTTPS bool) (*model.BucketDomain, error) {
	prefix, err := NormalizeDomainPrefix(rawPrefix)
	if err != nil {
		return nil, err
	}
	mode, err := normalizeDomainMode(rawMode)
	if err != nil {
		return nil, err
	}
	updated, err := s.Domains.UpdateDomain(ctx, &model.BucketDomain{
		ID:           id,
		Prefix:       prefix,
		Mode:         mode,
		CacheControl: strings.TrimSpace(cacheControl),
		ForceHTTPS:   forceHTTPS,
	})
	if err != nil {
		return nil, err
	}
	s.PopulateDomainHints(updated)
	s.InvalidateDomainCache()
	return updated, nil
}

func (s *StorageService) VerifyBucketDomain(ctx context.Context, id uuid.UUID, force bool) (*model.BucketDomain, error) {
	d, err := s.Domains.GetDomainByID(ctx, id)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	if force {
		updated, err := s.Domains.SetDomainVerification(ctx, d.ID, true, "", now)
		if err != nil {
			return nil, err
		}
		s.PopulateDomainHints(updated)
		s.InvalidateDomainCache()
		return updated, nil
	}

	verifyHost := "_kloud-verify." + d.Domain
	lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	resolver := s.dnsResolver()
	matched := false
	var lookupErrs []string

	checkRecords := func(host string) {
		txts, err := resolver.LookupTXT(lookupCtx, host)
		if err != nil {
			lookupErrs = append(lookupErrs, fmt.Sprintf("%s: %v", host, err))
			return
		}
		for _, rec := range txts {
			trimmed := strings.TrimSpace(rec)
			if trimmed == d.VerificationToken || strings.Contains(trimmed, d.VerificationToken) {
				matched = true
				return
			}
		}
	}

	checkRecords(verifyHost)
	if !matched {
		checkRecords(d.Domain)
	}

	lastErr := ""
	if !matched {
		lastErr = fmt.Sprintf("Registro TXT %q não encontrado em %s (ou %s).", d.VerificationToken, verifyHost, d.Domain)
		if len(lookupErrs) > 0 {
			lastErr += " Detalhe DNS: " + strings.Join(lookupErrs, " | ")
		}
	}

	updated, err := s.Domains.SetDomainVerification(ctx, d.ID, matched, lastErr, now)
	if err != nil {
		return nil, err
	}
	s.PopulateDomainHints(updated)
	s.InvalidateDomainCache()
	return updated, nil
}

func (s *StorageService) DeleteBucketDomain(ctx context.Context, id uuid.UUID) error {
	if err := s.Domains.DeleteDomain(ctx, id); err != nil {
		return err
	}
	s.InvalidateDomainCache()
	return nil
}

func (s *StorageService) InvalidateDomainCache() {
	s.domainCacheMu.Lock()
	s.domainCacheExp = time.Time{}
	s.domainCache = nil
	s.domainCacheMu.Unlock()
}

func cleanRequestHost(rawHost string) string {
	host := strings.TrimSpace(rawHost)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

// LookupVerifiedDomain returns a cached verified custom domain matching the HTTP Host header.
func (s *StorageService) LookupVerifiedDomain(ctx context.Context, rawHost string) (*model.BucketDomain, bool) {
	if s.Domains == nil {
		return nil, false
	}
	host := cleanRequestHost(rawHost)
	if host == "" {
		return nil, false
	}

	now := time.Now()
	s.domainCacheMu.RLock()
	if s.domainCache != nil && now.Before(s.domainCacheExp) {
		dom, ok := s.domainCache[host]
		s.domainCacheMu.RUnlock()
		if !ok {
			return nil, false
		}
		cp := dom
		return &cp, true
	}
	s.domainCacheMu.RUnlock()

	domains, err := s.Domains.ListAllVerifiedDomains(ctx)
	if err != nil {
		return nil, false
	}
	cache := make(map[string]model.BucketDomain, len(domains))
	for _, d := range domains {
		cache[strings.ToLower(d.Domain)] = d
	}

	s.domainCacheMu.Lock()
	s.domainCache = cache
	s.domainCacheExp = now.Add(domainCacheTTL)
	dom, ok := cache[host]
	s.domainCacheMu.Unlock()
	if !ok {
		return nil, false
	}
	cp := dom
	return &cp, true
}

// AllowACMEHost checks whether autocert may issue a certificate for host (static ACMEDomains + verified custom domains when enabled).
func (s *StorageService) AllowACMEHost(ctx context.Context, host string) error {
	clean := cleanRequestHost(host)
	if clean == "" {
		return fmt.Errorf("empty host")
	}
	for _, allowed := range s.Cfg.ACMEDomains {
		if cleanRequestHost(allowed) == clean {
			return nil
		}
	}
	if s.Cfg.ACMEAutoCustomDomains && s.Domains != nil {
		if _, ok := s.LookupVerifiedDomain(ctx, clean); ok {
			return nil
		}
	}
	return fmt.Errorf("host %q não autorizado para certificado ACME", clean)
}
