package service

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/davidkukert/kloud/internal/config"
	"github.com/davidkukert/kloud/internal/crypto"
	"github.com/davidkukert/kloud/internal/db"
	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/repo"
	"github.com/davidkukert/kloud/internal/storage"
	"github.com/google/uuid"
)

type fakeDNSResolver struct {
	records map[string][]string
	errs    map[string]error
}

func (f *fakeDNSResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	if err, ok := f.errs[name]; ok {
		return nil, err
	}
	return f.records[name], nil
}

func TestNormalizeDomainAndPrefix(t *testing.T) {
	good := []struct {
		in   string
		want string
	}{
		{"CDN.MeuSite.COM.BR.", "cdn.meusite.com.br"},
		{"assets.example.org", "assets.example.org"},
		{"  sub-1.a2.io  ", "sub-1.a2.io"},
	}
	for _, tc := range good {
		got, err := NormalizeDomain(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("NormalizeDomain(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}

	bad := []string{
		"",
		"https://cdn.example.com",
		"cdn.example.com/path",
		"cdn.example.com:8080",
		"*.example.com",
		"127.0.0.1",
		"::1",
		"localhost",
		"app.localhost",
		"singlelabel",
		"-bad.example.com",
	}
	for _, in := range bad {
		if got, err := NormalizeDomain(in); !errors.Is(err, ErrInvalidDomain) {
			t.Errorf("NormalizeDomain(%q) = (%q, %v), want ErrInvalidDomain", in, got, err)
		}
	}

	if p, err := NormalizeDomainPrefix("/public/assets"); err != nil || p != "public/assets/" {
		t.Fatalf("NormalizeDomainPrefix = (%q, %v), want (public/assets/, nil)", p, err)
	}
	if _, err := NormalizeDomainPrefix("public/../secret"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for traversal prefix, got %v", err)
	}
}

func TestValidateDomainNotReserved(t *testing.T) {
	svc := &StorageService{
		Cfg: &config.Config{
			S3Domain:         "s3.kloud.test",
			WebsiteDomain:    "web.kloud.test",
			ConsolePublicURL: "https://console.kloud.test:9001",
		},
	}
	for _, d := range []string{"s3.kloud.test", "mybucket.s3.kloud.test", "web.kloud.test", "site.web.kloud.test", "console.kloud.test"} {
		if err := svc.ValidateDomainNotReserved(d); !errors.Is(err, ErrInvalidDomain) {
			t.Errorf("expected reserved error for %q, got %v", d, err)
		}
	}
	if err := svc.ValidateDomainNotReserved("cdn.cliente.com.br"); err != nil {
		t.Errorf("expected custom domain allowed, got %v", err)
	}
}

func TestVerifyBucketDomainAndACMEPolicy(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	pool, err := db.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("db.Connect: %v", err)
	}
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatalf("db.Migrate: %v", err)
	}
	_, _ = pool.Exec(ctx, `TRUNCATE TABLE bucket_domains, replication_rules, share_links, audit_logs, multipart_parts, multipart_uploads, objects, buckets, sessions, access_keys, users CASCADE`)

	cipher, _ := crypto.NewCipher("domain-service-test-key-32bytes!")
	store, _ := storage.NewLocalStore(t.TempDir())
	cfg := &config.Config{
		Region:                  "us-east-1",
		S3PublicURL:             "https://s3.kloud.example",
		ConsolePublicURL:        "https://console.kloud.example",
		ACMEDomains:             []string{"s3.kloud.example"},
		ACMEAutoCustomDomains:   true,
		CustomDomainCNAMETarget: "edge.kloud.example",
	}
	svc := NewStorageService(cfg, cipher, store, repo.NewUserRepo(pool), repo.NewBucketRepo(pool), repo.NewObjectRepo(pool), repo.NewMultipartRepo(pool))
	svc.Domains = repo.NewDomainRepo(pool)

	dns := &fakeDNSResolver{records: map[string][]string{}, errs: map[string]error{}}
	svc.DNSResolver = dns

	u := &model.User{ID: uuid.New(), Username: "domuser", Email: "dom@test.local", PasswordHash: "x", Role: model.RoleUser, IsActive: true}
	if err := svc.Users.CreateUser(ctx, u); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	b := &model.Bucket{ID: uuid.New(), Name: "dom-bucket", OwnerID: u.ID, Region: "us-east-1", VersioningStatus: model.VersioningUnversioned}
	if err := svc.Buckets.CreateBucket(ctx, b); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	dom, err := svc.CreateBucketDomain(ctx, b, "cdn.cliente.com.br", "assets", model.DomainModeObjects, "public, max-age=600", true)
	if err != nil {
		t.Fatalf("CreateBucketDomain: %v", err)
	}
	if dom.Prefix != "assets/" || dom.CNAMETarget != "edge.kloud.example" || dom.VerifyRecordName != "_kloud-verify.cdn.cliente.com.br" {
		t.Fatalf("unexpected domain hints: %+v", dom)
	}
	if err := svc.AllowACMEHost(ctx, "cdn.cliente.com.br"); err == nil {
		t.Fatalf("unverified custom domain must not be allowed by ACME")
	}

	// Mismatch -> stays unverified with diagnostic message.
	res, err := svc.VerifyBucketDomain(ctx, dom.ID, false)
	if err != nil {
		t.Fatalf("VerifyBucketDomain mismatch err: %v", err)
	}
	if res.IsVerified || !strings.Contains(res.LastError, dom.VerificationToken) {
		t.Fatalf("expected unverified with token hint, got %+v", res)
	}

	// Apex fallback TXT match -> verified and allowed by ACME.
	dns.records["cdn.cliente.com.br"] = []string{dom.VerificationToken}
	res, err = svc.VerifyBucketDomain(ctx, dom.ID, false)
	if err != nil || !res.IsVerified || res.LastError != "" {
		t.Fatalf("expected verified via apex fallback, got %+v err=%v", res, err)
	}
	if err := svc.AllowACMEHost(ctx, "s3.kloud.example"); err != nil {
		t.Fatalf("static ACME domain should be allowed: %v", err)
	}
	if err := svc.AllowACMEHost(ctx, "cdn.cliente.com.br"); err != nil {
		t.Fatalf("verified custom domain should be allowed by ACME: %v", err)
	}
	if err := svc.AllowACMEHost(ctx, "evil.example.com"); err == nil {
		t.Fatalf("unknown domain must be rejected by ACME")
	}
}
