package console_test

import (
	"archive/zip"
	"bytes"
	"context"
	stdcrypto "crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"io"
	"math/big"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/davidkukert/kloud/internal/billing"
	"github.com/davidkukert/kloud/internal/config"
	"github.com/davidkukert/kloud/internal/console"
	"github.com/davidkukert/kloud/internal/crypto"
	"github.com/davidkukert/kloud/internal/db"
	"github.com/davidkukert/kloud/internal/events"
	"github.com/davidkukert/kloud/internal/lifecycle"
	"github.com/davidkukert/kloud/internal/mailer"
	"github.com/davidkukert/kloud/internal/metrics"
	"github.com/davidkukert/kloud/internal/migrator"
	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/payments"
	"github.com/davidkukert/kloud/internal/replication"
	"github.com/davidkukert/kloud/internal/repo"
	"github.com/davidkukert/kloud/internal/s3api"
	"github.com/davidkukert/kloud/internal/service"
	"github.com/davidkukert/kloud/internal/storage"
	"github.com/jackc/pgx/v5/pgxpool"
)

type consoleTestEnv struct {
	pool       *pgxpool.Pool
	svc        *service.StorageService
	billingSvc *billing.Service
	paymentSvc *payments.Service
	migWorker  *migrator.Worker
	s3Srv      *httptest.Server
	consoleSrv *httptest.Server
	cipher     *crypto.Cipher
}

func setupConsoleEnv(t *testing.T, tweak func(*config.Config)) *consoleTestEnv {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL não definida; pulando teste do console")
	}

	ctx := context.Background()
	pool, err := db.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("db.Connect: %v", err)
	}
	if err := db.Migrate(ctx, pool); err != nil {
		pool.Close()
		t.Fatalf("db.Migrate: %v", err)
	}
	if _, err := pool.Exec(ctx, `TRUNCATE TABLE webhook_deliveries, bucket_migrations, payment_transactions, organization_invites, organization_members, organizations, auth_tokens, bucket_domains, billing_credit_ledger, billing_invoices, billing_webhooks, usage_daily, billing_accounts, billing_plans, replication_rules, share_links, audit_logs, multipart_parts, multipart_uploads, objects, buckets, sessions, access_keys, users CASCADE`); err != nil {
		pool.Close()
		t.Fatalf("truncate: %v", err)
	}

	cipher, err := crypto.NewCipher("console-test-key-32-bytes-long!!")
	if err != nil {
		pool.Close()
		t.Fatalf("NewCipher: %v", err)
	}
	store, err := storage.NewLocalStore(t.TempDir())
	if err != nil {
		pool.Close()
		t.Fatalf("NewLocalStore: %v", err)
	}
	cfg := &config.Config{
		Region:               "us-east-1",
		S3PublicURL:          "http://localhost:9000",
		ConsolePublicURL:     "http://localhost:9001",
		CORSAllowedOrigins:   "*",
		MaxUploadSize:        50 * 1024 * 1024,
		MetricsEnabled:       true,
		AuditRetentionDays:   30,
		LoginMaxAttempts:     5,
		LoginWindow:          5 * time.Minute,
		RootUser:             "admin",
		RootEmail:            "admin@kloud.local",
		RootPassword:         "kloudadmin123",
		BillingCurrency:      "BRL",
		BillingDueDays:       10,
		SignupEnabled:        true,
		MailDriver:           "log",
		PaymentProvider:      "simulated",
		PaymentWebhookSecret: "test-pay-secret",
	}
	if tweak != nil {
		tweak(cfg)
	}
	bucketRepo := repo.NewBucketRepo(pool)
	userRepo := repo.NewUserRepo(pool)
	auditRepo := repo.NewAuditRepo(pool)
	billingRepo := repo.NewBillingRepo(pool)
	orgRepo := repo.NewOrgRepo(pool)
	migRepo := repo.NewMigrationRepo(pool)
	payRepo := repo.NewPaymentRepo(pool)
	whDelivRepo := repo.NewWebhookDeliveryRepo(pool)
	svc := service.NewStorageService(
		cfg, cipher, store,
		userRepo,
		bucketRepo,
		repo.NewObjectRepo(pool),
		repo.NewMultipartRepo(pool),
	)
	svc.Orgs = orgRepo
	svc.Migrations = migRepo
	svc.WebhookDeliveries = whDelivRepo
	svc.Mailer = mailer.NewFromConfig(cfg)
	svc.Audit = auditRepo
	svc.Shares = repo.NewShareRepo(pool)
	svc.Replication = repo.NewReplicationRepo(pool)
	svc.Domains = repo.NewDomainRepo(pool)
	svc.Events = events.NewDispatcher(64, 2)
	svc.Events.SetCipher(cipher)
	svc.Events.SetDeliveryRecorder(whDelivRepo)
	svc.Events.SetAllowPrivateTargets(cfg.AllowPrivateTargets)
	svc.Metrics = metrics.NewRegistry(func(mctx context.Context) (*model.Stats, *model.DiskStats, error) {
		st, _ := bucketRepo.GetStats(mctx, nil)
		dk, _ := store.DiskUsage()
		return st, dk, nil
	})
	repWorker := replication.NewWorker(svc)
	svc.Replicator = repWorker

	billingSvc := billing.NewService(cfg, billingRepo, userRepo, auditRepo, cipher)
	billingSvc.SetNotifier(svc.Mailer)
	billingSvc.SetDeliveryRepo(whDelivRepo)
	if err := billingSvc.Seed(ctx); err != nil {
		svc.Events.Close()
		pool.Close()
		t.Fatalf("billingSvc.Seed: %v", err)
	}
	svc.Billing = billingSvc

	if err := svc.Bootstrap(ctx); err != nil {
		billingSvc.Close()
		svc.Events.Close()
		pool.Close()
		t.Fatalf("Bootstrap: %v", err)
	}

	s3Srv := httptest.NewServer(s3api.NewServer(svc))
	cfg.S3PublicURL = s3Srv.URL

	paymentSvc := payments.NewService(cfg, payRepo, billingSvc, auditRepo)
	migWorker := migrator.NewWorker(svc, migRepo)

	lcWorker := lifecycle.NewWorker(svc)
	consoleHandler := console.NewServer(svc, pool, lcWorker)
	consoleHandler.SetReplicator(repWorker)
	consoleHandler.SetBilling(billingSvc)
	consoleHandler.SetPayments(paymentSvc)
	consoleHandler.SetMigrator(migWorker)
	consoleSrv := httptest.NewServer(consoleHandler)
	cfg.ConsolePublicURL = consoleSrv.URL

	t.Cleanup(func() {
		migWorker.Close()
		consoleSrv.Close()
		s3Srv.Close()
		billingSvc.Close()
		svc.Events.Close()
		pool.Close()
	})
	return &consoleTestEnv{
		pool:       pool,
		svc:        svc,
		billingSvc: billingSvc,
		paymentSvc: paymentSvc,
		migWorker:  migWorker,
		s3Srv:      s3Srv,
		consoleSrv: consoleSrv,
		cipher:     cipher,
	}
}

func TestConsoleAPIWorkflow(t *testing.T) {
	env := setupConsoleEnv(t, nil)
	consoleSrv := env.consoleSrv

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}

	// Unauthenticated request rejected.
	resp, _ := client.Get(consoleSrv.URL + "/api/v1/buckets")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 before login, got %d", resp.StatusCode)
	}
	_ = resp.Body.Close()

	// Login as admin.
	loginResp, err := client.Post(consoleSrv.URL+"/api/v1/auth/login", "application/json", strings.NewReader(`{"identifier":"admin","password":"kloudadmin123"}`))
	if err != nil || loginResp.StatusCode != http.StatusOK {
		t.Fatalf("login failed: status=%v err=%v", loginResp, err)
	}
	_ = loginResp.Body.Close()

	// Create access key.
	akResp, err := client.Post(consoleSrv.URL+"/api/v1/access-keys", "application/json", strings.NewReader(`{"name":"console-key"}`))
	if err != nil || akResp.StatusCode != http.StatusCreated {
		t.Fatalf("create access key failed: status=%v err=%v", akResp, err)
	}
	var akData struct {
		AccessKey struct {
			ID          string `json:"id"`
			AccessKeyID string `json:"access_key_id"`
		} `json:"access_key"`
		Secret string `json:"secret_access_key"`
	}
	_ = json.NewDecoder(akResp.Body).Decode(&akData)
	_ = akResp.Body.Close()
	if akData.Secret == "" {
		t.Fatalf("expected plaintext secret returned once")
	}

	// Create encrypted bucket.
	bResp, err := client.Post(consoleSrv.URL+"/api/v1/buckets", "application/json", strings.NewReader(`{"name":"web-files","is_public":false,"versioning_status":"Enabled","default_encryption":"AES256"}`))
	if err != nil || bResp.StatusCode != http.StatusCreated {
		t.Fatalf("create bucket failed: status=%v err=%v", bResp, err)
	}
	_ = bResp.Body.Close()

	uploadFile := func(key, body string) {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		_ = mw.WriteField("key", key)
		fw, _ := mw.CreateFormFile("file", key)
		_, _ = fw.Write([]byte(body))
		_ = mw.Close()
		upResp, err := client.Post(consoleSrv.URL+"/api/v1/buckets/web-files/objects/upload", mw.FormDataContentType(), &buf)
		if err != nil || upResp.StatusCode != http.StatusCreated {
			t.Fatalf("upload %s failed: status=%v err=%v", key, upResp, err)
		}
		_ = upResp.Body.Close()
	}

	uploadFile("hello.txt", "console upload ok")
	uploadFile("docs/report.txt", "quarterly report")

	// Search objects.
	sResp, err := client.Get(consoleSrv.URL + "/api/v1/buckets/web-files/objects?search=report")
	if err != nil || sResp.StatusCode != http.StatusOK {
		t.Fatalf("search failed: %v", err)
	}
	var sData model.ListObjectsOutput
	_ = json.NewDecoder(sResp.Body).Decode(&sData)
	_ = sResp.Body.Close()
	if len(sData.Objects) != 1 || sData.Objects[0].Key != "docs/report.txt" {
		t.Fatalf("unexpected search results: %+v", sData.Objects)
	}

	// Update & read tags via console API.
	tagReq, _ := http.NewRequest(http.MethodPut, consoleSrv.URL+"/api/v1/buckets/web-files/objects/tags", strings.NewReader(`{"key":"hello.txt","tags":{"owner":"david"}}`))
	tagReq.Header.Set("Content-Type", "application/json")
	tagResp, err := client.Do(tagReq)
	if err != nil || tagResp.StatusCode != http.StatusOK {
		t.Fatalf("put tags failed: status=%v err=%v", tagResp, err)
	}
	_ = tagResp.Body.Close()

	// Move/rename object.
	mvResp, err := client.Post(consoleSrv.URL+"/api/v1/buckets/web-files/objects/move", "application/json", strings.NewReader(`{"source_key":"docs/report.txt","dest_bucket":"web-files","dest_key":"archive/report.txt"}`))
	if err != nil || mvResp.StatusCode != http.StatusOK {
		t.Fatalf("move failed: status=%v err=%v", mvResp, err)
	}
	_ = mvResp.Body.Close()

	// Batch ZIP download.
	zipResp, err := client.Post(consoleSrv.URL+"/api/v1/buckets/web-files/objects/batch-download", "application/json", strings.NewReader(`{"keys":["hello.txt","archive/report.txt"]}`))
	if err != nil || zipResp.StatusCode != http.StatusOK {
		t.Fatalf("batch-download failed: status=%v err=%v", zipResp, err)
	}
	zipBytes, _ := io.ReadAll(zipResp.Body)
	_ = zipResp.Body.Close()
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil || len(zr.File) != 2 {
		t.Fatalf("expected valid zip with 2 entries, got err=%v count=%d", err, len(zr.File))
	}

	// Batch delete.
	bdResp, err := client.Post(consoleSrv.URL+"/api/v1/buckets/web-files/objects/batch-delete", "application/json", strings.NewReader(`{"keys":["archive/report.txt"]}`))
	if err != nil || bdResp.StatusCode != http.StatusOK {
		t.Fatalf("batch-delete failed: status=%v err=%v", bdResp, err)
	}
	_ = bdResp.Body.Close()

	// Generate presigned GET URL and fetch encrypted object directly from S3 server.
	pResp, err := client.Post(consoleSrv.URL+"/api/v1/buckets/web-files/objects/presign", "application/json", strings.NewReader(`{"key":"hello.txt","method":"GET","expires_seconds":300}`))
	if err != nil || pResp.StatusCode != http.StatusOK {
		t.Fatalf("presign failed: status=%v err=%v", pResp, err)
	}
	var pData struct {
		URL string `json:"url"`
	}
	_ = json.NewDecoder(pResp.Body).Decode(&pData)
	_ = pResp.Body.Close()

	dlResp, err := http.Get(pData.URL)
	if err != nil || dlResp.StatusCode != http.StatusOK {
		t.Fatalf("presigned download failed: status=%v err=%v", dlResp, err)
	}
	dlBytes, _ := io.ReadAll(dlResp.Body)
	_ = dlResp.Body.Close()
	if string(dlBytes) != "console upload ok" {
		t.Fatalf("unexpected presigned payload: %q", string(dlBytes))
	}

	// Prometheus /metrics endpoint.
	mResp, err := client.Get(consoleSrv.URL + "/metrics")
	if err != nil || mResp.StatusCode != http.StatusOK {
		t.Fatalf("metrics failed: status=%v err=%v", mResp, err)
	}
	mBody, _ := io.ReadAll(mResp.Body)
	_ = mResp.Body.Close()
	if !strings.Contains(string(mBody), "kloud_storage_buckets_total") {
		t.Fatalf("missing prometheus gauge in /metrics")
	}

	// System health, maintenance triggers, and audit logs.
	hResp, err := client.Get(consoleSrv.URL + "/api/v1/admin/system/health")
	if err != nil || hResp.StatusCode != http.StatusOK {
		t.Fatalf("system health failed: status=%v err=%v", hResp, err)
	}
	_ = hResp.Body.Close()

	lcResp, err := client.Post(consoleSrv.URL+"/api/v1/admin/maintenance/lifecycle", "application/json", nil)
	if err != nil || lcResp.StatusCode != http.StatusOK {
		t.Fatalf("run lifecycle failed: status=%v err=%v", lcResp, err)
	}
	_ = lcResp.Body.Close()

	gcResp, err := client.Post(consoleSrv.URL+"/api/v1/admin/maintenance/gc", "application/json", nil)
	if err != nil || gcResp.StatusCode != http.StatusOK {
		t.Fatalf("run gc failed: status=%v err=%v", gcResp, err)
	}
	_ = gcResp.Body.Close()

	alResp, err := client.Get(consoleSrv.URL + "/api/v1/audit-logs?bucket=web-files")
	if err != nil || alResp.StatusCode != http.StatusOK {
		t.Fatalf("audit logs failed: status=%v err=%v", alResp, err)
	}
	var alData struct {
		Logs []model.AuditLog `json:"logs"`
	}
	_ = json.NewDecoder(alResp.Body).Decode(&alData)
	_ = alResp.Body.Close()
	if len(alData.Logs) < 3 {
		t.Fatalf("expected audit logs >= 3, got %d", len(alData.Logs))
	}

	// Admin creates regular user with quota.
	uResp, err := client.Post(consoleSrv.URL+"/api/v1/users", "application/json", strings.NewReader(`{"username":"maria","email":"maria@kloud.local","password":"password123","role":"user","quota_bytes":1048576}`))
	if err != nil || uResp.StatusCode != http.StatusCreated {
		t.Fatalf("create user failed: status=%v err=%v", uResp, err)
	}
	_ = uResp.Body.Close()

	htmlResp, err := client.Get(consoleSrv.URL + "/")
	if err != nil || htmlResp.StatusCode != http.StatusOK {
		t.Fatalf("SPA index failed: status=%v err=%v", htmlResp, err)
	}
	htmlBody, _ := io.ReadAll(htmlResp.Body)
	_ = htmlResp.Body.Close()
	if !strings.Contains(string(htmlBody), "Kloud") {
		t.Fatalf("unexpected SPA HTML")
	}
}

func TestConsole2FAAndLoginRateLimit(t *testing.T) {
	env := setupConsoleEnv(t, func(c *config.Config) {
		c.LoginMaxAttempts = 3
		c.LoginWindow = time.Minute
	})
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}

	// Login first.
	resp, err := client.Post(env.consoleSrv.URL+"/api/v1/auth/login", "application/json", strings.NewReader(`{"identifier":"admin","password":"kloudadmin123"}`))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("login failed: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	// 2FA setup.
	setupResp, err := client.Post(env.consoleSrv.URL+"/api/v1/auth/2fa/setup", "application/json", nil)
	if err != nil || setupResp.StatusCode != http.StatusOK {
		t.Fatalf("2fa setup failed: resp=%v err=%v", setupResp, err)
	}
	var setupData struct {
		Secret     string `json:"secret"`
		OTPAuthURI string `json:"otpauth_uri"`
	}
	_ = json.NewDecoder(setupResp.Body).Decode(&setupData)
	_ = setupResp.Body.Close()
	if setupData.Secret == "" || !strings.HasPrefix(setupData.OTPAuthURI, "otpauth://totp/") {
		t.Fatalf("unexpected 2fa setup payload: %+v", setupData)
	}

	// Enable 2FA with computed TOTP code.
	totpNow := time.Now()
	code, err := crypto.ComputeTOTP(setupData.Secret, totpNow)
	if err != nil {
		t.Fatalf("ComputeTOTP: %v", err)
	}
	enResp, err := client.Post(env.consoleSrv.URL+"/api/v1/auth/2fa/enable", "application/json", strings.NewReader(`{"code":"`+code+`"}`))
	if err != nil || enResp.StatusCode != http.StatusOK {
		t.Fatalf("2fa enable failed: resp=%v err=%v", enResp, err)
	}
	_ = enResp.Body.Close()

	// Logout.
	outResp, _ := client.Post(env.consoleSrv.URL+"/api/v1/auth/logout", "application/json", nil)
	_ = outResp.Body.Close()

	// Login without TOTP -> 200 {mfa_required: true}.
	mfaResp, err := client.Post(env.consoleSrv.URL+"/api/v1/auth/login", "application/json", strings.NewReader(`{"identifier":"admin","password":"kloudadmin123"}`))
	if err != nil || mfaResp.StatusCode != http.StatusOK {
		t.Fatalf("mfa prompt failed: resp=%v err=%v", mfaResp, err)
	}
	var mfaData struct {
		MFARequired bool `json:"mfa_required"`
	}
	_ = json.NewDecoder(mfaResp.Body).Decode(&mfaData)
	_ = mfaResp.Body.Close()
	if !mfaData.MFARequired {
		t.Fatalf("expected mfa_required=true")
	}

	// Login with valid TOTP from the next step (enable consumed current step) -> authenticated.
	code, err = crypto.ComputeTOTP(setupData.Secret, totpNow.Add(30*time.Second))
	if err != nil {
		t.Fatalf("ComputeTOTP: %v", err)
	}
	okResp, err := client.Post(env.consoleSrv.URL+"/api/v1/auth/login", "application/json", strings.NewReader(`{"identifier":"admin","password":"kloudadmin123","totp_code":"`+code+`"}`))
	if err != nil || okResp.StatusCode != http.StatusOK {
		t.Fatalf("2fa login failed: resp=%v err=%v", okResp, err)
	}
	_ = okResp.Body.Close()

	// Disable 2FA.
	disResp, err := client.Post(env.consoleSrv.URL+"/api/v1/auth/2fa/disable", "application/json", strings.NewReader(`{"password":"kloudadmin123"}`))
	if err != nil || disResp.StatusCode != http.StatusOK {
		t.Fatalf("2fa disable failed: resp=%v err=%v", disResp, err)
	}
	_ = disResp.Body.Close()

	// Login rate limit: 3 bad logins then 4th gets 429.
	anonClient := &http.Client{}
	for i := 0; i < 3; i++ {
		r, _ := anonClient.Post(env.consoleSrv.URL+"/api/v1/auth/login", "application/json", strings.NewReader(`{"identifier":"bruteforce","password":"wrong"}`))
		if r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d expected 401, got %d", i+1, r.StatusCode)
		}
		_ = r.Body.Close()
	}
	r4, _ := anonClient.Post(env.consoleSrv.URL+"/api/v1/auth/login", "application/json", strings.NewReader(`{"identifier":"bruteforce","password":"wrong"}`))
	if r4.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after max login attempts, got %d", r4.StatusCode)
	}
	_ = r4.Body.Close()
}

type mockTifaagesUser struct {
	sub           string
	name          string
	email         string
	emailVerified bool
	username      string
	roles         []string
	permissions   []string
}

type mockTifaagesIdP struct {
	srv     *httptest.Server
	privKey *rsa.PrivateKey
	kid     string

	mu            sync.Mutex
	currentUser   mockTifaagesUser
	lastChallenge string
	lastNonce     string
	lastRedirect  string
	lastIDToken   string
	lastAccess    string
	tokens        map[string]mockTifaagesUser
}

func newMockTifaagesIdP(t *testing.T) *mockTifaagesIdP {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	m := &mockTifaagesIdP{
		privKey: priv,
		kid:     "tifaages-test-key-1",
		tokens:  make(map[string]mockTifaagesUser),
	}
	m.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                                      m.srv.URL,
				"authorization_endpoint":                      m.srv.URL + "/authorize",
				"token_endpoint":                              m.srv.URL + "/oauth/token",
				"userinfo_endpoint":                           m.srv.URL + "/userinfo",
				"jwks_uri":                                    m.srv.URL + "/keys",
				"end_session_endpoint":                        m.srv.URL + "/end_session",
				"id_token_signing_alg_values_supported":       []string{"RS256"},
				"code_challenge_methods_supported":            []string{"S256"},
				"authorization_response_iss_parameter_supported": true,
				"token_endpoint_auth_methods_supported":       []string{"none", "client_secret_basic", "client_secret_post"},
			})
		case "/keys":
			n := base64.RawURLEncoding.EncodeToString(priv.PublicKey.N.Bytes())
			e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.PublicKey.E)).Bytes())
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]string{{
					"kty": "RSA",
					"use": "sig",
					"alg": "RS256",
					"kid": m.kid,
					"n":   n,
					"e":   e,
				}},
			})
		case "/oauth/token":
			cid, csec, ok := r.BasicAuth()
			if !ok || cid != "kloud-client" || csec != "kloud-secret" {
				http.Error(w, `{"error":"invalid_client"}`, http.StatusUnauthorized)
				return
			}
			if err := r.ParseForm(); err != nil {
				http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
				return
			}
			verifier := r.FormValue("code_verifier")
			sum := sha256.Sum256([]byte(verifier))
			gotChallenge := base64.RawURLEncoding.EncodeToString(sum[:])

			m.mu.Lock()
			wantChallenge := m.lastChallenge
			nonce := m.lastNonce
			u := m.currentUser
			m.mu.Unlock()

			if verifier == "" || gotChallenge != wantChallenge {
				http.Error(w, `{"error":"invalid_grant","error_description":"pkce mismatch"}`, http.StatusBadRequest)
				return
			}

			now := time.Now()
			// Tifaages spec: NO name/email/roles/permissions inside id_token.
			idTok := m.signJWT(t, map[string]any{
				"iss":   m.srv.URL,
				"sub":   u.sub,
				"aud":   "kloud-client",
				"nonce": nonce,
				"iat":   now.Unix(),
				"exp":   now.Add(15 * time.Minute).Unix(),
			})
			// Tifaages spec: access_token carries aud=api:<client_id>, roles, permissions.
			accessTok := m.signJWT(t, map[string]any{
				"iss":         m.srv.URL,
				"sub":         u.sub,
				"aud":         "api:kloud-client",
				"iat":         now.Unix(),
				"exp":         now.Add(15 * time.Minute).Unix(),
				"roles":       u.roles,
				"permissions": u.permissions,
			})
			m.mu.Lock()
			m.lastIDToken = idTok
			m.lastAccess = accessTok
			m.tokens[accessTok] = u
			m.mu.Unlock()

			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": accessTok,
				"id_token":     idTok,
				"token_type":   "Bearer",
				"expires_in":   900,
			})
		case "/userinfo":
			auth := r.Header.Get("Authorization")
			if !strings.HasPrefix(auth, "Bearer ") {
				http.Error(w, `{"error":"invalid_token"}`, http.StatusUnauthorized)
				return
			}
			raw := strings.TrimPrefix(auth, "Bearer ")
			m.mu.Lock()
			u, ok := m.tokens[raw]
			m.mu.Unlock()
			if !ok {
				http.Error(w, `{"error":"invalid_token"}`, http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sub":                u.sub,
				"name":               u.name,
				"email":              u.email,
				"email_verified":     u.emailVerified,
				"preferred_username": u.username,
				"roles":              u.roles,
				"permissions":        u.permissions,
			})
		case "/end_session":
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockTifaagesIdP) signJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	hdrJSON, _ := json.Marshal(map[string]string{
		"alg": "RS256",
		"typ": "JWT",
		"kid": m.kid,
	})
	bodyJSON, _ := json.Marshal(claims)
	unsigned := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(bodyJSON)
	sum := sha256.Sum256([]byte(unsigned))
	sig, err := rsa.SignPKCS1v15(rand.Reader, m.privKey, stdcrypto.SHA256, sum[:])
	if err != nil {
		t.Fatalf("rsa.SignPKCS1v15: %v", err)
	}
	return unsigned + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func (m *mockTifaagesIdP) setUser(u mockTifaagesUser) {
	m.mu.Lock()
	m.currentUser = u
	m.mu.Unlock()
}

func (m *mockTifaagesIdP) registerAccessToken(t *testing.T, u mockTifaagesUser, aud string, exp time.Time) string {
	t.Helper()
	tok := m.signJWT(t, map[string]any{
		"iss":         m.srv.URL,
		"sub":         u.sub,
		"aud":         aud,
		"iat":         time.Now().Add(-time.Minute).Unix(),
		"exp":         exp.Unix(),
		"roles":       u.roles,
		"permissions": u.permissions,
	})
	m.mu.Lock()
	m.tokens[tok] = u
	m.mu.Unlock()
	return tok
}

func (m *mockTifaagesIdP) loginViaOIDC(t *testing.T, client *http.Client, consoleURL, returnTo string) (string, *http.Response) {
	t.Helper()
	startURL := consoleURL + "/api/v1/auth/oidc/login"
	if returnTo != "" {
		startURL += "?return_to=" + url.QueryEscape(returnTo)
	}
	loginResp, err := client.Get(startURL)
	if err != nil || loginResp.StatusCode != http.StatusFound {
		t.Fatalf("oidc login redirect failed: resp=%v err=%v", loginResp, err)
	}
	loc, err := url.Parse(loginResp.Header.Get("Location"))
	_ = loginResp.Body.Close()
	if err != nil {
		t.Fatalf("parse redirect Location: %v", err)
	}
	q := loc.Query()
	state := q.Get("state")
	nonce := q.Get("nonce")
	challenge := q.Get("code_challenge")
	if state == "" || nonce == "" || challenge == "" || q.Get("code_challenge_method") != "S256" {
		t.Fatalf("missing PKCE/nonce/state params in %s", loc.String())
	}
	if loc.Host != strings.TrimPrefix(m.srv.URL, "http://") {
		t.Fatalf("unexpected authorize host: %s", loc.String())
	}
	m.mu.Lock()
	m.lastChallenge = challenge
	m.lastNonce = nonce
	m.lastRedirect = q.Get("redirect_uri")
	m.mu.Unlock()

	cbURL := consoleURL + "/api/v1/auth/oidc/callback?code=authcode1&state=" + url.QueryEscape(state) + "&iss=" + url.QueryEscape(m.srv.URL)
	cbResp, err := client.Get(cbURL)
	if err != nil {
		t.Fatalf("oidc callback error: %v", err)
	}
	return cbResp.Header.Get("Location"), cbResp
}

func TestConsoleOIDCSSO(t *testing.T) {
	idp := newMockTifaagesIdP(t)
	env := setupConsoleEnv(t, func(c *config.Config) {
		c.OIDCIssuer = idp.srv.URL
		c.OIDCClientID = "kloud-client"
		c.OIDCClientSecret = "kloud-secret"
		c.OIDCProviderName = "MockTifaages"
		c.OIDCOnly = false
		c.OIDCAdminPermission = "kloud:admin"
	})

	// Check /api/v1/auth/providers.
	pResp, err := http.Get(env.consoleSrv.URL + "/api/v1/auth/providers")
	if err != nil || pResp.StatusCode != http.StatusOK {
		t.Fatalf("providers failed: %v", err)
	}
	var prov struct {
		OIDCEnabled      bool   `json:"oidc_enabled"`
		OIDCOnly         bool   `json:"oidc_only"`
		LocalAuthEnabled bool   `json:"local_auth_enabled"`
		Name             string `json:"oidc_provider_name"`
	}
	_ = json.NewDecoder(pResp.Body).Decode(&prov)
	_ = pResp.Body.Close()
	if !prov.OIDCEnabled || prov.OIDCOnly || !prov.LocalAuthEnabled || prov.Name != "MockTifaages" {
		t.Fatalf("unexpected providers: %+v", prov)
	}

	// 1. PKCE S256 + client_secret_basic + RS256 ID token + /userinfo login + return_to preservation.
	idp.setUser(mockTifaagesUser{
		sub:           "11111111-1111-1111-1111-111111111111",
		name:          "Alice SSO",
		email:         "sso.alice@test.local",
		emailVerified: true,
		username:      "alice",
		roles:         []string{"member"},
		permissions:   []string{"kloud:read"},
	})
	jar, _ := cookiejar.New(nil)
	noRedir := &http.Client{
		Jar:           jar,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
	}
	gotLoc, cbResp := idp.loginViaOIDC(t, noRedir, env.consoleSrv.URL, "/?view=buckets")
	_ = cbResp.Body.Close()
	if cbResp.StatusCode != http.StatusFound || gotLoc != "/?view=buckets" {
		t.Fatalf("oidc callback failed: status=%d loc=%s", cbResp.StatusCode, gotLoc)
	}
	idp.mu.Lock()
	gotRedirectURI := idp.lastRedirect
	lastIDToken := idp.lastIDToken
	idp.mu.Unlock()
	if gotRedirectURI != env.svc.Cfg.ConsolePublicURL+"/api/v1/auth/oidc/callback" {
		t.Fatalf("unexpected redirect_uri sent to IdP: %s", gotRedirectURI)
	}

	fetchMe := func(c *http.Client) model.User {
		t.Helper()
		meResp, err := c.Get(env.consoleSrv.URL + "/api/v1/auth/me")
		if err != nil || meResp.StatusCode != http.StatusOK {
			t.Fatalf("/me failed: resp=%v err=%v", meResp, err)
		}
		var meData struct {
			User model.User `json:"user"`
		}
		_ = json.NewDecoder(meResp.Body).Decode(&meData)
		_ = meResp.Body.Close()
		return meData.User
	}

	alice := fetchMe(noRedir)
	if alice.Username != "alice" || alice.DisplayName != "Alice SSO" || alice.Email != "sso.alice@test.local" || alice.Role != model.RoleUser {
		t.Fatalf("unexpected OIDC user: %+v", alice)
	}
	uResp, _ := noRedir.Get(env.consoleSrv.URL + "/api/v1/users")
	if uResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on /api/v1/users for regular OIDC user, got %d", uResp.StatusCode)
	}
	_ = uResp.Body.Close()

	// 2. Permission kloud:admin promotes user; removing it demotes user.
	idp.setUser(mockTifaagesUser{
		sub:           "11111111-1111-1111-1111-111111111111",
		name:          "Alice Admin",
		email:         "sso.alice@test.local",
		emailVerified: true,
		username:      "alice",
		roles:         []string{"admin"},
		permissions:   []string{"kloud:admin"},
	})
	_, cb2 := idp.loginViaOIDC(t, noRedir, env.consoleSrv.URL, "")
	_ = cb2.Body.Close()
	alice = fetchMe(noRedir)
	if alice.Role != model.RoleAdmin || alice.DisplayName != "Alice Admin" {
		t.Fatalf("expected promoted admin Alice Admin, got %+v", alice)
	}
	uResp2, _ := noRedir.Get(env.consoleSrv.URL + "/api/v1/users")
	if uResp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/v1/users after kloud:admin promotion, got %d", uResp2.StatusCode)
	}
	_ = uResp2.Body.Close()

	idp.setUser(mockTifaagesUser{
		sub:           "11111111-1111-1111-1111-111111111111",
		name:          "Alice Member",
		email:         "sso.alice@test.local",
		emailVerified: true,
		username:      "alice",
		roles:         []string{"member"},
		permissions:   []string{},
	})
	_, cb3 := idp.loginViaOIDC(t, noRedir, env.consoleSrv.URL, "")
	_ = cb3.Body.Close()
	alice = fetchMe(noRedir)
	if alice.Role != model.RoleUser {
		t.Fatalf("expected demoted user role, got %+v", alice)
	}
	uResp3, _ := noRedir.Get(env.consoleSrv.URL + "/api/v1/users")
	if uResp3.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on /api/v1/users after kloud:admin removal, got %d", uResp3.StatusCode)
	}
	_ = uResp3.Body.Close()

	// 3. Logout deletes DB session and returns /end_session URL with id_token_hint.
	outResp, err := noRedir.Post(env.consoleSrv.URL+"/api/v1/auth/logout", "application/json", nil)
	if err != nil || outResp.StatusCode != http.StatusOK {
		t.Fatalf("logout failed: resp=%v err=%v", outResp, err)
	}
	var outData struct {
		Status    string `json:"status"`
		LogoutURL string `json:"logout_url"`
	}
	_ = json.NewDecoder(outResp.Body).Decode(&outData)
	_ = outResp.Body.Close()
	logoutParsed, err := url.Parse(outData.LogoutURL)
	if err != nil || !strings.HasPrefix(outData.LogoutURL, idp.srv.URL+"/end_session?") {
		t.Fatalf("unexpected logout_url: %q err=%v", outData.LogoutURL, err)
	}
	if logoutParsed.Query().Get("client_id") != "kloud-client" ||
		logoutParsed.Query().Get("post_logout_redirect_uri") != env.svc.Cfg.ConsolePublicURL+"/" ||
		logoutParsed.Query().Get("id_token_hint") == "" ||
		lastIDToken == "" {
		t.Fatalf("incomplete end_session query: %s", outData.LogoutURL)
	}
	meAfterOut, _ := noRedir.Get(env.consoleSrv.URL + "/api/v1/auth/me")
	if meAfterOut.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout, got %d", meAfterOut.StatusCode)
	}
	_ = meAfterOut.Body.Close()

	// 4. Safe one-time email linking vs unverified non-hijack.
	ctx := context.Background()
	verifiedLocal := &model.User{
		Username:      "localver",
		Email:         "verified@test.local",
		EmailVerified: true,
		PasswordHash:  "x",
		Role:          model.RoleUser,
		IsActive:      true,
	}
	if err := env.svc.Users.CreateUser(ctx, verifiedLocal); err != nil {
		t.Fatalf("create verifiedLocal: %v", err)
	}
	unverifiedLocal := &model.User{
		Username:      "localunver",
		Email:         "unverified@test.local",
		EmailVerified: false,
		PasswordHash:  "x",
		Role:          model.RoleUser,
		IsActive:      true,
	}
	if err := env.svc.Users.CreateUser(ctx, unverifiedLocal); err != nil {
		t.Fatalf("create unverifiedLocal: %v", err)
	}

	// Verified <-> verified links to existing user ID.
	idp.setUser(mockTifaagesUser{
		sub:           "22222222-2222-2222-2222-222222222222",
		name:          "Verified Local",
		email:         "verified@test.local",
		emailVerified: true,
		username:      "localver",
	})
	verJar, _ := cookiejar.New(nil)
	verClient := &http.Client{Jar: verJar, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	locVer, cbVer := idp.loginViaOIDC(t, verClient, env.consoleSrv.URL, "")
	_ = cbVer.Body.Close()
	if locVer != "/" {
		t.Fatalf("expected verified email linking to succeed, got loc=%s", locVer)
	}
	linkedUser := fetchMe(verClient)
	if linkedUser.ID != verifiedLocal.ID {
		t.Fatalf("expected safe link to existing ID %s, got %s", verifiedLocal.ID, linkedUser.ID)
	}

	// IdP verified <-> local unverified MUST be rejected (no hijack).
	idp.setUser(mockTifaagesUser{
		sub:           "33333333-3333-3333-3333-333333333333",
		name:          "Hijack Attempt",
		email:         "unverified@test.local",
		emailVerified: true,
		username:      "hijack",
	})
	hijackJar, _ := cookiejar.New(nil)
	hijackClient := &http.Client{Jar: hijackJar, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	locHijack, cbHijack := idp.loginViaOIDC(t, hijackClient, env.consoleSrv.URL, "")
	_ = cbHijack.Body.Close()
	if locHijack != "/?sso_error=account" {
		t.Fatalf("expected unverified local account collision to be rejected, got loc=%s", locHijack)
	}
	reloadedUnver, _ := env.svc.Users.GetUserByID(ctx, unverifiedLocal.ID)
	if reloadedUnver.OIDCSubject != "" {
		t.Fatalf("unverified local account must not be linked, got sub=%q", reloadedUnver.OIDCSubject)
	}

	// 5. Error & security checks: invalid state, ?error=access_denied, wrong iss.
	badStateResp, _ := noRedir.Get(env.consoleSrv.URL + "/api/v1/auth/oidc/callback?code=x&state=wrong")
	_ = badStateResp.Body.Close()
	if badStateResp.Header.Get("Location") != "/?sso_error=invalid_state" {
		t.Fatalf("expected invalid_state redirect, got %s", badStateResp.Header.Get("Location"))
	}
	deniedResp, _ := noRedir.Get(env.consoleSrv.URL + "/api/v1/auth/oidc/callback?error=access_denied")
	_ = deniedResp.Body.Close()
	if deniedResp.Header.Get("Location") != "/?sso_error=access_denied" {
		t.Fatalf("expected access_denied redirect, got %s", deniedResp.Header.Get("Location"))
	}
	// Start flow to get valid cookie, then tamper with iss.
	startResp, _ := noRedir.Get(env.consoleSrv.URL + "/api/v1/auth/oidc/login")
	startLoc, _ := url.Parse(startResp.Header.Get("Location"))
	_ = startResp.Body.Close()
	badIssResp, _ := noRedir.Get(env.consoleSrv.URL + "/api/v1/auth/oidc/callback?code=x&state=" + url.QueryEscape(startLoc.Query().Get("state")) + "&iss=https://evil.example")
	_ = badIssResp.Body.Close()
	if badIssResp.Header.Get("Location") != "/?sso_error=invalid_issuer" {
		t.Fatalf("expected invalid_issuer redirect, got %s", badIssResp.Header.Get("Location"))
	}
}

func TestConsoleOIDCOnlyAndBearerJWT(t *testing.T) {
	idp := newMockTifaagesIdP(t)
	env := setupConsoleEnv(t, func(c *config.Config) {
		c.OIDCIssuer = idp.srv.URL
		c.OIDCClientID = "kloud-client"
		c.OIDCClientSecret = "kloud-secret"
		c.OIDCProviderName = "Tifaages"
		c.OIDCOnly = true
		c.OIDCAdminPermission = "kloud:admin"
	})

	// Providers reflect exclusive OIDC mode.
	pResp, err := http.Get(env.consoleSrv.URL + "/api/v1/auth/providers")
	if err != nil || pResp.StatusCode != http.StatusOK {
		t.Fatalf("providers failed: %v", err)
	}
	var prov struct {
		OIDCEnabled      bool `json:"oidc_enabled"`
		OIDCOnly         bool `json:"oidc_only"`
		LocalAuthEnabled bool `json:"local_auth_enabled"`
		SignupEnabled    bool `json:"signup_enabled"`
		RequireVerify    bool `json:"require_email_verification"`
	}
	_ = json.NewDecoder(pResp.Body).Decode(&prov)
	_ = pResp.Body.Close()
	if !prov.OIDCEnabled || !prov.OIDCOnly || prov.LocalAuthEnabled || prov.SignupEnabled || prov.RequireVerify {
		t.Fatalf("unexpected OIDC-only providers payload: %+v", prov)
	}

	// Local auth and self-service endpoints blocked with 403.
	blockedPaths := []string{
		"/api/v1/auth/login",
		"/api/v1/auth/register",
		"/api/v1/auth/forgot-password",
		"/api/v1/auth/reset-password",
		"/api/v1/auth/verify-email",
		"/api/v1/auth/resend-verification",
	}
	for _, p := range blockedPaths {
		r, err := http.Post(env.consoleSrv.URL+p, "application/json", strings.NewReader(`{}`))
		if err != nil {
			t.Fatalf("POST %s failed: %v", p, err)
		}
		_ = r.Body.Close()
		if r.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 on %s in OIDC-only mode, got %d", p, r.StatusCode)
		}
	}

	// Helper to perform Bearer requests.
	doBearer := func(method, path, tok string) *http.Response {
		t.Helper()
		req, _ := http.NewRequest(method, env.consoleSrv.URL+path, nil)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		return resp
	}

	apiUser := mockTifaagesUser{
		sub:           "44444444-4444-4444-4444-444444444444",
		name:          "API Member",
		email:         "api.member@test.local",
		emailVerified: true,
		username:      "apimember",
		roles:         []string{"member"},
		permissions:   []string{"kloud:read"},
	}

	// Missing Bearer -> 401.
	rMissing := doBearer(http.MethodGet, "/api/v1/auth/me", "")
	_ = rMissing.Body.Close()
	if rMissing.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on missing bearer, got %d", rMissing.StatusCode)
	}

	// ID token (aud=kloud-client) MUST be rejected as Bearer on API.
	idTok := idp.registerAccessToken(t, apiUser, "kloud-client", time.Now().Add(10*time.Minute))
	rID := doBearer(http.MethodGet, "/api/v1/auth/me", idTok)
	_ = rID.Body.Close()
	if rID.StatusCode != http.StatusUnauthorized || !strings.HasPrefix(rID.Header.Get("WWW-Authenticate"), "Bearer") {
		t.Fatalf("expected 401 + WWW-Authenticate: Bearer for ID token, got %d %q", rID.StatusCode, rID.Header.Get("WWW-Authenticate"))
	}

	// Expired access token -> 401 + WWW-Authenticate.
	expTok := idp.registerAccessToken(t, apiUser, "api:kloud-client", time.Now().Add(-5*time.Minute))
	rExp := doBearer(http.MethodGet, "/api/v1/auth/me", expTok)
	_ = rExp.Body.Close()
	if rExp.StatusCode != http.StatusUnauthorized || !strings.HasPrefix(rExp.Header.Get("WWW-Authenticate"), "Bearer") {
		t.Fatalf("expected 401 + WWW-Authenticate: Bearer for expired token, got %d %q", rExp.StatusCode, rExp.Header.Get("WWW-Authenticate"))
	}

	// Wrong audience -> 401 + WWW-Authenticate.
	wrongAudTok := idp.registerAccessToken(t, apiUser, "api:other-app", time.Now().Add(10*time.Minute))
	rAud := doBearer(http.MethodGet, "/api/v1/auth/me", wrongAudTok)
	_ = rAud.Body.Close()
	if rAud.StatusCode != http.StatusUnauthorized || !strings.HasPrefix(rAud.Header.Get("WWW-Authenticate"), "Bearer") {
		t.Fatalf("expected 401 + WWW-Authenticate: Bearer for wrong aud, got %d %q", rAud.StatusCode, rAud.Header.Get("WWW-Authenticate"))
	}

	// Valid access token without kloud:admin -> 200 on /me, 403 on /users and /2fa/setup.
	validTok := idp.registerAccessToken(t, apiUser, "api:kloud-client", time.Now().Add(10*time.Minute))
	rMe := doBearer(http.MethodGet, "/api/v1/auth/me", validTok)
	if rMe.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /me with valid access token, got %d", rMe.StatusCode)
	}
	var meData struct {
		OIDCOnly bool       `json:"oidc_only"`
		User     model.User `json:"user"`
	}
	_ = json.NewDecoder(rMe.Body).Decode(&meData)
	_ = rMe.Body.Close()
	if !meData.OIDCOnly || meData.User.DisplayName != "API Member" || meData.User.Role != model.RoleUser {
		t.Fatalf("unexpected /me payload for bearer user: %+v", meData)
	}

	rUsers := doBearer(http.MethodGet, "/api/v1/users", validTok)
	_ = rUsers.Body.Close()
	if rUsers.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on /api/v1/users for non-admin bearer, got %d", rUsers.StatusCode)
	}

	r2FA := doBearer(http.MethodPost, "/api/v1/auth/2fa/setup", validTok)
	_ = r2FA.Body.Close()
	if r2FA.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on /api/v1/auth/2fa/setup in OIDC-only mode, got %d", r2FA.StatusCode)
	}

	// Valid access token with kloud:admin -> syncs role to admin and allows /api/v1/users.
	adminUser := apiUser
	adminUser.permissions = []string{"kloud:admin"}
	adminTok := idp.registerAccessToken(t, adminUser, "api:kloud-client", time.Now().Add(10*time.Minute))
	rAdminUsers := doBearer(http.MethodGet, "/api/v1/users", adminTok)
	_ = rAdminUsers.Body.Close()
	if rAdminUsers.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/v1/users with kloud:admin bearer, got %d", rAdminUsers.StatusCode)
	}
}

func TestConsoleSharesThumbnailsRangeMetadataWebhooksScrubAndRotateKey(t *testing.T) {
	env := setupConsoleEnv(t, func(c *config.Config) { c.AllowPrivateTargets = true })
	ctx := context.Background()

	// Start HMAC webhook receiver.
	var (
		whMu      sync.Mutex
		whPayload []byte
		whSig     string
		whCh      = make(chan struct{}, 4)
	)
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		whMu.Lock()
		whPayload = b
		whSig = r.Header.Get("X-Kloud-Signature-256")
		whMu.Unlock()
		select {
		case whCh <- struct{}{}:
		default:
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	loginResp, err := client.Post(env.consoleSrv.URL+"/api/v1/auth/login", "application/json", strings.NewReader(`{"identifier":"admin","password":"kloudadmin123"}`))
	if err != nil || loginResp.StatusCode != http.StatusOK {
		t.Fatalf("login failed: %v", err)
	}
	_ = loginResp.Body.Close()

	// Create encrypted bucket.
	bResp, err := client.Post(env.consoleSrv.URL+"/api/v1/buckets", "application/json", strings.NewReader(`{"name":"media-box","default_encryption":"AES256"}`))
	if err != nil || bResp.StatusCode != http.StatusCreated {
		t.Fatalf("create bucket failed: resp=%v err=%v", bResp, err)
	}
	_ = bResp.Body.Close()

	// Configure webhook on media-box.
	whReqBody := `{"rules":[{"id":"r1","url":"` + whSrv.URL + `","events":["s3:ObjectCreated:*"],"secret":"topsecret","enabled":true}]}`
	whReq, _ := http.NewRequest(http.MethodPut, env.consoleSrv.URL+"/api/v1/buckets/media-box/webhooks", strings.NewReader(whReqBody))
	whReq.Header.Set("Content-Type", "application/json")
	whResp, err := client.Do(whReq)
	if err != nil || whResp.StatusCode != http.StatusOK {
		t.Fatalf("put webhooks failed: resp=%v err=%v", whResp, err)
	}
	_ = whResp.Body.Close()

	// Create an access key to verify RotateMasterKey keeps it usable.
	akResp, err := client.Post(env.consoleSrv.URL+"/api/v1/access-keys", "application/json", strings.NewReader(`{"name":"rotate-check"}`))
	if err != nil || akResp.StatusCode != http.StatusCreated {
		t.Fatalf("create access key failed: resp=%v err=%v", akResp, err)
	}
	var akData struct {
		AccessKey struct {
			AccessKeyID string `json:"access_key_id"`
		} `json:"access_key"`
		Secret string `json:"secret_access_key"`
	}
	_ = json.NewDecoder(akResp.Body).Decode(&akData)
	_ = akResp.Body.Close()

	// Upload a real PNG image for thumbnail test.
	img := image.NewRGBA(image.Rect(0, 0, 120, 80))
	for y := 0; y < 80; y++ {
		for x := 0; x < 120; x++ {
			img.Set(x, y, color.RGBA{R: 30, G: 140, B: 220, A: 255})
		}
	}
	var pngBuf bytes.Buffer
	_ = png.Encode(&pngBuf, img)

	uploadBytes := func(key, ct string, data []byte) {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		_ = mw.WriteField("key", key)
		fw, _ := mw.CreateFormFile("file", key)
		_, _ = fw.Write(data)
		_ = mw.Close()
		upResp, err := client.Post(env.consoleSrv.URL+"/api/v1/buckets/media-box/objects/upload", mw.FormDataContentType(), &buf)
		if err != nil || upResp.StatusCode != http.StatusCreated {
			t.Fatalf("upload %s failed: resp=%v err=%v", key, upResp, err)
		}
		_ = upResp.Body.Close()
	}

	uploadBytes("pic.png", "image/png", pngBuf.Bytes())
	uploadBytes("story.txt", "text/plain", []byte("0123456789abcdefghij"))

	// Verify HMAC webhook delivery.
	select {
	case <-whCh:
		whMu.Lock()
		gotSig := whSig
		gotPayload := append([]byte(nil), whPayload...)
		whMu.Unlock()
		mac := hmac.New(sha256.New, []byte("topsecret"))
		mac.Write(gotPayload)
		wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		if gotSig != wantSig {
			t.Fatalf("webhook HMAC mismatch: got %q want %q", gotSig, wantSig)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for webhook delivery")
	}

	// Thumbnail endpoint returns image/jpeg.
	thResp, err := client.Get(env.consoleSrv.URL + "/api/v1/buckets/media-box/objects/thumbnail?key=pic.png&w=64")
	if err != nil || thResp.StatusCode != http.StatusOK || thResp.Header.Get("Content-Type") != "image/jpeg" {
		t.Fatalf("thumbnail failed: status=%v ct=%s err=%v", thResp.StatusCode, thResp.Header.Get("Content-Type"), err)
	}
	thBytes, _ := io.ReadAll(thResp.Body)
	_ = thResp.Body.Close()
	if len(thBytes) < 10 {
		t.Fatalf("thumbnail body unexpectedly empty")
	}

	// Console Range download -> 206 Partial Content.
	rngReq, _ := http.NewRequest(http.MethodGet, env.consoleSrv.URL+"/api/v1/buckets/media-box/objects/download?key=story.txt", nil)
	rngReq.Header.Set("Range", "bytes=0-9")
	rngResp, err := client.Do(rngReq)
	if err != nil || rngResp.StatusCode != http.StatusPartialContent {
		t.Fatalf("range download failed: status=%v err=%v", rngResp.StatusCode, err)
	}
	rngBody, _ := io.ReadAll(rngResp.Body)
	_ = rngResp.Body.Close()
	if string(rngBody) != "0123456789" {
		t.Fatalf("unexpected range body: %q", string(rngBody))
	}

	// Update metadata.
	metaReq, _ := http.NewRequest(http.MethodPut, env.consoleSrv.URL+"/api/v1/buckets/media-box/objects/metadata", strings.NewReader(`{"key":"story.txt","content_type":"text/markdown","user_metadata":{"author":"kloud"}}`))
	metaReq.Header.Set("Content-Type", "application/json")
	metaResp, err := client.Do(metaReq)
	if err != nil || metaResp.StatusCode != http.StatusOK {
		t.Fatalf("metadata update failed: status=%v err=%v", metaResp.StatusCode, err)
	}
	var metaObj model.ObjectVersion
	_ = json.NewDecoder(metaResp.Body).Decode(&metaObj)
	_ = metaResp.Body.Close()
	if metaObj.ContentType != "text/markdown" || metaObj.UserMetadata["author"] != "kloud" {
		t.Fatalf("unexpected updated metadata: %+v", metaObj)
	}

	// Short share links: public + password-protected + max_downloads exhaustion.
	pubShareResp, err := client.Post(env.consoleSrv.URL+"/api/v1/buckets/media-box/shares", "application/json", strings.NewReader(`{"key":"story.txt","slug":"pub123","max_downloads":1}`))
	if err != nil || pubShareResp.StatusCode != http.StatusCreated {
		t.Fatalf("create public share failed: status=%v err=%v", pubShareResp.StatusCode, err)
	}
	_ = pubShareResp.Body.Close()

	// Public share download works once, then returns 410 Gone.
	anon := &http.Client{}
	sDL1, err := anon.Get(env.consoleSrv.URL + "/s/pub123?dl=1")
	if err != nil || sDL1.StatusCode != http.StatusOK {
		t.Fatalf("public share dl 1 failed: status=%v err=%v", sDL1.StatusCode, err)
	}
	dl1Body, _ := io.ReadAll(sDL1.Body)
	_ = sDL1.Body.Close()
	if string(dl1Body) != "0123456789abcdefghij" {
		t.Fatalf("unexpected share body: %q", string(dl1Body))
	}
	sDL2, _ := anon.Get(env.consoleSrv.URL + "/s/pub123?dl=1")
	if sDL2.StatusCode != http.StatusGone {
		t.Fatalf("expected 410 Gone after max_downloads exhausted, got %d", sDL2.StatusCode)
	}
	_ = sDL2.Body.Close()

	// Password-protected share: wrong password -> 401, right password -> 200.
	pwShareResp, err := client.Post(env.consoleSrv.URL+"/api/v1/buckets/media-box/shares", "application/json", strings.NewReader(`{"key":"story.txt","slug":"sec456","password":"open-sesame"}`))
	if err != nil || pwShareResp.StatusCode != http.StatusCreated {
		t.Fatalf("create protected share failed: status=%v err=%v", pwShareResp.StatusCode, err)
	}
	_ = pwShareResp.Body.Close()

	wrongResp, _ := anon.PostForm(env.consoleSrv.URL+"/s/sec456/download", url.Values{"password": {"nope"}})
	if wrongResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong share password, got %d", wrongResp.StatusCode)
	}
	_ = wrongResp.Body.Close()

	rightResp, _ := anon.PostForm(env.consoleSrv.URL+"/s/sec456/download", url.Values{"password": {"open-sesame"}})
	if rightResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on right share password, got %d", rightResp.StatusCode)
	}
	rightBody, _ := io.ReadAll(rightResp.Body)
	_ = rightResp.Body.Close()
	if string(rightBody) != "0123456789abcdefghij" {
		t.Fatalf("unexpected protected share payload: %q", string(rightBody))
	}

	// Scrub endpoint reports zero corrupt/missing blobs.
	scResp, err := client.Post(env.consoleSrv.URL+"/api/v1/admin/maintenance/scrub", "application/json", nil)
	if err != nil || scResp.StatusCode != http.StatusOK {
		t.Fatalf("scrub failed: status=%v err=%v", scResp.StatusCode, err)
	}
	var scRep model.ScrubReport
	_ = json.NewDecoder(scResp.Body).Decode(&scRep)
	_ = scResp.Body.Close()
	if scRep.Checked < 2 || scRep.Corrupted != 0 || scRep.Missing != 0 {
		t.Fatalf("unexpected scrub report: %+v", scRep)
	}

	// RotateMasterKey re-encrypts access keys and SSE DEKs without breaking reads.
	newCipher, err := crypto.NewCipher("new-rotated-master-key-32-bytes!")
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	counts, err := env.svc.RotateMasterKey(ctx, env.cipher, newCipher)
	if err != nil {
		t.Fatalf("RotateMasterKey: %v", err)
	}
	if counts["access_keys"] < 1 || counts["objects_sse"] < 2 {
		t.Fatalf("unexpected rotation counts: %+v", counts)
	}
	env.svc.Cipher = newCipher
	gotSecret, _, _, err := env.svc.LookupAccessKeySecret(ctx, akData.AccessKey.AccessKeyID)
	if err != nil || gotSecret != akData.Secret {
		t.Fatalf("access key unreadable after rotation: err=%v", err)
	}
	bMeta, _ := env.svc.Buckets.GetBucketByName(ctx, "media-box")
	storyObj, _ := env.svc.Objects.GetLatestObject(ctx, bMeta.ID, "story.txt")
	rc, err := env.svc.OpenObject(storyObj)
	if err != nil {
		t.Fatalf("OpenObject after rotation failed: %v", err)
	}
	afterRot, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(afterRot) != "0123456789abcdefghij" {
		t.Fatalf("unexpected payload after key rotation: %q", string(afterRot))
	}
}

func TestConsoleBillingAndUsage(t *testing.T) {
	env := setupConsoleEnv(t, func(c *config.Config) { c.AllowPrivateTargets = true })
	ctx := context.Background()

	var mu sync.Mutex
	var gotEvents []string
	var gotValidSig bool
	const whSecret = "console-wh-secret"
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mac := hmac.New(sha256.New, []byte(whSecret))
		mac.Write(body)
		wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		mu.Lock()
		gotEvents = append(gotEvents, r.Header.Get("X-Kloud-Event"))
		if r.Header.Get("X-Kloud-Signature-256") == wantSig {
			gotValidSig = true
		}
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	loginResp, err := client.Post(env.consoleSrv.URL+"/api/v1/auth/login", "application/json", strings.NewReader(`{"identifier":"admin","password":"kloudadmin123"}`))
	if err != nil || loginResp.StatusCode != http.StatusOK {
		t.Fatalf("login failed: resp=%v err=%v", loginResp, err)
	}
	var loginData struct {
		User model.User `json:"user"`
	}
	_ = json.NewDecoder(loginResp.Body).Decode(&loginData)
	_ = loginResp.Body.Close()

	doReq := func(method, path, body string) *http.Response {
		t.Helper()
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, env.consoleSrv.URL+path, rd)
		if err != nil {
			t.Fatalf("NewRequest %s %s: %v", method, path, err)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		return resp
	}

	// Summary & profile update.
	sumResp := doReq(http.MethodGet, "/api/v1/billing/summary", "")
	if sumResp.StatusCode != http.StatusOK {
		t.Fatalf("billing summary status = %d", sumResp.StatusCode)
	}
	var sumData struct {
		Account model.BillingAccount `json:"account"`
		Plan    model.BillingPlan    `json:"plan"`
	}
	_ = json.NewDecoder(sumResp.Body).Decode(&sumData)
	_ = sumResp.Body.Close()
	if sumData.Plan.Slug != "enterprise" {
		t.Fatalf("expected admin assigned enterprise plan, got %q", sumData.Plan.Slug)
	}

	profResp := doReq(http.MethodPatch, "/api/v1/billing/profile", `{"billing_email":"fin@kloud.local","company_name":"Kloud LTDA","tax_id":"12.345.678/0001-99","alert_threshold_pct":75}`)
	if profResp.StatusCode != http.StatusOK {
		t.Fatalf("billing profile status = %d", profResp.StatusCode)
	}
	_ = profResp.Body.Close()

	// Admin plan CRUD (create, update, delete) + 409 when deleting assigned plan.
	cpResp := doReq(http.MethodPost, "/api/v1/admin/billing/plans", `{"slug":"starter","name":"Starter","monthly_price_cents":1990,"included_storage_bytes":53687091200,"overage_policy":"charge"}`)
	if cpResp.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(cpResp.Body)
		t.Fatalf("create plan status = %d body=%s", cpResp.StatusCode, b)
	}
	var createdPlan model.BillingPlan
	_ = json.NewDecoder(cpResp.Body).Decode(&createdPlan)
	_ = cpResp.Body.Close()

	upResp := doReq(http.MethodPatch, "/api/v1/admin/billing/plans/"+createdPlan.ID.String(), `{"name":"Starter Plus","monthly_price_cents":2490,"overage_policy":"warn"}`)
	if upResp.StatusCode != http.StatusOK {
		t.Fatalf("update plan status = %d", upResp.StatusCode)
	}
	_ = upResp.Body.Close()

	delInUse := doReq(http.MethodDelete, "/api/v1/admin/billing/plans/"+sumData.Plan.ID.String(), "")
	if delInUse.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 deleting plan in use, got %d", delInUse.StatusCode)
	}
	_ = delInUse.Body.Close()

	delResp := doReq(http.MethodDelete, "/api/v1/admin/billing/plans/"+createdPlan.ID.String(), "")
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("delete starter plan status = %d", delResp.StatusCode)
	}
	_ = delResp.Body.Close()

	// Create billing webhook and confirm has_secret: true.
	whResp := doReq(http.MethodPost, "/api/v1/admin/billing/webhooks", `{"name":"Receiver","url":"`+whSrv.URL+`","secret":"`+whSecret+`","events":["*"]}`)
	if whResp.StatusCode != http.StatusCreated {
		t.Fatalf("create billing webhook status = %d", whResp.StatusCode)
	}
	_ = whResp.Body.Close()

	whlResp := doReq(http.MethodGet, "/api/v1/admin/billing/webhooks", "")
	var whList struct {
		Webhooks []model.BillingWebhook `json:"webhooks"`
	}
	_ = json.NewDecoder(whlResp.Body).Decode(&whList)
	_ = whlResp.Body.Close()
	if len(whList.Webhooks) != 1 || !whList.Webhooks[0].HasSecret {
		t.Fatalf("unexpected webhook list: %+v", whList.Webhooks)
	}

	// Adjust credits +2500 cents and verify ledger.
	crResp := doReq(http.MethodPost, "/api/v1/admin/billing/accounts/"+loginData.User.ID.String()+"/credits", `{"amount_cents":2500,"reason":"Crédito inicial"}`)
	if crResp.StatusCode != http.StatusOK {
		t.Fatalf("adjust credits status = %d", crResp.StatusCode)
	}
	_ = crResp.Body.Close()

	// Run snapshot and generate monthly invoice.
	snResp := doReq(http.MethodPost, "/api/v1/admin/billing/snapshot", "")
	if snResp.StatusCode != http.StatusOK {
		t.Fatalf("snapshot status = %d", snResp.StatusCode)
	}
	_ = snResp.Body.Close()

	month := time.Now().UTC().Format("2006-01")
	genResp := doReq(http.MethodPost, "/api/v1/admin/billing/invoices/generate", `{"month":"`+month+`"}`)
	if genResp.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(genResp.Body)
		t.Fatalf("generate invoices status = %d body=%s", genResp.StatusCode, b)
	}
	var genData struct {
		Created []model.BillingInvoice `json:"created"`
	}
	_ = json.NewDecoder(genResp.Body).Decode(&genData)
	_ = genResp.Body.Close()
	if len(genData.Created) != 1 || genData.Created[0].CreditsAppliedCents != 2500 {
		t.Fatalf("unexpected generated invoices: %+v", genData.Created)
	}
	inv := genData.Created[0]

	// HTML invoice & CSV exports.
	htmlResp := doReq(http.MethodGet, "/api/v1/billing/invoices/"+inv.ID.String()+"/html", "")
	htmlBody, _ := io.ReadAll(htmlResp.Body)
	_ = htmlResp.Body.Close()
	if htmlResp.StatusCode != http.StatusOK || !strings.Contains(string(htmlBody), inv.InvoiceNumber) || !strings.Contains(string(htmlBody), "R$") {
		t.Fatalf("unexpected html invoice: status=%d len=%d", htmlResp.StatusCode, len(htmlBody))
	}
	for _, csvPath := range []string{"/api/v1/billing/usage.csv", "/api/v1/billing/invoices.csv"} {
		cr := doReq(http.MethodGet, csvPath, "")
		ct := cr.Header.Get("Content-Type")
		_ = cr.Body.Close()
		if cr.StatusCode != http.StatusOK || !strings.Contains(ct, "text/csv") {
			t.Fatalf("%s status=%d ct=%q", csvPath, cr.StatusCode, ct)
		}
	}

	// Credit ledger should include +2500 and -2500.
	ledResp := doReq(http.MethodGet, "/api/v1/billing/credits", "")
	var ledData struct {
		Credits []model.BillingCreditEntry `json:"credits"`
	}
	_ = json.NewDecoder(ledResp.Body).Decode(&ledData)
	_ = ledResp.Body.Close()
	if len(ledData.Credits) != 2 {
		t.Fatalf("expected 2 ledger entries, got %+v", ledData.Credits)
	}

	// Pay invoice and verify status == paid.
	payResp := doReq(http.MethodPost, "/api/v1/admin/billing/invoices/"+inv.ID.String()+"/pay", `{"payment_method":"pix","payment_ref":"PIX-001"}`)
	if payResp.StatusCode != http.StatusOK {
		t.Fatalf("pay invoice status = %d", payResp.StatusCode)
	}
	var paidInv model.BillingInvoice
	_ = json.NewDecoder(payResp.Body).Decode(&paidInv)
	_ = payResp.Body.Close()
	if paidInv.Status != model.InvoiceStatusPaid {
		t.Fatalf("expected paid status, got %q", paidInv.Status)
	}

	// Verify RotateMasterKey re-encrypts billing_webhooks.
	newCipher, err := crypto.NewCipher("new-billing-rotated-key-32bytes!")
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	counts, err := env.svc.RotateMasterKey(ctx, env.cipher, newCipher)
	if err != nil {
		t.Fatalf("RotateMasterKey: %v", err)
	}
	if counts["billing_webhooks"] < 1 {
		t.Fatalf("expected billing_webhooks rotated >= 1, got %+v", counts)
	}

	env.billingSvc.Close()
	mu.Lock()
	defer mu.Unlock()
	if !gotValidSig || len(gotEvents) < 2 {
		t.Fatalf("expected valid HMAC webhook deliveries (>=2), got valid=%v events=%v", gotValidSig, gotEvents)
	}
}

type mockDNS struct {
	records map[string][]string
}

func (m *mockDNS) LookupTXT(_ context.Context, name string) ([]string, error) {
	return m.records[name], nil
}

func TestConsoleCustomDomains(t *testing.T) {
	env := setupConsoleEnv(t, func(c *config.Config) {
		c.CustomDomainCNAMETarget = "edge.kloud.local"
	})
	dns := &mockDNS{records: map[string][]string{}}
	env.svc.DNSResolver = dns

	jar, _ := cookiejar.New(nil)
	adminClient := &http.Client{Jar: jar}
	loginResp, err := adminClient.Post(env.consoleSrv.URL+"/api/v1/auth/login", "application/json", strings.NewReader(`{"identifier":"admin","password":"kloudadmin123"}`))
	if err != nil || loginResp.StatusCode != http.StatusOK {
		t.Fatalf("admin login failed: %v", err)
	}
	_ = loginResp.Body.Close()

	doReq := func(c *http.Client, method, path, body string) *http.Response {
		t.Helper()
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, env.consoleSrv.URL+path, rd)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		return resp
	}

	// Create regular user and bucket owned by regular user to verify non-admin force=true rejection.
	cuResp := doReq(adminClient, http.MethodPost, "/api/v1/users", `{"username":"alice","email":"alice@kloud.local","password":"password123","role":"user"}`)
	if cuResp.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(cuResp.Body)
		t.Fatalf("create alice: status=%d body=%s", cuResp.StatusCode, b)
	}
	_ = cuResp.Body.Close()

	aliceJar, _ := cookiejar.New(nil)
	aliceClient := &http.Client{Jar: aliceJar}
	alResp, err := aliceClient.Post(env.consoleSrv.URL+"/api/v1/auth/login", "application/json", strings.NewReader(`{"identifier":"alice","password":"password123"}`))
	if err != nil || alResp.StatusCode != http.StatusOK {
		t.Fatalf("alice login failed: %v", err)
	}
	_ = alResp.Body.Close()

	cbResp := doReq(aliceClient, http.MethodPost, "/api/v1/buckets", `{"name":"alice-cdn","is_public":true}`)
	if cbResp.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(cbResp.Body)
		t.Fatalf("create bucket: status=%d body=%s", cbResp.StatusCode, b)
	}
	_ = cbResp.Body.Close()

	// Create domain via console API.
	cdResp := doReq(aliceClient, http.MethodPost, "/api/v1/buckets/alice-cdn/domains", `{"domain":"cdn.alice.com.br","prefix":"pub","mode":"objects","cache_control":"public, max-age=120","force_https":false}`)
	if cdResp.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(cdResp.Body)
		t.Fatalf("create domain: status=%d body=%s", cdResp.StatusCode, b)
	}
	var dom model.BucketDomain
	_ = json.NewDecoder(cdResp.Body).Decode(&dom)
	_ = cdResp.Body.Close()
	if dom.Prefix != "pub/" || dom.CNAMETarget != "edge.kloud.local" || dom.IsVerified {
		t.Fatalf("unexpected created domain: %+v", dom)
	}

	// Non-admin force=true must return 403.
	fResp := doReq(aliceClient, http.MethodPost, "/api/v1/buckets/alice-cdn/domains/"+dom.ID.String()+"/verify", `{"force":true}`)
	_ = fResp.Body.Close()
	if fResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when non-admin calls verify force=true, got %d", fResp.StatusCode)
	}

	// Verify fails cleanly when DNS TXT missing.
	vFail := doReq(aliceClient, http.MethodPost, "/api/v1/buckets/alice-cdn/domains/"+dom.ID.String()+"/verify", `{}`)
	var domAfterFail model.BucketDomain
	_ = json.NewDecoder(vFail.Body).Decode(&domAfterFail)
	_ = vFail.Body.Close()
	if vFail.StatusCode != http.StatusOK || domAfterFail.IsVerified || domAfterFail.LastError == "" {
		t.Fatalf("expected 200 unverified with last_error, got status=%d dom=%+v", vFail.StatusCode, domAfterFail)
	}

	// Add TXT record and verify success.
	dns.records[dom.VerifyRecordName] = []string{dom.VerificationToken}
	vOk := doReq(aliceClient, http.MethodPost, "/api/v1/buckets/alice-cdn/domains/"+dom.ID.String()+"/verify", `{}`)
	var domAfterOk model.BucketDomain
	_ = json.NewDecoder(vOk.Body).Decode(&domAfterOk)
	_ = vOk.Body.Close()
	if vOk.StatusCode != http.StatusOK || !domAfterOk.IsVerified {
		t.Fatalf("expected verified after DNS TXT added, got status=%d dom=%+v", vOk.StatusCode, domAfterOk)
	}

	// Bucket list must report custom_domain_count == 1.
	lbResp := doReq(aliceClient, http.MethodGet, "/api/v1/buckets", "")
	var lbData struct {
		Buckets []model.Bucket `json:"buckets"`
	}
	_ = json.NewDecoder(lbResp.Body).Decode(&lbData)
	_ = lbResp.Body.Close()
	if len(lbData.Buckets) != 1 || lbData.Buckets[0].CustomDomainCount != 1 {
		t.Fatalf("expected custom_domain_count=1, got %+v", lbData.Buckets)
	}

	// Admin can PATCH and force-verify another domain, then DELETE both.
	pResp := doReq(aliceClient, http.MethodPatch, "/api/v1/buckets/alice-cdn/domains/"+dom.ID.String(), `{"cache_control":"public, max-age=86400","force_https":true}`)
	var patched model.BucketDomain
	_ = json.NewDecoder(pResp.Body).Decode(&patched)
	_ = pResp.Body.Close()
	if pResp.StatusCode != http.StatusOK || !patched.ForceHTTPS || patched.CacheControl != "public, max-age=86400" {
		t.Fatalf("unexpected patched domain: status=%d dom=%+v", pResp.StatusCode, patched)
	}

	cd2 := doReq(adminClient, http.MethodPost, "/api/v1/buckets/alice-cdn/domains", `{"domain":"www.alice.com.br","mode":"website"}`)
	var dom2 model.BucketDomain
	_ = json.NewDecoder(cd2.Body).Decode(&dom2)
	_ = cd2.Body.Close()
	fvAdm := doReq(adminClient, http.MethodPost, "/api/v1/buckets/alice-cdn/domains/"+dom2.ID.String()+"/verify", `{"force":true}`)
	var dom2Ver model.BucketDomain
	_ = json.NewDecoder(fvAdm.Body).Decode(&dom2Ver)
	_ = fvAdm.Body.Close()
	if fvAdm.StatusCode != http.StatusOK || !dom2Ver.IsVerified {
		t.Fatalf("expected admin force verify ok, got status=%d dom=%+v", fvAdm.StatusCode, dom2Ver)
	}

	for _, id := range []string{dom.ID.String(), dom2.ID.String()} {
		dr := doReq(aliceClient, http.MethodDelete, "/api/v1/buckets/alice-cdn/domains/"+id, "")
		_ = dr.Body.Close()
		if dr.StatusCode != http.StatusOK {
			t.Fatalf("delete domain %s status=%d", id, dr.StatusCode)
		}
	}
}

func consoleReq(t *testing.T, client *http.Client, baseURL, method, path, orgID, body string) *http.Response {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, baseURL+path, rd)
	if err != nil {
		t.Fatalf("new req %s %s: %v", method, path, err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if orgID != "" {
		req.Header.Set("X-Kloud-Org", orgID)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("do req %s %s: %v", method, path, err)
	}
	return resp
}

func waitMailParam(t *testing.T, m *mailer.Service, param string) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for i := len(m.Recent()) - 1; i >= 0; i-- {
			rec := m.Recent()[i]
			for _, src := range []string{rec.Text, rec.HTML} {
				idx := strings.Index(src, param+"=")
				if idx < 0 {
					continue
				}
				rest := src[idx+len(param)+1:]
				end := strings.IndexAny(rest, " \r\n\t\"'<>")
				if end >= 0 {
					rest = rest[:end]
				}
				if rest != "" {
					return rest
				}
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for email containing %s=", param)
	return ""
}

func TestConsole_SelfServiceSignupVerifyAndPasswordReset(t *testing.T) {
	env := setupConsoleEnv(t, func(c *config.Config) {
		c.SignupEnabled = true
		c.RequireEmailVerification = true
		c.MailDriver = "log"
	})
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}

	// Register new user.
	reg := consoleReq(t, client, env.consoleSrv.URL, http.MethodPost, "/api/v1/auth/register", "", `{"username":"joao","email":"joao@exemplo.com.br","password":"Password123!"}`)
	if reg.StatusCode != http.StatusCreated {
		raw, _ := io.ReadAll(reg.Body)
		_ = reg.Body.Close()
		t.Fatalf("register expected 201, got %d: %s", reg.StatusCode, string(raw))
	}
	_ = reg.Body.Close()

	// Login must fail until email is verified.
	unvLogin := consoleReq(t, client, env.consoleSrv.URL, http.MethodPost, "/api/v1/auth/login", "", `{"identifier":"joao","password":"Password123!"}`)
	var errBody map[string]any
	_ = json.NewDecoder(unvLogin.Body).Decode(&errBody)
	_ = unvLogin.Body.Close()
	if unvLogin.StatusCode != http.StatusForbidden || errBody["code"] != "email_not_verified" {
		t.Fatalf("expected 403 email_not_verified, got %d body=%+v", unvLogin.StatusCode, errBody)
	}

	// Extract verification token from captured log email and verify.
	verifyTok := waitMailParam(t, env.svc.Mailer, "verify_token")
	vr := consoleReq(t, client, env.consoleSrv.URL, http.MethodPost, "/api/v1/auth/verify-email", "", `{"token":"`+verifyTok+`"}`)
	_ = vr.Body.Close()
	if vr.StatusCode != http.StatusOK {
		t.Fatalf("verify-email expected 200, got %d", vr.StatusCode)
	}

	// Login now succeeds.
	okLogin := consoleReq(t, client, env.consoleSrv.URL, http.MethodPost, "/api/v1/auth/login", "", `{"identifier":"joao@exemplo.com.br","password":"Password123!"}`)
	_ = okLogin.Body.Close()
	if okLogin.StatusCode != http.StatusOK {
		t.Fatalf("login after verify expected 200, got %d", okLogin.StatusCode)
	}

	// Request password reset and consume token.
	fp := consoleReq(t, client, env.consoleSrv.URL, http.MethodPost, "/api/v1/auth/forgot-password", "", `{"email":"joao@exemplo.com.br"}`)
	_ = fp.Body.Close()
	if fp.StatusCode != http.StatusOK {
		t.Fatalf("forgot-password expected 200, got %d", fp.StatusCode)
	}
	resetTok := waitMailParam(t, env.svc.Mailer, "reset_token")
	rp := consoleReq(t, client, env.consoleSrv.URL, http.MethodPost, "/api/v1/auth/reset-password", "", `{"token":"`+resetTok+`","new_password":"NewPassword456!"}`)
	_ = rp.Body.Close()
	if rp.StatusCode != http.StatusOK {
		t.Fatalf("reset-password expected 200, got %d", rp.StatusCode)
	}

	// Old session must be invalidated after reset.
	meResp := consoleReq(t, client, env.consoleSrv.URL, http.MethodGet, "/api/v1/auth/me", "", "")
	_ = meResp.Body.Close()
	if meResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected old session 401 after reset, got %d", meResp.StatusCode)
	}

	// Login with new password succeeds.
	newLogin := consoleReq(t, client, env.consoleSrv.URL, http.MethodPost, "/api/v1/auth/login", "", `{"identifier":"joao","password":"NewPassword456!"}`)
	_ = newLogin.Body.Close()
	if newLogin.StatusCode != http.StatusOK {
		t.Fatalf("login with new password expected 200, got %d", newLogin.StatusCode)
	}
}

func TestConsole_OrganizationsRBACAndOrgBilling(t *testing.T) {
	env := setupConsoleEnv(t, func(c *config.Config) {
		c.SignupEnabled = true
		c.RequireEmailVerification = false
	})

	ownerJar, _ := cookiejar.New(nil)
	ownerClient := &http.Client{Jar: ownerJar}
	memberJar, _ := cookiejar.New(nil)
	memberClient := &http.Client{Jar: memberJar}

	// Register owner and member (auto-login).
	r1 := consoleReq(t, ownerClient, env.consoleSrv.URL, http.MethodPost, "/api/v1/auth/register", "", `{"username":"owner1","email":"owner1@acme.com.br","password":"Password123!"}`)
	var r1Data struct {
		User model.User `json:"user"`
	}
	_ = json.NewDecoder(r1.Body).Decode(&r1Data)
	_ = r1.Body.Close()
	if r1.StatusCode != http.StatusCreated {
		t.Fatalf("register owner1 status=%d", r1.StatusCode)
	}

	r2 := consoleReq(t, memberClient, env.consoleSrv.URL, http.MethodPost, "/api/v1/auth/register", "", `{"username":"member1","email":"member1@acme.com.br","password":"Password123!"}`)
	var r2Data struct {
		User model.User `json:"user"`
	}
	_ = json.NewDecoder(r2.Body).Decode(&r2Data)
	_ = r2.Body.Close()
	if r2.StatusCode != http.StatusCreated {
		t.Fatalf("register member1 status=%d", r2.StatusCode)
	}

	// Owner creates team org.
	orgResp := consoleReq(t, ownerClient, env.consoleSrv.URL, http.MethodPost, "/api/v1/orgs", "", `{"name":"Acme Cloud","slug":"acme-cloud"}`)
	var org model.Organization
	_ = json.NewDecoder(orgResp.Body).Decode(&org)
	_ = orgResp.Body.Close()
	if orgResp.StatusCode != http.StatusCreated || org.IsPersonal {
		t.Fatalf("create org failed: status=%d org=%+v", orgResp.StatusCode, org)
	}

	// Owner creates bucket inside team org.
	cb := consoleReq(t, ownerClient, env.consoleSrv.URL, http.MethodPost, "/api/v1/buckets", org.ID.String(), `{"name":"acme-data"}`)
	var teamBucket model.Bucket
	_ = json.NewDecoder(cb.Body).Decode(&teamBucket)
	_ = cb.Body.Close()
	if cb.StatusCode != http.StatusCreated || teamBucket.OrgID != org.ID {
		t.Fatalf("create team bucket failed: status=%d bkt=%+v", cb.StatusCode, teamBucket)
	}

	// Invite member1 as viewer and accept.
	invResp := consoleReq(t, ownerClient, env.consoleSrv.URL, http.MethodPost, "/api/v1/orgs/"+org.ID.String()+"/invites", "", `{"email":"member1@acme.com.br","role":"viewer"}`)
	var invData struct {
		AcceptURL string `json:"accept_url"`
	}
	_ = json.NewDecoder(invResp.Body).Decode(&invData)
	_ = invResp.Body.Close()
	if invResp.StatusCode != http.StatusCreated || invData.AcceptURL == "" {
		t.Fatalf("create invite failed: status=%d", invResp.StatusCode)
	}
	parsedURL, _ := url.Parse(invData.AcceptURL)
	invTok := parsedURL.Query().Get("invite_token")
	acc := consoleReq(t, memberClient, env.consoleSrv.URL, http.MethodPost, "/api/v1/orgs/invites/accept", "", `{"token":"`+invTok+`"}`)
	_ = acc.Body.Close()
	if acc.StatusCode != http.StatusOK {
		t.Fatalf("accept invite failed: status=%d", acc.StatusCode)
	}

	// Viewer: can list/read buckets, cannot create/delete buckets or access billing.
	lb := consoleReq(t, memberClient, env.consoleSrv.URL, http.MethodGet, "/api/v1/buckets", org.ID.String(), "")
	_ = lb.Body.Close()
	if lb.StatusCode != http.StatusOK {
		t.Fatalf("viewer list buckets expected 200, got %d", lb.StatusCode)
	}
	if r := consoleReq(t, memberClient, env.consoleSrv.URL, http.MethodPost, "/api/v1/buckets", org.ID.String(), `{"name":"viewer-nope"}`); r.StatusCode != http.StatusForbidden {
		_ = r.Body.Close()
		t.Fatalf("viewer create bucket expected 403, got %d", r.StatusCode)
	} else {
		_ = r.Body.Close()
	}
	if r := consoleReq(t, memberClient, env.consoleSrv.URL, http.MethodGet, "/api/v1/billing/summary", org.ID.String(), ""); r.StatusCode != http.StatusForbidden {
		_ = r.Body.Close()
		t.Fatalf("viewer billing summary expected 403, got %d", r.StatusCode)
	} else {
		_ = r.Body.Close()
	}

	// Promote to billing: can access billing, cannot create buckets.
	pr := consoleReq(t, ownerClient, env.consoleSrv.URL, http.MethodPatch, "/api/v1/orgs/"+org.ID.String()+"/members/"+r2Data.User.ID.String(), "", `{"role":"billing"}`)
	_ = pr.Body.Close()
	if pr.StatusCode != http.StatusOK {
		t.Fatalf("promote to billing status=%d", pr.StatusCode)
	}
	if r := consoleReq(t, memberClient, env.consoleSrv.URL, http.MethodGet, "/api/v1/billing/summary", org.ID.String(), ""); r.StatusCode != http.StatusOK {
		_ = r.Body.Close()
		t.Fatalf("billing role summary expected 200, got %d", r.StatusCode)
	} else {
		_ = r.Body.Close()
	}
	if r := consoleReq(t, memberClient, env.consoleSrv.URL, http.MethodPost, "/api/v1/buckets", org.ID.String(), `{"name":"bill-nope"}`); r.StatusCode != http.StatusForbidden {
		_ = r.Body.Close()
		t.Fatalf("billing role create bucket expected 403, got %d", r.StatusCode)
	} else {
		_ = r.Body.Close()
	}

	// Promote to developer: can create bucket, cannot delete bucket or manage members.
	pr2 := consoleReq(t, ownerClient, env.consoleSrv.URL, http.MethodPatch, "/api/v1/orgs/"+org.ID.String()+"/members/"+r2Data.User.ID.String(), "", `{"role":"developer"}`)
	_ = pr2.Body.Close()
	if pr2.StatusCode != http.StatusOK {
		t.Fatalf("promote to developer status=%d", pr2.StatusCode)
	}
	if r := consoleReq(t, memberClient, env.consoleSrv.URL, http.MethodPost, "/api/v1/buckets", org.ID.String(), `{"name":"dev-ok-bkt"}`); r.StatusCode != http.StatusCreated {
		raw, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		t.Fatalf("developer create bucket expected 201, got %d: %s", r.StatusCode, string(raw))
	} else {
		_ = r.Body.Close()
	}
	if r := consoleReq(t, memberClient, env.consoleSrv.URL, http.MethodDelete, "/api/v1/buckets/acme-data", org.ID.String(), ""); r.StatusCode != http.StatusForbidden {
		_ = r.Body.Close()
		t.Fatalf("developer delete bucket expected 403, got %d", r.StatusCode)
	} else {
		_ = r.Body.Close()
	}

	// Team org usage metering must persist cleanly (owner_user_id FK) and stay isolated from personal org.
	env.billingSvc.RecordUsage(org.ID, teamBucket.ID, teamBucket.Name, 4096, 1024, 2, 5)
	if err := env.billingSvc.Flush(context.Background()); err != nil {
		t.Fatalf("billing flush for team org failed: %v", err)
	}
	teamSum := consoleReq(t, ownerClient, env.consoleSrv.URL, http.MethodGet, "/api/v1/billing/summary", org.ID.String(), "")
	var teamSumData struct {
		Usage model.UsageSummary `json:"usage"`
	}
	_ = json.NewDecoder(teamSum.Body).Decode(&teamSumData)
	_ = teamSum.Body.Close()
	if teamSumData.Usage.EgressBytes != 4096 || teamSumData.Usage.ClassAOps != 2 {
		t.Fatalf("expected team usage 4096 egress / 2 classA, got %+v", teamSumData.Usage)
	}

	persSum := consoleReq(t, ownerClient, env.consoleSrv.URL, http.MethodGet, "/api/v1/billing/summary", r1Data.User.ID.String(), "")
	var persSumData struct {
		Usage model.UsageSummary `json:"usage"`
	}
	_ = json.NewDecoder(persSum.Body).Decode(&persSumData)
	_ = persSum.Body.Close()
	if persSumData.Usage.EgressBytes != 0 {
		t.Fatalf("expected personal org usage isolated (0 egress), got %+v", persSumData.Usage)
	}
}

func TestConsole_PaymentGatewayAutoSettlementAndReactivation(t *testing.T) {
	env := setupConsoleEnv(t, nil)
	jar, _ := cookiejar.New(nil)
	adminClient := &http.Client{Jar: jar}

	login := consoleReq(t, adminClient, env.consoleSrv.URL, http.MethodPost, "/api/v1/auth/login", "", `{"identifier":"admin","password":"kloudadmin123"}`)
	_ = login.Body.Close()

	// Create team org, upgrade to Pro plan, generate open invoice, suspend org.
	orgResp := consoleReq(t, adminClient, env.consoleSrv.URL, http.MethodPost, "/api/v1/orgs", "", `{"name":"Pix Corp","slug":"pix-corp"}`)
	var org model.Organization
	_ = json.NewDecoder(orgResp.Body).Decode(&org)
	_ = orgResp.Body.Close()

	plansResp := consoleReq(t, adminClient, env.consoleSrv.URL, http.MethodGet, "/api/v1/billing/plans", org.ID.String(), "")
	var plansData struct {
		Plans []model.BillingPlan `json:"plans"`
	}
	_ = json.NewDecoder(plansResp.Body).Decode(&plansData)
	_ = plansResp.Body.Close()
	var proID string
	for _, p := range plansData.Plans {
		if p.Slug == "pro" {
			proID = p.ID.String()
		}
	}
	if proID == "" {
		t.Fatalf("pro plan not seeded")
	}
	cp := consoleReq(t, adminClient, env.consoleSrv.URL, http.MethodPost, "/api/v1/billing/plan", org.ID.String(), `{"plan_id":"`+proID+`"}`)
	_ = cp.Body.Close()
	if cp.StatusCode != http.StatusOK {
		t.Fatalf("change plan expected 200, got %d", cp.StatusCode)
	}

	month := time.Now().UTC().Format("2006-01")
	gen := consoleReq(t, adminClient, env.consoleSrv.URL, http.MethodPost, "/api/v1/admin/billing/invoices/generate", "", `{"month":"`+month+`","org_id":"`+org.ID.String()+`"}`)
	var genData struct {
		Created []model.BillingInvoice `json:"created"`
	}
	_ = json.NewDecoder(gen.Body).Decode(&genData)
	_ = gen.Body.Close()
	if gen.StatusCode != http.StatusCreated || len(genData.Created) != 1 || genData.Created[0].TotalCents <= 0 {
		t.Fatalf("generate invoice unexpected: status=%d data=%+v", gen.StatusCode, genData)
	}
	inv := genData.Created[0]

	// Suspend org account.
	if err := env.billingSvc.Repo().SetAccountStatus(context.Background(), org.ID, model.BillingStatusSuspended); err != nil {
		t.Fatalf("suspend org: %v", err)
	}
	env.billingSvc.InvalidateCache(org.ID)

	// Create Pix charge.
	payResp := consoleReq(t, adminClient, env.consoleSrv.URL, http.MethodPost, "/api/v1/billing/invoices/"+inv.ID.String()+"/pay", org.ID.String(), `{"method":"pix"}`)
	var payData struct {
		Transaction model.PaymentTransaction `json:"transaction"`
		Provider    string                   `json:"provider"`
	}
	_ = json.NewDecoder(payResp.Body).Decode(&payData)
	_ = payResp.Body.Close()
	if payResp.StatusCode != http.StatusCreated || payData.Provider != "simulated" || !strings.HasPrefix(payData.Transaction.PixQRCode, "data:image/svg+xml;base64,") || payData.Transaction.PixCopyPaste == "" {
		t.Fatalf("create pix charge failed: status=%d data=%+v", payResp.StatusCode, payData)
	}

	// Sandbox simulate-confirm must settle invoice and reactivate org.
	sim := consoleReq(t, adminClient, env.consoleSrv.URL, http.MethodPost, "/api/v1/billing/payments/"+payData.Transaction.ID.String()+"/simulate-confirm", org.ID.String(), "")
	_ = sim.Body.Close()
	if sim.StatusCode != http.StatusOK {
		t.Fatalf("simulate-confirm expected 200, got %d", sim.StatusCode)
	}

	gotInv, err := env.billingSvc.Repo().GetInvoice(context.Background(), inv.ID)
	if err != nil || gotInv.Status != model.InvoiceStatusPaid {
		t.Fatalf("expected invoice paid, got %+v err=%v", gotInv, err)
	}
	gotAcct, err := env.billingSvc.Repo().GetAccount(context.Background(), org.ID)
	if err != nil || gotAcct.Status != model.BillingStatusActive {
		t.Fatalf("expected org reactivated to active, got %+v err=%v", gotAcct, err)
	}

	// Duplicate webhook with valid HMAC must remain idempotent (200).
	whBody, _ := json.Marshal(map[string]any{
		"event_id":           "dup-evt-1",
		"provider_charge_id": payData.Transaction.ProviderChargeID,
		"invoice_id":         inv.ID.String(),
		"method":             "pix",
		"status":             "paid",
	})
	mac := hmac.New(sha256.New, []byte("test-pay-secret"))
	mac.Write(whBody)
	sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	whReq, _ := http.NewRequest(http.MethodPost, env.consoleSrv.URL+"/api/v1/webhooks/payments/simulated", bytes.NewReader(whBody))
	whReq.Header.Set("Content-Type", "application/json")
	whReq.Header.Set("X-Kloud-Payment-Signature", sig)
	whResp, err := http.DefaultClient.Do(whReq)
	if err != nil {
		t.Fatalf("duplicate webhook: %v", err)
	}
	_ = whResp.Body.Close()
	if whResp.StatusCode != http.StatusOK {
		t.Fatalf("expected idempotent webhook 200, got %d", whResp.StatusCode)
	}
}

func TestConsole_MigrationsAPI(t *testing.T) {
	env := setupConsoleEnv(t, func(c *config.Config) { c.AllowPrivateTargets = true })
	jar, _ := cookiejar.New(nil)
	adminClient := &http.Client{Jar: jar}

	login := consoleReq(t, adminClient, env.consoleSrv.URL, http.MethodPost, "/api/v1/auth/login", "", `{"identifier":"admin","password":"kloudadmin123"}`)
	_ = login.Body.Close()

	// Create source & destination buckets.
	for _, b := range []string{"src-mig", "dst-mig"} {
		r := consoleReq(t, adminClient, env.consoleSrv.URL, http.MethodPost, "/api/v1/buckets", "", `{"name":"`+b+`"}`)
		_ = r.Body.Close()
		if r.StatusCode != http.StatusCreated {
			t.Fatalf("create bucket %s status=%d", b, r.StatusCode)
		}
	}

	// Upload sample object via console multipart endpoint.
	var mp bytes.Buffer
	mw := multipart.NewWriter(&mp)
	_ = mw.WriteField("key", "app/config.json")
	fw, _ := mw.CreateFormFile("file", "config.json")
	_, _ = fw.Write([]byte(`{"migrated":true}`))
	_ = mw.Close()
	upReq, _ := http.NewRequest(http.MethodPost, env.consoleSrv.URL+"/api/v1/buckets/src-mig/objects/upload", &mp)
	upReq.Header.Set("Content-Type", mw.FormDataContentType())
	upResp, err := adminClient.Do(upReq)
	if err != nil || upResp.StatusCode != http.StatusCreated {
		t.Fatalf("upload source object failed: status=%v err=%v", upResp, err)
	}
	_ = upResp.Body.Close()

	// Create access key for source S3 endpoint.
	akResp := consoleReq(t, adminClient, env.consoleSrv.URL, http.MethodPost, "/api/v1/access-keys", "", `{"name":"mig-api-key"}`)
	var akData struct {
		AccessKey struct {
			AccessKeyID string `json:"access_key_id"`
		} `json:"access_key"`
		Secret string `json:"secret_access_key"`
	}
	_ = json.NewDecoder(akResp.Body).Decode(&akData)
	_ = akResp.Body.Close()

	// Test connection endpoint.
	testPayload, _ := json.Marshal(map[string]any{
		"provider_preset":   "minio",
		"source_endpoint":   env.s3Srv.URL,
		"source_region":     "us-east-1",
		"source_bucket":     "src-mig",
		"source_access_key": akData.AccessKey.AccessKeyID,
		"source_secret_key": akData.Secret,
		"use_path_style":    true,
	})
	tr := consoleReq(t, adminClient, env.consoleSrv.URL, http.MethodPost, "/api/v1/migrations/test", "", string(testPayload))
	_ = tr.Body.Close()
	if tr.StatusCode != http.StatusOK {
		t.Fatalf("migrations/test expected 200, got %d", tr.StatusCode)
	}

	// Start migration job.
	createPayload, _ := json.Marshal(map[string]any{
		"provider_preset":   "minio",
		"source_endpoint":   env.s3Srv.URL,
		"source_region":     "us-east-1",
		"source_bucket":     "src-mig",
		"source_access_key": akData.AccessKey.AccessKeyID,
		"source_secret_key": akData.Secret,
		"dest_bucket":       "dst-mig",
		"use_path_style":    true,
	})
	cr := consoleReq(t, adminClient, env.consoleSrv.URL, http.MethodPost, "/api/v1/migrations", "", string(createPayload))
	var job model.BucketMigration
	_ = json.NewDecoder(cr.Body).Decode(&job)
	_ = cr.Body.Close()
	if cr.StatusCode != http.StatusCreated {
		t.Fatalf("create migration expected 201, got %d", cr.StatusCode)
	}

	// Poll until completed.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		gr := consoleReq(t, adminClient, env.consoleSrv.URL, http.MethodGet, "/api/v1/migrations/"+job.ID.String(), "", "")
		_ = json.NewDecoder(gr.Body).Decode(&job)
		_ = gr.Body.Close()
		if job.Status == "completed" || job.Status == "failed" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if job.Status != "completed" || job.CopiedObjects != 1 {
		t.Fatalf("expected migration completed with 1 object, got %+v", job)
	}

	// Delete migration record.
	dr := consoleReq(t, adminClient, env.consoleSrv.URL, http.MethodDelete, "/api/v1/migrations/"+job.ID.String(), "", "")
	_ = dr.Body.Close()
	if dr.StatusCode != http.StatusOK {
		t.Fatalf("delete migration expected 200, got %d", dr.StatusCode)
	}
}



