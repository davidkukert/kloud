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
	"fmt"
	"io"
	"math/big"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/davidkukert/kloud/internal/config"
	"github.com/davidkukert/kloud/internal/crypto"
	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/payments"
	"github.com/davidkukert/kloud/internal/repo"
	"github.com/davidkukert/kloud/internal/service"
	"github.com/google/uuid"
)

func loginClient(t *testing.T, baseURL, identifier, password string) *http.Client {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	cli := &http.Client{Jar: jar}
	resp := consoleReq(t, cli, baseURL, http.MethodPost, "/api/v1/auth/login", "", `{"identifier":"`+identifier+`","password":"`+password+`"}`)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("login %s failed: status=%d body=%s", identifier, resp.StatusCode, string(raw))
	}
	return cli
}

func TestConsoleSecurity_CSRFAndHeadersAndMetrics(t *testing.T) {
	env := setupConsoleEnv(t, func(c *config.Config) {
		c.MetricsToken = "metrics-secret-token"
	})
	ctx := context.Background()

	// SPA returns CSP and security headers.
	spaResp, err := http.Get(env.consoleSrv.URL + "/")
	if err != nil {
		t.Fatalf("get SPA: %v", err)
	}
	_ = spaResp.Body.Close()
	if csp := spaResp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") {
		t.Fatalf("expected strict CSP on SPA, got %q", csp)
	}
	if spaResp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("expected nosniff on SPA")
	}

	// /metrics protection: 401 unauth, 403 regular user, 200 admin session or valid Bearer token.
	mUnauth, _ := http.Get(env.consoleSrv.URL + "/metrics")
	_ = mUnauth.Body.Close()
	if mUnauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauth /metrics, got %d", mUnauth.StatusCode)
	}
	mTokReq, _ := http.NewRequest(http.MethodGet, env.consoleSrv.URL+"/metrics", nil)
	mTokReq.Header.Set("Authorization", "Bearer metrics-secret-token")
	mTokResp, _ := http.DefaultClient.Do(mTokReq)
	_ = mTokResp.Body.Close()
	if mTokResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /metrics with valid token, got %d", mTokResp.StatusCode)
	}

	adminCli := loginClient(t, env.consoleSrv.URL, "admin", "kloudadmin123")
	mAdmin, _ := adminCli.Get(env.consoleSrv.URL + "/metrics")
	_ = mAdmin.Body.Close()
	if mAdmin.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /metrics with admin session, got %d", mAdmin.StatusCode)
	}

	// Create regular user and verify 403 on /metrics.
	regResp := consoleReq(t, http.DefaultClient, env.consoleSrv.URL, http.MethodPost, "/api/v1/auth/register", "", `{"username":"normuser","email":"norm@example.com","password":"password123"}`)
	_ = regResp.Body.Close()
	userCli := loginClient(t, env.consoleSrv.URL, "normuser", "password123")
	mUser, _ := userCli.Get(env.consoleSrv.URL + "/metrics")
	_ = mUser.Body.Close()
	if mUser.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on /metrics for regular user, got %d", mUser.StatusCode)
	}

	// CSRF checks on session-authenticated mutating API endpoints.
	csrfCases := []struct {
		name    string
		headers map[string]string
	}{
		{"cross-site fetch metadata", map[string]string{"Sec-Fetch-Site": "cross-site", "Content-Type": "application/json"}},
		{"foreign origin", map[string]string{"Origin": "https://evil.example", "Content-Type": "application/json"}},
		{"form-urlencoded", map[string]string{"Content-Type": "application/x-www-form-urlencoded"}},
		{"text/plain", map[string]string{"Content-Type": "text/plain"}},
	}
	for _, tc := range csrfCases {
		req, _ := http.NewRequest(http.MethodPost, env.consoleSrv.URL+"/api/v1/buckets", strings.NewReader(`{"name":"csrf-bkt"}`))
		for k, v := range tc.headers {
			req.Header.Set(k, v)
		}
		resp, err := adminCli.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("CSRF case %q expected 403, got %d", tc.name, resp.StatusCode)
		}
	}

	// Same-origin JSON succeeds, then verify /web/{bucket}/ sandbox CSP and download sandbox headers.
	bResp := consoleReq(t, adminCli, env.consoleSrv.URL, http.MethodPost, "/api/v1/buckets", "", `{"name":"web-sec","is_public":true}`)
	_ = bResp.Body.Close()
	if bResp.StatusCode != http.StatusCreated {
		t.Fatalf("create web-sec status=%d", bResp.StatusCode)
	}
	bkt, _ := env.svc.Buckets.GetBucketByName(ctx, "web-sec")
	_, _, _ = env.svc.PutObject(ctx, bkt, "index.html", strings.NewReader("<script>alert(1)</script>"), "text/html", nil)
	_, _, _ = env.svc.PutObject(ctx, bkt, "pic.png", strings.NewReader("png"), "image/png", nil)
	_, _, _ = env.svc.PutObject(ctx, bkt, "../../evil.txt", strings.NewReader("zip"), "text/plain", nil)
	_ = env.svc.Buckets.UpdateBucketWebsite(ctx, bkt.ID, []byte(`{"index_document":"index.html"}`))

	webResp, _ := http.Get(env.consoleSrv.URL + "/web/web-sec/index.html")
	_ = webResp.Body.Close()
	if csp := webResp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "sandbox") {
		t.Fatalf("expected sandbox CSP on /web/, got %q", csp)
	}

	// Inline download of HTML must be forced to attachment + sandbox CSP.
	htmlDL, _ := adminCli.Get(env.consoleSrv.URL + "/api/v1/buckets/web-sec/objects/download?key=index.html&inline=1")
	_ = htmlDL.Body.Close()
	if !strings.HasPrefix(htmlDL.Header.Get("Content-Disposition"), "attachment") || !strings.Contains(htmlDL.Header.Get("Content-Security-Policy"), "sandbox") {
		t.Fatalf("expected attachment + sandbox on HTML inline download, got disp=%q csp=%q", htmlDL.Header.Get("Content-Disposition"), htmlDL.Header.Get("Content-Security-Policy"))
	}
	// Safe inline allowed for image/png.
	pngDL, _ := adminCli.Get(env.consoleSrv.URL + "/api/v1/buckets/web-sec/objects/download?key=pic.png&inline=1")
	_ = pngDL.Body.Close()
	if !strings.HasPrefix(pngDL.Header.Get("Content-Disposition"), "inline") {
		t.Fatalf("expected inline disposition for image/png, got %q", pngDL.Header.Get("Content-Disposition"))
	}

	// ZIP batch download must omit traversal keys (../../evil.txt) without creating unsafe archive entries.
	zipResp := consoleReq(t, adminCli, env.consoleSrv.URL, http.MethodPost, "/api/v1/buckets/web-sec/objects/batch-download", "", `{"keys":["../../evil.txt","pic.png"]}`)
	zipRaw, _ := io.ReadAll(zipResp.Body)
	_ = zipResp.Body.Close()
	if zipResp.StatusCode != http.StatusOK {
		t.Fatalf("batch download status=%d body=%s", zipResp.StatusCode, string(zipRaw))
	}
	zr, err := zip.NewReader(bytes.NewReader(zipRaw), int64(len(zipRaw)))
	if err != nil || len(zr.File) != 1 {
		t.Fatalf("unexpected zip archive: err=%v files=%d", err, len(zr.File))
	}
	if zr.File[0].Name != "pic.png" || strings.Contains(zr.File[0].Name, "..") || strings.HasPrefix(zr.File[0].Name, "/") {
		t.Fatalf("zip entry name was not sanitized: %q", zr.File[0].Name)
	}

	// Invoice HTML returns CSP containing exact print button hash.
	adminUser, _ := env.svc.Users.GetUserByUsernameOrEmail(ctx, "admin")
	inv, err := env.billingSvc.GenerateInvoiceForUser(ctx, adminUser.ID, time.Now().UTC().Format("2006-01"), &adminUser.ID, "admin")
	if err != nil {
		t.Fatalf("generate invoice: %v", err)
	}
	invHTMLResp, _ := adminCli.Get(env.consoleSrv.URL + "/api/v1/billing/invoices/" + inv.ID.String() + "/html")
	_ = invHTMLResp.Body.Close()
	if csp := invHTMLResp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "sha256-MguIPR6qNR8D3B+eAlK+bIRTZe8t3wkOY4B/56Me9FU=") {
		t.Fatalf("expected invoice HTML CSP hash, got %q", csp)
	}
}

func TestConsoleSecurity_SSRFAndWebhookEncryption(t *testing.T) {
	env := setupConsoleEnv(t, nil) // AllowPrivateTargets=false
	ctx := context.Background()
	adminCli := loginClient(t, env.consoleSrv.URL, "admin", "kloudadmin123")

	bResp := consoleReq(t, adminCli, env.consoleSrv.URL, http.MethodPost, "/api/v1/buckets", "", `{"name":"ssrf-bkt"}`)
	_ = bResp.Body.Close()

	// SSRF targets rejected with 400 across webhooks, billing webhooks, replication, and migrations.
	for _, target := range []string{"http://127.0.0.1:9999/hook", "http://169.254.169.254/latest/meta-data/"} {
		r1 := consoleReq(t, adminCli, env.consoleSrv.URL, http.MethodPut, "/api/v1/buckets/ssrf-bkt/webhooks", "", `{"rules":[{"id":"r1","url":"`+target+`","events":["s3:ObjectCreated:*"],"enabled":true}]}`)
		_ = r1.Body.Close()
		if r1.StatusCode != http.StatusBadRequest {
			t.Fatalf("bucket webhook SSRF %s expected 400, got %d", target, r1.StatusCode)
		}
		r2 := consoleReq(t, adminCli, env.consoleSrv.URL, http.MethodPost, "/api/v1/admin/billing/webhooks", "", `{"name":"bad","url":"`+target+`","events":["*"]}`)
		_ = r2.Body.Close()
		if r2.StatusCode != http.StatusBadRequest {
			t.Fatalf("billing webhook SSRF %s expected 400, got %d", target, r2.StatusCode)
		}
		r3 := consoleReq(t, adminCli, env.consoleSrv.URL, http.MethodPost, "/api/v1/buckets/ssrf-bkt/replication", "", `{"name":"bad","dest_type":"s3","dest_bucket":"x","dest_endpoint":"`+target+`","dest_access_key":"a","dest_secret_key":"b"}`)
		_ = r3.Body.Close()
		if r3.StatusCode != http.StatusBadRequest {
			t.Fatalf("replication SSRF %s expected 400, got %d", target, r3.StatusCode)
		}
		r4 := consoleReq(t, adminCli, env.consoleSrv.URL, http.MethodPost, "/api/v1/migrations/test", "", `{"provider_preset":"minio","source_endpoint":"`+target+`","source_bucket":"x","source_access_key":"a","source_secret_key":"b"}`)
		_ = r4.Body.Close()
		if r4.StatusCode != http.StatusBadRequest {
			t.Fatalf("migration test SSRF %s expected 400, got %d", target, r4.StatusCode)
		}
	}

	// Valid public webhook secret must be encrypted in DB, masked on GET /webhooks, omitted on GET /buckets/{name}, preserved on empty update, and rotated by RotateMasterKey.
	putWH := consoleReq(t, adminCli, env.consoleSrv.URL, http.MethodPut, "/api/v1/buckets/ssrf-bkt/webhooks", "", `{"rules":[{"id":"pub1","url":"https://hooks.example.com/kloud","secret":"ultra-secret","events":["s3:ObjectCreated:*"],"enabled":true}]}`)
	_ = putWH.Body.Close()
	if putWH.StatusCode != http.StatusOK {
		t.Fatalf("put valid public webhook expected 200, got %d", putWH.StatusCode)
	}
	bkt, _ := env.svc.Buckets.GetBucketByName(ctx, "ssrf-bkt")
	var rawRules []model.WebhookRule
	_ = json.Unmarshal(bkt.WebhooksJSON, &rawRules)
	if len(rawRules) != 1 || rawRules[0].Secret != "" || rawRules[0].SecretEnc == "" {
		t.Fatalf("expected SecretEnc stored and Secret empty in DB, got %+v", rawRules)
	}

	getBkt := consoleReq(t, adminCli, env.consoleSrv.URL, http.MethodGet, "/api/v1/buckets/ssrf-bkt", "", "")
	bktBody, _ := io.ReadAll(getBkt.Body)
	_ = getBkt.Body.Close()
	if strings.Contains(string(bktBody), "webhooks_json") || strings.Contains(string(bktBody), "ultra-secret") || strings.Contains(string(bktBody), rawRules[0].SecretEnc) {
		t.Fatalf("bucket GET leaked webhook config: %s", string(bktBody))
	}

	getWH := consoleReq(t, adminCli, env.consoleSrv.URL, http.MethodGet, "/api/v1/buckets/ssrf-bkt/webhooks", "", "")
	var whData struct {
		Rules []model.WebhookRule `json:"rules"`
	}
	_ = json.NewDecoder(getWH.Body).Decode(&whData)
	_ = getWH.Body.Close()
	if len(whData.Rules) != 1 || !whData.Rules[0].HasSecret || whData.Rules[0].Secret != "" || whData.Rules[0].SecretEnc != "" {
		t.Fatalf("expected masked webhook rule, got %+v", whData.Rules)
	}

	// Updating without resending secret preserves existing SecretEnc.
	keepWH := consoleReq(t, adminCli, env.consoleSrv.URL, http.MethodPut, "/api/v1/buckets/ssrf-bkt/webhooks", "", `{"rules":[{"id":"pub1","url":"https://hooks.example.com/kloud2","secret":"","events":["s3:ObjectCreated:*"],"enabled":true}]}`)
	_ = keepWH.Body.Close()
	bkt2, _ := env.svc.Buckets.GetBucketByName(ctx, "ssrf-bkt")
	var rawRules2 []model.WebhookRule
	_ = json.Unmarshal(bkt2.WebhooksJSON, &rawRules2)
	if len(rawRules2) != 1 || rawRules2[0].SecretEnc != rawRules[0].SecretEnc {
		t.Fatalf("expected empty secret update to preserve SecretEnc")
	}

	// RotateMasterKey rotates buckets.webhooks_json.
	newCipher, _ := crypto.NewCipher("new-rotated-master-key-32-bytes!")
	counts, err := env.svc.RotateMasterKey(ctx, env.cipher, newCipher)
	if err != nil {
		t.Fatalf("RotateMasterKey: %v", err)
	}
	if counts["bucket_webhooks"] < 1 {
		t.Fatalf("expected bucket_webhooks rotated >= 1, got %+v", counts)
	}
}

func TestConsoleSecurity_OrgRBACInvitesAndKeyRevocation(t *testing.T) {
	env := setupConsoleEnv(t, nil)
	ctx := context.Background()

	for _, u := range []struct{ name, email string }{
		{"orgowner", "owner@org.test"},
		{"orgadmin", "admin@org.test"},
		{"orgdev", "dev@org.test"},
		{"orgviewer", "viewer@org.test"},
		{"outsider", "outsider@org.test"},
	} {
		r := consoleReq(t, http.DefaultClient, env.consoleSrv.URL, http.MethodPost, "/api/v1/auth/register", "", `{"username":"`+u.name+`","email":"`+u.email+`","password":"password123"}`)
		_ = r.Body.Close()
	}

	ownerCli := loginClient(t, env.consoleSrv.URL, "orgowner", "password123")
	adminCli := loginClient(t, env.consoleSrv.URL, "orgadmin", "password123")
	devCli := loginClient(t, env.consoleSrv.URL, "orgdev", "password123")
	viewerCli := loginClient(t, env.consoleSrv.URL, "orgviewer", "password123")
	outsiderCli := loginClient(t, env.consoleSrv.URL, "outsider", "password123")

	ownerUser, _ := env.svc.Users.GetUserByUsernameOrEmail(ctx, "orgowner")
	adminUser, _ := env.svc.Users.GetUserByUsernameOrEmail(ctx, "orgadmin")
	devUser, _ := env.svc.Users.GetUserByUsernameOrEmail(ctx, "orgdev")
	viewerUser, _ := env.svc.Users.GetUserByUsernameOrEmail(ctx, "orgviewer")

	orgResp := consoleReq(t, ownerCli, env.consoleSrv.URL, http.MethodPost, "/api/v1/orgs", "", `{"name":"GuardOrg","slug":"guard-org"}`)
	var org model.Organization
	_ = json.NewDecoder(orgResp.Body).Decode(&org)
	_ = orgResp.Body.Close()

	_ = env.svc.Orgs.UpsertMember(ctx, org.ID, adminUser.ID, model.OrgRoleAdmin)
	_ = env.svc.Orgs.UpsertMember(ctx, org.ID, devUser.ID, model.OrgRoleDeveloper)
	_ = env.svc.Orgs.UpsertMember(ctx, org.ID, viewerUser.ID, model.OrgRoleViewer)

	// Org admin cannot promote someone to owner or demote/remove existing owner.
	rProm := consoleReq(t, adminCli, env.consoleSrv.URL, http.MethodPatch, "/api/v1/orgs/"+org.ID.String()+"/members/"+devUser.ID.String(), "", `{"role":"owner"}`)
	_ = rProm.Body.Close()
	if rProm.StatusCode != http.StatusForbidden {
		t.Fatalf("org admin promoting to owner expected 403, got %d", rProm.StatusCode)
	}
	rDem := consoleReq(t, adminCli, env.consoleSrv.URL, http.MethodPatch, "/api/v1/orgs/"+org.ID.String()+"/members/"+ownerUser.ID.String(), "", `{"role":"viewer"}`)
	_ = rDem.Body.Close()
	if rDem.StatusCode != http.StatusForbidden {
		t.Fatalf("org admin demoting owner expected 403, got %d", rDem.StatusCode)
	}
	rDel := consoleReq(t, adminCli, env.consoleSrv.URL, http.MethodDelete, "/api/v1/orgs/"+org.ID.String()+"/members/"+ownerUser.ID.String(), "", "")
	_ = rDel.Body.Close()
	if rDel.StatusCode != http.StatusForbidden {
		t.Fatalf("org admin removing owner expected 403, got %d", rDel.StatusCode)
	}

	// Invite email mismatch rejected with 403.
	invResp := consoleReq(t, ownerCli, env.consoleSrv.URL, http.MethodPost, "/api/v1/orgs/"+org.ID.String()+"/invites", "", `{"email":"intended@org.test","role":"viewer"}`)
	var invData struct {
		AcceptURL string `json:"accept_url"`
	}
	_ = json.NewDecoder(invResp.Body).Decode(&invData)
	_ = invResp.Body.Close()
	parsedAccept, perr := url.Parse(invData.AcceptURL)
	invTok := ""
	if perr == nil {
		invTok = parsedAccept.Query().Get("invite_token")
	}
	if invTok == "" {
		t.Fatalf("expected invite_token in accept_url=%q", invData.AcceptURL)
	}
	accWrong := consoleReq(t, outsiderCli, env.consoleSrv.URL, http.MethodPost, "/api/v1/orgs/invites/accept", "", `{"token":"`+invTok+`"}`)
	_ = accWrong.Body.Close()
	if accWrong.StatusCode != http.StatusForbidden {
		t.Fatalf("accept invite with mismatched email expected 403, got %d", accWrong.StatusCode)
	}

	// Developer creates a bucket + org-scoped access key, uploads object; viewer cannot share/migrate.
	bDev := consoleReq(t, devCli, env.consoleSrv.URL, http.MethodPost, "/api/v1/buckets", org.ID.String(), `{"name":"dev-team-bkt"}`)
	_ = bDev.Body.Close()
	if bDev.StatusCode != http.StatusCreated {
		t.Fatalf("dev create bucket status=%d", bDev.StatusCode)
	}
	var mp bytes.Buffer
	mw := multipart.NewWriter(&mp)
	_ = mw.WriteField("key", "doc.txt")
	fw, _ := mw.CreateFormFile("file", "doc.txt")
	_, _ = fw.Write([]byte("hello"))
	_ = mw.Close()
	upReq, _ := http.NewRequest(http.MethodPost, env.consoleSrv.URL+"/api/v1/buckets/dev-team-bkt/objects/upload", &mp)
	upReq.Header.Set("Content-Type", mw.FormDataContentType())
	upResp, _ := devCli.Do(upReq)
	_ = upResp.Body.Close()

	// Developer cannot delete bucket, modify webhooks, or manage replication.
	if r := consoleReq(t, devCli, env.consoleSrv.URL, http.MethodDelete, "/api/v1/buckets/dev-team-bkt", org.ID.String(), ""); r.StatusCode != http.StatusForbidden {
		_ = r.Body.Close()
		t.Fatalf("dev delete bucket expected 403, got %d", r.StatusCode)
	} else {
		_ = r.Body.Close()
	}
	if r := consoleReq(t, devCli, env.consoleSrv.URL, http.MethodPut, "/api/v1/buckets/dev-team-bkt/webhooks", org.ID.String(), `{"rules":[]}`); r.StatusCode != http.StatusForbidden {
		_ = r.Body.Close()
		t.Fatalf("dev put webhooks expected 403, got %d", r.StatusCode)
	} else {
		_ = r.Body.Close()
	}

	// Viewer cannot create share link or migration test.
	if r := consoleReq(t, viewerCli, env.consoleSrv.URL, http.MethodPost, "/api/v1/buckets/dev-team-bkt/shares", org.ID.String(), `{"key":"doc.txt"}`); r.StatusCode != http.StatusForbidden {
		_ = r.Body.Close()
		t.Fatalf("viewer create share expected 403, got %d", r.StatusCode)
	} else {
		_ = r.Body.Close()
	}
	if r := consoleReq(t, viewerCli, env.consoleSrv.URL, http.MethodPost, "/api/v1/migrations/test", org.ID.String(), `{"provider_preset":"s3","source_bucket":"x","source_access_key":"a","source_secret_key":"b"}`); r.StatusCode != http.StatusForbidden {
		_ = r.Body.Close()
		t.Fatalf("viewer migration test expected 403, got %d", r.StatusCode)
	} else {
		_ = r.Body.Close()
	}

	// Cross-org migration delete IDOR must return 404 and leave job untouched.
	migJob := &model.BucketMigration{
		ID: uuid.New(), OrgID: org.ID, DestBucketID: func() uuid.UUID { b, _ := env.svc.Buckets.GetBucketByName(ctx, "dev-team-bkt"); return b.ID }(),
		DestBucketName: "dev-team-bkt", ProviderPreset: "s3", SourceRegion: "us-east-1", SourceBucket: "ext",
		SourceAccessKey: "k", SourceSecretEnc: "enc", Status: "pending",
	}
	if err := env.svc.Migrations.CreateJob(ctx, migJob); err != nil {
		t.Fatalf("create migration job: %v", err)
	}
	rIDOR := consoleReq(t, outsiderCli, env.consoleSrv.URL, http.MethodDelete, "/api/v1/migrations/"+migJob.ID.String(), "", "")
	_ = rIDOR.Body.Close()
	if rIDOR.StatusCode != http.StatusNotFound {
		t.Fatalf("cross-org migration delete expected 404, got %d", rIDOR.StatusCode)
	}
	stillThere, err := env.svc.Migrations.GetJob(ctx, migJob.ID)
	if err != nil || stillThere.Status != "pending" {
		t.Fatalf("expected migration job untouched, got %+v err=%v", stillThere, err)
	}

	// Org admin can revoke an org-scoped access key created by developer.
	akResp := consoleReq(t, devCli, env.consoleSrv.URL, http.MethodPost, "/api/v1/access-keys", "", `{"name":"dev-org-key","org_id":"`+org.ID.String()+`"}`)
	var akCreated struct {
		AccessKey model.AccessKey `json:"access_key"`
	}
	_ = json.NewDecoder(akResp.Body).Decode(&akCreated)
	_ = akResp.Body.Close()
	akResp2 := consoleReq(t, devCli, env.consoleSrv.URL, http.MethodPost, "/api/v1/access-keys", "", `{"name":"dev-org-key-2","org_id":"`+org.ID.String()+`"}`)
	var akCreated2 struct {
		AccessKey model.AccessKey `json:"access_key"`
	}
	_ = json.NewDecoder(akResp2.Body).Decode(&akCreated2)
	_ = akResp2.Body.Close()

	rRevoke := consoleReq(t, adminCli, env.consoleSrv.URL, http.MethodDelete, "/api/v1/access-keys/"+akCreated.AccessKey.ID.String(), "", "")
	_ = rRevoke.Body.Close()
	if rRevoke.StatusCode != http.StatusOK && rRevoke.StatusCode != http.StatusNoContent {
		t.Fatalf("org admin revoking org-scoped key expected 200/204, got %d", rRevoke.StatusCode)
	}

	// Removing developer revokes access to buckets they created in org and deactivates their remaining org-scoped key.
	rRemove := consoleReq(t, ownerCli, env.consoleSrv.URL, http.MethodDelete, "/api/v1/orgs/"+org.ID.String()+"/members/"+devUser.ID.String(), "", "")
	_ = rRemove.Body.Close()
	if rRemove.StatusCode != http.StatusOK {
		t.Fatalf("remove dev member status=%d", rRemove.StatusCode)
	}
	rGetBkt := consoleReq(t, devCli, env.consoleSrv.URL, http.MethodGet, "/api/v1/buckets/dev-team-bkt", "", "")
	_ = rGetBkt.Body.Close()
	if rGetBkt.StatusCode != http.StatusForbidden {
		t.Fatalf("removed member accessing org bucket expected 403, got %d", rGetBkt.StatusCode)
	}
	var isActive bool
	_ = env.pool.QueryRow(ctx, `SELECT is_active FROM access_keys WHERE id = $1`, akCreated2.AccessKey.ID).Scan(&isActive)
	if isActive {
		t.Fatal("expected removed member's org-scoped access key to be deactivated")
	}
}

func TestConsoleSecurity_PaymentsAuthTOTPAndWorm(t *testing.T) {
	env := setupConsoleEnv(t, func(c *config.Config) {
		c.OIDCIssuer = "https://idp.example.com"
		c.OIDCClientID = "kloud"
		c.OIDCClientSecret = "secret"
		c.StripeWebhookSecret = "whsec_stripe_only"
		c.AsaasWebhookSecret = "asaas_only"
		c.LoginMaxAttempts = 3
	})
	ctx := context.Background()
	adminCli := loginClient(t, env.consoleSrv.URL, "admin", "kloudadmin123")

	// Webhook sent to inactive provider (stripe when simulated is active) returns 403.
	inactiveReq, _ := http.NewRequest(http.MethodPost, env.consoleSrv.URL+"/api/v1/webhooks/payments/stripe", strings.NewReader(`{}`))
	inactiveReq.Header.Set("Content-Type", "application/json")
	inactiveResp, _ := http.DefaultClient.Do(inactiveReq)
	_ = inactiveResp.Body.Close()
	if inactiveResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for inactive payment provider webhook, got %d", inactiveResp.StatusCode)
	}

	// Simulated webhook with mismatched amount returns 400.
	adminUser, _ := env.svc.Users.GetUserByUsernameOrEmail(ctx, "admin")
	pro, _ := env.billingSvc.Repo().GetPlanBySlug(ctx, "pro")
	_, _ = env.billingSvc.Repo().UpdateAccountAdmin(ctx, adminUser.ID, pro.ID, model.BillingStatusActive, "", 80)
	inv, _ := env.billingSvc.GenerateInvoiceForUser(ctx, adminUser.ID, time.Now().UTC().Format("2006-01"), &adminUser.ID, "admin")
	payResp := consoleReq(t, adminCli, env.consoleSrv.URL, http.MethodPost, "/api/v1/billing/invoices/"+inv.ID.String()+"/pay", "", `{"method":"pix"}`)
	var payData struct {
		Transaction model.PaymentTransaction `json:"transaction"`
	}
	_ = json.NewDecoder(payResp.Body).Decode(&payData)
	_ = payResp.Body.Close()
	badAmtBody, _ := json.Marshal(map[string]any{
		"event_id":           "bad-amt-1",
		"provider_charge_id": payData.Transaction.ProviderChargeID,
		"invoice_id":         inv.ID.String(),
		"method":             "pix",
		"status":             "paid",
		"amount_cents":       1,
		"currency":           "BRL",
	})
	mac := hmac.New(sha256.New, []byte("test-pay-secret"))
	mac.Write(badAmtBody)
	sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	badAmtReq, _ := http.NewRequest(http.MethodPost, env.consoleSrv.URL+"/api/v1/webhooks/payments/simulated", bytes.NewReader(badAmtBody))
	badAmtReq.Header.Set("Content-Type", "application/json")
	badAmtReq.Header.Set("X-Kloud-Payment-Signature", sig)
	badAmtResp, _ := http.DefaultClient.Do(badAmtReq)
	_ = badAmtResp.Body.Close()
	if badAmtResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on webhook amount mismatch, got %d", badAmtResp.StatusCode)
	}

	// TOTP replay protection: same code cannot be reused in the same 30s window.
	reg := consoleReq(t, http.DefaultClient, env.consoleSrv.URL, http.MethodPost, "/api/v1/auth/register", "", `{"username":"totpuser","email":"totp@example.com","password":"password123"}`)
	_ = reg.Body.Close()
	totpCli := loginClient(t, env.consoleSrv.URL, "totpuser", "password123")
	setupResp := consoleReq(t, totpCli, env.consoleSrv.URL, http.MethodPost, "/api/v1/auth/2fa/setup", "", "")
	var setupData struct {
		Secret string `json:"secret"`
	}
	_ = json.NewDecoder(setupResp.Body).Decode(&setupData)
	_ = setupResp.Body.Close()
	now := time.Now()
	enableCode, err := crypto.ComputeTOTP(setupData.Secret, now)
	if err != nil {
		t.Fatalf("GenerateTOTP: %v", err)
	}
	enResp := consoleReq(t, totpCli, env.consoleSrv.URL, http.MethodPost, "/api/v1/auth/2fa/enable", "", `{"code":"`+enableCode+`"}`)
	_ = enResp.Body.Close()
	if enResp.StatusCode != http.StatusOK {
		t.Fatalf("enable 2FA status=%d", enResp.StatusCode)
	}
	l0 := consoleReq(t, http.DefaultClient, env.consoleSrv.URL, http.MethodPost, "/api/v1/auth/login", "", `{"identifier":"totpuser","password":"password123","totp_code":"`+enableCode+`"}`)
	_ = l0.Body.Close()
	if l0.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed enable TOTP code on login expected 401, got %d", l0.StatusCode)
	}
	loginCode, err := crypto.ComputeTOTP(setupData.Secret, now.Add(30*time.Second))
	if err != nil {
		t.Fatalf("GenerateTOTP next step: %v", err)
	}
	l1 := consoleReq(t, http.DefaultClient, env.consoleSrv.URL, http.MethodPost, "/api/v1/auth/login", "", `{"identifier":"totpuser","password":"password123","totp_code":"`+loginCode+`"}`)
	_ = l1.Body.Close()
	if l1.StatusCode != http.StatusOK {
		t.Fatalf("first TOTP login expected 200, got %d", l1.StatusCode)
	}
	l2 := consoleReq(t, http.DefaultClient, env.consoleSrv.URL, http.MethodPost, "/api/v1/auth/login", "", `{"identifier":"totpuser","password":"password123","totp_code":"`+loginCode+`"}`)
	_ = l2.Body.Close()
	if l2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed TOTP login expected 401, got %d", l2.StatusCode)
	}

	// Password change revokes existing sessions.
	oldCli := loginClient(t, env.consoleSrv.URL, "admin", "kloudadmin123")
	chResp := consoleReq(t, adminCli, env.consoleSrv.URL, http.MethodPost, "/api/v1/auth/change-password", "", `{"current_password":"kloudadmin123","new_password":"newpassword456"}`)
	_ = chResp.Body.Close()
	if chResp.StatusCode != http.StatusOK {
		t.Fatalf("change-password status=%d", chResp.StatusCode)
	}
	meAfter, _ := oldCli.Get(env.consoleSrv.URL + "/api/v1/auth/me")
	_ = meAfter.Body.Close()
	if meAfter.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected revoked session after password change (401), got %d", meAfter.StatusCode)
	}

	// Re-login with new password and test share password rate limit (429).
	adminCli2 := loginClient(t, env.consoleSrv.URL, "admin", "newpassword456")
	bResp := consoleReq(t, adminCli2, env.consoleSrv.URL, http.MethodPost, "/api/v1/buckets", "", `{"name":"worm-console","object_lock_enabled":true}`)
	_ = bResp.Body.Close()
	bkt, _ := env.svc.Buckets.GetBucketByName(ctx, "worm-console")
	ver, _, _ := env.svc.PutObject(ctx, bkt, "locked.txt", strings.NewReader("worm"), "text/plain", nil)
	retResp := consoleReq(t, adminCli2, env.consoleSrv.URL, http.MethodPut, "/api/v1/buckets/worm-console/objects/retention", "", `{"key":"locked.txt","version_id":"`+ver.VersionID+`","retention_mode":"GOVERNANCE","retain_until":"`+time.Now().UTC().Add(48*time.Hour).Format(time.RFC3339)+`"}`)
	_ = retResp.Body.Close()
	if retResp.StatusCode != http.StatusOK {
		t.Fatalf("set retention status=%d", retResp.StatusCode)
	}
	// Shortening GOVERNANCE retention without bypass_governance returns 403.
	shortResp := consoleReq(t, adminCli2, env.consoleSrv.URL, http.MethodPut, "/api/v1/buckets/worm-console/objects/retention", "", `{"key":"locked.txt","version_id":"`+ver.VersionID+`","retention_mode":"GOVERNANCE","retain_until":"`+time.Now().UTC().Add(2*time.Hour).Format(time.RFC3339)+`"}`)
	_ = shortResp.Body.Close()
	if shortResp.StatusCode != http.StatusForbidden {
		t.Fatalf("shortening GOVERNANCE retention without bypass expected 403, got %d", shortResp.StatusCode)
	}
	// ForceDeleteBucket with locked object must fail.
	if err := env.svc.ForceDeleteBucket(ctx, bkt); err == nil {
		t.Fatal("expected ForceDeleteBucket to fail while bucket has locked object")
	}

	// Share password brute-force triggers 429.
	shResp := consoleReq(t, adminCli2, env.consoleSrv.URL, http.MethodPost, "/api/v1/buckets/worm-console/shares", "", `{"key":"locked.txt","password":"right-password"}`)
	var shData struct {
		Share model.ShareLink `json:"share"`
	}
	_ = json.NewDecoder(shResp.Body).Decode(&shData)
	_ = shResp.Body.Close()
	var got429 bool
	for i := 0; i < 6; i++ {
		sr, _ := http.Post(env.consoleSrv.URL+"/s/"+shData.Share.Slug+"/download", "application/x-www-form-urlencoded", strings.NewReader("password=wrong"))
		_ = sr.Body.Close()
		if sr.StatusCode == http.StatusTooManyRequests {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatal("expected share download password brute-force to return 429")
	}

	// Admin deactivating user revokes existing session.
	totpUser, _ := env.svc.Users.GetUserByUsernameOrEmail(ctx, "totpuser")
	deact := consoleReq(t, adminCli2, env.consoleSrv.URL, http.MethodPatch, "/api/v1/users/"+totpUser.ID.String(), "", `{"is_active":false}`)
	_ = deact.Body.Close()
	totpMe, _ := totpCli.Get(env.consoleSrv.URL + "/api/v1/auth/me")
	_ = totpMe.Body.Close()
	if totpMe.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected deactivated user session revoked (401), got %d", totpMe.StatusCode)
	}
}

func TestConsoleSecurity_OIDCStateCookieEncrypted(t *testing.T) {
	idp := newMockTifaagesIdP(t)
	env := setupConsoleEnv(t, func(c *config.Config) {
		c.OIDCIssuer = idp.srv.URL
		c.OIDCClientID = "kloud-client"
		c.OIDCClientSecret = "kloud-secret"
	})
	noRedir := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := noRedir.Get(env.consoleSrv.URL + "/api/v1/auth/oidc/login")
	if err != nil {
		t.Fatalf("oidc login: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 from oidc login, got %d", resp.StatusCode)
	}
	var rawCookie string
	for _, c := range resp.Cookies() {
		if c.Name == "kloud_oidc_state" {
			rawCookie = c.Value
		}
	}
	if rawCookie == "" {
		t.Fatal("expected kloud_oidc_state cookie")
	}
	if strings.Contains(rawCookie, "state=") || strings.Contains(rawCookie, "nonce=") || strings.Contains(rawCookie, "return_to=") {
		t.Fatalf("kloud_oidc_state must be encrypted, not plaintext query string: %q", rawCookie)
	}
	// Tampered plaintext cookie must be rejected by callback.
	cbReq, _ := http.NewRequest(http.MethodGet, env.consoleSrv.URL+"/api/v1/auth/oidc/callback?code=x&state=tampered", nil)
	cbReq.AddCookie(&http.Cookie{Name: "kloud_oidc_state", Value: "state=tampered&nonce=n&pkce=p&return_to=/"})
	cbResp, err := noRedir.Do(cbReq)
	if err != nil {
		t.Fatalf("oidc callback tampered: %v", err)
	}
	_ = cbResp.Body.Close()
	if cbResp.StatusCode != http.StatusFound || !strings.Contains(cbResp.Header.Get("Location"), "sso_error=") {
		t.Fatalf("expected tampered oidc cookie rejected with sso_error, got status=%d loc=%q", cbResp.StatusCode, cbResp.Header.Get("Location"))
	}
}

func TestConsoleSecurity_Round2Regressions(t *testing.T) {
	env := setupConsoleEnv(t, nil)
	ctx := context.Background()
	adminCli := loginClient(t, env.consoleSrv.URL, "admin", "kloudadmin123")

	// 1. Display-name RFC 5322 email wrapping rejected on register and org invite.
	badReg := consoleReq(t, http.DefaultClient, env.consoleSrv.URL, http.MethodPost, "/api/v1/auth/register", "", `{"username":"wrapuser","email":"Name <victim@example.com>","password":"password123"}`)
	_ = badReg.Body.Close()
	if badReg.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on wrapped email register, got %d", badReg.StatusCode)
	}

	// 2. Register rate-limits repeated successful registrations from the same IP (5 ok, 6th 429).
	var gotReg429 bool
	for i := 1; i <= 6; i++ {
		body := `{"username":"regu` + string(rune('a'+i)) + `","email":"regu` + string(rune('a'+i)) + `@example.com","password":"password123"}`
		rr := consoleReq(t, http.DefaultClient, env.consoleSrv.URL, http.MethodPost, "/api/v1/auth/register", "", body)
		_ = rr.Body.Close()
		if i == 6 && rr.StatusCode == http.StatusTooManyRequests {
			gotReg429 = true
		}
	}
	if !gotReg429 {
		t.Fatal("expected 6th registration from same IP to return 429")
	}

	userA, _ := env.svc.Users.GetUserByUsernameOrEmail(ctx, "regub")
	userB, _ := env.svc.Users.GetUserByUsernameOrEmail(ctx, "reguc")
	userACli := loginClient(t, env.consoleSrv.URL, "regub", "password123")
	userBCli := loginClient(t, env.consoleSrv.URL, "reguc", "password123")

	// 3. Org invite rejects wrapped email; org update rejects empty name / negative quota; sole owner cannot self-demote via POST /members.
	orgResp := consoleReq(t, userACli, env.consoleSrv.URL, http.MethodPost, "/api/v1/orgs", "", `{"name":"Team R2"}`)
	var teamOrg model.Organization
	_ = json.NewDecoder(orgResp.Body).Decode(&teamOrg)
	_ = orgResp.Body.Close()
	if orgResp.StatusCode != http.StatusCreated {
		t.Fatalf("create org failed: %d", orgResp.StatusCode)
	}
	badInv := consoleReq(t, userACli, env.consoleSrv.URL, http.MethodPost, "/api/v1/orgs/"+teamOrg.ID.String()+"/invites", "", `{"email":"Boss <boss@example.com>","role":"viewer"}`)
	_ = badInv.Body.Close()
	if badInv.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on wrapped email invite, got %d", badInv.StatusCode)
	}
	emptyName := consoleReq(t, userACli, env.consoleSrv.URL, http.MethodPatch, "/api/v1/orgs/"+teamOrg.ID.String(), "", `{"name":"   "}`)
	_ = emptyName.Body.Close()
	if emptyName.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on empty org name, got %d", emptyName.StatusCode)
	}
	negQuota := consoleReq(t, adminCli, env.consoleSrv.URL, http.MethodPatch, "/api/v1/orgs/"+teamOrg.ID.String(), "", `{"quota_bytes":-5}`)
	_ = negQuota.Body.Close()
	if negQuota.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on negative org quota_bytes, got %d", negQuota.StatusCode)
	}
	selfDemote := consoleReq(t, userACli, env.consoleSrv.URL, http.MethodPost, "/api/v1/orgs/"+teamOrg.ID.String()+"/members", "", `{"identifier":"regub","role":"developer"}`)
	_ = selfDemote.Body.Close()
	if selfDemote.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 when sole owner attempts self-demotion via POST /members, got %d", selfDemote.StatusCode)
	}

	// 4. Add userB as developer, create team bucket & audit, then remove userB -> loses audit & stats access.
	addB := consoleReq(t, userACli, env.consoleSrv.URL, http.MethodPost, "/api/v1/orgs/"+teamOrg.ID.String()+"/members", "", `{"identifier":"reguc","role":"developer"}`)
	_ = addB.Body.Close()
	teamBkt, err := env.svc.CreateBucketInOrg(ctx, "team-r2-bkt", userB.ID, teamOrg.ID, "us-east-1", false, false, "", 0)
	if err != nil {
		t.Fatalf("CreateBucketInOrg: %v", err)
	}
	_ = env.svc.Audit.InsertAuditLog(ctx, &model.AuditLog{
		ActorUsername: "regub", Source: model.AuditSourceConsole, Action: "SecretTeamAction", BucketName: teamBkt.Name, StatusCode: 200,
	})
	if err := env.svc.Orgs.RemoveMember(ctx, teamOrg.ID, userB.ID); err != nil {
		t.Fatalf("RemoveMember: %v", err)
	}
	auditResp := consoleReq(t, userBCli, env.consoleSrv.URL, http.MethodGet, "/api/v1/audit?bucket="+teamBkt.Name, "", "")
	auditRaw, _ := io.ReadAll(auditResp.Body)
	_ = auditResp.Body.Close()
	if strings.Contains(string(auditRaw), "SecretTeamAction") {
		t.Fatalf("removed member must not see team bucket audit logs: %s", string(auditRaw))
	}
	stats, err := env.svc.Buckets.GetStats(ctx, userB)
	if err != nil || stats.BucketCount != 0 {
		t.Fatalf("removed member stats should exclude team bucket, got count=%d err=%v", stats.BucketCount, err)
	}

	// 5. Re-add userB as developer: cannot reactivate team org key disabled by org owner, can self-deactivate.
	addB2 := consoleReq(t, userACli, env.consoleSrv.URL, http.MethodPost, "/api/v1/orgs/"+teamOrg.ID.String()+"/members", "", `{"identifier":"reguc","role":"developer"}`)
	_ = addB2.Body.Close()
	teamKey, _, err := env.svc.CreateScopedAccessKeyInOrg(ctx, userB.ID, teamOrg.ID, "team-k", nil, "", model.KeyPermReadWrite, nil)
	if err != nil {
		t.Fatalf("CreateScopedAccessKeyInOrg: %v", err)
	}
	deactByOwner := consoleReq(t, userACli, env.consoleSrv.URL, http.MethodPatch, "/api/v1/access-keys/"+teamKey.ID.String(), "", `{"is_active":false}`)
	_ = deactByOwner.Body.Close()
	if deactByOwner.StatusCode != http.StatusOK {
		t.Fatalf("owner disable team key expected 200, got %d", deactByOwner.StatusCode)
	}
	reactByDev := consoleReq(t, userBCli, env.consoleSrv.URL, http.MethodPatch, "/api/v1/access-keys/"+teamKey.ID.String(), "", `{"is_active":true}`)
	_ = reactByDev.Body.Close()
	if reactByDev.StatusCode != http.StatusForbidden {
		t.Fatalf("developer reactivating team key expected 403, got %d", reactByDev.StatusCode)
	}
	reactByOwner := consoleReq(t, userACli, env.consoleSrv.URL, http.MethodPatch, "/api/v1/access-keys/"+teamKey.ID.String(), "", `{"is_active":true}`)
	_ = reactByOwner.Body.Close()
	if reactByOwner.StatusCode != http.StatusOK {
		t.Fatalf("owner reactivating team key expected 200, got %d", reactByOwner.StatusCode)
	}
	selfDeact := consoleReq(t, userBCli, env.consoleSrv.URL, http.MethodPatch, "/api/v1/access-keys/"+teamKey.ID.String(), "", `{"is_active":false}`)
	_ = selfDeact.Body.Close()
	if selfDeact.StatusCode != http.StatusOK {
		t.Fatalf("developer self-deactivating team key expected 200, got %d", selfDeact.StatusCode)
	}

	// 6. Admin creating access key for another user_id returns target username; expired key rejected in GetPresignCredential.
	akResp := consoleReq(t, adminCli, env.consoleSrv.URL, http.MethodPost, "/api/v1/access-keys", "", `{"name":"for-a","user_id":"`+userA.ID.String()+`"}`)
	var akData struct {
		AccessKey model.AccessKey `json:"access_key"`
	}
	_ = json.NewDecoder(akResp.Body).Decode(&akData)
	_ = akResp.Body.Close()
	if akResp.StatusCode != http.StatusCreated || akData.AccessKey.Username != userA.Username {
		t.Fatalf("expected target username %q, got status=%d username=%q", userA.Username, akResp.StatusCode, akData.AccessKey.Username)
	}
	past := time.Now().UTC().Add(-time.Hour)
	expKey, _, _ := env.svc.CreateScopedAccessKeyInOrg(ctx, userA.ID, userA.ID, "exp-k", nil, "", model.KeyPermReadWrite, &past)
	if _, _, err := env.svc.GetPresignCredential(ctx, userA, expKey.AccessKeyID); err != service.ErrForbidden {
		t.Fatalf("expected ErrForbidden for expired explicit presign key, got %v", err)
	}

	// 7. Billing role cannot read migration job by ID.
	addBilling := consoleReq(t, userACli, env.consoleSrv.URL, http.MethodPost, "/api/v1/orgs/"+teamOrg.ID.String()+"/members", "", `{"identifier":"regud","role":"billing"}`)
	_ = addBilling.Body.Close()
	billCli := loginClient(t, env.consoleSrv.URL, "regud", "password123")
	creatorID := userA.ID
	migJob := &model.BucketMigration{
		ID: uuid.New(), OrgID: teamOrg.ID, DestBucketID: teamBkt.ID, DestBucketName: teamBkt.Name,
		ProviderPreset: "s3", SourceEndpoint: "https://s3.amazonaws.com", SourceRegion: "us-east-1",
		SourceBucket: "src", Status: "pending", CreatedBy: &creatorID,
	}
	if err := env.svc.Migrations.CreateJob(ctx, migJob); err != nil {
		t.Fatalf("CreateJob: %v", err)
	}
	migReq, _ := http.NewRequest(http.MethodGet, env.consoleSrv.URL+"/api/v1/migrations/"+migJob.ID.String(), nil)
	migReq.Header.Set("X-Kloud-Org", teamOrg.ID.String())
	migResp, err := billCli.Do(migReq)
	if err != nil {
		t.Fatalf("get migration: %v", err)
	}
	_ = migResp.Body.Close()
	if migResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for billing role reading migration job, got %d", migResp.StatusCode)
	}

	// 8. WORM-locked metadata mutation blocked (403); PDF inline preview has non-sandbox CSP; HTML remains attachment+sandbox.
	wormBkt, _ := env.svc.CreateBucketInOrg(ctx, "meta-worm-r2", userA.ID, userA.ID, "us-east-1", false, true, "", 0)
	until := time.Now().UTC().Add(24 * time.Hour)
	_, _, _ = env.svc.PutObjectFull(ctx, wormBkt, "doc.txt", strings.NewReader("lock"), "text/plain", nil, nil, "", model.RetentionCompliance, &until, false)
	metaResp := consoleReq(t, userACli, env.consoleSrv.URL, http.MethodPut, "/api/v1/buckets/meta-worm-r2/objects/metadata", "", `{"key":"doc.txt","content_type":"text/html"}`)
	_ = metaResp.Body.Close()
	if metaResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 modifying metadata of WORM-locked object, got %d", metaResp.StatusCode)
	}
	_, _, _ = env.svc.PutObject(ctx, wormBkt, "report.pdf", strings.NewReader("%PDF-1.4"), "application/pdf", nil)
	_, _, _ = env.svc.PutObject(ctx, wormBkt, "page.html", strings.NewReader("<script>alert(1)</script>"), "text/html", nil)
	pdfResp, _ := userACli.Get(env.consoleSrv.URL + "/api/v1/buckets/meta-worm-r2/objects/download?key=report.pdf&inline=1")
	_ = pdfResp.Body.Close()
	if !strings.HasPrefix(pdfResp.Header.Get("Content-Disposition"), "inline") || strings.Contains(pdfResp.Header.Get("Content-Security-Policy"), "sandbox") {
		t.Fatalf("expected inline non-sandbox CSP for PDF, got disp=%q csp=%q", pdfResp.Header.Get("Content-Disposition"), pdfResp.Header.Get("Content-Security-Policy"))
	}
	htmlResp, _ := userACli.Get(env.consoleSrv.URL + "/api/v1/buckets/meta-worm-r2/objects/download?key=page.html&inline=1")
	_ = htmlResp.Body.Close()
	if !strings.HasPrefix(htmlResp.Header.Get("Content-Disposition"), "attachment") || pdfResp.Header.Get("Content-Security-Policy") == "" || htmlResp.Header.Get("Content-Security-Policy") != "sandbox" {
		t.Fatalf("expected attachment + sandbox for HTML, got disp=%q csp=%q", htmlResp.Header.Get("Content-Disposition"), htmlResp.Header.Get("Content-Security-Policy"))
	}

	// 9. SearchObjects treats % and _ literally.
	_, _, _ = env.svc.PutObject(ctx, wormBkt, "a-b.txt", strings.NewReader("1"), "text/plain", nil)
	_, _, _ = env.svc.PutObject(ctx, wormBkt, "a_b.txt", strings.NewReader("2"), "text/plain", nil)
	sr, err := env.svc.Objects.SearchObjects(ctx, wormBkt.ID, "", "_", 50)
	if err != nil || len(sr.Objects) != 1 || sr.Objects[0].Key != "a_b.txt" {
		t.Fatalf("SearchObjects literal '_' failed: err=%v objs=%+v", err, sr.Objects)
	}

	// 10. Partial PATCH /api/v1/admin/billing/plans/{id} preserves omitted fields.
	plan := &model.BillingPlan{
		ID: uuid.New(), Slug: "patch-r2", Name: "Original", Description: "Desc OK", Currency: "BRL",
		MonthlyPriceCents: 4990, IncludedStorageBytes: 1024, OverageStorageCentsPerGB: 33,
		OveragePolicy: model.OverageCharge, IsActive: true,
	}
	if err := env.billingSvc.Repo().CreatePlan(ctx, plan); err != nil {
		t.Fatalf("CreatePlan: %v", err)
	}
	pResp := consoleReq(t, adminCli, env.consoleSrv.URL, http.MethodPatch, "/api/v1/admin/billing/plans/"+plan.ID.String(), "", `{"name":"Atualizado"}`)
	var pUpdated model.BillingPlan
	_ = json.NewDecoder(pResp.Body).Decode(&pUpdated)
	_ = pResp.Body.Close()
	if pResp.StatusCode != http.StatusOK || pUpdated.Name != "Atualizado" || pUpdated.MonthlyPriceCents != 4990 || pUpdated.IncludedStorageBytes != 1024 || pUpdated.Description != "Desc OK" || pUpdated.OverageStorageCentsPerGB != 33 {
		t.Fatalf("partial plan PATCH zeroed fields: status=%d plan=%+v", pResp.StatusCode, pUpdated)
	}

	// 11. Suspended billing account blocked (402) on folder, thumbnail, multipart init, and share creation.
	acctA, _ := env.billingSvc.Repo().EnsureAccount(ctx, userA.ID, false)
	_, _ = env.pool.Exec(ctx, `UPDATE billing_accounts SET status = 'suspended' WHERE org_id = $1`, acctA.OrgID)
	env.billingSvc.InvalidateAll()
	for _, tc := range []struct {
		method, path, body string
	}{
		{http.MethodPost, "/api/v1/buckets/meta-worm-r2/objects/folder", `{"path":"sub/"}`},
		{http.MethodGet, "/api/v1/buckets/meta-worm-r2/objects/thumbnail?key=doc.txt", ""},
		{http.MethodPost, "/api/v1/buckets/meta-worm-r2/multipart/init", `{"key":"mp.bin"}`},
		{http.MethodPost, "/api/v1/buckets/meta-worm-r2/shares", `{"key":"doc.txt"}`},
	} {
		r := consoleReq(t, userACli, env.consoleSrv.URL, tc.method, tc.path, "", tc.body)
		_ = r.Body.Close()
		if r.StatusCode != http.StatusPaymentRequired {
			t.Fatalf("%s %s while suspended expected 402, got %d", tc.method, tc.path, r.StatusCode)
		}
	}

	// 12. Refund webhook transitions paid transaction to refunded.
	_, _ = env.pool.Exec(ctx, `UPDATE billing_accounts SET status = 'active' WHERE org_id = $1`, acctA.OrgID)
	env.billingSvc.InvalidateAll()
	inv := &model.BillingInvoice{
		ID: uuid.New(), OrgID: acctA.OrgID, UserID: userA.ID, InvoiceNumber: "KLD-REF-0001", PeriodStart: "2026-12-01", PeriodEnd: "2026-12-31",
		Status: model.InvoiceStatusOpen, Currency: "BRL", BaseCents: 1000, SubtotalCents: 1000, TotalCents: 1000,
		DueAt: time.Now().UTC().Add(48 * time.Hour),
	}
	if err := env.billingSvc.Repo().CreateInvoice(ctx, inv, false, nil); err != nil {
		t.Fatalf("CreateInvoice: %v", err)
	}
	tx, err := env.paymentSvc.CreateInvoicePayment(ctx, inv.ID, userA.ID, "pix")
	if err != nil {
		t.Fatalf("CreateInvoicePayment: %v", err)
	}
	if _, err := env.paymentSvc.SimulateConfirm(ctx, tx.ID, userA.ID); err != nil {
		t.Fatalf("SimulateConfirm: %v", err)
	}
	refundBody, _ := json.Marshal(map[string]any{
		"event_id":           "evt-refund-1",
		"provider_charge_id": tx.ProviderChargeID,
		"invoice_id":         inv.ID.String(),
		"method":             "pix",
		"status":             "refunded",
	})
	refProv := payments.NewSimulatedProvider(env.svc.Cfg.PaymentWebhookSecret, env.svc.Cfg.ConsolePublicURL, "", "", "")
	refReq := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/payments/simulated", bytes.NewReader(refundBody))
	refReq.Header.Set(payments.SimulatedSignatureHeader, refProv.SignPayload(refundBody))
	refTx, err := env.paymentSvc.HandleWebhook(ctx, "simulated", refReq)
	if err != nil || refTx.Status != "refunded" {
		t.Fatalf("expected refunded tx after refund webhook, got status=%v err=%v", refTx, err)
	}

	// 13. CheckCSRF fails closed on malformed Referer.
	csrfReq, _ := http.NewRequest(http.MethodPost, env.consoleSrv.URL+"/api/v1/auth/logout", nil)
	csrfReq.Header.Set("Referer", "://bad-referer")
	csrfResp, err := userACli.Do(csrfReq)
	if err != nil {
		t.Fatalf("csrf req: %v", err)
	}
	_ = csrfResp.Body.Close()
	if csrfResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on malformed Referer, got %d", csrfResp.StatusCode)
	}

	// 14. 2FA enable/disable & change password rate limits (429).
	setup2FA := consoleReq(t, userACli, env.consoleSrv.URL, http.MethodPost, "/api/v1/auth/2fa/setup", "", `{}`)
	_ = setup2FA.Body.Close()
	var got2FA429, gotPwd429 bool
	for i := 0; i < 6; i++ {
		r := consoleReq(t, userACli, env.consoleSrv.URL, http.MethodPost, "/api/v1/auth/2fa/enable", "", `{"code":"000000"}`)
		_ = r.Body.Close()
		if r.StatusCode == http.StatusTooManyRequests {
			got2FA429 = true
			break
		}
	}
	if !got2FA429 {
		t.Fatal("expected 2FA enable brute-force to return 429")
	}
	for i := 0; i < 6; i++ {
		r := consoleReq(t, userACli, env.consoleSrv.URL, http.MethodPost, "/api/v1/auth/change-password", "", `{"current_password":"wrongpassword","new_password":"newpassword123"}`)
		_ = r.Body.Close()
		if r.StatusCode == http.StatusTooManyRequests {
			gotPwd429 = true
			break
		}
	}
	if !gotPwd429 {
		t.Fatal("expected change-password brute-force to return 429")
	}

	// 15. Login IP rate limiter blocks password spraying across distinct accounts.
	var gotSpray429 bool
	for i := 0; i < 25; i++ {
		id := "spray-user-" + string(rune('a'+(i%26))) + string(rune('0'+(i/26)))
		r := consoleReq(t, http.DefaultClient, env.consoleSrv.URL, http.MethodPost, "/api/v1/auth/login", "", `{"identifier":"`+id+`","password":"wrong"}`)
		_ = r.Body.Close()
		if r.StatusCode == http.StatusTooManyRequests {
			gotSpray429 = true
			break
		}
	}
	if !gotSpray429 {
		t.Fatal("expected IP login limiter to block password spraying with 429")
	}
}

func TestConsoleSecurity_OIDCLogoutQueryAndInactiveUserNotLinked(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa key: %v", err)
	}
	var srv *httptest.Server
	var currentSub, currentEmail, lastNonce string
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                                srv.URL,
				"authorization_endpoint":                srv.URL + "/authorize",
				"token_endpoint":                        srv.URL + "/oauth/token",
				"userinfo_endpoint":                     srv.URL + "/userinfo",
				"jwks_uri":                              srv.URL + "/keys",
				"end_session_endpoint":                  srv.URL + "/end_session?tenant=acme",
				"id_token_signing_alg_values_supported": []string{"RS256"},
				"code_challenge_methods_supported":      []string{"S256"},
			})
		case "/keys":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]string{{
					"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "k1",
					"n": base64.RawURLEncoding.EncodeToString(priv.PublicKey.N.Bytes()),
					"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.PublicKey.E)).Bytes()),
				}},
			})
		case "/oauth/token":
			now := time.Now().UTC()
			sign := func(claims map[string]any) string {
				h, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": "k1"})
				b, _ := json.Marshal(claims)
				u := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(b)
				sum := sha256.Sum256([]byte(u))
				sig, _ := rsa.SignPKCS1v15(rand.Reader, priv, stdcrypto.SHA256, sum[:])
				return u + "." + base64.RawURLEncoding.EncodeToString(sig)
			}
			idTok := sign(map[string]any{
				"iss": srv.URL, "sub": currentSub, "aud": "kloud-client",
				"email": currentEmail, "email_verified": true,
				"nonce": lastNonce, "iat": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(),
			})
			accTok := sign(map[string]any{
				"iss": srv.URL, "sub": currentSub, "aud": "api:kloud-client",
				"iat": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(),
			})
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": accTok, "id_token": idTok, "token_type": "Bearer", "expires_in": 600})
		case "/userinfo":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sub": currentSub, "email": currentEmail, "email_verified": true, "preferred_username": "oidcuser",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	env := setupConsoleEnv(t, func(c *config.Config) {
		c.OIDCIssuer = srv.URL
		c.OIDCClientID = "kloud-client"
		c.OIDCClientSecret = "kloud-secret"
	})
	ctx := context.Background()

	// Create inactive verified local user; OIDC callback must NOT link oidc_subject.
	inactiveUser := &model.User{
		ID: uuid.New(), Username: "disabledlocal", Email: "disabled@example.com",
		EmailVerified: true, PasswordHash: "x", Role: model.RoleUser, IsActive: false,
	}
	if err := env.svc.Users.CreateUser(ctx, inactiveUser); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	currentSub = "sub-disabled"
	currentEmail = "disabled@example.com"
	jar, _ := cookiejar.New(nil)
	noRedir := &http.Client{
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	startResp, err := noRedir.Get(env.consoleSrv.URL + "/api/v1/auth/oidc/login")
	if err != nil {
		t.Fatalf("oidc login: %v", err)
	}
	loc, _ := url.Parse(startResp.Header.Get("Location"))
	_ = startResp.Body.Close()
	state := loc.Query().Get("state")
	lastNonce = loc.Query().Get("nonce")
	cbResp, err := noRedir.Get(env.consoleSrv.URL + "/api/v1/auth/oidc/callback?code=c1&state=" + url.QueryEscape(state))
	if err != nil {
		t.Fatalf("oidc cb: %v", err)
	}
	_ = cbResp.Body.Close()
	if cbResp.StatusCode != http.StatusFound || !strings.Contains(cbResp.Header.Get("Location"), "sso_error=") {
		t.Fatalf("expected inactive local user callback rejected with sso_error, got %d %q", cbResp.StatusCode, cbResp.Header.Get("Location"))
	}
	reloaded, err := env.svc.Users.GetUserByID(ctx, inactiveUser.ID)
	if err != nil || reloaded.OIDCSubject != "" {
		t.Fatalf("inactive local user must not be linked to oidc_subject, got %q err=%v", reloaded.OIDCSubject, err)
	}

	// Valid logout URL preserves ?tenant=acme cleanly (no double '?').
	u := &model.User{
		ID: uuid.New(), Username: "activeoidc", Email: "activeoidc@example.com",
		EmailVerified: true, OIDCSubject: "sub-active", PasswordHash: "x", Role: model.RoleUser, IsActive: true,
	}
	_ = env.svc.Users.CreateUser(ctx, u)
	rawTok, _, _ := env.svc.CreateSessionWithIDToken(ctx, u.ID, time.Hour, "dummy-id-token")
	logoutReq, _ := http.NewRequest(http.MethodPost, env.consoleSrv.URL+"/api/v1/auth/logout", nil)
	logoutReq.AddCookie(&http.Cookie{Name: "kloud_session", Value: rawTok})
	logoutResp, err := http.DefaultClient.Do(logoutReq)
	if err != nil {
		t.Fatalf("logout: %v", err)
	}
	var loData struct {
		LogoutURL string `json:"logout_url"`
	}
	_ = json.NewDecoder(logoutResp.Body).Decode(&loData)
	_ = logoutResp.Body.Close()
	if loData.LogoutURL == "" || strings.Count(loData.LogoutURL, "?") != 1 || !strings.Contains(loData.LogoutURL, "tenant=acme") || !strings.Contains(loData.LogoutURL, "client_id=kloud-client") {
		t.Fatalf("unexpected OIDC logout URL: %q", loData.LogoutURL)
	}
}

func TestConsoleSecurity_Round3Regressions(t *testing.T) {
	env := setupConsoleEnv(t, nil)
	ctx := context.Background()
	adminCli := loginClient(t, env.consoleSrv.URL, "admin", "kloudadmin123")

	// Register 4 users via DB to avoid IP registration limiter.
	mkUser := func(name, email, pw string) (*model.User, *http.Client) {
		t.Helper()
		reg := consoleReq(t, http.DefaultClient, env.consoleSrv.URL, http.MethodPost, "/api/v1/auth/register", "", `{"username":"`+name+`","email":"`+email+`","password":"`+pw+`"}`)
		_ = reg.Body.Close()
		if reg.StatusCode != http.StatusCreated {
			t.Fatalf("register %s status=%d", name, reg.StatusCode)
		}
		u, err := env.svc.Users.GetUserByUsernameOrEmail(ctx, name)
		if err != nil {
			t.Fatalf("get user %s: %v", name, err)
		}
		return u, loginClient(t, env.consoleSrv.URL, name, pw)
	}

	uOwner, ownerCli := mkUser("r3owner", "r3owner@test.local", "password123")
	uOwner2, owner2Cli := mkUser("r3owner2", "r3owner2@test.local", "password123")
	uDev, devCli := mkUser("r3dev", "r3dev@test.local", "password123")
	uOut, outCli := mkUser("r3out", "r3out@test.local", "password123")

	// 1. Password > 72 bytes returns 400 on register, admin create/update, and change-password.
	longPW := strings.Repeat("a", 73)
	rLongReg := consoleReq(t, http.DefaultClient, env.consoleSrv.URL, http.MethodPost, "/api/v1/auth/register", "", `{"username":"longpwu","email":"longpw@test.local","password":"`+longPW+`"}`)
	_ = rLongReg.Body.Close()
	if rLongReg.StatusCode != http.StatusBadRequest {
		t.Fatalf("register >72B password expected 400, got %d", rLongReg.StatusCode)
	}
	rLongAdm := consoleReq(t, adminCli, env.consoleSrv.URL, http.MethodPost, "/api/v1/users", "", `{"username":"longpwa","email":"longpwa@test.local","password":"`+longPW+`"}`)
	_ = rLongAdm.Body.Close()
	if rLongAdm.StatusCode != http.StatusBadRequest {
		t.Fatalf("admin create user >72B password expected 400, got %d", rLongAdm.StatusCode)
	}
	rLongUpd := consoleReq(t, adminCli, env.consoleSrv.URL, http.MethodPatch, "/api/v1/users/"+uOut.ID.String(), "", `{"password":"`+longPW+`"}`)
	_ = rLongUpd.Body.Close()
	if rLongUpd.StatusCode != http.StatusBadRequest {
		t.Fatalf("admin update user >72B password expected 400, got %d", rLongUpd.StatusCode)
	}
	rLongCh := consoleReq(t, outCli, env.consoleSrv.URL, http.MethodPost, "/api/v1/auth/change-password", "", `{"current_password":"password123","new_password":"`+longPW+`"}`)
	_ = rLongCh.Body.Close()
	if rLongCh.StatusCode != http.StatusBadRequest {
		t.Fatalf("change-password >72B expected 400, got %d", rLongCh.StatusCode)
	}

	// 2. Non-member gets 403 on public bucket metadata & versions endpoints in Console.
	pubBkt, err := env.svc.CreateBucketInOrg(ctx, "r3-pub-bkt", uOwner.ID, uOwner.ID, "us-east-1", true, false, "", 0)
	if err != nil {
		t.Fatalf("create pubBkt: %v", err)
	}
	_, _, _ = env.svc.PutObject(ctx, pubBkt, "hello.txt", strings.NewReader("hi"), "text/plain", nil)
	for _, path := range []string{
		"/api/v1/buckets/r3-pub-bkt",
		"/api/v1/buckets/r3-pub-bkt/objects",
		"/api/v1/buckets/r3-pub-bkt/versions",
		"/api/v1/buckets/r3-pub-bkt/objects/download?key=hello.txt",
		"/api/v1/buckets/r3-pub-bkt/objects/tags?key=hello.txt",
	} {
		rr := consoleReq(t, outCli, env.consoleSrv.URL, http.MethodGet, path, "", "")
		_ = rr.Body.Close()
		if rr.StatusCode != http.StatusForbidden {
			t.Fatalf("non-member GET %s expected 403, got %d", path, rr.StatusCode)
		}
	}

	// 3. Unverified custom domain squatter is evicted when the real owner verifies the domain.
	outBkt, err := env.svc.CreateBucketInOrg(ctx, "r3-out-bkt", uOut.ID, uOut.ID, "us-east-1", false, false, "", 0)
	if err != nil {
		t.Fatalf("create outBkt: %v", err)
	}
	squat := &model.BucketDomain{
		ID: uuid.New(), BucketID: outBkt.ID, Domain: "claim.r3.test",
		VerificationToken: "squat-tok", VerifyRecordName: "_kloud-verify.claim.r3.test",
		IsVerified: false, Mode: model.DomainModeWebsite,
	}
	if err := env.svc.Domains.CreateDomain(ctx, squat); err != nil {
		t.Fatalf("create squatter domain: %v", err)
	}
	realDom := &model.BucketDomain{
		ID: uuid.New(), BucketID: pubBkt.ID, Domain: "claim.r3.test",
		VerificationToken: "real-tok", VerifyRecordName: "_kloud-verify.claim.r3.test",
		IsVerified: false, Mode: model.DomainModeWebsite,
	}
	if err := env.svc.Domains.CreateDomain(ctx, realDom); err != nil {
		t.Fatalf("expected real owner to create unverified claim despite squatter: %v", err)
	}
	if _, err := env.svc.Domains.SetDomainVerification(ctx, realDom.ID, true, "verified", time.Now().UTC()); err != nil {
		t.Fatalf("SetDomainVerification: %v", err)
	}
	var squatCount int
	_ = env.pool.QueryRow(ctx, `SELECT COUNT(*) FROM bucket_domains WHERE id = $1`, squat.ID).Scan(&squatCount)
	if squatCount != 0 {
		t.Fatalf("expected unverified squatter domain evicted on verification, found %d", squatCount)
	}

	// 4. Personal org rejects member/invite edits with 400.
	rPersInv := consoleReq(t, ownerCli, env.consoleSrv.URL, http.MethodPost, "/api/v1/orgs/"+uOwner.ID.String()+"/invites", "", `{"email":"x@test.local","role":"viewer"}`)
	_ = rPersInv.Body.Close()
	if rPersInv.StatusCode != http.StatusBadRequest {
		t.Fatalf("personal org invite expected 400, got %d", rPersInv.StatusCode)
	}
	rPersMem := consoleReq(t, ownerCli, env.consoleSrv.URL, http.MethodPost, "/api/v1/orgs/"+uOwner.ID.String()+"/members", "", `{"identifier":"r3dev","role":"viewer"}`)
	_ = rPersMem.Body.Close()
	if rPersMem.StatusCode != http.StatusBadRequest {
		t.Fatalf("personal org add member expected 400, got %d", rPersMem.StatusCode)
	}

	// 5. Team org: primary owner cannot be removed/demoted, and concurrent transfer vs target removal serializes cleanly.
	orgResp := consoleReq(t, ownerCli, env.consoleSrv.URL, http.MethodPost, "/api/v1/orgs", "", `{"name":"R3Team","slug":"r3-team"}`)
	var team model.Organization
	_ = json.NewDecoder(orgResp.Body).Decode(&team)
	_ = orgResp.Body.Close()
	_ = env.svc.Orgs.UpsertMember(ctx, team.ID, uOwner2.ID, model.OrgRoleOwner)
	_ = env.svc.Orgs.UpsertMember(ctx, team.ID, uDev.ID, model.OrgRoleDeveloper)

	if err := env.svc.Orgs.RemoveMember(ctx, team.ID, uOwner.ID); err != repo.ErrPrimaryOwnerProtected {
		t.Fatalf("expected ErrPrimaryOwnerProtected removing primary owner, got %v", err)
	}
	if err := env.svc.Orgs.UpdateMemberRole(ctx, team.ID, uOwner.ID, model.OrgRoleAdmin); err != repo.ErrPrimaryOwnerProtected {
		t.Fatalf("expected ErrPrimaryOwnerProtected demoting primary owner, got %v", err)
	}

	var wg sync.WaitGroup
	transferErrCh := make(chan error, 1)
	removeErrCh := make(chan error, 1)
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, err := env.svc.Orgs.TransferOwnership(ctx, team.ID, &uOwner.ID, uOwner2.ID, model.OrgRoleAdmin)
		transferErrCh <- err
	}()
	go func() {
		defer wg.Done()
		removeErrCh <- env.svc.Orgs.RemoveMember(ctx, team.ID, uOwner2.ID)
	}()
	wg.Wait()
	transferErr := <-transferErrCh
	removeErr := <-removeErrCh
	switch {
	case transferErr == nil && removeErr == repo.ErrPrimaryOwnerProtected:
		// Transfer won; uOwner2 became primary owner and could not be removed.
		if _, err := env.svc.Orgs.TransferOwnership(ctx, team.ID, nil, uOwner.ID, model.OrgRoleOwner); err != nil {
			t.Fatalf("restore uOwner as primary owner: %v", err)
		}
	case removeErr == nil && transferErr == repo.ErrTargetNotOrgMember:
		// Removal won; uOwner remained primary owner and transfer was rejected.
	default:
		t.Fatalf("unexpected concurrent TransferOwnership/RemoveMember outcome: transfer=%v remove=%v", transferErr, removeErr)
	}
	// Restore both owners for subsequent checks.
	_ = env.svc.Orgs.UpsertMember(ctx, team.ID, uOwner.ID, model.OrgRoleOwner)
	_ = env.svc.Orgs.UpsertMember(ctx, team.ID, uOwner2.ID, model.OrgRoleOwner)

	// 6. Team share RBAC: owner lists/deletes dev's share, ex-member blocked.
	teamBkt, err := env.svc.CreateBucketInOrg(ctx, "r3-team-bkt", uDev.ID, team.ID, "us-east-1", false, false, "", 0)
	if err != nil {
		t.Fatalf("create teamBkt: %v", err)
	}
	_, _, _ = env.svc.PutObject(ctx, teamBkt, "shared.txt", strings.NewReader("shared"), "text/plain", nil)
	shResp := consoleReq(t, devCli, env.consoleSrv.URL, http.MethodPost, "/api/v1/buckets/r3-team-bkt/shares", team.ID.String(), `{"key":"shared.txt"}`)
	var shData struct {
		Share model.ShareLink `json:"share"`
	}
	_ = json.NewDecoder(shResp.Body).Decode(&shData)
	_ = shResp.Body.Close()
	if shResp.StatusCode != http.StatusCreated {
		t.Fatalf("dev create share status=%d", shResp.StatusCode)
	}
	listOwner := consoleReq(t, ownerCli, env.consoleSrv.URL, http.MethodGet, "/api/v1/shares", team.ID.String(), "")
	listRaw, _ := io.ReadAll(listOwner.Body)
	_ = listOwner.Body.Close()
	if !strings.Contains(string(listRaw), shData.Share.ID.String()) {
		t.Fatalf("expected team owner to see dev's share in org list, got %s", string(listRaw))
	}
	listOut := consoleReq(t, outCli, env.consoleSrv.URL, http.MethodGet, "/api/v1/shares", "", "")
	outRaw, _ := io.ReadAll(listOut.Body)
	_ = listOut.Body.Close()
	if strings.Contains(string(outRaw), shData.Share.ID.String()) {
		t.Fatalf("outsider must not see team share: %s", string(outRaw))
	}
	delByOwner := consoleReq(t, owner2Cli, env.consoleSrv.URL, http.MethodDelete, "/api/v1/shares/"+shData.Share.ID.String(), team.ID.String(), "")
	_ = delByOwner.Body.Close()
	if delByOwner.StatusCode != http.StatusOK {
		t.Fatalf("team owner deleting dev's share expected 200, got %d", delByOwner.StatusCode)
	}

	// 7. Team bucket presign picks team-org key (not personal-org key).
	persKey, _, _ := env.svc.CreateScopedAccessKeyInOrg(ctx, uDev.ID, uDev.ID, "pers-k", nil, "", model.KeyPermReadWrite, nil)
	teamKey, _, _ := env.svc.CreateScopedAccessKeyInOrg(ctx, uDev.ID, team.ID, "team-k", nil, "", model.KeyPermReadWrite, nil)
	if gotID, _, err := env.svc.GetPresignCredentialForBucket(ctx, uDev, teamBkt, http.MethodGet, "shared.txt", ""); err != nil || gotID != teamKey.AccessKeyID {
		t.Fatalf("expected auto-selected team key %q, got %q err=%v", teamKey.AccessKeyID, gotID, err)
	}
	if _, _, err := env.svc.GetPresignCredentialForBucket(ctx, uDev, teamBkt, http.MethodGet, "shared.txt", persKey.AccessKeyID); err != service.ErrForbidden {
		t.Fatalf("expected ErrForbidden when presigning team bucket with personal key, got %v", err)
	}

	// 8. Team bucket quota ignores creator's personal quota_bytes.
	smallQuota := int64(10)
	if _, err := env.svc.Users.UpdateUser(ctx, uDev.ID, nil, nil, nil, &smallQuota); err != nil {
		t.Fatalf("set uDev personal quota: %v", err)
	}
	if err := env.svc.CheckQuota(ctx, teamBkt, 1024, 0); err != nil {
		t.Fatalf("expected team bucket CheckQuota to ignore creator personal quota, got %v", err)
	}

	// 9. Negative bucket quota and invalid billing_email return 400; partial billing account PATCH preserves custom_overage_policy.
	negBkt := consoleReq(t, ownerCli, env.consoleSrv.URL, http.MethodPost, "/api/v1/buckets", team.ID.String(), `{"name":"r3-neg-bkt","quota_bytes":-1}`)
	_ = negBkt.Body.Close()
	if negBkt.StatusCode != http.StatusBadRequest {
		t.Fatalf("negative bucket quota expected 400, got %d", negBkt.StatusCode)
	}
	badBillEmail := consoleReq(t, ownerCli, env.consoleSrv.URL, http.MethodPatch, "/api/v1/billing/profile", team.ID.String(), `{"billing_email":"not-an-email"}`)
	_ = badBillEmail.Body.Close()
	if badBillEmail.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid billing_email expected 400, got %d", badBillEmail.StatusCode)
	}
	setPol := consoleReq(t, adminCli, env.consoleSrv.URL, http.MethodPatch, "/api/v1/admin/billing/accounts/"+team.ID.String(), "", `{"custom_overage_policy":"block"}`)
	_ = setPol.Body.Close()
	if setPol.StatusCode != http.StatusOK {
		t.Fatalf("set custom_overage_policy status=%d", setPol.StatusCode)
	}
	partial := consoleReq(t, adminCli, env.consoleSrv.URL, http.MethodPatch, "/api/v1/admin/billing/accounts/"+team.ID.String(), "", `{"alert_threshold_pct":90}`)
	var acct model.BillingAccount
	_ = json.NewDecoder(partial.Body).Decode(&acct)
	_ = partial.Body.Close()
	if partial.StatusCode != http.StatusOK || acct.CustomOveragePolicy != "block" || acct.AlertThresholdPct != 90 {
		t.Fatalf("partial PATCH must preserve custom_overage_policy=block, got status=%d policy=%q thr=%d", partial.StatusCode, acct.CustomOveragePolicy, acct.AlertThresholdPct)
	}
}

func TestOrgOwnershipTransfer(t *testing.T) {
	env := setupConsoleEnv(t, nil)
	ctx := context.Background()
	adminCli := loginClient(t, env.consoleSrv.URL, "admin", "kloudadmin123")

	mkUser := func(username, email, password string) (*model.User, *http.Client) {
		t.Helper()
		resp := consoleReq(t, adminCli, env.consoleSrv.URL, http.MethodPost, "/api/v1/users", "",
			fmt.Sprintf(`{"username":%q,"email":%q,"password":%q,"role":"user"}`, username, email, password))
		var u model.User
		if err := json.NewDecoder(resp.Body).Decode(&u); err != nil {
			_ = resp.Body.Close()
			t.Fatalf("decode user %s: %v", username, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("create user %s status=%d", username, resp.StatusCode)
		}
		return &u, loginClient(t, env.consoleSrv.URL, username, password)
	}

	founder, founderCli := mkUser("trfounder", "trfounder@test.local", "password123")
	coOwner, coOwnerCli := mkUser("trcoowner", "trcoowner@test.local", "password123")
	orgAdmin, orgAdminCli := mkUser("trorgadmin", "trorgadmin@test.local", "password123")
	dev, devCli := mkUser("trdev", "trdev@test.local", "password123")
	inactive, _ := mkUser("trinactive", "trinactive@test.local", "password123")
	outsider, outsiderCli := mkUser("troutsider", "troutsider@test.local", "password123")

	// Deactivate inactive member account after creating it.
	deact := consoleReq(t, adminCli, env.consoleSrv.URL, http.MethodPatch, "/api/v1/users/"+inactive.ID.String(), "", `{"is_active":false}`)
	_ = deact.Body.Close()
	if deact.StatusCode != http.StatusOK {
		t.Fatalf("deactivate user status=%d", deact.StatusCode)
	}

	// Create team org owned by founder.
	orgResp := consoleReq(t, founderCli, env.consoleSrv.URL, http.MethodPost, "/api/v1/orgs", "", `{"name":"TransferTeam","slug":"transfer-team"}`)
	var team model.Organization
	_ = json.NewDecoder(orgResp.Body).Decode(&team)
	_ = orgResp.Body.Close()
	if orgResp.StatusCode != http.StatusCreated {
		t.Fatalf("create org status=%d", orgResp.StatusCode)
	}

	// Populate team members.
	for _, m := range []struct {
		id   uuid.UUID
		role string
	}{
		{coOwner.ID, model.OrgRoleOwner},
		{orgAdmin.ID, model.OrgRoleAdmin},
		{dev.ID, model.OrgRoleDeveloper},
		{inactive.ID, model.OrgRoleDeveloper},
	} {
		if err := env.svc.Orgs.UpsertMember(ctx, team.ID, m.id, m.role); err != nil {
			t.Fatalf("add member %s: %v", m.id, err)
		}
	}

	// Verify GET /api/v1/orgs/{id} exposes member is_active flag.
	getOrgResp := consoleReq(t, founderCli, env.consoleSrv.URL, http.MethodGet, "/api/v1/orgs/"+team.ID.String(), "", "")
	var orgDetail struct {
		Members []model.OrganizationMember `json:"members"`
	}
	_ = json.NewDecoder(getOrgResp.Body).Decode(&orgDetail)
	_ = getOrgResp.Body.Close()
	if getOrgResp.StatusCode != http.StatusOK {
		t.Fatalf("get org status=%d", getOrgResp.StatusCode)
	}
	sawInactive := false
	for _, m := range orgDetail.Members {
		if m.UserID == inactive.ID {
			sawInactive = !m.IsActive
		}
	}
	if !sawInactive {
		t.Fatalf("expected inactive member is_active=false in GET /orgs/{id}")
	}

	// Create two team buckets (one created by founder, one by dev) and one personal bucket owned by founder.
	teamBkt1, err := env.svc.CreateBucketInOrg(ctx, "tr-team-bkt-1", founder.ID, team.ID, "us-east-1", false, false, "", 0)
	if err != nil {
		t.Fatalf("create teamBkt1: %v", err)
	}
	teamBkt2, err := env.svc.CreateBucketInOrg(ctx, "tr-team-bkt-2", dev.ID, team.ID, "us-east-1", false, false, "", 0)
	if err != nil {
		t.Fatalf("create teamBkt2: %v", err)
	}
	persBkt, err := env.svc.CreateBucketInOrg(ctx, "tr-founder-pers", founder.ID, founder.ID, "us-east-1", false, false, "", 0)
	if err != nil {
		t.Fatalf("create persBkt: %v", err)
	}
	if _, _, err := env.svc.PutObject(ctx, teamBkt1, "doc.txt", strings.NewReader("team-doc-1"), "text/plain", nil); err != nil {
		t.Fatalf("put object teamBkt1: %v", err)
	}
	if _, _, err := env.svc.PutObject(ctx, teamBkt2, "app.bin", strings.NewReader("team-doc-2"), "application/octet-stream", nil); err != nil {
		t.Fatalf("put object teamBkt2: %v", err)
	}

	// Ensure billing account and invoice exist for team org.
	if env.billingSvc != nil {
		if _, err := env.billingSvc.Repo().EnsureAccount(ctx, team.ID, false); err != nil {
			t.Fatalf("ensure team billing account: %v", err)
		}
	}
	var teamInvoiceID uuid.UUID
	if env.billingSvc != nil {
		inv, err := env.billingSvc.GenerateInvoiceForUser(ctx, team.ID, time.Now().UTC().Format("2006-01"), &founder.ID, founder.Username)
		if err != nil {
			t.Fatalf("generate team invoice: %v", err)
		}
		teamInvoiceID = inv.ID
	}

	// Rejections: unauthorized roles and invalid states.
	cases := []struct {
		name   string
		client *http.Client
		orgID  uuid.UUID
		body   string
		want   int
	}{
		{"co-owner forbidden", coOwnerCli, team.ID, fmt.Sprintf(`{"new_owner_user_id":%q}`, dev.ID), http.StatusForbidden},
		{"org admin forbidden", orgAdminCli, team.ID, fmt.Sprintf(`{"new_owner_user_id":%q}`, dev.ID), http.StatusForbidden},
		{"developer forbidden", devCli, team.ID, fmt.Sprintf(`{"new_owner_user_id":%q}`, coOwner.ID), http.StatusForbidden},
		{"outsider forbidden on personal org", outsiderCli, founder.ID, fmt.Sprintf(`{"new_owner_user_id":%q}`, outsider.ID), http.StatusForbidden},
		{"personal org by owner rejected", founderCli, founder.ID, fmt.Sprintf(`{"new_owner_user_id":%q}`, dev.ID), http.StatusBadRequest},
		{"non-member target rejected", founderCli, team.ID, fmt.Sprintf(`{"new_owner_user_id":%q}`, outsider.ID), http.StatusBadRequest},
		{"inactive member target rejected", founderCli, team.ID, fmt.Sprintf(`{"new_owner_user_id":%q}`, inactive.ID), http.StatusBadRequest},
		{"same owner rejected", founderCli, team.ID, fmt.Sprintf(`{"new_owner_user_id":%q}`, founder.ID), http.StatusBadRequest},
		{"invalid previous_owner_role rejected", founderCli, team.ID, fmt.Sprintf(`{"new_owner_user_id":%q,"previous_owner_role":"superadmin"}`, dev.ID), http.StatusBadRequest},
	}
	for _, tc := range cases {
		rr := consoleReq(t, tc.client, env.consoleSrv.URL, http.MethodPost, "/api/v1/orgs/"+tc.orgID.String()+"/transfer-ownership", "", tc.body)
		raw, _ := io.ReadAll(rr.Body)
		_ = rr.Body.Close()
		if rr.StatusCode != tc.want {
			t.Fatalf("%s: expected status %d, got %d (%s)", tc.name, tc.want, rr.StatusCode, string(raw))
		}
	}

	// Primary owner removal/demotion via API must return 409.
	for _, rr := range []*http.Response{
		consoleReq(t, founderCli, env.consoleSrv.URL, http.MethodDelete, "/api/v1/orgs/"+team.ID.String()+"/members/"+founder.ID.String(), "", ""),
		consoleReq(t, coOwnerCli, env.consoleSrv.URL, http.MethodPatch, "/api/v1/orgs/"+team.ID.String()+"/members/"+founder.ID.String(), "", `{"role":"admin"}`),
		consoleReq(t, founderCli, env.consoleSrv.URL, http.MethodPost, "/api/v1/orgs/"+team.ID.String()+"/members", "", `{"identifier":"trfounder","role":"developer"}`),
	} {
		raw, _ := io.ReadAll(rr.Body)
		_ = rr.Body.Close()
		if rr.StatusCode != http.StatusConflict {
			t.Fatalf("expected 409 protecting primary owner, got %d (%s)", rr.StatusCode, string(raw))
		}
	}

	// Happy path: founder transfers primary ownership to dev (previous_owner_role omitted -> defaults to admin).
	trResp := consoleReq(t, founderCli, env.consoleSrv.URL, http.MethodPost, "/api/v1/orgs/"+team.ID.String()+"/transfer-ownership", "", fmt.Sprintf(`{"new_owner_user_id":%q}`, dev.ID))
	var trOut struct {
		Status             string             `json:"status"`
		Org                model.Organization `json:"org"`
		PreviousOwnerID    uuid.UUID          `json:"previous_owner_id"`
		PreviousOwnerRole  string             `json:"previous_owner_role"`
		NewOwnerID         uuid.UUID          `json:"new_owner_id"`
		BucketsTransferred int64              `json:"buckets_transferred"`
	}
	_ = json.NewDecoder(trResp.Body).Decode(&trOut)
	_ = trResp.Body.Close()
	if trResp.StatusCode != http.StatusOK {
		t.Fatalf("transfer expected 200, got %d", trResp.StatusCode)
	}
	if trOut.Status != "transferred" || trOut.BucketsTransferred != 2 || trOut.PreviousOwnerID != founder.ID || trOut.NewOwnerID != dev.ID || trOut.PreviousOwnerRole != model.OrgRoleAdmin || trOut.Org.OwnerUserID != dev.ID || trOut.Org.Role != model.OrgRoleAdmin {
		t.Fatalf("unexpected transfer response: %+v", trOut)
	}

	// Verify DB state: org owner, bucket owners (team updated, personal untouched), billing_accounts.user_id, member roles, audit log.
	var dbOrgOwner uuid.UUID
	if err := env.pool.QueryRow(ctx, `SELECT owner_user_id FROM organizations WHERE id = $1`, team.ID).Scan(&dbOrgOwner); err != nil || dbOrgOwner != dev.ID {
		t.Fatalf("expected org owner_user_id=%s, got %s err=%v", dev.ID, dbOrgOwner, err)
	}
	for _, bID := range []uuid.UUID{teamBkt1.ID, teamBkt2.ID} {
		var bOwner uuid.UUID
		if err := env.pool.QueryRow(ctx, `SELECT owner_id FROM buckets WHERE id = $1`, bID).Scan(&bOwner); err != nil || bOwner != dev.ID {
			t.Fatalf("expected team bucket %s owner_id=%s, got %s err=%v", bID, dev.ID, bOwner, err)
		}
	}
	var persOwner uuid.UUID
	if err := env.pool.QueryRow(ctx, `SELECT owner_id FROM buckets WHERE id = $1`, persBkt.ID).Scan(&persOwner); err != nil || persOwner != founder.ID {
		t.Fatalf("expected personal bucket owner_id unchanged=%s, got %s err=%v", founder.ID, persOwner, err)
	}
	if env.billingSvc != nil {
		var billUID uuid.UUID
		if err := env.pool.QueryRow(ctx, `SELECT user_id FROM billing_accounts WHERE org_id = $1`, team.ID).Scan(&billUID); err != nil || billUID != dev.ID {
			t.Fatalf("expected billing_accounts.user_id=%s, got %s err=%v", dev.ID, billUID, err)
		}
	}
	if r, err := env.svc.Orgs.GetMemberRole(ctx, team.ID, dev.ID); err != nil || r != model.OrgRoleOwner {
		t.Fatalf("expected dev role=owner, got %q err=%v", r, err)
	}
	if r, err := env.svc.Orgs.GetMemberRole(ctx, team.ID, founder.ID); err != nil || r != model.OrgRoleAdmin {
		t.Fatalf("expected founder role=admin, got %q err=%v", r, err)
	}
	var auditCount int
	if err := env.pool.QueryRow(ctx, `SELECT COUNT(*) FROM audit_logs WHERE action = 'TransferOrgOwnership' AND status_code = 200`).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("expected 1 TransferOrgOwnership audit log, got %d err=%v", auditCount, err)
	}

	// Former founder can now leave the team org, delete personal bucket, and be deleted by platform admin.
	leaveResp := consoleReq(t, founderCli, env.consoleSrv.URL, http.MethodDelete, "/api/v1/orgs/"+team.ID.String()+"/members/"+founder.ID.String(), "", "")
	_ = leaveResp.Body.Close()
	if leaveResp.StatusCode != http.StatusOK {
		t.Fatalf("former founder leave team org expected 200, got %d", leaveResp.StatusCode)
	}
	if err := env.svc.Buckets.DeleteBucket(ctx, persBkt.ID); err != nil {
		t.Fatalf("delete founder personal bucket: %v", err)
	}
	delFounder := consoleReq(t, adminCli, env.consoleSrv.URL, http.MethodDelete, "/api/v1/users/"+founder.ID.String(), "", "")
	rawDel, _ := io.ReadAll(delFounder.Body)
	_ = delFounder.Body.Close()
	if delFounder.StatusCode != http.StatusOK {
		t.Fatalf("delete former founder expected 200, got %d (%s)", delFounder.StatusCode, string(rawDel))
	}

	// Team org, buckets, objects, and billing records survive and stay accessible by new owner.
	dlResp := consoleReq(t, devCli, env.consoleSrv.URL, http.MethodGet, "/api/v1/buckets/tr-team-bkt-1/objects/download?key=doc.txt", team.ID.String(), "")
	dlBody, _ := io.ReadAll(dlResp.Body)
	_ = dlResp.Body.Close()
	if dlResp.StatusCode != http.StatusOK || string(dlBody) != "team-doc-1" {
		t.Fatalf("new owner download team object failed: status=%d body=%q", dlResp.StatusCode, string(dlBody))
	}
	if env.billingSvc != nil {
		if _, err := env.billingSvc.Repo().GetAccount(ctx, team.ID); err != nil {
			t.Fatalf("team billing account missing after founder deletion: %v", err)
		}
		if _, err := env.billingSvc.Repo().GetInvoice(ctx, teamInvoiceID); err != nil {
			t.Fatalf("team billing invoice missing after founder deletion: %v", err)
		}
	}

	// Platform admin transfers team org to orgAdmin keeping previous owner (dev) as co-owner.
	admTrResp := consoleReq(t, adminCli, env.consoleSrv.URL, http.MethodPost, "/api/v1/orgs/"+team.ID.String()+"/transfer-ownership", "",
		fmt.Sprintf(`{"new_owner_user_id":%q,"previous_owner_role":"owner"}`, orgAdmin.ID))
	var admTrOut struct {
		PreviousOwnerRole  string             `json:"previous_owner_role"`
		NewOwnerID         uuid.UUID          `json:"new_owner_id"`
		BucketsTransferred int64              `json:"buckets_transferred"`
		Org                model.Organization `json:"org"`
	}
	_ = json.NewDecoder(admTrResp.Body).Decode(&admTrOut)
	_ = admTrResp.Body.Close()
	if admTrResp.StatusCode != http.StatusOK {
		t.Fatalf("admin transfer expected 200, got %d", admTrResp.StatusCode)
	}
	if admTrOut.PreviousOwnerRole != model.OrgRoleOwner || admTrOut.NewOwnerID != orgAdmin.ID || admTrOut.Org.OwnerUserID != orgAdmin.ID || admTrOut.BucketsTransferred != 2 {
		t.Fatalf("unexpected admin transfer output: %+v", admTrOut)
	}
	if r, err := env.svc.Orgs.GetMemberRole(ctx, team.ID, dev.ID); err != nil || r != model.OrgRoleOwner {
		t.Fatalf("expected previous owner dev retained as co-owner, got %q err=%v", r, err)
	}
}
