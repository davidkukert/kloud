package console_test

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/davidkukert/kloud/internal/config"
	"github.com/davidkukert/kloud/internal/crypto"
	"github.com/davidkukert/kloud/internal/model"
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
	code, err := crypto.ComputeTOTP(setupData.Secret, time.Now())
	if err != nil {
		t.Fatalf("GenerateTOTP: %v", err)
	}
	enResp := consoleReq(t, totpCli, env.consoleSrv.URL, http.MethodPost, "/api/v1/auth/2fa/enable", "", `{"code":"`+code+`"}`)
	_ = enResp.Body.Close()
	if enResp.StatusCode != http.StatusOK {
		t.Fatalf("enable 2FA status=%d", enResp.StatusCode)
	}
	l1 := consoleReq(t, http.DefaultClient, env.consoleSrv.URL, http.MethodPost, "/api/v1/auth/login", "", `{"identifier":"totpuser","password":"password123","totp_code":"`+code+`"}`)
	_ = l1.Body.Close()
	if l1.StatusCode != http.StatusOK {
		t.Fatalf("first TOTP login expected 200, got %d", l1.StatusCode)
	}
	l2 := consoleReq(t, http.DefaultClient, env.consoleSrv.URL, http.MethodPost, "/api/v1/auth/login", "", `{"identifier":"totpuser","password":"password123","totp_code":"`+code+`"}`)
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
