package console_test

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/davidkukert/kloud/internal/config"
	"github.com/davidkukert/kloud/internal/console"
	"github.com/davidkukert/kloud/internal/crypto"
	"github.com/davidkukert/kloud/internal/db"
	"github.com/davidkukert/kloud/internal/lifecycle"
	"github.com/davidkukert/kloud/internal/metrics"
	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/repo"
	"github.com/davidkukert/kloud/internal/s3api"
	"github.com/davidkukert/kloud/internal/service"
	"github.com/davidkukert/kloud/internal/storage"
)

func TestConsoleAPIWorkflow(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL não definida; pulando teste do console")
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
	_, _ = pool.Exec(ctx, `TRUNCATE TABLE audit_logs, multipart_parts, multipart_uploads, objects, buckets, sessions, access_keys, users CASCADE`)

	cipher, _ := crypto.NewCipher("console-test-key-32-bytes-long!!")
	store, _ := storage.NewLocalStore(t.TempDir())
	cfg := &config.Config{
		Region:             "us-east-1",
		S3PublicURL:        "http://localhost:9000",
		CORSAllowedOrigins: "*",
		MaxUploadSize:      50 * 1024 * 1024,
		MetricsEnabled:     true,
		AuditRetentionDays: 30,
		RootUser:           "admin",
		RootEmail:          "admin@kloud.local",
		RootPassword:       "kloudadmin123",
	}
	bucketRepo := repo.NewBucketRepo(pool)
	svc := service.NewStorageService(
		cfg, cipher, store,
		repo.NewUserRepo(pool),
		bucketRepo,
		repo.NewObjectRepo(pool),
		repo.NewMultipartRepo(pool),
	)
	svc.Audit = repo.NewAuditRepo(pool)
	svc.Metrics = metrics.NewRegistry(func(mctx context.Context) (*model.Stats, *model.DiskStats, error) {
		st, _ := bucketRepo.GetStats(mctx, nil)
		dk, _ := store.DiskUsage()
		return st, dk, nil
	})
	if err := svc.Bootstrap(ctx); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}

	s3Srv := httptest.NewServer(s3api.NewServer(svc))
	defer s3Srv.Close()
	cfg.S3PublicURL = s3Srv.URL

	lcWorker := lifecycle.NewWorker(svc)
	consoleSrv := httptest.NewServer(console.NewServer(svc, pool, lcWorker))
	defer consoleSrv.Close()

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
