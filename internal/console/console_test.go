package console_test

import (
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
	_, _ = pool.Exec(ctx, `TRUNCATE TABLE multipart_parts, multipart_uploads, objects, buckets, sessions, access_keys, users CASCADE`)

	cipher, _ := crypto.NewCipher("console-test-key-32-bytes-long!!")
	store, _ := storage.NewLocalStore(t.TempDir())
	cfg := &config.Config{
		Region:             "us-east-1",
		S3PublicURL:        "http://localhost:9000",
		CORSAllowedOrigins: "*",
		MaxUploadSize:      50 * 1024 * 1024,
		RootUser:           "admin",
		RootEmail:          "admin@kloud.local",
		RootPassword:       "kloudadmin123",
	}
	svc := service.NewStorageService(
		cfg, cipher, store,
		repo.NewUserRepo(pool),
		repo.NewBucketRepo(pool),
		repo.NewObjectRepo(pool),
		repo.NewMultipartRepo(pool),
	)
	if err := svc.Bootstrap(ctx); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}

	s3Srv := httptest.NewServer(s3api.NewServer(svc))
	defer s3Srv.Close()
	cfg.S3PublicURL = s3Srv.URL

	consoleSrv := httptest.NewServer(console.NewServer(svc, pool))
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

	// Create bucket.
	bResp, err := client.Post(consoleSrv.URL+"/api/v1/buckets", "application/json", strings.NewReader(`{"name":"web-files","is_public":false,"versioning_status":"Enabled"}`))
	if err != nil || bResp.StatusCode != http.StatusCreated {
		t.Fatalf("create bucket failed: status=%v err=%v", bResp, err)
	}
	_ = bResp.Body.Close()

	// Upload object via multipart form.
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("key", "hello.txt")
	fw, _ := mw.CreateFormFile("file", "hello.txt")
	_, _ = fw.Write([]byte("console upload ok"))
	_ = mw.Close()

	upResp, err := client.Post(consoleSrv.URL+"/api/v1/buckets/web-files/objects/upload", mw.FormDataContentType(), &buf)
	if err != nil || upResp.StatusCode != http.StatusCreated {
		t.Fatalf("upload failed: status=%v err=%v", upResp, err)
	}
	_ = upResp.Body.Close()

	// Generate presigned GET URL and fetch it directly against S3 server.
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

	// Admin creates regular user and verifies SPA index serves cleanly.
	uResp, err := client.Post(consoleSrv.URL+"/api/v1/users", "application/json", strings.NewReader(`{"username":"maria","email":"maria@kloud.local","password":"password123","role":"user"}`))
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
