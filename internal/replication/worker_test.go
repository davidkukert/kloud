package replication_test

import (
	"bytes"
	"context"
	"io"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/davidkukert/kloud/internal/config"
	"github.com/davidkukert/kloud/internal/crypto"
	"github.com/davidkukert/kloud/internal/db"
	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/replication"
	"github.com/davidkukert/kloud/internal/repo"
	"github.com/davidkukert/kloud/internal/s3api"
	"github.com/davidkukert/kloud/internal/service"
	"github.com/davidkukert/kloud/internal/storage"
	"github.com/google/uuid"
)

func TestReplicationLocalAndRemoteS3(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL não definida; pulando teste de replicação")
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
	_, _ = pool.Exec(ctx, `TRUNCATE TABLE replication_rules, share_links, audit_logs, multipart_parts, multipart_uploads, objects, buckets, sessions, access_keys, users CASCADE`)

	cipher, _ := crypto.NewCipher("repl-test-key-32-bytes-long-abc!")
	store, _ := storage.NewLocalStore(t.TempDir())
	cfg := &config.Config{
		Region:        "us-east-1",
		S3PublicURL:   "http://localhost:9000",
		MaxUploadSize: 10 * 1024 * 1024,
		RootUser:            "admin",
		RootEmail:           "admin@repl.local",
		RootPassword:        "password123",
		AllowPrivateTargets: true,
	}
	svc := service.NewStorageService(
		cfg, cipher, store,
		repo.NewUserRepo(pool),
		repo.NewBucketRepo(pool),
		repo.NewObjectRepo(pool),
		repo.NewMultipartRepo(pool),
	)
	svc.Replication = repo.NewReplicationRepo(pool)
	repWorker := replication.NewWorker(svc)
	svc.Replicator = repWorker

	if err := svc.Bootstrap(ctx); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	admin, _ := svc.Users.GetUserByUsernameOrEmail(ctx, "admin")
	ak, sk, err := svc.CreateAccessKey(ctx, admin.ID, "repl-s3")
	if err != nil {
		t.Fatalf("CreateAccessKey: %v", err)
	}

	remoteSrv := httptest.NewServer(s3api.NewServer(svc))
	defer remoteSrv.Close()

	srcBucket, err := svc.CreateBucket(ctx, "repl-src", admin.ID, "us-east-1", false)
	if err != nil {
		t.Fatalf("CreateBucket src: %v", err)
	}
	localDst, err := svc.CreateBucket(ctx, "repl-local-dst", admin.ID, "us-east-1", false)
	if err != nil {
		t.Fatalf("CreateBucket localDst: %v", err)
	}
	remoteDst, err := svc.CreateBucket(ctx, "repl-remote-dst", admin.ID, "us-east-1", false)
	if err != nil {
		t.Fatalf("CreateBucket remoteDst: %v", err)
	}

	// Put pre-existing object before rules to test SyncRuleNow.
	if _, _, err := svc.PutObject(ctx, srcBucket, "data/initial.txt", bytes.NewReader([]byte("initial-payload")), "text/plain", map[string]string{"env": "test"}); err != nil {
		t.Fatalf("PutObject initial: %v", err)
	}

	localRule := &model.ReplicationRule{
		ID:               uuid.New(),
		SourceBucketID:   srcBucket.ID,
		Name:             "local-mirror",
		Prefix:           "data/",
		DestType:         "local",
		DestBucket:       localDst.Name,
		ReplicateDeletes: true,
		IsActive:         true,
	}
	if err := svc.Replication.CreateRule(ctx, localRule); err != nil {
		t.Fatalf("CreateRule local: %v", err)
	}

	encSK, _ := cipher.Encrypt(sk)
	remoteRule := &model.ReplicationRule{
		ID:               uuid.New(),
		SourceBucketID:   srcBucket.ID,
		Name:             "remote-s3-mirror",
		Prefix:           "data/",
		DestType:         "s3",
		DestBucket:       remoteDst.Name,
		DestEndpoint:     remoteSrv.URL,
		DestRegion:       "us-east-1",
		DestAccessKey:    ak.AccessKeyID,
		DestSecretEnc:    encSK,
		ReplicateDeletes: true,
		IsActive:         true,
	}
	if err := svc.Replication.CreateRule(ctx, remoteRule); err != nil {
		t.Fatalf("CreateRule remote: %v", err)
	}

	// SyncRuleNow replicates initial.txt to both destinations.
	n1, err := repWorker.SyncRuleNow(ctx, localRule.ID)
	if err != nil || n1 != 1 {
		t.Fatalf("SyncRuleNow local: n=%d err=%v", n1, err)
	}
	n2, err := repWorker.SyncRuleNow(ctx, remoteRule.ID)
	if err != nil || n2 != 1 {
		t.Fatalf("SyncRuleNow remote: n=%d err=%v", n2, err)
	}

	for _, b := range []*model.Bucket{localDst, remoteDst} {
		obj, err := svc.Objects.GetLatestObject(ctx, b.ID, "data/initial.txt")
		if err != nil {
			t.Fatalf("expected replicated object in %s: %v", b.Name, err)
		}
		rc, _ := svc.OpenObject(obj)
		got, _ := io.ReadAll(rc)
		_ = rc.Close()
		if string(got) != "initial-payload" {
			t.Fatalf("unexpected content in %s: %q", b.Name, string(got))
		}
	}

	// Async NotifyPut & NotifyDelete.
	if _, _, err := svc.PutObject(ctx, srcBucket, "data/live.txt", bytes.NewReader([]byte("live-data")), "text/plain", nil); err != nil {
		t.Fatalf("PutObject live: %v", err)
	}
	waitUntil(t, 5*time.Second, func() bool {
		_, err1 := svc.Objects.GetLatestObject(ctx, localDst.ID, "data/live.txt")
		_, err2 := svc.Objects.GetLatestObject(ctx, remoteDst.ID, "data/live.txt")
		return err1 == nil && err2 == nil
	})

	if _, err := svc.DeleteObject(ctx, srcBucket, "data/live.txt", ""); err != nil {
		t.Fatalf("DeleteObject live: %v", err)
	}
	waitUntil(t, 5*time.Second, func() bool {
		_, err1 := svc.Objects.GetLatestObject(ctx, localDst.ID, "data/live.txt")
		_, err2 := svc.Objects.GetLatestObject(ctx, remoteDst.ID, "data/live.txt")
		return err1 != nil && err2 != nil
	})

	// Cross-org local destination must be blocked.
	otherUser := &model.User{
		ID:           uuid.New(),
		Username:     "other-repl",
		Email:        "other@repl.local",
		PasswordHash: "x",
		Role:         model.RoleUser,
		IsActive:     true,
	}
	if err := svc.Users.CreateUser(ctx, otherUser); err != nil {
		t.Fatalf("CreateUser other: %v", err)
	}
	otherDst, err := svc.CreateBucket(ctx, "other-org-dst", otherUser.ID, "us-east-1", false)
	if err != nil {
		t.Fatalf("CreateBucket otherDst: %v", err)
	}
	crossRule := &model.ReplicationRule{
		ID:             uuid.New(),
		SourceBucketID: srcBucket.ID,
		Name:           "cross-org",
		DestType:       "local",
		DestBucket:     otherDst.Name,
		IsActive:       true,
	}
	if err := svc.Replication.CreateRule(ctx, crossRule); err != nil {
		t.Fatalf("CreateRule cross: %v", err)
	}
	if _, err := repWorker.SyncRuleNow(ctx, crossRule.ID); err == nil {
		t.Fatal("expected cross-org local replication to be rejected")
	}

	// Remote S3 replication to loopback must be blocked when AllowPrivateTargets is false.
	strictCfg := *cfg
	strictCfg.AllowPrivateTargets = false
	strictSvc := service.NewStorageService(
		&strictCfg, cipher, store,
		svc.Users, svc.Buckets, svc.Objects, svc.Multipart,
	)
	strictSvc.Replication = svc.Replication
	strictWorker := replication.NewWorker(strictSvc)
	if _, err := strictWorker.SyncRuleNow(ctx, remoteRule.ID); err == nil {
		t.Fatal("expected SSRF private endpoint replication to be rejected when AllowPrivateTargets=false")
	}
}

func waitUntil(t *testing.T, timeout time.Duration, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("condition not met within %s", timeout)
}
