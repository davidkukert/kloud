package lifecycle_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/davidkukert/kloud/internal/config"
	"github.com/davidkukert/kloud/internal/crypto"
	"github.com/davidkukert/kloud/internal/db"
	"github.com/davidkukert/kloud/internal/lifecycle"
	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/repo"
	"github.com/davidkukert/kloud/internal/service"
	"github.com/davidkukert/kloud/internal/storage"
)

func TestLifecycleExpirationAndGarbageCollector(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL não definida; pulando teste de lifecycle")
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

	cipher, _ := crypto.NewCipher("lifecycle-test-key-32-bytes-long")
	store, _ := storage.NewLocalStore(t.TempDir())
	cfg := &config.Config{
		Region:             "us-east-1",
		AuditRetentionDays: 30,
		GCGracePeriod:      0,
		MaxUploadSize:      50 * 1024 * 1024,
		RootUser:           "admin",
		RootEmail:          "admin@lc.local",
		RootPassword:       "secret123",
	}
	svc := service.NewStorageService(
		cfg, cipher, store,
		repo.NewUserRepo(pool),
		repo.NewBucketRepo(pool),
		repo.NewObjectRepo(pool),
		repo.NewMultipartRepo(pool),
	)
	svc.Audit = repo.NewAuditRepo(pool)
	if err := svc.Bootstrap(ctx); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	admin, _ := svc.Users.GetUserByUsernameOrEmail(ctx, "admin")

	bucket, err := svc.CreateBucket(ctx, "lc-bucket", admin.ID, "us-east-1", false)
	if err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	_ = svc.Buckets.UpdateBucketVersioning(ctx, bucket.ID, model.VersioningEnabled)
	bucket, _ = svc.Buckets.GetBucketByName(ctx, "lc-bucket")

	// Create two versions of logs/app.log and age both.
	v1, _, _ := svc.PutObject(ctx, bucket, "logs/app.log", bytes.NewReader([]byte("old-v1")), "text/plain", nil)
	v2, _, _ := svc.PutObject(ctx, bucket, "logs/app.log", bytes.NewReader([]byte("old-v2")), "text/plain", nil)
	// Keep a fresh file outside expiration window.
	_, _, _ = svc.PutObject(ctx, bucket, "logs/keep.log", bytes.NewReader([]byte("fresh")), "text/plain", nil)
	// Create stale multipart upload.
	up, _ := svc.InitMultipart(ctx, bucket, "tmp/stale.bin", admin.ID, "application/octet-stream", nil)
	_, _ = svc.UploadPart(ctx, bucket, "tmp/stale.bin", up.UploadID, 1, bytes.NewReader([]byte("part1")))

	past := time.Now().UTC().Add(-10 * 24 * time.Hour)
	_, _ = pool.Exec(ctx, `UPDATE objects SET created_at = $1 WHERE id IN ($2, $3)`, past, v1.ID, v2.ID)
	_, _ = pool.Exec(ctx, `UPDATE multipart_uploads SET created_at = $1 WHERE upload_id = $2`, past, up.UploadID)

	rules := []model.LifecycleRule{
		{
			ID:                           "expire-logs",
			Prefix:                       "logs/",
			Status:                       "Enabled",
			ExpirationDays:               7,
			NoncurrentExpirationDays:     7,
			ExpiredObjectDeleteMarker:    true,
			AbortIncompleteMultipartDays: 0,
		},
		{
			ID:                           "abort-mp",
			Prefix:                       "tmp/",
			Status:                       "Enabled",
			AbortIncompleteMultipartDays: 3,
		},
	}
	rawRules, _ := json.Marshal(rules)
	_ = svc.Buckets.UpdateBucketLifecycle(ctx, bucket.ID, rawRules)

	worker := lifecycle.NewWorker(svc)
	lcRep, err := worker.RunLifecycleOnce(ctx, time.Now().UTC())
	if err != nil {
		t.Fatalf("RunLifecycleOnce: %v", err)
	}
	if lcRep.ExpiredNoncurrent != 1 || lcRep.ExpiredObjects != 1 || lcRep.AbortedMultipartUploads != 1 {
		t.Fatalf("unexpected lifecycle report: %+v", lcRep)
	}

	// Verify fresh object remains intact.
	if _, err := svc.Objects.GetLatestObject(ctx, bucket.ID, "logs/keep.log"); err != nil {
		t.Fatalf("expected logs/keep.log to survive, got %v", err)
	}

	// Drop an orphan blob directly into disk and confirm GC reclaims it.
	orphan, err := store.Put(bytes.NewReader([]byte("orphan-blob-data")))
	if err != nil {
		t.Fatalf("Put orphan: %v", err)
	}
	gcRep, err := worker.RunGCOnce(ctx, 0)
	if err != nil {
		t.Fatalf("RunGCOnce: %v", err)
	}
	if gcRep.OrphanBlobsRemoved < 1 || gcRep.ReclaimedBytes < orphan.Size {
		t.Fatalf("expected GC to reclaim orphan blob, got %+v", gcRep)
	}
	if _, err := store.Open(orphan.StorageKey); !os.IsNotExist(err) {
		t.Fatalf("expected orphan blob deleted from disk, got %v", err)
	}
}
