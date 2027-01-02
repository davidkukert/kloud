package backup_test

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/davidkukert/kloud/internal/backup"
	"github.com/davidkukert/kloud/internal/billing"
	"github.com/davidkukert/kloud/internal/config"
	"github.com/davidkukert/kloud/internal/crypto"
	"github.com/davidkukert/kloud/internal/db"
	"github.com/davidkukert/kloud/internal/lifecycle"
	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/repo"
	"github.com/davidkukert/kloud/internal/service"
	"github.com/davidkukert/kloud/internal/storage"
)

func TestBackupVerifyAndRestoreEndToEnd(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL não definida; pulando teste de backup/restore")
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

	truncateAll := func() {
		t.Helper()
		_, err := pool.Exec(ctx, `TRUNCATE TABLE webhook_deliveries, bucket_migrations, payment_transactions, organization_invites, organization_members, organizations, auth_tokens, bucket_domains, billing_credit_ledger, billing_invoices, billing_webhooks, usage_daily, billing_accounts, billing_plans, replication_rules, share_links, audit_logs, multipart_parts, multipart_uploads, objects, buckets, sessions, access_keys, users RESTART IDENTITY CASCADE`)
		if err != nil {
			t.Fatalf("truncate: %v", err)
		}
	}
	truncateAll()

	cipher, err := crypto.NewCipher("backup-test-master-key-32-bytes!")
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	wrongCipher, err := crypto.NewCipher("wrong-backup-master-key-32-bytes")
	if err != nil {
		t.Fatalf("NewCipher wrong: %v", err)
	}

	cfg := &config.Config{
		Region:             "us-east-1",
		S3PublicURL:        "http://localhost:9000",
		ConsolePublicURL:   "http://localhost:9001",
		MaxUploadSize:      50 * 1024 * 1024,
		AuditRetentionDays: 30,
		RootUser:           "admin",
		RootEmail:          "admin@kloud.local",
		RootPassword:       "kloudadmin123",
		BillingCurrency:    "BRL",
		BillingDueDays:     10,
	}

	newSvc := func(dataDir string) (*service.StorageService, *billing.Service) {
		t.Helper()
		store, err := storage.NewLocalStore(dataDir)
		if err != nil {
			t.Fatalf("NewLocalStore: %v", err)
		}
		userRepo := repo.NewUserRepo(pool)
		bucketRepo := repo.NewBucketRepo(pool)
		auditRepo := repo.NewAuditRepo(pool)
		billingRepo := repo.NewBillingRepo(pool)
		svc := service.NewStorageService(
			cfg, cipher, store,
			userRepo, bucketRepo, repo.NewObjectRepo(pool), repo.NewMultipartRepo(pool),
		)
		svc.Orgs = repo.NewOrgRepo(pool)
		svc.Audit = auditRepo
		svc.Shares = repo.NewShareRepo(pool)
		svc.Replication = repo.NewReplicationRepo(pool)
		svc.Domains = repo.NewDomainRepo(pool)
		svc.Migrations = repo.NewMigrationRepo(pool)
		billingSvc := billing.NewService(cfg, billingRepo, userRepo, auditRepo, cipher)
		svc.Billing = billingSvc
		return svc, billingSvc
	}

	srcDir := t.TempDir()
	srcSvc, srcBilling := newSvc(srcDir)
	defer srcBilling.Close()

	if err := srcBilling.Seed(ctx); err != nil {
		t.Fatalf("billing Seed: %v", err)
	}
	if err := srcSvc.Bootstrap(ctx); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}

	admin, err := srcSvc.Users.GetUserByUsernameOrEmail(ctx, "admin")
	if err != nil {
		t.Fatalf("load admin: %v", err)
	}

	// Create access key (encrypted secret at rest).
	ak, rawSK, err := srcSvc.CreateScopedAccessKey(ctx, admin.ID, "backup-cli-key", []string{"bkt-enc"}, "secret/", model.KeyPermReadWrite, nil)
	if err != nil {
		t.Fatalf("CreateScopedAccessKey: %v", err)
	}

	// Create plain bucket and encrypted+compressed+versioned bucket.
	bktPlain, err := srcSvc.CreateBucketInOrg(ctx, "bkt-plain", admin.ID, admin.ID, "us-east-1", false, false, "", 0)
	if err != nil {
		t.Fatalf("create bkt-plain: %v", err)
	}
	bktEnc, err := srcSvc.CreateBucketInOrg(ctx, "bkt-enc", admin.ID, admin.ID, "us-east-1", false, false, model.CompressionZstd, 0)
	if err != nil {
		t.Fatalf("create bkt-enc: %v", err)
	}
	if err := srcSvc.Buckets.UpdateBucketVersioning(ctx, bktEnc.ID, model.VersioningEnabled); err != nil {
		t.Fatalf("enable versioning: %v", err)
	}
	if err := srcSvc.Buckets.UpdateBucketEncryption(ctx, bktEnc.ID, model.SSEAES256); err != nil {
		t.Fatalf("enable encryption: %v", err)
	}
	bktEnc, _ = srcSvc.Buckets.GetBucketByName(ctx, "bkt-enc")

	// Upload plain object + tags + metadata.
	plainPayload := "hello plain backup world!"
	if _, _, err := srcSvc.PutObjectWithOptions(
		ctx, bktPlain, "docs/readme.txt", strings.NewReader(plainPayload), "text/plain",
		map[string]string{"author": "kloud"},
		map[string]string{"env": "prod", "tier": "gold"},
		"",
	); err != nil {
		t.Fatalf("PutObject plain: %v", err)
	}

	// Upload 2 versions of an encrypted+zstd object.
	v1Payload := strings.Repeat("version-one-secret-data-", 64)
	v1, _, err := srcSvc.PutObjectWithOptions(
		ctx, bktEnc, "secret/report.txt", strings.NewReader(v1Payload), "text/plain",
		nil, map[string]string{"classified": "yes"}, "",
	)
	if err != nil {
		t.Fatalf("PutObject v1: %v", err)
	}
	v2Payload := strings.Repeat("version-two-secret-data-", 64)
	v2, _, err := srcSvc.PutObjectWithOptions(
		ctx, bktEnc, "secret/report.txt", strings.NewReader(v2Payload), "text/plain",
		nil, map[string]string{"classified": "yes", "rev": "2"}, "",
	)
	if err != nil {
		t.Fatalf("PutObject v2: %v", err)
	}

	// Insert an audit log row so audit_logs_id_seq > 1.
	srcSvc.RecordAudit(ctx, &model.AuditLog{
		ActorUserID:   &admin.ID,
		ActorUsername: admin.Username,
		Source:        model.AuditSourceConsole,
		Action:        "BackupTestSeed",
		BucketName:    "bkt-enc",
		StatusCode:    200,
	})

	// 1. Create full backup archive.
	archivePath := filepath.Join(t.TempDir(), "kloud-full.tar.zst")
	bRep, err := backup.Create(ctx, pool, srcSvc.Store, backup.BackupOptions{
		OutputPath:               archivePath,
		Region:                   cfg.Region,
		EncryptionKeyFingerprint: cipher.Fingerprint(),
	})
	if err != nil {
		t.Fatalf("backup.Create: %v", err)
	}
	if bRep.TablesBacked == 0 || bRep.BlobsBacked != 3 || len(bRep.MissingBlobs) != 0 {
		t.Fatalf("unexpected backup report: %+v", bRep)
	}

	// 2. Verify with matching key succeeds.
	vRep, err := backup.Verify(archivePath, cipher.Fingerprint())
	if err != nil {
		t.Fatalf("backup.Verify: %v", err)
	}
	if !vRep.Valid || !vRep.KeyMatches || vRep.TablesVerified != bRep.TablesBacked || vRep.BlobsVerified != 3 {
		t.Fatalf("expected valid verify report, got %+v", vRep)
	}

	// 3. Verify with mismatched key fails loudly.
	vWrong, err := backup.Verify(archivePath, wrongCipher.Fingerprint())
	if err != nil {
		t.Fatalf("backup.Verify wrong key: %v", err)
	}
	if vWrong.Valid || vWrong.KeyMatches {
		t.Fatalf("expected key mismatch failure, got %+v", vWrong)
	}

	// 4. Metadata-only backup (--skip-blobs) verifies cleanly with 0 blobs.
	metaArchive := filepath.Join(t.TempDir(), "kloud-meta.tar.zst")
	metaRep, err := backup.Create(ctx, pool, nil, backup.BackupOptions{
		OutputPath:               metaArchive,
		Region:                   cfg.Region,
		EncryptionKeyFingerprint: cipher.Fingerprint(),
		SkipBlobs:                true,
	})
	if err != nil || metaRep.BlobsBacked != 0 || metaRep.Manifest.IncludesBlobs {
		t.Fatalf("unexpected metadata-only backup: rep=%+v err=%v", metaRep, err)
	}
	metaVerify, err := backup.Verify(metaArchive, cipher.Fingerprint())
	if err != nil || !metaVerify.Valid {
		t.Fatalf("expected valid metadata-only verify, got rep=%+v err=%v", metaVerify, err)
	}

	// 5. Simulate disaster: wipe DB and start with a brand-new empty data dir.
	truncateAll()
	dstDir := t.TempDir()
	dstSvc, dstBilling := newSvc(dstDir)
	defer dstBilling.Close()

	// Restore with wrong key must be rejected before modifying anything.
	if _, err := backup.Restore(ctx, pool, dstSvc.Store, backup.RestoreOptions{
		InputPath:                archivePath,
		EncryptionKeyFingerprint: wrongCipher.Fingerprint(),
	}); err == nil {
		t.Fatal("expected restore with wrong encryption key to fail")
	}

	// 6. Execute full restore with matching key.
	rRep, err := backup.Restore(ctx, pool, dstSvc.Store, backup.RestoreOptions{
		InputPath:                archivePath,
		EncryptionKeyFingerprint: cipher.Fingerprint(),
	})
	if err != nil {
		t.Fatalf("backup.Restore: %v", err)
	}
	if rRep.TablesRestored != bRep.TablesBacked || rRep.BlobsRestored != 3 {
		t.Fatalf("unexpected restore report: %+v", rRep)
	}

	// 7. Verify restored objects, versions, tags, metadata, decryption, and decompression.
	restoredPlainBkt, err := dstSvc.Buckets.GetBucketByName(ctx, "bkt-plain")
	if err != nil {
		t.Fatalf("restored bkt-plain missing: %v", err)
	}
	gotObj, err := dstSvc.Objects.GetLatestObject(ctx, restoredPlainBkt.ID, "docs/readme.txt")
	if err != nil {
		t.Fatalf("GetLatestObject restored plain: %v", err)
	}
	gotReader, err := dstSvc.OpenObject(gotObj)
	if err != nil {
		t.Fatalf("OpenObject restored plain: %v", err)
	}
	gotBytes, _ := io.ReadAll(gotReader)
	_ = gotReader.Close()
	if string(gotBytes) != plainPayload || gotObj.Tags["env"] != "prod" || gotObj.UserMetadata["author"] != "kloud" {
		t.Fatalf("plain object mismatch after restore: body=%q tags=%v meta=%v", string(gotBytes), gotObj.Tags, gotObj.UserMetadata)
	}

	restoredEncBkt, err := dstSvc.Buckets.GetBucketByName(ctx, "bkt-enc")
	if err != nil {
		t.Fatalf("restored bkt-enc missing: %v", err)
	}
	for label, tc := range map[string]struct {
		verID string
		want  string
	}{
		"v1": {verID: v1.VersionID, want: v1Payload},
		"v2": {verID: v2.VersionID, want: v2Payload},
	} {
		objVer, err := dstSvc.Objects.GetObjectByVersion(ctx, restoredEncBkt.ID, "secret/report.txt", tc.verID)
		if err != nil {
			t.Fatalf("GetObjectByVersion restored %s: %v", label, err)
		}
		r, err := dstSvc.OpenObject(objVer)
		if err != nil {
			t.Fatalf("OpenObject restored %s: %v", label, err)
		}
		b, _ := io.ReadAll(r)
		_ = r.Close()
		if string(b) != tc.want {
			t.Fatalf("restored %s plaintext mismatch", label)
		}
	}

	// 8. Verify post-restore SHA-256 scrub passes with 0 corrupted and 0 missing.
	lcWorker := lifecycle.NewWorker(dstSvc)
	scrubRep, err := lcWorker.RunScrubOnce(ctx)
	if err != nil {
		t.Fatalf("post-restore scrub error: %v", err)
	}
	if scrubRep.Verified < 3 || scrubRep.Corrupted != 0 || scrubRep.Missing != 0 {
		t.Fatalf("unexpected post-restore scrub report: %+v", scrubRep)
	}

	// 9. Verify encrypted access key secret still decrypts identically.
	restoredAK, _, err := dstSvc.Users.GetAccessKeyByKeyID(ctx, ak.AccessKeyID)
	if err != nil {
		t.Fatalf("GetAccessKeyByKeyID after restore: %v", err)
	}
	decSK, err := cipher.Decrypt(restoredAK.SecretKeyEnc)
	if err != nil || decSK != rawSK {
		t.Fatalf("access key decrypt mismatch after restore: err=%v", err)
	}

	// 10. Verify BIGSERIAL sequence (audit_logs_id_seq) was synchronized without PK conflicts.
	if err := dstSvc.Audit.InsertAuditLog(ctx, &model.AuditLog{
		ActorUserID:   &admin.ID,
		ActorUsername: admin.Username,
		Source:        model.AuditSourceConsole,
		Action:        "PostRestoreAudit",
		BucketName:    "bkt-enc",
		StatusCode:    200,
		CreatedAt:     time.Now().UTC(),
	}); err != nil {
		t.Fatalf("InsertAuditLog after restore failed (sequence out of sync?): %v", err)
	}

	// 11. Verify corrupted archive is detected by Verify and rejected by Restore.
	corruptPath := filepath.Join(t.TempDir(), "corrupt.tar.zst")
	rawArchive, err := os.ReadFile(archivePath)
	if err != nil {
		t.Fatalf("ReadFile archive: %v", err)
	}
	corrupted := bytes.Clone(rawArchive)
	corrupted[len(corrupted)/2] ^= 0xFF
	if err := os.WriteFile(corruptPath, corrupted, 0o640); err != nil {
		t.Fatalf("WriteFile corrupt: %v", err)
	}
	vCorrupt, _ := backup.Verify(corruptPath, cipher.Fingerprint())
	if vCorrupt != nil && vCorrupt.Valid {
		t.Fatal("expected corrupted archive to fail verification")
	}
	if _, err := backup.Restore(ctx, pool, dstSvc.Store, backup.RestoreOptions{
		InputPath:                corruptPath,
		EncryptionKeyFingerprint: cipher.Fingerprint(),
	}); err == nil {
		t.Fatal("expected restore of corrupted archive to fail")
	}
}
