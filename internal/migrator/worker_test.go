package migrator_test

import (
	"bytes"
	"context"
	"io"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/davidkukert/kloud/internal/config"
	"github.com/davidkukert/kloud/internal/crypto"
	"github.com/davidkukert/kloud/internal/db"
	"github.com/davidkukert/kloud/internal/events"
	"github.com/davidkukert/kloud/internal/migrator"
	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/repo"
	"github.com/davidkukert/kloud/internal/s3api"
	"github.com/davidkukert/kloud/internal/service"
	"github.com/davidkukert/kloud/internal/storage"
	"github.com/google/uuid"
)

func TestNormalizePreset(t *testing.T) {
	p, ep, reg, ps := migrator.NormalizePreset("r2", "https://acct.r2.cloudflarestorage.com/", "", false)
	if p != "r2" || ep != "https://acct.r2.cloudflarestorage.com" || reg != "auto" || !ps {
		t.Fatalf("unexpected r2 norm: %s %s %s %v", p, ep, reg, ps)
	}
	p, ep, reg, ps = migrator.NormalizePreset("s3", "", "", true)
	if p != "s3" || ep != "" || reg != "us-east-1" || ps {
		t.Fatalf("unexpected s3 norm: %s %s %s %v", p, ep, reg, ps)
	}
	p, _, reg, ps = migrator.NormalizePreset("minio", "http://127.0.0.1:9000", "", false)
	if p != "minio" || reg != "us-east-1" || !ps {
		t.Fatalf("unexpected minio norm: %s %s %v", p, reg, ps)
	}
}

func TestWorker_TestConnectionDryRunCopyAndCancel(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL não definida; pulando teste do migrador")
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
	if _, err := pool.Exec(ctx, `TRUNCATE TABLE webhook_deliveries, bucket_migrations, payment_transactions, organization_invites, organization_members, organizations, auth_tokens, bucket_domains, billing_credit_ledger, billing_invoices, billing_webhooks, usage_daily, billing_accounts, billing_plans, replication_rules, share_links, audit_logs, multipart_parts, multipart_uploads, objects, buckets, sessions, access_keys, users CASCADE`); err != nil {
		t.Fatalf("truncate: %v", err)
	}

	cipher, err := crypto.NewCipher("migrator-test-key-32-bytes-long!")
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	store, err := storage.NewLocalStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalStore: %v", err)
	}
	cfg := &config.Config{
		Region:             "us-east-1",
		S3PublicURL:        "http://localhost:9000",
		CORSAllowedOrigins: "*",
		MaxUploadSize:      50 * 1024 * 1024,
		RootUser:            "admin",
		RootEmail:           "admin@kloud.local",
		RootPassword:        "kloudadmin123",
		AllowPrivateTargets: true,
	}
	migRepo := repo.NewMigrationRepo(pool)
	svc := service.NewStorageService(cfg, cipher, store, repo.NewUserRepo(pool), repo.NewBucketRepo(pool), repo.NewObjectRepo(pool), repo.NewMultipartRepo(pool))
	svc.Orgs = repo.NewOrgRepo(pool)
	svc.Audit = repo.NewAuditRepo(pool)
	svc.Migrations = migRepo
	svc.Events = events.NewDispatcher(32, 1)
	defer svc.Events.Close()
	if err := svc.Bootstrap(ctx); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	admin, err := svc.Users.GetUserByUsernameOrEmail(ctx, "admin")
	if err != nil {
		t.Fatalf("get admin: %v", err)
	}
	key, secret, err := svc.CreateAccessKey(ctx, admin.ID, "mig-src-key")
	if err != nil {
		t.Fatalf("CreateAccessKey: %v", err)
	}
	srcBucket, err := svc.CreateBucketInOrg(ctx, "mig-source", admin.ID, admin.ID, "us-east-1", false, false, "", 0)
	if err != nil {
		t.Fatalf("CreateBucket source: %v", err)
	}
	dstBucket, err := svc.CreateBucketInOrg(ctx, "mig-dest", admin.ID, admin.ID, "us-east-1", false, false, "", 0)
	if err != nil {
		t.Fatalf("CreateBucket dest: %v", err)
	}

	s3Srv := httptest.NewServer(s3api.NewServer(svc))
	defer s3Srv.Close()

	// Seed source bucket via real S3 client.
	awsCfg, err := awsconfig.LoadDefaultConfig(ctx,
		awsconfig.WithRegion("us-east-1"),
		awsconfig.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(key.AccessKeyID, secret, "")),
	)
	if err != nil {
		t.Fatalf("aws config: %v", err)
	}
	s3c := s3.NewFromConfig(awsCfg, func(o *s3.Options) {
		o.BaseEndpoint = aws.String(s3Srv.URL)
		o.UsePathStyle = true
	})
	if _, err := s3c.PutObject(ctx, &s3.PutObjectInput{
		Bucket:      aws.String(srcBucket.Name),
		Key:         aws.String("docs/hello.txt"),
		Body:        bytes.NewReader([]byte("ola migrador")),
		ContentType: aws.String("text/plain"),
		Metadata:    map[string]string{"author": "kloud"},
		Tagging:     aws.String("env=prod&team=core"),
	}); err != nil {
		t.Fatalf("PutObject seed: %v", err)
	}

	worker := migrator.NewWorker(svc, migRepo)
	defer worker.Close()

	// TestConnection
	res, err := worker.TestConnection(ctx, migrator.TestInput{
		ProviderPreset: "minio",
		Endpoint:       s3Srv.URL,
		Bucket:         srcBucket.Name,
		Prefix:         "docs/",
		AccessKey:      key.AccessKeyID,
		SecretKey:      secret,
		UsePathStyle:   true,
	})
	if err != nil || !res.OK || res.SampleCount != 1 || res.SampleKeys[0] != "docs/hello.txt" {
		t.Fatalf("unexpected TestConnection: res=%+v err=%v", res, err)
	}

	encSecret, err := cipher.Encrypt(secret)
	if err != nil {
		t.Fatalf("encrypt secret: %v", err)
	}
	uid := admin.ID
	waitJob := func(id uuid.UUID) *model.BucketMigration {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			j, err := migRepo.GetJob(ctx, id)
			if err != nil {
				t.Fatalf("GetJob: %v", err)
			}
			if j.Status == "completed" || j.Status == "failed" || j.Status == "canceled" {
				return j
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("timeout waiting for migration job %s", id)
		return nil
	}

	// DryRun must not copy into destBucket.
	dryJob := &model.BucketMigration{
		ID: uuid.New(), OrgID: admin.ID, DestBucketID: dstBucket.ID, DestBucketName: dstBucket.Name,
		CreatedBy: &uid, ProviderPreset: "minio", SourceEndpoint: s3Srv.URL, SourceRegion: "us-east-1",
		SourceBucket: srcBucket.Name, SourcePrefix: "docs/", DestPrefix: "imported/",
		SourceAccessKey: key.AccessKeyID, SourceSecretEnc: encSecret, UsePathStyle: true,
		PreserveMetadata: true, PreserveTags: true, DryRun: true, Status: "pending",
	}
	if err := migRepo.CreateJob(ctx, dryJob); err != nil {
		t.Fatalf("CreateJob dry: %v", err)
	}
	worker.StartJob(dryJob.ID)
	doneDry := waitJob(dryJob.ID)
	if doneDry.Status != "completed" || doneDry.CopiedObjects != 1 {
		t.Fatalf("unexpected dry job: %+v", doneDry)
	}
	if _, err := svc.Objects.GetLatestObject(ctx, dstBucket.ID, "imported/hello.txt"); err == nil {
		t.Fatalf("dry run should not have created object in dest bucket")
	}

	// Real copy preserving metadata & tags.
	copyJob := &model.BucketMigration{
		ID: uuid.New(), OrgID: admin.ID, DestBucketID: dstBucket.ID, DestBucketName: dstBucket.Name,
		CreatedBy: &uid, ProviderPreset: "minio", SourceEndpoint: s3Srv.URL, SourceRegion: "us-east-1",
		SourceBucket: srcBucket.Name, SourcePrefix: "docs/", DestPrefix: "imported/",
		SourceAccessKey: key.AccessKeyID, SourceSecretEnc: encSecret, UsePathStyle: true,
		PreserveMetadata: true, PreserveTags: true, DryRun: false, Status: "pending",
	}
	if err := migRepo.CreateJob(ctx, copyJob); err != nil {
		t.Fatalf("CreateJob copy: %v", err)
	}
	worker.StartJob(copyJob.ID)
	doneCopy := waitJob(copyJob.ID)
	if doneCopy.Status != "completed" || doneCopy.CopiedObjects != 1 || doneCopy.FailedObjects != 0 {
		t.Fatalf("unexpected copy job: %+v", doneCopy)
	}
	obj, err := svc.Objects.GetLatestObject(ctx, dstBucket.ID, "imported/hello.txt")
	if err != nil {
		t.Fatalf("GetLatestObject dest: %v", err)
	}
	rc, err := svc.OpenObject(obj)
	if err != nil {
		t.Fatalf("OpenObject: %v", err)
	}
	gotBody, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(gotBody) != "ola migrador" {
		t.Fatalf("unexpected body: %q", string(gotBody))
	}
	if obj.UserMetadata["author"] != "kloud" {
		t.Fatalf("expected preserved metadata author=kloud, got %+v", obj.UserMetadata)
	}
	if obj.Tags["env"] != "prod" || obj.Tags["team"] != "core" {
		t.Fatalf("expected preserved tags, got %+v", obj.Tags)
	}

	// Second run without overwrite skips existing object.
	skipJob := &model.BucketMigration{
		ID: uuid.New(), OrgID: admin.ID, DestBucketID: dstBucket.ID, DestBucketName: dstBucket.Name,
		CreatedBy: &uid, ProviderPreset: "minio", SourceEndpoint: s3Srv.URL, SourceRegion: "us-east-1",
		SourceBucket: srcBucket.Name, SourcePrefix: "docs/", DestPrefix: "imported/",
		SourceAccessKey: key.AccessKeyID, SourceSecretEnc: encSecret, UsePathStyle: true,
		OverwriteExisting: false, PreserveMetadata: true, Status: "pending",
	}
	if err := migRepo.CreateJob(ctx, skipJob); err != nil {
		t.Fatalf("CreateJob skip: %v", err)
	}
	worker.StartJob(skipJob.ID)
	doneSkip := waitJob(skipJob.ID)
	if doneSkip.Status != "completed" || doneSkip.SkippedObjects != 1 || doneSkip.CopiedObjects != 0 {
		t.Fatalf("unexpected skip job: %+v", doneSkip)
	}

	// SourcePrefix without trailing slash must strip leading '/' from destKey.
	noSlashJob := &model.BucketMigration{
		ID: uuid.New(), OrgID: admin.ID, DestBucketID: dstBucket.ID, DestBucketName: dstBucket.Name,
		CreatedBy: &uid, ProviderPreset: "minio", SourceEndpoint: s3Srv.URL, SourceRegion: "us-east-1",
		SourceBucket: srcBucket.Name, SourcePrefix: "docs", DestPrefix: "",
		SourceAccessKey: key.AccessKeyID, SourceSecretEnc: encSecret, UsePathStyle: true,
		OverwriteExisting: true, Status: "pending",
	}
	if err := migRepo.CreateJob(ctx, noSlashJob); err != nil {
		t.Fatalf("CreateJob noSlash: %v", err)
	}
	worker.StartJob(noSlashJob.ID)
	doneNoSlash := waitJob(noSlashJob.ID)
	if doneNoSlash.Status != "completed" || doneNoSlash.CopiedObjects != 1 {
		t.Fatalf("unexpected noSlash job: %+v", doneNoSlash)
	}
	if _, err := svc.Objects.GetLatestObject(ctx, dstBucket.ID, "hello.txt"); err != nil {
		t.Fatalf("expected object saved as hello.txt without leading slash, got: %v", err)
	}

	// Rapid cancel cycles must always reach a terminal status with finished_at set (never stuck in pending/running).
	for i := 0; i < 5; i++ {
		cancelJob := &model.BucketMigration{
			ID: uuid.New(), OrgID: admin.ID, DestBucketID: dstBucket.ID, DestBucketName: dstBucket.Name,
			CreatedBy: &uid, ProviderPreset: "minio", SourceEndpoint: s3Srv.URL, SourceRegion: "us-east-1",
			SourceBucket: srcBucket.Name, SourcePrefix: "docs/", DestPrefix: "cancel-dst/",
			SourceAccessKey: key.AccessKeyID, SourceSecretEnc: encSecret, UsePathStyle: true,
			OverwriteExisting: true, Status: "pending",
		}
		if err := migRepo.CreateJob(ctx, cancelJob); err != nil {
			t.Fatalf("CreateJob cancel %d: %v", i, err)
		}
		worker.StartJob(cancelJob.ID)
		worker.CancelJob(cancelJob.ID)
		doneCancel := waitJob(cancelJob.ID)
		if doneCancel.FinishedAt == nil {
			t.Fatalf("iteration %d: expected FinishedAt populated on terminal migration status=%s", i, doneCancel.Status)
		}
	}

	// CancelJob returns false when no job is running.
	if worker.CancelJob(uuid.New()) {
		t.Fatalf("expected CancelJob to return false for unknown job")
	}

	// When AllowPrivateTargets is false, private/loopback endpoints must be rejected.
	strictCfg := *cfg
	strictCfg.AllowPrivateTargets = false
	strictSvc := service.NewStorageService(&strictCfg, cipher, store, svc.Users, svc.Buckets, svc.Objects, svc.Multipart)
	strictWorker := migrator.NewWorker(strictSvc, migRepo)
	defer strictWorker.Close()
	if _, err := strictWorker.TestConnection(ctx, migrator.TestInput{
		ProviderPreset: "minio",
		Endpoint:       s3Srv.URL,
		Bucket:         srcBucket.Name,
		AccessKey:      key.AccessKeyID,
		SecretKey:      secret,
		UsePathStyle:   true,
	}); err == nil {
		t.Fatal("expected TestConnection to reject loopback endpoint when AllowPrivateTargets=false")
	}
}
