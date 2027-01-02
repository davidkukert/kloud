package s3api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	"github.com/davidkukert/kloud/internal/billing"
	"github.com/davidkukert/kloud/internal/config"
	"github.com/davidkukert/kloud/internal/crypto"
	"github.com/davidkukert/kloud/internal/db"
	"github.com/davidkukert/kloud/internal/events"
	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/repo"
	"github.com/davidkukert/kloud/internal/s3api"
	"github.com/davidkukert/kloud/internal/s3auth"
	"github.com/davidkukert/kloud/internal/service"
	"github.com/davidkukert/kloud/internal/storage"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"
)

type testEnv struct {
	pool    *pgxpool.Pool
	svc     *service.StorageService
	server  *httptest.Server
	admin   *model.User
	adminAK string
	adminSK string
}

func setupTestEnv(t *testing.T) *testEnv {
	t.Helper()
	return setupTestEnvWithConfig(t, nil)
}

func setupTestEnvWithConfig(t *testing.T, tweak func(*config.Config)) *testEnv {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL não definida; pulando teste de integração")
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
	// Clean tables for isolated test run.
	_, err = pool.Exec(ctx, `TRUNCATE TABLE webhook_deliveries, bucket_migrations, payment_transactions, organization_invites, organization_members, organizations, auth_tokens, bucket_domains, billing_credit_ledger, billing_invoices, billing_webhooks, usage_daily, billing_accounts, billing_plans, replication_rules, share_links, audit_logs, multipart_parts, multipart_uploads, objects, buckets, sessions, access_keys, users CASCADE`)
	if err != nil {
		pool.Close()
		t.Fatalf("truncate tables: %v", err)
	}

	cipher, err := crypto.NewCipher("integration-test-encryption-key-32bytes!")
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
		Region:             "us-east-1",
		S3PublicURL:        "http://localhost:9000",
		CORSAllowedOrigins: "*",
		MaxUploadSize:      100 * 1024 * 1024,
		RootUser:           "admin",
		RootEmail:          "admin@test.local",
		RootPassword:       "secret123",
	}
	if tweak != nil {
		tweak(cfg)
	}

	svc := service.NewStorageService(
		cfg, cipher, store,
		repo.NewUserRepo(pool),
		repo.NewBucketRepo(pool),
		repo.NewObjectRepo(pool),
		repo.NewMultipartRepo(pool),
	)
	svc.Orgs = repo.NewOrgRepo(pool)
	svc.Shares = repo.NewShareRepo(pool)
	svc.Replication = repo.NewReplicationRepo(pool)
	svc.Domains = repo.NewDomainRepo(pool)
	svc.Events = events.NewDispatcher(64, 2)
	if err := svc.Bootstrap(ctx); err != nil {
		svc.Events.Close()
		pool.Close()
		t.Fatalf("Bootstrap: %v", err)
	}
	admin, err := svc.Users.GetUserByUsernameOrEmail(ctx, "admin")
	if err != nil {
		svc.Events.Close()
		pool.Close()
		t.Fatalf("get admin: %v", err)
	}
	ak, sk, err := svc.CreateAccessKey(ctx, admin.ID, "test-admin")
	if err != nil {
		svc.Events.Close()
		pool.Close()
		t.Fatalf("CreateAccessKey: %v", err)
	}

	ts := httptest.NewServer(s3api.NewServer(svc))
	cfg.S3PublicURL = ts.URL

	t.Cleanup(func() {
		ts.Close()
		svc.Events.Close()
		pool.Close()
	})

	return &testEnv{
		pool:    pool,
		svc:     svc,
		server:  ts,
		admin:   admin,
		adminAK: ak.AccessKeyID,
		adminSK: sk,
	}
}

func (e *testEnv) newS3Client(t *testing.T, ak, sk string) *s3.Client {
	t.Helper()
	cfg, err := awsconfig.LoadDefaultConfig(
		context.Background(),
		awsconfig.WithRegion("us-east-1"),
		awsconfig.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(ak, sk, "")),
	)
	if err != nil {
		t.Fatalf("LoadDefaultConfig: %v", err)
	}
	return s3.NewFromConfig(cfg, func(o *s3.Options) {
		o.BaseEndpoint = aws.String(e.server.URL)
		o.UsePathStyle = true
	})
}

func assertAPIErrorCode(t *testing.T, err error, wantCode string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error code %q, got nil", wantCode)
	}
	var apiErr smithy.APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected smithy.APIError (%s), got %T: %v", wantCode, err, err)
	}
	if apiErr.ErrorCode() != wantCode {
		t.Fatalf("unexpected error code: got %q want %q (msg=%s)", apiErr.ErrorCode(), wantCode, apiErr.ErrorMessage())
	}
}

func TestS3CoreOperationsAndListing(t *testing.T) {
	env := setupTestEnv(t)
	ctx := context.Background()
	client := env.newS3Client(t, env.adminAK, env.adminSK)

	bucket := "alpha-bucket"
	if _, err := client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(bucket)}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	if _, err := client.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: aws.String(bucket)}); err != nil {
		t.Fatalf("HeadBucket: %v", err)
	}
	lb, err := client.ListBuckets(ctx, &s3.ListBucketsInput{})
	if err != nil || len(lb.Buckets) != 1 || *lb.Buckets[0].Name != bucket {
		t.Fatalf("ListBuckets unexpected: %+v err=%v", lb.Buckets, err)
	}

	// PutObject with spaces, +, metadata, and content-type
	body := []byte("0123456789abcdef-kloud-payload")
	key := "docs/hello world+1.txt"
	_, err = client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:      aws.String(bucket),
		Key:         aws.String(key),
		Body:        bytes.NewReader(body),
		ContentType: aws.String("text/plain"),
		Metadata:    map[string]string{"author": "kloud"},
	})
	if err != nil {
		t.Fatalf("PutObject: %v", err)
	}

	// HeadObject
	head, err := client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
	})
	if err != nil {
		t.Fatalf("HeadObject: %v", err)
	}
	if *head.ContentLength != int64(len(body)) || *head.ContentType != "text/plain" || head.Metadata["author"] != "kloud" {
		t.Fatalf("unexpected HeadObject: len=%v ct=%v meta=%v", head.ContentLength, head.ContentType, head.Metadata)
	}

	// GetObject full
	got, err := client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String(key)})
	if err != nil {
		t.Fatalf("GetObject: %v", err)
	}
	gotBytes, _ := io.ReadAll(got.Body)
	_ = got.Body.Close()
	if !bytes.Equal(gotBytes, body) {
		t.Fatalf("GetObject body mismatch: got %q want %q", gotBytes, body)
	}

	// GetObject Range (206)
	rng, err := client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
		Range:  aws.String("bytes=10-15"),
	})
	if err != nil {
		t.Fatalf("GetObject Range: %v", err)
	}
	rngBytes, _ := io.ReadAll(rng.Body)
	_ = rng.Body.Close()
	if string(rngBytes) != "abcdef" || rng.ContentRange == nil || !strings.HasPrefix(*rng.ContentRange, "bytes 10-15/") {
		t.Fatalf("unexpected range response: body=%q contentRange=%v", rngBytes, rng.ContentRange)
	}

	// GetObject Invalid Range (416)
	_, err = client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
		Range:  aws.String("bytes=999-1000"),
	})
	assertAPIErrorCode(t, err, "InvalidRange")

	// CopyObject with REPLACE metadata
	copyKey := "archive/copied.txt"
	_, err = client.CopyObject(ctx, &s3.CopyObjectInput{
		Bucket:            aws.String(bucket),
		Key:               aws.String(copyKey),
		CopySource:        aws.String(bucket + "/docs/hello%20world%2B1.txt"),
		MetadataDirective: types.MetadataDirectiveReplace,
		ContentType:       aws.String("text/markdown"),
		Metadata:          map[string]string{"stage": "archived"},
	})
	if err != nil {
		t.Fatalf("CopyObject: %v", err)
	}
	ch, err := client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(bucket), Key: aws.String(copyKey)})
	if err != nil || *ch.ContentType != "text/markdown" || ch.Metadata["stage"] != "archived" {
		t.Fatalf("unexpected CopyObject metadata: %+v err=%v", ch, err)
	}

	// ListObjectsV2 with delimiter and pagination MaxKeys=2
	for _, k := range []string{"a/1.txt", "a/2.txt", "b/1.txt", "c.txt", "d.txt", "e.txt"} {
		if _, err := client.PutObject(ctx, &s3.PutObjectInput{
			Bucket: aws.String(bucket),
			Key:    aws.String(k),
			Body:   strings.NewReader("x"),
		}); err != nil {
			t.Fatalf("PutObject %s: %v", k, err)
		}
	}

	var allKeys []string
	var allPrefixes []string
	var token *string
	pages := 0
	for {
		pages++
		out, err := client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
			Bucket:            aws.String(bucket),
			Delimiter:         aws.String("/"),
			MaxKeys:           aws.Int32(2),
			ContinuationToken: token,
		})
		if err != nil {
			t.Fatalf("ListObjectsV2 page %d: %v", pages, err)
		}
		for _, c := range out.Contents {
			allKeys = append(allKeys, *c.Key)
		}
		for _, p := range out.CommonPrefixes {
			allPrefixes = append(allPrefixes, *p.Prefix)
		}
		if !aws.ToBool(out.IsTruncated) {
			break
		}
		token = out.NextContinuationToken
		if pages > 10 {
			t.Fatalf("pagination loop detected")
		}
	}
	if strings.Join(allKeys, ",") != "c.txt,d.txt,e.txt" {
		t.Fatalf("unexpected listed keys: %v", allKeys)
	}
	if strings.Join(allPrefixes, ",") != "a/,archive/,b/,docs/" {
		t.Fatalf("unexpected common prefixes: %v", allPrefixes)
	}

	// DeleteObjects batch
	delOut, err := client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
		Bucket: aws.String(bucket),
		Delete: &types.Delete{
			Objects: []types.ObjectIdentifier{
				{Key: aws.String("c.txt")},
				{Key: aws.String("d.txt")},
			},
		},
	})
	if err != nil || len(delOut.Deleted) != 2 || len(delOut.Errors) != 0 {
		t.Fatalf("DeleteObjects unexpected: deleted=%d errors=%d err=%v", len(delOut.Deleted), len(delOut.Errors), err)
	}

	// Deleting non-empty bucket fails with BucketNotEmpty.
	_, err = client.DeleteBucket(ctx, &s3.DeleteBucketInput{Bucket: aws.String(bucket)})
	assertAPIErrorCode(t, err, "BucketNotEmpty")
}

func TestS3VersioningAndDeleteMarkers(t *testing.T) {
	env := setupTestEnv(t)
	ctx := context.Background()
	client := env.newS3Client(t, env.adminAK, env.adminSK)

	bucket := "ver-bucket"
	_, _ = client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(bucket)})
	_, err := client.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{
		Bucket:                  aws.String(bucket),
		VersioningConfiguration: &types.VersioningConfiguration{Status: types.BucketVersioningStatusEnabled},
	})
	if err != nil {
		t.Fatalf("PutBucketVersioning: %v", err)
	}

	p1, err := client.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(bucket), Key: aws.String("note.txt"), Body: strings.NewReader("v1")})
	if err != nil || p1.VersionId == nil || *p1.VersionId == "null" {
		t.Fatalf("PutObject v1 unexpected: vid=%v err=%v", p1.VersionId, err)
	}
	p2, err := client.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(bucket), Key: aws.String("note.txt"), Body: strings.NewReader("v2")})
	if err != nil || p2.VersionId == nil || *p2.VersionId == *p1.VersionId {
		t.Fatalf("PutObject v2 unexpected: vid=%v err=%v", p2.VersionId, err)
	}

	// Delete without versionId creates a delete marker.
	del, err := client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(bucket), Key: aws.String("note.txt")})
	if err != nil || !aws.ToBool(del.DeleteMarker) || del.VersionId == nil {
		t.Fatalf("DeleteObject expected delete marker: %+v err=%v", del, err)
	}
	dmVID := *del.VersionId

	// Get without versionId returns NoSuchKey (404).
	_, err = client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String("note.txt")})
	assertAPIErrorCode(t, err, "NoSuchKey")

	// Get of delete marker versionId returns MethodNotAllowed (405).
	_, err = client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String("note.txt"), VersionId: aws.String(dmVID)})
	assertAPIErrorCode(t, err, "MethodNotAllowed")

	// ListObjectVersions shows 2 versions + 1 delete marker.
	lv, err := client.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: aws.String(bucket)})
	if err != nil || len(lv.Versions) != 2 || len(lv.DeleteMarkers) != 1 {
		t.Fatalf("ListObjectVersions unexpected: vers=%d dms=%d err=%v", len(lv.Versions), len(lv.DeleteMarkers), err)
	}

	// Deleting the delete marker promotes v2 back to latest.
	if _, err := client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(bucket), Key: aws.String("note.txt"), VersionId: aws.String(dmVID)}); err != nil {
		t.Fatalf("Delete delete marker: %v", err)
	}
	got, err := client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String("note.txt")})
	if err != nil {
		t.Fatalf("GetObject after removing delete marker: %v", err)
	}
	b, _ := io.ReadAll(got.Body)
	_ = got.Body.Close()
	if string(b) != "v2" {
		t.Fatalf("expected v2 promoted, got %q", string(b))
	}

	// Suspended versioning writes version_id "null".
	_, err = client.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{
		Bucket:                  aws.String(bucket),
		VersioningConfiguration: &types.VersioningConfiguration{Status: types.BucketVersioningStatusSuspended},
	})
	if err != nil {
		t.Fatalf("Suspend versioning: %v", err)
	}
	p3, err := client.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(bucket), Key: aws.String("note.txt"), Body: strings.NewReader("v3-null")})
	if err != nil || aws.ToString(p3.VersionId) != "null" {
		t.Fatalf("expected null versionId in Suspended mode, got %v err=%v", p3.VersionId, err)
	}
}

func TestS3MultipartUploadAndAbort(t *testing.T) {
	env := setupTestEnv(t)
	ctx := context.Background()
	client := env.newS3Client(t, env.adminAK, env.adminSK)

	bucket := "mp-bucket"
	_, _ = client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(bucket)})

	initOut, err := client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket:      aws.String(bucket),
		Key:         aws.String("big.bin"),
		ContentType: aws.String("application/octet-stream"),
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	uid := initOut.UploadId

	chunks := [][]byte{
		bytes.Repeat([]byte("1"), 64*1024),
		bytes.Repeat([]byte("2"), 64*1024),
		bytes.Repeat([]byte("3"), 16*1024),
	}
	var completed []types.CompletedPart
	var expected []byte
	for i, ch := range chunks {
		up, err := client.UploadPart(ctx, &s3.UploadPartInput{
			Bucket:     aws.String(bucket),
			Key:        aws.String("big.bin"),
			UploadId:   uid,
			PartNumber: aws.Int32(int32(i + 1)),
			Body:       bytes.NewReader(ch),
		})
		if err != nil {
			t.Fatalf("UploadPart %d: %v", i+1, err)
		}
		completed = append(completed, types.CompletedPart{
			PartNumber: aws.Int32(int32(i + 1)),
			ETag:       up.ETag,
		})
		expected = append(expected, ch...)
	}

	lp, err := client.ListParts(ctx, &s3.ListPartsInput{Bucket: aws.String(bucket), Key: aws.String("big.bin"), UploadId: uid})
	if err != nil || len(lp.Parts) != 3 {
		t.Fatalf("ListParts unexpected: len=%d err=%v", len(lp.Parts), err)
	}

	comp, err := client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket:          aws.String(bucket),
		Key:             aws.String("big.bin"),
		UploadId:        uid,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: completed},
	})
	if err != nil {
		t.Fatalf("CompleteMultipartUpload: %v", err)
	}
	if !strings.HasSuffix(strings.Trim(aws.ToString(comp.ETag), `"`), "-3") {
		t.Fatalf("expected composite -3 ETag, got %q", aws.ToString(comp.ETag))
	}

	got, err := client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String("big.bin")})
	if err != nil {
		t.Fatalf("GetObject assembled: %v", err)
	}
	gotBytes, _ := io.ReadAll(got.Body)
	_ = got.Body.Close()
	if !bytes.Equal(gotBytes, expected) {
		t.Fatalf("assembled object mismatch: len=%d want=%d", len(gotBytes), len(expected))
	}

	// AbortMultipartUpload & ListMultipartUploads
	init2, _ := client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{Bucket: aws.String(bucket), Key: aws.String("cancel.bin")})
	lmu, err := client.ListMultipartUploads(ctx, &s3.ListMultipartUploadsInput{Bucket: aws.String(bucket)})
	if err != nil || len(lmu.Uploads) != 1 {
		t.Fatalf("ListMultipartUploads expected 1, got %d err=%v", len(lmu.Uploads), err)
	}
	if _, err := client.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{Bucket: aws.String(bucket), Key: aws.String("cancel.bin"), UploadId: init2.UploadId}); err != nil {
		t.Fatalf("AbortMultipartUpload: %v", err)
	}
	lmu2, _ := client.ListMultipartUploads(ctx, &s3.ListMultipartUploadsInput{Bucket: aws.String(bucket)})
	if len(lmu2.Uploads) != 0 {
		t.Fatalf("expected 0 uploads after abort, got %d", len(lmu2.Uploads))
	}
}

func TestS3PresignedPublicAccessIsolationAndRevocation(t *testing.T) {
	env := setupTestEnv(t)
	ctx := context.Background()
	adminClient := env.newS3Client(t, env.adminAK, env.adminSK)
	presignClient := s3.NewPresignClient(adminClient)

	privBucket := "priv-bucket"
	pubBucket := "pub-bucket"
	_, _ = adminClient.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(privBucket)})
	_, _ = adminClient.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(pubBucket), ACL: types.BucketCannedACLPublicRead})

	// Presigned PUT via raw net/http
	putReq, err := presignClient.PresignPutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(privBucket),
		Key:    aws.String("signed.txt"),
	}, s3.WithPresignExpires(5*time.Minute))
	if err != nil {
		t.Fatalf("PresignPutObject: %v", err)
	}
	httpPut, _ := http.NewRequest(http.MethodPut, putReq.URL, strings.NewReader("presigned-body"))
	resp, err := http.DefaultClient.Do(httpPut)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("presigned PUT failed: status=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	// Presigned GET via raw net/http
	getReq, err := presignClient.PresignGetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(privBucket),
		Key:    aws.String("signed.txt"),
	}, s3.WithPresignExpires(5*time.Minute))
	if err != nil {
		t.Fatalf("PresignGetObject: %v", err)
	}
	getResp, err := http.Get(getReq.URL)
	if err != nil || getResp.StatusCode != http.StatusOK {
		t.Fatalf("presigned GET failed: status=%v err=%v", getResp, err)
	}
	gotBody, _ := io.ReadAll(getResp.Body)
	_ = getResp.Body.Close()
	if string(gotBody) != "presigned-body" {
		t.Fatalf("presigned GET body mismatch: %q", string(gotBody))
	}

	// Anonymous access: private -> 403, public -> 200
	_, _ = adminClient.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(pubBucket), Key: aws.String("open.txt"), Body: strings.NewReader("public-ok")})
	anonPriv, _ := http.Get(env.server.URL + "/" + privBucket + "/signed.txt")
	if anonPriv.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on private bucket, got %d", anonPriv.StatusCode)
	}
	_ = anonPriv.Body.Close()

	anonPub, _ := http.Get(env.server.URL + "/" + pubBucket + "/open.txt")
	if anonPub.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on public bucket, got %d", anonPub.StatusCode)
	}
	pubBytes, _ := io.ReadAll(anonPub.Body)
	_ = anonPub.Body.Close()
	if string(pubBytes) != "public-ok" {
		t.Fatalf("unexpected public body: %q", string(pubBytes))
	}

	// User isolation & key revocation
	pwHash, _ := bcrypt.GenerateFromPassword([]byte("pw123456"), bcrypt.DefaultCost)
	bob := &model.User{ID: uuid.New(), Username: "bob", Email: "bob@test.local", PasswordHash: string(pwHash), Role: model.RoleUser, IsActive: true}
	if err := env.svc.Users.CreateUser(ctx, bob); err != nil {
		t.Fatalf("create bob: %v", err)
	}
	bobAK, bobSK, err := env.svc.CreateAccessKey(ctx, bob.ID, "bob-key")
	if err != nil {
		t.Fatalf("create bob key: %v", err)
	}
	bobClient := env.newS3Client(t, bobAK.AccessKeyID, bobSK)

	// Bob cannot read admin's private bucket.
	_, err = bobClient.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(privBucket), Key: aws.String("signed.txt")})
	assertAPIErrorCode(t, err, "AccessDenied")

	// Bob creates his own bucket and lists only his bucket.
	_, err = bobClient.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String("bob-bucket")})
	if err != nil {
		t.Fatalf("bob CreateBucket: %v", err)
	}
	bobBuckets, err := bobClient.ListBuckets(ctx, &s3.ListBucketsInput{})
	if err != nil || len(bobBuckets.Buckets) != 1 || *bobBuckets.Buckets[0].Name != "bob-bucket" {
		t.Fatalf("bob ListBuckets isolation failed: %+v err=%v", bobBuckets.Buckets, err)
	}

	// Revoke Bob's key -> subsequent request fails with InvalidAccessKeyId / AccessDenied.
	if err := env.svc.Users.DeleteAccessKey(ctx, bobAK.ID); err != nil {
		t.Fatalf("revoke bob key: %v", err)
	}
	_, err = bobClient.ListBuckets(ctx, &s3.ListBucketsInput{})
	assertAPIErrorCode(t, err, "InvalidAccessKeyId")
}

func TestS3SSEAndTagging(t *testing.T) {
	env := setupTestEnv(t)
	ctx := context.Background()
	client := env.newS3Client(t, env.adminAK, env.adminSK)

	bucket := "sec-bucket"
	_, _ = client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(bucket)})

	// Enable default bucket encryption AES256.
	_, err := client.PutBucketEncryption(ctx, &s3.PutBucketEncryptionInput{
		Bucket: aws.String(bucket),
		ServerSideEncryptionConfiguration: &types.ServerSideEncryptionConfiguration{
			Rules: []types.ServerSideEncryptionRule{{
				ApplyServerSideEncryptionByDefault: &types.ServerSideEncryptionByDefault{
					SSEAlgorithm: types.ServerSideEncryptionAes256,
				},
			}},
		},
	})
	if err != nil {
		t.Fatalf("PutBucketEncryption: %v", err)
	}
	encOut, err := client.GetBucketEncryption(ctx, &s3.GetBucketEncryptionInput{Bucket: aws.String(bucket)})
	if err != nil || len(encOut.ServerSideEncryptionConfiguration.Rules) != 1 {
		t.Fatalf("GetBucketEncryption failed: %v", err)
	}

	// PutObject with tags (encrypted automatically).
	payload := bytes.Repeat([]byte("SecretKloudData!"), 6000) // > 64 KiB (multi-chunk)
	_, err = client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:  aws.String(bucket),
		Key:     aws.String("secret.dat"),
		Body:    bytes.NewReader(payload),
		Tagging: aws.String("env=prod&team=infra"),
	})
	if err != nil {
		t.Fatalf("PutObject SSE: %v", err)
	}

	// Verify SSE header & cross-chunk Range decrypt.
	getOut, err := client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String("secret.dat"),
		Range:  aws.String("bytes=65500-65600"),
	})
	if err != nil {
		t.Fatalf("GetObject SSE range: %v", err)
	}
	rngBytes, _ := io.ReadAll(getOut.Body)
	_ = getOut.Body.Close()
	if getOut.ServerSideEncryption != types.ServerSideEncryptionAes256 {
		t.Fatalf("expected SSE AES256 header, got %q", getOut.ServerSideEncryption)
	}
	if !bytes.Equal(rngBytes, payload[65500:65601]) {
		t.Fatalf("SSE range decrypt mismatch")
	}

	// Verify tags & Put/DeleteObjectTagging.
	tagsOut, err := client.GetObjectTagging(ctx, &s3.GetObjectTaggingInput{Bucket: aws.String(bucket), Key: aws.String("secret.dat")})
	if err != nil || len(tagsOut.TagSet) != 2 {
		t.Fatalf("GetObjectTagging unexpected: %+v err=%v", tagsOut, err)
	}
	_, err = client.PutObjectTagging(ctx, &s3.PutObjectTaggingInput{
		Bucket: aws.String(bucket),
		Key:    aws.String("secret.dat"),
		Tagging: &types.Tagging{
			TagSet: []types.Tag{{Key: aws.String("tier"), Value: aws.String("gold")}},
		},
	})
	if err != nil {
		t.Fatalf("PutObjectTagging: %v", err)
	}
	headOut, err := client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(bucket), Key: aws.String("secret.dat")})
	if err != nil || aws.ToInt32(headOut.TagCount) != 1 {
		t.Fatalf("expected TagCount=1, got %v err=%v", headOut.TagCount, err)
	}
	if _, err := client.DeleteObjectTagging(ctx, &s3.DeleteObjectTaggingInput{Bucket: aws.String(bucket), Key: aws.String("secret.dat")}); err != nil {
		t.Fatalf("DeleteObjectTagging: %v", err)
	}
	tagsEmpty, _ := client.GetObjectTagging(ctx, &s3.GetObjectTaggingInput{Bucket: aws.String(bucket), Key: aws.String("secret.dat")})
	if len(tagsEmpty.TagSet) != 0 {
		t.Fatalf("expected 0 tags after delete, got %d", len(tagsEmpty.TagSet))
	}
}

func TestS3PolicyCORSLifecycleQuotaAndAudit(t *testing.T) {
	env := setupTestEnv(t)
	ctx := context.Background()
	env.svc.Audit = repo.NewAuditRepo(env.pool)
	client := env.newS3Client(t, env.adminAK, env.adminSK)

	bucket := "gov-bucket"
	_, _ = client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(bucket)})
	_, _ = client.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(bucket), Key: aws.String("public/ok.txt"), Body: strings.NewReader("public")})
	_, _ = client.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(bucket), Key: aws.String("public/deny.txt"), Body: strings.NewReader("secret")})

	// Bucket Policy: allow anonymous GET on public/*, explicitly deny public/deny.txt.
	policyJSON := `{
		"Version": "2012-10-17",
		"Statement": [
			{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::gov-bucket/public/*"},
			{"Effect": "Deny", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::gov-bucket/public/deny.txt"}
		]
	}`
	if _, err := client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{Bucket: aws.String(bucket), Policy: aws.String(policyJSON)}); err != nil {
		t.Fatalf("PutBucketPolicy: %v", err)
	}
	rOK, _ := http.Get(env.server.URL + "/" + bucket + "/public/ok.txt")
	if rOK.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on policy-allowed path, got %d", rOK.StatusCode)
	}
	_ = rOK.Body.Close()
	rDeny, _ := http.Get(env.server.URL + "/" + bucket + "/public/deny.txt")
	if rDeny.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on policy-denied path, got %d", rDeny.StatusCode)
	}
	_ = rDeny.Body.Close()

	// CORS config & OPTIONS preflight check.
	_, err := client.PutBucketCors(ctx, &s3.PutBucketCorsInput{
		Bucket: aws.String(bucket),
		CORSConfiguration: &types.CORSConfiguration{
			CORSRules: []types.CORSRule{{
				AllowedOrigins: []string{"https://app.kloud.test"},
				AllowedMethods: []string{"GET", "PUT"},
				AllowedHeaders: []string{"*"},
				MaxAgeSeconds:  aws.Int32(600),
			}},
		},
	})
	if err != nil {
		t.Fatalf("PutBucketCors: %v", err)
	}
	optReq, _ := http.NewRequest(http.MethodOptions, env.server.URL+"/"+bucket+"/public/ok.txt", nil)
	optReq.Header.Set("Origin", "https://app.kloud.test")
	optReq.Header.Set("Access-Control-Request-Method", "GET")
	optResp, _ := http.DefaultClient.Do(optReq)
	if optResp.StatusCode != http.StatusOK || optResp.Header.Get("Access-Control-Allow-Origin") != "https://app.kloud.test" {
		t.Fatalf("CORS preflight allowed failed: status=%d allow=%q", optResp.StatusCode, optResp.Header.Get("Access-Control-Allow-Origin"))
	}
	_ = optResp.Body.Close()

	badOptReq, _ := http.NewRequest(http.MethodOptions, env.server.URL+"/"+bucket+"/public/ok.txt", nil)
	badOptReq.Header.Set("Origin", "https://evil.example")
	badOptReq.Header.Set("Access-Control-Request-Method", "GET")
	badOptResp, _ := http.DefaultClient.Do(badOptReq)
	if badOptResp.StatusCode != http.StatusForbidden {
		t.Fatalf("CORS preflight disallowed expected 403, got %d", badOptResp.StatusCode)
	}
	_ = badOptResp.Body.Close()

	// Lifecycle config round-trip.
	_, err = client.PutBucketLifecycleConfiguration(ctx, &s3.PutBucketLifecycleConfigurationInput{
		Bucket: aws.String(bucket),
		LifecycleConfiguration: &types.BucketLifecycleConfiguration{
			Rules: []types.LifecycleRule{{
				ID:     aws.String("expire-tmp"),
				Status: types.ExpirationStatusEnabled,
				Filter: &types.LifecycleRuleFilter{Prefix: aws.String("tmp/")},
				Expiration: &types.LifecycleExpiration{
					Days: aws.Int32(7),
				},
			}},
		},
	})
	if err != nil {
		t.Fatalf("PutBucketLifecycleConfiguration: %v", err)
	}
	lcOut, err := client.GetBucketLifecycleConfiguration(ctx, &s3.GetBucketLifecycleConfigurationInput{Bucket: aws.String(bucket)})
	if err != nil || len(lcOut.Rules) != 1 {
		t.Fatalf("GetBucketLifecycleConfiguration unexpected: %+v err=%v", lcOut, err)
	}

	// Quota enforcement -> HTTP 400 QuotaExceeded.
	bMeta, _ := env.svc.Buckets.GetBucketByName(ctx, bucket)
	_ = env.svc.Buckets.UpdateBucketQuota(ctx, bMeta.ID, 20)
	_, err = client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String("too-big.txt"),
		Body:   strings.NewReader("this payload definitely exceeds 20 bytes quota"),
	})
	assertAPIErrorCode(t, err, "QuotaExceeded")

	// Verify audit logs recorded.
	logs, err := env.svc.Audit.ListAuditLogs(ctx, model.AuditFilter{BucketName: bucket, Limit: 50})
	if err != nil || len(logs) < 3 {
		t.Fatalf("expected audit logs for %s, got %d err=%v", bucket, len(logs), err)
	}
}

func TestS3ObjectLockAndComplianceGuard(t *testing.T) {
	env := setupTestEnv(t)
	ctx := context.Background()
	client := env.newS3Client(t, env.adminAK, env.adminSK)

	bucket := "worm-bucket"
	_, err := client.CreateBucket(ctx, &s3.CreateBucketInput{
		Bucket:                     aws.String(bucket),
		ObjectLockEnabledForBucket: aws.Bool(true),
	})
	if err != nil {
		t.Fatalf("CreateBucket object-lock: %v", err)
	}

	// Configure default GOVERNANCE retention.
	_, err = client.PutObjectLockConfiguration(ctx, &s3.PutObjectLockConfigurationInput{
		Bucket: aws.String(bucket),
		ObjectLockConfiguration: &types.ObjectLockConfiguration{
			ObjectLockEnabled: types.ObjectLockEnabledEnabled,
			Rule: &types.ObjectLockRule{
				DefaultRetention: &types.DefaultRetention{
					Mode: types.ObjectLockRetentionModeGovernance,
					Days: aws.Int32(7),
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("PutObjectLockConfiguration: %v", err)
	}
	getCfg, err := client.GetObjectLockConfiguration(ctx, &s3.GetObjectLockConfigurationInput{Bucket: aws.String(bucket)})
	if err != nil || getCfg.ObjectLockConfiguration == nil || getCfg.ObjectLockConfiguration.ObjectLockEnabled != types.ObjectLockEnabledEnabled {
		t.Fatalf("GetObjectLockConfiguration unexpected: %+v err=%v", getCfg, err)
	}

	// Upload object with explicit COMPLIANCE retention + legal hold ON.
	retainUntil := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Second)
	compPut, err := client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:                    aws.String(bucket),
		Key:                       aws.String("immutable.txt"),
		Body:                      strings.NewReader("locked-compliance"),
		ObjectLockMode:            types.ObjectLockModeCompliance,
		ObjectLockRetainUntilDate: aws.Time(retainUntil),
		ObjectLockLegalHoldStatus: types.ObjectLockLegalHoldStatusOn,
	})
	if err != nil || compPut.VersionId == nil {
		t.Fatalf("PutObject COMPLIANCE: %+v err=%v", compPut, err)
	}
	compVID := *compPut.VersionId

	// Delete blocked even with bypass flag (legal hold + COMPLIANCE).
	_, err = client.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket:                    aws.String(bucket),
		Key:                       aws.String("immutable.txt"),
		VersionId:                 aws.String(compVID),
		BypassGovernanceRetention: aws.Bool(true),
	})
	assertAPIErrorCode(t, err, "AccessDenied")

	// Downgrading COMPLIANCE -> GOVERNANCE rejected with 403.
	_, err = client.PutObjectRetention(ctx, &s3.PutObjectRetentionInput{
		Bucket:    aws.String(bucket),
		Key:       aws.String("immutable.txt"),
		VersionId: aws.String(compVID),
		Retention: &types.ObjectLockRetention{
			Mode:            types.ObjectLockRetentionModeGovernance,
			RetainUntilDate: aws.Time(retainUntil),
		},
	})
	assertAPIErrorCode(t, err, "AccessDenied")

	// Shortening COMPLIANCE RetainUntilDate rejected with 403.
	_, err = client.PutObjectRetention(ctx, &s3.PutObjectRetentionInput{
		Bucket:    aws.String(bucket),
		Key:       aws.String("immutable.txt"),
		VersionId: aws.String(compVID),
		Retention: &types.ObjectLockRetention{
			Mode:            types.ObjectLockRetentionModeCompliance,
			RetainUntilDate: aws.Time(time.Now().UTC().Add(1 * time.Hour)),
		},
	})
	assertAPIErrorCode(t, err, "AccessDenied")

	// LegalHold toggle OFF and verify.
	_, err = client.PutObjectLegalHold(ctx, &s3.PutObjectLegalHoldInput{
		Bucket:    aws.String(bucket),
		Key:       aws.String("immutable.txt"),
		VersionId: aws.String(compVID),
		LegalHold: &types.ObjectLockLegalHold{Status: types.ObjectLockLegalHoldStatusOff},
	})
	if err != nil {
		t.Fatalf("PutObjectLegalHold OFF: %v", err)
	}
	lhOut, err := client.GetObjectLegalHold(ctx, &s3.GetObjectLegalHoldInput{
		Bucket:    aws.String(bucket),
		Key:       aws.String("immutable.txt"),
		VersionId: aws.String(compVID),
	})
	if err != nil || lhOut.LegalHold == nil || lhOut.LegalHold.Status != types.ObjectLockLegalHoldStatusOff {
		t.Fatalf("GetObjectLegalHold unexpected: %+v err=%v", lhOut, err)
	}

	// Still blocked by COMPLIANCE retention even after legal hold is OFF.
	_, err = client.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket:                    aws.String(bucket),
		Key:                       aws.String("immutable.txt"),
		VersionId:                 aws.String(compVID),
		BypassGovernanceRetention: aws.Bool(true),
	})
	assertAPIErrorCode(t, err, "AccessDenied")

	// Default GOVERNANCE object: blocked without bypass, succeeds with bypass.
	govPut, err := client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String("gov.txt"),
		Body:   strings.NewReader("locked-governance"),
	})
	if err != nil || govPut.VersionId == nil {
		t.Fatalf("PutObject gov: %v", err)
	}
	govVID := *govPut.VersionId

	_, err = client.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket:    aws.String(bucket),
		Key:       aws.String("gov.txt"),
		VersionId: aws.String(govVID),
	})
	assertAPIErrorCode(t, err, "AccessDenied")

	_, err = client.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket:                    aws.String(bucket),
		Key:                       aws.String("gov.txt"),
		VersionId:                 aws.String(govVID),
		BypassGovernanceRetention: aws.Bool(true),
	})
	if err != nil {
		t.Fatalf("DeleteObject GOVERNANCE with bypass failed: %v", err)
	}
}

func TestS3UploadPartCopy(t *testing.T) {
	env := setupTestEnv(t)
	ctx := context.Background()
	client := env.newS3Client(t, env.adminAK, env.adminSK)

	bucket := "copy-mp-bucket"
	_, _ = client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(bucket)})
	src := "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	_, err := client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String("src.txt"),
		Body:   strings.NewReader(src),
	})
	if err != nil {
		t.Fatalf("PutObject src: %v", err)
	}

	initOut, err := client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket: aws.String(bucket),
		Key:    aws.String("sliced.txt"),
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}

	p1, err := client.UploadPartCopy(ctx, &s3.UploadPartCopyInput{
		Bucket:          aws.String(bucket),
		Key:             aws.String("sliced.txt"),
		UploadId:        initOut.UploadId,
		PartNumber:      aws.Int32(1),
		CopySource:      aws.String(bucket + "/src.txt"),
		CopySourceRange: aws.String("bytes=0-9"),
	})
	if err != nil || p1.CopyPartResult == nil || p1.CopyPartResult.ETag == nil {
		t.Fatalf("UploadPartCopy p1 failed: %+v err=%v", p1, err)
	}
	p2, err := client.UploadPartCopy(ctx, &s3.UploadPartCopyInput{
		Bucket:          aws.String(bucket),
		Key:             aws.String("sliced.txt"),
		UploadId:        initOut.UploadId,
		PartNumber:      aws.Int32(2),
		CopySource:      aws.String(bucket + "/src.txt"),
		CopySourceRange: aws.String("bytes=26-35"),
	})
	if err != nil || p2.CopyPartResult == nil || p2.CopyPartResult.ETag == nil {
		t.Fatalf("UploadPartCopy p2 failed: %+v err=%v", p2, err)
	}

	_, err = client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket:   aws.String(bucket),
		Key:      aws.String("sliced.txt"),
		UploadId: initOut.UploadId,
		MultipartUpload: &types.CompletedMultipartUpload{
			Parts: []types.CompletedPart{
				{PartNumber: aws.Int32(1), ETag: p1.CopyPartResult.ETag},
				{PartNumber: aws.Int32(2), ETag: p2.CopyPartResult.ETag},
			},
		},
	})
	if err != nil {
		t.Fatalf("CompleteMultipartUpload: %v", err)
	}

	got, err := client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String("sliced.txt")})
	if err != nil {
		t.Fatalf("GetObject sliced: %v", err)
	}
	b, _ := io.ReadAll(got.Body)
	_ = got.Body.Close()
	if string(b) != "ABCDEFGHIJ0123456789" {
		t.Fatalf("unexpected UploadPartCopy result: %q", string(b))
	}
}

func TestS3PresignedPost(t *testing.T) {
	env := setupTestEnv(t)
	ctx := context.Background()
	client := env.newS3Client(t, env.adminAK, env.adminSK)

	bucket := "post-bucket"
	_, _ = client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(bucket)})

	fields, err := s3auth.GeneratePresignedPost(s3auth.PresignedPostOptions{
		Bucket:              bucket,
		Region:              "us-east-1",
		AccessKeyID:         env.adminAK,
		SecretKey:           env.adminSK,
		Expires:             5 * time.Minute,
		MaxSizeBytes:        64,
		KeyStartsWith:       "uploads/",
		ContentType:         "text/",
		SuccessActionStatus: "201",
	})
	if err != nil {
		t.Fatalf("GeneratePresignedPost: %v", err)
	}

	doPost := func(key, filename, contentType, body string) *http.Response {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		for k, v := range fields {
			_ = mw.WriteField(k, v)
		}
		_ = mw.WriteField("key", key)
		_ = mw.WriteField("Content-Type", contentType)
		fw, _ := mw.CreateFormFile("file", filename)
		_, _ = fw.Write([]byte(body))
		_ = mw.Close()
		req, _ := http.NewRequest(http.MethodPost, env.server.URL+"/"+bucket, &buf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("presigned POST request failed: %v", err)
		}
		return resp
	}

	// Valid upload with ${filename} substitution.
	okResp := doPost("uploads/${filename}", "hello.txt", "text/plain", "post-ok")
	okBody, _ := io.ReadAll(okResp.Body)
	_ = okResp.Body.Close()
	if okResp.StatusCode != http.StatusCreated || !strings.Contains(string(okBody), "<Key>uploads/hello.txt</Key>") {
		t.Fatalf("expected 201 with uploads/hello.txt, got status=%d body=%s", okResp.StatusCode, string(okBody))
	}
	got, err := client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String("uploads/hello.txt")})
	if err != nil {
		t.Fatalf("GetObject after Presigned POST failed: %v", err)
	}
	gotBytes, _ := io.ReadAll(got.Body)
	_ = got.Body.Close()
	if string(gotBytes) != "post-ok" {
		t.Fatalf("unexpected POST object body: %q", string(gotBytes))
	}

	// Policy violation: wrong key prefix.
	badKeyResp := doPost("forbidden/x.txt", "x.txt", "text/plain", "nope")
	_ = badKeyResp.Body.Close()
	if badKeyResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for wrong key prefix, got %d", badKeyResp.StatusCode)
	}

	// Policy violation: exceeds MaxSizeBytes (64).
	bigResp := doPost("uploads/big.txt", "big.txt", "text/plain", strings.Repeat("Z", 128))
	_ = bigResp.Body.Close()
	if bigResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for oversized file, got %d", bigResp.StatusCode)
	}
}

func TestS3StaticWebsiteHosting(t *testing.T) {
	env := setupTestEnvWithConfig(t, func(c *config.Config) {
		c.WebsiteDomain = "web.test"
	})
	ctx := context.Background()
	client := env.newS3Client(t, env.adminAK, env.adminSK)

	bucket := "mysite"
	_, _ = client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(bucket)})
	_, _ = client.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(bucket), Key: aws.String("index.html"), ContentType: aws.String("text/html"), Body: strings.NewReader("<h1>Home</h1>")})
	_, _ = client.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(bucket), Key: aws.String("404.html"), ContentType: aws.String("text/html"), Body: strings.NewReader("<h1>Custom 404</h1>")})

	_, err := client.PutBucketWebsite(ctx, &s3.PutBucketWebsiteInput{
		Bucket: aws.String(bucket),
		WebsiteConfiguration: &types.WebsiteConfiguration{
			IndexDocument: &types.IndexDocument{Suffix: aws.String("index.html")},
			ErrorDocument: &types.ErrorDocument{Key: aws.String("404.html")},
		},
	})
	if err != nil {
		t.Fatalf("PutBucketWebsite: %v", err)
	}

	fetch := func(path string) (int, string) {
		req, _ := http.NewRequest(http.MethodGet, env.server.URL+path, nil)
		req.Host = "mysite.web.test"
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("website GET %s: %v", path, err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, string(b)
	}

	code, body := fetch("/")
	if code != http.StatusOK || body != "<h1>Home</h1>" {
		t.Fatalf("website / unexpected: %d %q", code, body)
	}
	code, body = fetch("/missing")
	if code != http.StatusNotFound || body != "<h1>Custom 404</h1>" {
		t.Fatalf("website /missing unexpected: %d %q", code, body)
	}

	// Enable SPAFallback and confirm unknown route serves index.html with 200.
	bMeta, _ := env.svc.Buckets.GetBucketByName(ctx, bucket)
	raw, _ := json.Marshal(model.WebsiteConfig{IndexDocument: "index.html", ErrorDocument: "404.html", SPAFallback: true})
	if err := env.svc.Buckets.UpdateBucketWebsite(ctx, bMeta.ID, raw); err != nil {
		t.Fatalf("UpdateBucketWebsite SPA: %v", err)
	}
	code, body = fetch("/app/dashboard")
	if code != http.StatusOK || body != "<h1>Home</h1>" {
		t.Fatalf("website SPA fallback unexpected: %d %q", code, body)
	}
}

func TestS3ScopedAccessKeys(t *testing.T) {
	env := setupTestEnv(t)
	ctx := context.Background()
	adminClient := env.newS3Client(t, env.adminAK, env.adminSK)

	_, _ = adminClient.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String("allowed-b")})
	_, _ = adminClient.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String("other-b")})
	_, _ = adminClient.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String("allowed-b"), Key: aws.String("team/ok.txt"), Body: strings.NewReader("team-ok")})
	_, _ = adminClient.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String("allowed-b"), Key: aws.String("secret/no.txt"), Body: strings.NewReader("secret")})
	_, _ = adminClient.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String("other-b"), Key: aws.String("team/no.txt"), Body: strings.NewReader("other")})

	scopedAK, scopedSK, err := env.svc.CreateScopedAccessKey(ctx, env.admin.ID, "ro-team", []string{"allowed-b"}, "team/", model.KeyPermRead, nil)
	if err != nil {
		t.Fatalf("CreateScopedAccessKey: %v", err)
	}
	scopedClient := env.newS3Client(t, scopedAK.AccessKeyID, scopedSK)

	// Allowed read.
	got, err := scopedClient.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String("allowed-b"), Key: aws.String("team/ok.txt")})
	if err != nil {
		t.Fatalf("scoped GET allowed failed: %v", err)
	}
	b, _ := io.ReadAll(got.Body)
	_ = got.Body.Close()
	if string(b) != "team-ok" {
		t.Fatalf("unexpected scoped body: %q", string(b))
	}

	// Denied: wrong prefix.
	_, err = scopedClient.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String("allowed-b"), Key: aws.String("secret/no.txt")})
	assertAPIErrorCode(t, err, "AccessDenied")

	// Denied: wrong bucket.
	_, err = scopedClient.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String("other-b"), Key: aws.String("team/no.txt")})
	assertAPIErrorCode(t, err, "AccessDenied")

	// Denied: write with read-only key.
	_, err = scopedClient.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String("allowed-b"), Key: aws.String("team/write.txt"), Body: strings.NewReader("nope")})
	assertAPIErrorCode(t, err, "AccessDenied")

	// ListBuckets filters to allowlist only.
	lb, err := scopedClient.ListBuckets(ctx, &s3.ListBucketsInput{})
	if err != nil || len(lb.Buckets) != 1 || *lb.Buckets[0].Name != "allowed-b" {
		t.Fatalf("scoped ListBuckets unexpected: %+v err=%v", lb.Buckets, err)
	}

	// Expired key rejected.
	past := time.Now().UTC().Add(-1 * time.Hour)
	expAK, expSK, err := env.svc.CreateScopedAccessKey(ctx, env.admin.ID, "expired", nil, "", model.KeyPermReadWrite, &past)
	if err != nil {
		t.Fatalf("CreateScopedAccessKey expired: %v", err)
	}
	expClient := env.newS3Client(t, expAK.AccessKeyID, expSK)
	_, err = expClient.ListBuckets(ctx, &s3.ListBucketsInput{})
	if err == nil {
		t.Fatalf("expected error for expired key")
	}
}

func TestS3CompressionRangeAndDedup(t *testing.T) {
	env := setupTestEnvWithConfig(t, func(c *config.Config) {
		c.DedupEnabled = true
	})
	ctx := context.Background()
	client := env.newS3Client(t, env.adminAK, env.adminSK)

	bMeta, err := env.svc.CreateBucketWithOptions(ctx, "zstd-dedup", env.admin.ID, "us-east-1", false, false, model.CompressionZstd, 0)
	if err != nil {
		t.Fatalf("CreateBucketWithOptions: %v", err)
	}
	payload := bytes.Repeat([]byte("KloudZstdDedupLine-0123456789\n"), 1800) // ~54 KB highly compressible

	_, err = client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:      aws.String(bMeta.Name),
		Key:         aws.String("dup-1.txt"),
		ContentType: aws.String("text/plain"),
		Body:        bytes.NewReader(payload),
	})
	if err != nil {
		t.Fatalf("PutObject dup-1: %v", err)
	}
	_, err = client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:      aws.String(bMeta.Name),
		Key:         aws.String("dup-2.txt"),
		ContentType: aws.String("text/plain"),
		Body:        bytes.NewReader(payload),
	})
	if err != nil {
		t.Fatalf("PutObject dup-2: %v", err)
	}

	obj1, err := env.svc.Objects.GetLatestObject(ctx, bMeta.ID, "dup-1.txt")
	if err != nil {
		t.Fatalf("GetLatestObject dup-1: %v", err)
	}
	obj2, err := env.svc.Objects.GetLatestObject(ctx, bMeta.ID, "dup-2.txt")
	if err != nil {
		t.Fatalf("GetLatestObject dup-2: %v", err)
	}
	if obj1.Compression != model.CompressionZstd || obj1.StoredSize >= obj1.Size {
		t.Fatalf("expected zstd compression savings: comp=%q stored=%d orig=%d", obj1.Compression, obj1.StoredSize, obj1.Size)
	}
	if obj1.StorageKey != obj2.StorageKey {
		t.Fatalf("expected dedup to reuse storage_key: %q vs %q", obj1.StorageKey, obj2.StorageKey)
	}

	// Range read over zstd-compressed blob.
	rng, err := client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(bMeta.Name),
		Key:    aws.String("dup-1.txt"),
		Range:  aws.String("bytes=100-250"),
	})
	if err != nil {
		t.Fatalf("GetObject zstd range: %v", err)
	}
	rngBytes, _ := io.ReadAll(rng.Body)
	_ = rng.Body.Close()
	if !bytes.Equal(rngBytes, payload[100:251]) {
		t.Fatalf("zstd range payload mismatch")
	}

	// Deleting dup-1 must keep dup-2 intact on disk.
	if _, err := client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(bMeta.Name), Key: aws.String("dup-1.txt")}); err != nil {
		t.Fatalf("DeleteObject dup-1: %v", err)
	}
	got2, err := client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(bMeta.Name), Key: aws.String("dup-2.txt")})
	if err != nil {
		t.Fatalf("GetObject dup-2 after deleting dup-1 failed: %v", err)
	}
	b2, _ := io.ReadAll(got2.Body)
	_ = got2.Body.Close()
	if !bytes.Equal(b2, payload) {
		t.Fatalf("dup-2 payload corrupted after deleting dup-1")
	}
}

func TestS3RateLimitSlowDown(t *testing.T) {
	env := setupTestEnvWithConfig(t, func(c *config.Config) {
		c.S3RateLimitRPS = 1
		c.S3RateLimitBurst = 2
	})
	client := env.newS3Client(t, env.adminAK, env.adminSK)

	var sawSlowDown bool
	for i := 0; i < 6; i++ {
		resp, err := http.Get(env.server.URL + "/nonexistent-rate-check")
		if err != nil {
			t.Fatalf("GET rate check: %v", err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusServiceUnavailable && strings.Contains(string(b), "SlowDown") {
			sawSlowDown = true
			break
		}
	}
	_ = client
	if !sawSlowDown {
		t.Fatalf("expected 503 SlowDown under burst rate limit")
	}
}

func TestS3BillingMeteringAndEnforcement(t *testing.T) {
	env := setupTestEnv(t)
	ctx := context.Background()

	billingRepo := repo.NewBillingRepo(env.pool)
	billingSvc := billing.NewService(env.svc.Cfg, billingRepo, env.svc.Users, env.svc.Audit, env.svc.Cipher)
	if err := billingSvc.Seed(ctx); err != nil {
		t.Fatalf("billingSvc.Seed: %v", err)
	}
	env.svc.Billing = billingSvc
	defer billingSvc.Close()

	hash, err := bcrypt.GenerateFromPassword([]byte("userpass123"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}
	u := &model.User{
		ID:           uuid.New(),
		Username:     "billinguser",
		Email:        "billinguser@test.local",
		PasswordHash: string(hash),
		Role:         model.RoleUser,
		IsActive:     true,
	}
	if err := env.svc.Users.CreateUser(ctx, u); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	ak, sk, err := env.svc.CreateAccessKey(ctx, u.ID, "billing-key")
	if err != nil {
		t.Fatalf("CreateAccessKey: %v", err)
	}
	client := env.newS3Client(t, ak.AccessKeyID, sk)

	const bucketName = "billing-metered"
	if _, err := client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(bucketName)}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	payload := bytes.Repeat([]byte("A"), 512)
	if _, err := client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:      aws.String(bucketName),
		Key:         aws.String("hello.txt"),
		ContentType: aws.String("text/plain"),
		Body:        bytes.NewReader(payload),
	}); err != nil {
		t.Fatalf("PutObject: %v", err)
	}
	got, err := client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(bucketName),
		Key:    aws.String("hello.txt"),
	})
	if err != nil {
		t.Fatalf("GetObject: %v", err)
	}
	gotBytes, _ := io.ReadAll(got.Body)
	_ = got.Body.Close()
	if !bytes.Equal(gotBytes, payload) {
		t.Fatalf("payload mismatch")
	}

	if err := billingSvc.Flush(ctx); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	start, end := billing.MonthBounds(time.Now().UTC())
	summary, err := billingRepo.GetUsageSummary(ctx, u.ID, start, end)
	if err != nil {
		t.Fatalf("GetUsageSummary: %v", err)
	}
	if summary.IngressBytes != int64(len(payload)) {
		t.Fatalf("IngressBytes = %d, want %d", summary.IngressBytes, len(payload))
	}
	if summary.EgressBytes != int64(len(payload)) {
		t.Fatalf("EgressBytes = %d, want %d", summary.EgressBytes, len(payload))
	}
	if summary.ClassAOps < 1 || summary.ClassBOps < 1 {
		t.Fatalf("expected ClassA >= 1 and ClassB >= 1, got A=%d B=%d", summary.ClassAOps, summary.ClassBOps)
	}
	if len(summary.Buckets) != 1 || summary.Buckets[0].BucketName != bucketName {
		t.Fatalf("unexpected bucket breakdown: %+v", summary.Buckets)
	}

	// Assign a tiny blocking plan and verify 402 QuotaExceeded on oversized write while ListBuckets & DeleteObject still work.
	tinyPlan := &model.BillingPlan{
		ID:                   uuid.New(),
		Slug:                 "tiny-block",
		Name:                 "Tiny Block",
		Currency:             "BRL",
		IncludedStorageBytes: 10,
		OveragePolicy:        model.OverageBlock,
		BlockOnOverdue:       true,
		GracePeriodDays:      1,
		IsActive:             true,
	}
	if err := billingRepo.CreatePlan(ctx, tinyPlan); err != nil {
		t.Fatalf("CreatePlan: %v", err)
	}
	if _, err := billingRepo.UpdateAccountAdmin(ctx, u.ID, tinyPlan.ID, model.BillingStatusActive, "", 80); err != nil {
		t.Fatalf("UpdateAccountAdmin: %v", err)
	}
	billingSvc.InvalidateCache(u.ID)

	_, err = client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(bucketName),
		Key:    aws.String("too-big.txt"),
		Body:   bytes.NewReader(bytes.Repeat([]byte("B"), 100)),
	})
	var apiErr smithy.APIError
	if !errors.As(err, &apiErr) || apiErr.ErrorCode() != "QuotaExceeded" {
		t.Fatalf("expected QuotaExceeded on blocked plan write, got: %v", err)
	}
	if _, err := client.ListBuckets(ctx, &s3.ListBucketsInput{}); err != nil {
		t.Fatalf("expected ListBuckets allowed while write-blocked, got: %v", err)
	}

	// Suspend account and verify 402 PaymentRequired on GetObject and PutObject while DeleteObject stays exempt.
	if err := billingRepo.SetAccountStatus(ctx, u.ID, model.BillingStatusSuspended); err != nil {
		t.Fatalf("SetAccountStatus: %v", err)
	}
	billingSvc.InvalidateCache(u.ID)

	_, err = client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(bucketName), Key: aws.String("hello.txt")})
	if !errors.As(err, &apiErr) || apiErr.ErrorCode() != "PaymentRequired" {
		t.Fatalf("expected PaymentRequired on GetObject while suspended, got: %v", err)
	}
	_, err = client.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(bucketName), Key: aws.String("blocked.txt"), Body: bytes.NewReader([]byte("x"))})
	if !errors.As(err, &apiErr) || apiErr.ErrorCode() != "PaymentRequired" {
		t.Fatalf("expected PaymentRequired on PutObject while suspended, got: %v", err)
	}
	if _, err := client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(bucketName), Key: aws.String("hello.txt")}); err != nil {
		t.Fatalf("expected DeleteObject exempt while suspended, got: %v", err)
	}
}

func TestS3CustomDomainDelivery(t *testing.T) {
	env := setupTestEnv(t)
	ctx := context.Background()

	billingRepo := repo.NewBillingRepo(env.pool)
	billingSvc := billing.NewService(env.svc.Cfg, billingRepo, env.svc.Users, env.svc.Audit, env.svc.Cipher)
	if err := billingSvc.Seed(ctx); err != nil {
		t.Fatalf("billingSvc.Seed: %v", err)
	}
	env.svc.Billing = billingSvc
	defer billingSvc.Close()

	client := env.newS3Client(t, env.adminAK, env.adminSK)
	const bucketName = "custom-dom-bkt"
	if _, err := client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(bucketName)}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	bMeta, err := env.svc.Buckets.GetBucketByName(ctx, bucketName)
	if err != nil {
		t.Fatalf("GetBucketByName: %v", err)
	}

	// Upload objects under public/, root secret.txt, denied.txt, and website docs.
	put := func(key, body, ct string) {
		t.Helper()
		if _, err := client.PutObject(ctx, &s3.PutObjectInput{
			Bucket:      aws.String(bucketName),
			Key:         aws.String(key),
			ContentType: aws.String(ct),
			Body:        strings.NewReader(body),
		}); err != nil {
			t.Fatalf("PutObject %s: %v", key, err)
		}
	}
	put("public/app.txt", "0123456789abcdef", "text/plain")
	put("secret.txt", "TOP-SECRET", "text/plain")
	put("public/denied.txt", "BLOCKED", "text/plain")
	put("site/index.html", "<h1>Home</h1>", "text/html")
	put("site/404.html", "<h1>Custom404</h1>", "text/html")

	// Add explicit bucket policy Deny for public/denied.txt and CORS rule.
	policyDoc := `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::` + bucketName + `/public/denied.txt"}]}`
	if err := env.svc.Buckets.UpdateBucketPolicy(ctx, bMeta.ID, json.RawMessage(policyDoc)); err != nil {
		t.Fatalf("UpdateBucketPolicy: %v", err)
	}
	corsDoc := `[{"id":"cdn-cors","allowed_origins":["https://app.cliente.com"],"allowed_methods":["GET","HEAD"],"allowed_headers":["*"]}]`
	if err := env.svc.Buckets.UpdateBucketCORS(ctx, bMeta.ID, json.RawMessage(corsDoc)); err != nil {
		t.Fatalf("UpdateBucketCORS: %v", err)
	}
	webDoc := `{"index_document":"index.html","error_document":"404.html","spa_fallback":true}`
	if err := env.svc.Buckets.UpdateBucketWebsite(ctx, bMeta.ID, json.RawMessage(webDoc)); err != nil {
		t.Fatalf("UpdateBucketWebsite: %v", err)
	}

	// Create objects-mode domain (initially unverified) with prefix public/.
	dom, err := env.svc.CreateBucketDomain(ctx, bMeta, "cdn.cliente.com.br", "public/", model.DomainModeObjects, "public, max-age=3600", false)
	if err != nil {
		t.Fatalf("CreateBucketDomain: %v", err)
	}

	noRedir := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	doHost := func(method, host, rawPath string, headers map[string]string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(method, env.server.URL+rawPath, nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Host = host
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := noRedir.Do(req)
		if err != nil {
			t.Fatalf("%s %s %s: %v", method, host, rawPath, err)
		}
		return resp
	}

	// 1. Unverified domain must NOT route to bucket content.
	rUnv := doHost(http.MethodGet, "cdn.cliente.com.br", "/app.txt", nil)
	_ = rUnv.Body.Close()
	if rUnv.StatusCode == http.StatusOK {
		t.Fatalf("expected unverified domain not to serve bucket object, got 200")
	}

	// 2. Verify domain manually and test GET, Cache-Control, ETag 304, Range 206, CORS, 405, Policy Deny, and traversal block.
	if _, err := env.svc.VerifyBucketDomain(ctx, dom.ID, true); err != nil {
		t.Fatalf("VerifyBucketDomain force: %v", err)
	}

	rGet := doHost(http.MethodGet, "cdn.cliente.com.br", "/app.txt", map[string]string{"Origin": "https://app.cliente.com"})
	body, _ := io.ReadAll(rGet.Body)
	_ = rGet.Body.Close()
	if rGet.StatusCode != http.StatusOK || string(body) != "0123456789abcdef" {
		t.Fatalf("custom domain GET failed: status=%d body=%q", rGet.StatusCode, body)
	}
	if rGet.Header.Get("Cache-Control") != "public, max-age=3600" {
		t.Fatalf("unexpected Cache-Control: %q", rGet.Header.Get("Cache-Control"))
	}
	if rGet.Header.Get("Access-Control-Allow-Origin") != "https://app.cliente.com" {
		t.Fatalf("unexpected CORS header: %q", rGet.Header.Get("Access-Control-Allow-Origin"))
	}
	etag := rGet.Header.Get("ETag")

	// ETag 304
	r304 := doHost(http.MethodGet, "cdn.cliente.com.br", "/app.txt", map[string]string{"If-None-Match": etag})
	_ = r304.Body.Close()
	if r304.StatusCode != http.StatusNotModified {
		t.Fatalf("expected 304 Not Modified, got %d", r304.StatusCode)
	}

	// Range 206
	r206 := doHost(http.MethodGet, "cdn.cliente.com.br", "/app.txt", map[string]string{"Range": "bytes=2-5"})
	pBody, _ := io.ReadAll(r206.Body)
	_ = r206.Body.Close()
	if r206.StatusCode != http.StatusPartialContent || string(pBody) != "2345" {
		t.Fatalf("expected 206 '2345', got status=%d body=%q", r206.StatusCode, pBody)
	}

	// OPTIONS preflight
	rOpt := doHost(http.MethodOptions, "cdn.cliente.com.br", "/app.txt", map[string]string{
		"Origin":                        "https://app.cliente.com",
		"Access-Control-Request-Method": "GET",
	})
	_ = rOpt.Body.Close()
	if rOpt.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on CORS OPTIONS, got %d", rOpt.StatusCode)
	}

	// Method not allowed (PUT)
	rPut := doHost(http.MethodPut, "cdn.cliente.com.br", "/app.txt", nil)
	_ = rPut.Body.Close()
	if rPut.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on PUT, got %d", rPut.StatusCode)
	}

	// Explicit Bucket Policy Deny -> 403
	rDeny := doHost(http.MethodGet, "cdn.cliente.com.br", "/denied.txt", nil)
	_ = rDeny.Body.Close()
	if rDeny.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on policy-denied object, got %d", rDeny.StatusCode)
	}

	// Path traversal "../secret.txt" tested directly against ServeHTTP so client doesn't normalize it.
	s3Handler := s3api.NewServer(env.svc)
	travReq := httptest.NewRequest(http.MethodGet, "http://cdn.cliente.com.br/../secret.txt", nil)
	travReq.Host = "cdn.cliente.com.br"
	travRec := httptest.NewRecorder()
	s3Handler.ServeHTTP(travRec, travReq)
	if travRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on ../secret.txt traversal, got %d body=%q", travRec.Code, travRec.Body.String())
	}

	// 3. ForceHTTPS -> 301 redirect.
	if _, err := env.svc.UpdateBucketDomain(ctx, dom.ID, "public/", model.DomainModeObjects, "public, max-age=3600", true); err != nil {
		t.Fatalf("UpdateBucketDomain force_https: %v", err)
	}
	r301 := doHost(http.MethodGet, "cdn.cliente.com.br", "/app.txt", nil)
	_ = r301.Body.Close()
	if r301.StatusCode != http.StatusMovedPermanently || r301.Header.Get("Location") != "https://cdn.cliente.com.br/app.txt" {
		t.Fatalf("expected 301 redirect to https, got status=%d loc=%q", r301.StatusCode, r301.Header.Get("Location"))
	}

	// 4. Website mode with prefix site/ serves index.html on root and SPA fallback on missing route.
	siteDom, err := env.svc.CreateBucketDomain(ctx, bMeta, "www.cliente.com.br", "site/", model.DomainModeWebsite, "", false)
	if err != nil {
		t.Fatalf("CreateBucketDomain site: %v", err)
	}
	if _, err := env.svc.VerifyBucketDomain(ctx, siteDom.ID, true); err != nil {
		t.Fatalf("VerifyBucketDomain site: %v", err)
	}
	rSite := doHost(http.MethodGet, "www.cliente.com.br", "/", nil)
	sBody, _ := io.ReadAll(rSite.Body)
	_ = rSite.Body.Close()
	if rSite.StatusCode != http.StatusOK || string(sBody) != "<h1>Home</h1>" {
		t.Fatalf("website root failed: status=%d body=%q", rSite.StatusCode, sBody)
	}
	rSPA := doHost(http.MethodGet, "www.cliente.com.br", "/dashboard/overview", nil)
	spaBody, _ := io.ReadAll(rSPA.Body)
	_ = rSPA.Body.Close()
	if rSPA.StatusCode != http.StatusOK || string(spaBody) != "<h1>Home</h1>" {
		t.Fatalf("website SPA fallback failed: status=%d body=%q", rSPA.StatusCode, spaBody)
	}

	// 5. Billing metering recorded egress & Class B reads.
	if err := billingSvc.Flush(ctx); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	start, end := billing.MonthBounds(time.Now().UTC())
	sum, err := billingRepo.GetUsageSummary(ctx, env.admin.ID, start, end)
	if err != nil {
		t.Fatalf("GetUsageSummary: %v", err)
	}
	if sum.EgressBytes < 16+4+13 || sum.ClassBOps < 3 {
		t.Fatalf("expected custom domain egress & Class B metered, got egress=%d classB=%d", sum.EgressBytes, sum.ClassBOps)
	}

	// 6. Suspended owner returns 402 PaymentRequired on custom domain.
	if _, err := billingRepo.EnsureAccount(ctx, env.admin.ID, true); err != nil {
		t.Fatalf("EnsureAccount: %v", err)
	}
	if err := billingRepo.SetAccountStatus(ctx, env.admin.ID, model.BillingStatusSuspended); err != nil {
		t.Fatalf("SetAccountStatus: %v", err)
	}
	billingSvc.InvalidateCache(env.admin.ID)
	r402 := doHost(http.MethodGet, "www.cliente.com.br", "/", nil)
	_ = r402.Body.Close()
	if r402.StatusCode != http.StatusPaymentRequired {
		t.Fatalf("expected 402 PaymentRequired when owner suspended, got %d", r402.StatusCode)
	}
}



