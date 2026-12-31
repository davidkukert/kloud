package s3api_test

import (
	"bytes"
	"context"
	"errors"
	"io"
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
	"github.com/davidkukert/kloud/internal/config"
	"github.com/davidkukert/kloud/internal/crypto"
	"github.com/davidkukert/kloud/internal/db"
	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/repo"
	"github.com/davidkukert/kloud/internal/s3api"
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
	_, err = pool.Exec(ctx, `TRUNCATE TABLE multipart_parts, multipart_uploads, objects, buckets, sessions, access_keys, users CASCADE`)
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

	svc := service.NewStorageService(
		cfg, cipher, store,
		repo.NewUserRepo(pool),
		repo.NewBucketRepo(pool),
		repo.NewObjectRepo(pool),
		repo.NewMultipartRepo(pool),
	)
	if err := svc.Bootstrap(ctx); err != nil {
		pool.Close()
		t.Fatalf("Bootstrap: %v", err)
	}
	admin, err := svc.Users.GetUserByUsernameOrEmail(ctx, "admin")
	if err != nil {
		pool.Close()
		t.Fatalf("get admin: %v", err)
	}
	ak, sk, err := svc.CreateAccessKey(ctx, admin.ID, "test-admin")
	if err != nil {
		pool.Close()
		t.Fatalf("CreateAccessKey: %v", err)
	}

	ts := httptest.NewServer(s3api.NewServer(svc))
	cfg.S3PublicURL = ts.URL

	t.Cleanup(func() {
		ts.Close()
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
