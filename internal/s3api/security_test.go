package s3api_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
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
	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/s3api"
	"github.com/davidkukert/kloud/internal/s3auth"
	"github.com/google/uuid"
)

func newClientForCreds(t *testing.T, endpoint, ak, sk string) *s3.Client {
	t.Helper()
	cfg, err := awsconfig.LoadDefaultConfig(context.Background(),
		awsconfig.WithRegion("us-east-1"),
		awsconfig.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(ak, sk, "")),
	)
	if err != nil {
		t.Fatalf("aws config: %v", err)
	}
	return s3.NewFromConfig(cfg, func(o *s3.Options) {
		o.BaseEndpoint = aws.String(endpoint)
		o.UsePathStyle = true
	})
}

func isHTTPStatus(err error, want int) bool {
	if err == nil {
		return false
	}
	var respErr interface{ HTTPStatusCode() int }
	if errors.As(err, &respErr) {
		return respErr.HTTPStatusCode() == want
	}
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		return false
	}
	return false
}

func TestS3Security_KeyPrefixAndDeveloperRBAC(t *testing.T) {
	env := setupTestEnv(t)
	ctx := context.Background()

	// Create team owner and developer user in a team organization.
	owner := &model.User{ID: uuid.New(), Username: "owner1", Email: "owner1@test.local", PasswordHash: "x", Role: model.RoleUser, IsActive: true}
	dev := &model.User{ID: uuid.New(), Username: "dev1", Email: "dev1@test.local", PasswordHash: "x", Role: model.RoleUser, IsActive: true}
	if err := env.svc.Users.CreateUser(ctx, owner); err != nil {
		t.Fatalf("create owner: %v", err)
	}
	if err := env.svc.Users.CreateUser(ctx, dev); err != nil {
		t.Fatalf("create dev: %v", err)
	}
	org := &model.Organization{ID: uuid.New(), Name: "SecOrg", Slug: "sec-org", IsPersonal: false, OwnerUserID: owner.ID}
	if err := env.svc.Orgs.CreateOrg(ctx, org); err != nil {
		t.Fatalf("create org: %v", err)
	}
	if err := env.svc.Orgs.UpsertMember(ctx, org.ID, dev.ID, model.OrgRoleDeveloper); err != nil {
		t.Fatalf("add dev member: %v", err)
	}
	bucket, err := env.svc.CreateBucketInOrg(ctx, "sec-team-bkt", owner.ID, org.ID, "us-east-1", false, false, "", 0)
	if err != nil {
		t.Fatalf("create bucket: %v", err)
	}
	if _, _, err := env.svc.PutObject(ctx, bucket, "team-a/ok.txt", strings.NewReader("a"), "text/plain", nil); err != nil {
		t.Fatalf("put team-a: %v", err)
	}
	if _, _, err := env.svc.PutObject(ctx, bucket, "team-b/secret.txt", strings.NewReader("b"), "text/plain", nil); err != nil {
		t.Fatalf("put team-b: %v", err)
	}

	// Access key scoped to prefix "team-a/" must only list "team-a/".
	ownerAK, ownerSK, err := env.svc.CreateScopedAccessKeyInOrg(ctx, owner.ID, org.ID, "prefix-scoped", nil, "team-a/", model.KeyPermReadWrite, nil)
	if err != nil {
		t.Fatalf("create scoped key: %v", err)
	}
	scopedCli := newClientForCreds(t, env.server.URL, ownerAK.AccessKeyID, ownerSK)
	if _, err := scopedCli.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: aws.String(bucket.Name)}); !isHTTPStatus(err, http.StatusForbidden) {
		t.Fatalf("expected 403 listing empty prefix with AllowedPrefix=team-a/, got %v", err)
	}
	if _, err := scopedCli.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: aws.String(bucket.Name), Prefix: aws.String("team-b/")}); !isHTTPStatus(err, http.StatusForbidden) {
		t.Fatalf("expected 403 listing team-b/ with AllowedPrefix=team-a/, got %v", err)
	}
	listOK, err := scopedCli.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: aws.String(bucket.Name), Prefix: aws.String("team-a/")})
	if err != nil || len(listOK.Contents) != 1 || aws.ToString(listOK.Contents[0].Key) != "team-a/ok.txt" {
		t.Fatalf("expected 200 listing team-a/, got res=%+v err=%v", listOK, err)
	}

	// Developer S3 key must be denied bucket admin actions (PutBucketPolicy, PutBucketVersioning, PutBucketAcl, DeleteBucket).
	devAK, devSK, err := env.svc.CreateScopedAccessKeyInOrg(ctx, dev.ID, org.ID, "dev-key", nil, "", model.KeyPermReadWrite, nil)
	if err != nil {
		t.Fatalf("create dev key: %v", err)
	}
	devCli := newClientForCreds(t, env.server.URL, devAK.AccessKeyID, devSK)
	if _, err := devCli.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(bucket.Name), Key: aws.String("dev.txt"), Body: strings.NewReader("hi")}); err != nil {
		t.Fatalf("expected developer PutObject to succeed, got %v", err)
	}
	if _, err := devCli.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{
		Bucket:                  aws.String(bucket.Name),
		VersioningConfiguration: &types.VersioningConfiguration{Status: types.BucketVersioningStatusEnabled},
	}); !isHTTPStatus(err, http.StatusForbidden) {
		t.Fatalf("expected developer PutBucketVersioning 403, got %v", err)
	}
	if _, err := devCli.PutBucketAcl(ctx, &s3.PutBucketAclInput{Bucket: aws.String(bucket.Name), ACL: types.BucketCannedACLPublicRead}); !isHTTPStatus(err, http.StatusForbidden) {
		t.Fatalf("expected developer PutBucketAcl 403, got %v", err)
	}
	policyDoc := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::` + bucket.Name + `/*"}]}`
	if _, err := devCli.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{Bucket: aws.String(bucket.Name), Policy: aws.String(policyDoc)}); !isHTTPStatus(err, http.StatusForbidden) {
		t.Fatalf("expected developer PutBucketPolicy 403, got %v", err)
	}
	if _, err := devCli.DeleteBucket(ctx, &s3.DeleteBucketInput{Bucket: aws.String(bucket.Name)}); !isHTTPStatus(err, http.StatusForbidden) {
		t.Fatalf("expected developer DeleteBucket 403, got %v", err)
	}
}

func TestS3Security_WebsiteDenyNosniffAndTrustedProto(t *testing.T) {
	env := setupTestEnvWithConfig(t, func(c *config.Config) {
		c.WebsiteDomain = "web.kloud.test"
		c.TrustedProxies = []string{"127.0.0.1/32"}
	})
	ctx := context.Background()

	bucket, err := env.svc.CreateBucket(ctx, "site-sec", env.admin.ID, "us-east-1", true)
	if err != nil {
		t.Fatalf("create bucket: %v", err)
	}
	if err := env.svc.Buckets.UpdateBucketWebsite(ctx, bucket.ID, []byte(`{"index_document":"index.html"}`)); err != nil {
		t.Fatalf("update website: %v", err)
	}
	if _, _, err := env.svc.PutObject(ctx, bucket, "index.html", strings.NewReader("<h1>ok</h1>"), "text/html", nil); err != nil {
		t.Fatalf("put index.html: %v", err)
	}
	if _, _, err := env.svc.PutObject(ctx, bucket, "private.html", strings.NewReader("secret"), "text/html", nil); err != nil {
		t.Fatalf("put private.html: %v", err)
	}
	denyPol := `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::site-sec/private.html"}]}`
	if err := env.svc.Buckets.UpdateBucketPolicy(ctx, bucket.ID, []byte(denyPol)); err != nil {
		t.Fatalf("update policy: %v", err)
	}

	reqOK, _ := http.NewRequest(http.MethodGet, env.server.URL+"/index.html", nil)
	reqOK.Host = "site-sec.web.kloud.test"
	respOK, err := http.DefaultClient.Do(reqOK)
	if err != nil {
		t.Fatalf("get website index: %v", err)
	}
	_ = respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK || respOK.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("expected 200 + nosniff on website index, got status=%d header=%q", respOK.StatusCode, respOK.Header.Get("X-Content-Type-Options"))
	}

	reqDeny, _ := http.NewRequest(http.MethodGet, env.server.URL+"/private.html", nil)
	reqDeny.Host = "site-sec.web.kloud.test"
	respDeny, err := http.DefaultClient.Do(reqDeny)
	if err != nil {
		t.Fatalf("get denied website object: %v", err)
	}
	_ = respDeny.Body.Close()
	if respDeny.StatusCode != http.StatusForbidden {
		t.Fatalf("expected explicit Deny policy to return 403 on static website, got %d", respDeny.StatusCode)
	}

	// Custom domain force_https must ignore X-Forwarded-Proto from untrusted remote IP.
	dom := &model.BucketDomain{
		ID:                uuid.New(),
		BucketID:          bucket.ID,
		Domain:            "cdn.sec.test",
		VerificationToken: "tok",
		VerifyRecordName:  "_kloud-verify.cdn.sec.test",
		IsVerified:        true,
		ForceHTTPS:        true,
		Mode:              model.DomainModeWebsite,
	}
	if err := env.svc.Domains.CreateDomain(ctx, dom); err != nil {
		t.Fatalf("create domain: %v", err)
	}
	if _, err := env.pool.Exec(ctx, `UPDATE bucket_domains SET is_verified = true, verified_at = NOW() WHERE id = $1`, dom.ID); err != nil {
		t.Fatalf("verify domain: %v", err)
	}
	env.svc.InvalidateDomainCache()
	strictHandler := s3api.NewServer(env.svc)
	// Override trusted proxies to empty by instantiating with untrusted config.
	untrustedCfg := *env.svc.Cfg
	untrustedCfg.TrustedProxies = nil
	oldProxies := env.svc.Cfg.TrustedProxies
	env.svc.Cfg.TrustedProxies = nil
	untrustedHandler := s3api.NewServer(env.svc)
	env.svc.Cfg.TrustedProxies = oldProxies
	_ = strictHandler

	rec := httptest.NewRecorder()
	rSpoof := httptest.NewRequest(http.MethodGet, "http://cdn.sec.test/index.html", nil)
	rSpoof.RemoteAddr = "203.0.113.55:1234"
	rSpoof.Header.Set("X-Forwarded-Proto", "https")
	untrustedHandler.ServeHTTP(rec, rSpoof)
	if rec.Code != http.StatusMovedPermanently {
		t.Fatalf("expected 301 redirect ignoring spoofed X-Forwarded-Proto from untrusted IP, got %d", rec.Code)
	}
}

func TestS3Security_ResponseOverridesAndPostRedirectAndWormAndMultipartQuota(t *testing.T) {
	env := setupTestEnv(t)
	ctx := context.Background()

	bucket, err := env.svc.CreateBucket(ctx, "hard-bkt", env.admin.ID, "us-east-1", true)
	if err != nil {
		t.Fatalf("create bucket: %v", err)
	}
	if _, _, err := env.svc.PutObject(ctx, bucket, "doc.txt", strings.NewReader("plain text"), "text/plain", nil); err != nil {
		t.Fatalf("put doc.txt: %v", err)
	}

	// Anonymous public GET must ignore response-content-type / disposition overrides.
	pubResp, err := http.Get(env.server.URL + "/hard-bkt/doc.txt?response-content-type=text/html&response-content-disposition=attachment")
	if err != nil {
		t.Fatalf("anon get: %v", err)
	}
	_ = pubResp.Body.Close()
	if ct := pubResp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("expected anonymous override ignored (text/plain), got %q", ct)
	}

	// Authenticated presigned GET with CRLF in response-content-type must ignore header injection.
	signedCRLF, err := s3auth.GeneratePresignedURL(s3auth.PresignOptions{
		Endpoint:    env.server.URL,
		Method:      http.MethodGet,
		Bucket:      bucket.Name,
		Key:         "doc.txt",
		Region:      "us-east-1",
		AccessKeyID: env.adminAK,
		SecretKey:   env.adminSK,
		Expires:     5 * time.Minute,
		QueryParams: map[string]string{
			"response-content-type": "text/plain\r\nX-Injected: evil",
		},
	})
	if err != nil {
		t.Fatalf("presign CRLF: %v", err)
	}
	crlfResp, err := http.Get(signedCRLF)
	if err != nil {
		t.Fatalf("get CRLF presign: %v", err)
	}
	_ = crlfResp.Body.Close()
	if crlfResp.Header.Get("X-Injected") != "" || !strings.HasPrefix(crlfResp.Header.Get("Content-Type"), "text/plain") {
		t.Fatalf("unexpected CRLF override response headers: %+v", crlfResp.Header)
	}

	// Presigned POST: uncovered redirect field rejected; javascript: redirect rejected.
	sendPost := func(fields map[string]string) *http.Response {
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		for k, v := range fields {
			_ = mw.WriteField(k, v)
		}
		fw, _ := mw.CreateFormFile("file", "f.txt")
		_, _ = fw.Write([]byte("abc"))
		_ = mw.Close()
		req, _ := http.NewRequest(http.MethodPost, env.server.URL+"/hard-bkt", &body)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("post object: %v", err)
		}
		return resp
	}
	uncovered, _ := s3auth.GeneratePresignedPost(s3auth.PresignedPostOptions{
		Bucket: "hard-bkt", Key: "u1.txt", Region: "us-east-1", AccessKeyID: env.adminAK, SecretKey: env.adminSK, Expires: 5 * time.Minute,
	})
	uncovered["success_action_redirect"] = "https://evil.example/cb"
	rUncov := sendPost(uncovered)
	_ = rUncov.Body.Close()
	if rUncov.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for uncovered success_action_redirect, got %d", rUncov.StatusCode)
	}
	jsFields, _ := s3auth.GeneratePresignedPost(s3auth.PresignedPostOptions{
		Bucket: "hard-bkt", Key: "u2.txt", Region: "us-east-1", AccessKeyID: env.adminAK, SecretKey: env.adminSK, Expires: 5 * time.Minute,
		SuccessActionRedirect: "javascript:alert(1)",
	})
	rJS := sendPost(jsFields)
	_ = rJS.Body.Close()
	if rJS.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for javascript: success_action_redirect, got %d", rJS.StatusCode)
	}

	// Object Lock: cannot suspend versioning; cannot shorten GOVERNANCE retention without bypass header.
	wormBkt, err := env.svc.CreateBucketInOrg(ctx, "worm-sec", env.admin.ID, env.admin.ID, "us-east-1", false, true, "", 0)
	if err != nil {
		t.Fatalf("create worm bucket: %v", err)
	}
	cli := newClientForCreds(t, env.server.URL, env.adminAK, env.adminSK)
	if _, err := cli.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{
		Bucket:                  aws.String(wormBkt.Name),
		VersioningConfiguration: &types.VersioningConfiguration{Status: types.BucketVersioningStatusSuspended},
	}); !isHTTPStatus(err, http.StatusBadRequest) {
		t.Fatalf("expected 400 suspending versioning on Object Lock bucket, got %v", err)
	}
	if _, err := cli.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(wormBkt.Name), Key: aws.String("rec.bin"), Body: strings.NewReader("worm")}); err != nil {
		t.Fatalf("put worm obj: %v", err)
	}
	later := time.Now().UTC().Add(48 * time.Hour)
	sooner := time.Now().UTC().Add(2 * time.Hour)
	if _, err := cli.PutObjectRetention(ctx, &s3.PutObjectRetentionInput{
		Bucket: aws.String(wormBkt.Name),
		Key:    aws.String("rec.bin"),
		Retention: &types.ObjectLockRetention{
			Mode:            types.ObjectLockRetentionModeGovernance,
			RetainUntilDate: aws.Time(later),
		},
	}); err != nil {
		t.Fatalf("set governance retention: %v", err)
	}
	if _, err := cli.PutObjectRetention(ctx, &s3.PutObjectRetentionInput{
		Bucket: aws.String(wormBkt.Name),
		Key:    aws.String("rec.bin"),
		Retention: &types.ObjectLockRetention{
			Mode:            types.ObjectLockRetentionModeGovernance,
			RetainUntilDate: aws.Time(sooner),
		},
	}); !isHTTPStatus(err, http.StatusForbidden) {
		t.Fatalf("expected 403 shortening GOVERNANCE retention without bypass header, got %v", err)
	}
	if _, err := cli.PutObjectRetention(ctx, &s3.PutObjectRetentionInput{
		Bucket:                    aws.String(wormBkt.Name),
		Key:                       aws.String("rec.bin"),
		BypassGovernanceRetention: aws.Bool(true),
		Retention: &types.ObjectLockRetention{
			Mode:            types.ObjectLockRetentionModeGovernance,
			RetainUntilDate: aws.Time(sooner),
		},
	}); err != nil {
		t.Fatalf("expected bypass header to shorten GOVERNANCE retention, got %v", err)
	}

	// Multipart UploadPart must enforce bucket quota including pending parts.
	quotaBkt, err := env.svc.CreateBucketInOrg(ctx, "mp-quota-bkt", env.admin.ID, env.admin.ID, "us-east-1", false, false, "", 100)
	if err != nil {
		t.Fatalf("create quota bucket: %v", err)
	}
	mp, err := cli.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket: aws.String(quotaBkt.Name),
		Key:    aws.String("big.bin"),
	})
	if err != nil {
		t.Fatalf("init multipart: %v", err)
	}
	if _, err := cli.UploadPart(ctx, &s3.UploadPartInput{
		Bucket:     aws.String(quotaBkt.Name),
		Key:        aws.String("big.bin"),
		UploadId:   mp.UploadId,
		PartNumber: aws.Int32(1),
		Body:       bytes.NewReader(bytes.Repeat([]byte("x"), 60)),
	}); err != nil {
		t.Fatalf("part 1 (60/100 bytes) failed: %v", err)
	}
	if _, err := cli.UploadPart(ctx, &s3.UploadPartInput{
		Bucket:     aws.String(quotaBkt.Name),
		Key:        aws.String("big.bin"),
		UploadId:   mp.UploadId,
		PartNumber: aws.Int32(2),
		Body:       bytes.NewReader(bytes.Repeat([]byte("y"), 60)),
	}); !isHTTPStatus(err, http.StatusBadRequest) {
		t.Fatalf("expected 400 QuotaExceeded on part 2 (120/100 bytes), got %v", err)
	}
	// Ensure response body is cleanly readable/closed in case of unexpected non-nil error.
	_ = io.Discard
}
