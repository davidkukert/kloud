package s3api_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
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
	"github.com/davidkukert/kloud/internal/billing"
	"github.com/davidkukert/kloud/internal/config"
	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/replication"
	"github.com/davidkukert/kloud/internal/repo"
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

func TestS3Security_Round2Regressions(t *testing.T) {
	env := setupTestEnvWithConfig(t, func(c *config.Config) {
		c.WebsiteDomain = "web.kloud.test"
		c.MaxUploadSize = 512
	})
	ctx := context.Background()
	adminCli := newClientForCreds(t, env.server.URL, env.adminAK, env.adminSK)

	// 1. HeadBucket succeeds for both read and readwrite keys with AllowedPrefix.
	for _, bName := range []string{"hb-allow", "hb-deny"} {
		if _, err := adminCli.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(bName)}); err != nil {
			t.Fatalf("create %s: %v", bName, err)
		}
	}
	for _, perm := range []string{model.KeyPermRead, model.KeyPermReadWrite} {
		skObj, skPlain, err := env.svc.CreateScopedAccessKeyInOrg(ctx, env.admin.ID, env.admin.ID, "hb-"+perm, []string{"hb-allow"}, "allowed/", perm, nil)
		if err != nil {
			t.Fatalf("CreateScopedAccessKeyInOrg(%s): %v", perm, err)
		}
		scCli := newClientForCreds(t, env.server.URL, skObj.AccessKeyID, skPlain)
		if _, err := scCli.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: aws.String("hb-allow")}); err != nil {
			t.Fatalf("perm=%s HeadBucket(hb-allow) failed: %v", perm, err)
		}
		if _, err := scCli.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: aws.String("hb-deny")}); !isHTTPStatus(err, http.StatusForbidden) {
			t.Fatalf("perm=%s HeadBucket(hb-deny) expected 403, got %v", perm, err)
		}
		if _, err := scCli.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: aws.String("hb-allow"), Prefix: aws.String("")}); !isHTTPStatus(err, http.StatusForbidden) {
			t.Fatalf("perm=%s ListObjectsV2(empty prefix) expected 403, got %v", perm, err)
		}
		if _, err := scCli.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: aws.String("hb-allow"), Prefix: aws.String("allowed/")}); err != nil {
			t.Fatalf("perm=%s ListObjectsV2(allowed/) failed: %v", perm, err)
		}
	}

	// 2. PutBucketObjectLockConfiguration via S3 auto-enables versioning.
	lockBkt := "s3-lock-auto"
	if _, err := adminCli.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(lockBkt)}); err != nil {
		t.Fatalf("create lockBkt: %v", err)
	}
	if _, err := adminCli.PutObjectLockConfiguration(ctx, &s3.PutObjectLockConfigurationInput{
		Bucket: aws.String(lockBkt),
		ObjectLockConfiguration: &types.ObjectLockConfiguration{
			ObjectLockEnabled: types.ObjectLockEnabledEnabled,
		},
	}); err != nil {
		t.Fatalf("PutObjectLockConfiguration: %v", err)
	}
	verOut, err := adminCli.GetBucketVersioning(ctx, &s3.GetBucketVersioningInput{Bucket: aws.String(lockBkt)})
	if err != nil || verOut.Status != types.BucketVersioningStatusEnabled {
		t.Fatalf("expected versioning auto-enabled after PutObjectLockConfiguration, got status=%q err=%v", verOut.Status, err)
	}

	// WORM lock blocks DeleteObject (without versionId) and PutObject overwrite in unversioned bucket.
	unverBkt, err := env.svc.CreateBucket(ctx, "unver-worm", env.admin.ID, "us-east-1", false)
	if err != nil {
		t.Fatalf("create unverBkt: %v", err)
	}
	retainFuture := time.Now().UTC().Add(24 * time.Hour)
	if _, _, err := env.svc.PutObjectFull(ctx, unverBkt, "keep.txt", strings.NewReader("immutable"), "text/plain", nil, nil, "", model.RetentionCompliance, &retainFuture, false); err != nil {
		t.Fatalf("PutObjectFull compliance: %v", err)
	}
	if _, err := adminCli.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(unverBkt.Name), Key: aws.String("keep.txt")}); !isHTTPStatus(err, http.StatusForbidden) {
		t.Fatalf("expected 403 deleting locked unversioned object without versionId, got %v", err)
	}
	if _, err := adminCli.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(unverBkt.Name), Key: aws.String("keep.txt"), Body: strings.NewReader("overwrite")}); !isHTTPStatus(err, http.StatusForbidden) {
		t.Fatalf("expected 403 overwriting locked unversioned object, got %v", err)
	}

	// 3. Bucket Policy Deny on s3:DeleteObjectVersion blocks versioned deletes while allowing delete markers.
	polBkt := "deny-delver"
	if _, err := adminCli.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(polBkt)}); err != nil {
		t.Fatalf("create polBkt: %v", err)
	}
	if _, err := adminCli.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{
		Bucket:                  aws.String(polBkt),
		VersioningConfiguration: &types.VersioningConfiguration{Status: types.BucketVersioningStatusEnabled},
	}); err != nil {
		t.Fatalf("enable versioning on polBkt: %v", err)
	}
	putV, err := adminCli.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(polBkt), Key: aws.String("v.txt"), Body: strings.NewReader("v1")})
	if err != nil {
		t.Fatalf("put v.txt: %v", err)
	}
	polDoc := `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:DeleteObjectVersion","Resource":"arn:aws:s3:::deny-delver/*"}]}`
	if _, err := adminCli.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{Bucket: aws.String(polBkt), Policy: aws.String(polDoc)}); err != nil {
		t.Fatalf("put policy: %v", err)
	}
	if _, err := adminCli.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(polBkt), Key: aws.String("v.txt"), VersionId: putV.VersionId}); !isHTTPStatus(err, http.StatusForbidden) {
		t.Fatalf("expected 403 on DeleteObject(versionId) denied by s3:DeleteObjectVersion, got %v", err)
	}
	bulkDel, err := adminCli.DeleteObjects(ctx, &s3.DeleteObjectsInput{
		Bucket: aws.String(polBkt),
		Delete: &types.Delete{Objects: []types.ObjectIdentifier{{Key: aws.String("v.txt"), VersionId: putV.VersionId}}},
	})
	if err != nil || len(bulkDel.Errors) != 1 || aws.ToString(bulkDel.Errors[0].Code) != "AccessDenied" {
		t.Fatalf("expected DeleteObjects(versionId) AccessDenied, got err=%v errors=%+v", err, bulkDel.Errors)
	}
	if _, err := adminCli.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(polBkt), Key: aws.String("v.txt")}); err != nil {
		t.Fatalf("expected unversioned delete (delete marker) to succeed, got %v", err)
	}

	// 4. UploadPart rejects bad Content-MD5 and bad X-Amz-Content-Sha256; retry doesn't double-count quota.
	mpBkt, err := env.svc.CreateBucketInOrg(ctx, "mp-round2", env.admin.ID, env.admin.ID, "us-east-1", false, false, "", 100)
	if err != nil {
		t.Fatalf("create mpBkt: %v", err)
	}
	mp, err := adminCli.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{Bucket: aws.String(mpBkt.Name), Key: aws.String("p.bin")})
	if err != nil {
		t.Fatalf("init mp: %v", err)
	}
	sendRawPart := func(body []byte, extraHeaders map[string]string) int {
		u := env.server.URL + "/" + mpBkt.Name + "/p.bin?partNumber=1&uploadId=" + aws.ToString(mp.UploadId)
		req, _ := http.NewRequest(http.MethodPut, u, bytes.NewReader(body))
		sum := sha256.Sum256(body)
		req.Header.Set("X-Amz-Content-Sha256", hex.EncodeToString(sum[:]))
		now := time.Now().UTC()
		req.Header.Set("X-Amz-Date", now.Format(s3auth.TimeFormat))
		for k, v := range extraHeaders {
			req.Header.Set(k, v)
		}
		if err := signSimpleV4(req, env.adminAK, env.adminSK, "us-east-1", now); err != nil {
			t.Fatalf("sign raw part: %v", err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("do raw part: %v", err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	badMD5 := base64.StdEncoding.EncodeToString(md5.New().Sum(nil))
	if st := sendRawPart([]byte("hello world"), map[string]string{"Content-MD5": badMD5}); st != http.StatusBadRequest {
		t.Fatalf("expected 400 BadDigest for bad Content-MD5 on UploadPart, got %d", st)
	}
	if st := sendRawPart([]byte("hello world"), map[string]string{"X-Amz-Content-Sha256": strings.Repeat("0", 64)}); st != http.StatusBadRequest {
		t.Fatalf("expected 400 XAmzContentSHA256Mismatch on UploadPart, got %d", st)
	}
	// Retrying part 1 (60 bytes twice on a 100-byte quota bucket) must succeed.
	for i := 0; i < 2; i++ {
		if _, err := adminCli.UploadPart(ctx, &s3.UploadPartInput{
			Bucket: aws.String(mpBkt.Name), Key: aws.String("p.bin"), UploadId: mp.UploadId, PartNumber: aws.Int32(1),
			Body: bytes.NewReader(bytes.Repeat([]byte("a"), 60)),
		}); err != nil {
			t.Fatalf("retry UploadPart attempt %d failed (quota double-counted?): %v", i+1, err)
		}
	}

	// 5. PutObject exceeding MaxUploadSize returns 400 EntityTooLarge (not 500).
	_, err = adminCli.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(polBkt), Key: aws.String("too-big.bin"),
		Body: bytes.NewReader(bytes.Repeat([]byte("B"), 1024)),
	})
	var apiErr smithy.APIError
	if !errors.As(err, &apiErr) || apiErr.ErrorCode() != "EntityTooLarge" || !isHTTPStatus(err, http.StatusBadRequest) {
		t.Fatalf("expected 400 EntityTooLarge, got %v", err)
	}

	// 6. Custom domain on private bucket (CDN model) returns 200 + nosniff, honors Deny, reserves S3PublicURL host.
	cdnBkt, err := env.svc.CreateBucket(ctx, "cdn-priv", env.admin.ID, "us-east-1", false)
	if err != nil {
		t.Fatalf("create cdnBkt: %v", err)
	}
	if _, _, err := env.svc.PutObject(ctx, cdnBkt, "asset.txt", strings.NewReader("cdn-ok"), "text/plain", nil); err != nil {
		t.Fatalf("put asset.txt: %v", err)
	}
	if _, _, err := env.svc.PutObject(ctx, cdnBkt, "secret.txt", strings.NewReader("denied"), "text/plain", nil); err != nil {
		t.Fatalf("put secret.txt: %v", err)
	}
	denySecret := `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::cdn-priv/secret.txt"}]}`
	if err := env.svc.Buckets.UpdateBucketPolicy(ctx, cdnBkt.ID, []byte(denySecret)); err != nil {
		t.Fatalf("policy cdnBkt: %v", err)
	}
	dom := &model.BucketDomain{
		ID: uuid.New(), BucketID: cdnBkt.ID, Domain: "assets.cdn-priv.test",
		VerificationToken: "tok", VerifyRecordName: "_kloud-verify.assets.cdn-priv.test",
		IsVerified: true, Mode: model.DomainModeObjects,
	}
	if err := env.svc.Domains.CreateDomain(ctx, dom); err != nil {
		t.Fatalf("create domain: %v", err)
	}
	if _, err := env.pool.Exec(ctx, `UPDATE bucket_domains SET is_verified = true, verified_at = NOW() WHERE id = $1`, dom.ID); err != nil {
		t.Fatalf("verify domain: %v", err)
	}
	env.svc.InvalidateDomainCache()
	cdnReq, _ := http.NewRequest(http.MethodGet, env.server.URL+"/asset.txt", nil)
	cdnReq.Host = "assets.cdn-priv.test"
	cdnResp, err := http.DefaultClient.Do(cdnReq)
	if err != nil {
		t.Fatalf("cdn get: %v", err)
	}
	cdnBody, _ := io.ReadAll(cdnResp.Body)
	_ = cdnResp.Body.Close()
	if cdnResp.StatusCode != http.StatusOK || string(cdnBody) != "cdn-ok" || cdnResp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("unexpected CDN response: status=%d nosniff=%q body=%q", cdnResp.StatusCode, cdnResp.Header.Get("X-Content-Type-Options"), string(cdnBody))
	}
	denyReq, _ := http.NewRequest(http.MethodGet, env.server.URL+"/secret.txt", nil)
	denyReq.Host = "assets.cdn-priv.test"
	denyResp, _ := http.DefaultClient.Do(denyReq)
	_ = denyResp.Body.Close()
	if denyResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for policy-denied CDN object, got %d", denyResp.StatusCode)
	}
	env.svc.Cfg.S3PublicURL = "https://s3-public.kloud.test"
	if err := env.svc.ValidateDomainNotReserved("s3-public.kloud.test"); err == nil {
		t.Fatal("expected ValidateDomainNotReserved to reject KLOUD_S3_PUBLIC_URL hostname")
	}

	// 7. Static website HEAD returns 200, Content-Length, and empty body.
	if err := env.svc.Buckets.UpdateBucketWebsite(ctx, cdnBkt.ID, []byte(`{"index_document":"asset.txt"}`)); err != nil {
		t.Fatalf("update website: %v", err)
	}
	headReq, _ := http.NewRequest(http.MethodHead, env.server.URL+"/", nil)
	headReq.Host = "cdn-priv.web.kloud.test"
	headResp, err := http.DefaultClient.Do(headReq)
	if err != nil {
		t.Fatalf("website HEAD: %v", err)
	}
	headBody, _ := io.ReadAll(headResp.Body)
	_ = headResp.Body.Close()
	if headResp.StatusCode != http.StatusOK || headResp.Header.Get("Content-Length") != "6" || len(headBody) != 0 {
		t.Fatalf("unexpected website HEAD: status=%d cl=%q body=%q", headResp.StatusCode, headResp.Header.Get("Content-Length"), string(headBody))
	}

	// 8. Bidirectional local replication (A <-> B) does not loop infinitely.
	repWorker := replication.NewWorker(env.svc)
	env.svc.Replicator = repWorker
	bA, _ := env.svc.CreateBucket(ctx, "rep-loop-a", env.admin.ID, "us-east-1", false)
	bB, _ := env.svc.CreateBucket(ctx, "rep-loop-b", env.admin.ID, "us-east-1", false)
	_ = env.svc.Buckets.UpdateBucketVersioning(ctx, bA.ID, model.VersioningEnabled)
	_ = env.svc.Buckets.UpdateBucketVersioning(ctx, bB.ID, model.VersioningEnabled)
	bA.VersioningStatus = model.VersioningEnabled
	bB.VersioningStatus = model.VersioningEnabled
	_ = env.svc.Replication.CreateRule(ctx, &model.ReplicationRule{ID: uuid.New(), SourceBucketID: bA.ID, Name: "a-to-b", DestType: "local", DestBucket: bB.Name, IsActive: true})
	_ = env.svc.Replication.CreateRule(ctx, &model.ReplicationRule{ID: uuid.New(), SourceBucketID: bB.ID, Name: "b-to-a", DestType: "local", DestBucket: bA.Name, IsActive: true})
	if _, _, err := env.svc.PutObject(ctx, bA, "ping.txt", strings.NewReader("pong"), "text/plain", nil); err != nil {
		t.Fatalf("put rep ping: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := env.svc.Objects.GetLatestObject(ctx, bB.ID, "ping.txt"); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	time.Sleep(250 * time.Millisecond)
	va, _ := env.svc.Objects.ListObjectVersions(ctx, model.ListVersionsInput{BucketID: bA.ID})
	vb, _ := env.svc.Objects.ListObjectVersions(ctx, model.ListVersionsInput{BucketID: bB.ID})
	if len(va.Versions) != 1 || len(vb.Versions) != 1 {
		t.Fatalf("expected 1 version on each replicated bucket (no loop), got A=%d B=%d", len(va.Versions), len(vb.Versions))
	}
	env.svc.Replicator = nil

	// 9. S3 CopyObject and chunked PutObject enforce OverageBlock billing limits (402).
	billingRepo := repo.NewBillingRepo(env.pool)
	billingSvc := billing.NewService(env.svc.Cfg, billingRepo, env.svc.Users, env.svc.Audit, env.svc.Cipher)
	if err := billingSvc.Seed(ctx); err != nil {
		t.Fatalf("billingSvc.Seed: %v", err)
	}
	env.svc.Billing = billingSvc
	defer billingSvc.Close()
	capPlan := &model.BillingPlan{
		ID: uuid.New(), Slug: "tiny-cap", Name: "Tiny Cap", Currency: "BRL",
		IncludedStorageBytes: 50, OveragePolicy: model.OverageBlock, IsActive: true,
	}
	if err := billingRepo.CreatePlan(ctx, capPlan); err != nil {
		t.Fatalf("CreatePlan: %v", err)
	}
	acct, err := billingRepo.EnsureAccount(ctx, env.admin.ID, false)
	if err != nil {
		t.Fatalf("EnsureAccount: %v", err)
	}
	if _, err := env.pool.Exec(ctx, `UPDATE billing_accounts SET plan_id = $2, custom_overage_policy = 'block' WHERE org_id = $1`, acct.OrgID, capPlan.ID); err != nil {
		t.Fatalf("assign cap plan: %v", err)
	}
	billingSvc.InvalidateAll()
	if _, err := adminCli.CopyObject(ctx, &s3.CopyObjectInput{
		Bucket: aws.String(polBkt), Key: aws.String("copied-over.txt"), CopySource: aws.String(unverBkt.Name + "/keep.txt"),
	}); !isHTTPStatus(err, http.StatusPaymentRequired) {
		// unverBkt/keep.txt is 9 bytes, so create a 60-byte source object via svc first.
		if _, _, perr := env.svc.PutObject(ctx, unverBkt, "large-src.bin", bytes.NewReader(bytes.Repeat([]byte("L"), 60)), "application/octet-stream", nil); perr != nil {
			t.Fatalf("put large-src.bin: %v", perr)
		}
		if _, cerr := adminCli.CopyObject(ctx, &s3.CopyObjectInput{
			Bucket: aws.String(polBkt), Key: aws.String("copied-over.bin"), CopySource: aws.String(unverBkt.Name + "/large-src.bin"),
		}); !isHTTPStatus(cerr, http.StatusPaymentRequired) {
			t.Fatalf("expected 402 on CopyObject exceeding OverageBlock plan, got %v", cerr)
		}
	}
	// Chunked PutObject without Content-Length or X-Amz-Decoded-Content-Length.
	chunkPayload := bytes.Repeat([]byte("C"), 60)
	chunkWire := "3c\r\n" + string(chunkPayload) + "\r\n0\r\n\r\n"
	cReq, _ := http.NewRequest(http.MethodPut, env.server.URL+"/"+polBkt+"/chunked-over.bin", strings.NewReader(chunkWire))
	cReq.ContentLength = -1
	now := time.Now().UTC()
	cReq.Header.Set("X-Amz-Date", now.Format(s3auth.TimeFormat))
	cReq.Header.Set("X-Amz-Content-Sha256", "STREAMING-UNSIGNED-PAYLOAD-TRAILER")
	cReq.Header.Set("Content-Encoding", "aws-chunked")
	if err := signSimpleV4(cReq, env.adminAK, env.adminSK, "us-east-1", now); err != nil {
		t.Fatalf("sign chunked put: %v", err)
	}
	cResp, err := http.DefaultClient.Do(cReq)
	if err != nil {
		t.Fatalf("do chunked put: %v", err)
	}
	_ = cResp.Body.Close()
	if cResp.StatusCode != http.StatusPaymentRequired {
		t.Fatalf("expected 402 on chunked PutObject exceeding OverageBlock plan, got %d", cResp.StatusCode)
	}
}

func signSimpleV4(req *http.Request, ak, sk, region string, now time.Time) error {
	payloadHash := req.Header.Get("X-Amz-Content-Sha256")
	if payloadHash == "" {
		payloadHash = s3auth.EmptyPayloadHash
		req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	}
	dateStr := now.UTC().Format(s3auth.DateFormat)
	amzDate := now.UTC().Format(s3auth.TimeFormat)
	scope := dateStr + "/" + region + "/s3/aws4_request"
	canonicalHeaders := "host:" + req.URL.Host + "\nx-amz-content-sha256:" + payloadHash + "\nx-amz-date:" + amzDate + "\n"
	signedHeaders := "host;x-amz-content-sha256;x-amz-date"
	sumURI := req.URL.EscapedPath()
	if sumURI == "" {
		sumURI = "/"
	}
	canonReq := req.Method + "\n" + sumURI + "\n" + s3auth.CanonicalQueryString(req.URL.RawQuery, false) + "\n" + canonicalHeaders + "\n" + signedHeaders + "\n" + payloadHash
	crHash := sha256.Sum256([]byte(canonReq))
	sts := s3auth.Algorithm + "\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(crHash[:])
	k := s3auth.DeriveSigningKey(sk, dateStr, region, s3auth.ServiceS3)
	mac := hmac.New(sha256.New, k)
	mac.Write([]byte(sts))
	sig := hex.EncodeToString(mac.Sum(nil))
	req.Header.Set("Authorization", s3auth.Algorithm+" Credential="+ak+"/"+scope+", SignedHeaders="+signedHeaders+", Signature="+sig)
	return nil
}

func TestS3Security_Round3Regressions(t *testing.T) {
	env := setupTestEnv(t)
	env.svc.Audit = repo.NewAuditRepo(env.pool)
	ctx := context.Background()

	ownerA := &model.User{ID: uuid.New(), Username: "r3ownera", Email: "r3ownera@test.local", PasswordHash: "x", Role: model.RoleUser, IsActive: true}
	ownerB := &model.User{ID: uuid.New(), Username: "r3ownerb", Email: "r3ownerb@test.local", PasswordHash: "x", Role: model.RoleUser, IsActive: true}
	for _, u := range []*model.User{ownerA, ownerB} {
		if err := env.svc.Users.CreateUser(ctx, u); err != nil {
			t.Fatalf("create user %s: %v", u.Username, err)
		}
		if _, err := env.svc.Orgs.EnsurePersonalOrg(ctx, u); err != nil {
			t.Fatalf("personal org %s: %v", u.Username, err)
		}
	}

	orgA := &model.Organization{ID: uuid.New(), Name: "R3OrgA", Slug: "r3-org-a", IsPersonal: false, OwnerUserID: ownerA.ID}
	orgB := &model.Organization{ID: uuid.New(), Name: "R3OrgB", Slug: "r3-org-b", IsPersonal: false, OwnerUserID: ownerB.ID}
	if err := env.svc.Orgs.CreateOrg(ctx, orgA); err != nil {
		t.Fatalf("create orgA: %v", err)
	}
	if err := env.svc.Orgs.CreateOrg(ctx, orgB); err != nil {
		t.Fatalf("create orgB: %v", err)
	}
	// Add ownerA to orgB as owner so only access-key org scoping blocks cross-org DeleteBucket.
	if err := env.svc.Orgs.UpsertMember(ctx, orgB.ID, ownerA.ID, model.OrgRoleOwner); err != nil {
		t.Fatalf("add ownerA to orgB: %v", err)
	}
	bktB, err := env.svc.CreateBucketInOrg(ctx, "r3-bkt-b", ownerB.ID, orgB.ID, "us-east-1", false, false, "", 0)
	if err != nil {
		t.Fatalf("create bktB: %v", err)
	}
	akA, skA, err := env.svc.CreateScopedAccessKeyInOrg(ctx, ownerA.ID, orgA.ID, "orgA-key", nil, "", model.KeyPermReadWrite, nil)
	if err != nil {
		t.Fatalf("create key A: %v", err)
	}
	cliA := newClientForCreds(t, env.server.URL, akA.AccessKeyID, skA)

	// 1. Cross-org DeleteBucket via orgA key must return 403 even though user is owner in both orgs.
	if _, err := cliA.DeleteBucket(ctx, &s3.DeleteBucketInput{Bucket: aws.String(bktB.Name)}); !isHTTPStatus(err, http.StatusForbidden) {
		t.Fatalf("expected 403 on cross-org DeleteBucket, got %v", err)
	}

	// 2. Write-only key must be denied bucket admin actions (DeleteBucket, PutBucketPolicy).
	bktA, err := env.svc.CreateBucketInOrg(ctx, "r3-bkt-a", ownerA.ID, orgA.ID, "us-east-1", false, false, "", 0)
	if err != nil {
		t.Fatalf("create bktA: %v", err)
	}
	wOnlyAK, wOnlySK, err := env.svc.CreateScopedAccessKeyInOrg(ctx, ownerA.ID, orgA.ID, "w-only", nil, "", model.KeyPermWrite, nil)
	if err != nil {
		t.Fatalf("create write-only key: %v", err)
	}
	wOnlyCli := newClientForCreds(t, env.server.URL, wOnlyAK.AccessKeyID, wOnlySK)
	if _, err := wOnlyCli.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(bktA.Name), Key: aws.String("ok.txt"), Body: strings.NewReader("ok")}); err != nil {
		t.Fatalf("write-only key PutObject failed: %v", err)
	}
	if _, err := wOnlyCli.DeleteBucket(ctx, &s3.DeleteBucketInput{Bucket: aws.String(bktA.Name)}); !isHTTPStatus(err, http.StatusForbidden) {
		t.Fatalf("expected 403 on write-only key DeleteBucket, got %v", err)
	}
	pol := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::r3-bkt-a/*"}]}`
	if _, err := wOnlyCli.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{Bucket: aws.String(bktA.Name), Policy: aws.String(pol)}); !isHTTPStatus(err, http.StatusForbidden) {
		t.Fatalf("expected 403 on write-only key PutBucketPolicy, got %v", err)
	}

	// 3. Presigned POST: lowercase Content-Type field preserved over file header, key="/" returns 400, audit records actor.
	sendPostWithFileCT := func(fields map[string]string, fileCT string) *http.Response {
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		for k, v := range fields {
			_ = mw.WriteField(k, v)
		}
		h := make(map[string][]string)
		h["Content-Disposition"] = []string{`form-data; name="file"; filename="test.txt"`}
		h["Content-Type"] = []string{fileCT}
		fw, _ := mw.CreatePart(h)
		_, _ = fw.Write([]byte("post-body"))
		_ = mw.Close()
		req, _ := http.NewRequest(http.MethodPost, env.server.URL+"/"+bktA.Name, &body)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("send post: %v", err)
		}
		return resp
	}
	postFields, err := s3auth.GeneratePresignedPost(s3auth.PresignedPostOptions{
		Bucket: bktA.Name, Key: "posted.txt", Region: "us-east-1",
		AccessKeyID: akA.AccessKeyID, SecretKey: skA, Expires: 5 * time.Minute,
		ContentType: "text/plain",
	})
	if err != nil {
		t.Fatalf("GeneratePresignedPost ct: %v", err)
	}
	// Send mixed-case Content-Type form field to exercise lowercase normalization.
	if v, ok := postFields["Content-Type"]; ok {
		delete(postFields, "Content-Type")
		postFields["content-type"] = v
	} else if v, ok := postFields["content-type"]; ok {
		delete(postFields, "content-type")
		postFields["Content-Type"] = v
	}
	rPost := sendPostWithFileCT(postFields, "text/html")
	_ = rPost.Body.Close()
	if rPost.StatusCode != http.StatusNoContent && rPost.StatusCode != http.StatusOK {
		t.Fatalf("expected 204/200 on presigned POST, got %d", rPost.StatusCode)
	}
	postedObj, err := env.svc.Objects.GetLatestObject(ctx, bktA.ID, "posted.txt")
	if err != nil || postedObj.ContentType != "text/plain" {
		t.Fatalf("expected signed Content-Type text/plain preserved (not file header text/html), got %+v err=%v", postedObj, err)
	}
	var auditActor string
	if err := env.pool.QueryRow(ctx, `SELECT actor_username FROM audit_logs WHERE bucket_name = $1 AND object_key = 'posted.txt' ORDER BY created_at DESC LIMIT 1`, bktA.Name).Scan(&auditActor); err != nil || auditActor != ownerA.Username {
		t.Fatalf("expected audit actor %q for presigned POST, got %q err=%v", ownerA.Username, auditActor, err)
	}

	slashFields, err := s3auth.GeneratePresignedPost(s3auth.PresignedPostOptions{
		Bucket: bktA.Name, Key: "/", Region: "us-east-1",
		AccessKeyID: akA.AccessKeyID, SecretKey: skA, Expires: 5 * time.Minute,
	})
	if err != nil {
		t.Fatalf("GeneratePresignedPost slash: %v", err)
	}
	rSlash := sendPostWithFileCT(slashFields, "text/plain")
	_ = rSlash.Body.Close()
	if rSlash.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for key=/ on presigned POST, got %d", rSlash.StatusCode)
	}

	// 4. CopyObject and UploadPartCopy with versionId enforce s3:GetObjectVersion Deny.
	_ = env.svc.Buckets.UpdateBucketVersioning(ctx, bktA.ID, model.VersioningEnabled)
	bktA.VersioningStatus = model.VersioningEnabled
	verOut, err := cliA.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(bktA.Name), Key: aws.String("src.txt"), Body: strings.NewReader("v1-data")})
	if err != nil {
		t.Fatalf("put src.txt: %v", err)
	}
	denyGetVer := `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:GetObjectVersion","Resource":"arn:aws:s3:::r3-bkt-a/src.txt"}]}`
	if _, err := cliA.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{Bucket: aws.String(bktA.Name), Policy: aws.String(denyGetVer)}); err != nil {
		t.Fatalf("put denyGetVer policy: %v", err)
	}
	if _, err := cliA.CopyObject(ctx, &s3.CopyObjectInput{
		Bucket:     aws.String(bktA.Name),
		Key:        aws.String("dst-copy.txt"),
		CopySource: aws.String(bktA.Name + "/src.txt?versionId=" + aws.ToString(verOut.VersionId)),
	}); !isHTTPStatus(err, http.StatusForbidden) {
		t.Fatalf("expected 403 on CopyObject(versionId) with s3:GetObjectVersion Deny, got %v", err)
	}
	mpCopy, err := cliA.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{Bucket: aws.String(bktA.Name), Key: aws.String("dst-mp.txt")})
	if err != nil {
		t.Fatalf("init mp copy: %v", err)
	}
	if _, err := cliA.UploadPartCopy(ctx, &s3.UploadPartCopyInput{
		Bucket:     aws.String(bktA.Name),
		Key:        aws.String("dst-mp.txt"),
		UploadId:   mpCopy.UploadId,
		PartNumber: aws.Int32(1),
		CopySource: aws.String(bktA.Name + "/src.txt?versionId=" + aws.ToString(verOut.VersionId)),
	}); !isHTTPStatus(err, http.StatusForbidden) {
		t.Fatalf("expected 403 on UploadPartCopy(versionId) with s3:GetObjectVersion Deny, got %v", err)
	}

	// 5. PutObjectRetention / PutObjectLegalHold require ObjectLockEnabled and future RetainUntilDate.
	adminCli := newClientForCreds(t, env.server.URL, env.adminAK, env.adminSK)
	future := time.Now().UTC().Add(24 * time.Hour)
	if _, err := adminCli.PutObjectRetention(ctx, &s3.PutObjectRetentionInput{
		Bucket:    aws.String(bktA.Name),
		Key:       aws.String("src.txt"),
		Retention: &types.ObjectLockRetention{Mode: types.ObjectLockRetentionModeGovernance, RetainUntilDate: aws.Time(future)},
	}); !isHTTPStatus(err, http.StatusBadRequest) {
		t.Fatalf("expected 400 PutObjectRetention on non-ObjectLock bucket, got %v", err)
	}
	if _, err := adminCli.PutObjectLegalHold(ctx, &s3.PutObjectLegalHoldInput{
		Bucket:    aws.String(bktA.Name),
		Key:       aws.String("src.txt"),
		LegalHold: &types.ObjectLockLegalHold{Status: types.ObjectLockLegalHoldStatusOn},
	}); !isHTTPStatus(err, http.StatusBadRequest) {
		t.Fatalf("expected 400 PutObjectLegalHold on non-ObjectLock bucket, got %v", err)
	}
	wormBkt, err := env.svc.CreateBucketInOrg(ctx, "r3-worm-bkt", ownerA.ID, orgA.ID, "us-east-1", false, true, "", 0)
	if err != nil {
		t.Fatalf("create wormBkt: %v", err)
	}
	if _, err := cliA.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(wormBkt.Name), Key: aws.String("w.txt"), Body: strings.NewReader("worm")}); err != nil {
		t.Fatalf("put w.txt: %v", err)
	}
	past := time.Now().UTC().Add(-time.Hour)
	if _, err := cliA.PutObjectRetention(ctx, &s3.PutObjectRetentionInput{
		Bucket:    aws.String(wormBkt.Name),
		Key:       aws.String("w.txt"),
		Retention: &types.ObjectLockRetention{Mode: types.ObjectLockRetentionModeGovernance, RetainUntilDate: aws.Time(past)},
	}); !isHTTPStatus(err, http.StatusBadRequest) {
		t.Fatalf("expected 400 PutObjectRetention with past date, got %v", err)
	}

	// 6. Failed multipart re-upload preserves prior committed part.
	mpBkt, err := env.svc.CreateBucketInOrg(ctx, "r3-mp-preserve", env.admin.ID, env.admin.ID, "us-east-1", false, false, "", 0)
	if err != nil {
		t.Fatalf("create mpBkt: %v", err)
	}
	mp, err := adminCli.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{Bucket: aws.String(mpBkt.Name), Key: aws.String("keep.bin")})
	if err != nil {
		t.Fatalf("init mp preserve: %v", err)
	}
	origPart, err := adminCli.UploadPart(ctx, &s3.UploadPartInput{
		Bucket: aws.String(mpBkt.Name), Key: aws.String("keep.bin"), UploadId: mp.UploadId, PartNumber: aws.Int32(1),
		Body: strings.NewReader("original-part-data"),
	})
	if err != nil {
		t.Fatalf("upload original part 1: %v", err)
	}
	badReq, _ := http.NewRequest(http.MethodPut, env.server.URL+"/"+mpBkt.Name+"/keep.bin?partNumber=1&uploadId="+aws.ToString(mp.UploadId), strings.NewReader("corrupted-retry"))
	now := time.Now().UTC()
	badReq.Header.Set("X-Amz-Date", now.Format(s3auth.TimeFormat))
	badReq.Header.Set("X-Amz-Content-Sha256", "UNSIGNED-PAYLOAD")
	badReq.Header.Set("Content-MD5", base64.StdEncoding.EncodeToString(md5.New().Sum(nil)))
	if err := signSimpleV4(badReq, env.adminAK, env.adminSK, "us-east-1", now); err != nil {
		t.Fatalf("sign bad retry: %v", err)
	}
	badResp, err := http.DefaultClient.Do(badReq)
	if err != nil {
		t.Fatalf("do bad retry: %v", err)
	}
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 BadDigest on failed part retry, got %d", badResp.StatusCode)
	}
	if _, err := adminCli.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket:   aws.String(mpBkt.Name),
		Key:      aws.String("keep.bin"),
		UploadId: mp.UploadId,
		MultipartUpload: &types.CompletedMultipartUpload{
			Parts: []types.CompletedPart{{PartNumber: aws.Int32(1), ETag: origPart.ETag}},
		},
	}); err != nil {
		t.Fatalf("CompleteMultipartUpload failed after bad retry: %v", err)
	}
	gotObj, err := adminCli.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(mpBkt.Name), Key: aws.String("keep.bin")})
	if err != nil {
		t.Fatalf("GetObject keep.bin: %v", err)
	}
	gotBytes, _ := io.ReadAll(gotObj.Body)
	_ = gotObj.Body.Close()
	if string(gotBytes) != "original-part-data" {
		t.Fatalf("prior committed part was corrupted by failed retry: got %q", string(gotBytes))
	}

	// 7. Deleting an organization cascades its access_keys rows.
	if err := env.svc.ForceDeleteBucket(ctx, bktA); err != nil {
		t.Fatalf("ForceDeleteBucket(bktA): %v", err)
	}
	if err := env.svc.ForceDeleteBucket(ctx, wormBkt); err != nil {
		t.Fatalf("ForceDeleteBucket(wormBkt): %v", err)
	}
	var keyCountBefore int
	_ = env.pool.QueryRow(ctx, `SELECT COUNT(*) FROM access_keys WHERE org_id = $1`, orgA.ID).Scan(&keyCountBefore)
	if keyCountBefore == 0 {
		t.Fatal("expected orgA to have access keys before deletion")
	}
	if err := env.svc.Orgs.DeleteOrg(ctx, orgA.ID); err != nil {
		t.Fatalf("DeleteOrg(orgA): %v", err)
	}
	var keyCountAfter int
	_ = env.pool.QueryRow(ctx, `SELECT COUNT(*) FROM access_keys WHERE id = $1`, akA.ID).Scan(&keyCountAfter)
	if keyCountAfter != 0 {
		t.Fatalf("expected orgA access keys cascaded on org deletion, got %d", keyCountAfter)
	}
}
