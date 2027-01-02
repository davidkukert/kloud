package s3api_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/davidkukert/kloud/internal/model"
)

func TestS3Security_Round4WriteOnlyKeyAndObjectLockEnforcement(t *testing.T) {
	env := setupTestEnv(t)
	ctx := context.Background()

	// Create Object-Lock-enabled private bucket.
	bkt, err := env.svc.CreateBucketWithOptions(ctx, "worm-r4-bkt", env.admin.ID, "us-east-1", false, true, "", 0)
	if err != nil {
		t.Fatalf("CreateBucketWithOptions: %v", err)
	}

	// Create a write-only access key owned by admin.
	wKey, wSecret, err := env.svc.CreateScopedAccessKey(ctx, env.admin.ID, "write-only-r4", nil, "", model.KeyPermWrite, nil)
	if err != nil {
		t.Fatalf("CreateAccessKey write: %v", err)
	}
	adminCli := newClientForCreds(t, env.server.URL, env.adminAK, env.adminSK)
	writeCli := newClientForCreds(t, env.server.URL, wKey.AccessKeyID, wSecret)

	// 1. Write-only key must NOT be allowed to call PutBucketAcl to make private bucket public.
	if _, err := writeCli.PutBucketAcl(ctx, &s3.PutBucketAclInput{
		Bucket: aws.String(bkt.Name),
		ACL:    types.BucketCannedACLPublicRead,
	}); !isHTTPStatus(err, 403) {
		t.Fatalf("expected 403 on PutBucketAcl with write-only key, got: %v", err)
	}

	// 2. PutObject with RetainUntilDate in the past must be rejected (400).
	past := time.Now().UTC().Add(-10 * time.Minute)
	if _, err := adminCli.PutObject(ctx, &s3.PutObjectInput{
		Bucket:                    aws.String(bkt.Name),
		Key:                       aws.String("past-lock.txt"),
		Body:                      strings.NewReader("data"),
		ObjectLockMode:            types.ObjectLockModeGovernance,
		ObjectLockRetainUntilDate: aws.Time(past),
	}); !isHTTPStatus(err, 400) {
		t.Fatalf("expected 400 on PutObject with past RetainUntilDate, got: %v", err)
	}

	// 3. Put a GOVERNANCE-locked object with a future RetainUntilDate.
	future := time.Now().UTC().Add(24 * time.Hour)
	putOut, err := adminCli.PutObject(ctx, &s3.PutObjectInput{
		Bucket:                    aws.String(bkt.Name),
		Key:                       aws.String("gov-locked.txt"),
		Body:                      strings.NewReader("protected"),
		ObjectLockMode:            types.ObjectLockModeGovernance,
		ObjectLockRetainUntilDate: aws.Time(future),
	})
	if err != nil {
		t.Fatalf("PutObject future governance lock: %v", err)
	}

	// 4. Write-only key must NOT be allowed to bypass GOVERNANCE retention on DeleteObject.
	if _, err := writeCli.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket:                    aws.String(bkt.Name),
		Key:                       aws.String("gov-locked.txt"),
		VersionId:                 putOut.VersionId,
		BypassGovernanceRetention: aws.Bool(true),
	}); !isHTTPStatus(err, 403) {
		t.Fatalf("expected 403 on DeleteObject BypassGovernanceRetention with write-only key, got: %v", err)
	}

	// 5. Bucket policy explicitly denying s3:PutObjectRetention must block PutObject with explicit retention headers.
	denyRetentionPolicy := `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:PutObjectRetention","Resource":"arn:aws:s3:::worm-r4-bkt/*"}]}`
	if err := env.svc.Buckets.UpdateBucketPolicy(ctx, bkt.ID, json.RawMessage(denyRetentionPolicy)); err != nil {
		t.Fatalf("UpdateBucketPolicy: %v", err)
	}
	if _, err := adminCli.PutObject(ctx, &s3.PutObjectInput{
		Bucket:                    aws.String(bkt.Name),
		Key:                       aws.String("denied-ret.txt"),
		Body:                      strings.NewReader("x"),
		ObjectLockMode:            types.ObjectLockModeGovernance,
		ObjectLockRetainUntilDate: aws.Time(future),
	}); !isHTTPStatus(err, 403) {
		t.Fatalf("expected 403 on PutObject with explicit retention when policy denies s3:PutObjectRetention, got: %v", err)
	}
}
