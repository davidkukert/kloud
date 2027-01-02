package s3api_test

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	"github.com/davidkukert/kloud/internal/crypto"
	"github.com/davidkukert/kloud/internal/lifecycle"
	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/service"
)

func makeSSECKey(seed byte) (keyB64, md5B64 string, raw []byte) {
	raw = make([]byte, 32)
	for i := range raw {
		raw[i] = seed + byte(i*7)
	}
	sum := md5.Sum(raw)
	return base64.StdEncoding.EncodeToString(raw), base64.StdEncoding.EncodeToString(sum[:]), raw
}

func TestS3ConditionalWrites(t *testing.T) {
	env := setupTestEnv(t)
	ctx := context.Background()
	client := env.newS3Client(t, env.adminAK, env.adminSK)

	bucket := "cond-writes-bucket"
	if _, err := client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(bucket)}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	// 1. PutObject If-None-Match: * creates new key, then blocks overwrite with 412 PreconditionFailed.
	put1, err := client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:      aws.String(bucket),
		Key:         aws.String("lock.json"),
		Body:        strings.NewReader(`{"v":1}`),
		IfNoneMatch: aws.String("*"),
	})
	if err != nil {
		t.Fatalf("initial conditional PutObject If-None-Match=*: %v", err)
	}
	etag1 := aws.ToString(put1.ETag)

	_, err = client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:      aws.String(bucket),
		Key:         aws.String("lock.json"),
		Body:        strings.NewReader(`{"v":2}`),
		IfNoneMatch: aws.String("*"),
	})
	assertAPIErrorCode(t, err, "PreconditionFailed")

	// 2. PutObject If-Match: missing key returns 404 NoSuchKey; wrong ETag returns 412; matching ETag updates atomically.
	_, err = client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:  aws.String(bucket),
		Key:     aws.String("does-not-exist.json"),
		Body:    strings.NewReader(`{"v":1}`),
		IfMatch: aws.String(etag1),
	})
	assertAPIErrorCode(t, err, "NoSuchKey")

	_, err = client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:  aws.String(bucket),
		Key:     aws.String("lock.json"),
		Body:    strings.NewReader(`{"v":2}`),
		IfMatch: aws.String(`"00000000000000000000000000000000"`),
	})
	assertAPIErrorCode(t, err, "PreconditionFailed")

	put2, err := client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:  aws.String(bucket),
		Key:     aws.String("lock.json"),
		Body:    strings.NewReader(`{"v":2}`),
		IfMatch: aws.String(etag1),
	})
	if err != nil {
		t.Fatalf("PutObject If-Match matching ETag: %v", err)
	}
	etag2 := aws.ToString(put2.ETag)
	if etag2 == etag1 {
		t.Fatalf("expected new ETag after update")
	}

	// 3. Combining If-Match and If-None-Match returns InvalidArgument; non-* If-None-Match returns NotImplemented.
	_, err = client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:      aws.String(bucket),
		Key:         aws.String("lock.json"),
		Body:        strings.NewReader(`{"v":3}`),
		IfMatch:     aws.String(etag2),
		IfNoneMatch: aws.String("*"),
	})
	assertAPIErrorCode(t, err, "InvalidArgument")

	_, err = client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:      aws.String(bucket),
		Key:         aws.String("lock.json"),
		Body:        strings.NewReader(`{"v":3}`),
		IfNoneMatch: aws.String(etag2),
	})
	assertAPIErrorCode(t, err, "NotImplemented")

	// 4. Versioned bucket: deleting object creates delete marker; If-None-Match: * succeeds after delete marker.
	vBucket := "cond-versioned-bucket"
	if _, err := client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(vBucket)}); err != nil {
		t.Fatalf("CreateBucket versioned: %v", err)
	}
	if _, err := client.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{
		Bucket: aws.String(vBucket),
		VersioningConfiguration: &types.VersioningConfiguration{
			Status: types.BucketVersioningStatusEnabled,
		},
	}); err != nil {
		t.Fatalf("PutBucketVersioning: %v", err)
	}
	if _, err := client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:      aws.String(vBucket),
		Key:         aws.String("item.txt"),
		Body:        strings.NewReader("v1"),
		IfNoneMatch: aws.String("*"),
	}); err != nil {
		t.Fatalf("PutObject v1: %v", err)
	}
	if _, err := client.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String(vBucket),
		Key:    aws.String("item.txt"),
	}); err != nil {
		t.Fatalf("DeleteObject create delete marker: %v", err)
	}
	// Latest is now a delete marker -> If-Match must fail with NoSuchKey, and If-None-Match: * must succeed.
	_, err = client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:  aws.String(vBucket),
		Key:     aws.String("item.txt"),
		Body:    strings.NewReader("v2"),
		IfMatch: aws.String("*"),
	})
	assertAPIErrorCode(t, err, "NoSuchKey")

	if _, err := client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:      aws.String(vBucket),
		Key:         aws.String("item.txt"),
		Body:        strings.NewReader("v2"),
		IfNoneMatch: aws.String("*"),
	}); err != nil {
		t.Fatalf("PutObject If-None-Match=* after delete marker: %v", err)
	}

	// 5. Concurrent atomic race: 10 goroutines racing PutObject If-None-Match: * on same key -> exactly 1 succeeds, 9 get 412.
	const workers = 10
	var wg sync.WaitGroup
	results := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, err := client.PutObject(ctx, &s3.PutObjectInput{
				Bucket:      aws.String(bucket),
				Key:         aws.String("race-key.txt"),
				Body:        strings.NewReader(fmt.Sprintf("winner-%d", idx)),
				IfNoneMatch: aws.String("*"),
			})
			results <- err
		}(i)
	}
	wg.Wait()
	close(results)

	var okCount, precondCount int
	for err := range results {
		if err == nil {
			okCount++
			continue
		}
		var apiErr smithy.APIError
		if errors.As(err, &apiErr) && apiErr.ErrorCode() == "PreconditionFailed" {
			precondCount++
			continue
		}
		t.Fatalf("unexpected concurrent PutObject error: %v", err)
	}
	if okCount != 1 || precondCount != workers-1 {
		t.Fatalf("expected exactly 1 winner and %d PreconditionFailed, got ok=%d precond=%d", workers-1, okCount, precondCount)
	}

	// 6. CompleteMultipartUpload conditional writes (If-None-Match: * and If-Match) preserve upload on failure and commit on match.
	mpInit, err := client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket: aws.String(bucket),
		Key:    aws.String("lock.json"),
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	part1, err := client.UploadPart(ctx, &s3.UploadPartInput{
		Bucket:     aws.String(bucket),
		Key:        aws.String("lock.json"),
		UploadId:   mpInit.UploadId,
		PartNumber: aws.Int32(1),
		Body:       strings.NewReader(`{"v":3,"multipart":true}`),
	})
	if err != nil {
		t.Fatalf("UploadPart: %v", err)
	}
	completedParts := &types.CompletedMultipartUpload{
		Parts: []types.CompletedPart{{PartNumber: aws.Int32(1), ETag: part1.ETag}},
	}
	// Fails If-None-Match: * because lock.json exists, leaving upload intact.
	_, err = client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket:          aws.String(bucket),
		Key:             aws.String("lock.json"),
		UploadId:        mpInit.UploadId,
		MultipartUpload: completedParts,
		IfNoneMatch:     aws.String("*"),
	})
	assertAPIErrorCode(t, err, "PreconditionFailed")

	// Fails If-Match with stale ETag, still leaving upload intact.
	_, err = client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket:          aws.String(bucket),
		Key:             aws.String("lock.json"),
		UploadId:        mpInit.UploadId,
		MultipartUpload: completedParts,
		IfMatch:         aws.String(etag1),
	})
	assertAPIErrorCode(t, err, "PreconditionFailed")

	// Succeeds with current etag2!
	compOut, err := client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket:          aws.String(bucket),
		Key:             aws.String("lock.json"),
		UploadId:        mpInit.UploadId,
		MultipartUpload: completedParts,
		IfMatch:         aws.String(etag2),
	})
	if err != nil {
		t.Fatalf("CompleteMultipartUpload with matching If-Match: %v", err)
	}
	etag3 := aws.ToString(compOut.ETag)

	// 7. CopyObject source & destination conditionals.
	_, err = client.CopyObject(ctx, &s3.CopyObjectInput{
		Bucket:            aws.String(bucket),
		Key:               aws.String("copy-dst.json"),
		CopySource:        aws.String(bucket + "/lock.json"),
		CopySourceIfMatch: aws.String(`"wrong-etag"`),
	})
	assertAPIErrorCode(t, err, "PreconditionFailed")

	_, err = client.CopyObject(ctx, &s3.CopyObjectInput{
		Bucket:                aws.String(bucket),
		Key:                   aws.String("copy-dst.json"),
		CopySource:            aws.String(bucket + "/lock.json"),
		CopySourceIfNoneMatch: aws.String(etag3),
	})
	assertAPIErrorCode(t, err, "PreconditionFailed")

	if _, err := client.CopyObject(ctx, &s3.CopyObjectInput{
		Bucket:            aws.String(bucket),
		Key:               aws.String("copy-dst.json"),
		CopySource:        aws.String(bucket + "/lock.json"),
		CopySourceIfMatch: aws.String(etag3),
		IfNoneMatch:       aws.String("*"),
	}); err != nil {
		t.Fatalf("CopyObject conditional create: %v", err)
	}
	// Repeat CopyObject with If-None-Match: * fails now that copy-dst.json exists.
	_, err = client.CopyObject(ctx, &s3.CopyObjectInput{
		Bucket:      aws.String(bucket),
		Key:         aws.String("copy-dst.json"),
		CopySource:  aws.String(bucket + "/lock.json"),
		IfNoneMatch: aws.String("*"),
	})
	assertAPIErrorCode(t, err, "PreconditionFailed")
}

func TestS3SSEC(t *testing.T) {
	env := setupTestEnv(t)
	ctx := context.Background()
	client := env.newS3Client(t, env.adminAK, env.adminSK)

	bucket := "ssec-bucket"
	if _, err := client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(bucket)}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	key1B64, key1MD5, _ := makeSSECKey(0x11)
	key2B64, key2MD5, _ := makeSSECKey(0x55)

	// 1. Validation rejections: invalid algorithm, wrong MD5, combining SSE-S3 + SSE-C.
	_, err := client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:               aws.String(bucket),
		Key:                  aws.String("bad.bin"),
		Body:                 strings.NewReader("nope"),
		SSECustomerAlgorithm: aws.String("AES128"),
		SSECustomerKey:       aws.String(key1B64),
		SSECustomerKeyMD5:    aws.String(key1MD5),
	})
	assertAPIErrorCode(t, err, "InvalidEncryptionAlgorithmError")

	_, err = client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:               aws.String(bucket),
		Key:                  aws.String("bad.bin"),
		Body:                 strings.NewReader("nope"),
		SSECustomerAlgorithm: aws.String("AES256"),
		SSECustomerKey:       aws.String(key1B64),
		SSECustomerKeyMD5:    aws.String(key2MD5), // mismatched MD5
	})
	assertAPIErrorCode(t, err, "InvalidArgument")

	_, err = client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:               aws.String(bucket),
		Key:                  aws.String("bad.bin"),
		Body:                 strings.NewReader("nope"),
		ServerSideEncryption: types.ServerSideEncryptionAes256,
		SSECustomerAlgorithm: aws.String("AES256"),
		SSECustomerKey:       aws.String(key1B64),
		SSECustomerKeyMD5:    aws.String(key1MD5),
	})
	assertAPIErrorCode(t, err, "InvalidArgument")

	// 2. PutObject with SSE-C (multi-chunk > 64 KiB) + zero-knowledge check.
	payload := bytes.Repeat([]byte("TopSecretCustomerPayload!"), 4000) // 100 KB
	putOut, err := client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:               aws.String(bucket),
		Key:                  aws.String("vault.bin"),
		Body:                 bytes.NewReader(payload),
		SSECustomerAlgorithm: aws.String("AES256"),
		SSECustomerKey:       aws.String(key1B64),
		SSECustomerKeyMD5:    aws.String(key1MD5),
	})
	if err != nil {
		t.Fatalf("PutObject SSE-C: %v", err)
	}
	if aws.ToString(putOut.SSECustomerAlgorithm) != "AES256" || aws.ToString(putOut.SSECustomerKeyMD5) != key1MD5 {
		t.Fatalf("unexpected SSE-C PutObject response headers: algo=%q md5=%q", aws.ToString(putOut.SSECustomerAlgorithm), aws.ToString(putOut.SSECustomerKeyMD5))
	}
	if putOut.ServerSideEncryption != "" {
		t.Fatalf("expected empty x-amz-server-side-encryption for SSE-C object, got %q", putOut.ServerSideEncryption)
	}

	// Verify server cannot open SSE-C object without customer key and DB never stores raw customer key.
	bMeta, err := env.svc.Buckets.GetBucketByName(ctx, bucket)
	if err != nil {
		t.Fatalf("GetBucketByName: %v", err)
	}
	objMeta, err := env.svc.Objects.GetLatestObject(ctx, bMeta.ID, "vault.bin")
	if err != nil {
		t.Fatalf("GetLatestObject: %v", err)
	}
	if !objMeta.IsSSEC() || objMeta.SSECustomerKeyMD5 != key1MD5 {
		t.Fatalf("expected SSE-C metadata persisted, got algo=%q md5=%q", objMeta.SSEAlgorithm, objMeta.SSECustomerKeyMD5)
	}
	if strings.Contains(objMeta.SSEKeyEnc, key1B64) {
		t.Fatalf("raw customer key must never be stored in database")
	}
	if _, err := env.svc.OpenObject(objMeta); !errors.Is(err, service.ErrSSECustomerKeyRequired) {
		t.Fatalf("expected ErrSSECustomerKeyRequired on server-only OpenObject, got %v", err)
	}

	// 3. HeadObject & GetObject: missing key -> 400 (HEAD: BadRequest, GET: InvalidRequest); wrong key -> 403 (HEAD: Forbidden, GET: AccessDenied); right key -> 200 & Range 206.
	_, err = client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(bucket), Key: aws.String("vault.bin")})
	assertAPIErrorCode(t, err, "BadRequest")
	_, err = client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String("vault.bin")})
	assertAPIErrorCode(t, err, "InvalidRequest")

	_, err = client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket:               aws.String(bucket),
		Key:                  aws.String("vault.bin"),
		SSECustomerAlgorithm: aws.String("AES256"),
		SSECustomerKey:       aws.String(key2B64),
		SSECustomerKeyMD5:    aws.String(key2MD5),
	})
	assertAPIErrorCode(t, err, "Forbidden")

	_, err = client.GetObject(ctx, &s3.GetObjectInput{
		Bucket:               aws.String(bucket),
		Key:                  aws.String("vault.bin"),
		SSECustomerAlgorithm: aws.String("AES256"),
		SSECustomerKey:       aws.String(key2B64),
		SSECustomerKeyMD5:    aws.String(key2MD5),
	})
	assertAPIErrorCode(t, err, "AccessDenied")

	headOut, err := client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket:               aws.String(bucket),
		Key:                  aws.String("vault.bin"),
		SSECustomerAlgorithm: aws.String("AES256"),
		SSECustomerKey:       aws.String(key1B64),
		SSECustomerKeyMD5:    aws.String(key1MD5),
	})
	if err != nil {
		t.Fatalf("HeadObject SSE-C: %v", err)
	}
	if aws.ToString(headOut.SSECustomerAlgorithm) != "AES256" || aws.ToString(headOut.SSECustomerKeyMD5) != key1MD5 {
		t.Fatalf("HeadObject SSE-C headers mismatch: algo=%q md5=%q", aws.ToString(headOut.SSECustomerAlgorithm), aws.ToString(headOut.SSECustomerKeyMD5))
	}

	getOut, err := client.GetObject(ctx, &s3.GetObjectInput{
		Bucket:               aws.String(bucket),
		Key:                  aws.String("vault.bin"),
		Range:                aws.String("bytes=65500-65600"),
		SSECustomerAlgorithm: aws.String("AES256"),
		SSECustomerKey:       aws.String(key1B64),
		SSECustomerKeyMD5:    aws.String(key1MD5),
	})
	if err != nil {
		t.Fatalf("GetObject SSE-C range: %v", err)
	}
	rngBytes, _ := io.ReadAll(getOut.Body)
	_ = getOut.Body.Close()
	if aws.ToString(getOut.SSECustomerAlgorithm) != "AES256" || aws.ToString(getOut.SSECustomerKeyMD5) != key1MD5 {
		t.Fatalf("GetObject SSE-C headers mismatch")
	}
	if !bytes.Equal(rngBytes, payload[65500:65601]) {
		t.Fatalf("GetObject SSE-C range payload mismatch")
	}

	// 4. CopyObject SSE-C key rotation (key1 -> key2) and SSE-C -> plain.
	_, err = client.CopyObject(ctx, &s3.CopyObjectInput{
		Bucket:     aws.String(bucket),
		Key:        aws.String("rotated.bin"),
		CopySource: aws.String(bucket + "/vault.bin"),
	})
	assertAPIErrorCode(t, err, "InvalidRequest")

	copyOut, err := client.CopyObject(ctx, &s3.CopyObjectInput{
		Bucket:                         aws.String(bucket),
		Key:                            aws.String("rotated.bin"),
		CopySource:                     aws.String(bucket + "/vault.bin"),
		CopySourceSSECustomerAlgorithm: aws.String("AES256"),
		CopySourceSSECustomerKey:       aws.String(key1B64),
		CopySourceSSECustomerKeyMD5:    aws.String(key1MD5),
		SSECustomerAlgorithm:           aws.String("AES256"),
		SSECustomerKey:                 aws.String(key2B64),
		SSECustomerKeyMD5:              aws.String(key2MD5),
	})
	if err != nil {
		t.Fatalf("CopyObject SSE-C key rotation: %v", err)
	}
	if aws.ToString(copyOut.SSECustomerAlgorithm) != "AES256" || aws.ToString(copyOut.SSECustomerKeyMD5) != key2MD5 {
		t.Fatalf("CopyObject SSE-C destination headers mismatch")
	}
	// Old key fails on rotated copy; new key succeeds.
	_, err = client.GetObject(ctx, &s3.GetObjectInput{
		Bucket:               aws.String(bucket),
		Key:                  aws.String("rotated.bin"),
		SSECustomerAlgorithm: aws.String("AES256"),
		SSECustomerKey:       aws.String(key1B64),
		SSECustomerKeyMD5:    aws.String(key1MD5),
	})
	assertAPIErrorCode(t, err, "AccessDenied")

	rotGet, err := client.GetObject(ctx, &s3.GetObjectInput{
		Bucket:               aws.String(bucket),
		Key:                  aws.String("rotated.bin"),
		SSECustomerAlgorithm: aws.String("AES256"),
		SSECustomerKey:       aws.String(key2B64),
		SSECustomerKeyMD5:    aws.String(key2MD5),
	})
	if err != nil {
		t.Fatalf("GetObject rotated SSE-C: %v", err)
	}
	rotBytes, _ := io.ReadAll(rotGet.Body)
	_ = rotGet.Body.Close()
	if !bytes.Equal(rotBytes, payload) {
		t.Fatalf("rotated SSE-C payload mismatch")
	}

	// Copy SSE-C -> plain object, then reject SSE-C header on plain GetObject.
	if _, err := client.CopyObject(ctx, &s3.CopyObjectInput{
		Bucket:                         aws.String(bucket),
		Key:                            aws.String("plain.bin"),
		CopySource:                     aws.String(bucket + "/rotated.bin"),
		CopySourceSSECustomerAlgorithm: aws.String("AES256"),
		CopySourceSSECustomerKey:       aws.String(key2B64),
		CopySourceSSECustomerKeyMD5:    aws.String(key2MD5),
	}); err != nil {
		t.Fatalf("CopyObject SSE-C -> plain: %v", err)
	}
	_, err = client.GetObject(ctx, &s3.GetObjectInput{
		Bucket:               aws.String(bucket),
		Key:                  aws.String("plain.bin"),
		SSECustomerAlgorithm: aws.String("AES256"),
		SSECustomerKey:       aws.String(key2B64),
		SSECustomerKeyMD5:    aws.String(key2MD5),
	})
	assertAPIErrorCode(t, err, "InvalidRequest")

	// 5. Multipart SSE-C (UploadPart + UploadPartCopy from SSE-C source + CompleteMultipartUpload without SSE-C header).
	mpInit, err := client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket:               aws.String(bucket),
		Key:                  aws.String("mp-ssec.bin"),
		SSECustomerAlgorithm: aws.String("AES256"),
		SSECustomerKey:       aws.String(key1B64),
		SSECustomerKeyMD5:    aws.String(key1MD5),
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload SSE-C: %v", err)
	}
	if aws.ToString(mpInit.SSECustomerAlgorithm) != "AES256" || aws.ToString(mpInit.SSECustomerKeyMD5) != key1MD5 {
		t.Fatalf("CreateMultipartUpload SSE-C headers mismatch")
	}
	// UploadPart without key -> InvalidRequest; wrong key -> AccessDenied.
	_, err = client.UploadPart(ctx, &s3.UploadPartInput{
		Bucket:     aws.String(bucket),
		Key:        aws.String("mp-ssec.bin"),
		UploadId:   mpInit.UploadId,
		PartNumber: aws.Int32(1),
		Body:       strings.NewReader("chunk1"),
	})
	assertAPIErrorCode(t, err, "InvalidRequest")

	_, err = client.UploadPart(ctx, &s3.UploadPartInput{
		Bucket:               aws.String(bucket),
		Key:                  aws.String("mp-ssec.bin"),
		UploadId:             mpInit.UploadId,
		PartNumber:           aws.Int32(1),
		Body:                 strings.NewReader("chunk1"),
		SSECustomerAlgorithm: aws.String("AES256"),
		SSECustomerKey:       aws.String(key2B64),
		SSECustomerKeyMD5:    aws.String(key2MD5),
	})
	assertAPIErrorCode(t, err, "AccessDenied")

	mpPart1Data := bytes.Repeat([]byte("MP1-"), 20000) // 80 KB
	up1, err := client.UploadPart(ctx, &s3.UploadPartInput{
		Bucket:               aws.String(bucket),
		Key:                  aws.String("mp-ssec.bin"),
		UploadId:             mpInit.UploadId,
		PartNumber:           aws.Int32(1),
		Body:                 bytes.NewReader(mpPart1Data),
		SSECustomerAlgorithm: aws.String("AES256"),
		SSECustomerKey:       aws.String(key1B64),
		SSECustomerKeyMD5:    aws.String(key1MD5),
	})
	if err != nil {
		t.Fatalf("UploadPart 1 SSE-C: %v", err)
	}
	// Part 2 via UploadPartCopy from rotated.bin (encrypted with key2) into SSE-C upload (encrypted with key1).
	up2, err := client.UploadPartCopy(ctx, &s3.UploadPartCopyInput{
		Bucket:                         aws.String(bucket),
		Key:                            aws.String("mp-ssec.bin"),
		UploadId:                       mpInit.UploadId,
		PartNumber:                     aws.Int32(2),
		CopySource:                     aws.String(bucket + "/rotated.bin"),
		CopySourceRange:                aws.String("bytes=0-999"),
		CopySourceSSECustomerAlgorithm: aws.String("AES256"),
		CopySourceSSECustomerKey:       aws.String(key2B64),
		CopySourceSSECustomerKeyMD5:    aws.String(key2MD5),
		SSECustomerAlgorithm:           aws.String("AES256"),
		SSECustomerKey:                 aws.String(key1B64),
		SSECustomerKeyMD5:              aws.String(key1MD5),
	})
	if err != nil {
		t.Fatalf("UploadPartCopy SSE-C: %v", err)
	}
	// Classic S3 client omits SSE-C header on CompleteMultipartUpload -> must still succeed and wipe multipart row.
	compOut, err := client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket:   aws.String(bucket),
		Key:      aws.String("mp-ssec.bin"),
		UploadId: mpInit.UploadId,
		MultipartUpload: &types.CompletedMultipartUpload{
			Parts: []types.CompletedPart{
				{PartNumber: aws.Int32(1), ETag: up1.ETag},
				{PartNumber: aws.Int32(2), ETag: up2.CopyPartResult.ETag},
			},
		},
	})
	if err != nil {
		t.Fatalf("CompleteMultipartUpload SSE-C: %v", err)
	}
	if aws.ToString(compOut.ETag) == "" || compOut.ServerSideEncryption != "" {
		t.Fatalf("unexpected CompleteMultipartUpload SSE-C output: etag=%q sse=%q", aws.ToString(compOut.ETag), compOut.ServerSideEncryption)
	}

	// Verify multipart upload row (and sse_temp_key_enc) is gone from DB.
	var remainingUploads int
	if err := env.pool.QueryRow(ctx, `SELECT COUNT(*) FROM multipart_uploads WHERE upload_id = $1`, aws.ToString(mpInit.UploadId)).Scan(&remainingUploads); err != nil || remainingUploads != 0 {
		t.Fatalf("expected multipart upload row deleted after complete, got count=%d err=%v", remainingUploads, err)
	}

	// Verify assembled SSE-C multipart object decrypts accurately with key1.
	mpGet, err := client.GetObject(ctx, &s3.GetObjectInput{
		Bucket:               aws.String(bucket),
		Key:                  aws.String("mp-ssec.bin"),
		SSECustomerAlgorithm: aws.String("AES256"),
		SSECustomerKey:       aws.String(key1B64),
		SSECustomerKeyMD5:    aws.String(key1MD5),
	})
	if err != nil {
		t.Fatalf("GetObject mp-ssec.bin: %v", err)
	}
	mpGot, _ := io.ReadAll(mpGet.Body)
	_ = mpGet.Body.Close()
	wantMP := append(append([]byte{}, mpPart1Data...), payload[:1000]...)
	if !bytes.Equal(mpGot, wantMP) {
		t.Fatalf("assembled SSE-C multipart payload mismatch: len=%d want=%d", len(mpGot), len(wantMP))
	}

	// 6. RotateMasterKey succeeds without breaking SSE-C objects, and RunScrubOnce verifies SSE-C objects cleanly.
	newCipher, err := crypto.NewCipher("new-rotated-master-key-for-ssec-test")
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	if _, err := env.svc.RotateMasterKey(ctx, env.svc.Cipher, newCipher); err != nil {
		t.Fatalf("RotateMasterKey with SSE-C objects present: %v", err)
	}
	env.svc.Cipher = newCipher
	// Still decrypts with customer key after master key rotation!
	postRot, err := client.GetObject(ctx, &s3.GetObjectInput{
		Bucket:               aws.String(bucket),
		Key:                  aws.String("vault.bin"),
		SSECustomerAlgorithm: aws.String("AES256"),
		SSECustomerKey:       aws.String(key1B64),
		SSECustomerKeyMD5:    aws.String(key1MD5),
	})
	if err != nil {
		t.Fatalf("GetObject SSE-C after RotateMasterKey: %v", err)
	}
	postRotBytes, _ := io.ReadAll(postRot.Body)
	_ = postRot.Body.Close()
	if !bytes.Equal(postRotBytes, payload) {
		t.Fatalf("SSE-C payload mismatch after RotateMasterKey")
	}

	// Scrub verifies both plain and SSE-C objects without false corruption alerts.
	lc := lifecycle.NewWorker(env.svc)
	rep, err := lc.RunScrubOnce(ctx)
	if err != nil {
		t.Fatalf("RunScrubOnce: %v", err)
	}
	if rep.Corrupted != 0 || rep.Missing != 0 || rep.Verified < 4 {
		t.Fatalf("unexpected scrub report with SSE-C objects: %+v", rep)
	}
	if env.svc.Cfg.DefaultSSE == model.SSEC {
		t.Fatalf("unexpected default SSE")
	}
}
