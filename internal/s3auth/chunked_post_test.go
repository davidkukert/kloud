package s3auth

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

func signChunkPayload(key []byte, amzDate, scope, prevSig, chunkSHA256 string) string {
	sts := strings.Join([]string{
		"AWS4-HMAC-SHA256-PAYLOAD",
		amzDate,
		scope,
		prevSig,
		EmptyPayloadHash,
		chunkSHA256,
	}, "\n")
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(sts))
	return hex.EncodeToString(mac.Sum(nil))
}

func signTrailerPayload(key []byte, amzDate, scope, prevSig, canonicalTrailers string) string {
	sum := sha256.Sum256([]byte(canonicalTrailers))
	sts := strings.Join([]string{
		"AWS4-HMAC-SHA256-TRAILER",
		amzDate,
		scope,
		prevSig,
		hex.EncodeToString(sum[:]),
	}, "\n")
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(sts))
	return hex.EncodeToString(mac.Sum(nil))
}

func TestAWSChunkedReaderRejectsOversizedHeaderLine(t *testing.T) {
	oversized := strings.Repeat("a", maxChunkLineBytes+64) + "\n"
	cr := NewAWSChunkedReader(strings.NewReader(oversized))
	buf := make([]byte, 16)
	if _, err := cr.Read(buf); err == nil {
		t.Fatal("expected oversized chunk header line to be rejected")
	}
}

func TestAWSChunkedReaderTrailerSignatureVerification(t *testing.T) {
	key := DeriveSigningKey("secret123", "20261231", "us-east-1", ServiceS3)
	amzDate := "20261231T120000Z"
	scope := "20261231/us-east-1/s3/aws4_request"
	seed := strings.Repeat("a", 64)
	payload := []byte("hello world")
	pSum := sha256.Sum256(payload)
	c1Sig := signChunkPayload(key, amzDate, scope, seed, hex.EncodeToString(pSum[:]))
	c0Sig := signChunkPayload(key, amzDate, scope, c1Sig, EmptyPayloadHash)
	checksumTrailer := "x-amz-checksum-crc32:DUoRhQ==\n"
	tSig := signTrailerPayload(key, amzDate, scope, c0Sig, checksumTrailer)

	buildStream := func(trailerLine string) string {
		var b bytes.Buffer
		b.WriteString("b;chunk-signature=" + c1Sig + "\r\n")
		b.Write(payload)
		b.WriteString("\r\n0;chunk-signature=" + c0Sig + "\r\n")
		b.WriteString("x-amz-checksum-crc32:DUoRhQ==\r\n")
		if trailerLine != "" {
			b.WriteString(trailerLine + "\r\n")
		}
		b.WriteString("\r\n")
		return b.String()
	}

	cfg := ChunkVerifyConfig{
		VerifySignatures:       true,
		VerifyTrailerSignature: true,
		SigningKey:             key,
		AmzDate:                amzDate,
		Scope:                  scope,
		SeedSignature:          seed,
	}

	// Valid trailer signature succeeds.
	cr := NewAWSChunkedReaderWithVerify(strings.NewReader(buildStream("x-amz-trailer-signature:"+tSig)), cfg)
	got, err := io.ReadAll(cr)
	if err != nil {
		t.Fatalf("expected valid trailer signature to succeed, got: %v", err)
	}
	if string(got) != string(payload) {
		t.Fatalf("unexpected decoded payload: %q", string(got))
	}

	// Invalid trailer signature fails.
	crBad := NewAWSChunkedReaderWithVerify(strings.NewReader(buildStream("x-amz-trailer-signature:"+strings.Repeat("0", 64))), cfg)
	if _, err := io.ReadAll(crBad); !errors.Is(err, ErrChunkSignatureMismatch) {
		t.Fatalf("expected ErrChunkSignatureMismatch on bad trailer sig, got: %v", err)
	}

	// Missing trailer signature fails.
	crMiss := NewAWSChunkedReaderWithVerify(strings.NewReader(buildStream("")), cfg)
	if _, err := io.ReadAll(crMiss); !errors.Is(err, ErrChunkSignatureMismatch) {
		t.Fatalf("expected ErrChunkSignatureMismatch on missing trailer sig, got: %v", err)
	}

	// Truncated stream hitting EOF right after the first chunk (missing terminating 0-byte chunk) fails.
	truncCfg := cfg
	truncCfg.VerifyTrailerSignature = false
	truncStream := "b;chunk-signature=" + c1Sig + "\r\n" + string(payload) + "\r\n"
	crTrunc := NewAWSChunkedReaderWithVerify(strings.NewReader(truncStream), truncCfg)
	if _, err := io.ReadAll(crTrunc); !errors.Is(err, ErrChunkSignatureMismatch) {
		t.Fatalf("expected ErrChunkSignatureMismatch on premature EOF at chunk boundary, got: %v", err)
	}

	// Truncated stream hitting EOF right at the end of chunk payload without CRLF fails.
	truncNoCRLF := "b;chunk-signature=" + c1Sig + "\r\n" + string(payload)
	crTruncNoCRLF := NewAWSChunkedReaderWithVerify(strings.NewReader(truncNoCRLF), truncCfg)
	if _, err := io.ReadAll(crTruncNoCRLF); !errors.Is(err, ErrChunkSignatureMismatch) {
		t.Fatalf("expected ErrChunkSignatureMismatch on premature EOF without CRLF, got: %v", err)
	}

	// Unsigned stream truncated right after a complete chunk (missing terminating 0 chunk) must fail with ErrUnexpectedEOF.
	unsignedTrunc := "b\r\n" + string(payload) + "\r\n"
	crUnsignedTrunc := NewAWSChunkedReader(strings.NewReader(unsignedTrunc))
	if _, err := io.ReadAll(crUnsignedTrunc); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected io.ErrUnexpectedEOF on unsigned chunked stream missing 0 chunk, got: %v", err)
	}
}

func TestVerifyPostPolicyHardening(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	lookup := func(id string) (string, any, error) {
		return "secretkey", "caller", nil
	}

	fields, err := GeneratePresignedPost(PresignedPostOptions{
		Bucket:       "uploads",
		Key:          "user/file.txt",
		Region:       "us-east-1",
		AccessKeyID:  "AKIA1",
		SecretKey:    "secretkey",
		Expires:      10 * time.Minute,
		MaxSizeBytes: 1024,
		SignedTime:   now,
	})
	if err != nil {
		t.Fatalf("GeneratePresignedPost: %v", err)
	}

	// Injecting an uncovered field must fail policy verification.
	injected := make(map[string]string, len(fields)+1)
	for k, v := range fields {
		injected[k] = v
	}
	injected["success_action_redirect"] = "https://evil.example/steal"
	if _, err := VerifyPostPolicy("uploads", injected, 10, lookup, now); !errors.Is(err, ErrPolicyViolation) {
		t.Fatalf("expected ErrPolicyViolation for uncovered field, got: %v", err)
	}

	// Mismatched x-amz-date vs cred.Date must fail.
	badDate := make(map[string]string, len(fields))
	for k, v := range fields {
		badDate[k] = v
	}
	badDate["x-amz-date"] = "20261230T120000Z"
	if _, err := VerifyPostPolicy("uploads", badDate, 10, lookup, now); !errors.Is(err, ErrMalformedAuth) {
		t.Fatalf("expected ErrMalformedAuth for mismatched x-amz-date, got: %v", err)
	}

	// Policy omitting "bucket" condition must fail.
	dateStr := now.Format(DateFormat)
	amzDate := now.Format(TimeFormat)
	cred := "AKIA1/" + dateStr + "/us-east-1/s3/aws4_request"
	rawPolicy, _ := json.Marshal(map[string]any{
		"expiration": now.Add(10 * time.Minute).Format(time.RFC3339),
		"conditions": []any{
			map[string]string{"key": "user/file.txt"},
		},
	})
	b64Policy := base64.StdEncoding.EncodeToString(rawPolicy)
	sk := DeriveSigningKey("secretkey", dateStr, "us-east-1", ServiceS3)
	sig := hex.EncodeToString(hmacSHA256(sk, b64Policy))
	noBucketFields := map[string]string{
		"policy":           b64Policy,
		"x-amz-algorithm":  Algorithm,
		"x-amz-credential": cred,
		"x-amz-date":       amzDate,
		"x-amz-signature":  sig,
		"key":              "user/file.txt",
	}
	if _, err := VerifyPostPolicy("uploads", noBucketFields, 10, lookup, now); !errors.Is(err, ErrPolicyViolation) {
		t.Fatalf("expected ErrPolicyViolation when policy omits bucket condition, got: %v", err)
	}
}
