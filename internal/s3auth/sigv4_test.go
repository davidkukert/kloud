package s3auth

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func signHeaderRequest(req *http.Request, accessKey, secretKey, region, payloadHash string, now time.Time) {
	dateStr := now.UTC().Format(DateFormat)
	amzDate := now.UTC().Format(TimeFormat)
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)

	signed := []string{"host", "x-amz-content-sha256", "x-amz-date"}
	canonHeaders, normSigned, _ := buildCanonicalHeaders(req, signed)
	canonReq := strings.Join([]string{
		req.Method,
		canonicalURI(req.URL),
		CanonicalQueryString(req.URL.RawQuery, false),
		canonHeaders,
		normSigned,
		payloadHash,
	}, "\n")
	scope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStr, region)
	sts := strings.Join([]string{Algorithm, amzDate, scope, sha256Hex([]byte(canonReq))}, "\n")
	sig := computeSignature(secretKey, dateStr, region, ServiceS3, sts)
	req.Header.Set("Authorization", fmt.Sprintf("%s Credential=%s/%s, SignedHeaders=%s, Signature=%s", Algorithm, accessKey, scope, normSigned, sig))
}

func TestVerifyHeaderAuthAndEncoding(t *testing.T) {
	fixed := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	origNow := NowFunc
	NowFunc = func() time.Time { return fixed }
	defer func() { NowFunc = origNow }()

	const ak = "KLDTESTKEY1234567890"
	const sk = "testSecretKeyValue/With+Chars==123456789"
	lookup := func(id string) (string, any, error) {
		if id == ak {
			return sk, "user-1", nil
		}
		return "", nil, ErrInvalidAccessID
	}

	req := httptest.NewRequest(http.MethodPut, "http://localhost:9000/my-bucket/docs/a+b%20relat%C3%B3rio.pdf?uploads", bytes.NewReader([]byte("abc")))
	signHeaderRequest(req, ak, sk, "us-east-1", sha256Hex([]byte("abc")), fixed)

	res, err := VerifyRequest(req, lookup, "us-east-1")
	if err != nil {
		t.Fatalf("VerifyRequest failed: %v", err)
	}
	if res.Anonymous || res.AccessKeyID != ak || res.Caller != "user-1" {
		t.Fatalf("unexpected auth result: %+v", res)
	}

	// Wrong secret must fail.
	reqBad := httptest.NewRequest(http.MethodGet, "http://localhost:9000/my-bucket/file.txt", nil)
	signHeaderRequest(reqBad, ak, "wrong-secret", "us-east-1", EmptyPayloadHash, fixed)
	if _, err := VerifyRequest(reqBad, lookup, "us-east-1"); err != ErrSignatureMismatch {
		t.Fatalf("expected ErrSignatureMismatch, got %v", err)
	}

	// Clock skew must fail.
	reqOld := httptest.NewRequest(http.MethodGet, "http://localhost:9000/my-bucket/file.txt", nil)
	signHeaderRequest(reqOld, ak, sk, "us-east-1", EmptyPayloadHash, fixed.Add(-20*time.Minute))
	if _, err := VerifyRequest(reqOld, lookup, "us-east-1"); err != ErrRequestSkewed {
		t.Fatalf("expected ErrRequestSkewed, got %v", err)
	}

	// Anonymous request passes with Anonymous=true.
	anonReq := httptest.NewRequest(http.MethodGet, "http://localhost:9000/public-bucket/logo.png", nil)
	anonRes, err := VerifyRequest(anonReq, lookup, "us-east-1")
	if err != nil || !anonRes.Anonymous {
		t.Fatalf("expected anonymous result, got %+v err=%v", anonRes, err)
	}
}

func TestPresignedURLRoundTripAndExpiry(t *testing.T) {
	fixed := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	origNow := NowFunc
	NowFunc = func() time.Time { return fixed }
	defer func() { NowFunc = origNow }()

	const ak = "KLDPRESIGN0123456789"
	const sk = "secretPresignKeyABCDEFGHIJKLMNOPQRSTUVWXYZ"
	lookup := func(id string) (string, any, error) {
		if id == ak {
			return sk, "owner", nil
		}
		return "", nil, ErrInvalidAccessID
	}

	signedURL, err := GeneratePresignedURL(PresignOptions{
		Endpoint:    "http://localhost:9000",
		Method:      http.MethodGet,
		Bucket:      "assets",
		Key:         "photos/hello world+1.png",
		Region:      "us-east-1",
		AccessKeyID: ak,
		SecretKey:   sk,
		Expires:     5 * time.Minute,
		QueryParams: map[string]string{
			"response-content-disposition": `attachment; filename="hello.png"`,
		},
		SignedTime: fixed,
	})
	if err != nil {
		t.Fatalf("GeneratePresignedURL: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, signedURL, nil)
	res, err := VerifyRequest(req, lookup, "us-east-1")
	if err != nil {
		t.Fatalf("VerifyRequest presigned: %v", err)
	}
	if !res.Presigned || res.AccessKeyID != ak {
		t.Fatalf("unexpected presign result: %+v", res)
	}

	// Expire the URL.
	NowFunc = func() time.Time { return fixed.Add(6 * time.Minute) }
	if _, err := VerifyRequest(req, lookup, "us-east-1"); err != ErrPresignExpired {
		t.Fatalf("expected ErrPresignExpired, got %v", err)
	}
}

func TestCanonicalQueryStringNoEquals(t *testing.T) {
	got := CanonicalQueryString("versioning&prefix=docs%2F&uploads", false)
	want := "prefix=docs%2F&uploads=&versioning="
	if got != want {
		t.Fatalf("CanonicalQueryString mismatch: got %q want %q", got, want)
	}
}

func TestAWSChunkedReader(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "unsigned with trailer",
			raw:  "5\r\nhello\r\n6\r\n world\r\n0\r\nx-amz-checksum-crc32:AAAAAA==\r\n\r\n",
			want: "hello world",
		},
		{
			name: "signed chunks with signature trailer",
			raw:  "5;chunk-signature=deadbeef\r\nkloud\r\n1;chunk-signature=cafebabe\r\n!\r\n0;chunk-signature=0000\r\nx-amz-trailer-signature:1234\r\n\r\n",
			want: "kloud!",
		},
		{
			name: "empty body chunk",
			raw:  "0\r\n\r\n",
			want: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			reader := NewAWSChunkedReader(strings.NewReader(tc.raw))
			got, err := io.ReadAll(reader)
			if err != nil {
				t.Fatalf("ReadAll: %v", err)
			}
			if string(got) != tc.want {
				t.Fatalf("decoded mismatch: got %q want %q", string(got), tc.want)
			}
		})
	}
}

func TestAWSChunkedSignatureVerification(t *testing.T) {
	signingKey := DeriveSigningKey("secretKey123", "20261231", "us-east-1", ServiceS3)
	amzDate := "20261231T000000Z"
	scope := "20261231/us-east-1/s3/aws4_request"
	seedSig := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	signChunk := func(prevSig, data string) string {
		sts := strings.Join([]string{
			"AWS4-HMAC-SHA256-PAYLOAD",
			amzDate,
			scope,
			prevSig,
			EmptyPayloadHash,
			sha256Hex([]byte(data)),
		}, "\n")
		return fmt.Sprintf("%x", hmacSHA256(signingKey, sts))
	}

	c1 := "hello "
	c2 := "signed kloud!"
	s1 := signChunk(seedSig, c1)
	s2 := signChunk(s1, c2)
	s3 := signChunk(s2, "")

	stream := fmt.Sprintf("%x;chunk-signature=%s\r\n%s\r\n%x;chunk-signature=%s\r\n%s\r\n0;chunk-signature=%s\r\n\r\n",
		len(c1), s1, c1,
		len(c2), s2, c2,
		s3,
	)

	cfg := ChunkVerifyConfig{
		VerifySignatures: true,
		SigningKey:       signingKey,
		AmzDate:          amzDate,
		Scope:            scope,
		SeedSignature:    seedSig,
	}

	got, err := io.ReadAll(NewAWSChunkedReaderWithVerify(strings.NewReader(stream), cfg))
	if err != nil {
		t.Fatalf("expected valid signed chunks, got error: %v", err)
	}
	if string(got) != c1+c2 {
		t.Fatalf("decoded mismatch: got %q want %q", string(got), c1+c2)
	}

	// Tamper chunk payload byte -> must fail with ErrChunkSignatureMismatch.
	tampered := strings.Replace(stream, "signed kloud!", "signed Xloud!", 1)
	if _, err := io.ReadAll(NewAWSChunkedReaderWithVerify(strings.NewReader(tampered), cfg)); err != ErrChunkSignatureMismatch {
		t.Fatalf("expected ErrChunkSignatureMismatch for tampered payload, got %v", err)
	}

	// Tamper terminating 0-chunk signature -> must fail with ErrChunkSignatureMismatch.
	badEnd := strings.Replace(stream, s3, strings.Repeat("a", len(s3)), 1)
	if _, err := io.ReadAll(NewAWSChunkedReaderWithVerify(strings.NewReader(badEnd), cfg)); err != ErrChunkSignatureMismatch {
		t.Fatalf("expected ErrChunkSignatureMismatch for bad end chunk sig, got %v", err)
	}
}

func TestVerifyRequestRequiresHostSignedHeader(t *testing.T) {
	fixed := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	origNow := NowFunc
	NowFunc = func() time.Time { return fixed }
	defer func() { NowFunc = origNow }()

	const ak = "KLDHOSTTEST123456789"
	const sk = "secretHostTestKey12345678901234567890"
	lookup := func(id string) (string, any, error) {
		if id == ak {
			return sk, "user-1", nil
		}
		return "", nil, ErrInvalidAccessID
	}

	dateStr := fixed.UTC().Format(DateFormat)
	amzDate := fixed.UTC().Format(TimeFormat)
	scope := fmt.Sprintf("%s/us-east-1/s3/aws4_request", dateStr)

	// Header auth omitting host from SignedHeaders must fail with ErrMalformedAuth.
	req := httptest.NewRequest(http.MethodGet, "http://bucket-a.s3.test/file.txt", nil)
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", EmptyPayloadHash)
	signed := []string{"x-amz-content-sha256", "x-amz-date"}
	canonHeaders, normSigned, _ := buildCanonicalHeaders(req, signed)
	canonReq := strings.Join([]string{
		req.Method,
		canonicalURI(req.URL),
		CanonicalQueryString(req.URL.RawQuery, false),
		canonHeaders,
		normSigned,
		EmptyPayloadHash,
	}, "\n")
	sts := strings.Join([]string{Algorithm, amzDate, scope, sha256Hex([]byte(canonReq))}, "\n")
	sig := computeSignature(sk, dateStr, "us-east-1", ServiceS3, sts)
	req.Header.Set("Authorization", fmt.Sprintf("%s Credential=%s/%s, SignedHeaders=%s, Signature=%s", Algorithm, ak, scope, normSigned, sig))
	if _, err := VerifyRequest(req, lookup, "us-east-1"); err != ErrMalformedAuth {
		t.Fatalf("header auth without host in SignedHeaders: expected ErrMalformedAuth, got %v", err)
	}

	// Query presigned auth omitting host from X-Amz-SignedHeaders must fail with ErrMalformedAuth.
	qReq := httptest.NewRequest(http.MethodGet, "http://bucket-a.s3.test/file.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential="+ak+"%2F"+strings.ReplaceAll(scope, "/", "%2F")+"&X-Amz-Date="+amzDate+"&X-Amz-Expires=300&X-Amz-SignedHeaders=x-amz-date", nil)
	qCanonH, qNormS, _ := buildCanonicalHeaders(qReq, []string{"x-amz-date"})
	qCanonReq := strings.Join([]string{
		qReq.Method,
		canonicalURI(qReq.URL),
		CanonicalQueryString(qReq.URL.RawQuery, true),
		qCanonH,
		qNormS,
		UnsignedPayload,
	}, "\n")
	qSTS := strings.Join([]string{Algorithm, amzDate, scope, sha256Hex([]byte(qCanonReq))}, "\n")
	qSig := computeSignature(sk, dateStr, "us-east-1", ServiceS3, qSTS)
	q := qReq.URL.Query()
	q.Set("X-Amz-Signature", qSig)
	qReq.URL.RawQuery = q.Encode()
	if _, err := VerifyRequest(qReq, lookup, "us-east-1"); err != ErrMalformedAuth {
		t.Fatalf("query auth without host in SignedHeaders: expected ErrMalformedAuth, got %v", err)
	}
}
