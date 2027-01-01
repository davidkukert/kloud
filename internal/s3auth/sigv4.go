package s3auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	Algorithm         = "AWS4-HMAC-SHA256"
	ServiceS3         = "s3"
	Terminator        = "aws4_request"
	TimeFormat        = "20060102T150405Z"
	DateFormat        = "20060102"
	EmptyPayloadHash  = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	UnsignedPayload   = "UNSIGNED-PAYLOAD"
	MaxClockSkew      = 15 * time.Minute
	MaxPresignSeconds = 604800 // 7 days
)

var (
	ErrMalformedAuth   = errors.New("authorization header malformed")
	ErrInvalidAccessID = errors.New("invalid access key id")
	ErrSignatureMismatch = errors.New("signature does not match")
	ErrRequestSkewed   = errors.New("request time too skewed")
	ErrPresignExpired  = errors.New("presigned url expired")
)

// SecretLookupFunc resolves an accessKeyID into its plaintext secret and caller context.
type SecretLookupFunc func(accessKeyID string) (secret string, meta any, err error)

// AuthResult describes the authentication outcome for an S3 HTTP request.
type AuthResult struct {
	Anonymous     bool
	Presigned     bool
	AccessKeyID   string
	Region        string
	PayloadHash   string
	SigningKey    []byte
	AmzDate       string
	Scope         string
	SeedSignature string
	Caller        any
}

// NowFunc allows tests to override wall-clock time deterministically.
var NowFunc = func() time.Time { return time.Now().UTC() }

// VerifyRequest authenticates an S3 HTTP request using AWS SigV4 header auth, presigned query auth, or anonymous access.
func VerifyRequest(r *http.Request, lookup SecretLookupFunc, expectedRegion string) (*AuthResult, error) {
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	q := r.URL.Query()

	if authHeader != "" {
		return verifyHeaderAuth(r, authHeader, lookup)
	}
	if q.Get("X-Amz-Algorithm") != "" || q.Get("X-Amz-Signature") != "" {
		return verifyQueryAuth(r, q, lookup)
	}
	return &AuthResult{Anonymous: true}, nil
}

type parsedCredential struct {
	AccessKeyID string
	Date        string
	Region      string
	Service     string
	Terminator  string
}

func parseCredential(raw string) (*parsedCredential, error) {
	parts := strings.Split(strings.TrimSpace(raw), "/")
	if len(parts) != 5 {
		return nil, ErrMalformedAuth
	}
	if parts[0] == "" || parts[1] == "" || parts[2] == "" || parts[3] != ServiceS3 || parts[4] != Terminator {
		return nil, ErrMalformedAuth
	}
	return &parsedCredential{
		AccessKeyID: parts[0],
		Date:        parts[1],
		Region:      parts[2],
		Service:     parts[3],
		Terminator:  parts[4],
	}, nil
}

func verifyHeaderAuth(r *http.Request, header string, lookup SecretLookupFunc) (*AuthResult, error) {
	if !strings.HasPrefix(header, Algorithm+" ") {
		return nil, ErrMalformedAuth
	}
	rest := strings.TrimPrefix(header, Algorithm+" ")
	fields := map[string]string{}
	for _, part := range strings.Split(rest, ",") {
		part = strings.TrimSpace(part)
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			return nil, ErrMalformedAuth
		}
		fields[strings.TrimSpace(kv[0])] = strings.TrimSpace(kv[1])
	}

	cred, err := parseCredential(fields["Credential"])
	if err != nil {
		return nil, err
	}
	signedHeadersRaw := fields["SignedHeaders"]
	providedSig := strings.ToLower(fields["Signature"])
	if signedHeadersRaw == "" || providedSig == "" {
		return nil, ErrMalformedAuth
	}

	amzDate := r.Header.Get("X-Amz-Date")
	var reqTime time.Time
	if amzDate != "" {
		reqTime, err = time.Parse(TimeFormat, amzDate)
		if err != nil {
			return nil, ErrMalformedAuth
		}
	} else if dateHdr := r.Header.Get("Date"); dateHdr != "" {
		reqTime, err = http.ParseTime(dateHdr)
		if err != nil {
			return nil, ErrMalformedAuth
		}
		amzDate = reqTime.UTC().Format(TimeFormat)
	} else {
		return nil, ErrMalformedAuth
	}

	diff := NowFunc().Sub(reqTime)
	if diff < 0 {
		diff = -diff
	}
	if diff > MaxClockSkew {
		return nil, ErrRequestSkewed
	}
	if reqTime.UTC().Format(DateFormat) != cred.Date {
		return nil, ErrSignatureMismatch
	}

	secret, caller, err := lookup(cred.AccessKeyID)
	if err != nil {
		return nil, ErrInvalidAccessID
	}

	payloadHash := r.Header.Get("X-Amz-Content-Sha256")
	if payloadHash == "" {
		payloadHash = EmptyPayloadHash
	}

	signedHeaders := strings.Split(signedHeadersRaw, ";")
	if !containsSignedHeader(signedHeaders, "host") {
		return nil, ErrMalformedAuth
	}
	canonHeaders, normalizedSigned, err := buildCanonicalHeaders(r, signedHeaders)
	if err != nil {
		return nil, err
	}

	canonReq := strings.Join([]string{
		r.Method,
		canonicalURI(r.URL),
		CanonicalQueryString(r.URL.RawQuery, false),
		canonHeaders,
		normalizedSigned,
		payloadHash,
	}, "\n")

	scope := fmt.Sprintf("%s/%s/%s/%s", cred.Date, cred.Region, ServiceS3, Terminator)
	stringToSign := strings.Join([]string{
		Algorithm,
		amzDate,
		scope,
		sha256Hex([]byte(canonReq)),
	}, "\n")

	signingKey := DeriveSigningKey(secret, cred.Date, cred.Region, ServiceS3)
	expectedSig := hex.EncodeToString(hmacSHA256(signingKey, stringToSign))
	if !hmac.Equal([]byte(expectedSig), []byte(providedSig)) {
		return nil, ErrSignatureMismatch
	}

	return &AuthResult{
		AccessKeyID:   cred.AccessKeyID,
		Region:        cred.Region,
		PayloadHash:   payloadHash,
		SigningKey:    signingKey,
		AmzDate:       amzDate,
		Scope:         scope,
		SeedSignature: expectedSig,
		Caller:        caller,
	}, nil
}

func verifyQueryAuth(r *http.Request, q url.Values, lookup SecretLookupFunc) (*AuthResult, error) {
	if q.Get("X-Amz-Algorithm") != Algorithm {
		return nil, ErrMalformedAuth
	}
	cred, err := parseCredential(q.Get("X-Amz-Credential"))
	if err != nil {
		return nil, err
	}
	amzDate := q.Get("X-Amz-Date")
	expiresRaw := q.Get("X-Amz-Expires")
	signedHeadersRaw := q.Get("X-Amz-SignedHeaders")
	providedSig := strings.ToLower(q.Get("X-Amz-Signature"))
	if amzDate == "" || expiresRaw == "" || signedHeadersRaw == "" || providedSig == "" {
		return nil, ErrMalformedAuth
	}

	reqTime, err := time.Parse(TimeFormat, amzDate)
	if err != nil {
		return nil, ErrMalformedAuth
	}
	expiresSec, err := strconv.Atoi(expiresRaw)
	if err != nil || expiresSec < 1 || expiresSec > MaxPresignSeconds {
		return nil, ErrMalformedAuth
	}
	now := NowFunc()
	if now.After(reqTime.Add(time.Duration(expiresSec) * time.Second)) {
		return nil, ErrPresignExpired
	}
	if reqTime.Sub(now) > MaxClockSkew {
		return nil, ErrRequestSkewed
	}
	if reqTime.UTC().Format(DateFormat) != cred.Date {
		return nil, ErrSignatureMismatch
	}

	secret, caller, err := lookup(cred.AccessKeyID)
	if err != nil {
		return nil, ErrInvalidAccessID
	}

	payloadHash := UnsignedPayload
	if explicit := q.Get("X-Amz-Content-Sha256"); explicit != "" {
		payloadHash = explicit
	}

	signedHeaders := strings.Split(signedHeadersRaw, ";")
	if !containsSignedHeader(signedHeaders, "host") {
		return nil, ErrMalformedAuth
	}
	canonHeaders, normalizedSigned, err := buildCanonicalHeaders(r, signedHeaders)
	if err != nil {
		return nil, err
	}

	canonReq := strings.Join([]string{
		r.Method,
		canonicalURI(r.URL),
		CanonicalQueryString(r.URL.RawQuery, true),
		canonHeaders,
		normalizedSigned,
		payloadHash,
	}, "\n")

	scope := fmt.Sprintf("%s/%s/%s/%s", cred.Date, cred.Region, ServiceS3, Terminator)
	stringToSign := strings.Join([]string{
		Algorithm,
		amzDate,
		scope,
		sha256Hex([]byte(canonReq)),
	}, "\n")

	expectedSig := computeSignature(secret, cred.Date, cred.Region, ServiceS3, stringToSign)
	if !hmac.Equal([]byte(expectedSig), []byte(providedSig)) {
		return nil, ErrSignatureMismatch
	}

	return &AuthResult{
		Presigned:   true,
		AccessKeyID: cred.AccessKeyID,
		Region:      cred.Region,
		PayloadHash: payloadHash,
		Caller:      caller,
	}, nil
}

func containsSignedHeader(headers []string, target string) bool {
	for _, h := range headers {
		if strings.EqualFold(strings.TrimSpace(h), target) {
			return true
		}
	}
	return false
}

// PresignOptions configures generation of an S3 SigV4 presigned URL.
type PresignOptions struct {
	Endpoint      string // e.g. http://localhost:9000
	Method        string // GET or PUT
	Bucket        string
	Key           string
	Region        string
	AccessKeyID   string
	SecretKey     string
	Expires       time.Duration
	QueryParams   map[string]string
	SignedTime    time.Time
	ContentType   string
}

// GeneratePresignedURL builds a path-style SigV4 presigned URL for GET or PUT object operations.
func GeneratePresignedURL(opts PresignOptions) (string, error) {
	if opts.Method == "" {
		opts.Method = http.MethodGet
	}
	opts.Method = strings.ToUpper(opts.Method)
	if opts.Region == "" {
		opts.Region = "us-east-1"
	}
	expSec := int(opts.Expires.Seconds())
	if expSec <= 0 {
		expSec = 900
	}
	if expSec > MaxPresignSeconds {
		expSec = MaxPresignSeconds
	}
	now := opts.SignedTime.UTC()
	if opts.SignedTime.IsZero() {
		now = NowFunc()
	}

	u, err := url.Parse(strings.TrimRight(opts.Endpoint, "/"))
	if err != nil {
		return "", fmt.Errorf("parse endpoint: %w", err)
	}

	rawPath := "/" + opts.Bucket + "/" + strings.TrimPrefix(opts.Key, "/")
	encodedURI := AWSEncodeURI(rawPath)

	dateStr := now.Format(DateFormat)
	amzDate := now.Format(TimeFormat)
	scope := fmt.Sprintf("%s/%s/%s/%s", dateStr, opts.Region, ServiceS3, Terminator)

	q := url.Values{}
	for k, v := range opts.QueryParams {
		if k != "" {
			q.Set(k, v)
		}
	}
	q.Set("X-Amz-Algorithm", Algorithm)
	q.Set("X-Amz-Credential", opts.AccessKeyID+"/"+scope)
	q.Set("X-Amz-Date", amzDate)
	q.Set("X-Amz-Expires", strconv.Itoa(expSec))
	q.Set("X-Amz-SignedHeaders", "host")

	canonQuery := CanonicalQueryStringFromValues(q, false)
	host := u.Host
	canonHeaders := "host:" + host + "\n"

	canonReq := strings.Join([]string{
		opts.Method,
		encodedURI,
		canonQuery,
		canonHeaders,
		"host",
		UnsignedPayload,
	}, "\n")

	stringToSign := strings.Join([]string{
		Algorithm,
		amzDate,
		scope,
		sha256Hex([]byte(canonReq)),
	}, "\n")

	sig := computeSignature(opts.SecretKey, dateStr, opts.Region, ServiceS3, stringToSign)
	finalQuery := canonQuery + "&X-Amz-Signature=" + sig
	return fmt.Sprintf("%s://%s%s?%s", u.Scheme, u.Host, encodedURI, finalQuery), nil
}

func buildCanonicalHeaders(r *http.Request, signedHeaders []string) (canonical string, normalizedNames string, err error) {
	seen := make(map[string]struct{}, len(signedHeaders))
	names := make([]string, 0, len(signedHeaders))
	for _, h := range signedHeaders {
		name := strings.ToLower(strings.TrimSpace(h))
		if name == "" {
			return "", "", ErrMalformedAuth
		}
		if _, ok := seen[name]; !ok {
			seen[name] = struct{}{}
			names = append(names, name)
		}
	}
	sort.Strings(names)

	var b strings.Builder
	for _, name := range names {
		val := lookupHeaderValue(r, name)
		b.WriteString(name)
		b.WriteByte(':')
		b.WriteString(val)
		b.WriteByte('\n')
	}
	return b.String(), strings.Join(names, ";"), nil
}

func lookupHeaderValue(r *http.Request, lowerName string) string {
	switch lowerName {
	case "host":
		return normalizeHeaderWhitespace(r.Host)
	case "content-length":
		if vals := r.Header.Values("Content-Length"); len(vals) > 0 {
			return joinNormalizedValues(vals)
		}
		if r.ContentLength >= 0 {
			return strconv.FormatInt(r.ContentLength, 10)
		}
		return ""
	default:
		vals := r.Header.Values(lowerName)
		return joinNormalizedValues(vals)
	}
}

func joinNormalizedValues(vals []string) string {
	out := make([]string, 0, len(vals))
	for _, v := range vals {
		out = append(out, normalizeHeaderWhitespace(v))
	}
	return strings.Join(out, ",")
}

func normalizeHeaderWhitespace(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	inSpace := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == ' ' || c == '\t' {
			if !inSpace {
				b.WriteByte(' ')
				inSpace = true
			}
			continue
		}
		inSpace = false
		b.WriteByte(c)
	}
	return b.String()
}

func canonicalURI(u *url.URL) string {
	if u.RawPath != "" {
		segments := strings.Split(u.RawPath, "/")
		for i, seg := range segments {
			decoded, err := url.PathUnescape(seg)
			if err != nil {
				segments[i] = AWSEncodeComponent(seg)
			} else {
				segments[i] = AWSEncodeComponent(decoded)
			}
		}
		res := strings.Join(segments, "/")
		if res == "" {
			return "/"
		}
		return res
	}
	if u.Path == "" {
		return "/"
	}
	return AWSEncodeURI(u.Path)
}

// AWSEncodeURI encodes a URI path per RFC 3986 while keeping '/' separators unescaped.
func AWSEncodeURI(path string) string {
	if path == "" {
		return "/"
	}
	var b strings.Builder
	for i := 0; i < len(path); i++ {
		c := path[i]
		if isUnreserved(c) || c == '/' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// AWSEncodeComponent encodes a single URI component or query key/value per RFC 3986.
func AWSEncodeComponent(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isUnreserved(c) {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func isUnreserved(c byte) bool {
	return (c >= 'A' && c <= 'Z') ||
		(c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9') ||
		c == '-' || c == '_' || c == '.' || c == '~'
}

type queryPair struct {
	key string
	val string
}

// CanonicalQueryString produces the AWS SigV4 canonical query string from a raw query.
func CanonicalQueryString(rawQuery string, excludeSignature bool) string {
	if rawQuery == "" {
		return ""
	}
	parts := strings.Split(rawQuery, "&")
	pairs := make([]queryPair, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			continue
		}
		kRaw, vRaw, hasEq := strings.Cut(p, "=")
		kDec, err := url.QueryUnescape(kRaw)
		if err != nil {
			kDec = kRaw
		}
		if excludeSignature && kDec == "X-Amz-Signature" {
			continue
		}
		vDec := ""
		if hasEq {
			vDec, err = url.QueryUnescape(vRaw)
			if err != nil {
				vDec = vRaw
			}
		}
		pairs = append(pairs, queryPair{
			key: AWSEncodeComponent(kDec),
			val: AWSEncodeComponent(vDec),
		})
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].key != pairs[j].key {
			return pairs[i].key < pairs[j].key
		}
		return pairs[i].val < pairs[j].val
	})
	var b strings.Builder
	for i, p := range pairs {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(p.key)
		b.WriteByte('=')
		b.WriteString(p.val)
	}
	return b.String()
}

// CanonicalQueryStringFromValues builds the canonical query string from url.Values.
func CanonicalQueryStringFromValues(values url.Values, excludeSignature bool) string {
	pairs := make([]queryPair, 0, len(values))
	for k, vals := range values {
		if excludeSignature && k == "X-Amz-Signature" {
			continue
		}
		ek := AWSEncodeComponent(k)
		for _, v := range vals {
			pairs = append(pairs, queryPair{key: ek, val: AWSEncodeComponent(v)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].key != pairs[j].key {
			return pairs[i].key < pairs[j].key
		}
		return pairs[i].val < pairs[j].val
	})
	var b strings.Builder
	for i, p := range pairs {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(p.key)
		b.WriteByte('=')
		b.WriteString(p.val)
	}
	return b.String()
}

// DeriveSigningKey computes the AWS SigV4 signing key for a given secret, date, region, and service.
func DeriveSigningKey(secret, dateStr, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secret), dateStr)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	return hmacSHA256(kService, Terminator)
}

func computeSignature(secret, dateStr, region, service, stringToSign string) string {
	return hex.EncodeToString(hmacSHA256(DeriveSigningKey(secret, dateStr, region, service), stringToSign))
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// SHA256Hex exports hex-encoded SHA-256 hashing for callers needing payload verification.
func SHA256Hex(data []byte) string {
	return sha256Hex(data)
}
