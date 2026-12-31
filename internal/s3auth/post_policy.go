package s3auth

import (
	"crypto/hmac"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

var (
	ErrInvalidPostPolicy = errors.New("invalid post policy")
	ErrPolicyViolation   = errors.New("post policy condition violated")
)

// PostPolicyDocument defines the JSON policy used in S3 Presigned POST uploads.
type PostPolicyDocument struct {
	Expiration string            `json:"expiration"`
	Conditions []json.RawMessage `json:"conditions"`
}

// PresignedPostOptions configures generation of an S3 SigV4 Presigned POST form.
type PresignedPostOptions struct {
	Bucket                string
	Key                   string
	Region                string
	AccessKeyID           string
	SecretKey             string
	Expires               time.Duration
	MaxSizeBytes          int64
	ContentType           string
	KeyStartsWith         string
	SuccessActionStatus   string
	SuccessActionRedirect string
	SignedTime            time.Time
}

// GeneratePresignedPost returns the base64 policy and form fields ready for multipart/form-data upload.
func GeneratePresignedPost(opts PresignedPostOptions) (map[string]string, error) {
	now := opts.SignedTime.UTC()
	if opts.SignedTime.IsZero() {
		now = NowFunc()
	}
	if opts.Region == "" {
		opts.Region = "us-east-1"
	}
	if opts.Expires <= 0 {
		opts.Expires = 15 * time.Minute
	}
	dateStr := now.Format(DateFormat)
	amzDate := now.Format(TimeFormat)
	cred := fmt.Sprintf("%s/%s/%s/%s/%s", opts.AccessKeyID, dateStr, opts.Region, ServiceS3, Terminator)

	conds := []any{
		map[string]string{"bucket": opts.Bucket},
		map[string]string{"x-amz-algorithm": Algorithm},
		map[string]string{"x-amz-credential": cred},
		map[string]string{"x-amz-date": amzDate},
	}
	if opts.KeyStartsWith != "" {
		conds = append(conds, []string{"starts-with", "$key", opts.KeyStartsWith})
	} else if opts.Key != "" {
		conds = append(conds, map[string]string{"key": opts.Key})
	}
	if opts.ContentType != "" {
		conds = append(conds, []string{"starts-with", "$Content-Type", opts.ContentType})
	}
	if opts.SuccessActionStatus != "" {
		conds = append(conds, map[string]string{"success_action_status": opts.SuccessActionStatus})
	}
	if opts.SuccessActionRedirect != "" {
		conds = append(conds, map[string]string{"success_action_redirect": opts.SuccessActionRedirect})
	}
	if opts.MaxSizeBytes > 0 {
		conds = append(conds, []any{"content-length-range", 0, opts.MaxSizeBytes})
	}

	policyObj := map[string]any{
		"expiration": now.Add(opts.Expires).Format(time.RFC3339),
		"conditions": conds,
	}
	rawPolicy, err := json.Marshal(policyObj)
	if err != nil {
		return nil, err
	}
	b64Policy := base64.StdEncoding.EncodeToString(rawPolicy)
	signingKey := DeriveSigningKey(opts.SecretKey, dateStr, opts.Region, ServiceS3)
	sig := hex.EncodeToString(hmacSHA256(signingKey, b64Policy))

	fields := map[string]string{
		"policy":           b64Policy,
		"x-amz-algorithm":  Algorithm,
		"x-amz-credential": cred,
		"x-amz-date":       amzDate,
		"x-amz-signature":  sig,
	}
	if opts.Key != "" {
		fields["key"] = opts.Key
	}
	if opts.ContentType != "" {
		fields["Content-Type"] = opts.ContentType
	}
	if opts.SuccessActionStatus != "" {
		fields["success_action_status"] = opts.SuccessActionStatus
	}
	if opts.SuccessActionRedirect != "" {
		fields["success_action_redirect"] = opts.SuccessActionRedirect
	}
	return fields, nil
}

func isExemptPostField(lowerKey string) bool {
	if strings.HasPrefix(lowerKey, "x-ignore-") {
		return true
	}
	switch lowerKey {
	case "file", "policy", "x-amz-signature", "x-amz-algorithm", "x-amz-credential",
		"x-amz-date", "x-amz-security-token", "submit":
		return true
	default:
		return false
	}
}

// VerifyPostPolicy validates signature, expiration, and every condition against submitted form fields and file size.
func VerifyPostPolicy(bucket string, fields map[string]string, fileSize int64, lookup SecretLookupFunc, now time.Time) (*AuthResult, error) {
	get := func(k string) string {
		for fk, fv := range fields {
			if strings.EqualFold(fk, k) {
				return fv
			}
		}
		return ""
	}
	alg := get("x-amz-algorithm")
	credRaw := get("x-amz-credential")
	amzDate := get("x-amz-date")
	b64Policy := get("policy")
	providedSig := strings.ToLower(get("x-amz-signature"))

	if alg != Algorithm || credRaw == "" || amzDate == "" || b64Policy == "" || providedSig == "" {
		return nil, ErrMalformedAuth
	}
	cred, err := parseCredential(credRaw)
	if err != nil {
		return nil, err
	}
	if _, err := time.Parse(TimeFormat, amzDate); err != nil || !strings.HasPrefix(amzDate, cred.Date) {
		return nil, ErrMalformedAuth
	}
	secret, caller, err := lookup(cred.AccessKeyID)
	if err != nil {
		return nil, ErrInvalidAccessID
	}
	signingKey := DeriveSigningKey(secret, cred.Date, cred.Region, ServiceS3)
	expectedSig := hex.EncodeToString(hmacSHA256(signingKey, b64Policy))
	if !hmac.Equal([]byte(expectedSig), []byte(providedSig)) {
		return nil, ErrSignatureMismatch
	}

	rawPolicy, err := base64.StdEncoding.DecodeString(b64Policy)
	if err != nil {
		return nil, ErrInvalidPostPolicy
	}
	var doc PostPolicyDocument
	if err := json.Unmarshal(rawPolicy, &doc); err != nil {
		return nil, ErrInvalidPostPolicy
	}
	expTime, err := time.Parse(time.RFC3339, doc.Expiration)
	if err != nil {
		return nil, ErrInvalidPostPolicy
	}
	if now.After(expTime) {
		return nil, ErrPresignExpired
	}

	fieldsWithBucket := make(map[string]string, len(fields)+1)
	for k, v := range fields {
		fieldsWithBucket[strings.ToLower(k)] = v
	}
	fieldsWithBucket["bucket"] = bucket
	coveredFields := make(map[string]bool, len(doc.Conditions)+2)

	for _, rawCond := range doc.Conditions {
		// Object form: {"field": "expected"}
		var obj map[string]string
		if err := json.Unmarshal(rawCond, &obj); err == nil && len(obj) > 0 {
			for k, want := range obj {
				lk := strings.ToLower(k)
				coveredFields[lk] = true
				if fieldsWithBucket[lk] != want {
					return nil, fmt.Errorf("%w: %s mismatch", ErrPolicyViolation, k)
				}
			}
			continue
		}
		// Array form: ["eq"|"starts-with"|"content-length-range", ...]
		var arr []json.RawMessage
		if err := json.Unmarshal(rawCond, &arr); err != nil || len(arr) != 3 {
			return nil, ErrInvalidPostPolicy
		}
		var op string
		if err := json.Unmarshal(arr[0], &op); err != nil {
			return nil, ErrInvalidPostPolicy
		}
		switch strings.ToLower(op) {
		case "eq", "starts-with":
			var fieldName, expected string
			if err := json.Unmarshal(arr[1], &fieldName); err != nil {
				return nil, ErrInvalidPostPolicy
			}
			if err := json.Unmarshal(arr[2], &expected); err != nil {
				return nil, ErrInvalidPostPolicy
			}
			fieldName = strings.ToLower(strings.TrimPrefix(fieldName, "$"))
			coveredFields[fieldName] = true
			actual := fieldsWithBucket[fieldName]
			if strings.ToLower(op) == "eq" && actual != expected {
				return nil, fmt.Errorf("%w: eq %s failed", ErrPolicyViolation, fieldName)
			}
			if strings.ToLower(op) == "starts-with" && expected != "" && !strings.HasPrefix(actual, expected) {
				return nil, fmt.Errorf("%w: starts-with %s failed", ErrPolicyViolation, fieldName)
			}
		case "content-length-range":
			minLen, err1 := parseJSONInt64(arr[1])
			maxLen, err2 := parseJSONInt64(arr[2])
			if err1 != nil || err2 != nil || fileSize < minLen || fileSize > maxLen {
				return nil, fmt.Errorf("%w: file size %d outside [%d, %d]", ErrPolicyViolation, fileSize, minLen, maxLen)
			}
		default:
			return nil, fmt.Errorf("%w: unsupported operator %s", ErrInvalidPostPolicy, op)
		}
	}

	if !coveredFields["bucket"] {
		return nil, fmt.Errorf("%w: policy must constrain bucket", ErrPolicyViolation)
	}
	for k := range fieldsWithBucket {
		if isExemptPostField(k) {
			continue
		}
		if !coveredFields[k] {
			return nil, fmt.Errorf("%w: field %s not covered by policy", ErrPolicyViolation, k)
		}
	}

	return &AuthResult{
		Presigned:   true,
		AccessKeyID: cred.AccessKeyID,
		Region:      cred.Region,
		Caller:      caller,
	}, nil
}

func parseJSONInt64(raw json.RawMessage) (int64, error) {
	var n int64
	if err := json.Unmarshal(raw, &n); err == nil {
		return n, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return strconv.ParseInt(s, 10, 64)
	}
	return 0, ErrInvalidPostPolicy
}
