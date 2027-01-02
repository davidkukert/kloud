package s3api

import (
	"crypto/md5"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"

	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/service"
)

type s3HeaderError struct {
	status  int
	code    string
	message string
}

func (e *s3HeaderError) Error() string {
	return e.message
}

const (
	ssecHeaderPrefix           = "X-Amz-Server-Side-Encryption-Customer-"
	copySourceSSECHeaderPrefix = "X-Amz-Copy-Source-Server-Side-Encryption-Customer-"
)

// parseSSECustomerHeaders validates S3 SSE-C request headers for either target or copy-source encryption.
// Returns (nil, nil) when none of the SSE-C headers are present.
func parseSSECustomerHeaders(h http.Header, prefix string) (*service.SSECustomerParams, *s3HeaderError) {
	algo := strings.TrimSpace(h.Get(prefix + "Algorithm"))
	keyB64 := strings.TrimSpace(h.Get(prefix + "Key"))
	md5B64 := strings.TrimSpace(h.Get(prefix + "Key-Md5"))

	if algo == "" && keyB64 == "" && md5B64 == "" {
		return nil, nil
	}
	if algo == "" {
		return nil, &s3HeaderError{
			status:  http.StatusBadRequest,
			code:    "InvalidArgument",
			message: "Requests specifying Server Side Encryption with Customer provided keys must provide an appropriate secret key algorithm.",
		}
	}
	if algo != model.SSEAES256 {
		return nil, &s3HeaderError{
			status:  http.StatusBadRequest,
			code:    "InvalidEncryptionAlgorithmError",
			message: "The encryption algorithm that you specified is not valid. Valid value is AES256.",
		}
	}
	if keyB64 == "" {
		return nil, &s3HeaderError{
			status:  http.StatusBadRequest,
			code:    "InvalidArgument",
			message: "Requests specifying Server Side Encryption with Customer provided keys must provide an appropriate secret key.",
		}
	}
	rawKey, err := base64.StdEncoding.DecodeString(keyB64)
	if err != nil || len(rawKey) != 32 {
		return nil, &s3HeaderError{
			status:  http.StatusBadRequest,
			code:    "InvalidArgument",
			message: "The secret key was invalid - too short or invalid base64 (must be 256 bits).",
		}
	}
	if md5B64 == "" {
		return nil, &s3HeaderError{
			status:  http.StatusBadRequest,
			code:    "InvalidArgument",
			message: "Requests specifying Server Side Encryption with Customer provided keys must provide the client calculated MD5 of the secret key.",
		}
	}
	gotMD5, err := base64.StdEncoding.DecodeString(md5B64)
	if err != nil || len(gotMD5) != md5.Size {
		return nil, &s3HeaderError{
			status:  http.StatusBadRequest,
			code:    "InvalidArgument",
			message: "The calculated MD5 hash of the key did not match the hash that was provided.",
		}
	}
	sum := md5.Sum(rawKey)
	if subtle.ConstantTimeCompare(sum[:], gotMD5) != 1 {
		return nil, &s3HeaderError{
			status:  http.StatusBadRequest,
			code:    "InvalidArgument",
			message: "The calculated MD5 hash of the key did not match the hash that was provided.",
		}
	}
	return &service.SSECustomerParams{
		Algorithm: model.SSEAES256,
		Key:       rawKey,
		KeyMD5:    base64.StdEncoding.EncodeToString(sum[:]),
	}, nil
}

// parseWriteConditions parses and validates conditional write headers (If-Match / If-None-Match) for S3 write operations.
func parseWriteConditions(r *http.Request) (service.WriteConditions, *s3HeaderError) {
	ifMatch := strings.TrimSpace(r.Header.Get("If-Match"))
	ifNoneMatch := strings.TrimSpace(r.Header.Get("If-None-Match"))
	if ifMatch != "" && ifNoneMatch != "" {
		return service.WriteConditions{}, &s3HeaderError{
			status:  http.StatusBadRequest,
			code:    "InvalidArgument",
			message: "Cannot specify both If-Match and If-None-Match on write operations.",
		}
	}
	if ifNoneMatch != "" && ifNoneMatch != "*" {
		return service.WriteConditions{}, &s3HeaderError{
			status:  http.StatusNotImplemented,
			code:    "NotImplemented",
			message: "A header you provided implies functionality that is not implemented.",
		}
	}
	return service.WriteConditions{
		IfMatch:     ifMatch,
		IfNoneMatch: ifNoneMatch,
	}, nil
}

func writeSSEHeaders(w http.ResponseWriter, sseAlgorithm, sseCustomerKeyMD5 string) {
	switch sseAlgorithm {
	case model.SSEC:
		w.Header().Set("x-amz-server-side-encryption-customer-algorithm", model.SSEAES256)
		if sseCustomerKeyMD5 != "" {
			w.Header().Set("x-amz-server-side-encryption-customer-key-md5", sseCustomerKeyMD5)
		}
	case model.SSEAES256:
		w.Header().Set("x-amz-server-side-encryption", model.SSEAES256)
	}
}

func writeSSECServiceError(w http.ResponseWriter, r *http.Request, err error, resource string) bool {
	switch {
	case errors.Is(err, service.ErrSSECustomerKeyRequired):
		writeS3Error(w, r, http.StatusBadRequest, "InvalidRequest", "The object was stored using a form of Server Side Encryption. The correct parameters must be provided to retrieve the object.", resource)
		return true
	case errors.Is(err, service.ErrSSECustomerKeyMismatch):
		writeS3Error(w, r, http.StatusForbidden, "AccessDenied", "The provided encryption key does not match the key used to encrypt the object.", resource)
		return true
	case errors.Is(err, service.ErrSSECustomerNotEncrypted):
		writeS3Error(w, r, http.StatusBadRequest, "InvalidRequest", "The object was not stored using SSE-C.", resource)
		return true
	default:
		return false
	}
}
