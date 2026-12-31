package s3api

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/davidkukert/kloud/internal/crypto"
	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/s3auth"
	"github.com/davidkukert/kloud/internal/service"
)

// Server serves the S3-compatible HTTP API without http.ServeMux normalization.
type Server struct {
	svc *service.StorageService
}

func NewServer(svc *service.StorageService) *Server {
	return &Server{svc: svc}
}

type authCaller struct {
	User      *model.User
	AccessKey *model.AccessKey
}

type statusResponseWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (w *statusResponseWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusResponseWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(p)
	w.bytes += int64(n)
	return n, err
}

func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		first, _, _ := strings.Cut(xff, ",")
		return strings.TrimSpace(first)
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	reqID := crypto.GenerateRequestID()
	sw := &statusResponseWriter{ResponseWriter: w, status: http.StatusOK}
	sw.Header().Set("x-amz-request-id", reqID)
	sw.Header().Set("x-amz-id-2", reqID)
	sw.Header().Set("Server", "kloud")

	bucket, key := s.extractBucketAndKey(r)
	q := r.URL.Query()
	op := classifyS3Operation(r, bucket, key)

	var actor *model.User
	var bytesUp int64
	defer func() {
		if op == "PutObject" || op == "UploadPart" {
			if r.ContentLength > 0 {
				bytesUp = r.ContentLength
			}
		}
		bytesDown := int64(0)
		if op == "GetObject" && sw.status < 400 {
			bytesDown = sw.bytes
		}
		if s.svc.Metrics != nil && op != "Health" {
			s.svc.Metrics.ObserveS3Request(op, sw.status, time.Since(start), bytesUp, bytesDown)
		}
		if shouldAuditS3Op(op, sw.status) {
			entry := &model.AuditLog{
				ActorUsername: "anonymous",
				Source:        model.AuditSourceS3,
				Action:        op,
				BucketName:    bucket,
				ObjectKey:     key,
				StatusCode:    sw.status,
				RemoteIP:      clientIP(r),
				RequestID:     reqID,
			}
			if actor != nil {
				entry.ActorUserID = &actor.ID
				entry.ActorUsername = actor.Username
			}
			s.svc.RecordAudit(r.Context(), entry)
		}
	}()

	// Load bucket CORS configuration if targeting a bucket.
	var targetBucket *model.Bucket
	if bucket != "" {
		if b, err := s.svc.Buckets.GetBucketByName(r.Context(), bucket); err == nil {
			targetBucket = b
		}
	}

	if r.Method == http.MethodOptions {
		if targetBucket != nil && len(targetBucket.CORSJSON) > 0 {
			if !s.applyBucketCORS(sw, r, targetBucket) {
				writeS3Error(sw, r, http.StatusForbidden, "AccessDenied", "CORS origin or method not allowed.", r.URL.Path)
				return
			}
			sw.WriteHeader(http.StatusOK)
			return
		}
		s.setCORSHeaders(sw, r)
		sw.WriteHeader(http.StatusOK)
		return
	}

	if targetBucket != nil && len(targetBucket.CORSJSON) > 0 {
		s.applyBucketCORS(sw, r, targetBucket)
	} else {
		s.setCORSHeaders(sw, r)
	}

	if r.URL.Path == "/healthz" && r.Method == http.MethodGet && r.Header.Get("Authorization") == "" && r.URL.Query().Get("X-Amz-Algorithm") == "" {
		op = "Health"
		sw.Header().Set("Content-Type", "application/json")
		sw.WriteHeader(http.StatusOK)
		_, _ = sw.Write([]byte(`{"status":"ok"}`))
		return
	}

	authRes, err := s3auth.VerifyRequest(r, func(accessKeyID string) (string, any, error) {
		secret, user, ak, err := s.svc.LookupAccessKeySecret(r.Context(), accessKeyID)
		if err != nil {
			return "", nil, err
		}
		return secret, &authCaller{User: user, AccessKey: ak}, nil
	}, s.svc.Cfg.Region)

	if err != nil {
		s.handleAuthError(sw, r, err)
		return
	}

	if !authRes.Anonymous && authRes.Caller != nil {
		caller := authRes.Caller.(*authCaller)
		actor = caller.User
		if caller.AccessKey != nil {
			keyID := caller.AccessKey.ID
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				s.svc.Users.TouchAccessKeyLastUsed(ctx, keyID)
			}()
		}
	}

	// Service-level operation: ListBuckets
	if bucket == "" {
		if r.Method == http.MethodGet {
			s.handleListBuckets(sw, r, actor)
			return
		}
		writeS3Error(sw, r, http.StatusMethodNotAllowed, "MethodNotAllowed", "The specified method is not allowed against this resource.", r.URL.RequestURI())
		return
	}

	// Bucket-level operations (handle subresources BEFORE generic DeleteBucket/PutBucket).
	if key == "" {
		switch r.Method {
		case http.MethodPut:
			switch {
			case q.Has("versioning"):
				s.handlePutBucketVersioning(sw, r, actor, bucket)
			case q.Has("acl"):
				s.handlePutBucketAcl(sw, r, actor, bucket)
			case q.Has("policy"):
				s.handlePutBucketPolicy(sw, r, actor, bucket)
			case q.Has("cors"):
				s.handlePutBucketCORS(sw, r, actor, bucket)
			case q.Has("lifecycle"):
				s.handlePutBucketLifecycle(sw, r, actor, bucket)
			case q.Has("encryption"):
				s.handlePutBucketEncryption(sw, r, actor, bucket)
			default:
				s.handleCreateBucket(sw, r, actor, bucket)
			}
		case http.MethodHead:
			s.handleHeadBucket(sw, r, actor, bucket)
		case http.MethodDelete:
			switch {
			case q.Has("policy"):
				s.handleDeleteBucketPolicy(sw, r, actor, bucket)
			case q.Has("cors"):
				s.handleDeleteBucketCORS(sw, r, actor, bucket)
			case q.Has("lifecycle"):
				s.handleDeleteBucketLifecycle(sw, r, actor, bucket)
			case q.Has("encryption"):
				s.handleDeleteBucketEncryption(sw, r, actor, bucket)
			default:
				s.handleDeleteBucket(sw, r, actor, bucket)
			}
		case http.MethodGet:
			switch {
			case q.Has("location"):
				s.handleGetBucketLocation(sw, r, actor, bucket)
			case q.Has("versioning"):
				s.handleGetBucketVersioning(sw, r, actor, bucket)
			case q.Has("acl"):
				s.handleGetBucketAcl(sw, r, actor, bucket)
			case q.Has("policy"):
				s.handleGetBucketPolicy(sw, r, actor, bucket)
			case q.Has("cors"):
				s.handleGetBucketCORS(sw, r, actor, bucket)
			case q.Has("lifecycle"):
				s.handleGetBucketLifecycle(sw, r, actor, bucket)
			case q.Has("encryption"):
				s.handleGetBucketEncryption(sw, r, actor, bucket)
			case q.Has("versions"):
				s.handleListObjectVersions(sw, r, actor, bucket)
			case q.Has("uploads"):
				s.handleListMultipartUploads(sw, r, actor, bucket)
			case q.Get("list-type") == "2":
				s.handleListObjectsV2(sw, r, actor, bucket)
			default:
				s.handleListObjectsV1(sw, r, actor, bucket)
			}
		case http.MethodPost:
			if q.Has("delete") {
				s.handleDeleteObjects(sw, r, actor, bucket)
				return
			}
			writeS3Error(sw, r, http.StatusNotImplemented, "NotImplemented", "Operation not implemented.", "/"+bucket)
		default:
			writeS3Error(sw, r, http.StatusMethodNotAllowed, "MethodNotAllowed", "The specified method is not allowed against this resource.", "/"+bucket)
		}
		return
	}

	// Object-level operations (handle ?tagging BEFORE generic Put/Get/DeleteObject).
	switch r.Method {
	case http.MethodPut:
		if q.Has("tagging") {
			s.handlePutObjectTagging(sw, r, actor, bucket, key)
			return
		}
		if q.Has("uploadId") && q.Has("partNumber") {
			s.handleUploadPart(sw, r, actor, authRes, bucket, key)
			return
		}
		if r.Header.Get("X-Amz-Copy-Source") != "" {
			s.handleCopyObject(sw, r, actor, bucket, key)
			return
		}
		s.handlePutObject(sw, r, actor, authRes, bucket, key)
	case http.MethodPost:
		if q.Has("uploads") {
			s.handleCreateMultipartUpload(sw, r, actor, bucket, key)
			return
		}
		if q.Has("uploadId") {
			s.handleCompleteMultipartUpload(sw, r, actor, bucket, key)
			return
		}
		writeS3Error(sw, r, http.StatusMethodNotAllowed, "MethodNotAllowed", "The specified method is not allowed against this resource.", "/"+bucket+"/"+key)
	case http.MethodGet:
		if q.Has("tagging") {
			s.handleGetObjectTagging(sw, r, actor, bucket, key)
			return
		}
		if q.Has("uploadId") {
			s.handleListParts(sw, r, actor, bucket, key)
			return
		}
		s.handleGetObject(sw, r, actor, bucket, key, false)
	case http.MethodHead:
		s.handleGetObject(sw, r, actor, bucket, key, true)
	case http.MethodDelete:
		if q.Has("tagging") {
			s.handleDeleteObjectTagging(sw, r, actor, bucket, key)
			return
		}
		if q.Has("uploadId") {
			s.handleAbortMultipartUpload(sw, r, actor, bucket, key)
			return
		}
		s.handleDeleteObject(sw, r, actor, bucket, key)
	default:
		writeS3Error(sw, r, http.StatusMethodNotAllowed, "MethodNotAllowed", "The specified method is not allowed against this resource.", "/"+bucket+"/"+key)
	}
}

func classifyS3Operation(r *http.Request, bucket, key string) string {
	q := r.URL.Query()
	if r.URL.Path == "/healthz" {
		return "Health"
	}
	if r.Method == http.MethodOptions {
		return "OptionsPreflight"
	}
	if bucket == "" {
		return "ListBuckets"
	}
	if key == "" {
		switch r.Method {
		case http.MethodPut:
			for _, sub := range []string{"versioning", "acl", "policy", "cors", "lifecycle", "encryption"} {
				if q.Has(sub) {
					return "PutBucket" + strings.ToUpper(sub[:1]) + sub[1:]
				}
			}
			return "CreateBucket"
		case http.MethodHead:
			return "HeadBucket"
		case http.MethodDelete:
			for _, sub := range []string{"policy", "cors", "lifecycle", "encryption"} {
				if q.Has(sub) {
					return "DeleteBucket" + strings.ToUpper(sub[:1]) + sub[1:]
				}
			}
			return "DeleteBucket"
		case http.MethodPost:
			if q.Has("delete") {
				return "DeleteObjects"
			}
		case http.MethodGet:
			switch {
			case q.Has("location"):
				return "GetBucketLocation"
			case q.Has("versioning"):
				return "GetBucketVersioning"
			case q.Has("acl"):
				return "GetBucketAcl"
			case q.Has("policy"):
				return "GetBucketPolicy"
			case q.Has("cors"):
				return "GetBucketCORS"
			case q.Has("lifecycle"):
				return "GetBucketLifecycle"
			case q.Has("encryption"):
				return "GetBucketEncryption"
			case q.Has("versions"):
				return "ListObjectVersions"
			case q.Has("uploads"):
				return "ListMultipartUploads"
			case q.Get("list-type") == "2":
				return "ListObjectsV2"
			default:
				return "ListObjects"
			}
		}
		return "BucketOp"
	}
	switch r.Method {
	case http.MethodPut:
		if q.Has("tagging") {
			return "PutObjectTagging"
		}
		if q.Has("uploadId") && q.Has("partNumber") {
			return "UploadPart"
		}
		if r.Header.Get("X-Amz-Copy-Source") != "" {
			return "CopyObject"
		}
		return "PutObject"
	case http.MethodPost:
		if q.Has("uploads") {
			return "CreateMultipartUpload"
		}
		if q.Has("uploadId") {
			return "CompleteMultipartUpload"
		}
	case http.MethodGet:
		if q.Has("tagging") {
			return "GetObjectTagging"
		}
		if q.Has("uploadId") {
			return "ListParts"
		}
		return "GetObject"
	case http.MethodHead:
		return "HeadObject"
	case http.MethodDelete:
		if q.Has("tagging") {
			return "DeleteObjectTagging"
		}
		if q.Has("uploadId") {
			return "AbortMultipartUpload"
		}
		return "DeleteObject"
	}
	return "ObjectOp"
}

func shouldAuditS3Op(op string, status int) bool {
	if op == "Health" || op == "OptionsPreflight" {
		return false
	}
	if status == http.StatusForbidden || status == http.StatusUnauthorized {
		return true
	}
	switch op {
	case "CreateBucket", "DeleteBucket", "PutBucketVersioning", "PutBucketAcl",
		"PutBucketPolicy", "DeleteBucketPolicy", "PutBucketCORS", "DeleteBucketCORS",
		"PutBucketLifecycle", "DeleteBucketLifecycle", "PutBucketEncryption", "DeleteBucketEncryption",
		"PutObject", "CopyObject", "DeleteObject", "DeleteObjects",
		"CompleteMultipartUpload", "AbortMultipartUpload", "PutObjectTagging", "DeleteObjectTagging":
		return true
	default:
		return false
	}
}

func (s *Server) setCORSHeaders(w http.ResponseWriter, r *http.Request) {
	allowed := s.svc.Cfg.CORSAllowedOrigins
	if allowed == "" {
		return
	}
	origin := r.Header.Get("Origin")
	if allowed == "*" {
		w.Header().Set("Access-Control-Allow-Origin", "*")
	} else if origin != "" {
		for _, candidate := range strings.Split(allowed, ",") {
			if strings.TrimSpace(candidate) == origin {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Vary", "Origin")
				break
			}
		}
	}
	w.Header().Set("Access-Control-Allow-Methods", "GET, PUT, POST, DELETE, HEAD, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Content-MD5, Content-Length, X-Amz-Date, X-Amz-Content-Sha256, X-Amz-Copy-Source, X-Amz-Metadata-Directive, X-Amz-Tagging, X-Amz-Tagging-Directive, X-Amz-Server-Side-Encryption, X-Amz-Acl, X-Amz-User-Agent, Range, If-Match, If-None-Match, If-Modified-Since, If-Unmodified-Since, x-amz-meta-*")
	w.Header().Set("Access-Control-Expose-Headers", "ETag, Content-Length, Content-Range, x-amz-request-id, x-amz-version-id, x-amz-delete-marker, x-amz-tagging-count, x-amz-server-side-encryption")
}

func (s *Server) handleAuthError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, s3auth.ErrInvalidAccessID):
		writeS3Error(w, r, http.StatusForbidden, "InvalidAccessKeyId", "The AWS Access Key Id you provided does not exist in our records.", r.URL.Path)
	case errors.Is(err, s3auth.ErrSignatureMismatch):
		writeS3Error(w, r, http.StatusForbidden, "SignatureDoesNotMatch", "The request signature we calculated does not match the signature you provided.", r.URL.Path)
	case errors.Is(err, s3auth.ErrRequestSkewed):
		writeS3Error(w, r, http.StatusForbidden, "RequestTimeTooSkewed", "The difference between the request time and the current time is too large.", r.URL.Path)
	case errors.Is(err, s3auth.ErrPresignExpired):
		writeS3Error(w, r, http.StatusForbidden, "ExpiredToken", "Request has expired.", r.URL.Path)
	default:
		writeS3Error(w, r, http.StatusBadRequest, "AuthorizationHeaderMalformed", "The authorization header is malformed.", r.URL.Path)
	}
}

func (s *Server) extractBucketAndKey(r *http.Request) (bucket, key string) {
	rawPath := r.URL.EscapedPath()
	trimmed := strings.TrimPrefix(rawPath, "/")

	if domain := s.svc.Cfg.S3Domain; domain != "" {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		host = strings.ToLower(host)
		suffix := "." + domain
		if strings.HasSuffix(host, suffix) {
			candidate := strings.TrimSuffix(host, suffix)
			if candidate != "" && !strings.Contains(candidate, ".") {
				decodedKey, err := url.PathUnescape(trimmed)
				if err != nil {
					decodedKey = trimmed
				}
				return candidate, decodedKey
			}
		}
	}

	if trimmed == "" {
		return "", ""
	}
	idx := strings.IndexByte(trimmed, '/')
	if idx < 0 {
		decodedBucket, err := url.PathUnescape(trimmed)
		if err != nil {
			decodedBucket = trimmed
		}
		return decodedBucket, ""
	}

	rawBucket := trimmed[:idx]
	rawKey := trimmed[idx+1:]
	decodedBucket, err := url.PathUnescape(rawBucket)
	if err != nil {
		decodedBucket = rawBucket
	}
	decodedKey, err := url.PathUnescape(rawKey)
	if err != nil {
		decodedKey = rawKey
	}
	return decodedBucket, decodedKey
}
