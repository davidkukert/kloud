package s3api

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/davidkukert/kloud/internal/crypto"
	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/netutil"
	"github.com/davidkukert/kloud/internal/ratelimit"
	"github.com/davidkukert/kloud/internal/s3auth"
	"github.com/davidkukert/kloud/internal/service"
	"github.com/google/uuid"
)

// Server serves the S3-compatible HTTP API without http.ServeMux normalization.
type Server struct {
	svc            *service.StorageService
	trustedProxies []netip.Prefix
	rateLimiter    *ratelimit.TokenBucketLimiter
}

func NewServer(svc *service.StorageService) *Server {
	return &Server{
		svc:            svc,
		trustedProxies: netutil.ParseCIDRs(svc.Cfg.TrustedProxies),
		rateLimiter:    ratelimit.NewTokenBucketLimiter(svc.Cfg.S3RateLimitRPS, svc.Cfg.S3RateLimitBurst),
	}
}

type authCaller struct {
	User      *model.User
	AccessKey *model.AccessKey
}

type statusResponseWriter struct {
	http.ResponseWriter
	status       int
	bytes        int64
	ingressBytes int64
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

func (s *Server) realIP(r *http.Request) string {
	return netutil.RealClientIP(r, s.trustedProxies)
}

func (s *Server) matchWebsiteBucket(r *http.Request) (string, bool) {
	domain := strings.ToLower(strings.TrimSpace(s.svc.Cfg.WebsiteDomain))
	if domain == "" {
		return "", false
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(host)
	suffix := "." + domain
	if strings.HasSuffix(host, suffix) {
		candidate := strings.TrimSuffix(host, suffix)
		if candidate != "" && !strings.Contains(candidate, ".") {
			return candidate, true
		}
	}
	return "", false
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	reqID := crypto.GenerateRequestID()
	sw := &statusResponseWriter{ResponseWriter: w, status: http.StatusOK}
	sw.Header().Set("x-amz-request-id", reqID)
	sw.Header().Set("x-amz-id-2", reqID)
	sw.Header().Set("Server", "kloud")

	// Per-bucket verified custom domains (CNAME) routed before website wildcard and S3 API.
	if s.svc.Domains != nil {
		if dom, ok := s.svc.LookupVerifiedDomain(r.Context(), r.Host); ok {
			s.serveCustomDomain(sw, r, dom, s.realIP(r), start)
			return
		}
	}

	// Static website virtual-host routing (*.KLOUD_WEBSITE_DOMAIN) before S3 auth.
	if webBucket, ok := s.matchWebsiteBucket(r); ok && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		if s.rateLimiter != nil && !s.rateLimiter.Allow(s.realIP(r), time.Now()) {
			sw.Header().Set("Retry-After", "1")
			writeS3Error(sw, r, http.StatusServiceUnavailable, "SlowDown", "Please reduce your request rate.", r.URL.Path)
			return
		}
		decodedPath, err := url.PathUnescape(r.URL.EscapedPath())
		if err != nil {
			decodedPath = r.URL.Path
		}
		ServeStaticWebsite(s.svc, sw, r, webBucket, decodedPath)
		return
	}

	bucket, key := s.extractBucketAndKey(r)
	q := r.URL.Query()
	op := classifyS3Operation(r, bucket, key)
	ip := s.realIP(r)

	var actor *model.User
	var ak *model.AccessKey
	var targetBucket *model.Bucket
	var bytesUp int64
	defer func() {
		if op == "PutObject" || op == "UploadPart" || op == "PostObject" {
			if sw.ingressBytes > 0 {
				bytesUp = sw.ingressBytes
			} else if r.ContentLength > 0 && sw.status < 400 {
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
		if s.svc.Billing != nil && op != "Health" && op != "OptionsPreflight" &&
			sw.status != http.StatusPaymentRequired && sw.status != http.StatusUnauthorized &&
			sw.status != http.StatusForbidden && sw.status != http.StatusServiceUnavailable {
			var ownerID, bucketID uuid.UUID
			bName := bucket
			if targetBucket != nil {
				ownerID = targetBucket.BillingOrgID()
				bucketID = targetBucket.ID
				bName = targetBucket.Name
			} else if ak != nil && ak.OrgID != nil && *ak.OrgID != uuid.Nil {
				ownerID = *ak.OrgID
			} else if actor != nil {
				ownerID = actor.ID
			}
			if ownerID != uuid.Nil {
				_, classA, classB := classifyBillingOp(op)
				ing := int64(0)
				if sw.status < 400 {
					ing = bytesUp
				}
				s.svc.Billing.RecordUsage(ownerID, bucketID, bName, bytesDown, ing, classA, classB)
			}
		}
		if shouldAuditS3Op(op, sw.status) {
			entry := &model.AuditLog{
				ActorUsername: "anonymous",
				Source:        model.AuditSourceS3,
				Action:        op,
				BucketName:    bucket,
				ObjectKey:     key,
				StatusCode:    sw.status,
				RemoteIP:      ip,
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

	// Per-IP token-bucket rate limit (exempting /healthz).
	if s.rateLimiter != nil && !s.rateLimiter.Allow(ip, time.Now()) {
		sw.Header().Set("Retry-After", "1")
		writeS3Error(sw, r, http.StatusServiceUnavailable, "SlowDown", "Please reduce your request rate.", r.URL.Path)
		return
	}

	// Presigned POST multipart/form-data upload (auth carried inside form policy fields).
	if bucket != "" && key == "" && r.Method == http.MethodPost && !q.Has("delete") &&
		r.Header.Get("Authorization") == "" &&
		strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/form-data") {
		postActor, postKey := s.handlePostObject(sw, r, bucket)
		actor = postActor
		if postKey != "" {
			key = postKey
		}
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
		ak = caller.AccessKey
		if ak != nil {
			keyID := ak.ID
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				s.svc.Users.TouchAccessKeyLastUsed(ctx, keyID)
			}()
		}
	}

	if s.svc.Billing != nil {
		var ownerID uuid.UUID
		if targetBucket != nil {
			ownerID = targetBucket.BillingOrgID()
		} else if ak != nil && ak.OrgID != nil && *ak.OrgID != uuid.Nil {
			ownerID = *ak.OrgID
		} else if actor != nil {
			ownerID = actor.ID
		}
		if ownerID != uuid.Nil {
			accessKind, _, _ := classifyBillingOp(op)
			incoming := int64(0)
			if accessKind == "write" {
				if rawDecoded := strings.TrimSpace(r.Header.Get("X-Amz-Decoded-Content-Length")); rawDecoded != "" {
					if v, perr := strconv.ParseInt(rawDecoded, 10, 64); perr == nil && v > 0 {
						incoming = v
					}
				} else if r.ContentLength > 0 {
					incoming = r.ContentLength
				}
			}
			if err := s.svc.Billing.CheckAccess(r.Context(), ownerID, accessKind, incoming); err != nil {
				if errors.Is(err, service.ErrPaymentRequired) {
					writeS3Error(sw, r, http.StatusPaymentRequired, "PaymentRequired", "Account suspended due to overdue invoice.", r.URL.Path)
					return
				}
				if errors.Is(err, service.ErrPlanLimitExceeded) {
					writeS3Error(sw, r, http.StatusPaymentRequired, "QuotaExceeded", "Plan usage limit exceeded.", r.URL.Path)
					return
				}
			}
		}
	}

	// Service-level operation: ListBuckets
	if bucket == "" {
		if r.Method == http.MethodGet {
			s.handleListBuckets(sw, r, actor, ak)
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
				s.handlePutBucketVersioning(sw, r, actor, ak, bucket)
			case q.Has("acl"):
				s.handlePutBucketAcl(sw, r, actor, ak, bucket)
			case q.Has("policy"):
				s.handlePutBucketPolicy(sw, r, actor, ak, bucket)
			case q.Has("cors"):
				s.handlePutBucketCORS(sw, r, actor, ak, bucket)
			case q.Has("lifecycle"):
				s.handlePutBucketLifecycle(sw, r, actor, ak, bucket)
			case q.Has("encryption"):
				s.handlePutBucketEncryption(sw, r, actor, ak, bucket)
			case q.Has("object-lock"):
				s.handlePutBucketObjectLock(sw, r, actor, ak, bucket)
			case q.Has("website"):
				s.handlePutBucketWebsite(sw, r, actor, ak, bucket)
			default:
				s.handleCreateBucket(sw, r, actor, ak, bucket)
			}
		case http.MethodHead:
			s.handleHeadBucket(sw, r, actor, ak, bucket)
		case http.MethodDelete:
			switch {
			case q.Has("policy"):
				s.handleDeleteBucketPolicy(sw, r, actor, ak, bucket)
			case q.Has("cors"):
				s.handleDeleteBucketCORS(sw, r, actor, ak, bucket)
			case q.Has("lifecycle"):
				s.handleDeleteBucketLifecycle(sw, r, actor, ak, bucket)
			case q.Has("encryption"):
				s.handleDeleteBucketEncryption(sw, r, actor, ak, bucket)
			case q.Has("website"):
				s.handleDeleteBucketWebsite(sw, r, actor, ak, bucket)
			default:
				s.handleDeleteBucket(sw, r, actor, ak, bucket)
			}
		case http.MethodGet:
			switch {
			case q.Has("location"):
				s.handleGetBucketLocation(sw, r, actor, ak, bucket)
			case q.Has("versioning"):
				s.handleGetBucketVersioning(sw, r, actor, ak, bucket)
			case q.Has("acl"):
				s.handleGetBucketAcl(sw, r, actor, ak, bucket)
			case q.Has("policy"):
				s.handleGetBucketPolicy(sw, r, actor, ak, bucket)
			case q.Has("cors"):
				s.handleGetBucketCORS(sw, r, actor, ak, bucket)
			case q.Has("lifecycle"):
				s.handleGetBucketLifecycle(sw, r, actor, ak, bucket)
			case q.Has("encryption"):
				s.handleGetBucketEncryption(sw, r, actor, ak, bucket)
			case q.Has("object-lock"):
				s.handleGetBucketObjectLock(sw, r, actor, ak, bucket)
			case q.Has("website"):
				s.handleGetBucketWebsite(sw, r, actor, ak, bucket)
			case q.Has("versions"):
				s.handleListObjectVersions(sw, r, actor, ak, bucket)
			case q.Has("uploads"):
				s.handleListMultipartUploads(sw, r, actor, ak, bucket)
			case q.Get("list-type") == "2":
				s.handleListObjectsV2(sw, r, actor, ak, bucket)
			default:
				s.handleListObjectsV1(sw, r, actor, ak, bucket)
			}
		case http.MethodPost:
			if q.Has("delete") {
				s.handleDeleteObjects(sw, r, actor, ak, bucket)
				return
			}
			writeS3Error(sw, r, http.StatusNotImplemented, "NotImplemented", "Operation not implemented.", "/"+bucket)
		default:
			writeS3Error(sw, r, http.StatusMethodNotAllowed, "MethodNotAllowed", "The specified method is not allowed against this resource.", "/"+bucket)
		}
		return
	}

	// Object-level operations (handle subresources BEFORE generic Put/Get/DeleteObject).
	switch r.Method {
	case http.MethodPut:
		if q.Has("tagging") {
			s.handlePutObjectTagging(sw, r, actor, ak, bucket, key)
			return
		}
		if q.Has("retention") {
			s.handlePutObjectRetention(sw, r, actor, ak, bucket, key)
			return
		}
		if q.Has("legal-hold") {
			s.handlePutObjectLegalHold(sw, r, actor, ak, bucket, key)
			return
		}
		if q.Has("uploadId") && q.Has("partNumber") {
			if r.Header.Get("X-Amz-Copy-Source") != "" {
				s.handleUploadPartCopy(sw, r, actor, ak, bucket, key)
				return
			}
			s.handleUploadPart(sw, r, actor, ak, authRes, bucket, key)
			return
		}
		if r.Header.Get("X-Amz-Copy-Source") != "" {
			s.handleCopyObject(sw, r, actor, ak, bucket, key)
			return
		}
		s.handlePutObject(sw, r, actor, ak, authRes, bucket, key)
	case http.MethodPost:
		if q.Has("uploads") {
			s.handleCreateMultipartUpload(sw, r, actor, ak, bucket, key)
			return
		}
		if q.Has("uploadId") {
			s.handleCompleteMultipartUpload(sw, r, actor, ak, bucket, key)
			return
		}
		writeS3Error(sw, r, http.StatusMethodNotAllowed, "MethodNotAllowed", "The specified method is not allowed against this resource.", "/"+bucket+"/"+key)
	case http.MethodGet:
		if q.Has("tagging") {
			s.handleGetObjectTagging(sw, r, actor, ak, bucket, key)
			return
		}
		if q.Has("retention") {
			s.handleGetObjectRetention(sw, r, actor, ak, bucket, key)
			return
		}
		if q.Has("legal-hold") {
			s.handleGetObjectLegalHold(sw, r, actor, ak, bucket, key)
			return
		}
		if q.Has("uploadId") {
			s.handleListParts(sw, r, actor, ak, bucket, key)
			return
		}
		s.handleGetObject(sw, r, actor, ak, bucket, key, false)
	case http.MethodHead:
		s.handleGetObject(sw, r, actor, ak, bucket, key, true)
	case http.MethodDelete:
		if q.Has("tagging") {
			s.handleDeleteObjectTagging(sw, r, actor, ak, bucket, key)
			return
		}
		if q.Has("uploadId") {
			s.handleAbortMultipartUpload(sw, r, actor, ak, bucket, key)
			return
		}
		s.handleDeleteObject(sw, r, actor, ak, bucket, key)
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
			for _, sub := range []string{"versioning", "acl", "policy", "cors", "lifecycle", "encryption", "object-lock", "website"} {
				if q.Has(sub) {
					return "PutBucket" + subresourceOpName(sub)
				}
			}
			return "CreateBucket"
		case http.MethodHead:
			return "HeadBucket"
		case http.MethodDelete:
			for _, sub := range []string{"policy", "cors", "lifecycle", "encryption", "website"} {
				if q.Has(sub) {
					return "DeleteBucket" + subresourceOpName(sub)
				}
			}
			return "DeleteBucket"
		case http.MethodPost:
			if q.Has("delete") {
				return "DeleteObjects"
			}
			if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/form-data") {
				return "PostObject"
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
			case q.Has("object-lock"):
				return "GetBucketObjectLock"
			case q.Has("website"):
				return "GetBucketWebsite"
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
		if q.Has("retention") {
			return "PutObjectRetention"
		}
		if q.Has("legal-hold") {
			return "PutObjectLegalHold"
		}
		if q.Has("uploadId") && q.Has("partNumber") {
			if r.Header.Get("X-Amz-Copy-Source") != "" {
				return "UploadPartCopy"
			}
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
		if q.Has("retention") {
			return "GetObjectRetention"
		}
		if q.Has("legal-hold") {
			return "GetObjectLegalHold"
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

func subresourceOpName(sub string) string {
	switch sub {
	case "object-lock":
		return "ObjectLock"
	default:
		return strings.ToUpper(sub[:1]) + sub[1:]
	}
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
		"PutBucketObjectLock", "PutBucketWebsite", "DeleteBucketWebsite",
		"PutObject", "PostObject", "CopyObject", "UploadPartCopy", "DeleteObject", "DeleteObjects",
		"CompleteMultipartUpload", "AbortMultipartUpload", "PutObjectTagging", "DeleteObjectTagging",
		"PutObjectRetention", "PutObjectLegalHold":
		return true
	default:
		return false
	}
}

func classifyBillingOp(op string) (accessKind string, classA int64, classB int64) {
	switch op {
	case "Health", "OptionsPreflight":
		return "exempt", 0, 0
	case "ListBuckets":
		return "exempt", 1, 0
	case "DeleteObject", "DeleteObjects", "DeleteBucket", "AbortMultipartUpload",
		"DeleteObjectTagging", "DeleteBucketPolicy", "DeleteBucketCORS",
		"DeleteBucketLifecycle", "DeleteBucketEncryption", "DeleteBucketWebsite":
		return "exempt", 0, 0
	case "ListObjects", "ListObjectsV2", "ListObjectVersions", "ListMultipartUploads", "ListParts":
		return "read", 1, 0
	case "PutObject", "PostObject", "CopyObject", "UploadPart", "UploadPartCopy",
		"CreateMultipartUpload", "CompleteMultipartUpload", "CreateBucket",
		"PutBucketVersioning", "PutBucketAcl", "PutBucketPolicy", "PutBucketCORS",
		"PutBucketLifecycle", "PutBucketEncryption", "PutBucketObjectLock", "PutBucketWebsite",
		"PutObjectTagging", "PutObjectRetention", "PutObjectLegalHold":
		return "write", 1, 0
	default:
		return "read", 0, 1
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
	w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Content-MD5, Content-Length, X-Amz-Date, X-Amz-Content-Sha256, X-Amz-Copy-Source, X-Amz-Copy-Source-Range, X-Amz-Copy-Source-If-Match, X-Amz-Copy-Source-If-None-Match, X-Amz-Metadata-Directive, X-Amz-Tagging, X-Amz-Tagging-Directive, X-Amz-Server-Side-Encryption, X-Amz-Server-Side-Encryption-Customer-Algorithm, X-Amz-Server-Side-Encryption-Customer-Key, X-Amz-Server-Side-Encryption-Customer-Key-Md5, X-Amz-Copy-Source-Server-Side-Encryption-Customer-Algorithm, X-Amz-Copy-Source-Server-Side-Encryption-Customer-Key, X-Amz-Copy-Source-Server-Side-Encryption-Customer-Key-Md5, X-Amz-Acl, X-Amz-User-Agent, X-Amz-Bucket-Object-Lock-Enabled, X-Amz-Object-Lock-Mode, X-Amz-Object-Lock-Retain-Until-Date, X-Amz-Object-Lock-Legal-Hold, X-Amz-Bypass-Governance-Retention, Range, If-Match, If-None-Match, If-Modified-Since, If-Unmodified-Since, x-amz-meta-*")
	w.Header().Set("Access-Control-Expose-Headers", "ETag, Content-Length, Content-Range, x-amz-request-id, x-amz-version-id, x-amz-delete-marker, x-amz-tagging-count, x-amz-server-side-encryption, x-amz-server-side-encryption-customer-algorithm, x-amz-server-side-encryption-customer-key-md5, x-amz-object-lock-mode, x-amz-object-lock-retain-until-date, x-amz-object-lock-legal-hold")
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
