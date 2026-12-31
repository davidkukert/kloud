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

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reqID := crypto.GenerateRequestID()
	w.Header().Set("x-amz-request-id", reqID)
	w.Header().Set("x-amz-id-2", reqID)
	w.Header().Set("Server", "kloud")
	s.setCORSHeaders(w, r)

	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusOK)
		return
	}

	if r.URL.Path == "/healthz" && r.Method == http.MethodGet && r.Header.Get("Authorization") == "" && r.URL.Query().Get("X-Amz-Algorithm") == "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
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
		s.handleAuthError(w, r, err)
		return
	}

	var user *model.User
	if !authRes.Anonymous && authRes.Caller != nil {
		caller := authRes.Caller.(*authCaller)
		user = caller.User
		// Update last_used_at asynchronously using a detached context.
		if caller.AccessKey != nil {
			keyID := caller.AccessKey.ID
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				s.svc.Users.TouchAccessKeyLastUsed(ctx, keyID)
			}()
		}
	}

	bucket, key := s.extractBucketAndKey(r)
	q := r.URL.Query()

	// Service-level operation: ListBuckets
	if bucket == "" {
		if r.Method == http.MethodGet {
			s.handleListBuckets(w, r, user)
			return
		}
		writeS3Error(w, r, http.StatusMethodNotAllowed, "MethodNotAllowed", "The specified method is not allowed against this resource.", r.URL.RequestURI())
		return
	}

	// Bucket-level operations
	if key == "" {
		switch r.Method {
		case http.MethodPut:
			if q.Has("versioning") {
				s.handlePutBucketVersioning(w, r, user, bucket)
				return
			}
			if q.Has("acl") {
				s.handlePutBucketAcl(w, r, user, bucket)
				return
			}
			s.handleCreateBucket(w, r, user, bucket)
		case http.MethodHead:
			s.handleHeadBucket(w, r, user, bucket)
		case http.MethodDelete:
			s.handleDeleteBucket(w, r, user, bucket)
		case http.MethodGet:
			switch {
			case q.Has("location"):
				s.handleGetBucketLocation(w, r, user, bucket)
			case q.Has("versioning"):
				s.handleGetBucketVersioning(w, r, user, bucket)
			case q.Has("acl"):
				s.handleGetBucketAcl(w, r, user, bucket)
			case q.Has("versions"):
				s.handleListObjectVersions(w, r, user, bucket)
			case q.Has("uploads"):
				s.handleListMultipartUploads(w, r, user, bucket)
			case q.Get("list-type") == "2":
				s.handleListObjectsV2(w, r, user, bucket)
			default:
				s.handleListObjectsV1(w, r, user, bucket)
			}
		case http.MethodPost:
			if q.Has("delete") {
				s.handleDeleteObjects(w, r, user, bucket)
				return
			}
			writeS3Error(w, r, http.StatusNotImplemented, "NotImplemented", "Operation not implemented.", "/"+bucket)
		default:
			writeS3Error(w, r, http.StatusMethodNotAllowed, "MethodNotAllowed", "The specified method is not allowed against this resource.", "/"+bucket)
		}
		return
	}

	// Object-level operations
	switch r.Method {
	case http.MethodPut:
		if q.Has("uploadId") && q.Has("partNumber") {
			s.handleUploadPart(w, r, user, bucket, key)
			return
		}
		if r.Header.Get("X-Amz-Copy-Source") != "" {
			s.handleCopyObject(w, r, user, bucket, key)
			return
		}
		s.handlePutObject(w, r, user, bucket, key)
	case http.MethodPost:
		if q.Has("uploads") {
			s.handleCreateMultipartUpload(w, r, user, bucket, key)
			return
		}
		if q.Has("uploadId") {
			s.handleCompleteMultipartUpload(w, r, user, bucket, key)
			return
		}
		writeS3Error(w, r, http.StatusMethodNotAllowed, "MethodNotAllowed", "The specified method is not allowed against this resource.", "/"+bucket+"/"+key)
	case http.MethodGet:
		if q.Has("uploadId") {
			s.handleListParts(w, r, user, bucket, key)
			return
		}
		s.handleGetObject(w, r, user, bucket, key, false)
	case http.MethodHead:
		s.handleGetObject(w, r, user, bucket, key, true)
	case http.MethodDelete:
		if q.Has("uploadId") {
			s.handleAbortMultipartUpload(w, r, user, bucket, key)
			return
		}
		s.handleDeleteObject(w, r, user, bucket, key)
	default:
		writeS3Error(w, r, http.StatusMethodNotAllowed, "MethodNotAllowed", "The specified method is not allowed against this resource.", "/"+bucket+"/"+key)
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
	w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Content-MD5, Content-Length, X-Amz-Date, X-Amz-Content-Sha256, X-Amz-Copy-Source, X-Amz-Metadata-Directive, X-Amz-Acl, X-Amz-User-Agent, Range, If-Match, If-None-Match, If-Modified-Since, If-Unmodified-Since, x-amz-meta-*")
	w.Header().Set("Access-Control-Expose-Headers", "ETag, Content-Length, Content-Range, x-amz-request-id, x-amz-version-id, x-amz-delete-marker")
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

	// Virtual-hosted-style routing when KLOUD_S3_DOMAIN is configured.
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
