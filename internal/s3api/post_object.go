package s3api

import (
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"

	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/repo"
	"github.com/davidkukert/kloud/internal/s3auth"
	"github.com/davidkukert/kloud/internal/service"
)

type postResponseXML struct {
	XMLName  xml.Name `xml:"PostResponse"`
	Location string   `xml:"Location"`
	Bucket   string   `xml:"Bucket"`
	Key      string   `xml:"Key"`
	ETag     string   `xml:"ETag"`
}

func (s *Server) handlePostObject(w http.ResponseWriter, r *http.Request, bucketName string) (*model.User, string) {
	maxBody := s.svc.Cfg.MaxUploadSize + (2 << 20)
	if s.svc.Cfg.MaxUploadSize <= 0 {
		maxBody = 64 << 20
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeS3Error(w, r, http.StatusRequestEntityTooLarge, "EntityTooLarge", "Your proposed upload exceeds the maximum allowed size.", "/"+bucketName)
			return nil, ""
		}
		writeS3Error(w, r, http.StatusBadRequest, "MalformedPOSTRequest", "Failed to parse multipart form.", "/"+bucketName)
		return nil, ""
	}
	if r.MultipartForm != nil {
		defer func() { _ = r.MultipartForm.RemoveAll() }()
	}
	bucket, err := s.svc.Buckets.GetBucketByName(r.Context(), bucketName)
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			writeS3Error(w, r, http.StatusNotFound, "NoSuchBucket", "The specified bucket does not exist.", "/"+bucketName)
			return nil, ""
		}
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName)
		return nil, ""
	}

	file, header, err := r.FormFile("file")
	if err != nil {
		writeS3Error(w, r, http.StatusBadRequest, "InvalidArgument", "Missing 'file' field.", "/"+bucketName)
		return nil, ""
	}
	defer file.Close()

	fields := make(map[string]string, len(r.MultipartForm.Value))
	for k, vals := range r.MultipartForm.Value {
		if len(vals) > 0 {
			fields[strings.ToLower(k)] = vals[0]
		}
	}
	key := fields["key"]
	if key == "" {
		writeS3Error(w, r, http.StatusBadRequest, "InvalidArgument", "Missing 'key' field.", "/"+bucketName)
		return nil, ""
	}
	if strings.Contains(key, "${filename}") {
		key = strings.ReplaceAll(key, "${filename}", filepath.Base(header.Filename))
	}
	key = strings.TrimPrefix(key, "/")
	if key == "" {
		writeS3Error(w, r, http.StatusBadRequest, "InvalidArgument", "Invalid 'key' field.", "/"+bucketName)
		return nil, ""
	}
	fields["key"] = key

	authRes, err := s3auth.VerifyPostPolicy(bucketName, fields, header.Size, func(accessKeyID string) (string, any, error) {
		secret, user, ak, err := s.svc.LookupAccessKeySecret(r.Context(), accessKeyID)
		if err != nil {
			return "", nil, err
		}
		return secret, &authCaller{User: user, AccessKey: ak}, nil
	}, s3auth.NowFunc())
	if err != nil {
		switch {
		case errors.Is(err, s3auth.ErrPolicyViolation):
			writeS3Error(w, r, http.StatusForbidden, "AccessDenied", err.Error(), "/"+bucketName+"/"+key)
		default:
			s.handleAuthError(w, r, err)
		}
		return nil, key
	}

	caller := authRes.Caller.(*authCaller)
	var parsedRedirect *url.URL
	if redir := strings.TrimSpace(fields["success_action_redirect"]); redir != "" {
		u, perr := url.Parse(redir)
		if perr != nil || u == nil || u.Host == "" {
			writeS3Error(w, r, http.StatusBadRequest, "InvalidArgument", "Invalid success_action_redirect URL.", "/"+bucketName+"/"+key)
			return caller.User, key
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			writeS3Error(w, r, http.StatusBadRequest, "InvalidArgument", "Invalid success_action_redirect URL.", "/"+bucketName+"/"+key)
			return caller.User, key
		}
		parsedRedirect = u
	}

	if !s.svc.AuthorizeS3ActionWithKey(caller.User, caller.AccessKey, bucket, "s3:PutObject", key, s.realIP(r), "") {
		writeS3Error(w, r, http.StatusForbidden, "AccessDenied", "Access Denied", "/"+bucketName+"/"+key)
		return caller.User, key
	}
	if s.svc.Billing != nil {
		if err := s.svc.Billing.CheckAccess(r.Context(), bucket.BillingOrgID(), "write", header.Size); err != nil {
			if errors.Is(err, service.ErrPaymentRequired) {
				writeS3Error(w, r, http.StatusPaymentRequired, "PaymentRequired", "Account suspended due to overdue invoice.", "/"+bucketName+"/"+key)
				return caller.User, key
			}
			if errors.Is(err, service.ErrPlanLimitExceeded) {
				writeS3Error(w, r, http.StatusPaymentRequired, "QuotaExceeded", "Plan usage limit exceeded.", "/"+bucketName+"/"+key)
				return caller.User, key
			}
		}
	}

	// Only honor Content-Type when supplied as a policy-covered form field (never via unverified file part headers).
	contentType := strings.TrimSpace(fields["content-type"])
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	meta := make(map[string]string)
	for k, v := range fields {
		if strings.HasPrefix(k, "x-amz-meta-") {
			meta[strings.TrimPrefix(k, "x-amz-meta-")] = v
		}
	}
	tags, err := service.ParseTagHeader(fields["x-amz-tagging"])
	if err != nil {
		writeS3Error(w, r, http.StatusBadRequest, "InvalidTag", err.Error(), "/"+bucketName+"/"+key)
		return caller.User, key
	}
	sseReq := fields["x-amz-server-side-encryption"]
	ver, _, err := s.svc.PutObjectFull(r.Context(), bucket, key, file, contentType, meta, tags, sseReq, "", nil, false)
	if err != nil {
		if errors.Is(err, service.ErrQuotaExceeded) {
			writeS3Error(w, r, http.StatusBadRequest, "QuotaExceeded", "Storage quota exceeded.", "/"+bucketName+"/"+key)
			return caller.User, key
		}
		if errors.Is(err, service.ErrObjectLocked) || errors.Is(err, repo.ErrObjectLocked) {
			writeS3Error(w, r, http.StatusForbidden, "AccessDenied", "Object is protected by Object Lock retention or legal hold.", "/"+bucketName+"/"+key)
			return caller.User, key
		}
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName+"/"+key)
		return caller.User, key
	}

	if sw, ok := w.(*statusResponseWriter); ok {
		sw.ingressBytes = ver.Size
	}
	location := fmt.Sprintf("%s/%s/%s", s.svc.Cfg.S3PublicURL, bucket.Name, s3auth.AWSEncodeURI(key))
	w.Header().Set("ETag", model.QuotedETag(ver.ETag))
	w.Header().Set("Location", location)
	if bucket.VersioningStatus != model.VersioningUnversioned {
		w.Header().Set("x-amz-version-id", ver.VersionID)
	}

	if parsedRedirect != nil {
		rq := parsedRedirect.Query()
		rq.Set("bucket", bucket.Name)
		rq.Set("key", key)
		rq.Set("etag", model.QuotedETag(ver.ETag))
		parsedRedirect.RawQuery = rq.Encode()
		http.Redirect(w, r, parsedRedirect.String(), http.StatusSeeOther)
		return caller.User, key
	}

	switch fields["success_action_status"] {
	case "200":
		w.WriteHeader(http.StatusOK)
	case "201":
		writeXML(w, http.StatusCreated, postResponseXML{
			Location: location, Bucket: bucket.Name, Key: key, ETag: model.QuotedETag(ver.ETag),
		})
	default:
		w.WriteHeader(http.StatusNoContent)
	}
	return caller.User, key
}
