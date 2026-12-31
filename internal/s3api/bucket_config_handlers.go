package s3api

import (
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/policy"
	"github.com/davidkukert/kloud/internal/repo"
	"github.com/davidkukert/kloud/internal/service"
)

/* ========== Bucket Policy (?policy) ========== */

func (s *Server) handleGetBucketPolicy(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName string) {
	bucket, err := s.loadBucketForActionKey(w, r, user, ak, bucketName, "s3:GetBucketPolicy", "", "")
	if err != nil {
		return
	}
	if len(bucket.PolicyJSON) == 0 {
		writeS3Error(w, r, http.StatusNotFound, "NoSuchBucketPolicy", "The bucket policy does not exist.", "/"+bucketName)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(bucket.PolicyJSON)
}

func (s *Server) handlePutBucketPolicy(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName string) {
	bucket, err := s.loadBucketForActionKey(w, r, user, ak, bucketName, "s3:PutBucketPolicy", "", "")
	if err != nil {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 256*1024))
	if err != nil || len(raw) == 0 {
		writeS3Error(w, r, http.StatusBadRequest, "MalformedPolicy", "Policy document is required.", "/"+bucketName)
		return
	}
	if _, err := policy.ParseAndValidate(raw, bucket.Name); err != nil {
		writeS3Error(w, r, http.StatusBadRequest, "MalformedPolicy", err.Error(), "/"+bucketName)
		return
	}
	if err := s.svc.Buckets.UpdateBucketPolicy(r.Context(), bucket.ID, json.RawMessage(raw)); err != nil {
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleDeleteBucketPolicy(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName string) {
	bucket, err := s.loadBucketForActionKey(w, r, user, ak, bucketName, "s3:DeleteBucketPolicy", "", "")
	if err != nil {
		return
	}
	if err := s.svc.Buckets.UpdateBucketPolicy(r.Context(), bucket.ID, nil); err != nil {
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

/* ========== Bucket CORS (?cors) ========== */

func (s *Server) handleGetBucketCORS(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName string) {
	bucket, err := s.loadBucketForActionKey(w, r, user, ak, bucketName, "s3:GetBucketCORS", "", "")
	if err != nil {
		return
	}
	if len(bucket.CORSJSON) == 0 {
		writeS3Error(w, r, http.StatusNotFound, "NoSuchCORSConfiguration", "The CORS configuration does not exist.", "/"+bucketName)
		return
	}
	var rules []model.CORSRule
	if err := json.Unmarshal(bucket.CORSJSON, &rules); err != nil {
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName)
		return
	}
	resp := corsConfigurationXML{XMLNS: s3XMLNS, Rules: make([]corsRuleXML, 0, len(rules))}
	for _, rule := range rules {
		resp.Rules = append(resp.Rules, corsRuleXML{
			ID:             rule.ID,
			AllowedOrigins: rule.AllowedOrigins,
			AllowedMethods: rule.AllowedMethods,
			AllowedHeaders: rule.AllowedHeaders,
			ExposeHeaders:  rule.ExposeHeaders,
			MaxAgeSeconds:  rule.MaxAgeSeconds,
		})
	}
	writeXML(w, http.StatusOK, resp)
}

func (s *Server) handlePutBucketCORS(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName string) {
	bucket, err := s.loadBucketForActionKey(w, r, user, ak, bucketName, "s3:PutBucketCORS", "", "")
	if err != nil {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 256*1024))
	if err != nil {
		writeS3Error(w, r, http.StatusBadRequest, "MalformedXML", "Unable to read CORS configuration.", "/"+bucketName)
		return
	}
	var cfg corsConfigurationXML
	if err := xml.Unmarshal(raw, &cfg); err != nil || len(cfg.Rules) == 0 {
		writeS3Error(w, r, http.StatusBadRequest, "MalformedXML", "The XML you provided was not well-formed.", "/"+bucketName)
		return
	}
	rules := make([]model.CORSRule, 0, len(cfg.Rules))
	for _, rxml := range cfg.Rules {
		if len(rxml.AllowedOrigins) == 0 || len(rxml.AllowedMethods) == 0 {
			writeS3Error(w, r, http.StatusBadRequest, "MalformedXML", "CORS rule requires AllowedOrigin and AllowedMethod.", "/"+bucketName)
			return
		}
		rules = append(rules, model.CORSRule{
			ID:             rxml.ID,
			AllowedOrigins: rxml.AllowedOrigins,
			AllowedMethods: rxml.AllowedMethods,
			AllowedHeaders: rxml.AllowedHeaders,
			ExposeHeaders:  rxml.ExposeHeaders,
			MaxAgeSeconds:  rxml.MaxAgeSeconds,
		})
	}
	data, _ := json.Marshal(rules)
	if err := s.svc.Buckets.UpdateBucketCORS(r.Context(), bucket.ID, data); err != nil {
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleDeleteBucketCORS(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName string) {
	bucket, err := s.loadBucketForActionKey(w, r, user, ak, bucketName, "s3:PutBucketCORS", "", "")
	if err != nil {
		return
	}
	if err := s.svc.Buckets.UpdateBucketCORS(r.Context(), bucket.ID, nil); err != nil {
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

/* ========== Bucket Lifecycle (?lifecycle) ========== */

func (s *Server) handleGetBucketLifecycle(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName string) {
	bucket, err := s.loadBucketForActionKey(w, r, user, ak, bucketName, "s3:GetLifecycleConfiguration", "", "")
	if err != nil {
		return
	}
	if len(bucket.LifecycleJSON) == 0 {
		writeS3Error(w, r, http.StatusNotFound, "NoSuchLifecycleConfiguration", "The lifecycle configuration does not exist.", "/"+bucketName)
		return
	}
	var rules []model.LifecycleRule
	if err := json.Unmarshal(bucket.LifecycleJSON, &rules); err != nil {
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName)
		return
	}
	resp := lifecycleConfigurationXML{XMLNS: s3XMLNS, Rules: make([]lifecycleRuleXML, 0, len(rules))}
	for _, rl := range rules {
		rx := lifecycleRuleXML{
			ID:     rl.ID,
			Status: rl.Status,
			Filter: &lifecycleFilterXML{Prefix: rl.Prefix},
		}
		if rl.ExpirationDays > 0 || rl.ExpiredObjectDeleteMarker {
			rx.Expiration = &lifecycleExpirationXML{
				Days:                      rl.ExpirationDays,
				ExpiredObjectDeleteMarker: rl.ExpiredObjectDeleteMarker,
			}
		}
		if rl.NoncurrentExpirationDays > 0 {
			rx.NoncurrentVersionExpiration = &noncurrentVersionExpirationXML{NoncurrentDays: rl.NoncurrentExpirationDays}
		}
		if rl.AbortIncompleteMultipartDays > 0 {
			rx.AbortIncompleteMultipartUpload = &abortIncompleteMultipartXML{DaysAfterInitiation: rl.AbortIncompleteMultipartDays}
		}
		resp.Rules = append(resp.Rules, rx)
	}
	writeXML(w, http.StatusOK, resp)
}

func (s *Server) handlePutBucketLifecycle(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName string) {
	bucket, err := s.loadBucketForActionKey(w, r, user, ak, bucketName, "s3:PutLifecycleConfiguration", "", "")
	if err != nil {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 256*1024))
	if err != nil {
		writeS3Error(w, r, http.StatusBadRequest, "MalformedXML", "Unable to read lifecycle configuration.", "/"+bucketName)
		return
	}
	var cfg lifecycleConfigurationXML
	if err := xml.Unmarshal(raw, &cfg); err != nil || len(cfg.Rules) == 0 {
		writeS3Error(w, r, http.StatusBadRequest, "MalformedXML", "The XML you provided was not well-formed.", "/"+bucketName)
		return
	}
	rules := make([]model.LifecycleRule, 0, len(cfg.Rules))
	for _, rx := range cfg.Rules {
		status := rx.Status
		if status != "Enabled" && status != "Disabled" {
			writeS3Error(w, r, http.StatusBadRequest, "MalformedXML", "Lifecycle rule status must be Enabled or Disabled.", "/"+bucketName)
			return
		}
		prefix := rx.Prefix
		if rx.Filter != nil {
			prefix = rx.Filter.Prefix
		}
		mr := model.LifecycleRule{
			ID:     rx.ID,
			Prefix: prefix,
			Status: status,
		}
		if rx.Expiration != nil {
			mr.ExpirationDays = rx.Expiration.Days
			mr.ExpiredObjectDeleteMarker = rx.Expiration.ExpiredObjectDeleteMarker
		}
		if rx.NoncurrentVersionExpiration != nil {
			mr.NoncurrentExpirationDays = rx.NoncurrentVersionExpiration.NoncurrentDays
		}
		if rx.AbortIncompleteMultipartUpload != nil {
			mr.AbortIncompleteMultipartDays = rx.AbortIncompleteMultipartUpload.DaysAfterInitiation
		}
		rules = append(rules, mr)
	}
	data, _ := json.Marshal(rules)
	if err := s.svc.Buckets.UpdateBucketLifecycle(r.Context(), bucket.ID, data); err != nil {
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleDeleteBucketLifecycle(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName string) {
	bucket, err := s.loadBucketForActionKey(w, r, user, ak, bucketName, "s3:PutLifecycleConfiguration", "", "")
	if err != nil {
		return
	}
	if err := s.svc.Buckets.UpdateBucketLifecycle(r.Context(), bucket.ID, nil); err != nil {
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

/* ========== Bucket Encryption (?encryption) ========== */

func (s *Server) handleGetBucketEncryption(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName string) {
	bucket, err := s.loadBucketForActionKey(w, r, user, ak, bucketName, "s3:GetEncryptionConfiguration", "", "")
	if err != nil {
		return
	}
	if bucket.DefaultEncryption == "" {
		writeS3Error(w, r, http.StatusNotFound, "ServerSideEncryptionConfigurationNotFoundError", "The server side encryption configuration was not found.", "/"+bucketName)
		return
	}
	writeXML(w, http.StatusOK, serverSideEncryptionConfigurationXML{
		XMLNS: s3XMLNS,
		Rules: []sseRuleXML{{ApplyServerSideEncryptionByDefault: sseByDefaultXML{SSEAlgorithm: bucket.DefaultEncryption}}},
	})
}

func (s *Server) handlePutBucketEncryption(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName string) {
	bucket, err := s.loadBucketForActionKey(w, r, user, ak, bucketName, "s3:PutEncryptionConfiguration", "", "")
	if err != nil {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 16*1024))
	if err != nil {
		writeS3Error(w, r, http.StatusBadRequest, "MalformedXML", "Unable to read encryption configuration.", "/"+bucketName)
		return
	}
	var cfg serverSideEncryptionConfigurationXML
	if err := xml.Unmarshal(raw, &cfg); err != nil || len(cfg.Rules) == 0 {
		writeS3Error(w, r, http.StatusBadRequest, "MalformedXML", "The XML you provided was not well-formed.", "/"+bucketName)
		return
	}
	algo := strings.TrimSpace(cfg.Rules[0].ApplyServerSideEncryptionByDefault.SSEAlgorithm)
	if algo != model.SSEAES256 {
		writeS3Error(w, r, http.StatusBadRequest, "InvalidArgument", "Only AES256 server-side encryption is supported.", "/"+bucketName)
		return
	}
	if err := s.svc.Buckets.UpdateBucketEncryption(r.Context(), bucket.ID, algo); err != nil {
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleDeleteBucketEncryption(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName string) {
	bucket, err := s.loadBucketForActionKey(w, r, user, ak, bucketName, "s3:PutEncryptionConfiguration", "", "")
	if err != nil {
		return
	}
	if err := s.svc.Buckets.UpdateBucketEncryption(r.Context(), bucket.ID, ""); err != nil {
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

/* ========== Object Tagging (?tagging) ========== */

func (s *Server) handleGetObjectTagging(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName, key string) {
	bucket, err := s.loadBucketForActionKey(w, r, user, ak, bucketName, "s3:GetObjectTagging", key, "")
	if err != nil {
		return
	}
	versionID := r.URL.Query().Get("versionId")
	var obj *model.ObjectVersion
	if versionID != "" {
		obj, err = s.svc.Objects.GetObjectByVersion(r.Context(), bucket.ID, key, versionID)
	} else {
		obj, err = s.svc.Objects.GetLatestObject(r.Context(), bucket.ID, key)
	}
	if err != nil || obj.IsDeleteMarker {
		writeS3Error(w, r, http.StatusNotFound, "NoSuchKey", "The specified key does not exist.", "/"+bucketName+"/"+key)
		return
	}
	resp := taggingXML{XMLNS: s3XMLNS, TagSet: make([]tagXML, 0, len(obj.Tags))}
	for k, v := range obj.Tags {
		resp.TagSet = append(resp.TagSet, tagXML{Key: k, Value: v})
	}
	w.Header().Set("x-amz-version-id", obj.VersionID)
	writeXML(w, http.StatusOK, resp)
}

func (s *Server) handlePutObjectTagging(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName, key string) {
	bucket, err := s.loadBucketForActionKey(w, r, user, ak, bucketName, "s3:PutObjectTagging", key, "")
	if err != nil {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 64*1024))
	if err != nil {
		writeS3Error(w, r, http.StatusBadRequest, "MalformedXML", "Unable to read tagging XML.", "/"+bucketName+"/"+key)
		return
	}
	var payload taggingXML
	if err := xml.Unmarshal(raw, &payload); err != nil {
		writeS3Error(w, r, http.StatusBadRequest, "MalformedXML", "The XML you provided was not well-formed.", "/"+bucketName+"/"+key)
		return
	}
	tags := make(map[string]string, len(payload.TagSet))
	for _, t := range payload.TagSet {
		tags[t.Key] = t.Value
	}
	if err := service.ValidateTags(tags); err != nil {
		writeS3Error(w, r, http.StatusBadRequest, "InvalidTag", err.Error(), "/"+bucketName+"/"+key)
		return
	}
	versionID := r.URL.Query().Get("versionId")
	updated, err := s.svc.Objects.UpdateObjectTags(r.Context(), bucket.ID, key, versionID, tags)
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			writeS3Error(w, r, http.StatusNotFound, "NoSuchKey", "The specified key does not exist.", "/"+bucketName+"/"+key)
			return
		}
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName+"/"+key)
		return
	}
	if bucket.VersioningStatus != model.VersioningUnversioned {
		w.Header().Set("x-amz-version-id", updated.VersionID)
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleDeleteObjectTagging(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName, key string) {
	bucket, err := s.loadBucketForActionKey(w, r, user, ak, bucketName, "s3:DeleteObjectTagging", key, "")
	if err != nil {
		return
	}
	versionID := r.URL.Query().Get("versionId")
	updated, err := s.svc.Objects.UpdateObjectTags(r.Context(), bucket.ID, key, versionID, map[string]string{})
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			writeS3Error(w, r, http.StatusNotFound, "NoSuchKey", "The specified key does not exist.", "/"+bucketName+"/"+key)
			return
		}
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName+"/"+key)
		return
	}
	if bucket.VersioningStatus != model.VersioningUnversioned {
		w.Header().Set("x-amz-version-id", updated.VersionID)
	}
	w.WriteHeader(http.StatusNoContent)
}

/* ========== CORS Matching Helper ========== */

func (s *Server) applyBucketCORS(w http.ResponseWriter, r *http.Request, bucket *model.Bucket) bool {
	origin := r.Header.Get("Origin")
	if origin == "" || bucket == nil || len(bucket.CORSJSON) == 0 {
		s.setCORSHeaders(w, r)
		return true
	}
	var rules []model.CORSRule
	if err := json.Unmarshal(bucket.CORSJSON, &rules); err != nil {
		s.setCORSHeaders(w, r)
		return true
	}
	method := r.Method
	if method == http.MethodOptions {
		if reqMethod := r.Header.Get("Access-Control-Request-Method"); reqMethod != "" {
			method = strings.ToUpper(strings.TrimSpace(reqMethod))
		}
	}
	for _, rule := range rules {
		if !matchOriginList(rule.AllowedOrigins, origin) {
			continue
		}
		if !matchMethodList(rule.AllowedMethods, method) {
			continue
		}
		if len(rule.AllowedOrigins) == 1 && rule.AllowedOrigins[0] == "*" {
			w.Header().Set("Access-Control-Allow-Origin", "*")
		} else {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
		}
		w.Header().Set("Access-Control-Allow-Methods", strings.Join(rule.AllowedMethods, ", "))
		if len(rule.AllowedHeaders) > 0 {
			w.Header().Set("Access-Control-Allow-Headers", strings.Join(rule.AllowedHeaders, ", "))
		}
		if len(rule.ExposeHeaders) > 0 {
			w.Header().Set("Access-Control-Expose-Headers", strings.Join(rule.ExposeHeaders, ", "))
		}
		if rule.MaxAgeSeconds > 0 {
			w.Header().Set("Access-Control-Max-Age", itoa(rule.MaxAgeSeconds))
		}
		return true
	}
	// Bucket explicitly defines CORS rules and none matched this Origin/Method.
	return false
}

func matchOriginList(patterns []string, origin string) bool {
	for _, p := range patterns {
		if p == "*" || strings.EqualFold(p, origin) {
			return true
		}
		if idx := strings.IndexByte(p, '*'); idx >= 0 {
			prefix := strings.ToLower(p[:idx])
			suffix := strings.ToLower(p[idx+1:])
			lo := strings.ToLower(origin)
			if strings.HasPrefix(lo, prefix) && strings.HasSuffix(lo, suffix) && len(lo) >= len(prefix)+len(suffix) {
				return true
			}
		}
	}
	return false
}

func matchMethodList(allowed []string, method string) bool {
	for _, m := range allowed {
		if m == "*" || strings.EqualFold(m, method) {
			return true
		}
	}
	return false
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}
