package s3api

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/davidkukert/kloud/internal/events"
	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/repo"
	"github.com/davidkukert/kloud/internal/s3auth"
	"github.com/davidkukert/kloud/internal/service"
	"github.com/davidkukert/kloud/internal/storage"
)

func extractUserMetadata(h http.Header) map[string]string {
	meta := make(map[string]string)
	for k, vals := range h {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "x-amz-meta-") && len(vals) > 0 {
			metaKey := strings.TrimPrefix(lk, "x-amz-meta-")
			meta[metaKey] = vals[0]
		}
	}
	return meta
}

func makeChunkReader(r *http.Request, authRes *s3auth.AuthResult) io.Reader {
	if !s3auth.IsAWSChunked(r) {
		return r.Body
	}
	if s3auth.RequiresChunkSignatureVerification(r) && authRes != nil && len(authRes.SigningKey) > 0 {
		return s3auth.NewAWSChunkedReaderWithVerify(r.Body, s3auth.ChunkVerifyConfig{
			VerifySignatures:       true,
			VerifyTrailerSignature: r.Header.Get("X-Amz-Content-Sha256") == "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER",
			SigningKey:             authRes.SigningKey,
			AmzDate:                authRes.AmzDate,
			Scope:                  authRes.Scope,
			SeedSignature:          authRes.SeedSignature,
		})
	}
	return s3auth.NewAWSChunkedReader(r.Body)
}

func (s *Server) handlePutObject(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, authRes *s3auth.AuthResult, bucketName, key string) {
	bucket, err := s.loadBucketForActionKey(w, r, user, ak, bucketName, "s3:PutObject", key, "")
	if err != nil {
		return
	}

	tags, err := service.ParseTagHeader(r.Header.Get("X-Amz-Tagging"))
	if err != nil {
		writeS3Error(w, r, http.StatusBadRequest, "InvalidTag", err.Error(), "/"+bucketName+"/"+key)
		return
	}

	reqRetMode := strings.ToUpper(strings.TrimSpace(r.Header.Get("X-Amz-Object-Lock-Mode")))
	reqRetUntilStr := strings.TrimSpace(r.Header.Get("X-Amz-Object-Lock-Retain-Until-Date"))
	reqLegalHoldStr := strings.ToUpper(strings.TrimSpace(r.Header.Get("X-Amz-Object-Lock-Legal-Hold")))
	var reqRetUntil *time.Time
	legalHold := false

	if reqRetMode != "" || reqRetUntilStr != "" || reqLegalHoldStr != "" {
		if !bucket.ObjectLockEnabled {
			writeS3Error(w, r, http.StatusBadRequest, "InvalidRequest", "Bucket is missing Object Lock Configuration.", "/"+bucketName+"/"+key)
			return
		}
		if reqRetMode != "" || reqRetUntilStr != "" {
			if !s.svc.AuthorizeS3ActionWithKey(user, ak, bucket, "s3:PutObjectRetention", key, s.realIP(r), "") {
				writeS3Error(w, r, http.StatusForbidden, "AccessDenied", "Access Denied", "/"+bucketName+"/"+key)
				return
			}
		}
		if reqRetMode != "" {
			if reqRetMode != model.RetentionGovernance && reqRetMode != model.RetentionCompliance {
				writeS3Error(w, r, http.StatusBadRequest, "InvalidArgument", "Invalid x-amz-object-lock-mode.", "/"+bucketName+"/"+key)
				return
			}
			if reqRetUntilStr == "" {
				writeS3Error(w, r, http.StatusBadRequest, "InvalidArgument", "x-amz-object-lock-retain-until-date is required with mode.", "/"+bucketName+"/"+key)
				return
			}
			t, err := parseRetentionDate(reqRetUntilStr)
			if err != nil {
				writeS3Error(w, r, http.StatusBadRequest, "InvalidArgument", "Invalid x-amz-object-lock-retain-until-date.", "/"+bucketName+"/"+key)
				return
			}
			if !t.After(time.Now().UTC()) {
				writeS3Error(w, r, http.StatusBadRequest, "InvalidArgument", "The retain until date must be in the future!", "/"+bucketName+"/"+key)
				return
			}
			reqRetUntil = &t
		} else if reqRetUntilStr != "" {
			writeS3Error(w, r, http.StatusBadRequest, "InvalidArgument", "x-amz-object-lock-mode is required with retain-until-date.", "/"+bucketName+"/"+key)
			return
		}
		if reqLegalHoldStr != "" {
			if !s.svc.AuthorizeS3ActionWithKey(user, ak, bucket, "s3:PutObjectLegalHold", key, s.realIP(r), "") {
				writeS3Error(w, r, http.StatusForbidden, "AccessDenied", "Access Denied", "/"+bucketName+"/"+key)
				return
			}
			if reqLegalHoldStr != "ON" && reqLegalHoldStr != "OFF" {
				writeS3Error(w, r, http.StatusBadRequest, "InvalidArgument", "x-amz-object-lock-legal-hold must be ON or OFF.", "/"+bucketName+"/"+key)
				return
			}
			legalHold = reqLegalHoldStr == "ON"
		}
	}

	conds, condErr := parseWriteConditions(r)
	if condErr != nil {
		writeS3Error(w, r, condErr.status, condErr.code, condErr.message, "/"+bucketName+"/"+key)
		return
	}
	ssec, ssecErr := parseSSECustomerHeaders(r.Header, ssecHeaderPrefix)
	if ssecErr != nil {
		writeS3Error(w, r, ssecErr.status, ssecErr.code, ssecErr.message, "/"+bucketName+"/"+key)
		return
	}
	reqSSE := strings.TrimSpace(r.Header.Get("X-Amz-Server-Side-Encryption"))
	if ssec != nil && reqSSE != "" {
		writeS3Error(w, r, http.StatusBadRequest, "InvalidArgument", "Server Side Encryption with Customer provided key cannot be combined with Server Side Encryption.", "/"+bucketName+"/"+key)
		return
	}

	contentType := r.Header.Get("Content-Type")
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	userMeta := extractUserMetadata(r.Header)

	var (
		sseAlgo   string
		dataKey   []byte
		encKey    string
		sseKeyMD5 string
	)
	if ssec != nil {
		sseAlgo = model.SSEC
		sseKeyMD5 = ssec.KeyMD5
		dataKey, encKey, err = s.svc.PrepareCustomerDataKey(ssec)
	} else {
		sseAlgo = s.svc.ResolveSSEAlgorithm(bucket, reqSSE)
		dataKey, encKey, err = s.svc.PrepareDataKey(sseAlgo)
	}
	if err != nil {
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName+"/"+key)
		return
	}
	comp := s.svc.ResolveCompression(bucket, contentType, key)

	body := makeChunkReader(r, authRes)
	wr, err := s.svc.Store.PutAdvanced(body, s.svc.Cfg.MaxUploadSize, dataKey, comp)
	if err != nil {
		if errors.Is(err, s3auth.ErrChunkSignatureMismatch) {
			writeS3Error(w, r, http.StatusForbidden, "SignatureDoesNotMatch", "The chunk signature we calculated does not match.", "/"+bucketName+"/"+key)
			return
		}
		if errors.Is(err, storage.ErrMaxUploadSizeExceeded) {
			writeS3Error(w, r, http.StatusBadRequest, "EntityTooLarge", "Your proposed upload exceeds the maximum allowed object size.", "/"+bucketName+"/"+key)
			return
		}
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName+"/"+key)
		return
	}

	if md5Header := strings.TrimSpace(r.Header.Get("Content-MD5")); md5Header != "" {
		expectedRaw, decErr := base64.StdEncoding.DecodeString(md5Header)
		if decErr != nil || hex.EncodeToString(expectedRaw) != wr.ETag {
			_ = s.svc.Store.Delete(wr.StorageKey)
			writeS3Error(w, r, http.StatusBadRequest, "BadDigest", "The Content-MD5 you specified did not match what we received.", "/"+bucketName+"/"+key)
			return
		}
	}

	shaExpected := strings.TrimSpace(r.Header.Get("X-Amz-Content-Sha256"))
	if authRes != nil && authRes.PayloadHash != "" {
		shaExpected = authRes.PayloadHash
	}
	if shaExpected != "" && shaExpected != s3auth.UnsignedPayload && !strings.HasPrefix(shaExpected, "STREAMING-") {
		if !strings.EqualFold(shaExpected, wr.SHA256Hex) {
			_ = s.svc.Store.Delete(wr.StorageKey)
			writeS3Error(w, r, http.StatusBadRequest, "XAmzContentSHA256Mismatch", "The provided 'x-amz-content-sha256' header does not match what was computed.", "/"+bucketName+"/"+key)
			return
		}
	}

	if s.svc.Billing != nil && wr.Size > 0 {
		if err := s.svc.Billing.CheckAccess(r.Context(), bucket.BillingOrgID(), "write", wr.Size); err != nil {
			_ = s.svc.Store.Delete(wr.StorageKey)
			if errors.Is(err, service.ErrPaymentRequired) {
				writeS3Error(w, r, http.StatusPaymentRequired, "PaymentRequired", "Account suspended due to overdue invoice.", "/"+bucketName+"/"+key)
				return
			}
			if errors.Is(err, service.ErrPlanLimitExceeded) {
				writeS3Error(w, r, http.StatusPaymentRequired, "QuotaExceeded", "Plan usage limit exceeded.", "/"+bucketName+"/"+key)
				return
			}
		}
	}

	replacing := s.svc.ReplacingSize(r.Context(), bucket, key)
	if err := s.svc.CheckQuota(r.Context(), bucket, wr.Size, replacing); err != nil {
		_ = s.svc.Store.Delete(wr.StorageKey)
		if errors.Is(err, service.ErrQuotaExceeded) {
			writeS3Error(w, r, http.StatusBadRequest, "QuotaExceeded", "Storage quota exceeded for bucket or account.", "/"+bucketName+"/"+key)
			return
		}
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName+"/"+key)
		return
	}

	retMode, retainUntil := s.svc.ResolveDefaultRetention(bucket, reqRetMode, reqRetUntil)
	res, err := s.svc.Objects.PutObjectVersion(r.Context(), repo.PutObjectParams{
		BucketID:          bucket.ID,
		Key:               key,
		VersioningStatus:  bucket.VersioningStatus,
		Size:              wr.Size,
		StoredSize:        wr.StoredSize,
		ETag:              wr.ETag,
		ContentType:       contentType,
		StorageKey:        wr.StorageKey,
		UserMetadata:      userMeta,
		ChecksumSHA256:    wr.SHA256Hex,
		SSEAlgorithm:      sseAlgo,
		SSEKeyEnc:         encKey,
		SSECustomerKeyMD5: sseKeyMD5,
		Compression:       comp,
		RetentionMode:     retMode,
		RetainUntil:       retainUntil,
		LegalHold:         legalHold,
		Tags:              tags,
		DedupEnabled:      s.svc.Cfg.DedupEnabled,
		IfMatch:           conds.IfMatch,
		IfNoneMatch:       conds.IfNoneMatch,
	})
	if err != nil {
		_ = s.svc.Store.Delete(wr.StorageKey)
		switch {
		case errors.Is(err, repo.ErrPreconditionFailed):
			writeS3Error(w, r, http.StatusPreconditionFailed, "PreconditionFailed", "At least one of the pre-conditions you specified did not hold.", "/"+bucketName+"/"+key)
		case errors.Is(err, repo.ErrConditionNotFound):
			writeS3Error(w, r, http.StatusNotFound, "NoSuchKey", "The specified key does not exist.", "/"+bucketName+"/"+key)
		case errors.Is(err, repo.ErrObjectLocked), errors.Is(err, service.ErrObjectLocked):
			writeS3Error(w, r, http.StatusForbidden, "AccessDenied", "Object is protected by Object Lock retention or legal hold.", "/"+bucketName+"/"+key)
		default:
			writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName+"/"+key)
		}
		return
	}
	if res.RedundantStorageKey != "" && res.RedundantStorageKey != res.Version.StorageKey {
		_ = s.svc.Store.Delete(res.RedundantStorageKey)
		wr.StorageKey = res.Version.StorageKey
		wr.StoredSize = res.Version.StoredSize
	}
	if res.ObsoleteStorageKey != "" && res.ObsoleteStorageKey != res.Version.StorageKey {
		_ = s.svc.Store.Delete(res.ObsoleteStorageKey)
	}

	if s.svc.Events != nil {
		s.svc.Events.Emit(bucket, events.Notification{
			EventName: "s3:ObjectCreated:Put",
			Bucket:    bucket.Name,
			Key:       res.Version.Key,
			VersionID: res.Version.VersionID,
			Size:      res.Version.Size,
			ETag:      res.Version.ETag,
			Metadata:  res.Version.UserMetadata,
		})
	}
	if s.svc.Replicator != nil {
		s.svc.Replicator.NotifyPut(bucket, res.Version.Key)
	}

	if sw, ok := w.(*statusResponseWriter); ok {
		sw.ingressBytes = res.Version.Size
	}
	w.Header().Set("ETag", model.QuotedETag(res.Version.ETag))
	writeSSEHeaders(w, res.Version.SSEAlgorithm, res.Version.SSECustomerKeyMD5)
	if bucket.VersioningStatus != model.VersioningUnversioned {
		w.Header().Set("x-amz-version-id", res.Version.VersionID)
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleGetObject(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName, key string, headOnly bool) {
	action := "s3:GetObject"
	versionID := r.URL.Query().Get("versionId")
	if versionID != "" {
		action = "s3:GetObjectVersion"
	}
	bucket, err := s.loadBucketForActionKey(w, r, user, ak, bucketName, action, key, "")
	if err != nil {
		return
	}

	ssec, ssecErr := parseSSECustomerHeaders(r.Header, ssecHeaderPrefix)
	if ssecErr != nil {
		writeS3Error(w, r, ssecErr.status, ssecErr.code, ssecErr.message, "/"+bucketName+"/"+key)
		return
	}

	var obj *model.ObjectVersion
	if versionID != "" {
		obj, err = s.svc.Objects.GetObjectByVersion(r.Context(), bucket.ID, key, versionID)
	} else {
		obj, err = s.svc.Objects.GetLatestObject(r.Context(), bucket.ID, key)
	}
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			if versionID != "" {
				writeS3Error(w, r, http.StatusNotFound, "NoSuchVersion", "The specified version does not exist.", "/"+bucketName+"/"+key)
				return
			}
			writeS3Error(w, r, http.StatusNotFound, "NoSuchKey", "The specified key does not exist.", "/"+bucketName+"/"+key)
			return
		}
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName+"/"+key)
		return
	}

	if obj.IsDeleteMarker {
		w.Header().Set("x-amz-delete-marker", "true")
		w.Header().Set("x-amz-version-id", obj.VersionID)
		if versionID != "" {
			writeS3Error(w, r, http.StatusMethodNotAllowed, "MethodNotAllowed", "The specified method is not allowed against this resource.", "/"+bucketName+"/"+key)
			return
		}
		writeS3Error(w, r, http.StatusNotFound, "NoSuchKey", "The specified key does not exist.", "/"+bucketName+"/"+key)
		return
	}

	if _, err := s.svc.DecryptObjectDataKeyWithCustomer(obj, ssec); err != nil {
		if writeSSECServiceError(w, r, err, "/"+bucketName+"/"+key) {
			return
		}
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", "Failed to verify object encryption key.", "/"+bucketName+"/"+key)
		return
	}

	quotedETag := model.QuotedETag(obj.ETag)
	lastMod := obj.CreatedAt.UTC().Truncate(1e9)

	if ifMatch := strings.TrimSpace(r.Header.Get("If-Match")); ifMatch != "" && ifMatch != "*" {
		if !etagMatches(ifMatch, quotedETag) {
			writeS3Error(w, r, http.StatusPreconditionFailed, "PreconditionFailed", "At least one of the pre-conditions you specified did not hold.", "/"+bucketName+"/"+key)
			return
		}
	}
	if ifUnmod := strings.TrimSpace(r.Header.Get("If-Unmodified-Since")); ifUnmod != "" {
		if t, ok := parseHTTPDate(ifUnmod); ok && lastMod.After(t) {
			writeS3Error(w, r, http.StatusPreconditionFailed, "PreconditionFailed", "At least one of the pre-conditions you specified did not hold.", "/"+bucketName+"/"+key)
			return
		}
	}
	if ifNoneMatch := strings.TrimSpace(r.Header.Get("If-None-Match")); ifNoneMatch != "" {
		if ifNoneMatch == "*" || etagMatches(ifNoneMatch, quotedETag) {
			w.Header().Set("ETag", quotedETag)
			w.WriteHeader(http.StatusNotModified)
			return
		}
	} else if ifMod := strings.TrimSpace(r.Header.Get("If-Modified-Since")); ifMod != "" {
		if t, ok := parseHTTPDate(ifMod); ok && !lastMod.After(t) {
			w.Header().Set("ETag", quotedETag)
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}

	q := r.URL.Query()
	safeOverride := func(val string) string {
		if user == nil || val == "" || strings.ContainsAny(val, "\r\n") {
			return ""
		}
		return val
	}
	contentType := obj.ContentType
	if override := safeOverride(q.Get("response-content-type")); override != "" {
		contentType = override
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("ETag", quotedETag)
	w.Header().Set("Accept-Ranges", "bytes")
	w.Header().Set("Last-Modified", lastMod.Format(http.TimeFormat))
	writeSSEHeaders(w, obj.SSEAlgorithm, obj.SSECustomerKeyMD5)
	if obj.RetentionMode != "" {
		w.Header().Set("x-amz-object-lock-mode", obj.RetentionMode)
	}
	if obj.RetainUntil != nil {
		w.Header().Set("x-amz-object-lock-retain-until-date", obj.RetainUntil.UTC().Format(time.RFC3339))
	}
	if obj.LegalHold {
		w.Header().Set("x-amz-object-lock-legal-hold", "ON")
	}
	if len(obj.Tags) > 0 {
		w.Header().Set("x-amz-tagging-count", strconv.Itoa(len(obj.Tags)))
	}
	if bucket.VersioningStatus != model.VersioningUnversioned || obj.VersionID != model.NullVersionID {
		w.Header().Set("x-amz-version-id", obj.VersionID)
	}
	if disp := safeOverride(q.Get("response-content-disposition")); disp != "" {
		w.Header().Set("Content-Disposition", disp)
	}
	if cc := safeOverride(q.Get("response-cache-control")); cc != "" {
		w.Header().Set("Cache-Control", cc)
	}
	for k, v := range obj.UserMetadata {
		w.Header().Set("x-amz-meta-"+k, v)
	}

	rangeHeader := strings.TrimSpace(r.Header.Get("Range"))
	var start, end int64
	isPartial := false
	if rangeHeader != "" {
		var ok bool
		start, end, ok = parseByteRange(rangeHeader, obj.Size)
		if !ok {
			w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", obj.Size))
			writeS3Error(w, r, http.StatusRequestedRangeNotSatisfiable, "InvalidRange", "The requested range is not satisfiable.", "/"+bucketName+"/"+key)
			return
		}
		isPartial = true
	}

	if headOnly {
		if isPartial {
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, obj.Size))
			w.Header().Set("Content-Length", strconv.FormatInt(end-start+1, 10))
			w.WriteHeader(http.StatusPartialContent)
			return
		}
		w.Header().Set("Content-Length", strconv.FormatInt(obj.Size, 10))
		w.WriteHeader(http.StatusOK)
		return
	}

	rc, err := s.svc.OpenObjectWithCustomerKey(obj, ssec)
	if err != nil {
		if writeSSECServiceError(w, r, err, "/"+bucketName+"/"+key) {
			return
		}
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", "Failed to open stored object.", "/"+bucketName+"/"+key)
		return
	}
	defer rc.Close()

	if isPartial {
		length := end - start + 1
		if _, err := rc.Seek(start, io.SeekStart); err != nil {
			writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName+"/"+key)
			return
		}
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, obj.Size))
		w.Header().Set("Content-Length", strconv.FormatInt(length, 10))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = io.CopyN(w, rc, length)
		return
	}

	w.Header().Set("Content-Length", strconv.FormatInt(obj.Size, 10))
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, rc)
}

func (s *Server) handleDeleteObject(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName, key string) {
	versionID := r.URL.Query().Get("versionId")
	action := "s3:DeleteObject"
	if versionID != "" {
		action = "s3:DeleteObjectVersion"
	}
	bucket, err := s.loadBucketForActionKey(w, r, user, ak, bucketName, action, key, "")
	if err != nil {
		return
	}
	bypass := strings.EqualFold(r.Header.Get("X-Amz-Bypass-Governance-Retention"), "true") &&
		(ak == nil || ak.Permissions == "" || ak.Permissions == model.KeyPermReadWrite) &&
		s.svc.CanManageBucketCtx(r.Context(), user, bucket)
	res, err := s.svc.DeleteObjectWithBypass(r.Context(), bucket, key, versionID, bypass)
	if err != nil {
		if errors.Is(err, service.ErrObjectLocked) {
			writeS3Error(w, r, http.StatusForbidden, "AccessDenied", "Object is protected by Object Lock retention or legal hold.", "/"+bucketName+"/"+key)
			return
		}
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName+"/"+key)
		return
	}
	if res.DeleteMarkerCreated {
		w.Header().Set("x-amz-delete-marker", "true")
		w.Header().Set("x-amz-version-id", res.VersionID)
	} else if versionID != "" && res.Found {
		w.Header().Set("x-amz-version-id", res.VersionID)
		if res.WasDeleteMarker {
			w.Header().Set("x-amz-delete-marker", "true")
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleCopyObject(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, dstBucketName, dstKey string) {
	dstBucket, err := s.loadBucketForActionKey(w, r, user, ak, dstBucketName, "s3:PutObject", dstKey, "")
	if err != nil {
		return
	}
	conds, condErr := parseWriteConditions(r)
	if condErr != nil {
		writeS3Error(w, r, condErr.status, condErr.code, condErr.message, "/"+dstBucketName+"/"+dstKey)
		return
	}
	srcSSEC, srcSSECErr := parseSSECustomerHeaders(r.Header, copySourceSSECHeaderPrefix)
	if srcSSECErr != nil {
		writeS3Error(w, r, srcSSECErr.status, srcSSECErr.code, srcSSECErr.message, "/"+dstBucketName+"/"+dstKey)
		return
	}
	dstSSEC, dstSSECErr := parseSSECustomerHeaders(r.Header, ssecHeaderPrefix)
	if dstSSECErr != nil {
		writeS3Error(w, r, dstSSECErr.status, dstSSECErr.code, dstSSECErr.message, "/"+dstBucketName+"/"+dstKey)
		return
	}
	reqSSE := strings.TrimSpace(r.Header.Get("X-Amz-Server-Side-Encryption"))
	if dstSSEC != nil && reqSSE != "" {
		writeS3Error(w, r, http.StatusBadRequest, "InvalidArgument", "Server Side Encryption with Customer provided key cannot be combined with Server Side Encryption.", "/"+dstBucketName+"/"+dstKey)
		return
	}

	rawSource := strings.TrimSpace(r.Header.Get("X-Amz-Copy-Source"))
	srcBucketName, srcKey, srcVersionID, err := parseCopySource(rawSource)
	if err != nil {
		writeS3Error(w, r, http.StatusBadRequest, "InvalidArgument", "Invalid x-amz-copy-source header.", "/"+dstBucketName+"/"+dstKey)
		return
	}

	srcAction := "s3:GetObject"
	if srcVersionID != "" {
		srcAction = "s3:GetObjectVersion"
	}
	srcBucket, err := s.loadBucketForActionKey(w, r, user, ak, srcBucketName, srcAction, srcKey, "")
	if err != nil {
		return
	}

	var srcObj *model.ObjectVersion
	if srcVersionID != "" {
		srcObj, err = s.svc.Objects.GetObjectByVersion(r.Context(), srcBucket.ID, srcKey, srcVersionID)
	} else {
		srcObj, err = s.svc.Objects.GetLatestObject(r.Context(), srcBucket.ID, srcKey)
	}
	if err != nil || srcObj.IsDeleteMarker {
		writeS3Error(w, r, http.StatusNotFound, "NoSuchKey", "The specified source key does not exist.", rawSource)
		return
	}

	if csIfMatch := strings.TrimSpace(r.Header.Get("X-Amz-Copy-Source-If-Match")); csIfMatch != "" && csIfMatch != "*" {
		if !etagMatches(csIfMatch, model.QuotedETag(srcObj.ETag)) {
			writeS3Error(w, r, http.StatusPreconditionFailed, "PreconditionFailed", "At least one of the pre-conditions you specified did not hold.", rawSource)
			return
		}
	}
	if csIfNoneMatch := strings.TrimSpace(r.Header.Get("X-Amz-Copy-Source-If-None-Match")); csIfNoneMatch != "" {
		if csIfNoneMatch == "*" || etagMatches(csIfNoneMatch, model.QuotedETag(srcObj.ETag)) {
			writeS3Error(w, r, http.StatusPreconditionFailed, "PreconditionFailed", "At least one of the pre-conditions you specified did not hold.", rawSource)
			return
		}
	}

	if s.svc.Billing != nil && srcObj.Size > 0 {
		if err := s.svc.Billing.CheckAccess(r.Context(), dstBucket.BillingOrgID(), "write", srcObj.Size); err != nil {
			if errors.Is(err, service.ErrPaymentRequired) {
				writeS3Error(w, r, http.StatusPaymentRequired, "PaymentRequired", "Account suspended due to overdue invoice.", "/"+dstBucketName+"/"+dstKey)
				return
			}
			if errors.Is(err, service.ErrPlanLimitExceeded) {
				writeS3Error(w, r, http.StatusPaymentRequired, "QuotaExceeded", "Plan usage limit exceeded.", "/"+dstBucketName+"/"+dstKey)
				return
			}
		}
	}

	contentType := srcObj.ContentType
	userMeta := srcObj.UserMetadata
	if strings.EqualFold(r.Header.Get("X-Amz-Metadata-Directive"), "REPLACE") {
		if ct := r.Header.Get("Content-Type"); ct != "" {
			contentType = ct
		}
		userMeta = extractUserMetadata(r.Header)
	}

	tags := srcObj.Tags
	if strings.EqualFold(r.Header.Get("X-Amz-Tagging-Directive"), "REPLACE") {
		parsedTags, err := service.ParseTagHeader(r.Header.Get("X-Amz-Tagging"))
		if err != nil {
			writeS3Error(w, r, http.StatusBadRequest, "InvalidTag", err.Error(), "/"+dstBucketName+"/"+dstKey)
			return
		}
		tags = parsedTags
	}

	copied, err := s.svc.CopyObjectAdvanced(r.Context(), srcObj, srcSSEC, dstBucket, dstKey, contentType, userMeta, tags, reqSSE, dstSSEC, conds)
	if err != nil {
		if writeSSECServiceError(w, r, err, rawSource) {
			return
		}
		switch {
		case errors.Is(err, service.ErrPreconditionFailed):
			writeS3Error(w, r, http.StatusPreconditionFailed, "PreconditionFailed", "At least one of the pre-conditions you specified did not hold.", "/"+dstBucketName+"/"+dstKey)
		case errors.Is(err, service.ErrConditionNotFound):
			writeS3Error(w, r, http.StatusNotFound, "NoSuchKey", "The specified key does not exist.", "/"+dstBucketName+"/"+dstKey)
		case errors.Is(err, service.ErrDeleteMarker):
			writeS3Error(w, r, http.StatusNotFound, "NoSuchKey", "The specified source key does not exist.", rawSource)
		case errors.Is(err, service.ErrQuotaExceeded):
			writeS3Error(w, r, http.StatusBadRequest, "QuotaExceeded", "Storage quota exceeded for bucket or account.", "/"+dstBucketName+"/"+dstKey)
		case errors.Is(err, service.ErrObjectLocked):
			writeS3Error(w, r, http.StatusForbidden, "AccessDenied", "Object is locked.", "/"+dstBucketName+"/"+dstKey)
		default:
			writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+dstBucketName+"/"+dstKey)
		}
		return
	}

	writeSSEHeaders(w, copied.SSEAlgorithm, copied.SSECustomerKeyMD5)
	if srcBucket.VersioningStatus != model.VersioningUnversioned || srcObj.VersionID != model.NullVersionID {
		w.Header().Set("x-amz-copy-source-version-id", srcObj.VersionID)
	}
	if dstBucket.VersioningStatus != model.VersioningUnversioned {
		w.Header().Set("x-amz-version-id", copied.VersionID)
	}
	writeXML(w, http.StatusOK, copyObjectResultXML{
		XMLNS:        s3XMLNS,
		ETag:         model.QuotedETag(copied.ETag),
		LastModified: copied.CreatedAt.UTC().Format(iso8601Time),
	})
}

func parseCopySource(raw string) (bucket, key, versionID string, err error) {
	pathPart, queryPart, hasQuery := strings.Cut(raw, "?")
	pathPart = strings.TrimPrefix(pathPart, "/")
	idx := strings.IndexByte(pathPart, '/')
	if idx <= 0 || idx == len(pathPart)-1 {
		return "", "", "", errors.New("invalid copy source")
	}
	bucket, err = url.PathUnescape(pathPart[:idx])
	if err != nil {
		return "", "", "", err
	}
	key, err = url.PathUnescape(pathPart[idx+1:])
	if err != nil {
		return "", "", "", err
	}
	if hasQuery {
		if qv, qErr := url.ParseQuery(queryPart); qErr == nil {
			versionID = qv.Get("versionId")
		}
	}
	return bucket, key, versionID, nil
}

func parseByteRange(header string, size int64) (start, end int64, ok bool) {
	if size <= 0 {
		return 0, 0, false
	}
	if !strings.HasPrefix(header, "bytes=") {
		return 0, 0, false
	}
	spec := strings.TrimPrefix(header, "bytes=")
	if strings.Contains(spec, ",") {
		return 0, 0, false
	}
	startStr, endStr, found := strings.Cut(spec, "-")
	if !found {
		return 0, 0, false
	}
	startStr = strings.TrimSpace(startStr)
	endStr = strings.TrimSpace(endStr)

	if startStr == "" && endStr == "" {
		return 0, 0, false
	}
	if startStr == "" {
		suffix, err := strconv.ParseInt(endStr, 10, 64)
		if err != nil || suffix <= 0 {
			return 0, 0, false
		}
		if suffix >= size {
			return 0, size - 1, true
		}
		return size - suffix, size - 1, true
	}
	sVal, err := strconv.ParseInt(startStr, 10, 64)
	if err != nil || sVal < 0 || sVal >= size {
		return 0, 0, false
	}
	if endStr == "" {
		return sVal, size - 1, true
	}
	eVal, err := strconv.ParseInt(endStr, 10, 64)
	if err != nil || eVal < sVal {
		return 0, 0, false
	}
	if eVal >= size {
		eVal = size - 1
	}
	return sVal, eVal, true
}

func etagMatches(header, target string) bool {
	targetClean := strings.Trim(strings.TrimPrefix(target, "W/"), `"`)
	for _, candidate := range strings.Split(header, ",") {
		c := strings.Trim(strings.TrimPrefix(strings.TrimSpace(candidate), "W/"), `"`)
		if c == targetClean {
			return true
		}
	}
	return false
}
