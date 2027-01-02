package s3api

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/repo"
	"github.com/davidkukert/kloud/internal/s3auth"
	"github.com/davidkukert/kloud/internal/service"
	"github.com/davidkukert/kloud/internal/storage"
)

func (s *Server) handleCreateMultipartUpload(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName, key string) {
	bucket, err := s.loadBucketForActionKey(w, r, user, ak, bucketName, "s3:PutObject", key, "")
	if err != nil {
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
	tags, err := service.ParseTagHeader(r.Header.Get("X-Amz-Tagging"))
	if err != nil {
		writeS3Error(w, r, http.StatusBadRequest, "InvalidTag", err.Error(), "/"+bucketName+"/"+key)
		return
	}
	initiatorID := bucket.OwnerID
	if user != nil {
		initiatorID = user.ID
	}
	upload, err := s.svc.InitMultipartAdvanced(r.Context(), bucket, key, initiatorID, contentType, extractUserMetadata(r.Header), tags, reqSSE, ssec)
	if err != nil {
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName+"/"+key)
		return
	}
	writeSSEHeaders(w, upload.SSEAlgorithm, upload.SSECustomerKeyMD5)
	writeXML(w, http.StatusOK, initiateMultipartUploadResultXML{
		XMLNS:    s3XMLNS,
		Bucket:   bucket.Name,
		Key:      key,
		UploadId: upload.UploadID,
	})
}

func (s *Server) handleUploadPart(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, authRes *s3auth.AuthResult, bucketName, key string) {
	bucket, err := s.loadBucketForActionKey(w, r, user, ak, bucketName, "s3:PutObject", key, "")
	if err != nil {
		return
	}
	ssec, ssecErr := parseSSECustomerHeaders(r.Header, ssecHeaderPrefix)
	if ssecErr != nil {
		writeS3Error(w, r, ssecErr.status, ssecErr.code, ssecErr.message, "/"+bucketName+"/"+key)
		return
	}
	q := r.URL.Query()
	uploadID := q.Get("uploadId")
	partNum, err := strconv.Atoi(q.Get("partNumber"))
	if err != nil || partNum < 1 || partNum > 10000 {
		writeS3Error(w, r, http.StatusBadRequest, "InvalidArgument", "Part number must be an integer between 1 and 10000.", "/"+bucketName+"/"+key)
		return
	}

	body := makeChunkReader(r, authRes)
	expectedSHA := strings.TrimSpace(r.Header.Get("X-Amz-Content-Sha256"))
	if authRes != nil && authRes.PayloadHash != "" {
		expectedSHA = authRes.PayloadHash
	}
	part, err := s.svc.UploadPartAdvanced(r.Context(), bucket, key, uploadID, partNum, body, r.Header.Get("Content-MD5"), expectedSHA, ssec)
	if err != nil {
		if writeSSECServiceError(w, r, err, "/"+bucketName+"/"+key) {
			return
		}
		switch {
		case errors.Is(err, s3auth.ErrChunkSignatureMismatch):
			writeS3Error(w, r, http.StatusForbidden, "SignatureDoesNotMatch", "The chunk signature we calculated does not match.", "/"+bucketName+"/"+key)
		case errors.Is(err, service.ErrBadDigest):
			writeS3Error(w, r, http.StatusBadRequest, "BadDigest", "The Content-MD5 you specified did not match what we received.", "/"+bucketName+"/"+key)
		case errors.Is(err, service.ErrSHA256Mismatch):
			writeS3Error(w, r, http.StatusBadRequest, "XAmzContentSHA256Mismatch", "The provided 'x-amz-content-sha256' header does not match what was computed.", "/"+bucketName+"/"+key)
		case errors.Is(err, storage.ErrMaxUploadSizeExceeded):
			writeS3Error(w, r, http.StatusBadRequest, "EntityTooLarge", "Your proposed upload exceeds the maximum allowed object size.", "/"+bucketName+"/"+key)
		case errors.Is(err, service.ErrPaymentRequired):
			writeS3Error(w, r, http.StatusPaymentRequired, "PaymentRequired", "Account suspended due to overdue invoice.", "/"+bucketName+"/"+key)
		case errors.Is(err, service.ErrPlanLimitExceeded):
			writeS3Error(w, r, http.StatusPaymentRequired, "QuotaExceeded", "Plan usage limit exceeded.", "/"+bucketName+"/"+key)
		case errors.Is(err, repo.ErrNotFound):
			writeS3Error(w, r, http.StatusNotFound, "NoSuchUpload", "The specified multipart upload does not exist.", "/"+bucketName+"/"+key)
		case errors.Is(err, service.ErrQuotaExceeded):
			writeS3Error(w, r, http.StatusBadRequest, "QuotaExceeded", "Storage quota exceeded.", "/"+bucketName+"/"+key)
		default:
			writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName+"/"+key)
		}
		return
	}

	if sw, ok := w.(*statusResponseWriter); ok {
		sw.ingressBytes = part.Size
	}
	w.Header().Set("ETag", model.QuotedETag(part.ETag))
	if ssec != nil {
		writeSSEHeaders(w, model.SSEC, ssec.KeyMD5)
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleUploadPartCopy(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, dstBucketName, dstKey string) {
	dstBucket, err := s.loadBucketForActionKey(w, r, user, ak, dstBucketName, "s3:PutObject", dstKey, "")
	if err != nil {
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
	q := r.URL.Query()
	uploadID := q.Get("uploadId")
	partNum, err := strconv.Atoi(q.Get("partNumber"))
	if err != nil || partNum < 1 || partNum > 10000 {
		writeS3Error(w, r, http.StatusBadRequest, "InvalidArgument", "Part number must be an integer between 1 and 10000.", "/"+dstBucketName+"/"+dstKey)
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

	rc, err := s.svc.OpenObjectWithCustomerKey(srcObj, srcSSEC)
	if err != nil {
		if writeSSECServiceError(w, r, err, rawSource) {
			return
		}
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", "Failed to open source object.", rawSource)
		return
	}
	defer rc.Close()

	var reader io.Reader = rc
	copySize := srcObj.Size
	if rangeHeader := strings.TrimSpace(r.Header.Get("X-Amz-Copy-Source-Range")); rangeHeader != "" {
		start, end, ok := parseByteRange(rangeHeader, srcObj.Size)
		if !ok {
			writeS3Error(w, r, http.StatusBadRequest, "InvalidArgument", "The x-amz-copy-source-range header is invalid.", "/"+dstBucketName+"/"+dstKey)
			return
		}
		if _, err := rc.Seek(start, io.SeekStart); err != nil {
			writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+dstBucketName+"/"+dstKey)
			return
		}
		copySize = end - start + 1
		reader = io.LimitReader(rc, copySize)
	}

	if s.svc.Billing != nil && copySize > 0 {
		if err := s.svc.Billing.CheckAccess(r.Context(), dstBucket.BillingOrgID(), "write", copySize); err != nil {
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

	part, err := s.svc.UploadPartAdvanced(r.Context(), dstBucket, dstKey, uploadID, partNum, reader, "", "", dstSSEC)
	if err != nil {
		if writeSSECServiceError(w, r, err, "/"+dstBucketName+"/"+dstKey) {
			return
		}
		switch {
		case errors.Is(err, repo.ErrNotFound):
			writeS3Error(w, r, http.StatusNotFound, "NoSuchUpload", "The specified multipart upload does not exist.", "/"+dstBucketName+"/"+dstKey)
		case errors.Is(err, service.ErrQuotaExceeded):
			writeS3Error(w, r, http.StatusBadRequest, "QuotaExceeded", "Storage quota exceeded.", "/"+dstBucketName+"/"+dstKey)
		case errors.Is(err, storage.ErrMaxUploadSizeExceeded):
			writeS3Error(w, r, http.StatusBadRequest, "EntityTooLarge", "Your proposed upload exceeds the maximum allowed object size.", "/"+dstBucketName+"/"+dstKey)
		case errors.Is(err, service.ErrPaymentRequired):
			writeS3Error(w, r, http.StatusPaymentRequired, "PaymentRequired", "Account suspended due to overdue invoice.", "/"+dstBucketName+"/"+dstKey)
		case errors.Is(err, service.ErrPlanLimitExceeded):
			writeS3Error(w, r, http.StatusPaymentRequired, "QuotaExceeded", "Plan usage limit exceeded.", "/"+dstBucketName+"/"+dstKey)
		default:
			writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+dstBucketName+"/"+dstKey)
		}
		return
	}

	if dstSSEC != nil {
		writeSSEHeaders(w, model.SSEC, dstSSEC.KeyMD5)
	}
	if srcBucket.VersioningStatus != model.VersioningUnversioned || srcObj.VersionID != model.NullVersionID {
		w.Header().Set("x-amz-copy-source-version-id", srcObj.VersionID)
	}
	writeXML(w, http.StatusOK, copyPartResultXML{
		XMLNS:        s3XMLNS,
		ETag:         model.QuotedETag(part.ETag),
		LastModified: part.CreatedAt.UTC().Format(iso8601Time),
	})
}

func (s *Server) handleCompleteMultipartUpload(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName, key string) {
	bucket, err := s.loadBucketForActionKey(w, r, user, ak, bucketName, "s3:PutObject", key, "")
	if err != nil {
		return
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
	uploadID := r.URL.Query().Get("uploadId")
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4*1024*1024))
	if err != nil {
		writeS3Error(w, r, http.StatusBadRequest, "MalformedXML", "Unable to read request body.", "/"+bucketName+"/"+key)
		return
	}
	var req completeMultipartUploadRequestXML
	if err := xml.Unmarshal(raw, &req); err != nil {
		writeS3Error(w, r, http.StatusBadRequest, "MalformedXML", "The XML you provided was not well-formed.", "/"+bucketName+"/"+key)
		return
	}

	refs := make([]service.CompletedPartRef, 0, len(req.Parts))
	for _, p := range req.Parts {
		refs = append(refs, service.CompletedPartRef{PartNumber: p.PartNumber, ETag: p.ETag})
	}

	ver, err := s.svc.CompleteMultipartAdvanced(r.Context(), bucket, key, uploadID, refs, ssec, conds)
	if err != nil {
		if writeSSECServiceError(w, r, err, "/"+bucketName+"/"+key) {
			return
		}
		switch {
		case errors.Is(err, service.ErrPreconditionFailed):
			writeS3Error(w, r, http.StatusPreconditionFailed, "PreconditionFailed", "At least one of the pre-conditions you specified did not hold.", "/"+bucketName+"/"+key)
		case errors.Is(err, service.ErrConditionNotFound):
			writeS3Error(w, r, http.StatusNotFound, "NoSuchKey", "The specified key does not exist.", "/"+bucketName+"/"+key)
		case errors.Is(err, repo.ErrNotFound):
			writeS3Error(w, r, http.StatusNotFound, "NoSuchUpload", "The specified multipart upload does not exist.", "/"+bucketName+"/"+key)
		case errors.Is(err, service.ErrInvalidPartOrder):
			writeS3Error(w, r, http.StatusBadRequest, "InvalidPartOrder", "The list of parts was not in ascending order.", "/"+bucketName+"/"+key)
		case errors.Is(err, service.ErrPartNotFound), errors.Is(err, service.ErrInvalidPartETag):
			writeS3Error(w, r, http.StatusBadRequest, "InvalidPart", "One or more of the specified parts could not be found or did not match ETag.", "/"+bucketName+"/"+key)
		case errors.Is(err, service.ErrQuotaExceeded):
			writeS3Error(w, r, http.StatusBadRequest, "QuotaExceeded", "Storage quota exceeded for bucket or account.", "/"+bucketName+"/"+key)
		case errors.Is(err, service.ErrObjectLocked), errors.Is(err, repo.ErrObjectLocked):
			writeS3Error(w, r, http.StatusForbidden, "AccessDenied", "Object is protected by Object Lock retention or legal hold.", "/"+bucketName+"/"+key)
		default:
			writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName+"/"+key)
		}
		return
	}

	writeSSEHeaders(w, ver.SSEAlgorithm, ver.SSECustomerKeyMD5)
	if bucket.VersioningStatus != model.VersioningUnversioned {
		w.Header().Set("x-amz-version-id", ver.VersionID)
	}
	location := fmt.Sprintf("%s/%s/%s", s.svc.Cfg.S3PublicURL, bucket.Name, s3auth.AWSEncodeURI(key))
	writeXML(w, http.StatusOK, completeMultipartUploadResultXML{
		XMLNS:    s3XMLNS,
		Location: location,
		Bucket:   bucket.Name,
		Key:      key,
		ETag:     model.QuotedETag(ver.ETag),
	})
}

func (s *Server) handleAbortMultipartUpload(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName, key string) {
	bucket, err := s.loadBucketForActionKey(w, r, user, ak, bucketName, "s3:AbortMultipartUpload", key, "")
	if err != nil {
		return
	}
	uploadID := r.URL.Query().Get("uploadId")
	if err := s.svc.AbortMultipart(r.Context(), bucket, key, uploadID); err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			writeS3Error(w, r, http.StatusNotFound, "NoSuchUpload", "The specified multipart upload does not exist.", "/"+bucketName+"/"+key)
			return
		}
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName+"/"+key)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListParts(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName, key string) {
	bucket, err := s.loadBucketForActionKey(w, r, user, ak, bucketName, "s3:ListMultipartUploadParts", key, "")
	if err != nil {
		return
	}
	uploadID := r.URL.Query().Get("uploadId")
	if _, err := s.svc.Multipart.GetMultipartUpload(r.Context(), bucket.ID, key, uploadID); err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			writeS3Error(w, r, http.StatusNotFound, "NoSuchUpload", "The specified multipart upload does not exist.", "/"+bucketName+"/"+key)
			return
		}
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName+"/"+key)
		return
	}
	parts, err := s.svc.Multipart.ListMultipartParts(r.Context(), uploadID)
	if err != nil {
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName+"/"+key)
		return
	}
	resp := listPartsResultXML{
		XMLNS:        s3XMLNS,
		Bucket:       bucket.Name,
		Key:          key,
		UploadId:     uploadID,
		StorageClass: "STANDARD",
		MaxParts:     1000,
		IsTruncated:  false,
		Parts:        make([]partEntryXML, 0, len(parts)),
	}
	for _, p := range parts {
		resp.Parts = append(resp.Parts, partEntryXML{
			PartNumber:   p.PartNumber,
			LastModified: p.CreatedAt.UTC().Format(iso8601Time),
			ETag:         model.QuotedETag(p.ETag),
			Size:         p.Size,
		})
	}
	writeXML(w, http.StatusOK, resp)
}

func (s *Server) handleListMultipartUploads(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName string) {
	bucket, err := s.loadBucketForActionKey(w, r, user, ak, bucketName, "s3:ListBucketMultipartUploads", "", r.URL.Query().Get("prefix"))
	if err != nil {
		return
	}
	q := r.URL.Query()
	prefix := q.Get("prefix")
	maxUploads := parseMaxKeys(q.Get("max-uploads"), 1000)

	uploads, truncated, err := s.svc.Multipart.ListMultipartUploads(r.Context(), bucket.ID, prefix, maxUploads)
	if err != nil {
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName)
		return
	}
	resp := listMultipartUploadsResultXML{
		XMLNS:       s3XMLNS,
		Bucket:      bucket.Name,
		Prefix:      prefix,
		MaxUploads:  maxUploads,
		IsTruncated: truncated,
		Uploads:     make([]uploadEntryXML, 0, len(uploads)),
	}
	for _, u := range uploads {
		resp.Uploads = append(resp.Uploads, uploadEntryXML{
			Key:          u.Key,
			UploadId:     u.UploadID,
			StorageClass: "STANDARD",
			Initiated:    u.CreatedAt.UTC().Format(iso8601Time),
		})
	}
	writeXML(w, http.StatusOK, resp)
}
