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

	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/repo"
	"github.com/davidkukert/kloud/internal/s3auth"
	"github.com/davidkukert/kloud/internal/service"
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

func (s *Server) handlePutObject(w http.ResponseWriter, r *http.Request, user *model.User, bucketName, key string) {
	bucket, err := s.loadBucketForWrite(w, r, user, bucketName)
	if err != nil {
		return
	}

	var body io.Reader = r.Body
	if s3auth.IsAWSChunked(r) {
		body = s3auth.NewAWSChunkedReader(r.Body)
	}

	wr, err := s.svc.Store.PutWithLimit(body, s.svc.Cfg.MaxUploadSize)
	if err != nil {
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName+"/"+key)
		return
	}

	// Validate Content-MD5 if supplied by client.
	if md5Header := strings.TrimSpace(r.Header.Get("Content-MD5")); md5Header != "" {
		expectedRaw, decErr := base64.StdEncoding.DecodeString(md5Header)
		if decErr != nil || hex.EncodeToString(expectedRaw) != wr.ETag {
			_ = s.svc.Store.Delete(wr.StorageKey)
			writeS3Error(w, r, http.StatusBadRequest, "BadDigest", "The Content-MD5 you specified did not match what we received.", "/"+bucketName+"/"+key)
			return
		}
	}

	// Validate literal X-Amz-Content-Sha256 payload digest when provided.
	if shaHeader := strings.TrimSpace(r.Header.Get("X-Amz-Content-Sha256")); shaHeader != "" &&
		shaHeader != s3auth.UnsignedPayload && !strings.HasPrefix(shaHeader, "STREAMING-") {
		if !strings.EqualFold(shaHeader, wr.SHA256Hex) {
			_ = s.svc.Store.Delete(wr.StorageKey)
			writeS3Error(w, r, http.StatusBadRequest, "XAmzContentSHA256Mismatch", "The provided 'x-amz-content-sha256' header does not match what was computed.", "/"+bucketName+"/"+key)
			return
		}
	}

	contentType := r.Header.Get("Content-Type")
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	userMeta := extractUserMetadata(r.Header)

	res, err := s.svc.Objects.PutObjectVersion(r.Context(), repo.PutObjectParams{
		BucketID:         bucket.ID,
		Key:              key,
		VersioningStatus: bucket.VersioningStatus,
		Size:             wr.Size,
		ETag:             wr.ETag,
		ContentType:      contentType,
		StorageKey:       wr.StorageKey,
		UserMetadata:     userMeta,
		ChecksumSHA256:   wr.SHA256Hex,
	})
	if err != nil {
		_ = s.svc.Store.Delete(wr.StorageKey)
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName+"/"+key)
		return
	}
	if res.ObsoleteStorageKey != "" && res.ObsoleteStorageKey != wr.StorageKey {
		_ = s.svc.Store.Delete(res.ObsoleteStorageKey)
	}

	w.Header().Set("ETag", model.QuotedETag(res.Version.ETag))
	if bucket.VersioningStatus != model.VersioningUnversioned {
		w.Header().Set("x-amz-version-id", res.Version.VersionID)
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleGetObject(w http.ResponseWriter, r *http.Request, user *model.User, bucketName, key string, headOnly bool) {
	bucket, err := s.loadBucketForRead(w, r, user, bucketName)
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

	quotedETag := model.QuotedETag(obj.ETag)
	lastMod := obj.CreatedAt.UTC().Truncate(1e9)

	// Conditional headers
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
	contentType := obj.ContentType
	if override := q.Get("response-content-type"); override != "" {
		contentType = override
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("ETag", quotedETag)
	w.Header().Set("Accept-Ranges", "bytes")
	w.Header().Set("Last-Modified", lastMod.Format(http.TimeFormat))
	if bucket.VersioningStatus != model.VersioningUnversioned || obj.VersionID != model.NullVersionID {
		w.Header().Set("x-amz-version-id", obj.VersionID)
	}
	if disp := q.Get("response-content-disposition"); disp != "" {
		w.Header().Set("Content-Disposition", disp)
	}
	if cc := q.Get("response-cache-control"); cc != "" {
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

	f, err := s.svc.Store.Open(obj.StorageKey)
	if err != nil {
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", "Failed to open stored object.", "/"+bucketName+"/"+key)
		return
	}
	defer f.Close()

	if isPartial {
		length := end - start + 1
		if _, err := f.Seek(start, io.SeekStart); err != nil {
			writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName+"/"+key)
			return
		}
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, obj.Size))
		w.Header().Set("Content-Length", strconv.FormatInt(length, 10))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = io.CopyN(w, f, length)
		return
	}

	w.Header().Set("Content-Length", strconv.FormatInt(obj.Size, 10))
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, f)
}

func (s *Server) handleDeleteObject(w http.ResponseWriter, r *http.Request, user *model.User, bucketName, key string) {
	bucket, err := s.loadBucketForWrite(w, r, user, bucketName)
	if err != nil {
		return
	}
	versionID := r.URL.Query().Get("versionId")
	res, err := s.svc.DeleteObject(r.Context(), bucket, key, versionID)
	if err != nil {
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

func (s *Server) handleCopyObject(w http.ResponseWriter, r *http.Request, user *model.User, dstBucketName, dstKey string) {
	dstBucket, err := s.loadBucketForWrite(w, r, user, dstBucketName)
	if err != nil {
		return
	}
	rawSource := strings.TrimSpace(r.Header.Get("X-Amz-Copy-Source"))
	srcBucketName, srcKey, srcVersionID, err := parseCopySource(rawSource)
	if err != nil {
		writeS3Error(w, r, http.StatusBadRequest, "InvalidArgument", "Invalid x-amz-copy-source header.", "/"+dstBucketName+"/"+dstKey)
		return
	}

	srcBucket, err := s.loadBucketForRead(w, r, user, srcBucketName)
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

	contentType := srcObj.ContentType
	userMeta := srcObj.UserMetadata
	if strings.EqualFold(r.Header.Get("X-Amz-Metadata-Directive"), "REPLACE") {
		if ct := r.Header.Get("Content-Type"); ct != "" {
			contentType = ct
		}
		userMeta = extractUserMetadata(r.Header)
	}

	copied, err := s.svc.CopyObject(r.Context(), srcObj, dstBucket, dstKey, contentType, userMeta)
	if err != nil {
		if errors.Is(err, service.ErrDeleteMarker) {
			writeS3Error(w, r, http.StatusNotFound, "NoSuchKey", "The specified source key does not exist.", rawSource)
			return
		}
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+dstBucketName+"/"+dstKey)
		return
	}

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
