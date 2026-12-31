package s3api

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"

	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/repo"
	"github.com/davidkukert/kloud/internal/s3auth"
	"github.com/davidkukert/kloud/internal/service"
)

func (s *Server) handleCreateMultipartUpload(w http.ResponseWriter, r *http.Request, user *model.User, bucketName, key string) {
	bucket, err := s.loadBucketForAction(w, r, user, bucketName, "s3:PutObject", key, "")
	if err != nil {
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
	upload, err := s.svc.InitMultipartWithOptions(r.Context(), bucket, key, user.ID, contentType, extractUserMetadata(r.Header), tags, r.Header.Get("X-Amz-Server-Side-Encryption"))
	if err != nil {
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName+"/"+key)
		return
	}
	if upload.SSEAlgorithm != "" {
		w.Header().Set("x-amz-server-side-encryption", upload.SSEAlgorithm)
	}
	writeXML(w, http.StatusOK, initiateMultipartUploadResultXML{
		XMLNS:    s3XMLNS,
		Bucket:   bucket.Name,
		Key:      key,
		UploadId: upload.UploadID,
	})
}

func (s *Server) handleUploadPart(w http.ResponseWriter, r *http.Request, user *model.User, authRes *s3auth.AuthResult, bucketName, key string) {
	bucket, err := s.loadBucketForAction(w, r, user, bucketName, "s3:PutObject", key, "")
	if err != nil {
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
	part, err := s.svc.UploadPart(r.Context(), bucket, key, uploadID, partNum, body)
	if err != nil {
		switch {
		case errors.Is(err, s3auth.ErrChunkSignatureMismatch):
			writeS3Error(w, r, http.StatusForbidden, "SignatureDoesNotMatch", "The chunk signature we calculated does not match.", "/"+bucketName+"/"+key)
		case errors.Is(err, repo.ErrNotFound):
			writeS3Error(w, r, http.StatusNotFound, "NoSuchUpload", "The specified multipart upload does not exist.", "/"+bucketName+"/"+key)
		default:
			writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName+"/"+key)
		}
		return
	}

	w.Header().Set("ETag", model.QuotedETag(part.ETag))
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleCompleteMultipartUpload(w http.ResponseWriter, r *http.Request, user *model.User, bucketName, key string) {
	bucket, err := s.loadBucketForAction(w, r, user, bucketName, "s3:PutObject", key, "")
	if err != nil {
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

	ver, err := s.svc.CompleteMultipart(r.Context(), bucket, key, uploadID, refs)
	if err != nil {
		switch {
		case errors.Is(err, repo.ErrNotFound):
			writeS3Error(w, r, http.StatusNotFound, "NoSuchUpload", "The specified multipart upload does not exist.", "/"+bucketName+"/"+key)
		case errors.Is(err, service.ErrInvalidPartOrder):
			writeS3Error(w, r, http.StatusBadRequest, "InvalidPartOrder", "The list of parts was not in ascending order.", "/"+bucketName+"/"+key)
		case errors.Is(err, service.ErrPartNotFound), errors.Is(err, service.ErrInvalidPartETag):
			writeS3Error(w, r, http.StatusBadRequest, "InvalidPart", "One or more of the specified parts could not be found or did not match ETag.", "/"+bucketName+"/"+key)
		case errors.Is(err, service.ErrQuotaExceeded):
			writeS3Error(w, r, http.StatusBadRequest, "QuotaExceeded", "Storage quota exceeded for bucket or account.", "/"+bucketName+"/"+key)
		default:
			writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName+"/"+key)
		}
		return
	}

	if ver.SSEAlgorithm != "" {
		w.Header().Set("x-amz-server-side-encryption", ver.SSEAlgorithm)
	}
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

func (s *Server) handleAbortMultipartUpload(w http.ResponseWriter, r *http.Request, user *model.User, bucketName, key string) {
	bucket, err := s.loadBucketForAction(w, r, user, bucketName, "s3:AbortMultipartUpload", key, "")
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

func (s *Server) handleListParts(w http.ResponseWriter, r *http.Request, user *model.User, bucketName, key string) {
	bucket, err := s.loadBucketForAction(w, r, user, bucketName, "s3:ListMultipartUploadParts", key, "")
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

func (s *Server) handleListMultipartUploads(w http.ResponseWriter, r *http.Request, user *model.User, bucketName string) {
	bucket, err := s.loadBucketForAction(w, r, user, bucketName, "s3:ListBucketMultipartUploads", "", r.URL.Query().Get("prefix"))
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
