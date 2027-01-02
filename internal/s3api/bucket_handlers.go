package s3api

import (
	"encoding/xml"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/repo"
	"github.com/davidkukert/kloud/internal/s3auth"
	"github.com/davidkukert/kloud/internal/service"
	"github.com/google/uuid"
)

const iso8601Time = "2006-01-02T15:04:05.000Z"

func (s *Server) handleListBuckets(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey) {
	if user == nil {
		writeS3Error(w, r, http.StatusForbidden, "AccessDenied", "Access Denied", "/")
		return
	}
	var (
		buckets []model.Bucket
		err     error
	)
	if ak != nil && ak.OrgID != nil && *ak.OrgID != uuid.Nil {
		if user.Role != model.RoleAdmin && s.svc.Orgs != nil {
			role, rerr := s.svc.Orgs.GetMemberRole(r.Context(), *ak.OrgID, user.ID)
			if rerr != nil || !model.OrgRoleCanReadBuckets(role) {
				writeS3Error(w, r, http.StatusForbidden, "AccessDenied", "Access Denied", "/")
				return
			}
		}
		buckets, err = s.svc.Buckets.ListBucketsByOrg(r.Context(), *ak.OrgID)
	} else if user.Role == model.RoleAdmin {
		buckets, err = s.svc.Buckets.ListBuckets(r.Context(), nil)
	} else {
		buckets, err = s.svc.Buckets.ListBucketsForUser(r.Context(), user.ID)
	}
	if err != nil {
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/")
		return
	}
	resp := listAllMyBucketsResultXML{
		XMLNS:   s3XMLNS,
		Owner:   ownerXML{ID: user.ID.String(), DisplayName: user.Username},
		Buckets: make([]bucketEntryXML, 0, len(buckets)),
	}
	for _, b := range buckets {
		if ak != nil && len(ak.AllowedBuckets) > 0 && !bucketInAllowlist(b.Name, ak.AllowedBuckets) {
			continue
		}
		resp.Buckets = append(resp.Buckets, bucketEntryXML{
			Name:         b.Name,
			CreationDate: b.CreatedAt.UTC().Format(iso8601Time),
		})
	}
	writeXML(w, http.StatusOK, resp)
}

func bucketInAllowlist(name string, allow []string) bool {
	for _, a := range allow {
		if a == "*" || a == name {
			return true
		}
	}
	return false
}

func (s *Server) handleCreateBucket(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName string) {
	if user == nil {
		writeS3Error(w, r, http.StatusForbidden, "AccessDenied", "Access Denied", "/"+bucketName)
		return
	}
	if ak != nil && !service.CheckAccessKeyScope(ak, "s3:CreateBucket", bucketName, "", "") {
		writeS3Error(w, r, http.StatusForbidden, "AccessDenied", "Access Denied", "/"+bucketName)
		return
	}
	targetOrgID := user.ID
	if ak != nil && ak.OrgID != nil && *ak.OrgID != uuid.Nil {
		targetOrgID = *ak.OrgID
		if user.Role != model.RoleAdmin && s.svc.Orgs != nil {
			role, rerr := s.svc.Orgs.GetMemberRole(r.Context(), targetOrgID, user.ID)
			if rerr != nil || !model.OrgRoleCanCreateBucket(role) {
				writeS3Error(w, r, http.StatusForbidden, "AccessDenied", "Access Denied", "/"+bucketName)
				return
			}
		}
	}
	isPublic := strings.EqualFold(r.Header.Get("X-Amz-Acl"), "public-read")
	objectLock := strings.EqualFold(r.Header.Get("X-Amz-Bucket-Object-Lock-Enabled"), "true")

	// Check optional CreateBucketConfiguration body for region.
	region := s.svc.Cfg.Region
	if r.Body != nil {
		var body struct {
			LocationConstraint string `xml:"LocationConstraint"`
		}
		if raw, err := io.ReadAll(io.LimitReader(r.Body, 4096)); err == nil && len(raw) > 0 {
			if xml.Unmarshal(raw, &body) == nil && strings.TrimSpace(body.LocationConstraint) != "" {
				region = strings.TrimSpace(body.LocationConstraint)
			}
		}
	}

	_, err := s.svc.CreateBucketInOrg(r.Context(), bucketName, user.ID, targetOrgID, region, isPublic, objectLock, "", 0)
	if err != nil {
		switch {
		case errors.Is(err, service.ErrInvalidBucketName):
			writeS3Error(w, r, http.StatusBadRequest, "InvalidBucketName", "The specified bucket is not valid.", "/"+bucketName)
		case errors.Is(err, repo.ErrAlreadyExists):
			existing, getErr := s.svc.Buckets.GetBucketByName(r.Context(), bucketName)
			if getErr == nil && (existing.OwnerID == user.ID || existing.OrgID == targetOrgID) {
				writeS3Error(w, r, http.StatusConflict, "BucketAlreadyOwnedByYou", "Your previous request to create the named bucket succeeded and you already own it.", "/"+bucketName)
				return
			}
			writeS3Error(w, r, http.StatusConflict, "BucketAlreadyExists", "The requested bucket name is not available.", "/"+bucketName)
		default:
			writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName)
		}
		return
	}
	w.Header().Set("Location", "/"+bucketName)
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleHeadBucket(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName string) {
	bucket, err := s.svc.Buckets.GetBucketByName(r.Context(), bucketName)
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			writeS3Error(w, r, http.StatusNotFound, "NoSuchBucket", "The specified bucket does not exist.", "/"+bucketName)
			return
		}
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName)
		return
	}
	if !s.svc.AuthorizeS3ActionWithKey(user, ak, bucket, "s3:HeadBucket", "", s.realIP(r), "") {
		writeS3Error(w, r, http.StatusForbidden, "AccessDenied", "Access Denied", "/"+bucketName)
		return
	}
	w.Header().Set("x-amz-bucket-region", bucket.Region)
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleDeleteBucket(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName string) {
	if user == nil {
		writeS3Error(w, r, http.StatusForbidden, "AccessDenied", "Access Denied", "/"+bucketName)
		return
	}
	bucket, err := s.svc.Buckets.GetBucketByName(r.Context(), bucketName)
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			writeS3Error(w, r, http.StatusNotFound, "NoSuchBucket", "The specified bucket does not exist.", "/"+bucketName)
			return
		}
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName)
		return
	}
	if !s.svc.CanDeleteBucketCtx(r.Context(), user, bucket) ||
		!s.svc.AuthorizeS3ActionWithKey(user, ak, bucket, "s3:DeleteBucket", "", s.realIP(r), "") {
		writeS3Error(w, r, http.StatusForbidden, "AccessDenied", "Access Denied", "/"+bucketName)
		return
	}
	if err := s.svc.Buckets.DeleteBucket(r.Context(), bucket.ID); err != nil {
		if errors.Is(err, repo.ErrBucketNotEmpty) {
			writeS3Error(w, r, http.StatusConflict, "BucketNotEmpty", "The bucket you tried to delete is not empty.", "/"+bucketName)
			return
		}
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName)
		return
	}
	s.svc.InvalidateDomainCache()
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleGetBucketLocation(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName string) {
	bucket, err := s.loadBucketForActionKey(w, r, user, ak, bucketName, "s3:GetBucketLocation", "", "")
	if err != nil {
		return
	}
	region := bucket.Region
	if region == "us-east-1" {
		region = ""
	}
	writeXML(w, http.StatusOK, locationConstraintXML{XMLNS: s3XMLNS, Value: region})
}

func (s *Server) handleGetBucketVersioning(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName string) {
	bucket, err := s.loadBucketForActionKey(w, r, user, ak, bucketName, "s3:GetBucketVersioning", "", "")
	if err != nil {
		return
	}
	resp := versioningConfigurationXML{XMLNS: s3XMLNS}
	if bucket.VersioningStatus == model.VersioningEnabled || bucket.VersioningStatus == model.VersioningSuspended {
		resp.Status = bucket.VersioningStatus
	}
	writeXML(w, http.StatusOK, resp)
}

func (s *Server) handlePutBucketVersioning(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName string) {
	bucket, err := s.loadBucketForActionKey(w, r, user, ak, bucketName, "s3:PutBucketVersioning", "", "")
	if err != nil {
		return
	}
	var cfg versioningConfigurationXML
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4096))
	if err != nil || xml.Unmarshal(raw, &cfg) != nil {
		writeS3Error(w, r, http.StatusBadRequest, "MalformedXML", "The XML you provided was not well-formed.", "/"+bucketName)
		return
	}
	if cfg.Status != model.VersioningEnabled && cfg.Status != model.VersioningSuspended {
		writeS3Error(w, r, http.StatusBadRequest, "MalformedXML", "Versioning status must be Enabled or Suspended.", "/"+bucketName)
		return
	}
	if bucket.ObjectLockEnabled && cfg.Status == model.VersioningSuspended {
		writeS3Error(w, r, http.StatusBadRequest, "InvalidBucketState", "Versioning cannot be suspended on a bucket with Object Lock enabled.", "/"+bucketName)
		return
	}
	if err := s.svc.Buckets.UpdateBucketVersioning(r.Context(), bucket.ID, cfg.Status); err != nil {
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleGetBucketAcl(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName string) {
	bucket, err := s.loadBucketForActionKey(w, r, user, ak, bucketName, "s3:GetBucketAcl", "", "")
	if err != nil {
		return
	}
	grants := []grantXML{
		{
			Grantee: grantGranteeXML{
				XMLNS:       "http://www.w3.org/2001/XMLSchema-instance",
				Type:        "CanonicalUser",
				ID:          bucket.OwnerID.String(),
				DisplayName: bucket.OwnerUsername,
			},
			Permission: "FULL_CONTROL",
		},
	}
	if bucket.IsPublic {
		grants = append(grants, grantXML{
			Grantee: grantGranteeXML{
				XMLNS: "http://www.w3.org/2001/XMLSchema-instance",
				Type:  "Group",
				URI:   "http://acs.amazonaws.com/groups/global/AllUsers",
			},
			Permission: "READ",
		})
	}
	writeXML(w, http.StatusOK, accessControlPolicyXML{
		XMLNS:  s3XMLNS,
		Owner:  ownerXML{ID: bucket.OwnerID.String(), DisplayName: bucket.OwnerUsername},
		Grants: grants,
	})
}

func (s *Server) handlePutBucketAcl(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName string) {
	bucket, err := s.loadBucketForActionKey(w, r, user, ak, bucketName, "s3:PutBucketAcl", "", "")
	if err != nil {
		return
	}
	acl := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Amz-Acl")))
	if acl == "" {
		writeS3Error(w, r, http.StatusNotImplemented, "NotImplemented", "Only canned ACLs private and public-read are supported.", "/"+bucketName)
		return
	}
	var isPublic bool
	switch acl {
	case "public-read":
		isPublic = true
	case "private":
		isPublic = false
	default:
		writeS3Error(w, r, http.StatusNotImplemented, "NotImplemented", "Unsupported canned ACL.", "/"+bucketName)
		return
	}
	if err := s.svc.Buckets.UpdateBucketPublic(r.Context(), bucket.ID, isPublic); err != nil {
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleListObjectsV2(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName string) {
	bucket, err := s.loadBucketForRead(w, r, user, ak, bucketName)
	if err != nil {
		return
	}
	q := r.URL.Query()
	maxKeys := parseMaxKeys(q.Get("max-keys"), 1000)
	prefix := q.Get("prefix")
	delimiter := q.Get("delimiter")
	startAfter := q.Get("start-after")
	contToken := q.Get("continuation-token")
	encType := q.Get("encoding-type")

	out, err := s.svc.Objects.ListObjects(r.Context(), model.ListObjectsInput{
		BucketID:          bucket.ID,
		Prefix:            prefix,
		Delimiter:         delimiter,
		MaxKeys:           maxKeys,
		StartAfter:        startAfter,
		ContinuationToken: contToken,
	})
	if err != nil {
		writeS3Error(w, r, http.StatusBadRequest, "InvalidArgument", err.Error(), "/"+bucketName)
		return
	}

	encode := func(val string) string {
		if encType == "url" {
			return s3auth.AWSEncodeURI(val)
		}
		return val
	}

	resp := listBucketResultV2XML{
		XMLNS:                 s3XMLNS,
		Name:                  bucket.Name,
		Prefix:                encode(prefix),
		KeyCount:              out.KeyCount,
		MaxKeys:               maxKeys,
		Delimiter:             encode(delimiter),
		EncodingType:          encType,
		IsTruncated:           out.IsTruncated,
		ContinuationToken:     contToken,
		NextContinuationToken: out.NextContinuationToken,
		StartAfter:            encode(startAfter),
		Contents:              make([]objectEntryXML, 0, len(out.Objects)),
		CommonPrefixes:        make([]commonPrefixXML, 0, len(out.CommonPrefixes)),
	}
	for _, obj := range out.Objects {
		resp.Contents = append(resp.Contents, objectEntryXML{
			Key:          encode(obj.Key),
			LastModified: obj.CreatedAt.UTC().Format(iso8601Time),
			ETag:         model.QuotedETag(obj.ETag),
			Size:         obj.Size,
			StorageClass: "STANDARD",
		})
	}
	for _, cp := range out.CommonPrefixes {
		resp.CommonPrefixes = append(resp.CommonPrefixes, commonPrefixXML{Prefix: encode(cp)})
	}
	writeXML(w, http.StatusOK, resp)
}

func (s *Server) handleListObjectsV1(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName string) {
	bucket, err := s.loadBucketForRead(w, r, user, ak, bucketName)
	if err != nil {
		return
	}
	q := r.URL.Query()
	maxKeys := parseMaxKeys(q.Get("max-keys"), 1000)
	prefix := q.Get("prefix")
	delimiter := q.Get("delimiter")
	marker := q.Get("marker")
	encType := q.Get("encoding-type")

	out, err := s.svc.Objects.ListObjects(r.Context(), model.ListObjectsInput{
		BucketID:   bucket.ID,
		Prefix:     prefix,
		Delimiter:  delimiter,
		MaxKeys:    maxKeys,
		StartAfter: marker,
	})
	if err != nil {
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName)
		return
	}

	encode := func(val string) string {
		if encType == "url" {
			return s3auth.AWSEncodeURI(val)
		}
		return val
	}

	var nextMarker string
	if out.IsTruncated {
		if len(out.CommonPrefixes) > 0 && len(out.Objects) > 0 {
			lastObj := out.Objects[len(out.Objects)-1].Key
			lastCP := out.CommonPrefixes[len(out.CommonPrefixes)-1]
			if lastCP > lastObj {
				nextMarker = lastCP
			} else {
				nextMarker = lastObj
			}
		} else if len(out.Objects) > 0 {
			nextMarker = out.Objects[len(out.Objects)-1].Key
		} else if len(out.CommonPrefixes) > 0 {
			nextMarker = out.CommonPrefixes[len(out.CommonPrefixes)-1]
		}
	}

	resp := listBucketResultV1XML{
		XMLNS:          s3XMLNS,
		Name:           bucket.Name,
		Prefix:         encode(prefix),
		Marker:         encode(marker),
		NextMarker:     encode(nextMarker),
		MaxKeys:        maxKeys,
		Delimiter:      encode(delimiter),
		EncodingType:   encType,
		IsTruncated:    out.IsTruncated,
		Contents:       make([]objectEntryXML, 0, len(out.Objects)),
		CommonPrefixes: make([]commonPrefixXML, 0, len(out.CommonPrefixes)),
	}
	for _, obj := range out.Objects {
		resp.Contents = append(resp.Contents, objectEntryXML{
			Key:          encode(obj.Key),
			LastModified: obj.CreatedAt.UTC().Format(iso8601Time),
			ETag:         model.QuotedETag(obj.ETag),
			Size:         obj.Size,
			StorageClass: "STANDARD",
		})
	}
	for _, cp := range out.CommonPrefixes {
		resp.CommonPrefixes = append(resp.CommonPrefixes, commonPrefixXML{Prefix: encode(cp)})
	}
	writeXML(w, http.StatusOK, resp)
}

func (s *Server) handleListObjectVersions(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName string) {
	bucket, err := s.loadBucketForActionKey(w, r, user, ak, bucketName, "s3:ListBucketVersions", "", r.URL.Query().Get("prefix"))
	if err != nil {
		return
	}
	q := r.URL.Query()
	maxKeys := parseMaxKeys(q.Get("max-keys"), 1000)
	prefix := q.Get("prefix")
	delimiter := q.Get("delimiter")
	keyMarker := q.Get("key-marker")
	versionMarker := q.Get("version-id-marker")
	encType := q.Get("encoding-type")

	out, err := s.svc.Objects.ListObjectVersions(r.Context(), model.ListVersionsInput{
		BucketID:        bucket.ID,
		Prefix:          prefix,
		Delimiter:       delimiter,
		MaxKeys:         maxKeys,
		KeyMarker:       keyMarker,
		VersionIDMarker: versionMarker,
	})
	if err != nil {
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName)
		return
	}

	encode := func(val string) string {
		if encType == "url" {
			return s3auth.AWSEncodeURI(val)
		}
		return val
	}

	owner := ownerXML{ID: bucket.OwnerID.String(), DisplayName: bucket.OwnerUsername}
	resp := listVersionsResultXML{
		XMLNS:               s3XMLNS,
		Name:                bucket.Name,
		Prefix:              encode(prefix),
		KeyMarker:           encode(keyMarker),
		VersionIdMarker:     versionMarker,
		NextKeyMarker:       encode(out.NextKeyMarker),
		NextVersionIdMarker: out.NextVersionIDMarker,
		MaxKeys:             maxKeys,
		Delimiter:           encode(delimiter),
		EncodingType:        encType,
		IsTruncated:         out.IsTruncated,
		Versions:            make([]versionEntryXML, 0, len(out.Versions)),
		DeleteMarkers:       make([]deleteMarkerEntryXML, 0, len(out.DeleteMarkers)),
		CommonPrefixes:      make([]commonPrefixXML, 0, len(out.CommonPrefixes)),
	}
	for _, v := range out.Versions {
		resp.Versions = append(resp.Versions, versionEntryXML{
			Key:          encode(v.Key),
			VersionId:    v.VersionID,
			IsLatest:     v.IsLatest,
			LastModified: v.CreatedAt.UTC().Format(iso8601Time),
			ETag:         model.QuotedETag(v.ETag),
			Size:         v.Size,
			StorageClass: "STANDARD",
			Owner:        owner,
		})
	}
	for _, dm := range out.DeleteMarkers {
		resp.DeleteMarkers = append(resp.DeleteMarkers, deleteMarkerEntryXML{
			Key:          encode(dm.Key),
			VersionId:    dm.VersionID,
			IsLatest:     dm.IsLatest,
			LastModified: dm.CreatedAt.UTC().Format(iso8601Time),
			Owner:        owner,
		})
	}
	for _, cp := range out.CommonPrefixes {
		resp.CommonPrefixes = append(resp.CommonPrefixes, commonPrefixXML{Prefix: encode(cp)})
	}
	writeXML(w, http.StatusOK, resp)
}

func (s *Server) handleDeleteObjects(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName string) {
	bucket, err := s.svc.Buckets.GetBucketByName(r.Context(), bucketName)
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			writeS3Error(w, r, http.StatusNotFound, "NoSuchBucket", "The specified bucket does not exist.", "/"+bucketName)
			return
		}
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 2*1024*1024))
	if err != nil {
		writeS3Error(w, r, http.StatusBadRequest, "MalformedXML", "Unable to read request body.", "/"+bucketName)
		return
	}
	var req deleteRequestXML
	if err := xml.Unmarshal(raw, &req); err != nil {
		writeS3Error(w, r, http.StatusBadRequest, "MalformedXML", "The XML you provided was not well-formed.", "/"+bucketName)
		return
	}
	bypass := strings.EqualFold(r.Header.Get("X-Amz-Bypass-Governance-Retention"), "true") &&
		(ak == nil || ak.Permissions == "" || ak.Permissions == model.KeyPermReadWrite) &&
		s.svc.CanManageBucketCtx(r.Context(), user, bucket)
	result := deleteResultXML{XMLNS: s3XMLNS}
	for _, obj := range req.Objects {
		if obj.Key == "" {
			continue
		}
		action := "s3:DeleteObject"
		if obj.VersionId != "" {
			action = "s3:DeleteObjectVersion"
		}
		if !s.svc.AuthorizeS3ActionWithKey(user, ak, bucket, action, obj.Key, s.realIP(r), "") {
			result.Errors = append(result.Errors, deleteErrorXML{
				Key:       obj.Key,
				VersionId: obj.VersionId,
				Code:      "AccessDenied",
				Message:   "Access Denied",
			})
			continue
		}
		delRes, err := s.svc.DeleteObjectWithBypass(r.Context(), bucket, obj.Key, obj.VersionId, bypass)
		if err != nil {
			code := "InternalError"
			msg := "We encountered an internal error. Please try again."
			if errors.Is(err, service.ErrObjectLocked) {
				code = "AccessDenied"
				msg = "Object is protected by Object Lock retention or legal hold."
			} else {
				slog.Error("s3 bulk delete error", "bucket", bucketName, "key", obj.Key, "version_id", obj.VersionId, "err", err)
			}
			result.Errors = append(result.Errors, deleteErrorXML{
				Key:       obj.Key,
				VersionId: obj.VersionId,
				Code:      code,
				Message:   msg,
			})
			continue
		}
		if !req.Quiet {
			entry := deletedObjectXML{
				Key:       obj.Key,
				VersionId: obj.VersionId,
			}
			if delRes.DeleteMarkerCreated {
				entry.DeleteMarker = true
				entry.DeleteMarkerVersionId = delRes.VersionID
			} else if obj.VersionId != "" && delRes.WasDeleteMarker {
				entry.DeleteMarker = true
				entry.DeleteMarkerVersionId = delRes.VersionID
			}
			result.Deleted = append(result.Deleted, entry)
		}
	}
	writeXML(w, http.StatusOK, result)
}

func (s *Server) loadBucketForActionKey(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName, action, key, prefix string) (*model.Bucket, error) {
	bucket, err := s.svc.Buckets.GetBucketByName(r.Context(), bucketName)
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			writeS3Error(w, r, http.StatusNotFound, "NoSuchBucket", "The specified bucket does not exist.", "/"+bucketName)
			return nil, err
		}
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName)
		return nil, err
	}
	if !s.svc.AuthorizeS3ActionWithKey(user, ak, bucket, action, key, s.realIP(r), prefix) {
		writeS3Error(w, r, http.StatusForbidden, "AccessDenied", "Access Denied", "/"+bucketName)
		return nil, service.ErrForbidden
	}
	return bucket, nil
}

func (s *Server) loadBucketForRead(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName string) (*model.Bucket, error) {
	return s.loadBucketForActionKey(w, r, user, ak, bucketName, "s3:ListBucket", "", r.URL.Query().Get("prefix"))
}

func (s *Server) loadBucketForWrite(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName string) (*model.Bucket, error) {
	return s.loadBucketForActionKey(w, r, user, ak, bucketName, "s3:PutBucketPolicy", "", "")
}

func parseMaxKeys(raw string, fallback int) int {
	if raw == "" {
		return fallback
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return fallback
	}
	if n > 1000 {
		return 1000
	}
	return n
}

func parseHTTPDate(raw string) (time.Time, bool) {
	t, err := http.ParseTime(raw)
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}
