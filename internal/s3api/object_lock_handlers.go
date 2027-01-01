package s3api

import (
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/repo"
)

type objectLockDefaultRetentionXML struct {
	Mode string `xml:"Mode"`
	Days int    `xml:"Days,omitempty"`
}

type objectLockRuleXML struct {
	DefaultRetention *objectLockDefaultRetentionXML `xml:"DefaultRetention,omitempty"`
}

type objectLockConfigurationXML struct {
	XMLName           xml.Name           `xml:"ObjectLockConfiguration"`
	XMLNS             string             `xml:"xmlns,attr,omitempty"`
	ObjectLockEnabled string             `xml:"ObjectLockEnabled"`
	Rule              *objectLockRuleXML `xml:"Rule,omitempty"`
}

type retentionXML struct {
	XMLName         xml.Name `xml:"Retention"`
	XMLNS           string   `xml:"xmlns,attr,omitempty"`
	Mode            string   `xml:"Mode,omitempty"`
	RetainUntilDate string   `xml:"RetainUntilDate,omitempty"`
}

type legalHoldXML struct {
	XMLName xml.Name `xml:"LegalHold"`
	XMLNS   string   `xml:"xmlns,attr,omitempty"`
	Status  string   `xml:"Status"` // "ON" or "OFF"
}

func (s *Server) handleGetBucketObjectLock(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName string) {
	bucket, err := s.loadBucketForActionKey(w, r, user, ak, bucketName, "s3:GetBucketObjectLockConfiguration", "", "")
	if err != nil {
		return
	}
	if !bucket.ObjectLockEnabled {
		writeS3Error(w, r, http.StatusNotFound, "ObjectLockConfigurationNotFoundError", "Object Lock configuration does not exist for this bucket.", "/"+bucketName)
		return
	}
	resp := objectLockConfigurationXML{
		XMLNS:             s3XMLNS,
		ObjectLockEnabled: "Enabled",
	}
	if bucket.DefaultRetentionMode != "" && bucket.DefaultRetentionDays > 0 {
		resp.Rule = &objectLockRuleXML{
			DefaultRetention: &objectLockDefaultRetentionXML{
				Mode: bucket.DefaultRetentionMode,
				Days: bucket.DefaultRetentionDays,
			},
		}
	}
	writeXML(w, http.StatusOK, resp)
}

func (s *Server) handlePutBucketObjectLock(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName string) {
	bucket, err := s.loadBucketForActionKey(w, r, user, ak, bucketName, "s3:PutBucketObjectLockConfiguration", "", "")
	if err != nil {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 16*1024))
	if err != nil {
		writeS3Error(w, r, http.StatusBadRequest, "MalformedXML", "Unable to read Object Lock configuration.", "/"+bucketName)
		return
	}
	var cfg objectLockConfigurationXML
	if err := xml.Unmarshal(raw, &cfg); err != nil {
		writeS3Error(w, r, http.StatusBadRequest, "MalformedXML", "The XML you provided was not well-formed.", "/"+bucketName)
		return
	}
	mode := ""
	days := 0
	if cfg.Rule != nil && cfg.Rule.DefaultRetention != nil {
		mode = strings.ToUpper(strings.TrimSpace(cfg.Rule.DefaultRetention.Mode))
		days = cfg.Rule.DefaultRetention.Days
		if mode != model.RetentionGovernance && mode != model.RetentionCompliance {
			writeS3Error(w, r, http.StatusBadRequest, "MalformedXML", "Retention mode must be GOVERNANCE or COMPLIANCE.", "/"+bucketName)
			return
		}
		if days < 1 {
			writeS3Error(w, r, http.StatusBadRequest, "InvalidArgument", "Retention days must be >= 1.", "/"+bucketName)
			return
		}
	}
	enabled := strings.EqualFold(cfg.ObjectLockEnabled, "Enabled") || bucket.ObjectLockEnabled
	if err := s.svc.Buckets.UpdateBucketObjectLock(r.Context(), bucket.ID, enabled, mode, days); err != nil {
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName)
		return
	}
	if enabled && bucket.VersioningStatus != model.VersioningEnabled {
		if err := s.svc.Buckets.UpdateBucketVersioning(r.Context(), bucket.ID, model.VersioningEnabled); err != nil {
			writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName)
			return
		}
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleGetObjectRetention(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName, key string) {
	bucket, err := s.loadBucketForActionKey(w, r, user, ak, bucketName, "s3:GetObjectRetention", key, "")
	if err != nil {
		return
	}
	vid := r.URL.Query().Get("versionId")
	var obj *model.ObjectVersion
	if vid != "" {
		obj, err = s.svc.Objects.GetObjectByVersion(r.Context(), bucket.ID, key, vid)
	} else {
		obj, err = s.svc.Objects.GetLatestObject(r.Context(), bucket.ID, key)
	}
	if err != nil || obj.IsDeleteMarker {
		writeS3Error(w, r, http.StatusNotFound, "NoSuchKey", "The specified key does not exist.", "/"+bucketName+"/"+key)
		return
	}
	if obj.RetentionMode == "" || obj.RetainUntil == nil {
		writeS3Error(w, r, http.StatusNotFound, "NoSuchObjectLockConfiguration", "The specified object does not have a ObjectLock configuration.", "/"+bucketName+"/"+key)
		return
	}
	writeXML(w, http.StatusOK, retentionXML{
		XMLNS:           s3XMLNS,
		Mode:            obj.RetentionMode,
		RetainUntilDate: obj.RetainUntil.UTC().Format(time.RFC3339),
	})
}

func (s *Server) handlePutObjectRetention(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName, key string) {
	bucket, err := s.loadBucketForActionKey(w, r, user, ak, bucketName, "s3:PutObjectRetention", key, "")
	if err != nil {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 16*1024))
	if err != nil {
		writeS3Error(w, r, http.StatusBadRequest, "MalformedXML", "Unable to read Retention XML.", "/"+bucketName+"/"+key)
		return
	}
	var ret retentionXML
	if err := xml.Unmarshal(raw, &ret); err != nil {
		writeS3Error(w, r, http.StatusBadRequest, "MalformedXML", "The XML you provided was not well-formed.", "/"+bucketName+"/"+key)
		return
	}
	mode := strings.ToUpper(strings.TrimSpace(ret.Mode))
	if mode != model.RetentionGovernance && mode != model.RetentionCompliance {
		writeS3Error(w, r, http.StatusBadRequest, "InvalidArgument", "Invalid retention mode.", "/"+bucketName+"/"+key)
		return
	}
	until, err := parseRetentionDate(ret.RetainUntilDate)
	if err != nil {
		writeS3Error(w, r, http.StatusBadRequest, "InvalidArgument", "Invalid RetainUntilDate.", "/"+bucketName+"/"+key)
		return
	}
	vid := r.URL.Query().Get("versionId")
	var existing *model.ObjectVersion
	if vid != "" {
		existing, err = s.svc.Objects.GetObjectByVersion(r.Context(), bucket.ID, key, vid)
	} else {
		existing, err = s.svc.Objects.GetLatestObject(r.Context(), bucket.ID, key)
	}
	if err != nil || existing.IsDeleteMarker {
		writeS3Error(w, r, http.StatusNotFound, "NoSuchKey", "The specified key does not exist.", "/"+bucketName+"/"+key)
		return
	}
	if existing.RetentionMode == model.RetentionCompliance && existing.RetainUntil != nil && existing.RetainUntil.After(time.Now().UTC()) {
		if mode != model.RetentionCompliance || until.Before(*existing.RetainUntil) {
			writeS3Error(w, r, http.StatusForbidden, "AccessDenied", "COMPLIANCE retention cannot be reduced or changed before it expires.", "/"+bucketName+"/"+key)
			return
		}
	}
	if existing.RetentionMode == model.RetentionGovernance && existing.RetainUntil != nil && existing.RetainUntil.After(time.Now().UTC()) {
		if mode != model.RetentionGovernance && mode != model.RetentionCompliance || until.Before(*existing.RetainUntil) {
			bypass := strings.EqualFold(r.Header.Get("X-Amz-Bypass-Governance-Retention"), "true") && s.svc.CanManageBucketCtx(r.Context(), user, bucket)
			if !bypass {
				writeS3Error(w, r, http.StatusForbidden, "AccessDenied", "GOVERNANCE retention cannot be reduced without bypass header and bucket admin permission.", "/"+bucketName+"/"+key)
				return
			}
		}
	}
	if _, err := s.svc.Objects.UpdateObjectRetention(r.Context(), bucket.ID, key, vid, mode, &until); err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			writeS3Error(w, r, http.StatusNotFound, "NoSuchKey", "The specified key does not exist.", "/"+bucketName+"/"+key)
			return
		}
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName+"/"+key)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleGetObjectLegalHold(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName, key string) {
	bucket, err := s.loadBucketForActionKey(w, r, user, ak, bucketName, "s3:GetObjectLegalHold", key, "")
	if err != nil {
		return
	}
	vid := r.URL.Query().Get("versionId")
	var obj *model.ObjectVersion
	if vid != "" {
		obj, err = s.svc.Objects.GetObjectByVersion(r.Context(), bucket.ID, key, vid)
	} else {
		obj, err = s.svc.Objects.GetLatestObject(r.Context(), bucket.ID, key)
	}
	if err != nil || obj.IsDeleteMarker {
		writeS3Error(w, r, http.StatusNotFound, "NoSuchKey", "The specified key does not exist.", "/"+bucketName+"/"+key)
		return
	}
	st := "OFF"
	if obj.LegalHold {
		st = "ON"
	}
	writeXML(w, http.StatusOK, legalHoldXML{XMLNS: s3XMLNS, Status: st})
}

func (s *Server) handlePutObjectLegalHold(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName, key string) {
	bucket, err := s.loadBucketForActionKey(w, r, user, ak, bucketName, "s3:PutObjectLegalHold", key, "")
	if err != nil {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 8*1024))
	if err != nil {
		writeS3Error(w, r, http.StatusBadRequest, "MalformedXML", "Unable to read LegalHold XML.", "/"+bucketName+"/"+key)
		return
	}
	var lh legalHoldXML
	if err := xml.Unmarshal(raw, &lh); err != nil {
		writeS3Error(w, r, http.StatusBadRequest, "MalformedXML", "The XML you provided was not well-formed.", "/"+bucketName+"/"+key)
		return
	}
	st := strings.ToUpper(strings.TrimSpace(lh.Status))
	if st != "ON" && st != "OFF" {
		writeS3Error(w, r, http.StatusBadRequest, "MalformedXML", "LegalHold status must be ON or OFF.", "/"+bucketName+"/"+key)
		return
	}
	vid := r.URL.Query().Get("versionId")
	if _, err := s.svc.Objects.UpdateObjectLegalHold(r.Context(), bucket.ID, key, vid, st == "ON"); err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			writeS3Error(w, r, http.StatusNotFound, "NoSuchKey", "The specified key does not exist.", "/"+bucketName+"/"+key)
			return
		}
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName+"/"+key)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func parseRetentionDate(raw string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t.UTC(), nil
	}
	return time.Parse(time.RFC3339, raw)
}
