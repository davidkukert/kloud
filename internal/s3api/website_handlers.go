package s3api

import (
	"encoding/json"
	"encoding/xml"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/netutil"
	"github.com/davidkukert/kloud/internal/policy"
	"github.com/davidkukert/kloud/internal/service"
)

type websiteIndexXML struct {
	Suffix string `xml:"Suffix"`
}

type websiteErrorXML struct {
	Key string `xml:"Key"`
}

type websiteConfigurationXML struct {
	XMLName       xml.Name         `xml:"WebsiteConfiguration"`
	XMLNS         string           `xml:"xmlns,attr,omitempty"`
	IndexDocument *websiteIndexXML `xml:"IndexDocument,omitempty"`
	ErrorDocument *websiteErrorXML `xml:"ErrorDocument,omitempty"`
}

func (s *Server) handleGetBucketWebsite(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName string) {
	bucket, err := s.loadBucketForActionKey(w, r, user, ak, bucketName, "s3:GetBucketWebsite", "", "")
	if err != nil {
		return
	}
	if len(bucket.WebsiteJSON) == 0 {
		writeS3Error(w, r, http.StatusNotFound, "NoSuchWebsiteConfiguration", "The specified bucket does not have a website configuration.", "/"+bucketName)
		return
	}
	var cfg model.WebsiteConfig
	if err := json.Unmarshal(bucket.WebsiteJSON, &cfg); err != nil {
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName)
		return
	}
	resp := websiteConfigurationXML{
		XMLNS:         s3XMLNS,
		IndexDocument: &websiteIndexXML{Suffix: cfg.IndexDocument},
	}
	if cfg.ErrorDocument != "" {
		resp.ErrorDocument = &websiteErrorXML{Key: cfg.ErrorDocument}
	}
	writeXML(w, http.StatusOK, resp)
}

func (s *Server) handlePutBucketWebsite(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName string) {
	bucket, err := s.loadBucketForActionKey(w, r, user, ak, bucketName, "s3:PutBucketWebsite", "", "")
	if err != nil {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 16*1024))
	if err != nil {
		writeS3Error(w, r, http.StatusBadRequest, "MalformedXML", "Unable to read website configuration.", "/"+bucketName)
		return
	}
	var cfg websiteConfigurationXML
	if err := xml.Unmarshal(raw, &cfg); err != nil || cfg.IndexDocument == nil || strings.TrimSpace(cfg.IndexDocument.Suffix) == "" {
		writeS3Error(w, r, http.StatusBadRequest, "MalformedXML", "IndexDocument Suffix is required.", "/"+bucketName)
		return
	}
	wc := model.WebsiteConfig{
		IndexDocument: strings.TrimSpace(cfg.IndexDocument.Suffix),
	}
	if cfg.ErrorDocument != nil {
		wc.ErrorDocument = strings.TrimSpace(cfg.ErrorDocument.Key)
	}
	data, _ := json.Marshal(wc)
	if err := s.svc.Buckets.UpdateBucketWebsite(r.Context(), bucket.ID, data); err != nil {
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleDeleteBucketWebsite(w http.ResponseWriter, r *http.Request, user *model.User, ak *model.AccessKey, bucketName string) {
	bucket, err := s.loadBucketForActionKey(w, r, user, ak, bucketName, "s3:DeleteBucketWebsite", "", "")
	if err != nil {
		return
	}
	if err := s.svc.Buckets.UpdateBucketWebsite(r.Context(), bucket.ID, nil); err != nil {
		writeS3Error(w, r, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucketName)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func websitePolicyDenied(bucket *model.Bucket, key, remoteIP string) bool {
	if bucket == nil || len(bucket.PolicyJSON) == 0 {
		return false
	}
	var doc policy.Document
	if err := json.Unmarshal(bucket.PolicyJSON, &doc); err != nil {
		return false
	}
	return policy.Evaluate(&doc, policy.EvalRequest{
		Action:     "s3:GetObject",
		BucketName: bucket.Name,
		ObjectKey:  key,
		RemoteIP:   remoteIP,
	}) == policy.DecisionDeny
}

// ServeStaticWebsite serves static website content from a bucket configured with website_json.
// Shared between the S3 listener (*.KLOUD_WEBSITE_DOMAIN) and the Console listener (/web/{bucket}/...).
func ServeStaticWebsite(svc *service.StorageService, w http.ResponseWriter, r *http.Request, bucketName, reqPath string) {
	bucket, err := svc.Buckets.GetBucketByName(r.Context(), bucketName)
	if err != nil || len(bucket.WebsiteJSON) == 0 {
		http.NotFound(w, r)
		return
	}
	if svc.Billing != nil {
		if err := svc.Billing.CheckAccess(r.Context(), bucket.BillingOrgID(), "read", 0); err != nil {
			http.Error(w, "payment required or plan limit exceeded", http.StatusPaymentRequired)
			return
		}
	}
	var cfg model.WebsiteConfig
	if err := json.Unmarshal(bucket.WebsiteJSON, &cfg); err != nil || cfg.IndexDocument == "" {
		http.NotFound(w, r)
		return
	}

	remoteIP := netutil.RealClientIP(r, netutil.ParseCIDRs(svc.Cfg.TrustedProxies))
	key := strings.TrimPrefix(reqPath, "/")
	if key == "" || strings.HasSuffix(key, "/") {
		key += cfg.IndexDocument
	}
	if websitePolicyDenied(bucket, key, remoteIP) {
		http.Error(w, "Access Denied", http.StatusForbidden)
		return
	}

	obj, err := svc.Objects.GetLatestObject(r.Context(), bucket.ID, key)
	if err != nil || obj.IsDeleteMarker {
		// Try <key>/<indexDocument>
		if !strings.HasSuffix(key, cfg.IndexDocument) {
			subKey := key + "/" + cfg.IndexDocument
			if websitePolicyDenied(bucket, subKey, remoteIP) {
				http.Error(w, "Access Denied", http.StatusForbidden)
				return
			}
			if subObj, subErr := svc.Objects.GetLatestObject(r.Context(), bucket.ID, subKey); subErr == nil && !subObj.IsDeleteMarker {
				obj = subObj
				err = nil
			}
		}
	}
	if err != nil || obj.IsDeleteMarker {
		if cfg.SPAFallback {
			if websitePolicyDenied(bucket, cfg.IndexDocument, remoteIP) {
				http.Error(w, "Access Denied", http.StatusForbidden)
				return
			}
			if idxObj, idxErr := svc.Objects.GetLatestObject(r.Context(), bucket.ID, cfg.IndexDocument); idxErr == nil && !idxObj.IsDeleteMarker {
				streamWebsiteObject(svc, bucket, w, r, idxObj, http.StatusOK)
				return
			}
		}
		if cfg.ErrorDocument != "" {
			if websitePolicyDenied(bucket, cfg.ErrorDocument, remoteIP) {
				http.Error(w, "Access Denied", http.StatusForbidden)
				return
			}
			if errObj, eErr := svc.Objects.GetLatestObject(r.Context(), bucket.ID, cfg.ErrorDocument); eErr == nil && !errObj.IsDeleteMarker {
				streamWebsiteObject(svc, bucket, w, r, errObj, http.StatusNotFound)
				return
			}
		}
		http.NotFound(w, r)
		return
	}
	streamWebsiteObject(svc, bucket, w, r, obj, http.StatusOK)
}

func streamWebsiteObject(svc *service.StorageService, bucket *model.Bucket, w http.ResponseWriter, r *http.Request, obj *model.ObjectVersion, status int) {
	if obj.IsSSEC() {
		http.Error(w, "object encrypted with SSE-C cannot be served without customer key", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", obj.ContentType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("ETag", model.QuotedETag(obj.ETag))
	w.Header().Set("Content-Length", strconv.FormatInt(obj.Size, 10))
	if r.Method == http.MethodHead {
		w.WriteHeader(status)
		if svc.Billing != nil {
			svc.Billing.RecordUsage(bucket.BillingOrgID(), bucket.ID, bucket.Name, 0, 0, 0, 1)
		}
		return
	}
	rc, err := svc.OpenObject(obj)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	defer rc.Close()
	w.WriteHeader(status)
	n, _ := io.Copy(w, rc)
	if svc.Billing != nil {
		svc.Billing.RecordUsage(bucket.BillingOrgID(), bucket.ID, bucket.Name, n, 0, 0, 1)
	}
}
