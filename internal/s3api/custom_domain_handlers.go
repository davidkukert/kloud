package s3api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/netutil"
	"github.com/davidkukert/kloud/internal/policy"
)

func (s *Server) serveCustomDomain(sw *statusResponseWriter, r *http.Request, dom *model.BucketDomain, ip string, start time.Time) {
	var bucket *model.Bucket
	var bytesSent int64
	defer func() {
		if s.svc.Metrics != nil {
			s.svc.Metrics.ObserveS3Request("CustomDomainGet", sw.status, time.Since(start), 0, bytesSent)
		}
		if s.svc.Billing != nil && bucket != nil &&
			sw.status != http.StatusPaymentRequired && sw.status != http.StatusServiceUnavailable &&
			sw.status != http.StatusForbidden && sw.status != http.StatusMethodNotAllowed {
			s.svc.Billing.RecordUsage(bucket.BillingOrgID(), bucket.ID, bucket.Name, bytesSent, 0, 0, 1)
		}
	}()

	if s.rateLimiter != nil && !s.rateLimiter.Allow(ip, time.Now()) {
		sw.Header().Set("Retry-After", "1")
		writeS3Error(sw, r, http.StatusServiceUnavailable, "SlowDown", "Please reduce your request rate.", r.URL.Path)
		return
	}

	forwardedHTTPS := netutil.IsTrustedProxy(r.RemoteAddr, s.trustedProxies) && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	if dom.ForceHTTPS && r.TLS == nil && !forwardedHTTPS {
		target := "https://" + dom.Domain + r.URL.RequestURI()
		http.Redirect(sw, r, target, http.StatusMovedPermanently)
		return
	}

	b, err := s.svc.Buckets.GetBucketByID(r.Context(), dom.BucketID)
	if err != nil {
		http.NotFound(sw, r)
		return
	}
	bucket = b

	if r.Method == http.MethodOptions {
		if len(bucket.CORSJSON) > 0 {
			if !s.applyBucketCORS(sw, r, bucket) {
				http.Error(sw, "CORS origin or method not allowed", http.StatusForbidden)
				return
			}
			sw.WriteHeader(http.StatusOK)
			return
		}
		s.setCORSHeaders(sw, r)
		sw.WriteHeader(http.StatusOK)
		return
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		sw.Header().Set("Allow", "GET, HEAD, OPTIONS")
		http.Error(sw, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	if len(bucket.CORSJSON) > 0 {
		s.applyBucketCORS(sw, r, bucket)
	} else {
		s.setCORSHeaders(sw, r)
	}

	if s.svc.Billing != nil {
		if err := s.svc.Billing.CheckAccess(r.Context(), bucket.BillingOrgID(), "read", 0); err != nil {
			http.Error(sw, "payment required or plan limit exceeded", http.StatusPaymentRequired)
			return
		}
	}

	rawEscaped := r.URL.EscapedPath()
	decodedPath, err := url.PathUnescape(rawEscaped)
	if err != nil {
		decodedPath = r.URL.Path
	}
	hadTrailingSlash := decodedPath == "" || strings.HasSuffix(decodedPath, "/")
	cleaned := path.Clean("/" + decodedPath)
	relPath := strings.TrimPrefix(cleaned, "/")
	if relPath == "." {
		relPath = ""
	}

	var webCfg model.WebsiteConfig
	hasWebsiteCfg := len(bucket.WebsiteJSON) > 0 && json.Unmarshal(bucket.WebsiteJSON, &webCfg) == nil
	useWebsite := dom.Mode == model.DomainModeWebsite || (dom.Mode == model.DomainModeAuto && hasWebsiteCfg)

	resolveKey := func(k string) (*model.ObjectVersion, bool) {
		k = strings.TrimPrefix(k, "/")
		if k == "" {
			return nil, false
		}
		o, err := s.svc.Objects.GetLatestObject(r.Context(), bucket.ID, k)
		if err != nil || o.IsDeleteMarker {
			return nil, false
		}
		return o, true
	}

	var (
		obj        *model.ObjectVersion
		respStatus = http.StatusOK
	)

	if useWebsite {
		indexDoc := strings.TrimPrefix(strings.TrimSpace(webCfg.IndexDocument), "/")
		if indexDoc == "" {
			indexDoc = "index.html"
		}
		if relPath == "" || hadTrailingSlash {
			key := dom.Prefix + relPath
			if relPath != "" {
				key += "/"
			}
			key += indexDoc
			obj, _ = resolveKey(key)
		} else {
			if o, ok := resolveKey(dom.Prefix + relPath); ok {
				obj = o
			} else if o, ok := resolveKey(dom.Prefix + relPath + "/" + indexDoc); ok {
				obj = o
			}
		}
		if obj == nil && webCfg.SPAFallback {
			if o, ok := resolveKey(dom.Prefix + indexDoc); ok {
				obj = o
			}
		}
		if obj == nil && strings.TrimSpace(webCfg.ErrorDocument) != "" {
			errDoc := strings.TrimPrefix(strings.TrimSpace(webCfg.ErrorDocument), "/")
			if o, ok := resolveKey(dom.Prefix + errDoc); ok {
				obj = o
				respStatus = http.StatusNotFound
			}
		}
	} else {
		if relPath != "" && !hadTrailingSlash {
			if o, ok := resolveKey(dom.Prefix + relPath); ok {
				obj = o
			}
		}
	}

	if obj == nil {
		http.NotFound(sw, r)
		return
	}

	// Enforce explicit Bucket Policy Deny rules on anonymous custom domain reads.
	if len(bucket.PolicyJSON) > 0 {
		var doc policy.Document
		if err := json.Unmarshal(bucket.PolicyJSON, &doc); err == nil {
			dec := policy.Evaluate(&doc, policy.EvalRequest{
				User:       nil,
				Action:     "s3:GetObject",
				BucketName: bucket.Name,
				ObjectKey:  obj.Key,
				RemoteIP:   ip,
			})
			if dec == policy.DecisionDeny {
				http.Error(sw, "Forbidden", http.StatusForbidden)
				return
			}
		}
	}

	quotedETag := model.QuotedETag(obj.ETag)
	lastMod := obj.CreatedAt.UTC().Truncate(time.Second)

	if ifNoneMatch := strings.TrimSpace(r.Header.Get("If-None-Match")); ifNoneMatch != "" {
		if ifNoneMatch == "*" || etagMatches(ifNoneMatch, quotedETag) {
			sw.Header().Set("ETag", quotedETag)
			sw.WriteHeader(http.StatusNotModified)
			return
		}
	} else if ifMod := strings.TrimSpace(r.Header.Get("If-Modified-Since")); ifMod != "" {
		if t, ok := parseHTTPDate(ifMod); ok && !lastMod.After(t) {
			sw.Header().Set("ETag", quotedETag)
			sw.WriteHeader(http.StatusNotModified)
			return
		}
	}

	sw.Header().Set("Content-Type", obj.ContentType)
	sw.Header().Set("X-Content-Type-Options", "nosniff")
	sw.Header().Set("ETag", quotedETag)
	sw.Header().Set("Accept-Ranges", "bytes")
	sw.Header().Set("Last-Modified", lastMod.Format(http.TimeFormat))
	if cc := strings.TrimSpace(obj.UserMetadata["cache-control"]); cc != "" {
		sw.Header().Set("Cache-Control", cc)
	} else if strings.TrimSpace(dom.CacheControl) != "" {
		sw.Header().Set("Cache-Control", strings.TrimSpace(dom.CacheControl))
	}

	rangeHeader := strings.TrimSpace(r.Header.Get("Range"))
	var rangeStart, rangeEnd int64
	isPartial := false
	if rangeHeader != "" && respStatus == http.StatusOK {
		var ok bool
		rangeStart, rangeEnd, ok = parseByteRange(rangeHeader, obj.Size)
		if !ok {
			sw.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", obj.Size))
			sw.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return
		}
		isPartial = true
		respStatus = http.StatusPartialContent
	}

	if obj.IsSSEC() {
		http.Error(sw, "object encrypted with SSE-C cannot be served without customer key", http.StatusBadRequest)
		return
	}

	if r.Method == http.MethodHead {
		if isPartial {
			sw.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", rangeStart, rangeEnd, obj.Size))
			sw.Header().Set("Content-Length", strconv.FormatInt(rangeEnd-rangeStart+1, 10))
		} else {
			sw.Header().Set("Content-Length", strconv.FormatInt(obj.Size, 10))
		}
		sw.WriteHeader(respStatus)
		return
	}

	rc, err := s.svc.OpenObject(obj)
	if err != nil {
		http.Error(sw, "internal error", http.StatusInternalServerError)
		return
	}
	defer rc.Close()

	if isPartial {
		length := rangeEnd - rangeStart + 1
		if _, err := rc.Seek(rangeStart, io.SeekStart); err != nil {
			http.Error(sw, "internal error", http.StatusInternalServerError)
			return
		}
		sw.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", rangeStart, rangeEnd, obj.Size))
		sw.Header().Set("Content-Length", strconv.FormatInt(length, 10))
		sw.WriteHeader(http.StatusPartialContent)
		bytesSent, _ = io.CopyN(sw, rc, length)
		return
	}

	sw.Header().Set("Content-Length", strconv.FormatInt(obj.Size, 10))
	sw.WriteHeader(respStatus)
	bytesSent, _ = io.Copy(sw, rc)
}
