package console

import (
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strings"
	"sync"

	"github.com/davidkukert/kloud/internal/billing"
	"github.com/davidkukert/kloud/internal/crypto"
	"github.com/davidkukert/kloud/internal/lifecycle"
	"github.com/davidkukert/kloud/internal/migrator"
	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/netutil"
	"github.com/davidkukert/kloud/internal/payments"
	"github.com/davidkukert/kloud/internal/ratelimit"
	"github.com/davidkukert/kloud/internal/replication"
	"github.com/davidkukert/kloud/internal/s3api"
	"github.com/davidkukert/kloud/internal/service"
	"github.com/davidkukert/kloud/web"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

const sessionCookieName = "kloud_session"

const defaultConsoleCSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data: blob:; media-src 'self' blob:; connect-src 'self'; frame-src 'self'; frame-ancestors 'self'; base-uri 'self'; form-action 'self'"

type contextKey int

const userContextKey contextKey = 1

// Server serves the web console SPA, /api/v1 JSON API, /healthz, /s/{slug}, /web/{bucket}/, and optional Prometheus /metrics.
type Server struct {
	svc            *service.StorageService
	pool           *pgxpool.Pool
	lifecycle      *lifecycle.Worker
	replicator     *replication.Worker
	billing        *billing.Service
	payments       *payments.Service
	migrator       *migrator.Worker
	loginLimiter   *ratelimit.SlidingWindowLimiter
	ipLoginLimiter *ratelimit.SlidingWindowLimiter
	regLimiter     *ratelimit.SlidingWindowLimiter
	trustedProxies []netip.Prefix
	mux            *http.ServeMux
	static         fs.FS

	oidcMu sync.Mutex
	oidcRT *oidcRuntime

	totpMu       sync.Mutex
	totpUsedStep map[uuid.UUID]int64
}

func NewServer(svc *service.StorageService, pool *pgxpool.Pool, lcWorkers ...*lifecycle.Worker) *Server {
	var lw *lifecycle.Worker
	if len(lcWorkers) > 0 {
		lw = lcWorkers[0]
	}
	ipMax := svc.Cfg.LoginMaxAttempts * 4
	if ipMax < 20 {
		ipMax = 20
	}
	regMax := svc.Cfg.LoginMaxAttempts
	if regMax < 5 {
		regMax = 5
	}
	s := &Server{
		svc:            svc,
		pool:           pool,
		lifecycle:      lw,
		loginLimiter:   ratelimit.NewSlidingWindowLimiter(svc.Cfg.LoginMaxAttempts, svc.Cfg.LoginWindow),
		ipLoginLimiter: ratelimit.NewSlidingWindowLimiter(ipMax, svc.Cfg.LoginWindow),
		regLimiter:     ratelimit.NewSlidingWindowLimiter(regMax, svc.Cfg.LoginWindow),
		trustedProxies: netutil.ParseCIDRs(svc.Cfg.TrustedProxies),
		mux:            http.NewServeMux(),
		static:         web.StaticFS(),
		totpUsedStep:   make(map[uuid.UUID]int64),
	}
	s.routes()
	return s
}

func (s *Server) SetReplicator(w *replication.Worker) {
	s.replicator = w
}

func (s *Server) SetBilling(b *billing.Service) {
	s.billing = b
}

func (s *Server) SetPayments(p *payments.Service) {
	s.payments = p
}

func (s *Server) SetMigrator(m *migrator.Worker) {
	s.migrator = m
}

func (s *Server) realIP(r *http.Request) string {
	return netutil.RealClientIP(r, s.trustedProxies)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	w.Header().Set("Referrer-Policy", "same-origin")
	if s.isCookieSecure() {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	}
	if !strings.HasPrefix(r.URL.Path, "/web/") {
		w.Header().Set("Content-Security-Policy", defaultConsoleCSP)
	}
	if !s.checkCSRF(r) {
		writeJSONError(w, http.StatusForbidden, "requisição bloqueada por proteção CSRF")
		return
	}
	s.mux.ServeHTTP(w, r)
}

func (s *Server) checkCSRF(r *http.Request) bool {
	switch r.Method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		return true
	}
	if !strings.HasPrefix(r.URL.Path, "/api/v1/") || strings.HasPrefix(r.URL.Path, "/api/v1/webhooks/") {
		return true
	}
	// Pure Bearer API calls without session cookie are not vulnerable to cookie CSRF.
	if c, err := r.Cookie(sessionCookieName); (err != nil || c.Value == "") && strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		return true
	}
	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" {
		if sfs != "same-origin" && sfs != "none" {
			return false
		}
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		if !s.isAllowedConsoleOrigin(r, origin) {
			return false
		}
	} else if ref := strings.TrimSpace(r.Header.Get("Referer")); ref != "" {
		u, err := url.Parse(ref)
		if err != nil || u.Scheme == "" || u.Host == "" || !s.isAllowedConsoleOrigin(r, u.Scheme+"://"+u.Host) {
			return false
		}
	}
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if strings.HasPrefix(ct, "application/x-www-form-urlencoded") || strings.HasPrefix(ct, "text/plain") {
		return false
	}
	return true
}

func (s *Server) isAllowedConsoleOrigin(r *http.Request, origin string) bool {
	norm := strings.TrimRight(strings.ToLower(strings.TrimSpace(origin)), "/")
	if pub := strings.TrimRight(strings.ToLower(strings.TrimSpace(s.svc.Cfg.ConsolePublicURL)), "/"); pub != "" {
		if u, err := url.Parse(pub); err == nil && u.Scheme != "" && u.Host != "" {
			if norm == strings.ToLower(u.Scheme+"://"+u.Host) {
				return true
			}
		}
	}
	if r.Host != "" {
		h := strings.ToLower(r.Host)
		if norm == "https://"+h || (!s.isCookieSecure() && norm == "http://"+h) {
			return true
		}
	}
	return false
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /healthz", s.handleHealth)
	if s.svc.Cfg.MetricsEnabled {
		s.mux.HandleFunc("GET /metrics", s.handleMetrics)
	}

	// Public static website preview & friendly short share links
	s.mux.HandleFunc("GET /web/{bucket}", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/web/"+r.PathValue("bucket")+"/", http.StatusFound)
	})
	s.mux.HandleFunc("GET /web/{bucket}/{path...}", func(w http.ResponseWriter, r *http.Request) {
		// Opaque null origin prevents user HTML/JS from accessing Console cookies or API.
		w.Header().Set("Content-Security-Policy", "sandbox allow-scripts allow-forms allow-popups")
		s3api.ServeStaticWebsite(s.svc, w, r, r.PathValue("bucket"), r.PathValue("path"))
	})
	s.mux.HandleFunc("GET /s/{slug}", s.handleViewShare)
	s.mux.HandleFunc("POST /s/{slug}/download", s.handleDownloadShare)

	// Public Payment Gateway Webhooks (authenticated by provider signature)
	s.mux.HandleFunc("POST /api/v1/webhooks/payments/{provider}", s.handlePaymentWebhook)

	// Auth, Self-Service, OIDC, 2FA & Stats
	s.mux.HandleFunc("GET /api/v1/auth/providers", s.handleAuthProviders)
	s.mux.HandleFunc("GET /api/v1/auth/oidc/login", s.handleOIDCLogin)
	s.mux.HandleFunc("GET /api/v1/auth/oidc/callback", s.handleOIDCCallback)
	s.mux.HandleFunc("POST /api/v1/auth/register", s.handleRegister)
	s.mux.HandleFunc("POST /api/v1/auth/verify-email", s.handleVerifyEmail)
	s.mux.HandleFunc("POST /api/v1/auth/resend-verification", s.handleResendVerification)
	s.mux.HandleFunc("POST /api/v1/auth/forgot-password", s.handleForgotPassword)
	s.mux.HandleFunc("POST /api/v1/auth/reset-password", s.handleResetPassword)
	s.mux.HandleFunc("POST /api/v1/auth/change-password", s.requireAuth(s.handleChangePassword))
	s.mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	s.mux.HandleFunc("POST /api/v1/auth/logout", s.handleLogout)
	s.mux.HandleFunc("GET /api/v1/auth/me", s.requireAuth(s.handleMe))
	s.mux.HandleFunc("POST /api/v1/auth/2fa/setup", s.requireAuth(s.handle2FASetup))
	s.mux.HandleFunc("POST /api/v1/auth/2fa/enable", s.requireAuth(s.handle2FAEnable))
	s.mux.HandleFunc("POST /api/v1/auth/2fa/disable", s.requireAuth(s.handle2FADisable))
	s.mux.HandleFunc("GET /api/v1/stats", s.requireAuth(s.handleStats))

	// Organizations, RBAC & Invites
	s.mux.HandleFunc("GET /api/v1/orgs", s.requireAuth(s.handleListOrgs))
	s.mux.HandleFunc("POST /api/v1/orgs", s.requireAuth(s.handleCreateOrg))
	s.mux.HandleFunc("POST /api/v1/orgs/invites/accept", s.requireAuth(s.handleAcceptOrgInvite))
	s.mux.HandleFunc("GET /api/v1/orgs/{id}", s.requireAuth(s.handleGetOrg))
	s.mux.HandleFunc("PATCH /api/v1/orgs/{id}", s.requireAuth(s.handleUpdateOrg))
	s.mux.HandleFunc("DELETE /api/v1/orgs/{id}", s.requireAuth(s.handleDeleteOrg))
	s.mux.HandleFunc("POST /api/v1/orgs/{id}/transfer-ownership", s.requireAuth(s.handleTransferOrgOwnership))
	s.mux.HandleFunc("POST /api/v1/orgs/{id}/members", s.requireAuth(s.handleAddOrgMember))
	s.mux.HandleFunc("PATCH /api/v1/orgs/{id}/members/{userId}", s.requireAuth(s.handleUpdateOrgMemberRole))
	s.mux.HandleFunc("DELETE /api/v1/orgs/{id}/members/{userId}", s.requireAuth(s.handleRemoveOrgMember))
	s.mux.HandleFunc("POST /api/v1/orgs/{id}/invites", s.requireAuth(s.handleCreateOrgInvite))
	s.mux.HandleFunc("DELETE /api/v1/orgs/{id}/invites/{inviteId}", s.requireAuth(s.handleDeleteOrgInvite))

	// Bucket Migrations (S3 / R2 / MinIO)
	s.mux.HandleFunc("POST /api/v1/migrations/test", s.requireAuth(s.handleTestMigration))
	s.mux.HandleFunc("GET /api/v1/migrations", s.requireAuth(s.handleListMigrations))
	s.mux.HandleFunc("POST /api/v1/migrations", s.requireAuth(s.handleCreateMigration))
	s.mux.HandleFunc("GET /api/v1/migrations/{id}", s.requireAuth(s.handleGetMigration))
	s.mux.HandleFunc("POST /api/v1/migrations/{id}/cancel", s.requireAuth(s.handleCancelMigration))
	s.mux.HandleFunc("DELETE /api/v1/migrations/{id}", s.requireAuth(s.handleDeleteMigration))

	// Share links management
	s.mux.HandleFunc("GET /api/v1/shares", s.requireAuth(s.handleListShares))
	s.mux.HandleFunc("POST /api/v1/buckets/{name}/shares", s.requireAuth(s.handleCreateShare))
	s.mux.HandleFunc("DELETE /api/v1/shares/{id}", s.requireAuth(s.handleDeleteShare))

	// Buckets & Configs
	s.mux.HandleFunc("GET /api/v1/buckets", s.requireAuth(s.handleListBuckets))
	s.mux.HandleFunc("POST /api/v1/buckets", s.requireAuth(s.handleCreateBucket))
	s.mux.HandleFunc("GET /api/v1/buckets/{name}", s.requireAuth(s.handleGetBucket))
	s.mux.HandleFunc("PATCH /api/v1/buckets/{name}", s.requireAuth(s.handleUpdateBucket))
	s.mux.HandleFunc("DELETE /api/v1/buckets/{name}", s.requireAuth(s.handleDeleteBucket))
	s.mux.HandleFunc("GET /api/v1/buckets/{name}/policy", s.requireAuth(s.handleGetBucketPolicy))
	s.mux.HandleFunc("PUT /api/v1/buckets/{name}/policy", s.requireAuth(s.handlePutBucketPolicy))
	s.mux.HandleFunc("DELETE /api/v1/buckets/{name}/policy", s.requireAuth(s.handleDeleteBucketPolicy))
	s.mux.HandleFunc("GET /api/v1/buckets/{name}/cors", s.requireAuth(s.handleGetBucketCORS))
	s.mux.HandleFunc("PUT /api/v1/buckets/{name}/cors", s.requireAuth(s.handlePutBucketCORS))
	s.mux.HandleFunc("DELETE /api/v1/buckets/{name}/cors", s.requireAuth(s.handleDeleteBucketCORS))
	s.mux.HandleFunc("GET /api/v1/buckets/{name}/lifecycle", s.requireAuth(s.handleGetBucketLifecycle))
	s.mux.HandleFunc("PUT /api/v1/buckets/{name}/lifecycle", s.requireAuth(s.handlePutBucketLifecycle))
	s.mux.HandleFunc("DELETE /api/v1/buckets/{name}/lifecycle", s.requireAuth(s.handleDeleteBucketLifecycle))
	s.mux.HandleFunc("GET /api/v1/buckets/{name}/website", s.requireAuth(s.handleGetBucketWebsite))
	s.mux.HandleFunc("PUT /api/v1/buckets/{name}/website", s.requireAuth(s.handlePutBucketWebsite))
	s.mux.HandleFunc("DELETE /api/v1/buckets/{name}/website", s.requireAuth(s.handleDeleteBucketWebsite))
	s.mux.HandleFunc("GET /api/v1/buckets/{name}/domains", s.requireAuth(s.handleListBucketDomains))
	s.mux.HandleFunc("POST /api/v1/buckets/{name}/domains", s.requireAuth(s.handleCreateBucketDomain))
	s.mux.HandleFunc("PATCH /api/v1/buckets/{name}/domains/{id}", s.requireAuth(s.handleUpdateBucketDomain))
	s.mux.HandleFunc("POST /api/v1/buckets/{name}/domains/{id}/verify", s.requireAuth(s.handleVerifyBucketDomain))
	s.mux.HandleFunc("DELETE /api/v1/buckets/{name}/domains/{id}", s.requireAuth(s.handleDeleteBucketDomain))
	s.mux.HandleFunc("GET /api/v1/buckets/{name}/webhooks", s.requireAuth(s.handleGetBucketWebhooks))
	s.mux.HandleFunc("PUT /api/v1/buckets/{name}/webhooks", s.requireAuth(s.handlePutBucketWebhooks))
	s.mux.HandleFunc("GET /api/v1/buckets/{name}/webhooks/deliveries", s.requireAuth(s.handleListBucketWebhookDeliveries))
	s.mux.HandleFunc("POST /api/v1/buckets/{name}/webhooks/deliveries/{id}/retry", s.requireAuth(s.handleRetryBucketWebhookDelivery))
	s.mux.HandleFunc("GET /api/v1/buckets/{name}/object-lock", s.requireAuth(s.handleGetBucketObjectLock))
	s.mux.HandleFunc("PUT /api/v1/buckets/{name}/object-lock", s.requireAuth(s.handlePutBucketObjectLock))
	s.mux.HandleFunc("GET /api/v1/buckets/{name}/replication", s.requireAuth(s.handleListBucketReplication))
	s.mux.HandleFunc("POST /api/v1/buckets/{name}/replication", s.requireAuth(s.handleCreateBucketReplication))
	s.mux.HandleFunc("DELETE /api/v1/buckets/{name}/replication/{id}", s.requireAuth(s.handleDeleteBucketReplication))
	s.mux.HandleFunc("POST /api/v1/buckets/{name}/replication/{id}/sync", s.requireAuth(s.handleSyncBucketReplication))

	// Objects & Batch Ops
	s.mux.HandleFunc("GET /api/v1/objects/search", s.requireAuth(s.handleSearchObjects))
	s.mux.HandleFunc("GET /api/v1/buckets/{name}/objects", s.requireAuth(s.handleListObjects))
	s.mux.HandleFunc("GET /api/v1/buckets/{name}/versions", s.requireAuth(s.handleListVersions))
	s.mux.HandleFunc("POST /api/v1/buckets/{name}/objects/upload", s.requireAuth(s.handleUploadObject))
	s.mux.HandleFunc("GET /api/v1/buckets/{name}/objects/download", s.requireAuth(s.handleDownloadObject))
	s.mux.HandleFunc("GET /api/v1/buckets/{name}/objects/thumbnail", s.requireAuth(s.handleObjectThumbnail))
	s.mux.HandleFunc("DELETE /api/v1/buckets/{name}/objects", s.requireAuth(s.handleDeleteObject))
	s.mux.HandleFunc("POST /api/v1/buckets/{name}/objects/presign", s.requireAuth(s.handlePresignObject))
	s.mux.HandleFunc("POST /api/v1/buckets/{name}/objects/folder", s.requireAuth(s.handleCreateFolder))
	s.mux.HandleFunc("POST /api/v1/buckets/{name}/objects/restore", s.requireAuth(s.handleRestoreVersion))
	s.mux.HandleFunc("POST /api/v1/buckets/{name}/objects/move", s.requireAuth(s.handleMoveObject))
	s.mux.HandleFunc("POST /api/v1/buckets/{name}/objects/batch-delete", s.requireAuth(s.handleBatchDeleteObjects))
	s.mux.HandleFunc("POST /api/v1/buckets/{name}/objects/batch-download", s.requireAuth(s.handleBatchDownloadObjects))
	s.mux.HandleFunc("GET /api/v1/buckets/{name}/objects/tags", s.requireAuth(s.handleGetObjectTags))
	s.mux.HandleFunc("PUT /api/v1/buckets/{name}/objects/tags", s.requireAuth(s.handlePutObjectTags))
	s.mux.HandleFunc("PUT /api/v1/buckets/{name}/objects/metadata", s.requireAuth(s.handleUpdateObjectMetadata))
	s.mux.HandleFunc("PUT /api/v1/buckets/{name}/objects/legal-hold", s.requireAuth(s.handleUpdateObjectLegalHold))
	s.mux.HandleFunc("PUT /api/v1/buckets/{name}/objects/retention", s.requireAuth(s.handleUpdateObjectRetention))

	// Multipart upload via console
	s.mux.HandleFunc("POST /api/v1/buckets/{name}/multipart/init", s.requireAuth(s.handleMultipartInit))
	s.mux.HandleFunc("PUT /api/v1/buckets/{name}/multipart/{uploadId}/parts/{partNumber}", s.requireAuth(s.handleMultipartPart))
	s.mux.HandleFunc("POST /api/v1/buckets/{name}/multipart/{uploadId}/complete", s.requireAuth(s.handleMultipartComplete))
	s.mux.HandleFunc("DELETE /api/v1/buckets/{name}/multipart/{uploadId}", s.requireAuth(s.handleMultipartAbort))

	// Access Keys
	s.mux.HandleFunc("GET /api/v1/access-keys", s.requireAuth(s.handleListAccessKeys))
	s.mux.HandleFunc("POST /api/v1/access-keys", s.requireAuth(s.handleCreateAccessKey))
	s.mux.HandleFunc("PATCH /api/v1/access-keys/{id}", s.requireAuth(s.handleUpdateAccessKey))
	s.mux.HandleFunc("DELETE /api/v1/access-keys/{id}", s.requireAuth(s.handleDeleteAccessKey))

	// Audit Logs
	s.mux.HandleFunc("GET /api/v1/audit-logs", s.requireAuth(s.handleListAuditLogs))

	// Billing, Plans & Payments (org-scoped RBAC)
	s.mux.HandleFunc("GET /api/v1/billing/summary", s.requireAuth(s.handleBillingSummary))
	s.mux.HandleFunc("PATCH /api/v1/billing/profile", s.requireAuth(s.handleBillingUpdateProfile))
	s.mux.HandleFunc("POST /api/v1/billing/plan", s.requireAuth(s.handleBillingChangePlan))
	s.mux.HandleFunc("GET /api/v1/billing/usage.csv", s.requireAuth(s.handleBillingUsageCSV))
	s.mux.HandleFunc("GET /api/v1/billing/plans", s.requireAuth(s.handleBillingListPlans))
	s.mux.HandleFunc("GET /api/v1/billing/invoices", s.requireAuth(s.handleBillingListInvoices))
	s.mux.HandleFunc("GET /api/v1/billing/invoices.csv", s.requireAuth(s.handleBillingInvoicesCSV))
	s.mux.HandleFunc("GET /api/v1/billing/invoices/{id}", s.requireAuth(s.handleBillingGetInvoice))
	s.mux.HandleFunc("GET /api/v1/billing/invoices/{id}/html", s.requireAuth(s.handleBillingInvoiceHTML))
	s.mux.HandleFunc("POST /api/v1/billing/invoices/{id}/pay", s.requireAuth(s.handleCreateInvoicePayment))
	s.mux.HandleFunc("GET /api/v1/billing/invoices/{id}/payments", s.requireAuth(s.handleListInvoicePayments))
	s.mux.HandleFunc("POST /api/v1/billing/payments/{txId}/simulate-confirm", s.requireAuth(s.handleSimulatePaymentConfirm))
	s.mux.HandleFunc("GET /api/v1/billing/credits", s.requireAuth(s.handleBillingListCredits))

	// Users, Billing Admin & System Maintenance (admin only)
	s.mux.HandleFunc("GET /api/v1/users", s.requireAdmin(s.handleListUsers))
	s.mux.HandleFunc("POST /api/v1/users", s.requireAdmin(s.handleCreateUser))
	s.mux.HandleFunc("PATCH /api/v1/users/{id}", s.requireAdmin(s.handleUpdateUser))
	s.mux.HandleFunc("DELETE /api/v1/users/{id}", s.requireAdmin(s.handleDeleteUser))
	s.mux.HandleFunc("GET /api/v1/admin/billing/overview", s.requireAdmin(s.handleAdminBillingOverview))
	s.mux.HandleFunc("GET /api/v1/admin/billing/plans", s.requireAdmin(s.handleAdminBillingListPlans))
	s.mux.HandleFunc("POST /api/v1/admin/billing/plans", s.requireAdmin(s.handleAdminBillingCreatePlan))
	s.mux.HandleFunc("PATCH /api/v1/admin/billing/plans/{id}", s.requireAdmin(s.handleAdminBillingUpdatePlan))
	s.mux.HandleFunc("DELETE /api/v1/admin/billing/plans/{id}", s.requireAdmin(s.handleAdminBillingDeletePlan))
	s.mux.HandleFunc("GET /api/v1/admin/billing/accounts", s.requireAdmin(s.handleAdminBillingListAccounts))
	s.mux.HandleFunc("PATCH /api/v1/admin/billing/accounts/{userId}", s.requireAdmin(s.handleAdminBillingUpdateAccount))
	s.mux.HandleFunc("POST /api/v1/admin/billing/accounts/{userId}/credits", s.requireAdmin(s.handleAdminBillingAdjustCredits))
	s.mux.HandleFunc("GET /api/v1/admin/billing/invoices", s.requireAdmin(s.handleAdminBillingListInvoices))
	s.mux.HandleFunc("POST /api/v1/admin/billing/invoices/generate", s.requireAdmin(s.handleAdminBillingGenerateInvoices))
	s.mux.HandleFunc("POST /api/v1/admin/billing/invoices/{id}/pay", s.requireAdmin(s.handleAdminBillingPayInvoice))
	s.mux.HandleFunc("POST /api/v1/admin/billing/invoices/{id}/void", s.requireAdmin(s.handleAdminBillingVoidInvoice))
	s.mux.HandleFunc("POST /api/v1/admin/billing/snapshot", s.requireAdmin(s.handleAdminBillingSnapshot))
	s.mux.HandleFunc("POST /api/v1/admin/billing/check-overdue", s.requireAdmin(s.handleAdminBillingCheckOverdue))
	s.mux.HandleFunc("GET /api/v1/admin/billing/webhooks", s.requireAdmin(s.handleAdminBillingListWebhooks))
	s.mux.HandleFunc("POST /api/v1/admin/billing/webhooks", s.requireAdmin(s.handleAdminBillingCreateWebhook))
	s.mux.HandleFunc("PATCH /api/v1/admin/billing/webhooks/{id}", s.requireAdmin(s.handleAdminBillingUpdateWebhook))
	s.mux.HandleFunc("DELETE /api/v1/admin/billing/webhooks/{id}", s.requireAdmin(s.handleAdminBillingDeleteWebhook))
	s.mux.HandleFunc("GET /api/v1/admin/billing/webhooks/deliveries", s.requireAdmin(s.handleAdminBillingListWebhookDeliveries))
	s.mux.HandleFunc("POST /api/v1/admin/billing/webhooks/deliveries/{id}/retry", s.requireAdmin(s.handleAdminBillingRetryWebhookDelivery))
	s.mux.HandleFunc("GET /api/v1/admin/system/health", s.requireAdmin(s.handleSystemHealth))
	s.mux.HandleFunc("POST /api/v1/admin/maintenance/lifecycle", s.requireAdmin(s.handleRunLifecycle))
	s.mux.HandleFunc("POST /api/v1/admin/maintenance/gc", s.requireAdmin(s.handleRunGC))
	s.mux.HandleFunc("POST /api/v1/admin/maintenance/scrub", s.requireAdmin(s.handleRunScrub))

	// Embedded SPA static files
	s.mux.HandleFunc("/", s.handleSPA)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if s.pool != nil {
		if err := s.pool.Ping(r.Context()); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "error", "error": "database unreachable"})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleSPA(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeJSONError(w, http.StatusNotFound, "endpoint não encontrado")
		return
	}
	clean := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if clean == "" {
		clean = "index.html"
	}
	if _, err := fs.Stat(s.static, clean); err != nil {
		clean = "index.html"
	}
	if clean == "index.html" {
		w.Header().Set("Cache-Control", "no-cache")
	}
	http.ServeFileFS(w, r, s.static, clean)
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
			user, err := s.svc.Users.GetSessionUser(r.Context(), crypto.HashToken(c.Value))
			if err != nil {
				writeJSONError(w, http.StatusUnauthorized, "sessão inválida ou expirada")
				return
			}
			ctx := context.WithValue(r.Context(), userContextKey, user)
			next(w, r.WithContext(ctx))
			return
		}
		auth := r.Header.Get("Authorization")
		if raw, ok := strings.CutPrefix(auth, "Bearer "); ok {
			token := strings.TrimSpace(raw)
			if token == "" {
				w.Header().Set("WWW-Authenticate", "Bearer")
				writeJSONError(w, http.StatusUnauthorized, "autenticação necessária")
				return
			}
			if s.svc.Cfg.OIDCEnabled() && strings.Count(token, ".") == 2 {
				user, err := s.authenticateOIDCBearer(r.Context(), token)
				if err != nil {
					w.Header().Set("WWW-Authenticate", "Bearer")
					writeJSONError(w, http.StatusUnauthorized, "token inválido ou expirado")
					return
				}
				ctx := context.WithValue(r.Context(), userContextKey, user)
				next(w, r.WithContext(ctx))
				return
			}
			user, err := s.svc.Users.GetSessionUser(r.Context(), crypto.HashToken(token))
			if err != nil {
				w.Header().Set("WWW-Authenticate", "Bearer")
				writeJSONError(w, http.StatusUnauthorized, "sessão inválida ou expirada")
				return
			}
			ctx := context.WithValue(r.Context(), userContextKey, user)
			next(w, r.WithContext(ctx))
			return
		}
		writeJSONError(w, http.StatusUnauthorized, "autenticação necessária")
	}
}

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		u := currentUser(r)
		if u == nil || u.Role != model.RoleAdmin {
			writeJSONError(w, http.StatusForbidden, "acesso restrito a administradores")
			return
		}
		next(w, r)
	})
}

func currentUser(r *http.Request) *model.User {
	u, _ := r.Context().Value(userContextKey).(*model.User)
	return u
}

func extractSessionToken(r *http.Request) string {
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		return c.Value
	}
	auth := r.Header.Get("Authorization")
	if strings.HasPrefix(auth, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
	}
	return ""
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func decodeJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 2<<20))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}
