package console

import (
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"path"
	"strings"

	"github.com/davidkukert/kloud/internal/crypto"
	"github.com/davidkukert/kloud/internal/lifecycle"
	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/service"
	"github.com/davidkukert/kloud/web"
	"github.com/jackc/pgx/v5/pgxpool"
)

const sessionCookieName = "kloud_session"

type contextKey int

const userContextKey contextKey = 1

// Server serves the web console SPA, /api/v1 JSON API, /healthz, and optional Prometheus /metrics.
type Server struct {
	svc       *service.StorageService
	pool      *pgxpool.Pool
	lifecycle *lifecycle.Worker
	mux       *http.ServeMux
	static    fs.FS
}

func NewServer(svc *service.StorageService, pool *pgxpool.Pool, lcWorkers ...*lifecycle.Worker) *Server {
	var lw *lifecycle.Worker
	if len(lcWorkers) > 0 {
		lw = lcWorkers[0]
	}
	s := &Server{
		svc:       svc,
		pool:      pool,
		lifecycle: lw,
		mux:       http.NewServeMux(),
		static:    web.StaticFS(),
	}
	s.routes()
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	w.Header().Set("Referrer-Policy", "same-origin")
	s.mux.ServeHTTP(w, r)
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /healthz", s.handleHealth)
	if s.svc.Cfg.MetricsEnabled {
		s.mux.HandleFunc("GET /metrics", s.handleMetrics)
	}

	// Auth & Stats
	s.mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	s.mux.HandleFunc("POST /api/v1/auth/logout", s.handleLogout)
	s.mux.HandleFunc("GET /api/v1/auth/me", s.requireAuth(s.handleMe))
	s.mux.HandleFunc("GET /api/v1/stats", s.requireAuth(s.handleStats))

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

	// Objects & Batch Ops
	s.mux.HandleFunc("GET /api/v1/buckets/{name}/objects", s.requireAuth(s.handleListObjects))
	s.mux.HandleFunc("GET /api/v1/buckets/{name}/versions", s.requireAuth(s.handleListVersions))
	s.mux.HandleFunc("POST /api/v1/buckets/{name}/objects/upload", s.requireAuth(s.handleUploadObject))
	s.mux.HandleFunc("GET /api/v1/buckets/{name}/objects/download", s.requireAuth(s.handleDownloadObject))
	s.mux.HandleFunc("DELETE /api/v1/buckets/{name}/objects", s.requireAuth(s.handleDeleteObject))
	s.mux.HandleFunc("POST /api/v1/buckets/{name}/objects/presign", s.requireAuth(s.handlePresignObject))
	s.mux.HandleFunc("POST /api/v1/buckets/{name}/objects/folder", s.requireAuth(s.handleCreateFolder))
	s.mux.HandleFunc("POST /api/v1/buckets/{name}/objects/restore", s.requireAuth(s.handleRestoreVersion))
	s.mux.HandleFunc("POST /api/v1/buckets/{name}/objects/move", s.requireAuth(s.handleMoveObject))
	s.mux.HandleFunc("POST /api/v1/buckets/{name}/objects/batch-delete", s.requireAuth(s.handleBatchDeleteObjects))
	s.mux.HandleFunc("POST /api/v1/buckets/{name}/objects/batch-download", s.requireAuth(s.handleBatchDownloadObjects))
	s.mux.HandleFunc("GET /api/v1/buckets/{name}/objects/tags", s.requireAuth(s.handleGetObjectTags))
	s.mux.HandleFunc("PUT /api/v1/buckets/{name}/objects/tags", s.requireAuth(s.handlePutObjectTags))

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

	// Users & System Maintenance (admin only)
	s.mux.HandleFunc("GET /api/v1/users", s.requireAdmin(s.handleListUsers))
	s.mux.HandleFunc("POST /api/v1/users", s.requireAdmin(s.handleCreateUser))
	s.mux.HandleFunc("PATCH /api/v1/users/{id}", s.requireAdmin(s.handleUpdateUser))
	s.mux.HandleFunc("DELETE /api/v1/users/{id}", s.requireAdmin(s.handleDeleteUser))
	s.mux.HandleFunc("GET /api/v1/admin/system/health", s.requireAdmin(s.handleSystemHealth))
	s.mux.HandleFunc("POST /api/v1/admin/maintenance/lifecycle", s.requireAdmin(s.handleRunLifecycle))
	s.mux.HandleFunc("POST /api/v1/admin/maintenance/gc", s.requireAdmin(s.handleRunGC))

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
		token := extractSessionToken(r)
		if token == "" {
			writeJSONError(w, http.StatusUnauthorized, "autenticação necessária")
			return
		}
		user, err := s.svc.Users.GetSessionUser(r.Context(), crypto.HashToken(token))
		if err != nil {
			writeJSONError(w, http.StatusUnauthorized, "sessão inválida ou expirada")
			return
		}
		ctx := context.WithValue(r.Context(), userContextKey, user)
		next(w, r.WithContext(ctx))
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
