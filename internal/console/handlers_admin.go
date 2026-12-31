package console

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/policy"
	"github.com/davidkukert/kloud/internal/repo"
	"github.com/davidkukert/kloud/internal/service"
)

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if s.svc.Metrics == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(s.svc.Metrics.RenderPrometheus(r.Context())))
}

func (s *Server) handleSystemHealth(w http.ResponseWriter, r *http.Request) {
	disk, _ := s.svc.Store.DiskUsage()
	stats, _ := s.svc.Buckets.GetStats(r.Context(), currentUser(r))
	var uptime float64
	if s.svc.Metrics != nil {
		uptime = s.svc.Metrics.UptimeSeconds()
	}
	var lastLC *model.LifecycleReport
	var lastGC *model.GCReport
	if s.lifecycle != nil {
		lastLC, lastGC = s.lifecycle.LastReports()
	}
	writeJSON(w, http.StatusOK, model.SystemHealth{
		Status:        "ok",
		UptimeSeconds: uptime,
		Disk:          disk,
		Stats:         stats,
		LastLifecycle: lastLC,
		LastGC:        lastGC,
	})
}

func (s *Server) handleRunLifecycle(w http.ResponseWriter, r *http.Request) {
	if s.lifecycle == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "worker de lifecycle indisponível")
		return
	}
	rep, err := s.lifecycle.RunLifecycleOnce(r.Context(), nowUTC())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao executar lifecycle: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleRunGC(w http.ResponseWriter, r *http.Request) {
	if s.lifecycle == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "garbage collector indisponível")
		return
	}
	rep, err := s.lifecycle.RunGCOnce(r.Context(), s.svc.Cfg.GCGracePeriod)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao executar GC: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleListAuditLogs(w http.ResponseWriter, r *http.Request) {
	if s.svc.Audit == nil {
		writeJSON(w, http.StatusOK, map[string]any{"logs": []model.AuditLog{}})
		return
	}
	user := currentUser(r)
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))

	filter := model.AuditFilter{
		Source:     strings.TrimSpace(q.Get("source")),
		BucketName: strings.TrimSpace(q.Get("bucket")),
		Action:     strings.TrimSpace(q.Get("action")),
		Limit:      limit,
		Offset:     offset,
	}
	if user.Role != model.RoleAdmin {
		filter.OwnerUserID = &user.ID
		buckets, err := s.svc.Buckets.ListBuckets(r.Context(), &user.ID)
		if err == nil {
			for _, b := range buckets {
				filter.BucketNames = append(filter.BucketNames, b.Name)
			}
		}
	}
	logs, err := s.svc.Audit.ListAuditLogs(r.Context(), filter)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao consultar auditoria")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"logs": logs})
}

/* ========== Bucket Policy, CORS & Lifecycle Console Endpoints ========== */

func (s *Server) handleGetBucketPolicy(w http.ResponseWriter, r *http.Request) {
	b, ok := s.loadManagedBucket(w, r)
	if !ok {
		return
	}
	if len(b.PolicyJSON) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"policy": nil})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"policy": json.RawMessage(b.PolicyJSON)})
}

func (s *Server) handlePutBucketPolicy(w http.ResponseWriter, r *http.Request) {
	b, ok := s.loadManagedBucket(w, r)
	if !ok {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 256*1024))
	if err != nil || len(raw) == 0 {
		writeJSONError(w, http.StatusBadRequest, "política JSON obrigatória")
		return
	}
	if _, err := policy.ParseAndValidate(raw, b.Name); err != nil {
		writeJSONError(w, http.StatusBadRequest, "política inválida: "+err.Error())
		return
	}
	if err := s.svc.Buckets.UpdateBucketPolicy(r.Context(), b.ID, json.RawMessage(raw)); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao salvar política")
		return
	}
	s.recordConsoleAudit(r, "PutBucketPolicy", b.Name, "", http.StatusOK)
	writeJSON(w, http.StatusOK, map[string]string{"status": "saved"})
}

func (s *Server) handleDeleteBucketPolicy(w http.ResponseWriter, r *http.Request) {
	b, ok := s.loadManagedBucket(w, r)
	if !ok {
		return
	}
	if err := s.svc.Buckets.UpdateBucketPolicy(r.Context(), b.ID, nil); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao remover política")
		return
	}
	s.recordConsoleAudit(r, "DeleteBucketPolicy", b.Name, "", http.StatusOK)
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleGetBucketCORS(w http.ResponseWriter, r *http.Request) {
	b, ok := s.loadManagedBucket(w, r)
	if !ok {
		return
	}
	if len(b.CORSJSON) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"rules": []model.CORSRule{}})
		return
	}
	var rules []model.CORSRule
	_ = json.Unmarshal(b.CORSJSON, &rules)
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules})
}

func (s *Server) handlePutBucketCORS(w http.ResponseWriter, r *http.Request) {
	b, ok := s.loadManagedBucket(w, r)
	if !ok {
		return
	}
	var req struct {
		Rules []model.CORSRule `json:"rules"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "regras CORS inválidas")
		return
	}
	for _, rl := range req.Rules {
		if len(rl.AllowedOrigins) == 0 || len(rl.AllowedMethods) == 0 {
			writeJSONError(w, http.StatusBadRequest, "cada regra CORS exige ao menos uma origem e um método")
			return
		}
	}
	var raw json.RawMessage
	if len(req.Rules) > 0 {
		data, _ := json.Marshal(req.Rules)
		raw = data
	}
	if err := s.svc.Buckets.UpdateBucketCORS(r.Context(), b.ID, raw); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao salvar CORS")
		return
	}
	s.recordConsoleAudit(r, "PutBucketCORS", b.Name, "", http.StatusOK)
	writeJSON(w, http.StatusOK, map[string]string{"status": "saved"})
}

func (s *Server) handleDeleteBucketCORS(w http.ResponseWriter, r *http.Request) {
	b, ok := s.loadManagedBucket(w, r)
	if !ok {
		return
	}
	if err := s.svc.Buckets.UpdateBucketCORS(r.Context(), b.ID, nil); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao remover CORS")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleGetBucketLifecycle(w http.ResponseWriter, r *http.Request) {
	b, ok := s.loadManagedBucket(w, r)
	if !ok {
		return
	}
	if len(b.LifecycleJSON) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"rules": []model.LifecycleRule{}})
		return
	}
	var rules []model.LifecycleRule
	_ = json.Unmarshal(b.LifecycleJSON, &rules)
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules})
}

func (s *Server) handlePutBucketLifecycle(w http.ResponseWriter, r *http.Request) {
	b, ok := s.loadManagedBucket(w, r)
	if !ok {
		return
	}
	var req struct {
		Rules []model.LifecycleRule `json:"rules"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "regras de lifecycle inválidas")
		return
	}
	for i := range req.Rules {
		if req.Rules[i].Status == "" {
			req.Rules[i].Status = "Enabled"
		}
		if req.Rules[i].Status != "Enabled" && req.Rules[i].Status != "Disabled" {
			writeJSONError(w, http.StatusBadRequest, "status deve ser Enabled ou Disabled")
			return
		}
	}
	var raw json.RawMessage
	if len(req.Rules) > 0 {
		data, _ := json.Marshal(req.Rules)
		raw = data
	}
	if err := s.svc.Buckets.UpdateBucketLifecycle(r.Context(), b.ID, raw); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao salvar lifecycle")
		return
	}
	s.recordConsoleAudit(r, "PutBucketLifecycle", b.Name, "", http.StatusOK)
	writeJSON(w, http.StatusOK, map[string]string{"status": "saved"})
}

func (s *Server) handleDeleteBucketLifecycle(w http.ResponseWriter, r *http.Request) {
	b, ok := s.loadManagedBucket(w, r)
	if !ok {
		return
	}
	if err := s.svc.Buckets.UpdateBucketLifecycle(r.Context(), b.ID, nil); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao remover lifecycle")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) loadManagedBucket(w http.ResponseWriter, r *http.Request) (*model.Bucket, bool) {
	user := currentUser(r)
	name := r.PathValue("name")
	b, err := s.svc.Buckets.GetBucketByName(r.Context(), name)
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "bucket não encontrado")
		} else {
			writeJSONError(w, http.StatusInternalServerError, "falha ao buscar bucket")
		}
		return nil, false
	}
	if !service.CanManageBucket(user, b) {
		writeJSONError(w, http.StatusForbidden, "sem permissão para gerenciar este bucket")
		return nil, false
	}
	return b, true
}

func (s *Server) recordConsoleAudit(r *http.Request, action, bucket, key string, status int) {
	u := currentUser(r)
	entry := &model.AuditLog{
		ActorUsername: "anonymous",
		Source:        model.AuditSourceConsole,
		Action:        action,
		BucketName:    bucket,
		ObjectKey:     key,
		StatusCode:    status,
		RemoteIP:      r.RemoteAddr,
	}
	if u != nil {
		entry.ActorUserID = &u.ID
		entry.ActorUsername = u.Username
	}
	s.svc.RecordAudit(r.Context(), entry)
}
