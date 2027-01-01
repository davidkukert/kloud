package console

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/davidkukert/kloud/internal/crypto"
	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/netutil"
	"github.com/davidkukert/kloud/internal/policy"
	"github.com/davidkukert/kloud/internal/repo"
	"github.com/google/uuid"
)

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if s.svc.Metrics == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if tok := s.svc.Cfg.MetricsToken; tok != "" {
		if bearer, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
			if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(bearer)), []byte(tok)) == 1 {
				w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(s.svc.Metrics.RenderPrometheus(r.Context())))
				return
			}
		}
	}
	var authed *model.User
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		if u, uerr := s.svc.Users.GetSessionUser(r.Context(), crypto.HashToken(c.Value)); uerr == nil {
			authed = u
		}
	} else if raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		token := strings.TrimSpace(raw)
		if token != "" {
			if s.svc.Cfg.OIDCEnabled() && strings.Count(token, ".") == 2 {
				if u, uerr := s.authenticateOIDCBearer(r.Context(), token); uerr == nil {
					authed = u
				}
			} else if u, uerr := s.svc.Users.GetSessionUser(r.Context(), crypto.HashToken(token)); uerr == nil {
				authed = u
			}
		}
	}
	if authed == nil {
		writeJSONError(w, http.StatusUnauthorized, "autenticação necessária para acessar métricas")
		return
	}
	if authed.Role != model.RoleAdmin {
		writeJSONError(w, http.StatusForbidden, "acesso restrito a administradores")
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
	var lastScrub *model.ScrubReport
	if s.lifecycle != nil {
		lastLC, lastGC = s.lifecycle.LastReports()
		lastScrub = s.lifecycle.LastScrubReport()
	}
	writeJSON(w, http.StatusOK, model.SystemHealth{
		Status:        "ok",
		UptimeSeconds: uptime,
		Disk:          disk,
		Stats:         stats,
		LastLifecycle: lastLC,
		LastGC:        lastGC,
		LastScrub:     lastScrub,
	})
}

func (s *Server) handleRunLifecycle(w http.ResponseWriter, r *http.Request) {
	if s.lifecycle == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "worker de lifecycle indisponível")
		return
	}
	rep, err := s.lifecycle.RunLifecycleOnce(r.Context(), nowUTC())
	if err != nil {
		slog.Error("falha ao executar lifecycle", "err", err)
		writeJSONError(w, http.StatusInternalServerError, "falha ao executar lifecycle")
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
		slog.Error("falha ao executar GC", "err", err)
		writeJSONError(w, http.StatusInternalServerError, "falha ao executar GC")
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleRunScrub(w http.ResponseWriter, r *http.Request) {
	if s.lifecycle == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "verificador de integridade indisponível")
		return
	}
	rep, err := s.lifecycle.RunScrubOnce(r.Context())
	if err != nil {
		slog.Error("falha ao executar verificação de integridade", "err", err)
		writeJSONError(w, http.StatusInternalServerError, "falha ao executar verificação de integridade")
		return
	}
	s.recordConsoleAudit(r, "RunScrub", "", "", http.StatusOK)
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
		buckets, err := s.svc.Buckets.ListBucketsForUser(r.Context(), user.ID)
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

/* ========== Website, Webhooks, Object Lock & Replication ========== */

func (s *Server) handleGetBucketWebsite(w http.ResponseWriter, r *http.Request) {
	b, ok := s.loadManagedBucket(w, r)
	if !ok {
		return
	}
	var cfg *model.WebsiteConfig
	if len(b.WebsiteJSON) > 0 {
		var tmp model.WebsiteConfig
		if json.Unmarshal(b.WebsiteJSON, &tmp) == nil {
			cfg = &tmp
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"website":     cfg,
		"preview_url": s.svc.Cfg.ConsolePublicURL + "/web/" + b.Name + "/",
	})
}

func (s *Server) handlePutBucketWebsite(w http.ResponseWriter, r *http.Request) {
	b, ok := s.loadManagedBucket(w, r)
	if !ok {
		return
	}
	var cfg model.WebsiteConfig
	if err := decodeJSON(r, &cfg); err != nil || strings.TrimSpace(cfg.IndexDocument) == "" {
		writeJSONError(w, http.StatusBadRequest, "index_document é obrigatório")
		return
	}
	cfg.IndexDocument = strings.TrimSpace(cfg.IndexDocument)
	cfg.ErrorDocument = strings.TrimSpace(cfg.ErrorDocument)
	data, _ := json.Marshal(cfg)
	if err := s.svc.Buckets.UpdateBucketWebsite(r.Context(), b.ID, data); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao salvar site estático")
		return
	}
	s.recordConsoleAudit(r, "PutBucketWebsite", b.Name, "", http.StatusOK)
	writeJSON(w, http.StatusOK, map[string]any{
		"website":     cfg,
		"preview_url": s.svc.Cfg.ConsolePublicURL + "/web/" + b.Name + "/",
	})
}

func (s *Server) handleDeleteBucketWebsite(w http.ResponseWriter, r *http.Request) {
	b, ok := s.loadManagedBucket(w, r)
	if !ok {
		return
	}
	if err := s.svc.Buckets.UpdateBucketWebsite(r.Context(), b.ID, nil); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao desativar site estático")
		return
	}
	s.recordConsoleAudit(r, "DeleteBucketWebsite", b.Name, "", http.StatusOK)
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleGetBucketWebhooks(w http.ResponseWriter, r *http.Request) {
	b, ok := s.loadManagedBucket(w, r)
	if !ok {
		return
	}
	rules := []model.WebhookRule{}
	if len(b.WebhooksJSON) > 0 {
		_ = json.Unmarshal(b.WebhooksJSON, &rules)
	}
	masked := make([]model.WebhookRule, len(rules))
	for i, rule := range rules {
		hasSecret := rule.SecretEnc != "" || rule.Secret != ""
		rule.Secret = ""
		rule.SecretEnc = ""
		rule.HasSecret = hasSecret
		masked[i] = rule
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": masked})
}

func (s *Server) handlePutBucketWebhooks(w http.ResponseWriter, r *http.Request) {
	b, ok := s.loadManagedBucket(w, r)
	if !ok {
		return
	}
	var req struct {
		Rules []model.WebhookRule `json:"rules"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "regras de webhook inválidas")
		return
	}
	existingByID := make(map[string]model.WebhookRule)
	if len(b.WebhooksJSON) > 0 {
		var oldRules []model.WebhookRule
		if json.Unmarshal(b.WebhooksJSON, &oldRules) == nil {
			for _, old := range oldRules {
				if old.ID != "" {
					existingByID[old.ID] = old
				}
			}
		}
	}
	stored := make([]model.WebhookRule, len(req.Rules))
	masked := make([]model.WebhookRule, len(req.Rules))
	for i, rule := range req.Rules {
		rule.URL = strings.TrimSpace(rule.URL)
		if err := netutil.ValidateExternalURL(rule.URL, s.svc.Cfg.AllowPrivateTargets); err != nil {
			writeJSONError(w, http.StatusBadRequest, "URL de webhook inválida ou não permitida pela política de rede")
			return
		}
		if rule.ID == "" {
			rule.ID = uuid.New().String()[:8]
		}
		if len(rule.Events) == 0 {
			rule.Events = []string{"s3:ObjectCreated:*", "s3:ObjectRemoved:*"}
		}
		secretPlain := rule.Secret
		rule.Secret = ""
		rule.SecretEnc = ""
		rule.HasSecret = false
		if secretPlain != "" {
			enc, err := s.svc.Cipher.Encrypt(secretPlain)
			if err != nil {
				writeJSONError(w, http.StatusInternalServerError, "falha ao proteger segredo do webhook")
				return
			}
			rule.SecretEnc = enc
		} else if old, ok := existingByID[rule.ID]; ok {
			if old.SecretEnc != "" {
				rule.SecretEnc = old.SecretEnc
			} else if old.Secret != "" {
				if enc, err := s.svc.Cipher.Encrypt(old.Secret); err == nil {
					rule.SecretEnc = enc
				}
			}
		}
		stored[i] = rule
		m := rule
		m.HasSecret = rule.SecretEnc != ""
		m.SecretEnc = ""
		masked[i] = m
	}
	var raw json.RawMessage
	if len(stored) > 0 {
		data, _ := json.Marshal(stored)
		raw = data
	}
	if err := s.svc.Buckets.UpdateBucketWebhooks(r.Context(), b.ID, raw); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao salvar webhooks")
		return
	}
	s.recordConsoleAudit(r, "PutBucketWebhooks", b.Name, "", http.StatusOK)
	writeJSON(w, http.StatusOK, map[string]any{"rules": masked})
}

func parseWebhookDeliveryFilter(r *http.Request) (model.WebhookDeliveryFilter, error) {
	q := r.URL.Query()
	status := strings.TrimSpace(strings.ToLower(q.Get("status")))
	if status != "" && status != model.WebhookDeliverySuccess && status != model.WebhookDeliveryFailed {
		return model.WebhookDeliveryFilter{}, errors.New("status inválido; use success ou failed")
	}
	limit := 50
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 || v > 200 {
			return model.WebhookDeliveryFilter{}, errors.New("limit deve estar entre 1 e 200")
		}
		limit = v
	}
	offset := 0
	if raw := strings.TrimSpace(q.Get("offset")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 0 {
			return model.WebhookDeliveryFilter{}, errors.New("offset inválido")
		}
		offset = v
	}
	return model.WebhookDeliveryFilter{
		WebhookID: strings.TrimSpace(q.Get("webhook_id")),
		Status:    status,
		EventName: strings.TrimSpace(q.Get("event")),
		Limit:     limit,
		Offset:    offset,
	}, nil
}

func (s *Server) handleListBucketWebhookDeliveries(w http.ResponseWriter, r *http.Request) {
	if s.svc.WebhookDeliveries == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "histórico de entregas indisponível")
		return
	}
	b, ok := s.loadManagedBucket(w, r)
	if !ok {
		return
	}
	filter, err := parseWebhookDeliveryFilter(r)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	filter.Kind = model.WebhookKindBucket
	filter.BucketID = &b.ID

	deliveries, err := s.svc.WebhookDeliveries.ListDeliveries(r.Context(), filter)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao listar entregas de webhook")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deliveries": deliveries})
}

func (s *Server) handleRetryBucketWebhookDelivery(w http.ResponseWriter, r *http.Request) {
	if s.svc.WebhookDeliveries == nil || s.svc.Events == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "serviço de webhooks indisponível")
		return
	}
	b, ok := s.loadManagedBucket(w, r)
	if !ok {
		return
	}
	deliveryID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "id de entrega inválido")
		return
	}
	orig, err := s.svc.WebhookDeliveries.GetDeliveryByID(r.Context(), deliveryID)
	if errors.Is(err, repo.ErrNotFound) || (err == nil && (orig.Kind != model.WebhookKindBucket || orig.BucketID == nil || *orig.BucketID != b.ID)) {
		writeJSONError(w, http.StatusNotFound, "entrega de webhook não encontrada")
		return
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao carregar entrega de webhook")
		return
	}

	var rules []model.WebhookRule
	if len(b.WebhooksJSON) > 0 {
		_ = json.Unmarshal(b.WebhooksJSON, &rules)
	}
	var matched *model.WebhookRule
	for i := range rules {
		if orig.WebhookID != "" && rules[i].ID == orig.WebhookID {
			matched = &rules[i]
			break
		}
	}
	if matched == nil && orig.WebhookID == "" {
		for i := range rules {
			if rules[i].URL == orig.TargetURL {
				matched = &rules[i]
				break
			}
		}
	}
	if matched == nil {
		writeJSONError(w, http.StatusBadRequest, "regra de webhook não encontrada na configuração atual do bucket")
		return
	}

	origID := orig.ID
	result := s.svc.Events.DeliverOnce(r.Context(), b.ID, b.Name, *matched, orig.EventName, orig.PayloadJSON, &origID)
	s.recordConsoleAudit(r, "RetryBucketWebhook", b.Name, orig.ID.String(), http.StatusOK)
	writeJSON(w, http.StatusOK, map[string]any{"delivery": result})
}

func (s *Server) handleGetBucketObjectLock(w http.ResponseWriter, r *http.Request) {
	b, ok := s.loadManagedBucket(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, model.ObjectLockConfig{
		Enabled:              b.ObjectLockEnabled,
		DefaultRetentionMode: b.DefaultRetentionMode,
		DefaultRetentionDays: b.DefaultRetentionDays,
	})
}

func (s *Server) handlePutBucketObjectLock(w http.ResponseWriter, r *http.Request) {
	b, ok := s.loadManagedBucket(w, r)
	if !ok {
		return
	}
	var req model.ObjectLockConfig
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "configuração Object Lock inválida")
		return
	}
	mode := strings.ToUpper(strings.TrimSpace(req.DefaultRetentionMode))
	days := req.DefaultRetentionDays
	if mode != "" {
		if mode != model.RetentionGovernance && mode != model.RetentionCompliance {
			writeJSONError(w, http.StatusBadRequest, "modo deve ser GOVERNANCE ou COMPLIANCE")
			return
		}
		if days < 1 {
			writeJSONError(w, http.StatusBadRequest, "dias de retenção devem ser >= 1")
			return
		}
	} else {
		days = 0
	}
	enabled := req.Enabled || b.ObjectLockEnabled
	if err := s.svc.Buckets.UpdateBucketObjectLock(r.Context(), b.ID, enabled, mode, days); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao salvar Object Lock")
		return
	}
	if enabled && b.VersioningStatus != model.VersioningEnabled {
		_ = s.svc.Buckets.UpdateBucketVersioning(r.Context(), b.ID, model.VersioningEnabled)
	}
	s.recordConsoleAudit(r, "PutBucketObjectLock", b.Name, "", http.StatusOK)
	writeJSON(w, http.StatusOK, model.ObjectLockConfig{
		Enabled:              enabled,
		DefaultRetentionMode: mode,
		DefaultRetentionDays: days,
	})
}

func (s *Server) handleListBucketReplication(w http.ResponseWriter, r *http.Request) {
	if s.svc.Replication == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "repositório de replicação indisponível")
		return
	}
	b, ok := s.loadManagedBucket(w, r)
	if !ok {
		return
	}
	rules, err := s.svc.Replication.ListRulesByBucket(r.Context(), b.ID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao listar regras de replicação")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules})
}

func (s *Server) handleCreateBucketReplication(w http.ResponseWriter, r *http.Request) {
	if s.svc.Replication == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "repositório de replicação indisponível")
		return
	}
	user := currentUser(r)
	b, ok := s.loadManagedBucket(w, r)
	if !ok {
		return
	}
	var req struct {
		Name             string `json:"name"`
		Prefix           string `json:"prefix"`
		DestType         string `json:"dest_type"`
		DestBucket       string `json:"dest_bucket"`
		DestEndpoint     string `json:"dest_endpoint"`
		DestRegion       string `json:"dest_region"`
		DestAccessKey    string `json:"dest_access_key"`
		DestSecretKey    string `json:"dest_secret_key"`
		ReplicateDeletes bool   `json:"replicate_deletes"`
		IsActive         *bool  `json:"is_active"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "requisição inválida")
		return
	}
	destType := strings.ToLower(strings.TrimSpace(req.DestType))
	if destType == "" {
		destType = "local"
	}
	if destType != "local" && destType != "s3" {
		writeJSONError(w, http.StatusBadRequest, "dest_type deve ser local ou s3")
		return
	}
	destBucket := strings.TrimSpace(req.DestBucket)
	if destBucket == "" {
		writeJSONError(w, http.StatusBadRequest, "dest_bucket é obrigatório")
		return
	}
	if destType == "local" && destBucket == b.Name {
		writeJSONError(w, http.StatusBadRequest, "o bucket de destino não pode ser igual ao de origem")
		return
	}
	if destType == "local" {
		dstBucket, err := s.svc.Buckets.GetBucketByName(r.Context(), destBucket)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "bucket de destino local não encontrado")
			return
		}
		if dstBucket.BillingOrgID() != b.BillingOrgID() {
			writeJSONError(w, http.StatusBadRequest, "replicação local exige que origem e destino pertençam à mesma organização")
			return
		}
		if !s.svc.CanWriteBucketCtx(r.Context(), user, dstBucket) {
			writeJSONError(w, http.StatusForbidden, "sem permissão para replicar para este bucket de destino")
			return
		}
	}
	destEndpoint := strings.TrimRight(strings.TrimSpace(req.DestEndpoint), "/")
	if destType == "s3" && destEndpoint != "" {
		if err := netutil.ValidateExternalURL(destEndpoint, s.svc.Cfg.AllowPrivateTargets); err != nil {
			writeJSONError(w, http.StatusBadRequest, "endpoint de replicação não permitido pela política de rede")
			return
		}
	}
	secretEnc := ""
	if req.DestSecretKey != "" {
		enc, err := s.svc.Cipher.Encrypt(req.DestSecretKey)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "falha ao proteger secret key")
			return
		}
		secretEnc = enc
	}
	active := true
	if req.IsActive != nil {
		active = *req.IsActive
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "Replicação -> " + destBucket
	}
	rule := &model.ReplicationRule{
		ID:               uuid.New(),
		SourceBucketID:   b.ID,
		SourceBucketName: b.Name,
		Name:             name,
		Prefix:           strings.TrimPrefix(strings.TrimSpace(req.Prefix), "/"),
		DestType:         destType,
		DestBucket:       destBucket,
		DestEndpoint:     destEndpoint,
		DestRegion:       strings.TrimSpace(req.DestRegion),
		DestAccessKey:    strings.TrimSpace(req.DestAccessKey),
		DestSecretEnc:    secretEnc,
		ReplicateDeletes: req.ReplicateDeletes,
		IsActive:         active,
	}
	if err := s.svc.Replication.CreateRule(r.Context(), rule); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao criar regra de replicação")
		return
	}
	s.recordConsoleAudit(r, "CreateReplicationRule", b.Name, destBucket, http.StatusCreated)
	writeJSON(w, http.StatusCreated, rule)
}

func (s *Server) handleDeleteBucketReplication(w http.ResponseWriter, r *http.Request) {
	if s.svc.Replication == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "repositório de replicação indisponível")
		return
	}
	b, ok := s.loadManagedBucket(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "id inválido")
		return
	}
	if err := s.svc.Replication.DeleteRule(r.Context(), b.ID, id); err != nil {
		writeJSONError(w, http.StatusNotFound, "regra não encontrada")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleSyncBucketReplication(w http.ResponseWriter, r *http.Request) {
	if s.svc.Replication == nil || s.replicator == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "worker de replicação indisponível")
		return
	}
	b, ok := s.loadManagedBucket(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "id inválido")
		return
	}
	rule, err := s.svc.Replication.GetRuleByID(r.Context(), id)
	if err != nil || rule.SourceBucketID != b.ID {
		writeJSONError(w, http.StatusNotFound, "regra não encontrada")
		return
	}
	synced, err := s.replicator.SyncRuleNow(r.Context(), rule.ID)
	if err != nil {
		if errors.Is(err, netutil.ErrBlockedTarget) {
			writeJSONError(w, http.StatusBadRequest, "endpoint de replicação não permitido pela política de rede")
			return
		}
		slog.Warn("falha na sincronização de replicação", "bucket", b.Name, "rule_id", rule.ID, "err", err)
		writeJSONError(w, http.StatusBadGateway, "falha na sincronização de replicação")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"synced": synced})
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
	if !s.svc.CanManageBucketCtx(r.Context(), user, b) {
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
		RemoteIP:      s.realIP(r),
	}
	if u != nil {
		entry.ActorUserID = &u.ID
		entry.ActorUsername = u.Username
	}
	s.svc.RecordAudit(r.Context(), entry)
}
