package console

import (
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/davidkukert/kloud/internal/migrator"
	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/netutil"
	"github.com/davidkukert/kloud/internal/repo"
	"github.com/google/uuid"
)

func (s *Server) ensureMigratorReady(w http.ResponseWriter) bool {
	if s.migrator == nil || s.svc.Migrations == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "migrador de buckets indisponível")
		return false
	}
	return true
}

func (s *Server) handleTestMigration(w http.ResponseWriter, r *http.Request) {
	if !s.ensureMigratorReady(w) {
		return
	}
	_, role, err := s.resolveActiveOrg(r)
	if err != nil || !model.OrgRoleCanWriteObjects(role) {
		writeJSONError(w, http.StatusForbidden, "permissão insuficiente para testar migração")
		return
	}
	var in migrator.TestInput
	if err := decodeJSON(r, &in); err != nil {
		writeJSONError(w, http.StatusBadRequest, "requisição inválida")
		return
	}
	_, endpoint, _, _ := migrator.NormalizePreset(in.ProviderPreset, in.Endpoint, in.Region, in.UsePathStyle)
	if endpoint != "" {
		if err := netutil.ValidateExternalURL(endpoint, s.svc.Cfg.AllowPrivateTargets); err != nil {
			writeJSONError(w, http.StatusBadRequest, "endpoint de origem não permitido pela política de rede")
			return
		}
	}
	res, err := s.migrator.TestConnection(r.Context(), in)
	if err != nil {
		if errors.Is(err, netutil.ErrBlockedTarget) {
			writeJSONError(w, http.StatusBadRequest, "endpoint de origem não permitido pela política de rede")
			return
		}
		slog.Warn("falha ao testar conexão de migração", "endpoint", endpoint, "bucket", in.Bucket, "err", err)
		writeJSONError(w, http.StatusBadGateway, "não foi possível conectar ao bucket de origem; verifique endpoint e credenciais")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleListMigrations(w http.ResponseWriter, r *http.Request) {
	if !s.ensureMigratorReady(w) {
		return
	}
	orgID, role, err := s.resolveActiveOrg(r)
	if err != nil {
		writeJSONError(w, http.StatusForbidden, "acesso negado")
		return
	}
	if !model.OrgRoleCanReadBuckets(role) {
		writeJSONError(w, http.StatusForbidden, "permissão insuficiente")
		return
	}
	jobs, err := s.svc.Migrations.ListJobsByOrg(r.Context(), orgID, 50)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao listar migrações")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"migrations": jobs})
}

func (s *Server) handleCreateMigration(w http.ResponseWriter, r *http.Request) {
	if !s.ensureMigratorReady(w) {
		return
	}
	user := currentUser(r)
	orgID, role, err := s.resolveActiveOrg(r)
	if err != nil {
		writeJSONError(w, http.StatusForbidden, "acesso negado")
		return
	}
	if !model.OrgRoleCanWriteObjects(role) {
		writeJSONError(w, http.StatusForbidden, "permissão insuficiente para iniciar migração")
		return
	}
	var req struct {
		DestBucket        string `json:"dest_bucket"`
		DestPrefix        string `json:"dest_prefix"`
		ProviderPreset    string `json:"provider_preset"`
		SourceEndpoint    string `json:"source_endpoint"`
		SourceRegion      string `json:"source_region"`
		SourceBucket      string `json:"source_bucket"`
		SourcePrefix      string `json:"source_prefix"`
		SourceAccessKey   string `json:"source_access_key"`
		SourceSecretKey   string `json:"source_secret_key"`
		UsePathStyle      *bool  `json:"use_path_style"`
		OverwriteExisting bool   `json:"overwrite_existing"`
		PreserveMetadata  *bool  `json:"preserve_metadata"`
		PreserveTags      bool   `json:"preserve_tags"`
		DryRun            bool   `json:"dry_run"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "requisição inválida")
		return
	}
	destName := strings.TrimSpace(req.DestBucket)
	srcBucket := strings.TrimSpace(req.SourceBucket)
	srcKey := strings.TrimSpace(req.SourceAccessKey)
	if destName == "" || srcBucket == "" || srcKey == "" || req.SourceSecretKey == "" {
		writeJSONError(w, http.StatusBadRequest, "preencha bucket de destino, bucket de origem e credenciais")
		return
	}
	destBucket, err := s.svc.Buckets.GetBucketByName(r.Context(), destName)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "bucket de destino não encontrado")
		return
	}
	if destBucket.BillingOrgID() != orgID && user.Role != model.RoleAdmin {
		writeJSONError(w, http.StatusForbidden, "bucket de destino não pertence à organização ativa")
		return
	}
	if !s.svc.CanWriteBucketCtx(r.Context(), user, destBucket) {
		writeJSONError(w, http.StatusForbidden, "sem permissão de escrita no bucket de destino")
		return
	}
	pathStyle := true
	if req.UsePathStyle != nil {
		pathStyle = *req.UsePathStyle
	}
	preserveMeta := true
	if req.PreserveMetadata != nil {
		preserveMeta = *req.PreserveMetadata
	}
	preset, endpoint, region, pathStyle := migrator.NormalizePreset(req.ProviderPreset, req.SourceEndpoint, req.SourceRegion, pathStyle)
	if endpoint != "" {
		if err := netutil.ValidateExternalURL(endpoint, s.svc.Cfg.AllowPrivateTargets); err != nil {
			writeJSONError(w, http.StatusBadRequest, "endpoint de origem não permitido pela política de rede")
			return
		}
	}
	encSecret, err := s.svc.Cipher.Encrypt(req.SourceSecretKey)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao proteger credencial de origem")
		return
	}
	uid := user.ID
	job := &model.BucketMigration{
		ID:                uuid.New(),
		OrgID:             destBucket.BillingOrgID(),
		DestBucketID:      destBucket.ID,
		DestBucketName:    destBucket.Name,
		CreatedBy:         &uid,
		ProviderPreset:    preset,
		SourceEndpoint:    endpoint,
		SourceRegion:      region,
		SourceBucket:      srcBucket,
		SourcePrefix:      strings.TrimPrefix(strings.TrimSpace(req.SourcePrefix), "/"),
		DestPrefix:        strings.TrimPrefix(strings.TrimSpace(req.DestPrefix), "/"),
		SourceAccessKey:   srcKey,
		SourceSecretEnc:   encSecret,
		UsePathStyle:      pathStyle,
		OverwriteExisting: req.OverwriteExisting,
		PreserveMetadata:  preserveMeta,
		PreserveTags:      req.PreserveTags,
		DryRun:            req.DryRun,
		Status:            "pending",
	}
	if err := s.svc.Migrations.CreateJob(r.Context(), job); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao criar migração")
		return
	}
	s.migrator.StartJob(job.ID)
	s.recordConsoleAudit(r, "CreateBucketMigration", destBucket.Name, srcBucket, http.StatusCreated)
	writeJSON(w, http.StatusCreated, job)
}

func (s *Server) handleGetMigration(w http.ResponseWriter, r *http.Request) {
	if !s.ensureMigratorReady(w) {
		return
	}
	orgID, role, err := s.resolveActiveOrg(r)
	if err != nil || !model.OrgRoleCanReadBuckets(role) {
		writeJSONError(w, http.StatusForbidden, "acesso negado")
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "id inválido")
		return
	}
	job, err := s.svc.Migrations.GetJob(r.Context(), id)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "migração não encontrada")
		return
	}
	if job.OrgID != orgID && currentUser(r).Role != model.RoleAdmin {
		writeJSONError(w, http.StatusForbidden, "acesso negado")
		return
	}
	writeJSON(w, http.StatusOK, job)
}

func (s *Server) handleCancelMigration(w http.ResponseWriter, r *http.Request) {
	if !s.ensureMigratorReady(w) {
		return
	}
	orgID, role, err := s.resolveActiveOrg(r)
	if err != nil || !model.OrgRoleCanWriteObjects(role) {
		writeJSONError(w, http.StatusForbidden, "permissão insuficiente")
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "id inválido")
		return
	}
	job, err := s.svc.Migrations.GetJob(r.Context(), id)
	if err != nil || (job.OrgID != orgID && currentUser(r).Role != model.RoleAdmin) {
		writeJSONError(w, http.StatusNotFound, "migração não encontrada")
		return
	}
	canceled := s.migrator.CancelJob(id)
	if !canceled && (job.Status == "pending" || job.Status == "running") {
		now := time.Now().UTC()
		_ = s.svc.Migrations.UpdateJobStatus(r.Context(), id, "canceled", "cancelada pelo usuário", nil, &now)
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "canceling"})
}

func (s *Server) handleDeleteMigration(w http.ResponseWriter, r *http.Request) {
	if !s.ensureMigratorReady(w) {
		return
	}
	orgID, role, err := s.resolveActiveOrg(r)
	if err != nil || !model.OrgRoleCanWriteObjects(role) {
		writeJSONError(w, http.StatusForbidden, "permissão insuficiente")
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "id inválido")
		return
	}
	job, err := s.svc.Migrations.GetJob(r.Context(), id)
	if err != nil || (job.OrgID != orgID && currentUser(r).Role != model.RoleAdmin) {
		writeJSONError(w, http.StatusNotFound, "migração não encontrada")
		return
	}
	s.migrator.CancelJob(id)
	if err := s.svc.Migrations.DeleteJob(r.Context(), id, job.OrgID); err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "migração não encontrada")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "falha ao excluir migração")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}
