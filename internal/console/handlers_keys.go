package console

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/repo"
	"github.com/davidkukert/kloud/internal/service"
	"github.com/google/uuid"
)

func (s *Server) handleListAccessKeys(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	if rawOrg := strings.TrimSpace(r.Header.Get("X-Kloud-Org")); rawOrg != "" && r.URL.Query().Get("mine") != "1" {
		orgID, role, err := s.resolveActiveOrg(r)
		if err != nil || !model.OrgRoleCanReadBuckets(role) {
			writeJSONError(w, http.StatusForbidden, "sem permissão para listar chaves desta organização")
			return
		}
		keys, err := s.svc.Users.ListAccessKeysByOrg(r.Context(), orgID)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "falha ao listar chaves de acesso")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"access_keys": keys})
		return
	}
	var filter *uuid.UUID
	if user.Role != model.RoleAdmin || r.URL.Query().Get("mine") == "1" {
		filter = &user.ID
	}
	keys, err := s.svc.Users.ListAccessKeys(r.Context(), filter)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao listar chaves de acesso")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"access_keys": keys})
}

func (s *Server) handleCreateAccessKey(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	var req struct {
		Name           string   `json:"name"`
		UserID         string   `json:"user_id"`
		OrgID          string   `json:"org_id"`
		AllowedBuckets []string `json:"allowed_buckets"`
		AllowedPrefix  string   `json:"allowed_prefix"`
		Permissions    string   `json:"permissions"`
		ExpiresAt      string   `json:"expires_at"`
		ExpiresDays    int      `json:"expires_days"`
	}
	_ = decodeJSON(r, &req)

	targetUserID := user.ID
	targetUsername := user.Username
	if req.UserID != "" && user.Role == model.RoleAdmin {
		parsed, err := uuid.Parse(req.UserID)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "user_id inválido")
			return
		}
		targetUserID = parsed
		if targetUserID != user.ID {
			tu, err := s.svc.Users.GetUserByID(r.Context(), targetUserID)
			if err != nil {
				writeJSONError(w, http.StatusNotFound, "usuário alvo não encontrado")
				return
			}
			targetUsername = tu.Username
		}
	}

	targetOrgID := targetUserID
	if strings.TrimSpace(req.OrgID) != "" || strings.TrimSpace(r.Header.Get("X-Kloud-Org")) != "" {
		if strings.TrimSpace(req.OrgID) != "" {
			parsedOrg, err := uuid.Parse(strings.TrimSpace(req.OrgID))
			if err != nil {
				writeJSONError(w, http.StatusBadRequest, "org_id inválido")
				return
			}
			targetOrgID = parsedOrg
			if !s.requireOrgPermission(w, r, targetOrgID, model.OrgRoleCanWriteObjects) {
				return
			}
		} else {
			orgID, role, err := s.resolveActiveOrg(r)
			if err != nil || !model.OrgRoleCanWriteObjects(role) {
				writeJSONError(w, http.StatusForbidden, "permissão insuficiente para criar chaves nesta organização")
				return
			}
			targetOrgID = orgID
		}
	}

	var allowedBuckets []string
	for _, b := range req.AllowedBuckets {
		if trimmed := strings.TrimSpace(b); trimmed != "" {
			allowedBuckets = append(allowedBuckets, trimmed)
		}
	}

	var expiresAt *time.Time
	if raw := strings.TrimSpace(req.ExpiresAt); raw != "" {
		t, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "expires_at deve estar em formato RFC3339")
			return
		}
		expiresAt = &t
	} else if req.ExpiresDays > 0 {
		t := time.Now().UTC().Add(time.Duration(req.ExpiresDays) * 24 * time.Hour)
		expiresAt = &t
	}

	key, secret, err := s.svc.CreateScopedAccessKeyInOrg(r.Context(), targetUserID, targetOrgID, req.Name, allowedBuckets, req.AllowedPrefix, strings.TrimSpace(req.Permissions), expiresAt)
	if err != nil {
		if errors.Is(err, service.ErrInvalidInput) {
			writeJSONError(w, http.StatusBadRequest, "permissão inválida (use read, write ou readwrite)")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "falha ao gerar chave de acesso")
		return
	}
	key.Username = targetUsername
	s.recordConsoleAudit(r, "CreateAccessKey", "", key.AccessKeyID, http.StatusCreated)
	writeJSON(w, http.StatusCreated, map[string]any{
		"access_key":        key,
		"secret_access_key": secret,
	})
}

func (s *Server) handleUpdateAccessKey(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "id inválido")
		return
	}
	existing, err := s.svc.Users.GetAccessKeyByID(r.Context(), id)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "chave não encontrada")
		return
	}
	if !s.canManageAccessKey(r, user, existing) {
		writeJSONError(w, http.StatusForbidden, "sem permissão")
		return
	}
	var req struct {
		IsActive bool `json:"is_active"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "requisição inválida")
		return
	}
	if req.IsActive && existing.OrgID != nil && *existing.OrgID != uuid.Nil && *existing.OrgID != existing.UserID {
		canReactivate := user.Role == model.RoleAdmin
		if !canReactivate && s.svc.Orgs != nil {
			if role, rerr := s.svc.Orgs.GetMemberRole(r.Context(), *existing.OrgID, user.ID); rerr == nil && model.OrgRoleCanManageMembers(role) {
				canReactivate = true
			}
		}
		if !canReactivate {
			writeJSONError(w, http.StatusForbidden, "apenas administradores da organização podem reativar esta chave")
			return
		}
	}
	updated, err := s.svc.Users.UpdateAccessKeyActive(r.Context(), id, req.IsActive)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao atualizar chave")
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteAccessKey(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "id inválido")
		return
	}
	existing, err := s.svc.Users.GetAccessKeyByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "chave não encontrada")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "falha ao buscar chave")
		return
	}
	if !s.canManageAccessKey(r, user, existing) {
		writeJSONError(w, http.StatusForbidden, "sem permissão")
		return
	}
	if err := s.svc.Users.DeleteAccessKey(r.Context(), id); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao revogar chave")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) canManageAccessKey(r *http.Request, user *model.User, ak *model.AccessKey) bool {
	if user == nil || ak == nil {
		return false
	}
	if user.Role == model.RoleAdmin || ak.UserID == user.ID {
		return true
	}
	if s.svc.Orgs != nil && ak.OrgID != nil && *ak.OrgID != uuid.Nil {
		if role, err := s.svc.Orgs.GetMemberRole(r.Context(), *ak.OrgID, user.ID); err == nil && model.OrgRoleCanManageMembers(role) {
			return true
		}
	}
	return false
}
