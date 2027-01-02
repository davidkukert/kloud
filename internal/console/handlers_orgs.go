package console

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/davidkukert/kloud/internal/crypto"
	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/repo"
	"github.com/davidkukert/kloud/internal/service"
	"github.com/google/uuid"
)

func (s *Server) ensurePersonalOrg(ctx context.Context, user *model.User) {
	if s.svc.Orgs != nil && user != nil {
		_, _ = s.svc.Orgs.EnsurePersonalOrg(ctx, user)
	}
}

// resolveActiveOrg resolves the active workspace from X-Kloud-Org header or ?org_id= query param.
// If omitted, it defaults to the user's personal organization (id = user.ID).
func (s *Server) resolveActiveOrg(r *http.Request) (uuid.UUID, string, error) {
	user := currentUser(r)
	if user == nil {
		return uuid.Nil, "", service.ErrForbidden
	}
	s.ensurePersonalOrg(r.Context(), user)
	raw := strings.TrimSpace(r.Header.Get("X-Kloud-Org"))
	if raw == "" {
		raw = strings.TrimSpace(r.URL.Query().Get("org_id"))
	}
	if raw == "" || raw == user.ID.String() {
		return user.ID, model.OrgRoleOwner, nil
	}
	orgID, err := uuid.Parse(raw)
	if err != nil {
		return uuid.Nil, "", fmt.Errorf("X-Kloud-Org inválido")
	}
	if s.svc.Orgs == nil {
		if user.Role == model.RoleAdmin || orgID == user.ID {
			return orgID, model.OrgRoleOwner, nil
		}
		return uuid.Nil, "", service.ErrForbidden
	}
	if user.Role == model.RoleAdmin {
		if _, err := s.svc.Orgs.GetOrgByID(r.Context(), orgID); err != nil {
			return uuid.Nil, "", err
		}
		return orgID, model.OrgRoleOwner, nil
	}
	role, err := s.svc.Orgs.GetMemberRole(r.Context(), orgID, user.ID)
	if err != nil {
		return uuid.Nil, "", service.ErrForbidden
	}
	return orgID, role, nil
}

func (s *Server) resolveBillingOrg(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	orgID, role, err := s.resolveActiveOrg(r)
	if err != nil {
		if errors.Is(err, service.ErrForbidden) {
			writeJSONError(w, http.StatusForbidden, "acesso negado a esta organização")
		} else if errors.Is(err, repo.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "organização não encontrada")
		} else {
			writeJSONError(w, http.StatusBadRequest, err.Error())
		}
		return uuid.Nil, false
	}
	if !model.OrgRoleCanManageBilling(role) {
		writeJSONError(w, http.StatusForbidden, "seu papel nesta organização não permite acessar cobrança")
		return uuid.Nil, false
	}
	return orgID, true
}

func (s *Server) requireOrgPermission(w http.ResponseWriter, r *http.Request, orgID uuid.UUID, check func(string) bool) bool {
	user := currentUser(r)
	if user == nil {
		writeJSONError(w, http.StatusUnauthorized, "autenticação necessária")
		return false
	}
	if user.Role == model.RoleAdmin {
		return true
	}
	if s.svc.Orgs == nil {
		if orgID == user.ID {
			return true
		}
		writeJSONError(w, http.StatusServiceUnavailable, "organizações indisponíveis")
		return false
	}
	role, err := s.svc.Orgs.GetMemberRole(r.Context(), orgID, user.ID)
	if err != nil || !check(role) {
		writeJSONError(w, http.StatusForbidden, "permissão insuficiente nesta organização")
		return false
	}
	return true
}

func (s *Server) handleListOrgs(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	if s.svc.Orgs == nil {
		writeJSON(w, http.StatusOK, map[string]any{"orgs": []model.Organization{}})
		return
	}
	s.ensurePersonalOrg(r.Context(), user)
	orgs, err := s.svc.Orgs.ListOrgsForUser(r.Context(), user.ID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao listar organizações")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"orgs": orgs})
}

func (s *Server) handleCreateOrg(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	if s.svc.Orgs == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "organizações indisponíveis")
		return
	}
	var req struct {
		Name string `json:"name"`
		Slug string `json:"slug"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "requisição inválida")
		return
	}
	name := strings.TrimSpace(req.Name)
	if len(name) < 2 || len(name) > 80 {
		writeJSONError(w, http.StatusBadRequest, "nome da organização deve ter entre 2 e 80 caracteres")
		return
	}
	slug := repo.SlugifyOrg(req.Slug)
	if strings.TrimSpace(req.Slug) == "" {
		slug = repo.SlugifyOrg(name) + "-" + uuid.NewString()[:4]
	}
	org := &model.Organization{
		ID:          uuid.New(),
		Name:        name,
		Slug:        slug,
		IsPersonal:  false,
		OwnerUserID: user.ID,
	}
	if err := s.svc.Orgs.CreateOrg(r.Context(), org); err != nil {
		if errors.Is(err, repo.ErrAlreadyExists) {
			writeJSONError(w, http.StatusConflict, "já existe uma organização com este slug")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "falha ao criar organização")
		return
	}
	if s.billing != nil {
		_, _ = s.billing.Repo().EnsureAccount(r.Context(), org.ID, false)
	}
	s.recordConsoleAudit(r, "CreateOrg", "", org.Slug, http.StatusCreated)
	writeJSON(w, http.StatusCreated, org)
}

func (s *Server) handleGetOrg(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	orgID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "id inválido")
		return
	}
	org, err := s.svc.Orgs.GetOrgByID(r.Context(), orgID)
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "organização não encontrada")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "falha ao carregar organização")
		return
	}
	role := model.OrgRoleOwner
	if user.Role != model.RoleAdmin {
		role, err = s.svc.Orgs.GetMemberRole(r.Context(), orgID, user.ID)
		if err != nil {
			writeJSONError(w, http.StatusForbidden, "acesso negado a esta organização")
			return
		}
	}
	org.Role = role
	members, _ := s.svc.Orgs.ListMembers(r.Context(), orgID)
	var invites []model.OrganizationInvite
	if user.Role == model.RoleAdmin || model.OrgRoleCanManageMembers(role) {
		invites, _ = s.svc.Orgs.ListInvitesByOrg(r.Context(), orgID)
	}
	if invites == nil {
		invites = []model.OrganizationInvite{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"org":     org,
		"members": members,
		"invites": invites,
	})
}

func (s *Server) handleUpdateOrg(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	orgID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "id inválido")
		return
	}
	if !s.requireOrgPermission(w, r, orgID, model.OrgRoleCanManageOrg) {
		return
	}
	var req struct {
		Name       *string `json:"name"`
		QuotaBytes *int64  `json:"quota_bytes"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "requisição inválida")
		return
	}
	name := ""
	if req.Name != nil {
		trimmed := strings.TrimSpace(*req.Name)
		if trimmed == "" {
			writeJSONError(w, http.StatusBadRequest, "nome da organização não pode ser vazio")
			return
		}
		name = trimmed
	}
	var quota *int64
	if user.Role == model.RoleAdmin && req.QuotaBytes != nil {
		if *req.QuotaBytes < 0 {
			writeJSONError(w, http.StatusBadRequest, "cota não pode ser negativa")
			return
		}
		quota = req.QuotaBytes
	}
	updated, err := s.svc.Orgs.UpdateOrg(r.Context(), orgID, name, quota)
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "organização não encontrada")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "falha ao atualizar organização")
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteOrg(w http.ResponseWriter, r *http.Request) {
	orgID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "id inválido")
		return
	}
	if !s.requireOrgPermission(w, r, orgID, model.OrgRoleCanManageOrg) {
		return
	}
	if err := s.svc.Orgs.DeleteOrg(r.Context(), orgID); err != nil {
		switch {
		case errors.Is(err, repo.ErrPersonalOrgProtected):
			writeJSONError(w, http.StatusBadRequest, "organização pessoal não pode ser removida")
		case errors.Is(err, repo.ErrOrgHasBuckets):
			writeJSONError(w, http.StatusConflict, "remova os buckets da organização antes de excluí-la")
		case errors.Is(err, repo.ErrNotFound):
			writeJSONError(w, http.StatusNotFound, "organização não encontrada")
		default:
			writeJSONError(w, http.StatusInternalServerError, "falha ao excluir organização")
		}
		return
	}
	s.recordConsoleAudit(r, "DeleteOrg", "", orgID.String(), http.StatusOK)
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleTransferOrgOwnership(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	orgID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "id inválido")
		return
	}
	var req struct {
		NewOwnerUserID    string `json:"new_owner_user_id"`
		PreviousOwnerRole string `json:"previous_owner_role"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "requisição inválida")
		return
	}
	newOwnerID, err := uuid.Parse(strings.TrimSpace(req.NewOwnerUserID))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "new_owner_user_id inválido")
		return
	}
	prevRole := strings.ToLower(strings.TrimSpace(req.PreviousOwnerRole))
	if prevRole == "" {
		prevRole = model.OrgRoleAdmin
	}
	if !model.ValidOrgRole(prevRole) {
		writeJSONError(w, http.StatusBadRequest, "papel inválido para o proprietário anterior (owner, admin, developer, billing, viewer)")
		return
	}
	if s.svc.Orgs == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "organizações indisponíveis")
		return
	}
	org, err := s.svc.Orgs.GetOrgByID(r.Context(), orgID)
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "organização não encontrada")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "falha ao carregar organização")
		return
	}

	var expectedOwnerID *uuid.UUID
	if user.Role != model.RoleAdmin {
		if org.OwnerUserID != user.ID {
			writeJSONError(w, http.StatusForbidden, "apenas o proprietário principal da organização ou um administrador da plataforma pode transferir a propriedade")
			return
		}
		role, rerr := s.svc.Orgs.GetMemberRole(r.Context(), orgID, user.ID)
		if rerr != nil || role != model.OrgRoleOwner {
			writeJSONError(w, http.StatusForbidden, "apenas o proprietário principal da organização ou um administrador da plataforma pode transferir a propriedade")
			return
		}
		uid := user.ID
		expectedOwnerID = &uid
	}
	if org.IsPersonal {
		writeJSONError(w, http.StatusBadRequest, "organização pessoal não pode ter a propriedade transferida")
		return
	}

	res, err := s.svc.Orgs.TransferOwnership(r.Context(), orgID, expectedOwnerID, newOwnerID, prevRole)
	if err != nil {
		switch {
		case errors.Is(err, repo.ErrNotFound):
			writeJSONError(w, http.StatusNotFound, "organização ou usuário não encontrado")
		case errors.Is(err, repo.ErrPersonalOrgProtected):
			writeJSONError(w, http.StatusBadRequest, "organização pessoal não pode ter a propriedade transferida")
		case errors.Is(err, repo.ErrNotPrimaryOwner):
			writeJSONError(w, http.StatusForbidden, "apenas o proprietário principal da organização ou um administrador da plataforma pode transferir a propriedade")
		case errors.Is(err, repo.ErrSameOrgOwner):
			writeJSONError(w, http.StatusBadRequest, "este usuário já é o proprietário principal da organização")
		case errors.Is(err, repo.ErrTargetNotOrgMember):
			writeJSONError(w, http.StatusBadRequest, "o novo proprietário precisa ser um membro ativo da organização")
		case errors.Is(err, repo.ErrTargetUserInactive):
			writeJSONError(w, http.StatusBadRequest, "não é possível transferir a propriedade para um usuário inativo")
		case errors.Is(err, repo.ErrInvalidTransition):
			writeJSONError(w, http.StatusBadRequest, "papel inválido para o proprietário anterior")
		default:
			writeJSONError(w, http.StatusInternalServerError, "falha ao transferir propriedade da organização")
		}
		return
	}
	if user.Role == model.RoleAdmin {
		res.Org.Role = model.OrgRoleOwner
	} else if role, rerr := s.svc.Orgs.GetMemberRole(r.Context(), orgID, user.ID); rerr == nil {
		res.Org.Role = role
	} else {
		res.Org.Role = res.PreviousOwnerRole
	}
	s.recordConsoleAudit(r, "TransferOrgOwnership", "", fmt.Sprintf("%s:%s->%s(buckets=%d,prev_role=%s)", orgID.String(), res.PreviousOwnerID.String(), res.NewOwnerID.String(), res.BucketsTransferred, res.PreviousOwnerRole), http.StatusOK)
	writeJSON(w, http.StatusOK, map[string]any{
		"status":              "transferred",
		"org":                 res.Org,
		"previous_owner_id":   res.PreviousOwnerID,
		"previous_owner_role": res.PreviousOwnerRole,
		"new_owner_id":        res.NewOwnerID,
		"buckets_transferred": res.BucketsTransferred,
	})
}

func (s *Server) actorOrgRole(r *http.Request, orgID uuid.UUID) string {
	user := currentUser(r)
	if user == nil {
		return ""
	}
	if user.Role == model.RoleAdmin {
		return model.OrgRoleOwner
	}
	if s.svc.Orgs == nil {
		return ""
	}
	role, err := s.svc.Orgs.GetMemberRole(r.Context(), orgID, user.ID)
	if err != nil {
		return ""
	}
	return role
}

func (s *Server) handleAddOrgMember(w http.ResponseWriter, r *http.Request) {
	orgID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "id inválido")
		return
	}
	if !s.requireOrgPermission(w, r, orgID, model.OrgRoleCanManageMembers) {
		return
	}
	actorRole := s.actorOrgRole(r, orgID)
	var req struct {
		Identifier string `json:"identifier"`
		Role       string `json:"role"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "requisição inválida")
		return
	}
	role := strings.ToLower(strings.TrimSpace(req.Role))
	if !model.ValidOrgRole(role) {
		writeJSONError(w, http.StatusBadRequest, "papel inválido")
		return
	}
	if role == model.OrgRoleOwner && actorRole != model.OrgRoleOwner {
		writeJSONError(w, http.StatusForbidden, "apenas proprietários (owner) podem atribuir o papel owner")
		return
	}
	target, err := s.svc.Users.GetUserByUsernameOrEmail(r.Context(), strings.TrimSpace(req.Identifier))
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "usuário não encontrado")
		return
	}
	if curRole, cerr := s.svc.Orgs.GetMemberRole(r.Context(), orgID, target.ID); cerr == nil && curRole == model.OrgRoleOwner && actorRole != model.OrgRoleOwner {
		writeJSONError(w, http.StatusForbidden, "apenas proprietários (owner) podem alterar outro owner")
		return
	}
	if err := s.svc.Orgs.UpsertMember(r.Context(), orgID, target.ID, role); err != nil {
		if errors.Is(err, repo.ErrPersonalOrgProtected) {
			writeJSONError(w, http.StatusBadRequest, "organização pessoal não permite gerenciar membros")
			return
		}
		if errors.Is(err, repo.ErrPrimaryOwnerProtected) {
			writeJSONError(w, http.StatusConflict, "não é possível alterar ou remover o proprietário principal; transfira a propriedade da organização primeiro")
			return
		}
		if errors.Is(err, repo.ErrLastOrgOwner) {
			writeJSONError(w, http.StatusConflict, "a organização precisa manter pelo menos um proprietário (owner)")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "falha ao adicionar membro")
		return
	}
	s.recordConsoleAudit(r, "AddOrgMember", "", target.Username+":"+role, http.StatusOK)
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleUpdateOrgMemberRole(w http.ResponseWriter, r *http.Request) {
	orgID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "org id inválido")
		return
	}
	memberID, err := uuid.Parse(r.PathValue("userId"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "user id inválido")
		return
	}
	if !s.requireOrgPermission(w, r, orgID, model.OrgRoleCanManageMembers) {
		return
	}
	actorRole := s.actorOrgRole(r, orgID)
	var req struct {
		Role string `json:"role"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "requisição inválida")
		return
	}
	role := strings.ToLower(strings.TrimSpace(req.Role))
	if !model.ValidOrgRole(role) {
		writeJSONError(w, http.StatusBadRequest, "papel inválido (owner, admin, developer, billing, viewer)")
		return
	}
	if role == model.OrgRoleOwner && actorRole != model.OrgRoleOwner {
		writeJSONError(w, http.StatusForbidden, "apenas proprietários (owner) podem promover membros a owner")
		return
	}
	if curRole, cerr := s.svc.Orgs.GetMemberRole(r.Context(), orgID, memberID); cerr == nil && curRole == model.OrgRoleOwner && actorRole != model.OrgRoleOwner {
		writeJSONError(w, http.StatusForbidden, "apenas proprietários (owner) podem alterar o papel de um owner")
		return
	}
	if err := s.svc.Orgs.UpdateMemberRole(r.Context(), orgID, memberID, role); err != nil {
		if errors.Is(err, repo.ErrPersonalOrgProtected) {
			writeJSONError(w, http.StatusBadRequest, "organização pessoal não permite gerenciar membros")
			return
		}
		if errors.Is(err, repo.ErrPrimaryOwnerProtected) {
			writeJSONError(w, http.StatusConflict, "não é possível alterar ou remover o proprietário principal; transfira a propriedade da organização primeiro")
			return
		}
		if errors.Is(err, repo.ErrLastOrgOwner) {
			writeJSONError(w, http.StatusBadRequest, "a organização precisa manter pelo menos um proprietário (owner)")
			return
		}
		if errors.Is(err, repo.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "membro não encontrado")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "falha ao alterar papel")
		return
	}
	if targetUser, uerr := s.svc.Users.GetUserByID(r.Context(), memberID); uerr == nil && targetUser != nil {
		_ = s.svc.Orgs.DeletePendingInvitesByOrgAndEmail(r.Context(), orgID, targetUser.Email)
	}
	s.recordConsoleAudit(r, "UpdateOrgMemberRole", "", memberID.String()+":"+role, http.StatusOK)
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "role": role})
}

func (s *Server) handleRemoveOrgMember(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	orgID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "org id inválido")
		return
	}
	memberID, err := uuid.Parse(r.PathValue("userId"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "user id inválido")
		return
	}
	// Users can leave an org themselves; removing others requires admin/owner.
	if memberID != user.ID {
		if !s.requireOrgPermission(w, r, orgID, model.OrgRoleCanManageMembers) {
			return
		}
		actorRole := s.actorOrgRole(r, orgID)
		if targetRole, terr := s.svc.Orgs.GetMemberRole(r.Context(), orgID, memberID); terr == nil && targetRole == model.OrgRoleOwner && actorRole != model.OrgRoleOwner {
			writeJSONError(w, http.StatusForbidden, "apenas proprietários (owner) podem remover outro owner")
			return
		}
	}
	if err := s.svc.Orgs.RemoveMember(r.Context(), orgID, memberID); err != nil {
		if errors.Is(err, repo.ErrPersonalOrgProtected) {
			writeJSONError(w, http.StatusBadRequest, "organização pessoal não permite gerenciar membros")
			return
		}
		if errors.Is(err, repo.ErrPrimaryOwnerProtected) {
			writeJSONError(w, http.StatusConflict, "não é possível alterar ou remover o proprietário principal; transfira a propriedade da organização primeiro")
			return
		}
		if errors.Is(err, repo.ErrLastOrgOwner) {
			writeJSONError(w, http.StatusBadRequest, "a organização precisa manter pelo menos um proprietário (owner)")
			return
		}
		if errors.Is(err, repo.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "membro não encontrado")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "falha ao remover membro")
		return
	}
	if targetUser, uerr := s.svc.Users.GetUserByID(r.Context(), memberID); uerr == nil && targetUser != nil {
		_ = s.svc.Orgs.DeletePendingInvitesByOrgAndEmail(r.Context(), orgID, targetUser.Email)
	}
	_ = s.svc.Users.DeactivateAccessKeysForOrgUser(r.Context(), orgID, memberID)
	s.recordConsoleAudit(r, "RemoveOrgMember", "", memberID.String(), http.StatusOK)
	writeJSON(w, http.StatusOK, map[string]string{"status": "removed"})
}

func (s *Server) handleCreateOrgInvite(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	orgID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "id inválido")
		return
	}
	if !s.requireOrgPermission(w, r, orgID, model.OrgRoleCanManageMembers) {
		return
	}
	org, err := s.svc.Orgs.GetOrgByID(r.Context(), orgID)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "organização não encontrada")
		return
	}
	if org.IsPersonal {
		writeJSONError(w, http.StatusBadRequest, "organização pessoal não aceita convites")
		return
	}
	var req struct {
		Email string `json:"email"`
		Role  string `json:"role"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "requisição inválida")
		return
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	if !isValidEmail(email) {
		writeJSONError(w, http.StatusBadRequest, "informe um e-mail válido")
		return
	}
	role := strings.ToLower(strings.TrimSpace(req.Role))
	if role != model.OrgRoleAdmin && role != model.OrgRoleDeveloper && role != model.OrgRoleBilling && role != model.OrgRoleViewer {
		writeJSONError(w, http.StatusBadRequest, "papel inválido para convite (admin, developer, billing, viewer)")
		return
	}
	rawTok, err := crypto.GenerateToken()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao gerar convite")
		return
	}
	inviterID := user.ID
	inv := &model.OrganizationInvite{
		ID:        uuid.New(),
		OrgID:     orgID,
		OrgName:   org.Name,
		Email:     email,
		Role:      role,
		TokenHash: crypto.HashToken(rawTok),
		InvitedBy: &inviterID,
		Inviter:   user.Username,
		ExpiresAt: time.Now().UTC().Add(7 * 24 * time.Hour),
	}
	if err := s.svc.Orgs.CreateInvite(r.Context(), inv); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao registrar convite")
		return
	}
	acceptURL := s.svc.Cfg.ConsolePublicURL + "/?invite_token=" + rawTok
	if s.svc.Mailer != nil {
		orgNameCopy, inviterCopy := org.Name, user.Username
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := s.svc.Mailer.SendOrgInviteEmail(ctx, email, orgNameCopy, inviterCopy, role, acceptURL); err != nil {
				slog.Warn("falha ao enviar convite de org", "to", email, "err", err)
			}
		}()
	}
	s.recordConsoleAudit(r, "CreateOrgInvite", "", email+":"+role, http.StatusCreated)
	writeJSON(w, http.StatusCreated, map[string]any{
		"invite":     inv,
		"accept_url": acceptURL,
	})
}

func (s *Server) handleDeleteOrgInvite(w http.ResponseWriter, r *http.Request) {
	orgID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "org id inválido")
		return
	}
	inviteID, err := uuid.Parse(r.PathValue("inviteId"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invite id inválido")
		return
	}
	if !s.requireOrgPermission(w, r, orgID, model.OrgRoleCanManageMembers) {
		return
	}
	if err := s.svc.Orgs.DeleteInvite(r.Context(), orgID, inviteID); err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "convite não encontrado")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "falha ao revogar convite")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleAcceptOrgInvite(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	if s.svc.Cfg.RequireEmailVerification && !user.EmailVerified {
		writeJSONError(w, http.StatusForbidden, "verifique seu endereço de e-mail antes de aceitar convites de organização")
		return
	}
	var req struct {
		Token string `json:"token"`
	}
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.Token) == "" {
		writeJSONError(w, http.StatusBadRequest, "token de convite inválido")
		return
	}
	inv, err := s.svc.Orgs.AcceptInvite(r.Context(), crypto.HashToken(strings.TrimSpace(req.Token)), user.ID, user.Email)
	if err != nil {
		if errors.Is(err, repo.ErrInviteEmailMismatch) {
			writeJSONError(w, http.StatusForbidden, "este convite foi enviado para outro endereço de e-mail")
			return
		}
		writeJSONError(w, http.StatusBadRequest, "convite inválido, expirado ou já utilizado")
		return
	}
	s.recordConsoleAudit(r, "AcceptOrgInvite", "", inv.OrgID.String()+":"+inv.Role, http.StatusOK)
	writeJSON(w, http.StatusOK, map[string]any{"invite": inv, "org_id": inv.OrgID.String()})
}
