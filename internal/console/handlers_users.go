package console

import (
	"errors"
	"net/http"
	"strings"

	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/repo"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.svc.Users.ListUsers(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao listar usuários")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username   string `json:"username"`
		Email      string `json:"email"`
		Password   string `json:"password"`
		Role       string `json:"role"`
		QuotaBytes int64  `json:"quota_bytes"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "requisição inválida")
		return
	}
	username := strings.TrimSpace(req.Username)
	email := strings.ToLower(strings.TrimSpace(req.Email))
	if username == "" || email == "" || len(req.Password) < 6 {
		writeJSONError(w, http.StatusBadRequest, "informe usuário, e-mail e senha (mínimo 6 caracteres)")
		return
	}
	if !isValidEmail(email) {
		writeJSONError(w, http.StatusBadRequest, "informe um endereço de e-mail válido")
		return
	}
	if len(req.Password) > 72 {
		writeJSONError(w, http.StatusBadRequest, "a senha deve ter no máximo 72 bytes")
		return
	}
	role := req.Role
	if role == "" {
		role = model.RoleUser
	}
	if role != model.RoleAdmin && role != model.RoleUser {
		writeJSONError(w, http.StatusBadRequest, "perfil deve ser admin ou user")
		return
	}
	if req.QuotaBytes < 0 {
		writeJSONError(w, http.StatusBadRequest, "cota não pode ser negativa")
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao gerar hash da senha")
		return
	}
	u := &model.User{
		ID:            uuid.New(),
		Username:      username,
		Email:         email,
		EmailVerified: true,
		PasswordHash:  string(hash),
		Role:          role,
		IsActive:      true,
		QuotaBytes:    req.QuotaBytes,
	}
	if err := s.svc.Users.CreateUser(r.Context(), u); err != nil {
		if errors.Is(err, repo.ErrAlreadyExists) {
			writeJSONError(w, http.StatusConflict, "usuário ou e-mail já cadastrado")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "falha ao criar usuário")
		return
	}
	s.ensurePersonalOrg(r.Context(), u)
	writeJSON(w, http.StatusCreated, u)
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	actor := currentUser(r)
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "id inválido")
		return
	}
	var req struct {
		Role       *string `json:"role"`
		IsActive   *bool   `json:"is_active"`
		Password   *string `json:"password"`
		QuotaBytes *int64  `json:"quota_bytes"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "requisição inválida")
		return
	}
	if id == actor.ID && req.IsActive != nil && !*req.IsActive {
		writeJSONError(w, http.StatusBadRequest, "não é possível desativar a própria conta")
		return
	}
	if req.Role != nil && *req.Role != model.RoleAdmin && *req.Role != model.RoleUser {
		writeJSONError(w, http.StatusBadRequest, "perfil inválido")
		return
	}
	if req.QuotaBytes != nil && *req.QuotaBytes < 0 {
		writeJSONError(w, http.StatusBadRequest, "cota não pode ser negativa")
		return
	}
	var pwHash *string
	if req.Password != nil && *req.Password != "" {
		if len(*req.Password) < 6 {
			writeJSONError(w, http.StatusBadRequest, "a senha deve ter ao menos 6 caracteres")
			return
		}
		if len(*req.Password) > 72 {
			writeJSONError(w, http.StatusBadRequest, "a senha deve ter no máximo 72 bytes")
			return
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(*req.Password), bcrypt.DefaultCost)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "falha ao atualizar senha")
			return
		}
		h := string(hash)
		pwHash = &h
	}
	updated, err := s.svc.Users.UpdateUser(r.Context(), id, req.Role, req.IsActive, pwHash, req.QuotaBytes)
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "usuário não encontrado")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "falha ao atualizar usuário")
		return
	}
	if pwHash != nil || (req.IsActive != nil && !*req.IsActive) {
		_ = s.svc.Users.DeleteUserSessions(r.Context(), id)
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	actor := currentUser(r)
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "id inválido")
		return
	}
	if id == actor.ID {
		writeJSONError(w, http.StatusBadRequest, "não é possível excluir a própria conta")
		return
	}
	if err := s.svc.Users.DeleteUser(r.Context(), id); err != nil {
		switch {
		case errors.Is(err, repo.ErrNotFound):
			writeJSONError(w, http.StatusNotFound, "usuário não encontrado")
		case errors.Is(err, repo.ErrUserHasBuckets):
			writeJSONError(w, http.StatusConflict, "usuário possui buckets ou é proprietário principal de uma organização; exclua os buckets ou transfira a propriedade antes de removê-lo")
		default:
			writeJSONError(w, http.StatusInternalServerError, "falha ao excluir usuário")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}
