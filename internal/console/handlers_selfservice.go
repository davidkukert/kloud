package console

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/mail"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/davidkukert/kloud/internal/crypto"
	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/repo"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

var signupUsernameRe = regexp.MustCompile(`^[a-zA-Z0-9._-]{3,40}$`)

func isValidEmail(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > 254 {
		return false
	}
	if strings.ContainsAny(trimmed, " \t\r\n<>,;") {
		return false
	}
	addr, err := mail.ParseAddress(trimmed)
	if err != nil || addr.Name != "" || !strings.EqualFold(addr.Address, trimmed) {
		return false
	}
	local, domain, ok := strings.Cut(trimmed, "@")
	if !ok || local == "" || len(local) > 64 || domain == "" {
		return false
	}
	if !strings.Contains(domain, ".") || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") || strings.Contains(domain, "..") {
		return false
	}
	return true
}

func (s *Server) issueAuthToken(ctx context.Context, userID uuid.UUID, purpose string, ttl time.Duration) (string, error) {
	raw, err := crypto.GenerateToken()
	if err != nil {
		return "", err
	}
	_ = s.svc.Users.InvalidateAuthTokens(ctx, userID, purpose)
	t := &model.AuthToken{
		ID:        uuid.New(),
		UserID:    userID,
		Purpose:   purpose,
		TokenHash: crypto.HashToken(raw),
		ExpiresAt: time.Now().UTC().Add(ttl),
	}
	if err := s.svc.Users.CreateAuthToken(ctx, t); err != nil {
		return "", err
	}
	return raw, nil
}

func (s *Server) sendVerifyEmailAsync(user *model.User, rawToken string) {
	if s.svc.Mailer == nil || user == nil || user.Email == "" {
		return
	}
	verifyURL := s.svc.Cfg.ConsolePublicURL + "/?verify_token=" + rawToken
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := s.svc.Mailer.SendVerifyEmail(ctx, user.Email, user.Username, verifyURL); err != nil {
			slog.Warn("falha ao enviar e-mail de verificação", "to", user.Email, "err", err)
		}
	}()
}

func (s *Server) blockIfOIDCOnlySelfService(w http.ResponseWriter) bool {
	if s.svc.Cfg.OIDCOnlyMode() {
		writeJSONError(w, http.StatusForbidden, "cadastro e gerenciamento de senha são realizados no provedor de identidade (OIDC)")
		return true
	}
	return false
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	if s.blockIfOIDCOnlySelfService(w) {
		return
	}
	if !s.svc.Cfg.SignupEnabled {
		writeJSONError(w, http.StatusForbidden, "cadastro público desativado pelo administrador")
		return
	}
	now := time.Now()
	limitKey := "reg:" + s.realIP(r)
	if allowed, retryAfter := s.regLimiter.Allow(limitKey, now); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())))
		writeJSONError(w, http.StatusTooManyRequests, "muitas tentativas de cadastro; aguarde alguns minutos")
		return
	}
	var req struct {
		Username string `json:"username"`
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "requisição inválida")
		return
	}
	username := strings.TrimSpace(req.Username)
	email := strings.ToLower(strings.TrimSpace(req.Email))
	if !signupUsernameRe.MatchString(username) {
		writeJSONError(w, http.StatusBadRequest, "usuário inválido: use 3 a 40 caracteres (letras, números, . _ -)")
		return
	}
	if !isValidEmail(email) {
		writeJSONError(w, http.StatusBadRequest, "informe um endereço de e-mail válido")
		return
	}
	if len(req.Password) < 8 {
		writeJSONError(w, http.StatusBadRequest, "a senha deve ter pelo menos 8 caracteres")
		return
	}
	if len(req.Password) > 72 {
		writeJSONError(w, http.StatusBadRequest, "a senha deve ter no máximo 72 bytes")
		return
	}

	s.regLimiter.RecordFailure(limitKey, now)

	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao processar senha")
		return
	}
	u := &model.User{
		ID:            uuid.New(),
		Username:      username,
		Email:         email,
		EmailVerified: false,
		PasswordHash:  string(hash),
		Role:          model.RoleUser,
		IsActive:      true,
	}
	if err := s.svc.Users.CreateUser(r.Context(), u); err != nil {
		if errors.Is(err, repo.ErrAlreadyExists) {
			writeJSONError(w, http.StatusConflict, "usuário ou e-mail já cadastrado")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "falha ao criar conta")
		return
	}

	if s.svc.Orgs != nil {
		_, _ = s.svc.Orgs.EnsurePersonalOrg(r.Context(), u)
	}
	if s.billing != nil {
		_, _ = s.billing.Repo().EnsureAccount(r.Context(), u.ID, false)
	}

	if tok, err := s.issueAuthToken(r.Context(), u.ID, "verify_email", 24*time.Hour); err == nil {
		s.sendVerifyEmailAsync(u, tok)
	}
	if s.svc.Mailer != nil {
		consoleURL := s.svc.Cfg.ConsolePublicURL
		emailCopy, nameCopy := u.Email, u.Username
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = s.svc.Mailer.SendWelcomeEmail(ctx, emailCopy, nameCopy, consoleURL)
		}()
	}

	s.recordConsoleAudit(r, "RegisterUser", "", u.Username, http.StatusCreated)

	payProvider := s.svc.Cfg.PaymentProvider
	if s.payments != nil {
		payProvider = s.payments.ActiveProvider()
	}
	resp := map[string]any{
		"user":                  u,
		"verification_required": s.svc.Cfg.RequireEmailVerification,
		"verification_sent":     true,
		"s3_public_url":         s.svc.Cfg.S3PublicURL,
		"console_public_url":    s.svc.Cfg.ConsolePublicURL,
		"region":                s.svc.Cfg.Region,
		"website_domain":        s.svc.Cfg.WebsiteDomain,
		"signup_enabled":        s.svc.Cfg.SignupEnabled,
		"payment_provider":      payProvider,
	}
	if !s.svc.Cfg.RequireEmailVerification {
		rawToken, expiresAt, err := s.svc.CreateSession(r.Context(), u.ID, sessionDuration)
		if err == nil {
			s.setSessionCookie(w, rawToken, expiresAt)
			if s.svc.Orgs != nil {
				if orgs, oerr := s.svc.Orgs.ListOrgsForUser(r.Context(), u.ID); oerr == nil {
					resp["orgs"] = orgs
					resp["active_org_id"] = u.ID.String()
				}
			}
		}
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) handleVerifyEmail(w http.ResponseWriter, r *http.Request) {
	if s.blockIfOIDCOnlySelfService(w) {
		return
	}
	var req struct {
		Token string `json:"token"`
	}
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.Token) == "" {
		writeJSONError(w, http.StatusBadRequest, "token de verificação inválido")
		return
	}
	tok, err := s.svc.Users.ConsumeAuthToken(r.Context(), "verify_email", crypto.HashToken(strings.TrimSpace(req.Token)))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "link de verificação inválido ou expirado")
		return
	}
	if err := s.svc.Users.SetUserEmailVerified(r.Context(), tok.UserID, true); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao confirmar e-mail")
		return
	}
	s.recordConsoleAudit(r, "VerifyEmail", "", tok.UserID.String(), http.StatusOK)
	writeJSON(w, http.StatusOK, map[string]any{"verified": true, "status": "ok"})
}

func (s *Server) handleResendVerification(w http.ResponseWriter, r *http.Request) {
	if s.blockIfOIDCOnlySelfService(w) {
		return
	}
	now := time.Now()
	limitKey := "resend:" + s.realIP(r)
	if allowed, retryAfter := s.loginLimiter.Allow(limitKey, now); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())))
		writeJSONError(w, http.StatusTooManyRequests, "muitas solicitações; aguarde alguns minutos")
		return
	}
	s.loginLimiter.RecordFailure(limitKey, now)

	var req struct {
		Email string `json:"email"`
	}
	_ = decodeJSON(r, &req)
	email := strings.TrimSpace(req.Email)
	if email == "" {
		if token := extractSessionToken(r); token != "" {
			if u, err := s.svc.Users.GetSessionUser(r.Context(), crypto.HashToken(token)); err == nil {
				email = u.Email
			}
		}
	}
	if email != "" {
		if u, err := s.svc.Users.GetUserByUsernameOrEmail(r.Context(), email); err == nil && !u.EmailVerified {
			if tok, terr := s.issueAuthToken(r.Context(), u.ID, "verify_email", 24*time.Hour); terr == nil {
				s.sendVerifyEmailAsync(u, tok)
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "message": "Se o e-mail existir e ainda não estiver confirmado, enviamos um novo link."})
}

func (s *Server) handleForgotPassword(w http.ResponseWriter, r *http.Request) {
	if s.blockIfOIDCOnlySelfService(w) {
		return
	}
	now := time.Now()
	limitKey := "forgot:" + s.realIP(r)
	if allowed, retryAfter := s.loginLimiter.Allow(limitKey, now); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())))
		writeJSONError(w, http.StatusTooManyRequests, "muitas solicitações; aguarde alguns minutos")
		return
	}
	s.loginLimiter.RecordFailure(limitKey, now)

	var req struct {
		Email string `json:"email"`
	}
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.Email) == "" {
		writeJSONError(w, http.StatusBadRequest, "informe seu e-mail")
		return
	}
	if u, err := s.svc.Users.GetUserByUsernameOrEmail(r.Context(), strings.TrimSpace(req.Email)); err == nil && u.IsActive {
		if rawTok, terr := s.issueAuthToken(r.Context(), u.ID, "password_reset", 60*time.Minute); terr == nil && s.svc.Mailer != nil {
			resetURL := s.svc.Cfg.ConsolePublicURL + "/?reset_token=" + rawTok
			emailCopy, nameCopy := u.Email, u.Username
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				if err := s.svc.Mailer.SendPasswordResetEmail(ctx, emailCopy, nameCopy, resetURL, 60); err != nil {
					slog.Warn("falha ao enviar e-mail de redefinição", "to", emailCopy, "err", err)
				}
			}()
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"message": "Se encontrarmos uma conta com este e-mail, enviaremos um link para redefinição de senha.",
	})
}

func (s *Server) handleResetPassword(w http.ResponseWriter, r *http.Request) {
	if s.blockIfOIDCOnlySelfService(w) {
		return
	}
	var req struct {
		Token       string `json:"token"`
		NewPassword string `json:"new_password"`
	}
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.Token) == "" {
		writeJSONError(w, http.StatusBadRequest, "token de redefinição inválido")
		return
	}
	if len(req.NewPassword) < 8 {
		writeJSONError(w, http.StatusBadRequest, "a nova senha deve ter pelo menos 8 caracteres")
		return
	}
	if len(req.NewPassword) > 72 {
		writeJSONError(w, http.StatusBadRequest, "a senha deve ter no máximo 72 bytes")
		return
	}
	tok, err := s.svc.Users.ConsumeAuthToken(r.Context(), "password_reset", crypto.HashToken(strings.TrimSpace(req.Token)))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "link de redefinição inválido ou expirado")
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao processar nova senha")
		return
	}
	if err := s.svc.Users.UpdateUserPassword(r.Context(), tok.UserID, string(hash)); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao atualizar senha")
		return
	}
	_ = s.svc.Users.DeleteUserSessions(r.Context(), tok.UserID)
	s.recordConsoleAudit(r, "ResetPassword", "", tok.UserID.String(), http.StatusOK)
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "message": "Senha redefinida com sucesso. Faça login novamente."})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	if s.blockIfOIDCOnlySelfService(w) {
		return
	}
	user := currentUser(r)
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "requisição inválida")
		return
	}
	if len(req.NewPassword) < 8 {
		writeJSONError(w, http.StatusBadRequest, "a nova senha deve ter pelo menos 8 caracteres")
		return
	}
	if len(req.NewPassword) > 72 {
		writeJSONError(w, http.StatusBadRequest, "a senha deve ter no máximo 72 bytes")
		return
	}
	now := time.Now()
	limitKey := "pwd:" + user.ID.String()
	if allowed, retryAfter := s.loginLimiter.Allow(limitKey, now); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())))
		writeJSONError(w, http.StatusTooManyRequests, "muitas tentativas incorretas; aguarde alguns minutos")
		return
	}
	fresh, err := s.svc.Users.GetUserByID(r.Context(), user.ID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao carregar usuário")
		return
	}
	if bcrypt.CompareHashAndPassword([]byte(fresh.PasswordHash), []byte(req.CurrentPassword)) != nil {
		s.loginLimiter.RecordFailure(limitKey, now)
		writeJSONError(w, http.StatusUnauthorized, "senha atual incorreta")
		return
	}
	s.loginLimiter.Reset(limitKey)
	hash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao processar senha")
		return
	}
	if err := s.svc.Users.UpdateUserPassword(r.Context(), user.ID, string(hash)); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao atualizar senha")
		return
	}
	_ = s.svc.Users.DeleteUserSessions(r.Context(), user.ID)
	rawToken, expiresAt, err := s.svc.CreateSession(r.Context(), user.ID, sessionDuration)
	if err == nil {
		s.setSessionCookie(w, rawToken, expiresAt)
	}
	s.recordConsoleAudit(r, "ChangePassword", "", user.Username, http.StatusOK)
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}
