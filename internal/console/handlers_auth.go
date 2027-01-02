package console

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/davidkukert/kloud/internal/crypto"
	"github.com/davidkukert/kloud/internal/model"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

const sessionDuration = 7 * 24 * time.Hour

func (s *Server) setSessionCookie(w http.ResponseWriter, rawToken string, expiresAt time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    rawToken,
		Path:     "/",
		Expires:  expiresAt,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.isCookieSecure(),
	})
}

func (s *Server) handleAuthProviders(w http.ResponseWriter, _ *http.Request) {
	mailDriver := "log"
	if s.svc.Mailer != nil {
		mailDriver = s.svc.Mailer.Driver()
	}
	payProvider := s.svc.Cfg.PaymentProvider
	if s.payments != nil {
		payProvider = s.payments.ActiveProvider()
	}
	oidcOnly := s.svc.Cfg.OIDCOnlyMode()
	writeJSON(w, http.StatusOK, map[string]any{
		"oidc_enabled":               s.svc.Cfg.OIDCEnabled(),
		"oidc_only":                  oidcOnly,
		"local_auth_enabled":         !oidcOnly,
		"oidc_provider_name":         s.svc.Cfg.OIDCProviderName,
		"signup_enabled":             s.svc.Cfg.SignupEnabled && !oidcOnly,
		"require_email_verification": s.svc.Cfg.RequireEmailVerification && !oidcOnly,
		"payment_provider":           payProvider,
		"mail_driver":                mailDriver,
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if s.svc.Cfg.OIDCOnlyMode() {
		writeJSONError(w, http.StatusForbidden, "autenticação gerenciada pelo provedor de identidade (OIDC)")
		return
	}
	var req struct {
		Identifier string `json:"identifier"`
		Username   string `json:"username"`
		Password   string `json:"password"`
		TOTPCode   string `json:"totp_code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "requisição inválida")
		return
	}
	identifier := strings.TrimSpace(req.Identifier)
	if identifier == "" {
		identifier = strings.TrimSpace(req.Username)
	}
	if identifier == "" || req.Password == "" {
		writeJSONError(w, http.StatusBadRequest, "informe usuário/e-mail e senha")
		return
	}

	now := time.Now()
	ipKey := "ip:" + s.realIP(r)
	limitKey := s.realIP(r) + ":" + strings.ToLower(identifier)
	if allowed, retryAfter := s.ipLoginLimiter.Allow(ipKey, now); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())))
		writeJSONError(w, http.StatusTooManyRequests, "muitas tentativas de login a partir deste IP; aguarde alguns minutos")
		return
	}
	if allowed, retryAfter := s.loginLimiter.Allow(limitKey, now); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())))
		writeJSONError(w, http.StatusTooManyRequests, "muitas tentativas de login; aguarde alguns minutos")
		return
	}

	user, err := s.svc.AuthenticateUser(r.Context(), identifier, req.Password)
	if err != nil {
		s.loginLimiter.RecordFailure(limitKey, now)
		s.ipLoginLimiter.RecordFailure(ipKey, now)
		writeJSONError(w, http.StatusUnauthorized, "credenciais inválidas ou conta desativada")
		return
	}

	if s.svc.Cfg.RequireEmailVerification && !user.EmailVerified {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error": "confirme seu endereço de e-mail antes de acessar o console",
			"code":  "email_not_verified",
			"email": user.Email,
		})
		return
	}

	if user.TOTPEnabled {
		mfaKey := "mfa:" + user.ID.String()
		if allowed, retryAfter := s.loginLimiter.Allow(mfaKey, now); !allowed {
			w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())))
			writeJSONError(w, http.StatusTooManyRequests, "muitas tentativas de verificação 2FA; aguarde alguns minutos")
			return
		}
		code := strings.TrimSpace(req.TOTPCode)
		if code == "" {
			writeJSON(w, http.StatusOK, map[string]any{
				"mfa_required": true,
				"message":      "informe o código de 6 dígitos do aplicativo autenticador",
			})
			return
		}
		secret, decErr := s.svc.Cipher.Decrypt(user.TOTPSecretEnc)
		if decErr != nil || !s.verifyAndConsumeTOTP(r.Context(), user.ID, secret, code, now) {
			s.loginLimiter.RecordFailure(limitKey, now)
			s.loginLimiter.RecordFailure(mfaKey, now)
			s.ipLoginLimiter.RecordFailure(ipKey, now)
			writeJSONError(w, http.StatusUnauthorized, "código 2FA inválido")
			return
		}
		s.loginLimiter.Reset(mfaKey)
	}

	s.loginLimiter.Reset(limitKey)
	s.ensurePersonalOrg(r.Context(), user)

	rawToken, expiresAt, err := s.svc.CreateSession(r.Context(), user.ID, sessionDuration)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao criar sessão")
		return
	}

	s.setSessionCookie(w, rawToken, expiresAt)

	payProvider := s.svc.Cfg.PaymentProvider
	if s.payments != nil {
		payProvider = s.payments.ActiveProvider()
	}
	resp := map[string]any{
		"user":               user,
		"s3_public_url":      s.svc.Cfg.S3PublicURL,
		"console_public_url": s.svc.Cfg.ConsolePublicURL,
		"region":             s.svc.Cfg.Region,
		"website_domain":     s.svc.Cfg.WebsiteDomain,
		"signup_enabled":     s.svc.Cfg.SignupEnabled,
		"payment_provider":   payProvider,
		"active_org_id":      user.ID.String(),
	}
	if s.svc.Orgs != nil {
		if orgs, oerr := s.svc.Orgs.ListOrgsForUser(r.Context(), user.ID); oerr == nil {
			resp["orgs"] = orgs
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handle2FASetup(w http.ResponseWriter, r *http.Request) {
	if s.svc.Cfg.OIDCOnlyMode() {
		writeJSONError(w, http.StatusForbidden, "autenticação em duas etapas gerenciada pelo provedor de identidade (OIDC)")
		return
	}
	user := currentUser(r)
	if user.TOTPEnabled {
		writeJSONError(w, http.StatusConflict, "2FA já está ativado nesta conta")
		return
	}
	secret, err := crypto.GenerateTOTPSecret()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao gerar segredo TOTP")
		return
	}
	enc, err := s.svc.Cipher.Encrypt(secret)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao proteger segredo TOTP")
		return
	}
	if err := s.svc.Users.SetUserTOTP(r.Context(), user.ID, enc, false); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao salvar configuração 2FA")
		return
	}
	s.resetTOTPStep(r.Context(), user.ID)
	uri := crypto.BuildOTPAuthURI("Kloud", user.Username, secret)
	writeJSON(w, http.StatusOK, map[string]string{
		"secret":      secret,
		"otpauth_uri": uri,
	})
}

func (s *Server) handle2FAEnable(w http.ResponseWriter, r *http.Request) {
	if s.svc.Cfg.OIDCOnlyMode() {
		writeJSONError(w, http.StatusForbidden, "autenticação em duas etapas gerenciada pelo provedor de identidade (OIDC)")
		return
	}
	user := currentUser(r)
	now := time.Now()
	limitKey := "2fa:" + user.ID.String()
	if allowed, retryAfter := s.loginLimiter.Allow(limitKey, now); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())))
		writeJSONError(w, http.StatusTooManyRequests, "muitas tentativas de verificação 2FA; aguarde alguns minutos")
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.Code) == "" {
		writeJSONError(w, http.StatusBadRequest, "informe o código de 6 dígitos")
		return
	}
	fresh, err := s.svc.Users.GetUserByID(r.Context(), user.ID)
	if err != nil || fresh.TOTPSecretEnc == "" {
		writeJSONError(w, http.StatusBadRequest, "inicie a configuração 2FA primeiro")
		return
	}
	secret, err := s.svc.Cipher.Decrypt(fresh.TOTPSecretEnc)
	if err != nil || !s.verifyAndConsumeTOTP(r.Context(), user.ID, secret, req.Code, now) {
		s.loginLimiter.RecordFailure(limitKey, now)
		writeJSONError(w, http.StatusUnauthorized, "código inválido; verifique o horário do dispositivo")
		return
	}
	s.loginLimiter.Reset(limitKey)
	if err := s.svc.Users.SetUserTOTP(r.Context(), user.ID, fresh.TOTPSecretEnc, true); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao ativar 2FA")
		return
	}
	// Revoke any pre-existing sessions other than the current one so stolen sessions cannot bypass newly enabled 2FA.
	if curTok := extractSessionToken(r); curTok != "" {
		_ = s.svc.Users.DeleteUserSessionsExcept(r.Context(), user.ID, crypto.HashToken(curTok))
	}
	s.recordConsoleAudit(r, "Enable2FA", "", "", http.StatusOK)
	writeJSON(w, http.StatusOK, map[string]any{"totp_enabled": true})
}

func (s *Server) handle2FADisable(w http.ResponseWriter, r *http.Request) {
	if s.svc.Cfg.OIDCOnlyMode() {
		writeJSONError(w, http.StatusForbidden, "autenticação em duas etapas gerenciada pelo provedor de identidade (OIDC)")
		return
	}
	user := currentUser(r)
	now := time.Now()
	limitKey := "2fa:" + user.ID.String()
	if allowed, retryAfter := s.loginLimiter.Allow(limitKey, now); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())))
		writeJSONError(w, http.StatusTooManyRequests, "muitas tentativas de verificação 2FA; aguarde alguns minutos")
		return
	}
	var req struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "requisição inválida")
		return
	}
	fresh, err := s.svc.Users.GetUserByID(r.Context(), user.ID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao carregar usuário")
		return
	}
	verified := false
	if req.Code != "" && fresh.TOTPSecretEnc != "" {
		if secret, decErr := s.svc.Cipher.Decrypt(fresh.TOTPSecretEnc); decErr == nil && s.verifyAndConsumeTOTP(r.Context(), user.ID, secret, req.Code, now) {
			verified = true
		}
	}
	if !verified && req.Password != "" {
		if bcrypt.CompareHashAndPassword([]byte(fresh.PasswordHash), []byte(req.Password)) == nil {
			verified = true
		}
	}
	if !verified {
		s.loginLimiter.RecordFailure(limitKey, now)
		writeJSONError(w, http.StatusUnauthorized, "informe a senha atual ou um código 2FA válido")
		return
	}
	s.loginLimiter.Reset(limitKey)
	if err := s.svc.Users.SetUserTOTP(r.Context(), user.ID, "", false); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao desativar 2FA")
		return
	}
	s.resetTOTPStep(r.Context(), user.ID)
	s.recordConsoleAudit(r, "Disable2FA", "", "", http.StatusOK)
	writeJSON(w, http.StatusOK, map[string]any{"totp_enabled": false})
}

func (s *Server) verifyAndConsumeTOTP(ctx context.Context, userID uuid.UUID, secret, code string, now time.Time) bool {
	step, ok := crypto.ValidateTOTPWithStep(secret, code, now)
	if !ok {
		return false
	}
	// Persist step consumption in PostgreSQL so TOTP replay is prevented across restarts and replicas.
	if s.svc != nil && s.svc.Users != nil {
		consumed, err := s.svc.Users.ConsumeTOTPStep(ctx, userID, step)
		if err != nil || !consumed {
			return false
		}
	}
	s.totpMu.Lock()
	defer s.totpMu.Unlock()
	if s.totpUsedStep == nil {
		s.totpUsedStep = make(map[uuid.UUID]int64)
	}
	if last, exists := s.totpUsedStep[userID]; exists && step <= last {
		return false
	}
	s.totpUsedStep[userID] = step
	return true
}

func (s *Server) resetTOTPStep(ctx context.Context, userID uuid.UUID) {
	if s.svc != nil && s.svc.Users != nil {
		_ = s.svc.Users.ResetTOTPStep(ctx, userID)
	}
	s.totpMu.Lock()
	delete(s.totpUsedStep, userID)
	s.totpMu.Unlock()
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	var idTokenEnc string
	if token := extractSessionToken(r); token != "" {
		idTokenEnc, _ = s.svc.Users.DeleteSessionReturningIDToken(r.Context(), crypto.HashToken(token))
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.isCookieSecure(),
	})
	logoutURL := ""
	if s.svc.Cfg.OIDCEnabled() && (idTokenEnc != "" || s.svc.Cfg.OIDCOnlyMode()) {
		logoutURL = s.buildOIDCLogoutURL(r.Context(), idTokenEnc)
	}
	accept := r.Header.Get("Accept")
	if logoutURL != "" && strings.Contains(accept, "text/html") && !strings.Contains(accept, "application/json") {
		http.Redirect(w, r, logoutURL, http.StatusSeeOther)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"status":     "ok",
		"logout_url": logoutURL,
	})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	s.ensurePersonalOrg(r.Context(), user)
	payProvider := s.svc.Cfg.PaymentProvider
	if s.payments != nil {
		payProvider = s.payments.ActiveProvider()
	}
	oidcOnly := s.svc.Cfg.OIDCOnlyMode()
	resp := map[string]any{
		"user":               user,
		"s3_public_url":      s.svc.Cfg.S3PublicURL,
		"console_public_url": s.svc.Cfg.ConsolePublicURL,
		"region":             s.svc.Cfg.Region,
		"s3_domain":          s.svc.Cfg.S3Domain,
		"website_domain":     s.svc.Cfg.WebsiteDomain,
		"oidc_enabled":       s.svc.Cfg.OIDCEnabled(),
		"oidc_only":          oidcOnly,
		"local_auth_enabled": !oidcOnly,
		"oidc_provider_name": s.svc.Cfg.OIDCProviderName,
		"signup_enabled":     s.svc.Cfg.SignupEnabled && !oidcOnly,
		"payment_provider":   payProvider,
		"active_org_id":      user.ID.String(),
	}
	if s.svc.Orgs != nil {
		if orgs, err := s.svc.Orgs.ListOrgsForUser(r.Context(), user.ID); err == nil {
			resp["orgs"] = orgs
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	if rawOrg := strings.TrimSpace(r.Header.Get("X-Kloud-Org")); rawOrg != "" {
		orgID, role, err := s.resolveActiveOrg(r)
		if err != nil {
			writeJSONError(w, http.StatusForbidden, "acesso negado à organização")
			return
		}
		if !model.OrgRoleCanReadBuckets(role) {
			writeJSON(w, http.StatusOK, &model.Stats{})
			return
		}
		stats, err := s.svc.Buckets.GetStatsForOrg(r.Context(), orgID)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "falha ao carregar estatísticas")
			return
		}
		writeJSON(w, http.StatusOK, stats)
		return
	}
	stats, err := s.svc.Buckets.GetStats(r.Context(), user)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao carregar estatísticas")
		return
	}
	writeJSON(w, http.StatusOK, stats)
}
