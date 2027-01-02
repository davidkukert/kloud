package console

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/davidkukert/kloud/internal/crypto"
	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/repo"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/oauth2"
)

const oidcStateCookieName = "kloud_oidc_state"

type oidcRuntime struct {
	issuer             string
	clientID           string
	audience           string
	provider           *oidc.Provider
	oauth2Conf         oauth2.Config
	idVerifier         *oidc.IDTokenVerifier
	accessVerifier     *oidc.IDTokenVerifier
	endSessionEndpoint string
	httpClient         *http.Client
}

type oidcUserClaims struct {
	Sub               string   `json:"sub"`
	Name              string   `json:"name"`
	Email             string   `json:"email"`
	EmailVerified     bool     `json:"email_verified"`
	PreferredUsername string   `json:"preferred_username"`
	Roles             []string `json:"roles"`
	Permissions       []string `json:"permissions"`
}

var oidcUsernameSanitizeRe = regexp.MustCompile(`[^a-zA-Z0-9._-]`)

func (s *Server) isCookieSecure() bool {
	return s.svc.Cfg.CookieSecure || strings.HasPrefix(strings.ToLower(s.svc.Cfg.ConsolePublicURL), "https://")
}

func sanitizeReturnTo(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") {
		return "/"
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f || raw[i] == '\\' {
			return "/"
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "" || u.Host != "" || !strings.HasPrefix(u.Path, "/") || strings.HasPrefix(u.Path, "//") {
		return "/"
	}
	return raw
}

func (s *Server) getOIDCRuntime(ctx context.Context) (*oidcRuntime, error) {
	issuer := s.svc.Cfg.OIDCIssuer
	clientID := s.svc.Cfg.OIDCClientID
	audience := s.svc.Cfg.OIDCEffectiveAudience()

	s.oidcMu.Lock()
	if s.oidcRT != nil && s.oidcRT.issuer == issuer && s.oidcRT.clientID == clientID && s.oidcRT.audience == audience {
		rt := s.oidcRT
		s.oidcMu.Unlock()
		return rt, nil
	}
	s.oidcMu.Unlock()

	httpClient := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	oidcCtx := oidc.ClientContext(ctx, httpClient)
	provider, err := oidc.NewProvider(oidcCtx, issuer)
	if err != nil {
		return nil, fmt.Errorf("oidc discovery failed: %w", err)
	}
	var extra struct {
		EndSessionEndpoint string `json:"end_session_endpoint"`
	}
	_ = provider.Claims(&extra)

	endpoint := provider.Endpoint()
	endpoint.AuthStyle = oauth2.AuthStyleInHeader

	rt := &oidcRuntime{
		issuer:   issuer,
		clientID: clientID,
		audience: audience,
		provider: provider,
		oauth2Conf: oauth2.Config{
			ClientID:     clientID,
			ClientSecret: s.svc.Cfg.OIDCClientSecret,
			Endpoint:     endpoint,
			RedirectURL:  s.svc.Cfg.OIDCEffectiveRedirectURL(),
			Scopes:       []string{oidc.ScopeOpenID, "profile", "email"},
		},
		idVerifier: provider.Verifier(&oidc.Config{
			ClientID:             clientID,
			SupportedSigningAlgs: []string{oidc.RS256},
		}),
		accessVerifier: provider.Verifier(&oidc.Config{
			ClientID:             audience,
			SupportedSigningAlgs: []string{oidc.RS256},
		}),
		endSessionEndpoint: extra.EndSessionEndpoint,
		httpClient:         httpClient,
	}

	s.oidcMu.Lock()
	s.oidcRT = rt
	s.oidcMu.Unlock()
	return rt, nil
}

func (s *Server) oidcMappedRole(permissions []string) string {
	adminPerm := s.svc.Cfg.OIDCAdminPermission
	if adminPerm == "" {
		return ""
	}
	if slices.Contains(permissions, adminPerm) {
		return model.RoleAdmin
	}
	return model.RoleUser
}

func (s *Server) clearOIDCStateCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookieName,
		Value:    "",
		Path:     "/api/v1/auth/oidc",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.isCookieSecure(),
	})
}

type oidcStatePayload struct {
	State    string `json:"state"`
	Nonce    string `json:"nonce"`
	PKCE     string `json:"pkce"`
	ReturnTo string `json:"return_to"`
	Exp      int64  `json:"exp"`
}

func (s *Server) handleOIDCLogin(w http.ResponseWriter, r *http.Request) {
	if !s.svc.Cfg.OIDCEnabled() {
		writeJSONError(w, http.StatusNotFound, "SSO / OIDC não está configurado")
		return
	}
	rt, err := s.getOIDCRuntime(r.Context())
	if err != nil {
		slog.Warn("falha na descoberta OIDC", "issuer", s.svc.Cfg.OIDCIssuer, "err", err)
		http.Redirect(w, r, "/?sso_error=discovery", http.StatusFound)
		return
	}
	state, err := crypto.GenerateToken()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao gerar state OIDC")
		return
	}
	nonce, err := crypto.GenerateToken()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao gerar nonce OIDC")
		return
	}
	pkce := oauth2.GenerateVerifier()
	returnTo := sanitizeReturnTo(r.URL.Query().Get("return_to"))

	rawPayload, err := json.Marshal(oidcStatePayload{
		State:    state,
		Nonce:    nonce,
		PKCE:     pkce,
		ReturnTo: returnTo,
		Exp:      time.Now().UTC().Add(time.Hour).Unix(),
	})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao preparar state OIDC")
		return
	}
	sealed, err := s.svc.Cipher.Encrypt(string(rawPayload))
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao proteger state OIDC")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookieName,
		Value:    base64.RawURLEncoding.EncodeToString([]byte(sealed)),
		Path:     "/api/v1/auth/oidc",
		MaxAge:   3600,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.isCookieSecure(),
	})

	opts := []oauth2.AuthCodeOption{
		oidc.Nonce(nonce),
		oauth2.S256ChallengeOption(pkce),
	}
	if r.URL.Query().Get("prompt") == "login" {
		opts = append(opts, oauth2.SetAuthURLParam("prompt", "login"))
	}
	if hint := strings.TrimSpace(r.URL.Query().Get("login_hint")); hint != "" {
		opts = append(opts, oauth2.SetAuthURLParam("login_hint", hint))
	}
	http.Redirect(w, r, rt.oauth2Conf.AuthCodeURL(state, opts...), http.StatusFound)
}

func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	if !s.svc.Cfg.OIDCEnabled() {
		http.Error(w, "OIDC disabled", http.StatusNotFound)
		return
	}
	stateCookie, err := r.Cookie(oidcStateCookieName)
	s.clearOIDCStateCookie(w)

	if errCode := strings.TrimSpace(r.URL.Query().Get("error")); errCode != "" {
		http.Redirect(w, r, "/?sso_error="+url.QueryEscape(errCode), http.StatusFound)
		return
	}
	if err != nil || stateCookie.Value == "" {
		http.Redirect(w, r, "/?sso_error=invalid_state", http.StatusFound)
		return
	}
	encBytes, err := base64.RawURLEncoding.DecodeString(stateCookie.Value)
	if err != nil {
		http.Redirect(w, r, "/?sso_error=invalid_state", http.StatusFound)
		return
	}
	plainJSON, err := s.svc.Cipher.Decrypt(string(encBytes))
	if err != nil {
		http.Redirect(w, r, "/?sso_error=invalid_state", http.StatusFound)
		return
	}
	var saved oidcStatePayload
	if err := json.Unmarshal([]byte(plainJSON), &saved); err != nil {
		http.Redirect(w, r, "/?sso_error=invalid_state", http.StatusFound)
		return
	}
	if saved.Exp <= 0 || time.Now().UTC().Unix() > saved.Exp {
		http.Redirect(w, r, "/?sso_error=invalid_state", http.StatusFound)
		return
	}
	state := saved.State
	nonce := saved.Nonce
	pkce := saved.PKCE
	returnTo := sanitizeReturnTo(saved.ReturnTo)
	code := strings.TrimSpace(r.URL.Query().Get("code"))
	gotState := r.URL.Query().Get("state")

	if state == "" || nonce == "" || pkce == "" || code == "" ||
		subtle.ConstantTimeCompare([]byte(state), []byte(gotState)) != 1 {
		http.Redirect(w, r, "/?sso_error=invalid_state", http.StatusFound)
		return
	}
	if issParam := r.URL.Query().Get("iss"); issParam != "" && issParam != s.svc.Cfg.OIDCIssuer {
		http.Redirect(w, r, "/?sso_error=invalid_issuer", http.StatusFound)
		return
	}

	rt, err := s.getOIDCRuntime(r.Context())
	if err != nil {
		slog.Warn("oidc callback discovery error", "err", err)
		http.Redirect(w, r, "/?sso_error=discovery", http.StatusFound)
		return
	}
	oidcCtx := oidc.ClientContext(r.Context(), rt.httpClient)

	token, err := rt.oauth2Conf.Exchange(oidcCtx, code, oauth2.VerifierOption(pkce))
	if err != nil {
		slog.Warn("oidc token exchange error", "err", err)
		http.Redirect(w, r, "/?sso_error=token_exchange", http.StatusFound)
		return
	}
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		http.Redirect(w, r, "/?sso_error=id_token", http.StatusFound)
		return
	}
	idToken, err := rt.idVerifier.Verify(oidcCtx, rawIDToken)
	if err != nil {
		slog.Warn("oidc id_token verify error", "err", err)
		http.Redirect(w, r, "/?sso_error=id_token", http.StatusFound)
		return
	}
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(nonce)) != 1 {
		http.Redirect(w, r, "/?sso_error=nonce", http.StatusFound)
		return
	}

	ui, err := rt.provider.UserInfo(oidcCtx, oauth2.StaticTokenSource(token))
	if err != nil || ui.Subject == "" || ui.Subject != idToken.Subject {
		slog.Warn("oidc userinfo error", "err", err)
		http.Redirect(w, r, "/?sso_error=userinfo", http.StatusFound)
		return
	}
	claims := oidcUserClaims{
		Sub:           ui.Subject,
		Email:         ui.Email,
		EmailVerified: ui.EmailVerified,
	}
	if err := ui.Claims(&claims); err != nil {
		slog.Warn("oidc userinfo claims decode error", "err", err)
		http.Redirect(w, r, "/?sso_error=userinfo", http.StatusFound)
		return
	}
	claims.Sub = ui.Subject
	if claims.Email == "" {
		claims.Email = ui.Email
	}
	if !claims.EmailVerified {
		claims.EmailVerified = ui.EmailVerified
	}

	mappedRole := s.oidcMappedRole(claims.Permissions)
	user, err := s.resolveOIDCUser(r.Context(), claims, mappedRole)
	if err != nil || !user.IsActive {
		slog.Warn("oidc user resolve failed", "sub", claims.Sub, "err", err)
		http.Redirect(w, r, "/?sso_error=account", http.StatusFound)
		return
	}

	rawToken, expiresAt, err := s.svc.CreateSessionWithIDToken(r.Context(), user.ID, s.svc.Cfg.OIDCEffectiveSessionTTL(), rawIDToken)
	if err != nil {
		slog.Warn("oidc create session failed", "user_id", user.ID, "err", err)
		http.Redirect(w, r, "/?sso_error=session", http.StatusFound)
		return
	}
	s.setSessionCookie(w, rawToken, expiresAt)
	if s.svc.Audit != nil {
		_ = s.svc.Audit.InsertAuditLog(r.Context(), &model.AuditLog{
			ActorUserID:   &user.ID,
			ActorUsername: user.Username,
			Source:        model.AuditSourceConsole,
			Action:        "LoginOIDC",
			StatusCode:    http.StatusFound,
			RemoteIP:      s.realIP(r),
		})
	}
	http.Redirect(w, r, returnTo, http.StatusFound)
}

func (s *Server) authenticateOIDCBearer(ctx context.Context, rawToken string) (*model.User, error) {
	rt, err := s.getOIDCRuntime(ctx)
	if err != nil {
		return nil, err
	}
	oidcCtx := oidc.ClientContext(ctx, rt.httpClient)
	verified, err := rt.accessVerifier.Verify(oidcCtx, rawToken)
	if err != nil {
		return nil, err
	}
	var claims struct {
		Sub         string   `json:"sub"`
		Roles       []string `json:"roles"`
		Permissions []string `json:"permissions"`
	}
	if err := verified.Claims(&claims); err != nil {
		return nil, err
	}
	claims.Sub = verified.Subject
	if claims.Sub == "" {
		return nil, errors.New("missing subject in access token")
	}
	mappedRole := s.oidcMappedRole(claims.Permissions)

	u, err := s.svc.Users.GetUserByOIDCSubject(ctx, claims.Sub)
	if err == nil {
		if !u.IsActive {
			return nil, errors.New("user is inactive")
		}
		if mappedRole != "" && u.Role != mappedRole {
			synced, serr := s.svc.Users.SyncOIDCUserProfile(ctx, u.ID, "", false, "", mappedRole)
			if serr != nil {
				return nil, fmt.Errorf("failed to sync oidc role: %w", serr)
			}
			u = synced
		}
		return u, nil
	}
	if !errors.Is(err, repo.ErrNotFound) {
		return nil, err
	}

	// First-time API caller with a valid access token: fetch /userinfo once to provision account.
	ui, err := rt.provider.UserInfo(oidcCtx, oauth2.StaticTokenSource(&oauth2.Token{
		AccessToken: rawToken,
		TokenType:   "Bearer",
	}))
	if err != nil || ui.Subject != claims.Sub {
		return nil, errors.New("failed to resolve userinfo for bearer token")
	}
	uc := oidcUserClaims{
		Sub:           ui.Subject,
		Email:         ui.Email,
		EmailVerified: ui.EmailVerified,
		Roles:         claims.Roles,
		Permissions:   claims.Permissions,
	}
	if err := ui.Claims(&uc); err != nil {
		return nil, err
	}
	uc.Sub = ui.Subject
	if len(uc.Permissions) == 0 {
		uc.Permissions = claims.Permissions
	}
	user, err := s.resolveOIDCUser(ctx, uc, s.oidcMappedRole(uc.Permissions))
	if err != nil || !user.IsActive {
		return nil, errors.New("account unavailable")
	}
	return user, nil
}

func (s *Server) buildOIDCLogoutURL(ctx context.Context, idTokenEnc string) string {
	rt, err := s.getOIDCRuntime(ctx)
	if err != nil || rt.endSessionEndpoint == "" {
		return ""
	}
	u, err := url.Parse(rt.endSessionEndpoint)
	if err != nil {
		return ""
	}
	q := u.Query()
	q.Set("client_id", s.svc.Cfg.OIDCClientID)
	q.Set("post_logout_redirect_uri", s.svc.Cfg.OIDCEffectivePostLogoutURL())
	if idTokenEnc != "" {
		if rawID, err := s.svc.Cipher.Decrypt(idTokenEnc); err == nil && rawID != "" {
			q.Set("id_token_hint", rawID)
		}
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func (s *Server) resolveOIDCUser(ctx context.Context, claims oidcUserClaims, mappedRole string) (*model.User, error) {
	email := strings.TrimSpace(strings.ToLower(claims.Email))
	displayName := strings.TrimSpace(claims.Name)

	// 1. Primary lookup strictly by sub.
	if u, err := s.svc.Users.GetUserByOIDCSubject(ctx, claims.Sub); err == nil {
		if !u.IsActive {
			return u, nil
		}
		synced, serr := s.svc.Users.SyncOIDCUserProfile(ctx, u.ID, email, claims.EmailVerified, displayName, mappedRole)
		if serr != nil {
			return nil, serr
		}
		s.ensurePersonalOrg(ctx, synced)
		return synced, nil
	}

	// 2. Safe one-time linking for pre-existing local accounts with verified email and no bound sub.
	if email != "" {
		if existing, err := s.svc.Users.GetUserByUsernameOrEmail(ctx, email); err == nil && strings.EqualFold(existing.Email, email) {
			if existing.OIDCSubject != "" || !existing.EmailVerified || !claims.EmailVerified {
				return nil, errors.New("email conflict with existing unlinked or unverified account")
			}
			if !existing.IsActive {
				return nil, errors.New("account disabled")
			}
			linked, lerr := s.svc.Users.LinkUserOIDCSubject(ctx, existing.ID, claims.Sub)
			if lerr != nil {
				return nil, lerr
			}
			if !linked {
				return nil, errors.New("failed to link oidc subject to existing account")
			}
			synced, serr := s.svc.Users.SyncOIDCUserProfile(ctx, existing.ID, email, claims.EmailVerified, displayName, mappedRole)
			if serr != nil {
				return nil, serr
			}
			s.ensurePersonalOrg(ctx, synced)
			return synced, nil
		}
	}

	// 3. Provision a brand-new user bound to sub.
	base := strings.TrimSpace(claims.PreferredUsername)
	if base == "" && email != "" {
		base, _, _ = strings.Cut(email, "@")
	}
	if base == "" {
		base = displayName
	}
	base = strings.ToLower(oidcUsernameSanitizeRe.ReplaceAllString(strings.ReplaceAll(base, " ", "."), ""))
	if base == "" {
		base = "sso-user"
	}
	username := base
	if _, err := s.svc.Users.GetUserByUsernameOrEmail(ctx, username); err == nil {
		username = fmt.Sprintf("%s-%s", base, uuid.New().String()[:6])
	}
	if email == "" {
		email = username + "@oidc.local"
	}
	role := model.RoleUser
	if mappedRole != "" {
		role = mappedRole
	}
	randPwd, _ := crypto.GenerateToken()
	hash, _ := bcrypt.GenerateFromPassword([]byte(randPwd), bcrypt.DefaultCost)
	u := &model.User{
		ID:            uuid.New(),
		Username:      username,
		DisplayName:   displayName,
		Email:         email,
		EmailVerified: claims.EmailVerified,
		PasswordHash:  string(hash),
		Role:          role,
		IsActive:      true,
		OIDCSubject:   claims.Sub,
	}
	if err := s.svc.Users.CreateUser(ctx, u); err != nil {
		return nil, err
	}
	s.ensurePersonalOrg(ctx, u)
	if s.billing != nil {
		_, _ = s.billing.Repo().EnsureAccount(ctx, u.ID, u.Role == model.RoleAdmin)
	}
	return u, nil
}
