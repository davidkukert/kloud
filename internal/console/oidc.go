package console

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/davidkukert/kloud/internal/crypto"
	"github.com/davidkukert/kloud/internal/model"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

const oidcStateCookieName = "kloud_oidc_state"

type oidcDiscovery struct {
	Issuer                string
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
	fetchedAt             time.Time
}

var oidcUsernameSanitizeRe = regexp.MustCompile(`[^a-zA-Z0-9._-]`)

func (s *Server) getOIDCDiscovery(ctx context.Context) (*oidcDiscovery, error) {
	issuer := s.svc.Cfg.OIDCIssuer
	s.oidcMu.Lock()
	if s.oidcDisc != nil && s.oidcDisc.Issuer == issuer && time.Since(s.oidcDisc.fetchedAt) < time.Hour {
		d := s.oidcDisc
		s.oidcMu.Unlock()
		return d, nil
	}
	s.oidcMu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, issuer+"/.well-known/openid-configuration", nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("oidc discovery returned %d", resp.StatusCode)
	}
	var disc oidcDiscovery
	if err := json.NewDecoder(resp.Body).Decode(&disc); err != nil {
		return nil, err
	}
	if disc.AuthorizationEndpoint == "" || disc.TokenEndpoint == "" || disc.UserinfoEndpoint == "" {
		return nil, fmt.Errorf("incomplete oidc discovery document")
	}
	disc.Issuer = issuer
	disc.fetchedAt = time.Now()

	s.oidcMu.Lock()
	s.oidcDisc = &disc
	s.oidcMu.Unlock()
	return &disc, nil
}

func (s *Server) oidcRedirectURI(r *http.Request) string {
	if s.svc.Cfg.OIDCRedirectURL != "" {
		return s.svc.Cfg.OIDCRedirectURL
	}
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	return fmt.Sprintf("%s://%s/api/v1/auth/oidc/callback", scheme, r.Host)
}

func (s *Server) handleOIDCLogin(w http.ResponseWriter, r *http.Request) {
	if !s.svc.Cfg.OIDCEnabled() {
		writeJSONError(w, http.StatusNotFound, "SSO / OIDC não está configurado")
		return
	}
	disc, err := s.getOIDCDiscovery(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "falha ao consultar provedor OIDC: "+err.Error())
		return
	}
	state, err := crypto.GenerateToken()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao gerar state OIDC")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookieName,
		Value:    state,
		Path:     "/api/v1/auth/oidc",
		MaxAge:   600,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.svc.Cfg.CookieSecure,
	})

	u, err := url.Parse(disc.AuthorizationEndpoint)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "authorization_endpoint inválido")
		return
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", s.svc.Cfg.OIDCClientID)
	q.Set("redirect_uri", s.oidcRedirectURI(r))
	q.Set("scope", "openid profile email")
	q.Set("state", state)
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	if !s.svc.Cfg.OIDCEnabled() {
		http.Error(w, "OIDC disabled", http.StatusNotFound)
		return
	}
	stateCookie, err := r.Cookie(oidcStateCookieName)
	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookieName,
		Value:    "",
		Path:     "/api/v1/auth/oidc",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.svc.Cfg.CookieSecure,
	})
	state := r.URL.Query().Get("state")
	code := r.URL.Query().Get("code")
	if err != nil || state == "" || stateCookie.Value != state || code == "" {
		http.Redirect(w, r, "/?sso_error=invalid_state", http.StatusFound)
		return
	}

	disc, err := s.getOIDCDiscovery(r.Context())
	if err != nil {
		http.Redirect(w, r, "/?sso_error=discovery", http.StatusFound)
		return
	}

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {s.oidcRedirectURI(r)},
		"client_id":     {s.svc.Cfg.OIDCClientID},
		"client_secret": {s.svc.Cfg.OIDCClientSecret},
	}
	client := &http.Client{Timeout: 10 * time.Second}
	tokenReq, _ := http.NewRequestWithContext(r.Context(), http.MethodPost, disc.TokenEndpoint, strings.NewReader(form.Encode()))
	tokenReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokenReq.Header.Set("Accept", "application/json")
	tokenResp, err := client.Do(tokenReq)
	if err != nil {
		http.Redirect(w, r, "/?sso_error=token_exchange", http.StatusFound)
		return
	}
	defer tokenResp.Body.Close()
	if tokenResp.StatusCode != http.StatusOK {
		http.Redirect(w, r, "/?sso_error=token_status", http.StatusFound)
		return
	}
	var tokenPayload struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(tokenResp.Body).Decode(&tokenPayload); err != nil || tokenPayload.AccessToken == "" {
		http.Redirect(w, r, "/?sso_error=token_parse", http.StatusFound)
		return
	}

	uiReq, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, disc.UserinfoEndpoint, nil)
	uiReq.Header.Set("Authorization", "Bearer "+tokenPayload.AccessToken)
	uiResp, err := client.Do(uiReq)
	if err != nil {
		http.Redirect(w, r, "/?sso_error=userinfo", http.StatusFound)
		return
	}
	defer uiResp.Body.Close()
	if uiResp.StatusCode != http.StatusOK {
		http.Redirect(w, r, "/?sso_error=userinfo_status", http.StatusFound)
		return
	}
	var info struct {
		Sub               string `json:"sub"`
		Email             string `json:"email"`
		PreferredUsername string `json:"preferred_username"`
		Name              string `json:"name"`
	}
	if err := json.NewDecoder(uiResp.Body).Decode(&info); err != nil || info.Sub == "" {
		http.Redirect(w, r, "/?sso_error=userinfo_parse", http.StatusFound)
		return
	}

	user, err := s.resolveOIDCUser(r.Context(), info.Sub, info.Email, info.PreferredUsername, info.Name)
	if err != nil || !user.IsActive {
		http.Redirect(w, r, "/?sso_error=account", http.StatusFound)
		return
	}

	rawToken, expiresAt, err := s.svc.CreateSession(r.Context(), user.ID, sessionDuration)
	if err != nil {
		http.Redirect(w, r, "/?sso_error=session", http.StatusFound)
		return
	}
	s.setSessionCookie(w, rawToken, expiresAt)
	http.Redirect(w, r, "/", http.StatusFound)
}

func (s *Server) resolveOIDCUser(ctx context.Context, sub, email, preferredUsername, name string) (*model.User, error) {
	if u, err := s.svc.Users.GetUserByOIDCSubject(ctx, sub); err == nil {
		return u, nil
	}
	email = strings.TrimSpace(strings.ToLower(email))
	if email != "" {
		if existing, err := s.svc.Users.GetUserByUsernameOrEmail(ctx, email); err == nil {
			_, _ = s.svc.Users.Pool().Exec(ctx, `UPDATE users SET oidc_subject = $2, updated_at = NOW() WHERE id = $1`, existing.ID, sub)
			existing.OIDCSubject = sub
			return existing, nil
		}
	}

	base := strings.TrimSpace(preferredUsername)
	if base == "" && email != "" {
		base, _, _ = strings.Cut(email, "@")
	}
	if base == "" {
		base = name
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
	randPwd, _ := crypto.GenerateToken()
	hash, _ := bcrypt.GenerateFromPassword([]byte(randPwd), bcrypt.DefaultCost)
	u := &model.User{
		ID:            uuid.New(),
		Username:      username,
		Email:         email,
		EmailVerified: true,
		PasswordHash:  string(hash),
		Role:          model.RoleUser,
		IsActive:      true,
		OIDCSubject:   sub,
	}
	if err := s.svc.Users.CreateUser(ctx, u); err != nil {
		return nil, err
	}
	s.ensurePersonalOrg(ctx, u)
	return u, nil
}
