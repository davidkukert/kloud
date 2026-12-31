package console

import (
	"net/http"
	"strings"
	"time"

	"github.com/davidkukert/kloud/internal/crypto"
)

const sessionDuration = 7 * 24 * time.Hour

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Identifier string `json:"identifier"`
		Username   string `json:"username"`
		Password   string `json:"password"`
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

	user, err := s.svc.AuthenticateUser(r.Context(), identifier, req.Password)
	if err != nil {
		writeJSONError(w, http.StatusUnauthorized, "credenciais inválidas ou conta desativada")
		return
	}

	rawToken, expiresAt, err := s.svc.CreateSession(r.Context(), user.ID, sessionDuration)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao criar sessão")
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    rawToken,
		Path:     "/",
		Expires:  expiresAt,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.svc.Cfg.CookieSecure,
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"user":          user,
		"s3_public_url": s.svc.Cfg.S3PublicURL,
		"region":        s.svc.Cfg.Region,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if token := extractSessionToken(r); token != "" {
		_ = s.svc.Users.DeleteSession(r.Context(), crypto.HashToken(token))
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.svc.Cfg.CookieSecure,
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"user":          user,
		"s3_public_url": s.svc.Cfg.S3PublicURL,
		"region":        s.svc.Cfg.Region,
		"s3_domain":     s.svc.Cfg.S3Domain,
	})
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	stats, err := s.svc.Buckets.GetStats(r.Context(), user)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao carregar estatísticas")
		return
	}
	writeJSON(w, http.StatusOK, stats)
}
