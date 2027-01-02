package console

import (
	"crypto/rand"
	"errors"
	"fmt"
	"html"
	"io"
	"math/big"
	"mime"
	"net/http"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/repo"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

var (
	slugRe        = regexp.MustCompile(`^[a-zA-Z0-9_-]{3,32}$`)
	slugAlphabet  = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
)

func generateShareSlug(n int) (string, error) {
	b := make([]byte, n)
	max := big.NewInt(int64(len(slugAlphabet)))
	for i := range b {
		v, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		b[i] = slugAlphabet[v.Int64()]
	}
	return string(b), nil
}

func (s *Server) shareURL(slug string) string {
	return s.svc.Cfg.ConsolePublicURL + "/s/" + slug
}

func (s *Server) handleListShares(w http.ResponseWriter, r *http.Request) {
	if s.svc.Shares == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "serviço de compartilhamento indisponível")
		return
	}
	orgID, role, err := s.resolveActiveOrg(r)
	if err != nil || !model.OrgRoleCanReadBuckets(role) {
		writeJSONError(w, http.StatusForbidden, "acesso negado a esta organização")
		return
	}
	items, err := s.svc.Shares.ListSharesByOrg(r.Context(), orgID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao listar compartilhamentos")
		return
	}
	type shareResp struct {
		model.ShareLink
		URL string `json:"url"`
	}
	out := make([]shareResp, 0, len(items))
	for _, it := range items {
		out = append(out, shareResp{ShareLink: it, URL: s.shareURL(it.Slug)})
	}
	writeJSON(w, http.StatusOK, map[string]any{"shares": out})
}

func (s *Server) handleCreateShare(w http.ResponseWriter, r *http.Request) {
	if s.svc.Shares == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "serviço de compartilhamento indisponível")
		return
	}
	user := currentUser(r)
	bucketName := r.PathValue("name")
	b, err := s.svc.Buckets.GetBucketByName(r.Context(), bucketName)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "bucket não encontrado")
		return
	}
	if !s.svc.CanWriteBucketCtx(r.Context(), user, b) {
		writeJSONError(w, http.StatusForbidden, "acesso negado")
		return
	}
	if !s.checkConsoleBilling(w, r, b.BillingOrgID(), "write", 0) {
		return
	}
	var req struct {
		Key          string `json:"key"`
		VersionID    string `json:"version_id"`
		Slug         string `json:"slug"`
		Password     string `json:"password"`
		MaxDownloads int    `json:"max_downloads"`
		ExpiresHours int    `json:"expires_hours"`
		ExpiresAt    string `json:"expires_at"`
	}
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.Key) == "" {
		writeJSONError(w, http.StatusBadRequest, "key é obrigatória")
		return
	}
	var obj *model.ObjectVersion
	if req.VersionID != "" {
		obj, err = s.svc.Objects.GetObjectByVersion(r.Context(), b.ID, req.Key, req.VersionID)
		if err != nil || obj.IsDeleteMarker {
			writeJSONError(w, http.StatusNotFound, "versão do objeto não encontrada")
			return
		}
	} else {
		obj, err = s.svc.Objects.GetLatestObject(r.Context(), b.ID, req.Key)
		if err != nil || obj.IsDeleteMarker {
			writeJSONError(w, http.StatusNotFound, "objeto não encontrado")
			return
		}
	}
	if obj.IsSSEC() {
		writeJSONError(w, http.StatusBadRequest, "objetos criptografados com SSE-C não podem ser compartilhados via link público")
		return
	}

	slug := strings.TrimSpace(req.Slug)
	if slug != "" {
		if !slugRe.MatchString(slug) {
			writeJSONError(w, http.StatusBadRequest, "slug inválido: use 3 a 32 caracteres (letras, números, _ ou -)")
			return
		}
	} else {
		slug, err = generateShareSlug(8)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "falha ao gerar link")
			return
		}
	}

	pwdHash := ""
	if req.Password != "" {
		if len(req.Password) > 72 {
			writeJSONError(w, http.StatusBadRequest, "a senha deve ter no máximo 72 bytes")
			return
		}
		h, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
		if err != nil {
			if errors.Is(err, bcrypt.ErrPasswordTooLong) {
				writeJSONError(w, http.StatusBadRequest, "a senha deve ter no máximo 72 bytes")
				return
			}
			writeJSONError(w, http.StatusInternalServerError, "falha ao proteger senha")
			return
		}
		pwdHash = string(h)
	}

	var expiresAt *time.Time
	if req.ExpiresAt != "" {
		t, err := time.Parse(time.RFC3339, req.ExpiresAt)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "expires_at deve estar em formato RFC3339")
			return
		}
		expiresAt = &t
	} else if req.ExpiresHours > 0 {
		t := time.Now().UTC().Add(time.Duration(req.ExpiresHours) * time.Hour)
		expiresAt = &t
	}

	maxDL := req.MaxDownloads
	if maxDL < 0 {
		maxDL = 0
	}

	link := &model.ShareLink{
		ID:           uuid.New(),
		Slug:         slug,
		BucketID:     b.ID,
		BucketName:   b.Name,
		ObjectKey:    req.Key,
		VersionID:    req.VersionID,
		CreatedBy:    user.ID,
		PasswordHash: pwdHash,
		MaxDownloads: maxDL,
		ExpiresAt:    expiresAt,
	}
	if err := s.svc.Shares.CreateShare(r.Context(), link); err != nil {
		if errors.Is(err, repo.ErrAlreadyExists) {
			writeJSONError(w, http.StatusConflict, "este slug já está em uso")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "falha ao criar compartilhamento")
		return
	}
	s.recordConsoleAudit(r, "CreateShareLink", b.Name, req.Key, http.StatusCreated)
	writeJSON(w, http.StatusCreated, map[string]any{
		"share": link,
		"url":   s.shareURL(link.Slug),
	})
}

func (s *Server) handleDeleteShare(w http.ResponseWriter, r *http.Request) {
	if s.svc.Shares == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "serviço de compartilhamento indisponível")
		return
	}
	user := currentUser(r)
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "id inválido")
		return
	}
	share, err := s.svc.Shares.GetShareByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "link não encontrado")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "falha ao carregar link")
		return
	}
	b, err := s.svc.Buckets.GetBucketByID(r.Context(), share.BucketID)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "bucket não encontrado")
		return
	}
	allowed := user.Role == model.RoleAdmin ||
		s.svc.CanManageBucketCtx(r.Context(), user, b) ||
		(share.CreatedBy == user.ID && s.svc.CanWriteBucketCtx(r.Context(), user, b))
	if !allowed {
		writeJSONError(w, http.StatusForbidden, "sem permissão para revogar este link")
		return
	}
	if err := s.svc.Shares.DeleteShare(r.Context(), id, nil); err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "link não encontrado")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "falha ao remover link")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleViewShare(w http.ResponseWriter, r *http.Request) {
	if s.svc.Shares == nil {
		renderShareMessage(w, http.StatusServiceUnavailable, "Serviço indisponível", "O serviço de compartilhamento não está habilitado.")
		return
	}
	slug := r.PathValue("slug")
	link, err := s.svc.Shares.GetShareBySlug(r.Context(), slug)
	if err != nil {
		renderShareMessage(w, http.StatusNotFound, "Link não encontrado", "Este link de compartilhamento não existe ou foi removido.")
		return
	}
	if shareExpiredOrExhausted(link) {
		renderShareMessage(w, http.StatusGone, "Link expirado", "Este link atingiu o limite de downloads ou expirou.")
		return
	}
	obj, err := s.loadShareObject(r, link)
	if err != nil {
		renderShareMessage(w, http.StatusNotFound, "Arquivo indisponível", "O arquivo compartilhado não está mais disponível.")
		return
	}

	if r.URL.Query().Get("dl") == "1" && !link.HasPassword {
		s.streamShareDownload(w, r, link, obj)
		return
	}
	renderSharePage(w, http.StatusOK, link, obj, "")
}

func (s *Server) handleDownloadShare(w http.ResponseWriter, r *http.Request) {
	if s.svc.Shares == nil {
		renderShareMessage(w, http.StatusServiceUnavailable, "Serviço indisponível", "O serviço de compartilhamento não está habilitado.")
		return
	}
	slug := r.PathValue("slug")
	link, err := s.svc.Shares.GetShareBySlug(r.Context(), slug)
	if err != nil {
		renderShareMessage(w, http.StatusNotFound, "Link não encontrado", "Este link de compartilhamento não existe ou foi removido.")
		return
	}
	if shareExpiredOrExhausted(link) {
		renderShareMessage(w, http.StatusGone, "Link expirado", "Este link atingiu o limite de downloads ou expirou.")
		return
	}
	obj, err := s.loadShareObject(r, link)
	if err != nil {
		renderShareMessage(w, http.StatusNotFound, "Arquivo indisponível", "O arquivo compartilhado não está mais disponível.")
		return
	}
	if link.HasPassword {
		now := nowUTC()
		limitKey := "share:" + s.realIP(r) + ":" + slug
		if allowed, retryAfter := s.loginLimiter.Allow(limitKey, now); !allowed {
			w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())))
			renderSharePage(w, http.StatusTooManyRequests, link, obj, "Muitas tentativas incorretas. Aguarde alguns minutos.")
			return
		}
		_ = r.ParseForm()
		pwd := r.FormValue("password")
		if bcrypt.CompareHashAndPassword([]byte(link.PasswordHash), []byte(pwd)) != nil {
			s.loginLimiter.RecordFailure(limitKey, now)
			renderSharePage(w, http.StatusUnauthorized, link, obj, "Senha incorreta. Tente novamente.")
			return
		}
		s.loginLimiter.Reset(limitKey)
	}
	s.streamShareDownload(w, r, link, obj)
}

func (s *Server) loadShareObject(r *http.Request, link *model.ShareLink) (*model.ObjectVersion, error) {
	var (
		obj *model.ObjectVersion
		err error
	)
	if link.VersionID != "" {
		obj, err = s.svc.Objects.GetObjectByVersion(r.Context(), link.BucketID, link.ObjectKey, link.VersionID)
	} else {
		obj, err = s.svc.Objects.GetLatestObject(r.Context(), link.BucketID, link.ObjectKey)
	}
	if err != nil || obj.IsDeleteMarker {
		return nil, repo.ErrNotFound
	}
	return obj, nil
}

func (s *Server) streamShareDownload(w http.ResponseWriter, r *http.Request, link *model.ShareLink, obj *model.ObjectVersion) {
	b, _ := s.svc.Buckets.GetBucketByID(r.Context(), link.BucketID)
	if b != nil && s.svc.Billing != nil {
		if err := s.svc.Billing.CheckAccess(r.Context(), b.BillingOrgID(), "read", 0); err != nil {
			renderShareMessage(w, http.StatusPaymentRequired, "Download indisponível", "O proprietário deste arquivo atingiu o limite do plano ou possui pendência financeira.")
			return
		}
	}
	if obj.IsSSEC() {
		renderShareMessage(w, http.StatusBadRequest, "Criptografia SSE-C", "Este objeto usa criptografia com chave do cliente (SSE-C) e só pode ser baixado via API S3.")
		return
	}
	if err := s.svc.Shares.IncrementShareDownload(r.Context(), link.ID); err != nil {
		renderShareMessage(w, http.StatusGone, "Link expirado", "Este link atingiu o limite de downloads ou expirou.")
		return
	}
	rc, err := s.svc.OpenObject(obj)
	if err != nil {
		renderShareMessage(w, http.StatusInternalServerError, "Erro interno", "Não foi possível abrir o arquivo.")
		return
	}
	defer rc.Close()
	filename := filepath.Base(obj.Key)
	disp := mime.FormatMediaType("attachment", map[string]string{"filename": filename})
	if disp == "" {
		disp = "attachment"
	}
	w.Header().Set("Content-Type", obj.ContentType)
	w.Header().Set("Content-Disposition", disp)
	w.Header().Set("Content-Length", strconv.FormatInt(obj.Size, 10))
	w.WriteHeader(http.StatusOK)
	n, _ := io.Copy(w, rc)
	if b != nil && s.svc.Billing != nil {
		s.svc.Billing.RecordUsage(b.BillingOrgID(), b.ID, b.Name, n, 0, 0, 1)
	}
}

func shareExpiredOrExhausted(link *model.ShareLink) bool {
	if link.ExpiresAt != nil && time.Now().UTC().After(*link.ExpiresAt) {
		return true
	}
	if link.MaxDownloads > 0 && link.DownloadCount >= link.MaxDownloads {
		return true
	}
	return false
}

func formatBytesSimple(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(b)/float64(div), "KMGTPE"[exp])
}

func renderSharePage(w http.ResponseWriter, status int, link *model.ShareLink, obj *model.ObjectVersion, errMsg string) {
	name := html.EscapeString(filepath.Base(obj.Key))
	meta := formatBytesSimple(obj.Size) + " · " + html.EscapeString(obj.ContentType)
	extra := ""
	if link.ExpiresAt != nil {
		extra += fmt.Sprintf(`<div class="meta-item">Expira em %s</div>`, html.EscapeString(link.ExpiresAt.Local().Format("02/01/2006 15:04")))
	}
	if link.MaxDownloads > 0 {
		rem := link.MaxDownloads - link.DownloadCount
		if rem < 0 {
			rem = 0
		}
		extra += fmt.Sprintf(`<div class="meta-item">%d download(s) restante(s)</div>`, rem)
	}
	errHTML := ""
	if errMsg != "" {
		errHTML = fmt.Sprintf(`<div class="err">%s</div>`, html.EscapeString(errMsg))
	}
	action := ""
	if link.HasPassword {
		action = fmt.Sprintf(`<form method="POST" action="/s/%s/download">%s<input type="password" name="password" placeholder="Digite a senha do arquivo" required autofocus /><button type="submit">Desbloquear e Baixar</button></form>`, html.EscapeString(link.Slug), errHTML)
	} else {
		action = fmt.Sprintf(`<a class="btn" href="/s/%s?dl=1">Baixar arquivo</a>`, html.EscapeString(link.Slug))
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>%s — Kloud</title>
<style>
:root{--bg:#111111;--card:#181818;--text:#f2f2f2;--muted:#a3a3a3;--border:#262626;--accent:#14b8a6;--accent-h:#2dd4bf;--accent-fg:#071312;--err:#f87171;}
@media (prefers-color-scheme:light){:root{--bg:#f6f6f6;--card:#fff;--text:#111111;--muted:#525252;--border:#e5e5e5;--accent:#0f766e;--accent-h:#115e59;--accent-fg:#fff;--err:#dc2626;}}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--text);}
.card{width:100%%;max-width:440px;background:var(--card);border:1px solid var(--border);border-radius:16px;padding:32px;box-shadow:0 16px 40px rgba(0,0,0,.45);}
.brand{font-weight:700;font-size:15px;color:var(--accent);letter-spacing:.02em;margin-bottom:20px;}
h1{font-size:20px;margin:0 0 8px;word-break:break-word;}.sub{font-size:13px;color:var(--muted);margin-bottom:16px;}
.meta-item{font-size:12px;color:var(--muted);margin-top:4px;}
.sep{height:1px;background:var(--border);margin:20px 0;}
input{width:100%%;padding:11px 13px;border:1px solid var(--border);border-radius:10px;background:transparent;color:var(--text);font-size:14px;margin-bottom:12px;}
button,.btn{display:block;width:100%%;text-align:center;text-decoration:none;border:0;border-radius:10px;padding:12px;background:var(--accent);color:var(--accent-fg);font-weight:600;font-size:14px;cursor:pointer;}
button:hover,.btn:hover{background:var(--accent-h);}
.err{background:rgba(248,113,113,.14);color:var(--err);padding:8px 12px;border-radius:8px;font-size:13px;margin-bottom:12px;}
</style>
</head>
<body>
<div class="card">
  <div class="brand">KLOUD · Arquivo Compartilhado</div>
  <h1>%s</h1>
  <div class="sub">%s</div>
  %s
  <div class="sep"></div>
  %s
</div>
</body>
</html>`, name, name, meta, extra, action)
}

func renderShareMessage(w http.ResponseWriter, status int, title, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="pt-BR"><head><meta charset="utf-8" /><meta name="viewport" content="width=device-width,initial-scale=1" />
<title>%s — Kloud</title>
<style>
:root{--bg:#111111;--card:#181818;--text:#f2f2f2;--muted:#a3a3a3;--border:#262626;--accent:#14b8a6;}
@media (prefers-color-scheme:light){:root{--bg:#f6f6f6;--card:#fff;--text:#111111;--muted:#525252;--border:#e5e5e5;--accent:#0f766e;}}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--text);}
.card{width:100%%;max-width:420px;background:var(--card);border:1px solid var(--border);border-radius:16px;padding:32px;text-align:center;}
.brand{font-weight:700;font-size:14px;color:var(--accent);margin-bottom:16px;}h1{font-size:20px;margin:0 0 8px;}p{font-size:14px;color:var(--muted);margin:0;}
</style></head><body><div class="card"><div class="brand">KLOUD</div><h1>%s</h1><p>%s</p></div></body></html>`,
		html.EscapeString(title), html.EscapeString(title), html.EscapeString(body))
}
