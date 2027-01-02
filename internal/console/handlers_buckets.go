package console

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/repo"
	"github.com/davidkukert/kloud/internal/s3auth"
	"github.com/davidkukert/kloud/internal/service"
	"github.com/davidkukert/kloud/internal/storage"
	"github.com/google/uuid"
)

func nowUTC() time.Time { return time.Now().UTC() }

func (s *Server) handleListBuckets(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	if rawOrg := strings.TrimSpace(r.Header.Get("X-Kloud-Org")); rawOrg != "" {
		orgID, role, err := s.resolveActiveOrg(r)
		if err != nil {
			writeJSONError(w, http.StatusForbidden, "acesso negado a esta organização")
			return
		}
		if !model.OrgRoleCanReadBuckets(role) {
			writeJSON(w, http.StatusOK, map[string]any{"buckets": []model.Bucket{}})
			return
		}
		buckets, err := s.svc.Buckets.ListBucketsByOrg(r.Context(), orgID)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "falha ao listar buckets")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"buckets": buckets})
		return
	}
	var (
		buckets []model.Bucket
		err     error
	)
	if user.Role == model.RoleAdmin {
		buckets, err = s.svc.Buckets.ListBuckets(r.Context(), nil)
	} else {
		buckets, err = s.svc.Buckets.ListBucketsForUser(r.Context(), user.ID)
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao listar buckets")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"buckets": buckets})
}

func (s *Server) handleCreateBucket(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	orgID, role, err := s.resolveActiveOrg(r)
	if err != nil {
		writeJSONError(w, http.StatusForbidden, "acesso negado a esta organização")
		return
	}
	if !model.OrgRoleCanCreateBucket(role) {
		writeJSONError(w, http.StatusForbidden, "seu papel nesta organização não permite criar buckets")
		return
	}
	var req struct {
		Name              string `json:"name"`
		Region            string `json:"region"`
		IsPublic          bool   `json:"is_public"`
		VersioningStatus  string `json:"versioning_status"`
		DefaultEncryption string `json:"default_encryption"`
		Compression       string `json:"compression"`
		ObjectLockEnabled bool   `json:"object_lock_enabled"`
		QuotaBytes        int64  `json:"quota_bytes"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "requisição inválida")
		return
	}
	comp := strings.TrimSpace(req.Compression)
	if comp != "" && comp != model.CompressionZstd {
		writeJSONError(w, http.StatusBadRequest, "compressão inválida (use '' ou 'zstd')")
		return
	}
	if req.QuotaBytes < 0 {
		writeJSONError(w, http.StatusBadRequest, "cota não pode ser negativa")
		return
	}
	if !s.checkConsoleBilling(w, r, orgID, "write", 0) {
		return
	}
	name := strings.TrimSpace(req.Name)
	b, err := s.svc.CreateBucketInOrg(r.Context(), name, user.ID, orgID, strings.TrimSpace(req.Region), req.IsPublic, req.ObjectLockEnabled, comp, req.QuotaBytes)
	if err != nil {
		switch {
		case errors.Is(err, service.ErrInvalidBucketName):
			writeJSONError(w, http.StatusBadRequest, "nome inválido: use 3 a 63 caracteres minúsculos, números, pontos ou hífens")
		case errors.Is(err, repo.ErrAlreadyExists):
			writeJSONError(w, http.StatusConflict, "já existe um bucket com este nome")
		default:
			writeJSONError(w, http.StatusInternalServerError, "falha ao criar bucket")
		}
		return
	}
	if req.VersioningStatus == model.VersioningEnabled && b.VersioningStatus != model.VersioningEnabled {
		if err := s.svc.Buckets.UpdateBucketVersioning(r.Context(), b.ID, model.VersioningEnabled); err == nil {
			b.VersioningStatus = model.VersioningEnabled
		}
	}
	if req.DefaultEncryption == model.SSEAES256 {
		if err := s.svc.Buckets.UpdateBucketEncryption(r.Context(), b.ID, model.SSEAES256); err == nil {
			b.DefaultEncryption = model.SSEAES256
		}
	}
	b.OwnerUsername = user.Username
	s.recordConsoleAudit(r, "CreateBucket", b.Name, "", http.StatusCreated)
	writeJSON(w, http.StatusCreated, b)
}

func (s *Server) handleGetBucket(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	name := r.PathValue("name")
	b, err := s.svc.Buckets.GetBucketByName(r.Context(), name)
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "bucket não encontrado")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "falha ao buscar bucket")
		return
	}
	if !s.svc.CanReadBucketMemberCtx(r.Context(), user, b) {
		writeJSONError(w, http.StatusForbidden, "acesso negado a este bucket")
		return
	}
	writeJSON(w, http.StatusOK, b)
}

func (s *Server) handleUpdateBucket(w http.ResponseWriter, r *http.Request) {
	b, ok := s.loadManagedBucket(w, r)
	if !ok {
		return
	}
	var req struct {
		IsPublic          *bool   `json:"is_public"`
		VersioningStatus  *string `json:"versioning_status"`
		QuotaBytes        *int64  `json:"quota_bytes"`
		DefaultEncryption *string `json:"default_encryption"`
		Compression       *string `json:"compression"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "requisição inválida")
		return
	}
	if req.IsPublic != nil {
		if err := s.svc.Buckets.UpdateBucketPublic(r.Context(), b.ID, *req.IsPublic); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "falha ao atualizar visibilidade")
			return
		}
	}
	if req.VersioningStatus != nil {
		status := *req.VersioningStatus
		if status != model.VersioningEnabled && status != model.VersioningSuspended {
			writeJSONError(w, http.StatusBadRequest, "status de versionamento deve ser Enabled ou Suspended")
			return
		}
		if b.ObjectLockEnabled && status == model.VersioningSuspended {
			writeJSONError(w, http.StatusBadRequest, "não é possível suspender o versionamento em um bucket com Object Lock ativo")
			return
		}
		if err := s.svc.Buckets.UpdateBucketVersioning(r.Context(), b.ID, status); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "falha ao atualizar versionamento")
			return
		}
	}
	if req.QuotaBytes != nil {
		if *req.QuotaBytes < 0 {
			writeJSONError(w, http.StatusBadRequest, "cota não pode ser negativa")
			return
		}
		if err := s.svc.Buckets.UpdateBucketQuota(r.Context(), b.ID, *req.QuotaBytes); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "falha ao atualizar cota")
			return
		}
	}
	if req.DefaultEncryption != nil {
		enc := *req.DefaultEncryption
		if enc != "" && enc != model.SSEAES256 {
			writeJSONError(w, http.StatusBadRequest, "criptografia inválida (use '' ou 'AES256')")
			return
		}
		if err := s.svc.Buckets.UpdateBucketEncryption(r.Context(), b.ID, enc); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "falha ao atualizar criptografia")
			return
		}
	}
	if req.Compression != nil {
		comp := strings.TrimSpace(*req.Compression)
		if comp != "" && comp != model.CompressionZstd {
			writeJSONError(w, http.StatusBadRequest, "compressão inválida (use '' ou 'zstd')")
			return
		}
		if err := s.svc.Buckets.UpdateBucketCompression(r.Context(), b.ID, comp); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "falha ao atualizar compressão")
			return
		}
	}
	updated, err := s.svc.Buckets.GetBucketByName(r.Context(), b.Name)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao recarregar bucket")
		return
	}
	s.recordConsoleAudit(r, "UpdateBucket", b.Name, "", http.StatusOK)
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteBucket(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	name := r.PathValue("name")
	b, err := s.svc.Buckets.GetBucketByName(r.Context(), name)
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "bucket não encontrado")
		} else {
			writeJSONError(w, http.StatusInternalServerError, "falha ao buscar bucket")
		}
		return
	}
	if !s.svc.CanDeleteBucketCtx(r.Context(), user, b) {
		writeJSONError(w, http.StatusForbidden, "seu papel nesta organização não permite excluir buckets")
		return
	}
	force := r.URL.Query().Get("force") == "true" || r.URL.Query().Get("force") == "1"
	if force {
		err = s.svc.ForceDeleteBucket(r.Context(), b)
	} else {
		err = s.svc.Buckets.DeleteBucket(r.Context(), b.ID)
	}
	if err != nil {
		if errors.Is(err, service.ErrObjectLocked) {
			writeJSONError(w, http.StatusForbidden, "o bucket contém objetos protegidos por Object Lock ou Legal Hold")
			return
		}
		if errors.Is(err, repo.ErrBucketNotEmpty) {
			writeJSONError(w, http.StatusConflict, "o bucket não está vazio; esvazie ou use exclusão forçada")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "falha ao excluir bucket")
		return
	}
	s.svc.InvalidateDomainCache()
	s.recordConsoleAudit(r, "DeleteBucket", b.Name, "", http.StatusOK)
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleListObjects(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	name := r.PathValue("name")
	b, err := s.svc.Buckets.GetBucketByName(r.Context(), name)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "bucket não encontrado")
		return
	}
	if !s.svc.CanReadBucketMemberCtx(r.Context(), user, b) {
		writeJSONError(w, http.StatusForbidden, "acesso negado")
		return
	}
	q := r.URL.Query()
	maxKeys := 200
	if raw := q.Get("max_keys"); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 && v <= 1000 {
			maxKeys = v
		}
	}
	if search := strings.TrimSpace(q.Get("search")); search != "" {
		out, err := s.svc.Objects.SearchObjects(r.Context(), b.ID, q.Get("prefix"), search, maxKeys)
		if err != nil {
			slog.Error("falha ao pesquisar objetos", "bucket", b.Name, "err", err)
			writeJSONError(w, http.StatusInternalServerError, "falha ao pesquisar objetos")
			return
		}
		writeJSON(w, http.StatusOK, out)
		return
	}
	delimiter := "/"
	if q.Has("delimiter") {
		delimiter = q.Get("delimiter")
	}
	out, err := s.svc.Objects.ListObjects(r.Context(), model.ListObjectsInput{
		BucketID:          b.ID,
		Prefix:            q.Get("prefix"),
		Delimiter:         delimiter,
		MaxKeys:           maxKeys,
		ContinuationToken: q.Get("continuation_token"),
	})
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleListVersions(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	name := r.PathValue("name")
	b, err := s.svc.Buckets.GetBucketByName(r.Context(), name)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "bucket não encontrado")
		return
	}
	if !s.svc.CanReadBucketMemberCtx(r.Context(), user, b) {
		writeJSONError(w, http.StatusForbidden, "acesso negado")
		return
	}
	q := r.URL.Query()
	maxKeys := 200
	if raw := q.Get("max_keys"); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 && v <= 1000 {
			maxKeys = v
		}
	}
	out, err := s.svc.Objects.ListObjectVersions(r.Context(), model.ListVersionsInput{
		BucketID:        b.ID,
		Prefix:          q.Get("prefix"),
		Delimiter:       q.Get("delimiter"),
		MaxKeys:         maxKeys,
		KeyMarker:       q.Get("key_marker"),
		VersionIDMarker: q.Get("version_id_marker"),
	})
	if err != nil {
		slog.Error("falha ao listar versões", "bucket", b.Name, "err", err)
		writeJSONError(w, http.StatusInternalServerError, "falha ao listar versões")
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) checkConsoleBilling(w http.ResponseWriter, r *http.Request, ownerID uuid.UUID, accessKind string, incomingBytes int64) bool {
	if s.svc.Billing == nil || ownerID == uuid.Nil {
		return true
	}
	if err := s.svc.Billing.CheckAccess(r.Context(), ownerID, accessKind, incomingBytes); err != nil {
		if errors.Is(err, service.ErrPaymentRequired) {
			writeJSONError(w, http.StatusPaymentRequired, "conta suspensa por fatura vencida")
			return false
		}
		if errors.Is(err, service.ErrPlanLimitExceeded) {
			writeJSONError(w, http.StatusPaymentRequired, "limite do plano atingido")
			return false
		}
	}
	return true
}

func (s *Server) handleUploadObject(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	name := r.PathValue("name")
	b, err := s.svc.Buckets.GetBucketByName(r.Context(), name)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "bucket não encontrado")
		return
	}
	if !s.svc.CanWriteBucketCtx(r.Context(), user, b) {
		writeJSONError(w, http.StatusForbidden, "sem permissão para enviar arquivos")
		return
	}

	maxBody := s.svc.Cfg.MaxUploadSize + (2 << 20)
	if s.svc.Cfg.MaxUploadSize <= 0 {
		maxBody = 64 << 20
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "arquivo excede o limite máximo de upload")
			return
		}
		writeJSONError(w, http.StatusBadRequest, "falha ao ler formulário de upload")
		return
	}
	if r.MultipartForm != nil {
		defer func() { _ = r.MultipartForm.RemoveAll() }()
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "arquivo ausente no campo 'file'")
		return
	}
	defer file.Close()

	if !s.checkConsoleBilling(w, r, b.BillingOrgID(), "write", header.Size) {
		return
	}

	key := strings.TrimPrefix(r.FormValue("key"), "/")
	if key == "" {
		prefix := strings.TrimPrefix(r.FormValue("prefix"), "/")
		key = prefix + filepath.Base(header.Filename)
	}
	contentType := r.FormValue("content_type")
	if contentType == "" {
		contentType = header.Header.Get("Content-Type")
	}
	if contentType == "" || contentType == "application/octet-stream" {
		if detected := mime.TypeByExtension(filepath.Ext(key)); detected != "" {
			contentType = detected
		}
	}
	if contentType == "" {
		contentType = "application/octet-stream"
	}

	obj, _, err := s.svc.PutObject(r.Context(), b, key, file, contentType, map[string]string{})
	if err != nil {
		switch {
		case errors.Is(err, service.ErrQuotaExceeded):
			writeJSONError(w, http.StatusRequestEntityTooLarge, "cota de armazenamento excedida")
		case errors.Is(err, storage.ErrMaxUploadSizeExceeded):
			writeJSONError(w, http.StatusRequestEntityTooLarge, "arquivo excede o limite máximo de upload")
		case errors.Is(err, service.ErrObjectLocked):
			writeJSONError(w, http.StatusForbidden, "objeto protegido por Object Lock ou Legal Hold")
		default:
			slog.Error("falha ao gravar objeto", "bucket", b.Name, "key", key, "err", err)
			writeJSONError(w, http.StatusInternalServerError, "falha ao gravar objeto")
		}
		return
	}
	if s.svc.Billing != nil {
		s.svc.Billing.RecordUsage(b.BillingOrgID(), b.ID, b.Name, 0, obj.Size, 1, 0)
	}
	s.recordConsoleAudit(r, "PutObject", b.Name, key, http.StatusCreated)
	writeJSON(w, http.StatusCreated, obj)
}

func (s *Server) handleCreateFolder(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	name := r.PathValue("name")
	b, err := s.svc.Buckets.GetBucketByName(r.Context(), name)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "bucket não encontrado")
		return
	}
	if !s.svc.CanWriteBucketCtx(r.Context(), user, b) {
		writeJSONError(w, http.StatusForbidden, "sem permissão")
		return
	}
	if !s.checkConsoleBilling(w, r, b.BillingOrgID(), "write", 0) {
		return
	}
	var req struct {
		Path string `json:"path"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "requisição inválida")
		return
	}
	folderKey := strings.TrimPrefix(strings.TrimSpace(req.Path), "/")
	if folderKey == "" {
		writeJSONError(w, http.StatusBadRequest, "informe o nome da pasta")
		return
	}
	if !strings.HasSuffix(folderKey, "/") {
		folderKey += "/"
	}
	obj, _, err := s.svc.PutObject(r.Context(), b, folderKey, bytes.NewReader(nil), "application/x-directory", map[string]string{})
	if err != nil {
		if errors.Is(err, service.ErrObjectLocked) {
			writeJSONError(w, http.StatusForbidden, "objeto protegido por Object Lock ou Legal Hold")
			return
		}
		slog.Error("falha ao criar pasta", "bucket", b.Name, "key", folderKey, "err", err)
		writeJSONError(w, http.StatusInternalServerError, "falha ao criar pasta")
		return
	}
	writeJSON(w, http.StatusCreated, obj)
}

func isSafeInlineContentType(ct string) bool {
	base, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(ct)), ";")
	base = strings.TrimSpace(base)
	switch base {
	case "image/png", "image/jpeg", "image/gif", "image/webp", "image/bmp", "image/avif",
		"video/mp4", "video/webm", "video/ogg",
		"audio/mpeg", "audio/ogg", "audio/wav", "audio/webm", "audio/mp4", "audio/flac", "audio/aac",
		"application/pdf", "text/plain":
		return true
	default:
		return false
	}
}

func (s *Server) handleDownloadObject(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	name := r.PathValue("name")
	b, err := s.svc.Buckets.GetBucketByName(r.Context(), name)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "bucket não encontrado")
		return
	}
	if !s.svc.CanReadBucketMemberCtx(r.Context(), user, b) {
		writeJSONError(w, http.StatusForbidden, "acesso negado")
		return
	}
	if !s.checkConsoleBilling(w, r, b.BillingOrgID(), "read", 0) {
		return
	}
	key := r.URL.Query().Get("key")
	if key == "" {
		writeJSONError(w, http.StatusBadRequest, "parâmetro key obrigatório")
		return
	}
	versionID := r.URL.Query().Get("versionId")
	var obj *model.ObjectVersion
	if versionID != "" {
		obj, err = s.svc.Objects.GetObjectByVersion(r.Context(), b.ID, key, versionID)
	} else {
		obj, err = s.svc.Objects.GetLatestObject(r.Context(), b.ID, key)
	}
	if err != nil || obj.IsDeleteMarker {
		writeJSONError(w, http.StatusNotFound, "objeto não encontrado")
		return
	}
	if obj.IsSSEC() {
		writeJSONError(w, http.StatusBadRequest, "este objeto usa criptografia SSE-C (chave do cliente) e só pode ser baixado via API S3 fornecendo a chave")
		return
	}
	rc, err := s.svc.OpenObject(obj)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao abrir arquivo")
		return
	}
	defer rc.Close()

	filename := filepath.Base(obj.Key)
	disposition := "attachment"
	if r.URL.Query().Get("inline") == "1" && isSafeInlineContentType(obj.ContentType) {
		disposition = "inline"
	}
	formattedDisp := mime.FormatMediaType(disposition, map[string]string{"filename": filename})
	if formattedDisp == "" {
		formattedDisp = disposition
	}
	baseCT, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(obj.ContentType)), ";")
	if disposition == "inline" && strings.TrimSpace(baseCT) == "application/pdf" {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; object-src 'self'; frame-ancestors 'self'")
	} else {
		w.Header().Set("Content-Security-Policy", "sandbox")
	}
	w.Header().Set("Content-Type", obj.ContentType)
	w.Header().Set("Content-Disposition", formattedDisp)
	w.Header().Set("Accept-Ranges", "bytes")
	w.Header().Set("ETag", model.QuotedETag(obj.ETag))
	w.Header().Set("x-amz-version-id", obj.VersionID)
	if obj.SSEAlgorithm != "" {
		w.Header().Set("x-amz-server-side-encryption", obj.SSEAlgorithm)
	}

	if rangeHdr := strings.TrimSpace(r.Header.Get("Range")); rangeHdr != "" {
		start, end, ok := parseConsoleByteRange(rangeHdr, obj.Size)
		if !ok {
			w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", obj.Size))
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return
		}
		if _, err := rc.Seek(start, io.SeekStart); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "falha ao posicionar leitura")
			return
		}
		length := end - start + 1
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, obj.Size))
		w.Header().Set("Content-Length", strconv.FormatInt(length, 10))
		w.WriteHeader(http.StatusPartialContent)
		n, _ := io.CopyN(w, rc, length)
		if s.svc.Billing != nil {
			s.svc.Billing.RecordUsage(b.BillingOrgID(), b.ID, b.Name, n, 0, 0, 1)
		}
		return
	}

	w.Header().Set("Content-Length", strconv.FormatInt(obj.Size, 10))
	w.WriteHeader(http.StatusOK)
	n, _ := io.Copy(w, rc)
	if s.svc.Billing != nil {
		s.svc.Billing.RecordUsage(b.BillingOrgID(), b.ID, b.Name, n, 0, 0, 1)
	}
}

func parseConsoleByteRange(header string, size int64) (start, end int64, ok bool) {
	if size <= 0 || !strings.HasPrefix(header, "bytes=") {
		return 0, 0, false
	}
	spec := strings.TrimPrefix(header, "bytes=")
	if strings.Contains(spec, ",") {
		return 0, 0, false
	}
	sStr, eStr, found := strings.Cut(spec, "-")
	if !found {
		return 0, 0, false
	}
	sStr, eStr = strings.TrimSpace(sStr), strings.TrimSpace(eStr)
	if sStr == "" && eStr == "" {
		return 0, 0, false
	}
	if sStr == "" {
		suf, err := strconv.ParseInt(eStr, 10, 64)
		if err != nil || suf <= 0 {
			return 0, 0, false
		}
		if suf >= size {
			return 0, size - 1, true
		}
		return size - suf, size - 1, true
	}
	sv, err := strconv.ParseInt(sStr, 10, 64)
	if err != nil || sv < 0 || sv >= size {
		return 0, 0, false
	}
	if eStr == "" {
		return sv, size - 1, true
	}
	ev, err := strconv.ParseInt(eStr, 10, 64)
	if err != nil || ev < sv {
		return 0, 0, false
	}
	if ev >= size {
		ev = size - 1
	}
	return sv, ev, true
}

func (s *Server) handleObjectThumbnail(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	name := r.PathValue("name")
	b, err := s.svc.Buckets.GetBucketByName(r.Context(), name)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "bucket não encontrado")
		return
	}
	if !s.svc.CanReadBucketMemberCtx(r.Context(), user, b) {
		writeJSONError(w, http.StatusForbidden, "acesso negado")
		return
	}
	if !s.checkConsoleBilling(w, r, b.BillingOrgID(), "read", 0) {
		return
	}
	key := r.URL.Query().Get("key")
	if key == "" {
		writeJSONError(w, http.StatusBadRequest, "parâmetro key obrigatório")
		return
	}
	maxW := 320
	if rawW := r.URL.Query().Get("w"); rawW != "" {
		if parsed, err := strconv.Atoi(rawW); err == nil && parsed >= 32 && parsed <= 1024 {
			maxW = parsed
		}
	}
	obj, err := s.svc.Objects.GetLatestObject(r.Context(), b.ID, key)
	if err != nil || obj.IsDeleteMarker {
		writeJSONError(w, http.StatusNotFound, "objeto não encontrado")
		return
	}
	if obj.Size > 25*1024*1024 {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "imagem muito grande para miniatura")
		return
	}
	if obj.IsSSEC() {
		writeJSONError(w, http.StatusUnsupportedMediaType, "miniatura indisponível para objeto criptografado com SSE-C")
		return
	}
	rc, err := s.svc.OpenObject(obj)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao abrir imagem")
		return
	}
	defer rc.Close()

	thumb, err := storage.GenerateThumbnailJPEG(rc, maxW)
	if err != nil {
		writeJSONError(w, http.StatusUnsupportedMediaType, "formato não suportado para miniatura")
		return
	}
	w.Header().Set("Content-Type", "image/jpeg")
	w.Header().Set("Cache-Control", "private, max-age=3600")
	w.Header().Set("Content-Length", strconv.Itoa(len(thumb)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(thumb)
}

func (s *Server) handleUpdateObjectMetadata(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	name := r.PathValue("name")
	b, err := s.svc.Buckets.GetBucketByName(r.Context(), name)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "bucket não encontrado")
		return
	}
	if !s.svc.CanWriteBucketCtx(r.Context(), user, b) {
		writeJSONError(w, http.StatusForbidden, "sem permissão")
		return
	}
	var req struct {
		Key          string            `json:"key"`
		VersionID    string            `json:"version_id"`
		ContentType  string            `json:"content_type"`
		UserMetadata map[string]string `json:"user_metadata"`
	}
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.Key) == "" {
		writeJSONError(w, http.StatusBadRequest, "key obrigatória")
		return
	}
	ct := strings.TrimSpace(req.ContentType)
	if ct == "" {
		ct = "application/octet-stream"
	}
	cleanMeta := make(map[string]string, len(req.UserMetadata))
	for k, v := range req.UserMetadata {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk != "" {
			cleanMeta[lk] = v
		}
	}
	updated, err := s.svc.Objects.UpdateObjectMetadata(r.Context(), b.ID, req.Key, req.VersionID, ct, cleanMeta)
	if err != nil {
		if errors.Is(err, repo.ErrObjectLocked) {
			writeJSONError(w, http.StatusForbidden, "objeto protegido por Object Lock ou Legal Hold")
			return
		}
		if errors.Is(err, repo.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "objeto não encontrado")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "falha ao atualizar metadados")
		return
	}
	s.recordConsoleAudit(r, "UpdateObjectMetadata", b.Name, req.Key, http.StatusOK)
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleUpdateObjectLegalHold(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	name := r.PathValue("name")
	b, err := s.svc.Buckets.GetBucketByName(r.Context(), name)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "bucket não encontrado")
		return
	}
	if !s.svc.CanManageBucketCtx(r.Context(), user, b) {
		writeJSONError(w, http.StatusForbidden, "sem permissão para alterar Legal Hold")
		return
	}
	if !b.ObjectLockEnabled {
		writeJSONError(w, http.StatusBadRequest, "o bucket não possui Object Lock habilitado")
		return
	}
	var req struct {
		Key       string `json:"key"`
		VersionID string `json:"version_id"`
		LegalHold bool   `json:"legal_hold"`
	}
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.Key) == "" {
		writeJSONError(w, http.StatusBadRequest, "key obrigatória")
		return
	}
	updated, err := s.svc.Objects.UpdateObjectLegalHold(r.Context(), b.ID, req.Key, req.VersionID, req.LegalHold)
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "objeto não encontrado")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "falha ao atualizar legal hold")
		return
	}
	s.recordConsoleAudit(r, "PutObjectLegalHold", b.Name, req.Key, http.StatusOK)
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleUpdateObjectRetention(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	name := r.PathValue("name")
	b, err := s.svc.Buckets.GetBucketByName(r.Context(), name)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "bucket não encontrado")
		return
	}
	if !s.svc.CanManageBucketCtx(r.Context(), user, b) {
		writeJSONError(w, http.StatusForbidden, "sem permissão para alterar retenção")
		return
	}
	if !b.ObjectLockEnabled {
		writeJSONError(w, http.StatusBadRequest, "o bucket não possui Object Lock habilitado")
		return
	}
	var req struct {
		Key              string `json:"key"`
		VersionID        string `json:"version_id"`
		RetentionMode    string `json:"retention_mode"`
		RetainUntil      string `json:"retain_until"`
		BypassGovernance bool   `json:"bypass_governance"`
	}
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.Key) == "" {
		writeJSONError(w, http.StatusBadRequest, "key obrigatória")
		return
	}
	mode := strings.ToUpper(strings.TrimSpace(req.RetentionMode))
	if mode != "" && mode != model.RetentionGovernance && mode != model.RetentionCompliance {
		writeJSONError(w, http.StatusBadRequest, "modo inválido (GOVERNANCE ou COMPLIANCE)")
		return
	}
	var until *time.Time
	if strings.TrimSpace(req.RetainUntil) != "" {
		t, err := time.Parse(time.RFC3339, strings.TrimSpace(req.RetainUntil))
		if err != nil {
			t, err = time.Parse("2006-01-02T15:04", strings.TrimSpace(req.RetainUntil))
			if err != nil {
				t, err = time.Parse("2006-01-02", strings.TrimSpace(req.RetainUntil))
			}
		}
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "retain_until inválido (use RFC3339 ou YYYY-MM-DD)")
			return
		}
		u := t.UTC()
		until = &u
	}
	if mode != "" && (until == nil || !until.After(time.Now().UTC())) {
		writeJSONError(w, http.StatusBadRequest, "retain_until deve ser uma data futura quando o modo de retenção estiver definido")
		return
	}
	updated, err := s.svc.Objects.UpdateObjectRetentionChecked(r.Context(), b.ID, req.Key, req.VersionID, mode, until, req.BypassGovernance)
	if err != nil {
		if errors.Is(err, repo.ErrObjectLocked) {
			writeJSONError(w, http.StatusForbidden, "retenção protegida por Object Lock (COMPLIANCE ou GOVERNANCE sem bypass)")
			return
		}
		if errors.Is(err, repo.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "objeto não encontrado")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "falha ao atualizar retenção")
		return
	}
	s.recordConsoleAudit(r, "PutObjectRetention", b.Name, req.Key, http.StatusOK)
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteObject(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	name := r.PathValue("name")
	b, err := s.svc.Buckets.GetBucketByName(r.Context(), name)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "bucket não encontrado")
		return
	}
	if !s.svc.CanWriteBucketCtx(r.Context(), user, b) {
		writeJSONError(w, http.StatusForbidden, "sem permissão")
		return
	}
	key := r.URL.Query().Get("key")
	if key == "" {
		writeJSONError(w, http.StatusBadRequest, "parâmetro key obrigatório")
		return
	}
	versionID := r.URL.Query().Get("versionId")
	bypass := r.URL.Query().Get("bypass") == "1" && s.svc.CanManageBucketCtx(r.Context(), user, b)
	res, err := s.svc.DeleteObjectWithBypass(r.Context(), b, key, versionID, bypass)
	if err != nil {
		if errors.Is(err, service.ErrObjectLocked) {
			writeJSONError(w, http.StatusForbidden, "objeto protegido por Object Lock ou Legal Hold")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "falha ao excluir objeto")
		return
	}
	s.recordConsoleAudit(r, "DeleteObject", b.Name, key, http.StatusOK)
	writeJSON(w, http.StatusOK, map[string]any{
		"deleted":               res.Found,
		"delete_marker_created": res.DeleteMarkerCreated,
		"version_id":            res.VersionID,
	})
}

func (s *Server) handleMoveObject(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	srcName := r.PathValue("name")
	srcBucket, err := s.svc.Buckets.GetBucketByName(r.Context(), srcName)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "bucket de origem não encontrado")
		return
	}
	if !s.svc.CanWriteBucketCtx(r.Context(), user, srcBucket) {
		writeJSONError(w, http.StatusForbidden, "sem permissão no bucket de origem")
		return
	}
	var req struct {
		SourceKey  string `json:"source_key"`
		DestBucket string `json:"dest_bucket"`
		DestKey    string `json:"dest_key"`
	}
	if err := decodeJSON(r, &req); err != nil || req.SourceKey == "" || strings.TrimPrefix(req.DestKey, "/") == "" {
		writeJSONError(w, http.StatusBadRequest, "source_key e dest_key são obrigatórios")
		return
	}
	dstBucket := srcBucket
	if req.DestBucket != "" && req.DestBucket != srcBucket.Name {
		dstBucket, err = s.svc.Buckets.GetBucketByName(r.Context(), req.DestBucket)
		if err != nil {
			writeJSONError(w, http.StatusNotFound, "bucket de destino não encontrado")
			return
		}
		if !s.svc.CanWriteBucketCtx(r.Context(), user, dstBucket) {
			writeJSONError(w, http.StatusForbidden, "sem permissão no bucket de destino")
			return
		}
	}
	var srcSize int64
	if srcObj, serr := s.svc.Objects.GetLatestObject(r.Context(), srcBucket.ID, req.SourceKey); serr == nil {
		srcSize = srcObj.Size
	}
	if !s.checkConsoleBilling(w, r, dstBucket.BillingOrgID(), "write", srcSize) {
		return
	}
	dstKey := strings.TrimPrefix(strings.TrimSpace(req.DestKey), "/")
	moved, err := s.svc.MoveObject(r.Context(), srcBucket, req.SourceKey, dstBucket, dstKey)
	if err != nil {
		switch {
		case errors.Is(err, service.ErrSSECustomerKeyRequired):
			writeJSONError(w, http.StatusBadRequest, "objetos criptografados com SSE-C devem ser copiados/movidos via API S3 fornecendo a chave do cliente")
		case errors.Is(err, service.ErrInvalidInput):
			writeJSONError(w, http.StatusBadRequest, "origem e destino são iguais")
		case errors.Is(err, service.ErrQuotaExceeded):
			writeJSONError(w, http.StatusRequestEntityTooLarge, "cota de armazenamento excedida no destino")
		case errors.Is(err, service.ErrObjectLocked):
			writeJSONError(w, http.StatusForbidden, "objeto protegido por Object Lock ou Legal Hold")
		case errors.Is(err, repo.ErrNotFound):
			writeJSONError(w, http.StatusNotFound, "objeto de origem não encontrado")
		default:
			slog.Error("falha ao mover objeto", "src_bucket", srcBucket.Name, "dst_bucket", dstBucket.Name, "err", err)
			writeJSONError(w, http.StatusInternalServerError, "falha ao mover objeto")
		}
		return
	}
	if s.svc.Billing != nil {
		s.svc.Billing.RecordUsage(dstBucket.BillingOrgID(), dstBucket.ID, dstBucket.Name, 0, moved.Size, 1, 0)
	}
	s.recordConsoleAudit(r, "MoveObject", dstBucket.Name, dstKey, http.StatusOK)
	writeJSON(w, http.StatusOK, moved)
}

func (s *Server) handleBatchDeleteObjects(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	name := r.PathValue("name")
	b, err := s.svc.Buckets.GetBucketByName(r.Context(), name)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "bucket não encontrado")
		return
	}
	if !s.svc.CanWriteBucketCtx(r.Context(), user, b) {
		writeJSONError(w, http.StatusForbidden, "sem permissão")
		return
	}
	var req struct {
		Keys []string `json:"keys"`
	}
	if err := decodeJSON(r, &req); err != nil || len(req.Keys) == 0 {
		writeJSONError(w, http.StatusBadRequest, "informe ao menos uma chave")
		return
	}
	deleted := 0
	for _, k := range req.Keys {
		if k == "" {
			continue
		}
		if _, err := s.svc.DeleteObject(r.Context(), b, k, ""); err == nil {
			deleted++
		}
	}
	s.recordConsoleAudit(r, "BatchDeleteObjects", b.Name, "", http.StatusOK)
	writeJSON(w, http.StatusOK, map[string]any{"deleted": deleted})
}

const (
	maxBatchDownloadKeys  = 500
	maxBatchDownloadBytes = 1 << 30 // 1 GiB
)

func sanitizeZipEntryName(key string) (string, bool) {
	k := strings.ReplaceAll(strings.TrimSpace(key), "\\", "/")
	k = strings.TrimLeft(k, "/")
	if k == "" {
		return "", false
	}
	cleaned := path.Clean(k)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.Contains(cleaned, "/../") || strings.HasPrefix(cleaned, "/") {
		return "", false
	}
	return cleaned, true
}

func (s *Server) handleBatchDownloadObjects(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	name := r.PathValue("name")
	b, err := s.svc.Buckets.GetBucketByName(r.Context(), name)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "bucket não encontrado")
		return
	}
	if !s.svc.CanReadBucketMemberCtx(r.Context(), user, b) {
		writeJSONError(w, http.StatusForbidden, "acesso negado")
		return
	}
	if !s.checkConsoleBilling(w, r, b.BillingOrgID(), "read", 0) {
		return
	}
	var req struct {
		Keys []string `json:"keys"`
	}
	if err := decodeJSON(r, &req); err != nil || len(req.Keys) == 0 {
		writeJSONError(w, http.StatusBadRequest, "informe ao menos uma chave")
		return
	}
	if len(req.Keys) > maxBatchDownloadKeys {
		writeJSONError(w, http.StatusBadRequest, "limite máximo de 500 arquivos por download em lote")
		return
	}

	type zipTarget struct {
		obj   *model.ObjectVersion
		entry string
	}
	targets := make([]zipTarget, 0, len(req.Keys))
	seen := make(map[string]bool, len(req.Keys))
	var expectedTotal int64
	for _, key := range req.Keys {
		obj, err := s.svc.Objects.GetLatestObject(r.Context(), b.ID, key)
		if err != nil || obj.IsDeleteMarker {
			continue
		}
		entryName, ok := sanitizeZipEntryName(obj.Key)
		if !ok || seen[entryName] {
			continue
		}
		seen[entryName] = true
		expectedTotal += obj.Size
		if expectedTotal > maxBatchDownloadBytes {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "o tamanho total do download em lote excede 1 GiB")
			return
		}
		targets = append(targets, zipTarget{obj: obj, entry: entryName})
	}

	disp := mime.FormatMediaType("attachment", map[string]string{"filename": b.Name + "-arquivos.zip"})
	if disp == "" {
		disp = "attachment"
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", disp)
	w.WriteHeader(http.StatusOK)

	zw := zip.NewWriter(w)
	defer zw.Close()

	var totalBytes int64
	var filesCount int64
	for _, t := range targets {
		rc, err := s.svc.OpenObject(t.obj)
		if err != nil {
			continue
		}
		entry, err := zw.Create(t.entry)
		if err == nil {
			n, _ := io.Copy(entry, rc)
			totalBytes += n
			filesCount++
		}
		_ = rc.Close()
	}
	if s.svc.Billing != nil && filesCount > 0 {
		s.svc.Billing.RecordUsage(b.BillingOrgID(), b.ID, b.Name, totalBytes, 0, 0, filesCount)
	}
}

func (s *Server) handleGetObjectTags(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	name := r.PathValue("name")
	b, err := s.svc.Buckets.GetBucketByName(r.Context(), name)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "bucket não encontrado")
		return
	}
	if !s.svc.CanReadBucketMemberCtx(r.Context(), user, b) {
		writeJSONError(w, http.StatusForbidden, "acesso negado")
		return
	}
	key := r.URL.Query().Get("key")
	versionID := r.URL.Query().Get("versionId")
	var obj *model.ObjectVersion
	if versionID != "" {
		obj, err = s.svc.Objects.GetObjectByVersion(r.Context(), b.ID, key, versionID)
	} else {
		obj, err = s.svc.Objects.GetLatestObject(r.Context(), b.ID, key)
	}
	if err != nil || obj.IsDeleteMarker {
		writeJSONError(w, http.StatusNotFound, "objeto não encontrado")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tags": obj.Tags})
}

func (s *Server) handlePutObjectTags(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	name := r.PathValue("name")
	b, err := s.svc.Buckets.GetBucketByName(r.Context(), name)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "bucket não encontrado")
		return
	}
	if !s.svc.CanWriteBucketCtx(r.Context(), user, b) {
		writeJSONError(w, http.StatusForbidden, "sem permissão")
		return
	}
	var req struct {
		Key       string            `json:"key"`
		VersionID string            `json:"version_id"`
		Tags      map[string]string `json:"tags"`
	}
	if err := decodeJSON(r, &req); err != nil || req.Key == "" {
		writeJSONError(w, http.StatusBadRequest, "key obrigatória")
		return
	}
	if err := service.ValidateTags(req.Tags); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	updated, err := s.svc.Objects.UpdateObjectTags(r.Context(), b.ID, req.Key, req.VersionID, req.Tags)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "objeto não encontrado")
		return
	}
	s.recordConsoleAudit(r, "PutObjectTagging", b.Name, req.Key, http.StatusOK)
	writeJSON(w, http.StatusOK, map[string]any{"tags": updated.Tags})
}

func (s *Server) handleRestoreVersion(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	name := r.PathValue("name")
	b, err := s.svc.Buckets.GetBucketByName(r.Context(), name)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "bucket não encontrado")
		return
	}
	if !s.svc.CanWriteBucketCtx(r.Context(), user, b) {
		writeJSONError(w, http.StatusForbidden, "sem permissão")
		return
	}
	var req struct {
		Key       string `json:"key"`
		VersionID string `json:"version_id"`
	}
	if err := decodeJSON(r, &req); err != nil || req.Key == "" || req.VersionID == "" {
		writeJSONError(w, http.StatusBadRequest, "key e version_id são obrigatórios")
		return
	}
	src, err := s.svc.Objects.GetObjectByVersion(r.Context(), b.ID, req.Key, req.VersionID)
	if err != nil || src.IsDeleteMarker {
		writeJSONError(w, http.StatusNotFound, "versão não encontrada")
		return
	}
	if !s.checkConsoleBilling(w, r, b.BillingOrgID(), "write", src.Size) {
		return
	}
	restored, err := s.svc.CopyObject(r.Context(), src, b, req.Key, src.ContentType, src.UserMetadata)
	if err != nil {
		if errors.Is(err, service.ErrSSECustomerKeyRequired) {
			writeJSONError(w, http.StatusBadRequest, "versões criptografadas com SSE-C devem ser restauradas via API S3 fornecendo a chave do cliente")
			return
		}
		if errors.Is(err, service.ErrObjectLocked) {
			writeJSONError(w, http.StatusForbidden, "objeto protegido por Object Lock ou Legal Hold")
			return
		}
		if errors.Is(err, service.ErrQuotaExceeded) {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "cota de armazenamento excedida")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "falha ao restaurar versão")
		return
	}
	if s.svc.Billing != nil {
		s.svc.Billing.RecordUsage(b.BillingOrgID(), b.ID, b.Name, 0, restored.Size, 1, 0)
	}
	writeJSON(w, http.StatusOK, restored)
}

func (s *Server) handlePresignObject(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	name := r.PathValue("name")
	b, err := s.svc.Buckets.GetBucketByName(r.Context(), name)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "bucket não encontrado")
		return
	}
	var req struct {
		Key            string `json:"key"`
		Method         string `json:"method"`
		ExpiresSeconds int    `json:"expires_seconds"`
		VersionID      string `json:"version_id"`
		AccessKeyID    string `json:"access_key_id"`
		Disposition    string `json:"disposition"`
	}
	if err := decodeJSON(r, &req); err != nil || req.Key == "" {
		writeJSONError(w, http.StatusBadRequest, "key é obrigatória")
		return
	}
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}
	if method != http.MethodGet && method != http.MethodPut {
		writeJSONError(w, http.StatusBadRequest, "método deve ser GET ou PUT")
		return
	}
	if method == http.MethodGet && !s.svc.CanReadBucketMemberCtx(r.Context(), user, b) {
		writeJSONError(w, http.StatusForbidden, "acesso negado")
		return
	}
	if method == http.MethodPut && !s.svc.CanWriteBucketCtx(r.Context(), user, b) {
		writeJSONError(w, http.StatusForbidden, "sem permissão de escrita")
		return
	}
	if req.ExpiresSeconds <= 0 {
		req.ExpiresSeconds = 900
	}
	if req.ExpiresSeconds > s3auth.MaxPresignSeconds {
		req.ExpiresSeconds = s3auth.MaxPresignSeconds
	}

	akID, secret, err := s.svc.GetPresignCredentialForBucket(r.Context(), user, b, method, req.Key, req.AccessKeyID)
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			writeJSONError(w, http.StatusPreconditionFailed, "crie uma Chave de Acesso S3 ativa antes de gerar URLs pré-assinadas")
			return
		}
		writeJSONError(w, http.StatusForbidden, "chave de acesso indisponível")
		return
	}

	qp := map[string]string{}
	if req.VersionID != "" {
		qp["versionId"] = req.VersionID
	}
	if req.Disposition != "" && method == http.MethodGet {
		qp["response-content-disposition"] = req.Disposition
	}

	signedURL, err := s3auth.GeneratePresignedURL(s3auth.PresignOptions{
		Endpoint:    s.svc.Cfg.S3PublicURL,
		Method:      method,
		Bucket:      b.Name,
		Key:         req.Key,
		Region:      b.Region,
		AccessKeyID: akID,
		SecretKey:   secret,
		Expires:     time.Duration(req.ExpiresSeconds) * time.Second,
		QueryParams: qp,
	})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao assinar URL")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"url":        signedURL,
		"method":     method,
		"expires_at": time.Now().UTC().Add(time.Duration(req.ExpiresSeconds) * time.Second),
	})
}

func (s *Server) handleMultipartInit(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	name := r.PathValue("name")
	b, err := s.svc.Buckets.GetBucketByName(r.Context(), name)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "bucket não encontrado")
		return
	}
	if !s.svc.CanWriteBucketCtx(r.Context(), user, b) {
		writeJSONError(w, http.StatusForbidden, "sem permissão")
		return
	}
	if !s.checkConsoleBilling(w, r, b.BillingOrgID(), "write", 0) {
		return
	}
	var req struct {
		Key         string `json:"key"`
		ContentType string `json:"content_type"`
	}
	if err := decodeJSON(r, &req); err != nil || strings.TrimPrefix(req.Key, "/") == "" {
		writeJSONError(w, http.StatusBadRequest, "key obrigatória")
		return
	}
	key := strings.TrimPrefix(req.Key, "/")
	ct := req.ContentType
	if ct == "" {
		if detected := mime.TypeByExtension(filepath.Ext(key)); detected != "" {
			ct = detected
		} else {
			ct = "application/octet-stream"
		}
	}
	upload, err := s.svc.InitMultipart(r.Context(), b, key, user.ID, ct, map[string]string{})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao iniciar multipart upload")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"upload_id": upload.UploadID,
		"key":       upload.Key,
	})
}

func (s *Server) handleMultipartPart(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	name := r.PathValue("name")
	uploadID := r.PathValue("uploadId")
	partNum, err := strconv.Atoi(r.PathValue("partNumber"))
	if err != nil || partNum < 1 || partNum > 10000 {
		writeJSONError(w, http.StatusBadRequest, "partNumber inválido")
		return
	}
	b, err := s.svc.Buckets.GetBucketByName(r.Context(), name)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "bucket não encontrado")
		return
	}
	if !s.svc.CanWriteBucketCtx(r.Context(), user, b) {
		writeJSONError(w, http.StatusForbidden, "sem permissão")
		return
	}
	key := strings.TrimPrefix(r.URL.Query().Get("key"), "/")
	if key == "" {
		writeJSONError(w, http.StatusBadRequest, "parâmetro key obrigatório")
		return
	}
	incoming := r.ContentLength
	if incoming < 0 {
		incoming = 0
	}
	if !s.checkConsoleBilling(w, r, b.BillingOrgID(), "write", incoming) {
		return
	}
	maxPart := s.svc.Cfg.MaxUploadSize
	if maxPart <= 0 {
		maxPart = 64 << 20
	}
	body := http.MaxBytesReader(w, r.Body, maxPart)
	part, err := s.svc.UploadPart(r.Context(), b, key, uploadID, partNum, body)
	if err != nil {
		var maxErr *http.MaxBytesError
		switch {
		case errors.As(err, &maxErr), errors.Is(err, storage.ErrMaxUploadSizeExceeded), errors.Is(err, service.ErrQuotaExceeded):
			writeJSONError(w, http.StatusRequestEntityTooLarge, "parte excede o limite de upload ou cota de armazenamento")
		case errors.Is(err, service.ErrPaymentRequired):
			writeJSONError(w, http.StatusPaymentRequired, "conta suspensa por fatura vencida")
		case errors.Is(err, service.ErrPlanLimitExceeded):
			writeJSONError(w, http.StatusPaymentRequired, "limite do plano atingido")
		case errors.Is(err, repo.ErrNotFound):
			writeJSONError(w, http.StatusNotFound, "upload não encontrado")
		default:
			slog.Error("falha ao enviar parte multipart", "bucket", b.Name, "key", key, "err", err)
			writeJSONError(w, http.StatusInternalServerError, "falha ao enviar parte")
		}
		return
	}
	if s.svc.Billing != nil {
		s.svc.Billing.RecordUsage(b.BillingOrgID(), b.ID, b.Name, 0, part.Size, 1, 0)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"part_number": part.PartNumber,
		"etag":        part.ETag,
		"size":        part.Size,
	})
}

func (s *Server) handleMultipartComplete(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	name := r.PathValue("name")
	uploadID := r.PathValue("uploadId")
	b, err := s.svc.Buckets.GetBucketByName(r.Context(), name)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "bucket não encontrado")
		return
	}
	if !s.svc.CanWriteBucketCtx(r.Context(), user, b) {
		writeJSONError(w, http.StatusForbidden, "sem permissão")
		return
	}
	if !s.checkConsoleBilling(w, r, b.BillingOrgID(), "write", 0) {
		return
	}
	var req struct {
		Key   string `json:"key"`
		Parts []struct {
			PartNumber int    `json:"part_number"`
			ETag       string `json:"etag"`
		} `json:"parts"`
	}
	if err := decodeJSON(r, &req); err != nil || strings.TrimPrefix(req.Key, "/") == "" {
		writeJSONError(w, http.StatusBadRequest, "requisição inválida")
		return
	}
	refs := make([]service.CompletedPartRef, 0, len(req.Parts))
	for _, p := range req.Parts {
		refs = append(refs, service.CompletedPartRef{PartNumber: p.PartNumber, ETag: p.ETag})
	}
	ver, err := s.svc.CompleteMultipart(r.Context(), b, strings.TrimPrefix(req.Key, "/"), uploadID, refs)
	if err != nil {
		switch {
		case errors.Is(err, service.ErrQuotaExceeded):
			writeJSONError(w, http.StatusRequestEntityTooLarge, "cota de armazenamento excedida")
		case errors.Is(err, service.ErrObjectLocked):
			writeJSONError(w, http.StatusForbidden, "objeto protegido por Object Lock ou Legal Hold")
		case errors.Is(err, service.ErrPartNotFound), errors.Is(err, service.ErrInvalidPartOrder), errors.Is(err, service.ErrInvalidPartETag):
			writeJSONError(w, http.StatusBadRequest, "lista de partes inválida para finalizar o upload")
		case errors.Is(err, repo.ErrNotFound):
			writeJSONError(w, http.StatusNotFound, "upload não encontrado")
		default:
			slog.Error("falha ao finalizar upload multipart", "bucket", b.Name, "upload_id", uploadID, "err", err)
			writeJSONError(w, http.StatusBadRequest, "falha ao finalizar upload")
		}
		return
	}
	if s.svc.Billing != nil {
		s.svc.Billing.RecordUsage(b.BillingOrgID(), b.ID, b.Name, 0, 0, 1, 0)
	}
	s.recordConsoleAudit(r, "CompleteMultipartUpload", b.Name, ver.Key, http.StatusOK)
	writeJSON(w, http.StatusOK, ver)
}

func (s *Server) handleMultipartAbort(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	name := r.PathValue("name")
	uploadID := r.PathValue("uploadId")
	b, err := s.svc.Buckets.GetBucketByName(r.Context(), name)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "bucket não encontrado")
		return
	}
	if !s.svc.CanWriteBucketCtx(r.Context(), user, b) {
		writeJSONError(w, http.StatusForbidden, "sem permissão")
		return
	}
	key := strings.TrimPrefix(r.URL.Query().Get("key"), "/")
	if err := s.svc.AbortMultipart(r.Context(), b, key, uploadID); err != nil {
		writeJSONError(w, http.StatusNotFound, "upload não encontrado")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "aborted"})
}

func (s *Server) handleSearchObjects(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)

	var (
		buckets []model.Bucket
		err     error
	)
	if rawOrg := strings.TrimSpace(r.Header.Get("X-Kloud-Org")); rawOrg != "" {
		orgID, role, orgErr := s.resolveActiveOrg(r)
		if orgErr != nil {
			writeJSONError(w, http.StatusForbidden, "acesso negado a esta organização")
			return
		}
		if !model.OrgRoleCanReadBuckets(role) {
			writeJSON(w, http.StatusOK, model.ObjectSearchResult{Items: []model.ObjectSearchItem{}, Total: 0, Limit: 50, Offset: 0})
			return
		}
		buckets, err = s.svc.Buckets.ListBucketsByOrg(r.Context(), orgID)
	} else if user.Role == model.RoleAdmin {
		buckets, err = s.svc.Buckets.ListBuckets(r.Context(), nil)
	} else {
		buckets, err = s.svc.Buckets.ListBucketsForUser(r.Context(), user.ID)
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao carregar buckets autorizados")
		return
	}

	q := r.URL.Query()
	filter := model.ObjectSearchFilter{
		Query:       strings.TrimSpace(q.Get("q")),
		Prefix:      strings.TrimPrefix(strings.TrimSpace(q.Get("prefix")), "/"),
		ContentType: strings.TrimSpace(q.Get("content_type")),
		Tags:        map[string]string{},
		Limit:       50,
		Offset:      0,
	}

	if rawBucket := strings.TrimSpace(q.Get("bucket")); rawBucket != "" {
		var matchedID *uuid.UUID
		for i := range buckets {
			if buckets[i].Name == rawBucket {
				idCopy := buckets[i].ID
				matchedID = &idCopy
				break
			}
		}
		if matchedID == nil {
			if _, bErr := s.svc.Buckets.GetBucketByName(r.Context(), rawBucket); errors.Is(bErr, repo.ErrNotFound) {
				writeJSONError(w, http.StatusNotFound, "bucket não encontrado")
				return
			}
			writeJSONError(w, http.StatusForbidden, "acesso negado a este bucket")
			return
		}
		filter.BucketIDs = []uuid.UUID{*matchedID}
	} else {
		filter.BucketIDs = make([]uuid.UUID, 0, len(buckets))
		for i := range buckets {
			filter.BucketIDs = append(filter.BucketIDs, buckets[i].ID)
		}
	}

	// Parse repeatable ?tag=k=v or ?tag=k plus optional ?tag_key=&tag_value=
	tagCount := 0
	for _, rawTag := range q["tag"] {
		for _, part := range strings.Split(rawTag, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			tagCount++
			if tagCount > 10 {
				writeJSONError(w, http.StatusBadRequest, "máximo de 10 filtros de tag por busca")
				return
			}
			if k, v, hasEq := strings.Cut(part, "="); hasEq {
				k = strings.TrimSpace(k)
				v = strings.TrimSpace(v)
				if k == "" {
					writeJSONError(w, http.StatusBadRequest, "filtro de tag inválido")
					return
				}
				filter.Tags[k] = v
			} else {
				filter.TagKeys = append(filter.TagKeys, part)
			}
		}
	}
	if tk := strings.TrimSpace(q.Get("tag_key")); tk != "" {
		if tv := strings.TrimSpace(q.Get("tag_value")); tv != "" {
			filter.Tags[tk] = tv
		} else {
			filter.TagKeys = append(filter.TagKeys, tk)
		}
	}

	if raw := strings.TrimSpace(q.Get("min_size")); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v < 0 {
			writeJSONError(w, http.StatusBadRequest, "min_size inválido")
			return
		}
		filter.MinSize = &v
	}
	if raw := strings.TrimSpace(q.Get("max_size")); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v < 0 {
			writeJSONError(w, http.StatusBadRequest, "max_size inválido")
			return
		}
		filter.MaxSize = &v
	}
	if filter.MinSize != nil && filter.MaxSize != nil && *filter.MinSize > *filter.MaxSize {
		writeJSONError(w, http.StatusBadRequest, "min_size não pode ser maior que max_size")
		return
	}

	if comp := strings.ToLower(strings.TrimSpace(q.Get("compression"))); comp != "" {
		if comp != model.CompressionZstd && comp != "none" {
			writeJSONError(w, http.StatusBadRequest, "compression inválido; use zstd ou none")
			return
		}
		filter.Compression = comp
	}
	if sse := strings.ToUpper(strings.TrimSpace(q.Get("sse"))); sse != "" {
		if sse != model.SSEAES256 && sse != "NONE" {
			writeJSONError(w, http.StatusBadRequest, "sse inválido; use AES256 ou none")
			return
		}
		filter.SSE = sse
	}
	if sortBy := strings.ToLower(strings.TrimSpace(q.Get("sort"))); sortBy != "" {
		switch sortBy {
		case "newest", "oldest", "largest", "smallest", "key":
			filter.SortBy = sortBy
		default:
			writeJSONError(w, http.StatusBadRequest, "sort inválido; use newest, oldest, largest, smallest ou key")
			return
		}
	}
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 || v > 200 {
			writeJSONError(w, http.StatusBadRequest, "limit deve estar entre 1 e 200")
			return
		}
		filter.Limit = v
	}
	if raw := strings.TrimSpace(q.Get("offset")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 0 {
			writeJSONError(w, http.StatusBadRequest, "offset inválido")
			return
		}
		filter.Offset = v
	}

	res, err := s.svc.Objects.SearchObjectsGlobal(r.Context(), filter)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao buscar objetos")
		return
	}
	writeJSON(w, http.StatusOK, res)
}
