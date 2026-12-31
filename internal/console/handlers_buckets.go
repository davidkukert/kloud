package console

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/repo"
	"github.com/davidkukert/kloud/internal/s3auth"
	"github.com/davidkukert/kloud/internal/service"
	"github.com/google/uuid"
)

func (s *Server) handleListBuckets(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	var ownerFilter *uuid.UUID
	if user.Role != model.RoleAdmin {
		ownerFilter = &user.ID
	}
	buckets, err := s.svc.Buckets.ListBuckets(r.Context(), ownerFilter)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao listar buckets")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"buckets": buckets})
}

func (s *Server) handleCreateBucket(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	var req struct {
		Name             string `json:"name"`
		Region           string `json:"region"`
		IsPublic         bool   `json:"is_public"`
		VersioningStatus string `json:"versioning_status"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "requisição inválida")
		return
	}
	name := strings.TrimSpace(req.Name)
	b, err := s.svc.CreateBucket(r.Context(), name, user.ID, strings.TrimSpace(req.Region), req.IsPublic)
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
	if req.VersioningStatus == model.VersioningEnabled {
		if err := s.svc.Buckets.UpdateBucketVersioning(r.Context(), b.ID, model.VersioningEnabled); err == nil {
			b.VersioningStatus = model.VersioningEnabled
		}
	}
	b.OwnerUsername = user.Username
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
	if !service.CanReadBucket(user, b) {
		writeJSONError(w, http.StatusForbidden, "acesso negado a este bucket")
		return
	}
	writeJSON(w, http.StatusOK, b)
}

func (s *Server) handleUpdateBucket(w http.ResponseWriter, r *http.Request) {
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
	if !service.CanManageBucket(user, b) {
		writeJSONError(w, http.StatusForbidden, "sem permissão para alterar este bucket")
		return
	}
	var req struct {
		IsPublic         *bool   `json:"is_public"`
		VersioningStatus *string `json:"versioning_status"`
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
		if err := s.svc.Buckets.UpdateBucketVersioning(r.Context(), b.ID, status); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "falha ao atualizar versionamento")
			return
		}
	}
	updated, err := s.svc.Buckets.GetBucketByName(r.Context(), name)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao recarregar bucket")
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteBucket(w http.ResponseWriter, r *http.Request) {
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
	if !service.CanManageBucket(user, b) {
		writeJSONError(w, http.StatusForbidden, "sem permissão para excluir este bucket")
		return
	}
	force := r.URL.Query().Get("force") == "true" || r.URL.Query().Get("force") == "1"
	if force {
		err = s.svc.ForceDeleteBucket(r.Context(), b)
	} else {
		err = s.svc.Buckets.DeleteBucket(r.Context(), b.ID)
	}
	if err != nil {
		if errors.Is(err, repo.ErrBucketNotEmpty) {
			writeJSONError(w, http.StatusConflict, "o bucket não está vazio; esvazie ou use exclusão forçada")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "falha ao excluir bucket")
		return
	}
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
	if !service.CanReadBucket(user, b) {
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
	if !service.CanReadBucket(user, b) {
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
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleUploadObject(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	name := r.PathValue("name")
	b, err := s.svc.Buckets.GetBucketByName(r.Context(), name)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "bucket não encontrado")
		return
	}
	if !service.CanWriteBucket(user, b) {
		writeJSONError(w, http.StatusForbidden, "sem permissão para enviar arquivos")
		return
	}

	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeJSONError(w, http.StatusBadRequest, "falha ao ler formulário de upload")
		return
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "arquivo ausente no campo 'file'")
		return
	}
	defer file.Close()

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
		writeJSONError(w, http.StatusInternalServerError, "falha ao gravar objeto: "+err.Error())
		return
	}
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
	if !service.CanWriteBucket(user, b) {
		writeJSONError(w, http.StatusForbidden, "sem permissão")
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
		writeJSONError(w, http.StatusInternalServerError, "falha ao criar pasta")
		return
	}
	writeJSON(w, http.StatusCreated, obj)
}

func (s *Server) handleDownloadObject(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	name := r.PathValue("name")
	b, err := s.svc.Buckets.GetBucketByName(r.Context(), name)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "bucket não encontrado")
		return
	}
	if !service.CanReadBucket(user, b) {
		writeJSONError(w, http.StatusForbidden, "acesso negado")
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
	f, err := s.svc.Store.Open(obj.StorageKey)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao abrir arquivo")
		return
	}
	defer f.Close()

	filename := filepath.Base(obj.Key)
	disposition := "attachment"
	if r.URL.Query().Get("inline") == "1" {
		disposition = "inline"
	}
	w.Header().Set("Content-Type", obj.ContentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`%s; filename="%s"`, disposition, strings.ReplaceAll(filename, `"`, `\"`)))
	w.Header().Set("Content-Length", strconv.FormatInt(obj.Size, 10))
	w.Header().Set("ETag", model.QuotedETag(obj.ETag))
	w.Header().Set("x-amz-version-id", obj.VersionID)
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, f)
}

func (s *Server) handleDeleteObject(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	name := r.PathValue("name")
	b, err := s.svc.Buckets.GetBucketByName(r.Context(), name)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "bucket não encontrado")
		return
	}
	if !service.CanWriteBucket(user, b) {
		writeJSONError(w, http.StatusForbidden, "sem permissão")
		return
	}
	key := r.URL.Query().Get("key")
	if key == "" {
		writeJSONError(w, http.StatusBadRequest, "parâmetro key obrigatório")
		return
	}
	versionID := r.URL.Query().Get("versionId")
	res, err := s.svc.DeleteObject(r.Context(), b, key, versionID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao excluir objeto")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"deleted":               res.Found,
		"delete_marker_created": res.DeleteMarkerCreated,
		"version_id":            res.VersionID,
	})
}

func (s *Server) handleRestoreVersion(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	name := r.PathValue("name")
	b, err := s.svc.Buckets.GetBucketByName(r.Context(), name)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "bucket não encontrado")
		return
	}
	if !service.CanWriteBucket(user, b) {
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
	restored, err := s.svc.CopyObject(r.Context(), src, b, req.Key, src.ContentType, src.UserMetadata)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao restaurar versão")
		return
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
	if method == http.MethodGet && !service.CanReadBucket(user, b) {
		writeJSONError(w, http.StatusForbidden, "acesso negado")
		return
	}
	if method == http.MethodPut && !service.CanWriteBucket(user, b) {
		writeJSONError(w, http.StatusForbidden, "sem permissão de escrita")
		return
	}
	if req.ExpiresSeconds <= 0 {
		req.ExpiresSeconds = 900
	}
	if req.ExpiresSeconds > s3auth.MaxPresignSeconds {
		req.ExpiresSeconds = s3auth.MaxPresignSeconds
	}

	akID, secret, err := s.svc.GetPresignCredential(r.Context(), user, req.AccessKeyID)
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
	if !service.CanWriteBucket(user, b) {
		writeJSONError(w, http.StatusForbidden, "sem permissão")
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
	if !service.CanWriteBucket(user, b) {
		writeJSONError(w, http.StatusForbidden, "sem permissão")
		return
	}
	key := strings.TrimPrefix(r.URL.Query().Get("key"), "/")
	if key == "" {
		writeJSONError(w, http.StatusBadRequest, "parâmetro key obrigatório")
		return
	}
	part, err := s.svc.UploadPart(r.Context(), b, key, uploadID, partNum, r.Body)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao enviar parte")
		return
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
	if !service.CanWriteBucket(user, b) {
		writeJSONError(w, http.StatusForbidden, "sem permissão")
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
		writeJSONError(w, http.StatusBadRequest, "falha ao finalizar upload: "+err.Error())
		return
	}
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
	if !service.CanWriteBucket(user, b) {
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
