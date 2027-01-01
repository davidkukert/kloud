package console

import (
	"errors"
	"net/http"

	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/repo"
	"github.com/davidkukert/kloud/internal/service"
	"github.com/google/uuid"
)

func (s *Server) ensureDomainsReady(w http.ResponseWriter) bool {
	if s.svc.Domains == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "recurso de domínios personalizados indisponível")
		return false
	}
	return true
}

func (s *Server) handleListBucketDomains(w http.ResponseWriter, r *http.Request) {
	if !s.ensureDomainsReady(w) {
		return
	}
	b, ok := s.loadManagedBucket(w, r)
	if !ok {
		return
	}
	domains, err := s.svc.Domains.ListDomainsByBucket(r.Context(), b.ID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao listar domínios personalizados")
		return
	}
	for i := range domains {
		s.svc.PopulateDomainHints(&domains[i])
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"domains":      domains,
		"cname_target": s.svc.CustomDomainCNAMETarget(),
		"acme_auto":    s.svc.Cfg.ACMEAutoCustomDomains,
	})
}

func (s *Server) handleCreateBucketDomain(w http.ResponseWriter, r *http.Request) {
	if !s.ensureDomainsReady(w) {
		return
	}
	b, ok := s.loadManagedBucket(w, r)
	if !ok {
		return
	}
	var req struct {
		Domain       string `json:"domain"`
		Prefix       string `json:"prefix"`
		Mode         string `json:"mode"`
		CacheControl string `json:"cache_control"`
		ForceHTTPS   bool   `json:"force_https"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "requisição inválida")
		return
	}
	dom, err := s.svc.CreateBucketDomain(r.Context(), b, req.Domain, req.Prefix, req.Mode, req.CacheControl, req.ForceHTTPS)
	if err != nil {
		switch {
		case errors.Is(err, service.ErrInvalidDomain), errors.Is(err, service.ErrInvalidInput):
			writeJSONError(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, repo.ErrAlreadyExists):
			writeJSONError(w, http.StatusConflict, "este domínio já está vinculado a um bucket")
		default:
			writeJSONError(w, http.StatusInternalServerError, "falha ao cadastrar domínio personalizado")
		}
		return
	}
	s.recordConsoleAudit(r, "CreateBucketDomain", b.Name, dom.Domain, http.StatusCreated)
	writeJSON(w, http.StatusCreated, dom)
}

func (s *Server) handleUpdateBucketDomain(w http.ResponseWriter, r *http.Request) {
	if !s.ensureDomainsReady(w) {
		return
	}
	b, ok := s.loadManagedBucket(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "id inválido")
		return
	}
	existing, err := s.svc.Domains.GetDomainByID(r.Context(), id)
	if errors.Is(err, repo.ErrNotFound) || (err == nil && existing.BucketID != b.ID) {
		writeJSONError(w, http.StatusNotFound, "domínio não encontrado")
		return
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao consultar domínio")
		return
	}
	var req struct {
		Prefix       *string `json:"prefix"`
		Mode         *string `json:"mode"`
		CacheControl *string `json:"cache_control"`
		ForceHTTPS   *bool   `json:"force_https"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "requisição inválida")
		return
	}
	prefix := existing.Prefix
	if req.Prefix != nil {
		prefix = *req.Prefix
	}
	mode := existing.Mode
	if req.Mode != nil {
		mode = *req.Mode
	}
	cc := existing.CacheControl
	if req.CacheControl != nil {
		cc = *req.CacheControl
	}
	forceHTTPS := existing.ForceHTTPS
	if req.ForceHTTPS != nil {
		forceHTTPS = *req.ForceHTTPS
	}
	updated, err := s.svc.UpdateBucketDomain(r.Context(), id, prefix, mode, cc, forceHTTPS)
	if err != nil {
		if errors.Is(err, service.ErrInvalidInput) {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "falha ao atualizar domínio")
		return
	}
	s.recordConsoleAudit(r, "UpdateBucketDomain", b.Name, updated.Domain, http.StatusOK)
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleVerifyBucketDomain(w http.ResponseWriter, r *http.Request) {
	if !s.ensureDomainsReady(w) {
		return
	}
	user := currentUser(r)
	b, ok := s.loadManagedBucket(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "id inválido")
		return
	}
	existing, err := s.svc.Domains.GetDomainByID(r.Context(), id)
	if errors.Is(err, repo.ErrNotFound) || (err == nil && existing.BucketID != b.ID) {
		writeJSONError(w, http.StatusNotFound, "domínio não encontrado")
		return
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao consultar domínio")
		return
	}
	var req struct {
		Force bool `json:"force"`
	}
	_ = decodeJSON(r, &req)
	if req.Force && (user == nil || user.Role != model.RoleAdmin) {
		writeJSONError(w, http.StatusForbidden, "aprovação manual restrita a administradores")
		return
	}
	updated, err := s.svc.VerifyBucketDomain(r.Context(), id, req.Force)
	if err != nil {
		if errors.Is(err, repo.ErrAlreadyExists) {
			writeJSONError(w, http.StatusConflict, "este domínio já foi verificado por outro bucket")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "falha ao verificar domínio")
		return
	}
	s.recordConsoleAudit(r, "VerifyBucketDomain", b.Name, updated.Domain, http.StatusOK)
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteBucketDomain(w http.ResponseWriter, r *http.Request) {
	if !s.ensureDomainsReady(w) {
		return
	}
	b, ok := s.loadManagedBucket(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "id inválido")
		return
	}
	existing, err := s.svc.Domains.GetDomainByID(r.Context(), id)
	if errors.Is(err, repo.ErrNotFound) || (err == nil && existing.BucketID != b.ID) {
		writeJSONError(w, http.StatusNotFound, "domínio não encontrado")
		return
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao consultar domínio")
		return
	}
	if err := s.svc.DeleteBucketDomain(r.Context(), id); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao excluir domínio")
		return
	}
	s.recordConsoleAudit(r, "DeleteBucketDomain", b.Name, existing.Domain, http.StatusOK)
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}
