package console

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/davidkukert/kloud/internal/billing"
	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/netutil"
	"github.com/davidkukert/kloud/internal/repo"
	"github.com/google/uuid"
)

var planSlugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,62}$`)

func (s *Server) ensureBillingReady(w http.ResponseWriter) bool {
	if s.billing == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "sistema de cobrança indisponível")
		return false
	}
	return true
}

func validOveragePolicy(p string, allowEmpty bool) bool {
	if allowEmpty && p == "" {
		return true
	}
	return p == model.OverageCharge || p == model.OverageWarn || p == model.OverageBlock
}

func validAccountStatus(st string) bool {
	return st == model.BillingStatusActive || st == model.BillingStatusWarning || st == model.BillingStatusPastDue || st == model.BillingStatusSuspended
}

func (s *Server) handleBillingSummary(w http.ResponseWriter, r *http.Request) {
	if !s.ensureBillingReady(w) {
		return
	}
	orgID, ok := s.resolveBillingOrg(w, r)
	if !ok {
		return
	}
	month := strings.TrimSpace(r.URL.Query().Get("month"))
	acct, usage, est, err := s.billing.EstimateForUser(r.Context(), orgID, month)
	if err != nil {
		switch {
		case errors.Is(err, billing.ErrInvalidPeriod):
			writeJSONError(w, http.StatusBadRequest, "período inválido (use YYYY-MM)")
		case errors.Is(err, repo.ErrNotFound):
			writeJSONError(w, http.StatusNotFound, "conta não encontrada")
		default:
			slog.Error("falha ao calcular resumo de cobrança", "org_id", orgID, "month", month, "err", err)
			writeJSONError(w, http.StatusInternalServerError, "falha ao calcular resumo de cobrança")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"account":  acct,
		"plan":     acct.Plan,
		"usage":    usage,
		"estimate": est,
	})
}

func (s *Server) handleBillingUpdateProfile(w http.ResponseWriter, r *http.Request) {
	if !s.ensureBillingReady(w) {
		return
	}
	user := currentUser(r)
	orgID, ok := s.resolveBillingOrg(w, r)
	if !ok {
		return
	}
	var req struct {
		BillingEmail      string `json:"billing_email"`
		TaxID             string `json:"tax_id"`
		CompanyName       string `json:"company_name"`
		AlertThresholdPct int    `json:"alert_threshold_pct"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "requisição inválida")
		return
	}
	billingEmail := strings.TrimSpace(req.BillingEmail)
	if billingEmail != "" && !isValidEmail(billingEmail) {
		writeJSONError(w, http.StatusBadRequest, "informe um e-mail de cobrança válido")
		return
	}
	isAdmin := user.Role == model.RoleAdmin && orgID == user.ID
	if _, err := s.billing.Repo().EnsureAccount(r.Context(), orgID, isAdmin); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao preparar conta")
		return
	}
	acct, err := s.billing.Repo().UpdateAccountProfile(
		r.Context(),
		orgID,
		billingEmail,
		strings.TrimSpace(req.TaxID),
		strings.TrimSpace(req.CompanyName),
		req.AlertThresholdPct,
	)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao atualizar dados de cobrança")
		return
	}
	s.billing.InvalidateCache(orgID)
	writeJSON(w, http.StatusOK, acct)
}

func (s *Server) handleBillingUsageCSV(w http.ResponseWriter, r *http.Request) {
	if !s.ensureBillingReady(w) {
		return
	}
	orgID, ok := s.resolveBillingOrg(w, r)
	if !ok {
		return
	}
	month := strings.TrimSpace(r.URL.Query().Get("month"))
	_, usage, _, err := s.billing.EstimateForUser(r.Context(), orgID, month)
	if err != nil {
		switch {
		case errors.Is(err, billing.ErrInvalidPeriod):
			writeJSONError(w, http.StatusBadRequest, "período inválido (use YYYY-MM)")
		case errors.Is(err, repo.ErrNotFound):
			writeJSONError(w, http.StatusNotFound, "conta não encontrada")
		default:
			slog.Error("falha ao gerar CSV de uso", "org_id", orgID, "month", month, "err", err)
			writeJSONError(w, http.StatusInternalServerError, "falha ao gerar CSV de uso")
		}
		return
	}
	fname := "kloud-uso-" + usage.PeriodStart[:7] + ".csv"
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, fname))
	_ = billing.WriteUsageCSV(w, usage)
}

func (s *Server) handleBillingListPlans(w http.ResponseWriter, r *http.Request) {
	if !s.ensureBillingReady(w) {
		return
	}
	plans, err := s.billing.Repo().ListPlans(r.Context(), false)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao listar planos")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"plans": plans})
}

func (s *Server) handleBillingListInvoices(w http.ResponseWriter, r *http.Request) {
	if !s.ensureBillingReady(w) {
		return
	}
	orgID, ok := s.resolveBillingOrg(w, r)
	if !ok {
		return
	}
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	invoices, err := s.billing.Repo().ListInvoices(r.Context(), &orgID, status, 200)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao listar faturas")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"invoices": invoices})
}

func (s *Server) handleBillingInvoicesCSV(w http.ResponseWriter, r *http.Request) {
	if !s.ensureBillingReady(w) {
		return
	}
	user := currentUser(r)
	var filterOrg *uuid.UUID
	if user.Role != model.RoleAdmin || r.URL.Query().Get("all") != "1" {
		orgID, ok := s.resolveBillingOrg(w, r)
		if !ok {
			return
		}
		filterOrg = &orgID
	}
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	invoices, err := s.billing.Repo().ListInvoices(r.Context(), filterOrg, status, 500)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao exportar faturas")
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="kloud-faturas.csv"`)
	_ = billing.WriteInvoicesCSV(w, invoices)
}

func (s *Server) handleBillingGetInvoice(w http.ResponseWriter, r *http.Request) {
	if !s.ensureBillingReady(w) {
		return
	}
	user := currentUser(r)
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "id inválido")
		return
	}
	inv, err := s.billing.Repo().GetInvoice(r.Context(), id)
	if errors.Is(err, repo.ErrNotFound) {
		writeJSONError(w, http.StatusNotFound, "fatura não encontrada")
		return
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao carregar fatura")
		return
	}
	if user.Role != model.RoleAdmin && inv.OrgID != user.ID {
		if !s.requireOrgPermission(w, r, inv.OrgID, model.OrgRoleCanManageBilling) {
			return
		}
	}
	writeJSON(w, http.StatusOK, inv)
}

func (s *Server) handleBillingInvoiceHTML(w http.ResponseWriter, r *http.Request) {
	if !s.ensureBillingReady(w) {
		return
	}
	user := currentUser(r)
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "id inválido")
		return
	}
	inv, err := s.billing.Repo().GetInvoice(r.Context(), id)
	if errors.Is(err, repo.ErrNotFound) {
		writeJSONError(w, http.StatusNotFound, "fatura não encontrada")
		return
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao carregar fatura")
		return
	}
	if user.Role != model.RoleAdmin && inv.OrgID != user.ID {
		if !s.requireOrgPermission(w, r, inv.OrgID, model.OrgRoleCanManageBilling) {
			return
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-hashes' 'sha256-MguIPR6qNR8D3B+eAlK+bIRTZe8t3wkOY4B/56Me9FU='")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(billing.RenderInvoiceHTML(inv)))
}

func (s *Server) handleBillingListCredits(w http.ResponseWriter, r *http.Request) {
	if !s.ensureBillingReady(w) {
		return
	}
	user := currentUser(r)
	targetID, ok := s.resolveBillingOrg(w, r)
	if !ok {
		return
	}
	if user.Role == model.RoleAdmin {
		qTarget := strings.TrimSpace(r.URL.Query().Get("org_id"))
		if qTarget == "" {
			qTarget = strings.TrimSpace(r.URL.Query().Get("user_id"))
		}
		if qTarget != "" {
			if parsed, err := uuid.Parse(qTarget); err == nil {
				targetID = parsed
			}
		}
	}
	entries, err := s.billing.Repo().ListCreditLedger(r.Context(), targetID, 200)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao listar extrato de créditos")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"credits": entries})
}

func (s *Server) handleAdminBillingOverview(w http.ResponseWriter, r *http.Request) {
	if !s.ensureBillingReady(w) {
		return
	}
	start, end := billing.MonthBounds(time.Now().UTC())
	ov, err := s.billing.Repo().GetOverviewAdmin(r.Context(), start, end)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao carregar resumo financeiro")
		return
	}
	writeJSON(w, http.StatusOK, ov)
}

func (s *Server) handleAdminBillingListPlans(w http.ResponseWriter, r *http.Request) {
	if !s.ensureBillingReady(w) {
		return
	}
	plans, err := s.billing.Repo().ListPlans(r.Context(), true)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao listar planos")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"plans": plans})
}

type planPayload struct {
	Slug                     string `json:"slug"`
	Name                     string `json:"name"`
	Description              string `json:"description"`
	Currency                 string `json:"currency"`
	MonthlyPriceCents        int64  `json:"monthly_price_cents"`
	IncludedStorageBytes     int64  `json:"included_storage_bytes"`
	IncludedEgressBytes      int64  `json:"included_egress_bytes"`
	IncludedIngressBytes     int64  `json:"included_ingress_bytes"`
	IncludedClassAOps        int64  `json:"included_class_a_ops"`
	IncludedClassBOps        int64  `json:"included_class_b_ops"`
	OverageStorageCentsPerGB int64  `json:"overage_storage_cents_per_gb"`
	OverageEgressCentsPerGB  int64  `json:"overage_egress_cents_per_gb"`
	OverageIngressCentsPerGB int64  `json:"overage_ingress_cents_per_gb"`
	OverageClassACentsPer10k int64  `json:"overage_class_a_cents_per_10k"`
	OverageClassBCentsPer10k int64  `json:"overage_class_b_cents_per_10k"`
	OveragePolicy            string `json:"overage_policy"`
	BlockOnOverdue           *bool  `json:"block_on_overdue"`
	GracePeriodDays          *int   `json:"grace_period_days"`
	IsActive                 *bool  `json:"is_active"`
	IsDefault                *bool  `json:"is_default"`
}

func (s *Server) handleAdminBillingCreatePlan(w http.ResponseWriter, r *http.Request) {
	if !s.ensureBillingReady(w) {
		return
	}
	var req planPayload
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "requisição inválida")
		return
	}
	slug := strings.ToLower(strings.TrimSpace(req.Slug))
	name := strings.TrimSpace(req.Name)
	if !planSlugRe.MatchString(slug) || name == "" {
		writeJSONError(w, http.StatusBadRequest, "informe um slug válido (a-z, 0-9, -, _) e um nome")
		return
	}
	policy := strings.TrimSpace(req.OveragePolicy)
	if policy == "" {
		policy = model.OverageCharge
	}
	if !validOveragePolicy(policy, false) {
		writeJSONError(w, http.StatusBadRequest, "overage_policy inválida (charge, warn ou block)")
		return
	}
	currency := strings.ToUpper(strings.TrimSpace(req.Currency))
	if currency == "" {
		currency = s.svc.Cfg.BillingCurrency
		if currency == "" {
			currency = "BRL"
		}
	}
	blockOnOverdue := true
	if req.BlockOnOverdue != nil {
		blockOnOverdue = *req.BlockOnOverdue
	}
	graceDays := 5
	if req.GracePeriodDays != nil && *req.GracePeriodDays >= 0 {
		graceDays = *req.GracePeriodDays
	}
	isActive := true
	if req.IsActive != nil {
		isActive = *req.IsActive
	}
	isDefault := false
	if req.IsDefault != nil {
		isDefault = *req.IsDefault
	}

	p := &model.BillingPlan{
		ID:                       uuid.New(),
		Slug:                     slug,
		Name:                     name,
		Description:              strings.TrimSpace(req.Description),
		Currency:                 currency,
		MonthlyPriceCents:        maxInt64(req.MonthlyPriceCents, 0),
		IncludedStorageBytes:     maxInt64(req.IncludedStorageBytes, 0),
		IncludedEgressBytes:      maxInt64(req.IncludedEgressBytes, 0),
		IncludedIngressBytes:     maxInt64(req.IncludedIngressBytes, 0),
		IncludedClassAOps:        maxInt64(req.IncludedClassAOps, 0),
		IncludedClassBOps:        maxInt64(req.IncludedClassBOps, 0),
		OverageStorageCentsPerGB: maxInt64(req.OverageStorageCentsPerGB, 0),
		OverageEgressCentsPerGB:  maxInt64(req.OverageEgressCentsPerGB, 0),
		OverageIngressCentsPerGB: maxInt64(req.OverageIngressCentsPerGB, 0),
		OverageClassACentsPer10k: maxInt64(req.OverageClassACentsPer10k, 0),
		OverageClassBCentsPer10k: maxInt64(req.OverageClassBCentsPer10k, 0),
		OveragePolicy:            policy,
		BlockOnOverdue:           blockOnOverdue,
		GracePeriodDays:          graceDays,
		IsActive:                 isActive,
		IsDefault:                isDefault,
	}
	if err := s.billing.Repo().CreatePlan(r.Context(), p); err != nil {
		if errors.Is(err, repo.ErrAlreadyExists) {
			writeJSONError(w, http.StatusConflict, "já existe um plano com esse slug")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "falha ao criar plano")
		return
	}
	s.billing.InvalidateAll()
	s.recordConsoleAudit(r, "BillingPlanCreate", "", p.Slug, http.StatusCreated)
	writeJSON(w, http.StatusCreated, p)
}

type planUpdatePayload struct {
	Slug                     *string `json:"slug"`
	Name                     *string `json:"name"`
	Description              *string `json:"description"`
	Currency                 *string `json:"currency"`
	MonthlyPriceCents        *int64  `json:"monthly_price_cents"`
	IncludedStorageBytes     *int64  `json:"included_storage_bytes"`
	IncludedEgressBytes      *int64  `json:"included_egress_bytes"`
	IncludedIngressBytes     *int64  `json:"included_ingress_bytes"`
	IncludedClassAOps        *int64  `json:"included_class_a_ops"`
	IncludedClassBOps        *int64  `json:"included_class_b_ops"`
	OverageStorageCentsPerGB *int64  `json:"overage_storage_cents_per_gb"`
	OverageEgressCentsPerGB  *int64  `json:"overage_egress_cents_per_gb"`
	OverageIngressCentsPerGB *int64  `json:"overage_ingress_cents_per_gb"`
	OverageClassACentsPer10k *int64  `json:"overage_class_a_cents_per_10k"`
	OverageClassBCentsPer10k *int64  `json:"overage_class_b_cents_per_10k"`
	OveragePolicy            *string `json:"overage_policy"`
	BlockOnOverdue           *bool   `json:"block_on_overdue"`
	GracePeriodDays          *int    `json:"grace_period_days"`
	IsActive                 *bool   `json:"is_active"`
	IsDefault                *bool   `json:"is_default"`
}

func (s *Server) handleAdminBillingUpdatePlan(w http.ResponseWriter, r *http.Request) {
	if !s.ensureBillingReady(w) {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "id inválido")
		return
	}
	existing, err := s.billing.Repo().GetPlanByID(r.Context(), id)
	if errors.Is(err, repo.ErrNotFound) {
		writeJSONError(w, http.StatusNotFound, "plano não encontrado")
		return
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao buscar plano")
		return
	}
	var req planUpdatePayload
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "requisição inválida")
		return
	}
	if req.Slug != nil && *req.Slug != "" {
		slug := strings.ToLower(strings.TrimSpace(*req.Slug))
		if !planSlugRe.MatchString(slug) {
			writeJSONError(w, http.StatusBadRequest, "slug inválido")
			return
		}
		existing.Slug = slug
	}
	if req.Name != nil && strings.TrimSpace(*req.Name) != "" {
		existing.Name = strings.TrimSpace(*req.Name)
	}
	if req.Description != nil {
		existing.Description = strings.TrimSpace(*req.Description)
	}
	if req.Currency != nil && strings.TrimSpace(*req.Currency) != "" {
		existing.Currency = strings.ToUpper(strings.TrimSpace(*req.Currency))
	}
	if req.MonthlyPriceCents != nil {
		existing.MonthlyPriceCents = maxInt64(*req.MonthlyPriceCents, 0)
	}
	if req.IncludedStorageBytes != nil {
		existing.IncludedStorageBytes = maxInt64(*req.IncludedStorageBytes, 0)
	}
	if req.IncludedEgressBytes != nil {
		existing.IncludedEgressBytes = maxInt64(*req.IncludedEgressBytes, 0)
	}
	if req.IncludedIngressBytes != nil {
		existing.IncludedIngressBytes = maxInt64(*req.IncludedIngressBytes, 0)
	}
	if req.IncludedClassAOps != nil {
		existing.IncludedClassAOps = maxInt64(*req.IncludedClassAOps, 0)
	}
	if req.IncludedClassBOps != nil {
		existing.IncludedClassBOps = maxInt64(*req.IncludedClassBOps, 0)
	}
	if req.OverageStorageCentsPerGB != nil {
		existing.OverageStorageCentsPerGB = maxInt64(*req.OverageStorageCentsPerGB, 0)
	}
	if req.OverageEgressCentsPerGB != nil {
		existing.OverageEgressCentsPerGB = maxInt64(*req.OverageEgressCentsPerGB, 0)
	}
	if req.OverageIngressCentsPerGB != nil {
		existing.OverageIngressCentsPerGB = maxInt64(*req.OverageIngressCentsPerGB, 0)
	}
	if req.OverageClassACentsPer10k != nil {
		existing.OverageClassACentsPer10k = maxInt64(*req.OverageClassACentsPer10k, 0)
	}
	if req.OverageClassBCentsPer10k != nil {
		existing.OverageClassBCentsPer10k = maxInt64(*req.OverageClassBCentsPer10k, 0)
	}
	if req.OveragePolicy != nil && *req.OveragePolicy != "" {
		if !validOveragePolicy(*req.OveragePolicy, false) {
			writeJSONError(w, http.StatusBadRequest, "overage_policy inválida")
			return
		}
		existing.OveragePolicy = *req.OveragePolicy
	}
	if req.BlockOnOverdue != nil {
		existing.BlockOnOverdue = *req.BlockOnOverdue
	}
	if req.GracePeriodDays != nil && *req.GracePeriodDays >= 0 {
		existing.GracePeriodDays = *req.GracePeriodDays
	}
	if req.IsActive != nil {
		existing.IsActive = *req.IsActive
	}
	if req.IsDefault != nil {
		existing.IsDefault = *req.IsDefault
	}
	if err := s.billing.Repo().UpdatePlan(r.Context(), existing); err != nil {
		if errors.Is(err, repo.ErrAlreadyExists) {
			writeJSONError(w, http.StatusConflict, "já existe um plano com esse slug")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "falha ao atualizar plano")
		return
	}
	s.billing.InvalidateAll()
	s.recordConsoleAudit(r, "BillingPlanUpdate", "", existing.Slug, http.StatusOK)
	writeJSON(w, http.StatusOK, existing)
}

func (s *Server) handleAdminBillingDeletePlan(w http.ResponseWriter, r *http.Request) {
	if !s.ensureBillingReady(w) {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "id inválido")
		return
	}
	err = s.billing.Repo().DeletePlan(r.Context(), id)
	if errors.Is(err, repo.ErrPlanInUse) {
		writeJSONError(w, http.StatusConflict, "não é possível excluir um plano vinculado a contas")
		return
	}
	if errors.Is(err, repo.ErrNotFound) {
		writeJSONError(w, http.StatusNotFound, "plano não encontrado")
		return
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao excluir plano")
		return
	}
	s.billing.InvalidateAll()
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAdminBillingListAccounts(w http.ResponseWriter, r *http.Request) {
	if !s.ensureBillingReady(w) {
		return
	}
	accounts, err := s.billing.Repo().ListAccounts(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao listar contas")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"accounts": accounts})
}

func (s *Server) handleAdminBillingUpdateAccount(w http.ResponseWriter, r *http.Request) {
	if !s.ensureBillingReady(w) {
		return
	}
	userID, err := uuid.Parse(r.PathValue("userId"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "userId inválido")
		return
	}
	existing, err := s.billing.Repo().EnsureAccount(r.Context(), userID, false)
	if errors.Is(err, repo.ErrNotFound) {
		writeJSONError(w, http.StatusNotFound, "conta não encontrada")
		return
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao carregar conta")
		return
	}
	var req struct {
		PlanID              string  `json:"plan_id"`
		Status              string  `json:"status"`
		CustomOveragePolicy *string `json:"custom_overage_policy"`
		AlertThresholdPct   int     `json:"alert_threshold_pct"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "requisição inválida")
		return
	}
	planID := existing.PlanID
	if strings.TrimSpace(req.PlanID) != "" {
		parsed, err := uuid.Parse(strings.TrimSpace(req.PlanID))
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "plan_id inválido")
			return
		}
		planID = parsed
	}
	status := existing.Status
	if strings.TrimSpace(req.Status) != "" {
		if !validAccountStatus(strings.TrimSpace(req.Status)) {
			writeJSONError(w, http.StatusBadRequest, "status inválido")
			return
		}
		status = strings.TrimSpace(req.Status)
	}
	customPolicy := existing.CustomOveragePolicy
	if req.CustomOveragePolicy != nil {
		customPolicy = strings.TrimSpace(*req.CustomOveragePolicy)
		if !validOveragePolicy(customPolicy, true) {
			writeJSONError(w, http.StatusBadRequest, "custom_overage_policy inválida")
			return
		}
	}
	threshold := existing.AlertThresholdPct
	if req.AlertThresholdPct > 0 && req.AlertThresholdPct <= 100 {
		threshold = req.AlertThresholdPct
	}
	updated, err := s.billing.Repo().UpdateAccountAdmin(r.Context(), userID, planID, status, customPolicy, threshold)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao atualizar conta")
		return
	}
	s.billing.InvalidateCache(userID)
	s.recordConsoleAudit(r, "BillingAccountUpdate", "", updated.Username, http.StatusOK)
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleAdminBillingAdjustCredits(w http.ResponseWriter, r *http.Request) {
	if !s.ensureBillingReady(w) {
		return
	}
	actor := currentUser(r)
	userID, err := uuid.Parse(r.PathValue("userId"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "userId inválido")
		return
	}
	var req struct {
		AmountCents int64  `json:"amount_cents"`
		Reason      string `json:"reason"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "requisição inválida")
		return
	}
	if req.AmountCents == 0 || strings.TrimSpace(req.Reason) == "" {
		writeJSONError(w, http.StatusBadRequest, "informe amount_cents diferente de zero e o motivo")
		return
	}
	if _, err := s.billing.Repo().EnsureAccount(r.Context(), userID, false); err != nil {
		writeJSONError(w, http.StatusNotFound, "conta não encontrada")
		return
	}
	entry, err := s.billing.Repo().AdjustCredits(r.Context(), userID, req.AmountCents, strings.TrimSpace(req.Reason), nil, &actor.ID)
	if errors.Is(err, repo.ErrInsufficientCredits) {
		writeJSONError(w, http.StatusBadRequest, "saldo de créditos insuficiente para débito")
		return
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao ajustar créditos")
		return
	}
	s.billing.InvalidateCache(userID)
	s.recordConsoleAudit(r, "BillingCreditAdjust", "", userID.String(), http.StatusOK)
	writeJSON(w, http.StatusOK, entry)
}

func (s *Server) handleAdminBillingListInvoices(w http.ResponseWriter, r *http.Request) {
	if !s.ensureBillingReady(w) {
		return
	}
	var filterOrgID *uuid.UUID
	rawTarget := strings.TrimSpace(r.URL.Query().Get("org_id"))
	if rawTarget == "" {
		rawTarget = strings.TrimSpace(r.URL.Query().Get("user_id"))
	}
	if rawTarget != "" {
		if parsed, err := uuid.Parse(rawTarget); err == nil {
			filterOrgID = &parsed
		}
	}
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	invoices, err := s.billing.Repo().ListInvoices(r.Context(), filterOrgID, status, 500)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao listar faturas")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"invoices": invoices})
}

func (s *Server) handleAdminBillingGenerateInvoices(w http.ResponseWriter, r *http.Request) {
	if !s.ensureBillingReady(w) {
		return
	}
	actor := currentUser(r)
	var req struct {
		Month  string `json:"month"`
		OrgID  string `json:"org_id"`
		UserID string `json:"user_id"`
	}
	_ = decodeJSON(r, &req)
	rawTarget := strings.TrimSpace(req.OrgID)
	if rawTarget == "" {
		rawTarget = strings.TrimSpace(req.UserID)
	}
	if rawTarget != "" {
		targetID, err := uuid.Parse(rawTarget)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "org_id/user_id inválido")
			return
		}
		inv, err := s.billing.GenerateInvoiceForUser(r.Context(), targetID, req.Month, &actor.ID, actor.Username)
		if errors.Is(err, repo.ErrAlreadyExists) {
			writeJSONError(w, http.StatusConflict, "já existe fatura para esta organização e período")
			return
		}
		if err != nil {
			switch {
			case errors.Is(err, billing.ErrInvalidPeriod):
				writeJSONError(w, http.StatusBadRequest, "período inválido (use YYYY-MM)")
			case errors.Is(err, repo.ErrNotFound):
				writeJSONError(w, http.StatusNotFound, "conta ou organização não encontrada")
			default:
				slog.Error("falha ao gerar fatura", "target_id", targetID, "month", req.Month, "err", err)
				writeJSONError(w, http.StatusInternalServerError, "falha ao gerar fatura")
			}
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"created": []model.BillingInvoice{*inv}, "skipped": 0})
		return
	}
	created, skipped, err := s.billing.GenerateInvoicesForMonth(r.Context(), req.Month, &actor.ID, actor.Username)
	if err != nil {
		if errors.Is(err, billing.ErrInvalidPeriod) {
			writeJSONError(w, http.StatusBadRequest, "período inválido (use YYYY-MM)")
			return
		}
		slog.Error("falha ao gerar faturas do mês", "month", req.Month, "err", err)
		writeJSONError(w, http.StatusInternalServerError, "falha ao gerar faturas")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"created": created, "skipped": skipped})
}

func (s *Server) handleAdminBillingPayInvoice(w http.ResponseWriter, r *http.Request) {
	if !s.ensureBillingReady(w) {
		return
	}
	actor := currentUser(r)
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "id inválido")
		return
	}
	var req struct {
		PaymentMethod string `json:"payment_method"`
		PaymentRef    string `json:"payment_ref"`
		Notes         string `json:"notes"`
	}
	_ = decodeJSON(r, &req)
	method := strings.TrimSpace(req.PaymentMethod)
	if method == "" {
		method = "manual"
	}
	inv, err := s.billing.MarkInvoicePaid(r.Context(), id, method, strings.TrimSpace(req.PaymentRef), strings.TrimSpace(req.Notes), time.Now().UTC(), &actor.ID, actor.Username)
	if errors.Is(err, repo.ErrNotFound) {
		writeJSONError(w, http.StatusNotFound, "fatura não encontrada")
		return
	}
	if errors.Is(err, repo.ErrInvalidTransition) {
		writeJSONError(w, http.StatusConflict, "apenas faturas abertas ou vencidas podem ser baixadas")
		return
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao registrar pagamento")
		return
	}
	writeJSON(w, http.StatusOK, inv)
}

func (s *Server) handleAdminBillingVoidInvoice(w http.ResponseWriter, r *http.Request) {
	if !s.ensureBillingReady(w) {
		return
	}
	actor := currentUser(r)
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "id inválido")
		return
	}
	var req struct {
		Notes string `json:"notes"`
	}
	_ = decodeJSON(r, &req)
	inv, err := s.billing.VoidInvoice(r.Context(), id, strings.TrimSpace(req.Notes), &actor.ID, actor.Username)
	if errors.Is(err, repo.ErrNotFound) {
		writeJSONError(w, http.StatusNotFound, "fatura não encontrada")
		return
	}
	if errors.Is(err, repo.ErrInvalidTransition) {
		writeJSONError(w, http.StatusConflict, "apenas faturas abertas ou vencidas podem ser canceladas")
		return
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao cancelar fatura")
		return
	}
	writeJSON(w, http.StatusOK, inv)
}

func (s *Server) handleAdminBillingSnapshot(w http.ResponseWriter, r *http.Request) {
	if !s.ensureBillingReady(w) {
		return
	}
	n, err := s.billing.RunSnapshot(r.Context(), 1.0)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao registrar snapshot")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"buckets_sampled": n})
}

func (s *Server) handleAdminBillingCheckOverdue(w http.ResponseWriter, r *http.Request) {
	if !s.ensureBillingReady(w) {
		return
	}
	marked, suspended, err := s.billing.RunOverdueCheck(r.Context(), time.Now().UTC())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao verificar faturas vencidas")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"marked_overdue": marked, "suspended": suspended})
}

func (s *Server) handleAdminBillingListWebhooks(w http.ResponseWriter, r *http.Request) {
	if !s.ensureBillingReady(w) {
		return
	}
	hooks, err := s.billing.Repo().ListWebhooks(r.Context(), false)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao listar webhooks")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"webhooks": hooks})
}

func (s *Server) handleAdminBillingCreateWebhook(w http.ResponseWriter, r *http.Request) {
	if !s.ensureBillingReady(w) {
		return
	}
	var req struct {
		Name     string   `json:"name"`
		URL      string   `json:"url"`
		Secret   string   `json:"secret"`
		Events   []string `json:"events"`
		IsActive *bool    `json:"is_active"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "requisição inválida")
		return
	}
	name := strings.TrimSpace(req.Name)
	targetURL := strings.TrimSpace(req.URL)
	if name == "" {
		writeJSONError(w, http.StatusBadRequest, "informe um nome para o webhook")
		return
	}
	if err := netutil.ValidateExternalURL(targetURL, s.svc.Cfg.AllowPrivateTargets); err != nil {
		writeJSONError(w, http.StatusBadRequest, "URL de webhook inválida ou não permitida pela política de rede")
		return
	}
	secretEnc := ""
	if strings.TrimSpace(req.Secret) != "" {
		var err error
		secretEnc, err = s.svc.Cipher.Encrypt(strings.TrimSpace(req.Secret))
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "falha ao criptografar segredo")
			return
		}
	}
	events := req.Events
	if len(events) == 0 {
		events = []string{"*"}
	}
	isActive := true
	if req.IsActive != nil {
		isActive = *req.IsActive
	}
	wh := &model.BillingWebhook{
		ID:        uuid.New(),
		Name:      name,
		URL:       targetURL,
		SecretEnc: secretEnc,
		Events:    events,
		IsActive:  isActive,
	}
	if err := s.billing.Repo().CreateWebhook(r.Context(), wh); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao criar webhook")
		return
	}
	writeJSON(w, http.StatusCreated, wh)
}

func (s *Server) handleAdminBillingUpdateWebhook(w http.ResponseWriter, r *http.Request) {
	if !s.ensureBillingReady(w) {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "id inválido")
		return
	}
	existing, err := s.billing.Repo().GetWebhook(r.Context(), id)
	if errors.Is(err, repo.ErrNotFound) {
		writeJSONError(w, http.StatusNotFound, "webhook não encontrado")
		return
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao carregar webhook")
		return
	}
	var req struct {
		Name     *string  `json:"name"`
		URL      *string  `json:"url"`
		Secret   *string  `json:"secret"`
		Events   []string `json:"events"`
		IsActive *bool    `json:"is_active"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "requisição inválida")
		return
	}
	if req.Name != nil && strings.TrimSpace(*req.Name) != "" {
		existing.Name = strings.TrimSpace(*req.Name)
	}
	if req.URL != nil && strings.TrimSpace(*req.URL) != "" {
		u := strings.TrimSpace(*req.URL)
		if err := netutil.ValidateExternalURL(u, s.svc.Cfg.AllowPrivateTargets); err != nil {
			writeJSONError(w, http.StatusBadRequest, "URL de webhook inválida ou não permitida pela política de rede")
			return
		}
		existing.URL = u
	}
	updateSecret := false
	if req.Secret != nil {
		updateSecret = true
		if strings.TrimSpace(*req.Secret) == "" {
			existing.SecretEnc = ""
		} else {
			enc, err := s.svc.Cipher.Encrypt(strings.TrimSpace(*req.Secret))
			if err != nil {
				writeJSONError(w, http.StatusInternalServerError, "falha ao criptografar segredo")
				return
			}
			existing.SecretEnc = enc
		}
		existing.HasSecret = existing.SecretEnc != ""
	}
	if req.Events != nil {
		if len(req.Events) == 0 {
			existing.Events = []string{"*"}
		} else {
			existing.Events = req.Events
		}
	}
	if req.IsActive != nil {
		existing.IsActive = *req.IsActive
	}
	if err := s.billing.Repo().UpdateWebhook(r.Context(), existing, updateSecret); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao atualizar webhook")
		return
	}
	writeJSON(w, http.StatusOK, existing)
}

func (s *Server) handleAdminBillingDeleteWebhook(w http.ResponseWriter, r *http.Request) {
	if !s.ensureBillingReady(w) {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "id inválido")
		return
	}
	if err := s.billing.Repo().DeleteWebhook(r.Context(), id); errors.Is(err, repo.ErrNotFound) {
		writeJSONError(w, http.StatusNotFound, "webhook não encontrado")
		return
	} else if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao excluir webhook")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAdminBillingListWebhookDeliveries(w http.ResponseWriter, r *http.Request) {
	if !s.ensureBillingReady(w) {
		return
	}
	if s.svc.WebhookDeliveries == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "histórico de entregas indisponível")
		return
	}
	filter, err := parseWebhookDeliveryFilter(r)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	filter.Kind = model.WebhookKindBilling

	deliveries, err := s.svc.WebhookDeliveries.ListDeliveries(r.Context(), filter)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao listar entregas de webhook")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deliveries": deliveries})
}

func (s *Server) handleAdminBillingRetryWebhookDelivery(w http.ResponseWriter, r *http.Request) {
	if !s.ensureBillingReady(w) {
		return
	}
	if s.svc.WebhookDeliveries == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "histórico de entregas indisponível")
		return
	}
	deliveryID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "id de entrega inválido")
		return
	}
	orig, err := s.svc.WebhookDeliveries.GetDeliveryByID(r.Context(), deliveryID)
	if errors.Is(err, repo.ErrNotFound) || (err == nil && orig.Kind != model.WebhookKindBilling) {
		writeJSONError(w, http.StatusNotFound, "entrega de webhook não encontrada")
		return
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao carregar entrega de webhook")
		return
	}

	result, err := s.billing.RetryWebhookDelivery(r.Context(), orig)
	if errors.Is(err, repo.ErrNotFound) {
		writeJSONError(w, http.StatusBadRequest, "webhook de cobrança não encontrado na configuração atual")
		return
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao reenviar webhook de cobrança")
		return
	}
	s.recordConsoleAudit(r, "RetryBillingWebhook", "", orig.ID.String(), http.StatusOK)
	writeJSON(w, http.StatusOK, map[string]any{"delivery": result})
}

func maxInt64(v, floor int64) int64 {
	if v < floor {
		return floor
	}
	return v
}
