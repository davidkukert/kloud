package console

import (
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/davidkukert/kloud/internal/billing"
	"github.com/davidkukert/kloud/internal/payments"
	"github.com/davidkukert/kloud/internal/repo"
	"github.com/google/uuid"
)

func (s *Server) ensurePaymentsReady(w http.ResponseWriter) bool {
	if s.payments == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "gateway de pagamento indisponível")
		return false
	}
	return true
}

func (s *Server) handleCreateInvoicePayment(w http.ResponseWriter, r *http.Request) {
	if !s.ensurePaymentsReady(w) {
		return
	}
	orgID, ok := s.resolveBillingOrg(w, r)
	if !ok {
		return
	}
	invID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "id de fatura inválido")
		return
	}
	var req struct {
		Method string `json:"method"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "requisição inválida")
		return
	}
	method := strings.ToLower(strings.TrimSpace(req.Method))
	if method == "" {
		method = "pix"
	}
	tx, err := s.payments.CreateInvoicePayment(r.Context(), invID, orgID, method)
	if err != nil {
		switch {
		case errors.Is(err, repo.ErrNotFound):
			writeJSONError(w, http.StatusNotFound, "fatura não encontrada")
		case errors.Is(err, payments.ErrInvoiceNotPayable):
			writeJSONError(w, http.StatusConflict, err.Error())
		case errors.Is(err, payments.ErrUnsupportedMethod):
			writeJSONError(w, http.StatusBadRequest, err.Error())
		default:
			slog.Warn("falha ao comunicar com gateway de pagamento", "invoice_id", invID, "method", method, "err", err)
			writeJSONError(w, http.StatusBadGateway, "falha ao comunicar com o gateway de pagamento")
		}
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"transaction": tx,
		"provider":    s.payments.ActiveProvider(),
	})
}

func (s *Server) handleListInvoicePayments(w http.ResponseWriter, r *http.Request) {
	if !s.ensurePaymentsReady(w) || !s.ensureBillingReady(w) {
		return
	}
	orgID, ok := s.resolveBillingOrg(w, r)
	if !ok {
		return
	}
	invID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "id inválido")
		return
	}
	inv, err := s.billing.Repo().GetInvoice(r.Context(), invID)
	if err != nil || inv.OrgID != orgID {
		writeJSONError(w, http.StatusNotFound, "fatura não encontrada")
		return
	}
	txs, err := s.payments.ListInvoicePayments(r.Context(), invID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "falha ao listar transações")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"transactions": txs,
		"provider":     s.payments.ActiveProvider(),
	})
}

func (s *Server) handleSimulatePaymentConfirm(w http.ResponseWriter, r *http.Request) {
	if !s.ensurePaymentsReady(w) {
		return
	}
	orgID, ok := s.resolveBillingOrg(w, r)
	if !ok {
		return
	}
	txID, err := uuid.Parse(r.PathValue("txId"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "id de transação inválido")
		return
	}
	tx, err := s.payments.SimulateConfirm(r.Context(), txID, orgID)
	if err != nil {
		switch {
		case errors.Is(err, payments.ErrSandboxDisabled):
			writeJSONError(w, http.StatusForbidden, err.Error())
		case errors.Is(err, repo.ErrNotFound):
			writeJSONError(w, http.StatusNotFound, "transação não encontrada")
		default:
			slog.Error("falha ao simular confirmação de pagamento", "tx_id", txID, "org_id", orgID, "err", err)
			writeJSONError(w, http.StatusInternalServerError, "falha ao confirmar pagamento")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"transaction": tx})
}

func (s *Server) handlePaymentWebhook(w http.ResponseWriter, r *http.Request) {
	if !s.ensurePaymentsReady(w) {
		return
	}
	provider := r.PathValue("provider")
	tx, err := s.payments.HandleWebhook(r.Context(), provider, r)
	if err != nil {
		switch {
		case errors.Is(err, payments.ErrInvalidWebhookSignature):
			writeJSONError(w, http.StatusUnauthorized, err.Error())
		case errors.Is(err, payments.ErrInactiveProvider):
			writeJSONError(w, http.StatusForbidden, err.Error())
		case errors.Is(err, payments.ErrAmountMismatch):
			writeJSONError(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, payments.ErrProviderNotFound):
			writeJSONError(w, http.StatusNotFound, err.Error())
		case errors.Is(err, repo.ErrNotFound):
			writeJSONError(w, http.StatusNotFound, "transação não localizada")
		default:
			slog.Error("falha ao processar webhook de pagamento", "provider", provider, "err", err)
			writeJSONError(w, http.StatusBadRequest, "falha ao processar webhook de pagamento")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "tx_status": tx.Status})
}

func (s *Server) handleBillingChangePlan(w http.ResponseWriter, r *http.Request) {
	if !s.ensureBillingReady(w) {
		return
	}
	user := currentUser(r)
	orgID, ok := s.resolveBillingOrg(w, r)
	if !ok {
		return
	}
	var req struct {
		PlanID string `json:"plan_id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "requisição inválida")
		return
	}
	planID, err := uuid.Parse(strings.TrimSpace(req.PlanID))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "plan_id inválido")
		return
	}
	acct, err := s.billing.ChangePlan(r.Context(), orgID, planID, &user.ID, user.Username)
	if err != nil {
		switch {
		case errors.Is(err, billing.ErrPlanChangeBlocked):
			writeJSONError(w, http.StatusConflict, err.Error())
		case errors.Is(err, repo.ErrNotFound):
			writeJSONError(w, http.StatusNotFound, "plano não encontrado")
		default:
			slog.Error("falha ao alterar plano", "org_id", orgID, "plan_id", planID, "err", err)
			writeJSONError(w, http.StatusInternalServerError, "falha ao alterar plano")
		}
		return
	}
	writeJSON(w, http.StatusOK, acct)
}
