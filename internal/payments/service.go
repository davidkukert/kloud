package payments

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/davidkukert/kloud/internal/billing"
	"github.com/davidkukert/kloud/internal/config"
	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/repo"
	"github.com/google/uuid"
)

// Service orchestrates charge creation, idempotent webhooks, auto-settlement, and sandbox confirmation.
type Service struct {
	cfg            *config.Config
	paymentsRepo   *repo.PaymentRepo
	billingSvc     *billing.Service
	audit          *repo.AuditRepo
	providers      map[string]Provider
	activeProvider string
}

func NewService(cfg *config.Config, paymentsRepo *repo.PaymentRepo, billingSvc *billing.Service, audit *repo.AuditRepo) *Service {
	active := strings.ToLower(strings.TrimSpace(cfg.PaymentProvider))
	if active == "" {
		active = "simulated"
	}
	simSecret := ""
	if active == "simulated" {
		simSecret = cfg.PaymentWebhookSecret
	}
	asaasSecret := cfg.AsaasWebhookSecret
	if asaasSecret == "" && active == "asaas" {
		asaasSecret = cfg.PaymentWebhookSecret
	}
	stripeSecret := cfg.StripeWebhookSecret
	if stripeSecret == "" && active == "stripe" {
		stripeSecret = cfg.PaymentWebhookSecret
	}
	sim := NewSimulatedProvider(simSecret, cfg.ConsolePublicURL, cfg.PixMerchantKey, cfg.PixMerchantName, cfg.PixMerchantCity)
	asaas := NewAsaasProvider(cfg.AsaasAPIKey, cfg.AsaasBaseURL, asaasSecret)
	stripe := NewStripeProvider(cfg.StripeSecretKey, cfg.StripeBaseURL, stripeSecret)
	return &Service{
		cfg:          cfg,
		paymentsRepo: paymentsRepo,
		billingSvc:   billingSvc,
		audit:        audit,
		providers: map[string]Provider{
			"simulated": sim,
			"asaas":     asaas,
			"stripe":    stripe,
		},
		activeProvider: active,
	}
}

func (s *Service) ActiveProvider() string {
	if s == nil {
		return "simulated"
	}
	return s.activeProvider
}

func (s *Service) RegisterProvider(p Provider) {
	if p != nil {
		s.providers[p.Name()] = p
	}
}

func (s *Service) CreateInvoicePayment(ctx context.Context, invoiceID, orgID uuid.UUID, method string) (*model.PaymentTransaction, error) {
	method = strings.ToLower(strings.TrimSpace(method))
	if method != "pix" && method != "card" {
		return nil, ErrUnsupportedMethod
	}
	inv, err := s.billingSvc.Repo().GetInvoice(ctx, invoiceID)
	if err != nil {
		return nil, err
	}
	if orgID != uuid.Nil && inv.OrgID != orgID {
		return nil, repo.ErrNotFound
	}
	if (inv.Status != model.InvoiceStatusOpen && inv.Status != model.InvoiceStatusOverdue) || inv.TotalCents <= 0 {
		return nil, ErrInvoiceNotPayable
	}

	prov, ok := s.providers[s.activeProvider]
	if !ok {
		return nil, ErrProviderNotFound
	}

	// Reuse active pending transaction for same invoice/provider/method.
	if existing, err := s.paymentsRepo.FindActivePendingTransaction(ctx, inv.ID, prov.Name(), method); err == nil {
		return existing, nil
	}

	acct, _ := s.billingSvc.Repo().GetAccount(ctx, inv.OrgID)
	charge, err := prov.CreateCharge(ctx, ChargeRequest{
		Invoice:    inv,
		Account:    acct,
		Method:     method,
		SuccessURL: fmt.Sprintf("%s/?view=billing&paid_invoice=%s", s.cfg.ConsolePublicURL, inv.ID),
		CancelURL:  fmt.Sprintf("%s/?view=billing&canceled_invoice=%s", s.cfg.ConsolePublicURL, inv.ID),
	})
	if err != nil {
		return nil, err
	}

	tx := &model.PaymentTransaction{
		ID:               uuid.New(),
		InvoiceID:        inv.ID,
		OrgID:            inv.OrgID,
		Provider:         prov.Name(),
		ProviderChargeID: charge.ProviderChargeID,
		Method:           method,
		AmountCents:      inv.TotalCents,
		Currency:         inv.Currency,
		Status:           charge.Status,
		PixQRCode:        charge.PixQRCode,
		PixCopyPaste:     charge.PixCopyPaste,
		CheckoutURL:      charge.CheckoutURL,
		ExpiresAt:        charge.ExpiresAt,
		RawResponse:      charge.RawResponse,
	}
	if err := s.paymentsRepo.CreateTransaction(ctx, tx); err != nil {
		return nil, err
	}
	s.recordAudit(ctx, "payment.charge.created", map[string]any{
		"tx_id":      tx.ID.String(),
		"invoice_id": inv.ID.String(),
		"org_id":     inv.OrgID.String(),
		"provider":   tx.Provider,
		"method":     tx.Method,
		"amount":     tx.AmountCents,
	})
	return tx, nil
}

func (s *Service) HandleWebhook(ctx context.Context, providerName string, r *http.Request) (*model.PaymentTransaction, error) {
	name := strings.ToLower(strings.TrimSpace(providerName))
	prov, ok := s.providers[name]
	if !ok {
		return nil, ErrProviderNotFound
	}
	if !strings.EqualFold(prov.Name(), s.activeProvider) {
		return nil, ErrInactiveProvider
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	ev, err := prov.ParseWebhook(r, body)
	if err != nil {
		return nil, err
	}

	var tx *model.PaymentTransaction
	if ev.ProviderChargeID != "" {
		tx, err = s.paymentsRepo.GetTransactionByProviderCharge(ctx, prov.Name(), ev.ProviderChargeID)
	}
	if (tx == nil || errors.Is(err, repo.ErrNotFound)) && ev.InvoiceID != "" {
		if invID, perr := uuid.Parse(ev.InvoiceID); perr == nil {
			list, lerr := s.paymentsRepo.ListTransactionsByInvoice(ctx, invID)
			if lerr == nil {
				for i := range list {
					if strings.EqualFold(list[i].Provider, prov.Name()) {
						copyTx := list[i]
						tx = &copyTx
						err = nil
						break
					}
				}
			}
		}
	}
	if err != nil {
		return nil, err
	}
	if tx == nil {
		return nil, repo.ErrNotFound
	}

	// Ignore unrecognized / non-state-changing webhook events without mutating transaction state.
	if ev.Status == "" {
		return tx, nil
	}

	// Idempotent deduplication by webhook event ID and terminal state guard.
	if ev.EventID != "" && tx.LastWebhookEventID == ev.EventID {
		return tx, nil
	}
	if tx.Status == "refunded" {
		return tx, nil
	}

	if ev.Status == "paid" {
		requiresAmount := prov.Name() == "stripe" || prov.Name() == "asaas"
		if requiresAmount && ev.AmountCents <= 0 {
			return nil, ErrAmountMismatch
		}
		if ev.AmountCents > 0 && ev.AmountCents != tx.AmountCents {
			return nil, ErrAmountMismatch
		}
		if ev.Currency != "" && tx.Currency != "" && !strings.EqualFold(ev.Currency, tx.Currency) {
			return nil, ErrAmountMismatch
		}

		t := ev.PaidAt
		if t.IsZero() {
			t = time.Now().UTC()
		}
		method := tx.Method
		if ev.Method != "" {
			method = ev.Method
		}
		_, markErr := s.billingSvc.MarkInvoicePaid(
			ctx,
			tx.InvoiceID,
			method,
			tx.Provider+":"+tx.ProviderChargeID,
			"Baixa automática via "+tx.Provider,
			t,
			nil,
			"payment-webhook:"+tx.Provider,
		)
		if markErr != nil {
			if errors.Is(markErr, repo.ErrInvalidTransition) {
				// Distinguish already-paid (idempotent) from voided invoice (must not silently mark tx paid).
				inv, ierr := s.billingSvc.Repo().GetInvoice(ctx, tx.InvoiceID)
				if ierr != nil {
					return nil, ierr
				}
				if inv.Status == model.InvoiceStatusVoid {
					s.recordAudit(ctx, "payment.webhook.void_invoice_conflict", map[string]any{
						"tx_id":      tx.ID.String(),
						"invoice_id": tx.InvoiceID.String(),
						"provider":   tx.Provider,
						"charge_id":  tx.ProviderChargeID,
					})
					return nil, repo.ErrInvalidTransition
				}
			} else {
				return nil, markErr
			}
		}
		if tx.Status == "paid" {
			return tx, nil
		}
		updated, err := s.paymentsRepo.UpdateTransactionStatus(ctx, tx.ID, ev.Status, &t, ev.EventID, ev.Raw)
		if err != nil {
			return nil, err
		}
		s.recordAudit(ctx, "payment.webhook.settled", map[string]any{
			"tx_id":      updated.ID.String(),
			"invoice_id": updated.InvoiceID.String(),
			"org_id":     updated.OrgID.String(),
			"provider":   updated.Provider,
			"method":     method,
			"charge_id":  updated.ProviderChargeID,
		})
		return updated, nil
	}

	// Never regress a paid transaction on non-refund events, nor regress failed/expired back to pending.
	if tx.Status == "paid" && ev.Status != "refunded" {
		return tx, nil
	}
	if (tx.Status == "failed" || tx.Status == "expired") && ev.Status == "pending" {
		return tx, nil
	}

	var paidAtPtr *time.Time
	if ev.Status == "refunded" {
		if _, err := s.billingSvc.ReopenRefundedInvoice(ctx, tx.InvoiceID, "Estorno/reembolso via "+tx.Provider); err != nil && !errors.Is(err, repo.ErrInvalidTransition) {
			return nil, err
		}
		if tx.PaidAt != nil {
			t := *tx.PaidAt
			paidAtPtr = &t
		}
	}
	updated, err := s.paymentsRepo.UpdateTransactionStatus(ctx, tx.ID, ev.Status, paidAtPtr, ev.EventID, ev.Raw)
	if err != nil {
		return nil, err
	}
	if ev.Status == "refunded" {
		s.recordAudit(ctx, "payment.webhook.refunded", map[string]any{
			"tx_id":      updated.ID.String(),
			"invoice_id": updated.InvoiceID.String(),
			"org_id":     updated.OrgID.String(),
			"provider":   updated.Provider,
			"method":     updated.Method,
			"charge_id":  updated.ProviderChargeID,
		})
	}
	return updated, nil
}

// SimulateConfirm runs a signed simulated webhook through HandleWebhook when in sandbox mode.
func (s *Service) SimulateConfirm(ctx context.Context, txID, orgID uuid.UUID) (*model.PaymentTransaction, error) {
	if s.activeProvider != "simulated" {
		return nil, ErrSandboxDisabled
	}
	tx, err := s.paymentsRepo.GetTransactionByID(ctx, txID)
	if err != nil {
		return nil, err
	}
	if orgID != uuid.Nil && tx.OrgID != orgID {
		return nil, repo.ErrNotFound
	}
	if tx.Status != "pending" {
		return nil, repo.ErrInvalidTransition
	}
	if tx.ExpiresAt != nil && time.Now().UTC().After(*tx.ExpiresAt) {
		return nil, repo.ErrInvalidTransition
	}
	sim, ok := s.providers["simulated"].(*SimulatedProvider)
	if !ok {
		return nil, ErrSandboxDisabled
	}
	payload, _ := json.Marshal(map[string]any{
		"event_id":           "evt_sim_" + uuid.NewString()[:8],
		"provider_charge_id": tx.ProviderChargeID,
		"invoice_id":         tx.InvoiceID.String(),
		"method":             tx.Method,
		"status":             "paid",
		"amount_cents":       tx.AmountCents,
		"currency":           tx.Currency,
		"paid_at":            time.Now().UTC().Format(time.RFC3339),
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/webhooks/payments/simulated", bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(SimulatedSignatureHeader, sim.SignPayload(payload))
	return s.HandleWebhook(ctx, "simulated", req)
}

func (s *Service) ListInvoicePayments(ctx context.Context, invoiceID uuid.UUID) ([]model.PaymentTransaction, error) {
	return s.paymentsRepo.ListTransactionsByInvoice(ctx, invoiceID)
}

func (s *Service) recordAudit(ctx context.Context, action string, details map[string]any) {
	if s.audit == nil {
		return
	}
	_ = s.audit.InsertAuditLog(ctx, &model.AuditLog{
		ActorUsername: "payment-gateway",
		Source:        model.AuditSourcePayment,
		Action:        action,
		StatusCode:    200,
		Details:       details,
	})
}
