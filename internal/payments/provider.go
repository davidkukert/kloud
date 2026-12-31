package payments

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/davidkukert/kloud/internal/model"
)

var (
	ErrInvalidWebhookSignature = errors.New("assinatura de webhook de pagamento inválida")
	ErrUnsupportedMethod       = errors.New("método de pagamento não suportado por este provedor")
	ErrProviderNotFound        = errors.New("provedor de pagamento desconhecido")
	ErrInvoiceNotPayable       = errors.New("fatura não está aberta ou vencida para pagamento")
	ErrSandboxDisabled         = errors.New("confirmação simulada disponível apenas no modo sandbox")
	ErrInactiveProvider        = errors.New("provedor de webhook não está ativo")
	ErrAmountMismatch          = errors.New("valor ou moeda do pagamento diverge da cobrança")
)

type ChargeRequest struct {
	Invoice    *model.BillingInvoice
	Account    *model.BillingAccount
	Method     string // "pix" | "card"
	SuccessURL string
	CancelURL  string
}

type ChargeResponse struct {
	ProviderChargeID string
	Status           string
	PixQRCode        string
	PixCopyPaste     string
	CheckoutURL      string
	ExpiresAt        *time.Time
	RawResponse      json.RawMessage
}

type WebhookEvent struct {
	EventID          string
	ProviderChargeID string
	InvoiceID        string
	Method           string
	Status           string // "pending" | "paid" | "failed" | "expired" | "refunded"
	AmountCents      int64
	Currency         string
	PaidAt           time.Time
	Raw              json.RawMessage
}

type Provider interface {
	Name() string
	CreateCharge(ctx context.Context, req ChargeRequest) (*ChargeResponse, error)
	ParseWebhook(r *http.Request, body []byte) (*WebhookEvent, error)
}
