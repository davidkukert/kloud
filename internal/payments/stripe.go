package payments

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// StripeProvider integrates with Stripe Checkout Sessions for card payments in BRL.
type StripeProvider struct {
	secretKey     string
	baseURL       string
	webhookSecret string
	client        *http.Client
}

func NewStripeProvider(secretKey, baseURL, webhookSecret string) *StripeProvider {
	if baseURL == "" {
		baseURL = "https://api.stripe.com"
	}
	return &StripeProvider{
		secretKey:     secretKey,
		baseURL:       strings.TrimRight(baseURL, "/"),
		webhookSecret: webhookSecret,
		client:        &http.Client{Timeout: 15 * time.Second},
	}
}

func (p *StripeProvider) Name() string { return "stripe" }

func (p *StripeProvider) CreateCharge(ctx context.Context, req ChargeRequest) (*ChargeResponse, error) {
	if p.secretKey == "" {
		return nil, fmt.Errorf("KLOUD_STRIPE_SECRET_KEY não configurada")
	}
	if req.Method != "card" {
		return nil, ErrUnsupportedMethod
	}
	form := url.Values{}
	form.Set("mode", "payment")
	form.Set("payment_method_types[0]", "card")
	form.Set("currency", strings.ToLower(req.Invoice.Currency))
	form.Set("client_reference_id", req.Invoice.ID.String())
	form.Set("metadata[invoice_id]", req.Invoice.ID.String())
	form.Set("metadata[invoice_number]", req.Invoice.InvoiceNumber)
	form.Set("payment_intent_data[metadata][invoice_id]", req.Invoice.ID.String())
	form.Set("payment_intent_data[metadata][invoice_number]", req.Invoice.InvoiceNumber)
	form.Set("line_items[0][quantity]", "1")
	form.Set("line_items[0][price_data][currency]", strings.ToLower(req.Invoice.Currency))
	form.Set("line_items[0][price_data][unit_amount]", strconv.FormatInt(req.Invoice.TotalCents, 10))
	form.Set("line_items[0][price_data][product_data][name]", fmt.Sprintf("Kloud — Fatura %s", req.Invoice.InvoiceNumber))
	if req.SuccessURL != "" {
		form.Set("success_url", req.SuccessURL)
	}
	if req.CancelURL != "" {
		form.Set("cancel_url", req.CancelURL)
	}
	if email := strings.TrimSpace(req.Invoice.BillingEmail); email != "" {
		form.Set("customer_email", email)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, p.baseURL+"/v1/checkout/sessions", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Authorization", "Bearer "+p.secretKey)
	httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := p.client.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("stripe HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var session struct {
		ID        string `json:"id"`
		URL       string `json:"url"`
		ExpiresAt int64  `json:"expires_at"`
	}
	if err := json.Unmarshal(raw, &session); err != nil {
		return nil, err
	}
	var exp *time.Time
	if session.ExpiresAt > 0 {
		t := time.Unix(session.ExpiresAt, 0).UTC()
		exp = &t
	}
	return &ChargeResponse{
		ProviderChargeID: session.ID,
		Status:           "pending",
		CheckoutURL:      session.URL,
		ExpiresAt:        exp,
		RawResponse:      json.RawMessage(raw),
	}, nil
}

func VerifyStripeSignature(header string, body []byte, secret string, now time.Time) bool {
	if secret == "" || header == "" {
		return false
	}
	var timestamp string
	var sigs []string
	for _, part := range strings.Split(header, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		if k == "t" {
			timestamp = v
		} else if k == "v1" {
			sigs = append(sigs, v)
		}
	}
	if timestamp == "" || len(sigs) == 0 {
		return false
	}
	ts, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		return false
	}
	if math.Abs(now.Sub(time.Unix(ts, 0)).Seconds()) > 300 {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(body)
	expected := hex.EncodeToString(mac.Sum(nil))
	for _, candidate := range sigs {
		if hmac.Equal([]byte(candidate), []byte(expected)) {
			return true
		}
	}
	return false
}

func (p *StripeProvider) ParseWebhook(r *http.Request, body []byte) (*WebhookEvent, error) {
	if !VerifyStripeSignature(r.Header.Get("Stripe-Signature"), body, p.webhookSecret, time.Now()) {
		return nil, ErrInvalidWebhookSignature
	}
	var ev struct {
		ID   string `json:"id"`
		Type string `json:"type"`
		Data struct {
			Object struct {
				ID                string            `json:"id"`
				PaymentStatus     string            `json:"payment_status"`
				AmountTotal       int64             `json:"amount_total"`
				AmountReceived    int64             `json:"amount_received"`
				AmountRefunded    int64             `json:"amount_refunded"`
				Amount            int64             `json:"amount"`
				Refunded          bool              `json:"refunded"`
				Currency          string            `json:"currency"`
				ClientReferenceID string            `json:"client_reference_id"`
				Metadata          map[string]string `json:"metadata"`
			} `json:"object"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &ev); err != nil {
		return nil, fmt.Errorf("webhook Stripe inválido: %w", err)
	}
	status := ""
	switch ev.Type {
	case "checkout.session.completed":
		if ev.Data.Object.PaymentStatus == "paid" {
			status = "paid"
		}
	case "payment_intent.succeeded":
		status = "paid"
	case "payment_intent.payment_failed":
		status = "failed"
	case "checkout.session.expired":
		status = "expired"
	case "charge.refunded":
		// Only reopen the entire invoice on a full refund (partial refunds must not mark the full invoice unpaid).
		if ev.Data.Object.Refunded || (ev.Data.Object.Amount > 0 && ev.Data.Object.AmountRefunded >= ev.Data.Object.Amount) || (ev.Data.Object.Amount == 0 && ev.Data.Object.AmountRefunded > 0) {
			status = "refunded"
		}
	}
	amountCents := ev.Data.Object.AmountTotal
	if amountCents == 0 {
		amountCents = ev.Data.Object.AmountReceived
	}
	if amountCents == 0 {
		amountCents = ev.Data.Object.AmountRefunded
	}
	if amountCents == 0 {
		amountCents = ev.Data.Object.Amount
	}
	invID := ev.Data.Object.ClientReferenceID
	if invID == "" && ev.Data.Object.Metadata != nil {
		invID = ev.Data.Object.Metadata["invoice_id"]
	}
	return &WebhookEvent{
		EventID:          ev.ID,
		ProviderChargeID: ev.Data.Object.ID,
		InvoiceID:        invID,
		Method:           "card",
		Status:           status,
		AmountCents:      amountCents,
		Currency:         strings.ToUpper(ev.Data.Object.Currency),
		PaidAt:           time.Now().UTC(),
		Raw:              json.RawMessage(body),
	}, nil
}
