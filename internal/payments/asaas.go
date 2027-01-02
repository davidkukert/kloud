package payments

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// AsaasProvider integrates with Asaas REST API v3 for real Pix QR Code and Credit Card charges.
type AsaasProvider struct {
	apiKey        string
	baseURL       string
	webhookSecret string
	client        *http.Client
}

func NewAsaasProvider(apiKey, baseURL, webhookSecret string) *AsaasProvider {
	if baseURL == "" {
		baseURL = "https://api-sandbox.asaas.com/v3"
	}
	return &AsaasProvider{
		apiKey:        apiKey,
		baseURL:       strings.TrimRight(baseURL, "/"),
		webhookSecret: webhookSecret,
		client:        &http.Client{Timeout: 15 * time.Second},
	}
}

func (p *AsaasProvider) Name() string { return "asaas" }

func (p *AsaasProvider) doJSON(ctx context.Context, method, path string, body any, dst any) ([]byte, error) {
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, p.baseURL+path, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("access_token", p.apiKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	rawResp, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return rawResp, fmt.Errorf("asaas HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(rawResp)))
	}
	if dst != nil {
		if err := json.Unmarshal(rawResp, dst); err != nil {
			return rawResp, err
		}
	}
	return rawResp, nil
}

func (p *AsaasProvider) ensureCustomer(ctx context.Context, req ChargeRequest) (string, error) {
	email := strings.TrimSpace(req.Invoice.BillingEmail)
	if email == "" {
		email = strings.TrimSpace(req.Invoice.Email)
	}
	var listResp struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if email != "" {
		if _, err := p.doJSON(ctx, http.MethodGet, "/customers?email="+url.QueryEscape(email), nil, &listResp); err == nil && len(listResp.Data) > 0 {
			return listResp.Data[0].ID, nil
		}
	}
	name := strings.TrimSpace(req.Invoice.CompanyName)
	if name == "" {
		name = strings.TrimSpace(req.Invoice.OrgName)
	}
	if name == "" {
		name = req.Invoice.Username
	}
	payload := map[string]any{
		"name":  name,
		"email": email,
	}
	if cpfCnpj := strings.TrimSpace(req.Invoice.TaxID); cpfCnpj != "" {
		payload["cpfCnpj"] = cpfCnpj
	}
	var created struct {
		ID string `json:"id"`
	}
	if _, err := p.doJSON(ctx, http.MethodPost, "/customers", payload, &created); err != nil {
		return "", fmt.Errorf("criar cliente Asaas: %w", err)
	}
	return created.ID, nil
}

func (p *AsaasProvider) CreateCharge(ctx context.Context, req ChargeRequest) (*ChargeResponse, error) {
	if p.apiKey == "" {
		return nil, fmt.Errorf("KLOUD_ASAAS_API_KEY não configurada")
	}
	billingType := ""
	switch req.Method {
	case "pix":
		billingType = "PIX"
	case "card":
		billingType = "CREDIT_CARD"
	default:
		return nil, ErrUnsupportedMethod
	}

	custID, err := p.ensureCustomer(ctx, req)
	if err != nil {
		return nil, err
	}
	dueDate := req.Invoice.DueAt.UTC()
	if dueDate.Before(time.Now().UTC()) {
		dueDate = time.Now().UTC().Add(24 * time.Hour)
	}
	payReq := map[string]any{
		"customer":          custID,
		"billingType":       billingType,
		"value":             float64(req.Invoice.TotalCents) / 100.0,
		"dueDate":           dueDate.Format("2006-01-02"),
		"description":       fmt.Sprintf("Kloud — Fatura %s", req.Invoice.InvoiceNumber),
		"externalReference": req.Invoice.ID.String(),
	}
	var payResp struct {
		ID         string `json:"id"`
		InvoiceURL string `json:"invoiceUrl"`
	}
	raw, err := p.doJSON(ctx, http.MethodPost, "/payments", payReq, &payResp)
	if err != nil {
		return nil, err
	}
	exp := dueDate
	out := &ChargeResponse{
		ProviderChargeID: payResp.ID,
		Status:           "pending",
		CheckoutURL:      payResp.InvoiceURL,
		ExpiresAt:        &exp,
		RawResponse:      json.RawMessage(raw),
	}
	if req.Method == "pix" {
		var qr struct {
			EncodedImage   string `json:"encodedImage"`
			Payload        string `json:"payload"`
			ExpirationDate string `json:"expirationDate"`
		}
		if _, err := p.doJSON(ctx, http.MethodGet, "/payments/"+url.PathEscape(payResp.ID)+"/pixQrCode", nil, &qr); err != nil {
			cancelCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, _ = p.doJSON(cancelCtx, http.MethodDelete, "/payments/"+url.PathEscape(payResp.ID), nil, nil)
			return nil, fmt.Errorf("obter QR Code Pix Asaas: %w", err)
		}
		if qr.EncodedImage != "" {
			if strings.HasPrefix(qr.EncodedImage, "data:image/png;base64,") {
				out.PixQRCode = qr.EncodedImage
			} else if !strings.Contains(qr.EncodedImage, ":") {
				out.PixQRCode = "data:image/png;base64," + qr.EncodedImage
			}
		}
		out.PixCopyPaste = qr.Payload
		if qr.ExpirationDate != "" {
			loc, locErr := time.LoadLocation("America/Sao_Paulo")
			if locErr != nil {
				loc = time.FixedZone("BRT", -3*3600)
			}
			if parsed, err := time.ParseInLocation("2006-01-02 15:04:05", qr.ExpirationDate, loc); err == nil {
				utc := parsed.UTC()
				out.ExpiresAt = &utc
			}
		}
	}
	return out, nil
}

func (p *AsaasProvider) ParseWebhook(r *http.Request, body []byte) (*WebhookEvent, error) {
	if p.webhookSecret == "" {
		return nil, ErrInvalidWebhookSignature
	}
	tok := strings.TrimSpace(r.Header.Get("asaas-access-token"))
	if subtle.ConstantTimeCompare([]byte(tok), []byte(p.webhookSecret)) != 1 {
		return nil, ErrInvalidWebhookSignature
	}
	var payload struct {
		ID      string `json:"id"`
		Event   string `json:"event"`
		Payment struct {
			ID                string  `json:"id"`
			ExternalReference string  `json:"externalReference"`
			BillingType       string  `json:"billingType"`
			PaymentDate       string  `json:"paymentDate"`
			Value             float64 `json:"value"`
		} `json:"payment"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, fmt.Errorf("webhook Asaas inválido: %w", err)
	}
	status := ""
	switch strings.ToUpper(payload.Event) {
	case "PAYMENT_RECEIVED", "PAYMENT_CONFIRMED":
		status = "paid"
	case "PAYMENT_REFUNDED":
		status = "refunded"
	case "PAYMENT_OVERDUE":
		status = "expired"
	case "PAYMENT_DELETED":
		status = "failed"
	}
	method := "card"
	if strings.EqualFold(payload.Payment.BillingType, "PIX") {
		method = "pix"
	}
	paidAt := time.Now().UTC()
	if payload.Payment.PaymentDate != "" {
		if parsed, err := time.Parse("2006-01-02", payload.Payment.PaymentDate); err == nil {
			paidAt = parsed
		}
	}
	var amountCents int64
	if payload.Payment.Value > 0 {
		amountCents = int64(payload.Payment.Value*100 + 0.5)
	}
	return &WebhookEvent{
		EventID:          payload.ID,
		ProviderChargeID: payload.Payment.ID,
		InvoiceID:        payload.Payment.ExternalReference,
		Method:           method,
		Status:           status,
		AmountCents:      amountCents,
		Currency:         "BRL",
		PaidAt:           paidAt,
		Raw:              json.RawMessage(body),
	}, nil
}
