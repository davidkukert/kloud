package payments

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/davidkukert/kloud/internal/model"
	"github.com/google/uuid"
)

func TestPixBRCodeAndCRC16(t *testing.T) {
	code := BuildPixBRCode("pix@kloud.local", "KLOUD CLOUD", "SAO PAULO", "KLD2026120001", 7900)
	if !strings.HasPrefix(code, "000201") {
		t.Fatalf("expected EMVCo prefix 000201, got %q", code)
	}
	if !strings.Contains(code, "br.gov.bcb.pix") {
		t.Fatalf("expected BCB GUI in Pix code: %q", code)
	}
	if !strings.Contains(code, "540579.00") {
		t.Fatalf("expected amount 79.00 in Pix code: %q", code)
	}
	idx := strings.LastIndex(code, "6304")
	if idx < 0 || len(code) != idx+8 {
		t.Fatalf("expected 4-char CRC16 trailer after 6304, got %q", code)
	}
	wantCRC := PixCRC16(code[:idx+4])
	gotCRC := code[idx+4:]
	if wantCRC != gotCRC {
		t.Fatalf("CRC16 mismatch: got %s want %s", gotCRC, wantCRC)
	}
}

func TestSimulatedProvider_CreateChargeAndWebhook(t *testing.T) {
	prov := NewSimulatedProvider("sim-secret-123", "http://localhost:9001", "pix@kloud.local", "KLOUD", "SAO PAULO")
	inv := &model.BillingInvoice{
		ID:            uuid.New(),
		InvoiceNumber: "KLD-202612-0001",
		Currency:      "BRL",
		TotalCents:    4990,
	}

	pixCharge, err := prov.CreateCharge(context.Background(), ChargeRequest{Invoice: inv, Method: "pix"})
	if err != nil {
		t.Fatalf("CreateCharge(pix): %v", err)
	}
	if !strings.HasPrefix(pixCharge.PixQRCode, "data:image/svg+xml;base64,") {
		t.Fatalf("expected SVG data URI QR, got %q", pixCharge.PixQRCode)
	}
	if pixCharge.PixCopyPaste == "" {
		t.Fatalf("expected Pix copy-paste payload")
	}

	cardCharge, err := prov.CreateCharge(context.Background(), ChargeRequest{Invoice: inv, Method: "card"})
	if err != nil {
		t.Fatalf("CreateCharge(card): %v", err)
	}
	if !strings.Contains(cardCharge.CheckoutURL, cardCharge.ProviderChargeID) {
		t.Fatalf("expected checkout URL containing charge id, got %q", cardCharge.CheckoutURL)
	}

	body, _ := json.Marshal(map[string]any{
		"event_id":           "ev_1",
		"provider_charge_id": pixCharge.ProviderChargeID,
		"invoice_id":         inv.ID.String(),
		"method":             "pix",
		"status":             "paid",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/payments/simulated", bytes.NewReader(body))
	req.Header.Set(SimulatedSignatureHeader, prov.SignPayload(body))
	ev, err := prov.ParseWebhook(req, body)
	if err != nil {
		t.Fatalf("ParseWebhook valid: %v", err)
	}
	if ev.Status != "paid" || ev.ProviderChargeID != pixCharge.ProviderChargeID {
		t.Fatalf("unexpected webhook event: %+v", ev)
	}

	badReq := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/payments/simulated", bytes.NewReader(body))
	badReq.Header.Set(SimulatedSignatureHeader, "sha256=deadbeef")
	if _, err := prov.ParseWebhook(badReq, body); !errors.Is(err, ErrInvalidWebhookSignature) {
		t.Fatalf("expected ErrInvalidWebhookSignature, got %v", err)
	}
}

func TestAsaasProvider_MockedAPIAndWebhook(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("access_token") != "asaas-key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/customers"):
			_, _ = w.Write([]byte(`{"data":[{"id":"cus_123"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/payments":
			_, _ = w.Write([]byte(`{"id":"pay_456","invoiceUrl":"https://sandbox.asaas.com/i/456"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/payments/pay_456/pixQrCode":
			_, _ = w.Write([]byte(`{"encodedImage":"iVBORw0KGgo=","payload":"000201PIX","expirationDate":"2027-01-01 12:00:00"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	prov := NewAsaasProvider("asaas-key", srv.URL, "asaas-hook-tok")
	inv := &model.BillingInvoice{
		ID:            uuid.New(),
		InvoiceNumber: "KLD-202612-0002",
		BillingEmail:  "fin@acme.com.br",
		TotalCents:    7900,
		DueAt:         time.Now().UTC().Add(48 * time.Hour),
	}
	ch, err := prov.CreateCharge(context.Background(), ChargeRequest{Invoice: inv, Method: "pix"})
	if err != nil {
		t.Fatalf("Asaas CreateCharge: %v", err)
	}
	if ch.ProviderChargeID != "pay_456" || ch.PixCopyPaste != "000201PIX" || !strings.HasPrefix(ch.PixQRCode, "data:image/png;base64,") {
		t.Fatalf("unexpected Asaas charge: %+v", ch)
	}

	whBody := []byte(`{"id":"evt_1","event":"PAYMENT_CONFIRMED","payment":{"id":"pay_456","externalReference":"` + inv.ID.String() + `","billingType":"PIX","value":79.00,"paymentDate":"2026-12-31"}}`)
	req := httptest.NewRequest(http.MethodPost, "/wh", bytes.NewReader(whBody))
	req.Header.Set("asaas-access-token", "asaas-hook-tok")
	ev, err := prov.ParseWebhook(req, whBody)
	if err != nil {
		t.Fatalf("Asaas ParseWebhook: %v", err)
	}
	if ev.Status != "paid" || ev.Method != "pix" || ev.ProviderChargeID != "pay_456" {
		t.Fatalf("unexpected Asaas event: %+v", ev)
	}

	reqBad := httptest.NewRequest(http.MethodPost, "/wh", bytes.NewReader(whBody))
	reqBad.Header.Set("asaas-access-token", "wrong")
	if _, err := prov.ParseWebhook(reqBad, whBody); !errors.Is(err, ErrInvalidWebhookSignature) {
		t.Fatalf("expected ErrInvalidWebhookSignature, got %v", err)
	}
}

func TestStripeProvider_MockedAPIAndSignature(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sk_test_123" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/v1/checkout/sessions" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"cs_test_789","url":"https://checkout.stripe.com/c/pay/cs_test_789","expires_at":1893456000}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	prov := NewStripeProvider("sk_test_123", srv.URL, "whsec_test")
	inv := &model.BillingInvoice{
		ID:            uuid.New(),
		InvoiceNumber: "KLD-202612-0003",
		Currency:      "BRL",
		TotalCents:    29900,
		BillingEmail:  "billing@acme.com.br",
	}
	if _, err := prov.CreateCharge(context.Background(), ChargeRequest{Invoice: inv, Method: "pix"}); !errors.Is(err, ErrUnsupportedMethod) {
		t.Fatalf("expected ErrUnsupportedMethod for Stripe pix, got %v", err)
	}
	ch, err := prov.CreateCharge(context.Background(), ChargeRequest{Invoice: inv, Method: "card", SuccessURL: "http://localhost:9001/ok", CancelURL: "http://localhost:9001/cancel"})
	if err != nil {
		t.Fatalf("Stripe CreateCharge: %v", err)
	}
	if ch.ProviderChargeID != "cs_test_789" || !strings.Contains(ch.CheckoutURL, "checkout.stripe.com") {
		t.Fatalf("unexpected Stripe charge: %+v", ch)
	}

	whBody := []byte(`{"id":"evt_s1","type":"checkout.session.completed","data":{"object":{"id":"cs_test_789","payment_status":"paid","amount_total":29900,"currency":"brl","client_reference_id":"` + inv.ID.String() + `"}}}`)
	sign := func(ts time.Time, payload []byte) string {
		tsStr := fmt.Sprintf("%d", ts.Unix())
		mac := hmac.New(sha256.New, []byte("whsec_test"))
		mac.Write([]byte(tsStr + "."))
		mac.Write(payload)
		return fmt.Sprintf("t=%s,v1=%s", tsStr, hex.EncodeToString(mac.Sum(nil)))
	}

	now := time.Now().UTC()
	req := httptest.NewRequest(http.MethodPost, "/wh", bytes.NewReader(whBody))
	req.Header.Set("Stripe-Signature", sign(now, whBody))
	ev, err := prov.ParseWebhook(req, whBody)
	if err != nil {
		t.Fatalf("Stripe ParseWebhook valid: %v", err)
	}
	if ev.Status != "paid" || ev.ProviderChargeID != "cs_test_789" {
		t.Fatalf("unexpected Stripe event: %+v", ev)
	}

	// Expired timestamp (>300s replay attack) must fail.
	if VerifyStripeSignature(sign(now.Add(-10*time.Minute), whBody), whBody, "whsec_test", now) {
		t.Fatalf("expected expired Stripe timestamp to be rejected")
	}
	// Bad signature must fail.
	if VerifyStripeSignature(fmt.Sprintf("t=%d,v1=badbeef", now.Unix()), whBody, "whsec_test", now) {
		t.Fatalf("expected invalid Stripe signature to be rejected")
	}
	// checkout.session.completed with empty/unpaid payment_status must not yield "paid".
	for _, ps := range []string{"", "unpaid"} {
		unpaidBody := []byte(`{"id":"evt_u1","type":"checkout.session.completed","data":{"object":{"id":"cs_test_789","payment_status":"` + ps + `","amount_total":29900,"currency":"brl"}}}`)
		uReq := httptest.NewRequest(http.MethodPost, "/wh", bytes.NewReader(unpaidBody))
		uReq.Header.Set("Stripe-Signature", sign(now, unpaidBody))
		uEv, err := prov.ParseWebhook(uReq, unpaidBody)
		if err != nil {
			t.Fatalf("Stripe ParseWebhook unpaid (%q): %v", ps, err)
		}
		if uEv.Status == "paid" {
			t.Fatalf("expected payment_status=%q not to produce paid status, got %+v", ps, uEv)
		}
	}
}
