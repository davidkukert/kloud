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
	"os"
	"strings"
	"testing"
	"time"

	"github.com/davidkukert/kloud/internal/billing"
	"github.com/davidkukert/kloud/internal/config"
	"github.com/davidkukert/kloud/internal/crypto"
	"github.com/davidkukert/kloud/internal/db"
	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/repo"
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
	wantBRT := time.Date(2027, 1, 1, 15, 0, 0, 0, time.UTC)
	if ch.ExpiresAt == nil || !ch.ExpiresAt.Equal(wantBRT) {
		t.Fatalf("expected Asaas expiration 2027-01-01 12:00 BRT -> 15:00 UTC, got %v", ch.ExpiresAt)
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
	var gotPIDataInvoiceID string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sk_test_123" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/v1/checkout/sessions" {
			_ = r.ParseForm()
			gotPIDataInvoiceID = r.Form.Get("payment_intent_data[metadata][invoice_id]")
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
	if gotPIDataInvoiceID != inv.ID.String() {
		t.Fatalf("expected payment_intent_data[metadata][invoice_id]=%s, got %q", inv.ID, gotPIDataInvoiceID)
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

	// charge.refunded parses amount_refunded and metadata.invoice_id.
	refBody := []byte(`{"id":"evt_r1","type":"charge.refunded","data":{"object":{"id":"ch_999","amount_refunded":29900,"currency":"brl","metadata":{"invoice_id":"` + inv.ID.String() + `"}}}}`)
	rReq := httptest.NewRequest(http.MethodPost, "/wh", bytes.NewReader(refBody))
	rReq.Header.Set("Stripe-Signature", sign(now, refBody))
	rEv, err := prov.ParseWebhook(rReq, refBody)
	if err != nil {
		t.Fatalf("Stripe ParseWebhook charge.refunded: %v", err)
	}
	if rEv.Status != "refunded" || rEv.AmountCents != 29900 || rEv.InvoiceID != inv.ID.String() {
		t.Fatalf("unexpected Stripe refund event: %+v", rEv)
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
	// Partial refund must not reopen the entire invoice (status remains empty no-op).
	partialRefBody := []byte(`{"id":"evt_r2","type":"charge.refunded","data":{"object":{"id":"ch_999","amount":29900,"amount_refunded":5000,"refunded":false,"currency":"brl","metadata":{"invoice_id":"` + inv.ID.String() + `"}}}}`)
	prReq := httptest.NewRequest(http.MethodPost, "/wh", bytes.NewReader(partialRefBody))
	prReq.Header.Set("Stripe-Signature", sign(now, partialRefBody))
	prEv, err := prov.ParseWebhook(prReq, partialRefBody)
	if err != nil {
		t.Fatalf("Stripe ParseWebhook partial refund: %v", err)
	}
	if prEv.Status != "" {
		t.Fatalf("expected partial refund to return empty status (no-op), got %q", prEv.Status)
	}

	// Unrecognized Stripe event type must yield empty status (no-op), never "pending".
	unkBody := []byte(`{"id":"evt_unk1","type":"customer.updated","data":{"object":{"id":"cus_123"}}}`)
	unkReq := httptest.NewRequest(http.MethodPost, "/wh", bytes.NewReader(unkBody))
	unkReq.Header.Set("Stripe-Signature", sign(now, unkBody))
	unkEv, err := prov.ParseWebhook(unkReq, unkBody)
	if err != nil {
		t.Fatalf("Stripe ParseWebhook unknown event: %v", err)
	}
	if unkEv.Status != "" {
		t.Fatalf("expected unknown event to return empty status, got %q", unkEv.Status)
	}
}

func TestPaymentService_RetryHealAndRefundReopen(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	pool, err := db.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("connect db: %v", err)
	}
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatalf("migrate db: %v", err)
	}
	_, _ = pool.Exec(ctx, `TRUNCATE webhook_deliveries, bucket_migrations, payment_transactions, organization_invites, organization_members, organizations, auth_tokens, billing_credit_ledger, billing_invoices, billing_webhooks, usage_daily, billing_accounts, billing_plans, audit_logs, share_links, replication_rules, multipart_parts, multipart_uploads, objects, buckets, access_keys, sessions, users RESTART IDENTITY CASCADE`)

	cipher, err := crypto.NewCipher("test-payments-encryption-key-32!")
	if err != nil {
		t.Fatalf("cipher: %v", err)
	}
	cfg := &config.Config{
		BillingCurrency:      "BRL",
		BillingDueDays:       10,
		PaymentProvider:      "simulated",
		PaymentWebhookSecret: "pay-secret-r3",
		ConsolePublicURL:     "http://localhost:9001",
		PixMerchantKey:       "pix@kloud.local",
		PixMerchantName:      "KLOUD",
		PixMerchantCity:      "SAO PAULO",
	}
	userRepo := repo.NewUserRepo(pool)
	auditRepo := repo.NewAuditRepo(pool)
	billingRepo := repo.NewBillingRepo(pool)
	payRepo := repo.NewPaymentRepo(pool)
	billingSvc := billing.NewService(cfg, billingRepo, userRepo, auditRepo, cipher)
	defer billingSvc.Close()
	if err := billingSvc.Seed(ctx); err != nil {
		t.Fatalf("seed plans: %v", err)
	}
	paySvc := NewService(cfg, payRepo, billingSvc, auditRepo)
	simProv := paySvc.providers["simulated"].(*SimulatedProvider)

	u := &model.User{ID: uuid.New(), Username: "payr3", Email: "payr3@example.com", PasswordHash: "x", Role: model.RoleUser, IsActive: true}
	if err := userRepo.CreateUser(ctx, u); err != nil {
		t.Fatalf("create user: %v", err)
	}
	pro, err := billingRepo.GetPlanBySlug(ctx, "pro")
	if err != nil {
		t.Fatalf("get pro plan: %v", err)
	}
	if _, err := billingRepo.EnsureAccount(ctx, u.ID, false); err != nil {
		t.Fatalf("ensure account: %v", err)
	}
	if _, err := billingRepo.UpdateAccountAdmin(ctx, u.ID, pro.ID, model.BillingStatusActive, "", 80); err != nil {
		t.Fatalf("set pro plan: %v", err)
	}
	inv, err := billingSvc.GenerateInvoiceForUser(ctx, u.ID, time.Now().UTC().Format("2006-01"), &u.ID, u.Username)
	if err != nil {
		t.Fatalf("generate invoice: %v", err)
	}
	tx, err := paySvc.CreateInvoicePayment(ctx, inv.ID, u.ID, "pix")
	if err != nil {
		t.Fatalf("CreateInvoicePayment: %v", err)
	}

	// Simulate prior partial failure where payment_transactions.status='paid' while invoice is still 'open'.
	paidAt := time.Now().UTC()
	if _, err := payRepo.UpdateTransactionStatus(ctx, tx.ID, "paid", &paidAt, "ev-prior", nil); err != nil {
		t.Fatalf("force tx paid: %v", err)
	}
	sendWHRaw := func(chargeID string, invoiceID uuid.UUID, amountCents int64, currency, eventID, status string) (*model.PaymentTransaction, error) {
		raw, _ := json.Marshal(map[string]any{
			"event_id":           eventID,
			"provider_charge_id": chargeID,
			"invoice_id":         invoiceID.String(),
			"method":             "pix",
			"status":             status,
			"amount_cents":       amountCents,
			"currency":           currency,
		})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/payments/simulated", bytes.NewReader(raw))
		req.Header.Set(SimulatedSignatureHeader, simProv.SignPayload(raw))
		return paySvc.HandleWebhook(ctx, "simulated", req)
	}
	sendWH := func(eventID, status string) *model.PaymentTransaction {
		t.Helper()
		got, err := sendWHRaw(tx.ProviderChargeID, inv.ID, tx.AmountCents, tx.Currency, eventID, status)
		if err != nil {
			t.Fatalf("HandleWebhook(%s): %v", status, err)
		}
		return got
	}

	// Retry heals invoice to 'paid'.
	sendWH("ev-heal", "paid")
	reloadedInv, err := billingRepo.GetInvoice(ctx, inv.ID)
	if err != nil || reloadedInv.Status != model.InvoiceStatusPaid {
		t.Fatalf("expected retried paid webhook to heal invoice to paid, got status=%v err=%v", reloadedInv, err)
	}

	// Refund reopens the invoice (open or overdue) and marks tx refunded.
	gotTx := sendWH("ev-refund", "refunded")
	if gotTx.Status != "refunded" {
		t.Fatalf("expected tx status refunded, got %q", gotTx.Status)
	}
	reopened, err := billingRepo.GetInvoice(ctx, inv.ID)
	if err != nil || (reopened.Status != model.InvoiceStatusOpen && reopened.Status != model.InvoiceStatusOverdue) {
		t.Fatalf("expected refunded webhook to reopen invoice, got status=%v err=%v", reopened, err)
	}

	// Create a new charge on the reopened invoice, mark it failed, and verify "pending" cannot regress it.
	tx2, err := paySvc.CreateInvoicePayment(ctx, inv.ID, u.ID, "pix")
	if err != nil {
		t.Fatalf("CreateInvoicePayment 2: %v", err)
	}
	failedTx, err := sendWHRaw(tx2.ProviderChargeID, inv.ID, tx2.AmountCents, tx2.Currency, "ev-fail-1", "failed")
	if err != nil || failedTx.Status != "failed" {
		t.Fatalf("expected failed status, got %+v err=%v", failedTx, err)
	}
	afterPending, err := sendWHRaw(tx2.ProviderChargeID, inv.ID, tx2.AmountCents, tx2.Currency, "ev-pend-1", "pending")
	if err != nil || afterPending.Status != "failed" {
		t.Fatalf("expected failed tx not to regress to pending, got %+v err=%v", afterPending, err)
	}

	// Void the invoice and verify a late "paid" webhook returns ErrInvalidTransition instead of silently marking tx paid.
	if _, err := billingSvc.VoidInvoice(ctx, inv.ID, "cancelada", &u.ID, u.Username); err != nil {
		t.Fatalf("VoidInvoice: %v", err)
	}
	if _, err := sendWHRaw(tx2.ProviderChargeID, inv.ID, tx2.AmountCents, tx2.Currency, "ev-void-paid", "paid"); !errors.Is(err, repo.ErrInvalidTransition) {
		t.Fatalf("expected ErrInvalidTransition settling payment on void invoice, got: %v", err)
	}
}
