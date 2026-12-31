package mailer

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLogSenderAndTemplates(t *testing.T) {
	ls := NewLogSender(5)
	svc := NewWithSender("log", "Kloud <noreply@kloud.test>", ls)

	if err := svc.SendVerifyEmail(context.Background(), "ana@example.com\r\nBcc: evil@x.com", "ana", "https://kloud.test/?verify_token=abc"); err != nil {
		t.Fatalf("SendVerifyEmail: %v", err)
	}
	if err := svc.SendPasswordResetEmail(context.Background(), "ana@example.com", "ana", "https://kloud.test/?reset_token=xyz", 60); err != nil {
		t.Fatalf("SendPasswordResetEmail: %v", err)
	}
	if err := svc.SendOrgInviteEmail(context.Background(), "bob@example.com", "Acme", "ana", "developer", "https://kloud.test/?invite_token=123"); err != nil {
		t.Fatalf("SendOrgInviteEmail: %v", err)
	}
	if err := svc.SendInvoicePaid(context.Background(), "fin@example.com", "Acme", "KLD-202612-0001", "R$ 49,90", "pix"); err != nil {
		t.Fatalf("SendInvoicePaid: %v", err)
	}
	if err := svc.SendBillingAlert(context.Background(), "fin@example.com", "Acme", "suspended", "Fatura vencida"); err != nil {
		t.Fatalf("SendBillingAlert: %v", err)
	}

	recent := svc.Recent()
	if len(recent) != 5 {
		t.Fatalf("expected 5 recent emails, got %d", len(recent))
	}
	if strings.Contains(recent[0].To, "\n") || strings.Contains(recent[0].To, "\r") {
		t.Fatalf("header injection not stripped: %q", recent[0].To)
	}
	if !strings.Contains(recent[0].HTML, "verify_token=abc") {
		t.Fatalf("expected verify URL in HTML body")
	}
	if !strings.Contains(recent[4].Subject, "suspensa") {
		t.Fatalf("unexpected suspended subject: %q", recent[4].Subject)
	}
}

func TestResendSender(t *testing.T) {
	var gotAuth string
	var gotBody map[string]any
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/emails" || r.Method != http.MethodPost {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		gotAuth = r.Header.Get("Authorization")
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"msg_123"}`))
	}))
	defer ts.Close()

	rs := NewResendSender("Kloud <no-reply@kloud.test>", "re_secret", ts.URL)
	err := rs.Send(context.Background(), Message{
		To:      "cliente@example.com",
		Subject: "Olá",
		Text:    "Corpo texto",
		HTML:    "<p>Corpo HTML</p>",
	})
	if err != nil {
		t.Fatalf("Resend Send failed: %v", err)
	}
	if gotAuth != "Bearer re_secret" {
		t.Fatalf("unexpected Authorization header: %q", gotAuth)
	}
	if gotBody["subject"] != "Olá" {
		t.Fatalf("unexpected subject payload: %#v", gotBody)
	}
}

func TestBuildMIMEMessage(t *testing.T) {
	raw := string(buildMIMEMessage("Kloud <a@b.com>", "c@d.com", "Teste ação", "linha 1\nlinha 2", "<p>oi</p>"))
	if !strings.Contains(raw, "multipart/alternative") {
		t.Fatalf("missing multipart/alternative header")
	}
	if !strings.Contains(raw, "linha 1\r\nlinha 2") {
		t.Fatalf("expected CRLF normalized text body")
	}
	if !strings.Contains(raw, "<p>oi</p>") {
		t.Fatalf("missing html body")
	}
}
