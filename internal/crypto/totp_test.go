package crypto

import (
	"strings"
	"testing"
	"time"
)

func TestTOTPRoundTripAndWindow(t *testing.T) {
	secret, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret: %v", err)
	}
	now := time.Date(2026, 12, 31, 12, 0, 15, 0, time.UTC)
	code, err := ComputeTOTP(secret, now)
	if err != nil || len(code) != 6 {
		t.Fatalf("ComputeTOTP: code=%q err=%v", code, err)
	}
	if !ValidateTOTP(secret, code, now) {
		t.Fatal("expected exact code valid")
	}
	if !ValidateTOTP(secret, code, now.Add(25*time.Second)) {
		t.Fatal("expected ±1 window step valid")
	}
	if ValidateTOTP(secret, code, now.Add(90*time.Second)) {
		t.Fatal("expected code expired outside ±1 window")
	}
	if ValidateTOTP(secret, "000000", now) && code != "000000" {
		t.Fatal("expected wrong code rejected")
	}
	uri := BuildOTPAuthURI("Kloud", "admin@kloud.local", secret)
	if !strings.HasPrefix(uri, "otpauth://totp/") || !strings.Contains(uri, "secret="+secret) {
		t.Fatalf("unexpected otpauth uri: %q", uri)
	}
}
