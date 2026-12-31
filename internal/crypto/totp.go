package crypto

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"
)

var totpBase32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateTOTPSecret creates a random 160-bit Base32-encoded TOTP secret compatible with authenticator apps.
func GenerateTOTPSecret() (string, error) {
	buf := make([]byte, 20)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", err
	}
	return totpBase32.EncodeToString(buf), nil
}

// ComputeTOTP computes the 6-digit RFC 6238 TOTP code for secret at timestamp t.
func ComputeTOTP(secret string, t time.Time) (string, error) {
	clean := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
	key, err := totpBase32.DecodeString(clean)
	if err != nil {
		return "", fmt.Errorf("decode totp secret: %w", err)
	}
	counter := uint64(t.UTC().Unix() / 30)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	code := (binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff) % 1000000
	return fmt.Sprintf("%06d", code), nil
}

// ValidateTOTPWithStep validates a 6-digit code with a ±1 step (30s) clock-skew window
// and returns the matched 30s time step for replay prevention.
func ValidateTOTPWithStep(secret, code string, now time.Time) (int64, bool) {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return 0, false
	}
	for _, delta := range []time.Duration{-30 * time.Second, 0, 30 * time.Second} {
		ts := now.Add(delta)
		expected, err := ComputeTOTP(secret, ts)
		if err == nil && hmac.Equal([]byte(expected), []byte(code)) {
			return ts.UTC().Unix() / 30, true
		}
	}
	return 0, false
}

// ValidateTOTP validates a 6-digit code with a ±1 step (30s) clock-skew window.
func ValidateTOTP(secret, code string, now time.Time) bool {
	_, ok := ValidateTOTPWithStep(secret, code, now)
	return ok
}

// BuildOTPAuthURI returns an otpauth:// URI suitable for authenticator apps and QR codes.
func BuildOTPAuthURI(issuer, account, secret string) string {
	label := url.PathEscape(issuer + ":" + account)
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	return "otpauth://totp/" + label + "?" + q.Encode()
}
