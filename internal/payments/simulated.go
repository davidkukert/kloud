package payments

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
)

const SimulatedSignatureHeader = "X-Kloud-Payment-Signature"

// SimulatedProvider offers a realistic local Sandbox for Pix (valid EMVCo BR Code CRC16) and Card flows.
type SimulatedProvider struct {
	webhookSecret    string
	consolePublicURL string
	merchantKey      string
	merchantName     string
	merchantCity     string
}

func NewSimulatedProvider(webhookSecret, consolePublicURL, merchantKey, merchantName, merchantCity string) *SimulatedProvider {
	if merchantKey == "" {
		merchantKey = "pix@kloud.local"
	}
	if merchantName == "" {
		merchantName = "KLOUD STORAGE"
	}
	if merchantCity == "" {
		merchantCity = "SAO PAULO"
	}
	return &SimulatedProvider{
		webhookSecret:    webhookSecret,
		consolePublicURL: strings.TrimRight(consolePublicURL, "/"),
		merchantKey:      merchantKey,
		merchantName:     merchantName,
		merchantCity:     merchantCity,
	}
}

func (p *SimulatedProvider) Name() string { return "simulated" }

func (p *SimulatedProvider) CreateCharge(_ context.Context, req ChargeRequest) (*ChargeResponse, error) {
	chargeID := "sim_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	exp := time.Now().UTC().Add(30 * time.Minute)
	resp := &ChargeResponse{
		ProviderChargeID: chargeID,
		Status:           "pending",
		ExpiresAt:        &exp,
	}
	switch req.Method {
	case "pix":
		txid := strings.ToUpper(strings.ReplaceAll(req.Invoice.InvoiceNumber, "-", ""))
		if len(txid) > 25 {
			txid = txid[:25]
		}
		brCode := BuildPixBRCode(p.merchantKey, p.merchantName, p.merchantCity, txid, req.Invoice.TotalCents)
		resp.PixCopyPaste = brCode
		resp.PixQRCode = BuildSandboxQRSVGDataURI(brCode)
	case "card":
		resp.CheckoutURL = fmt.Sprintf("%s/?view=billing&pay_ref=%s", p.consolePublicURL, chargeID)
	default:
		return nil, ErrUnsupportedMethod
	}
	raw, _ := json.Marshal(map[string]any{
		"sandbox":   true,
		"charge_id": chargeID,
		"method":    req.Method,
		"invoice":   req.Invoice.InvoiceNumber,
	})
	resp.RawResponse = json.RawMessage(raw)
	return resp, nil
}

func (p *SimulatedProvider) SignPayload(body []byte) string {
	mac := hmac.New(sha256.New, []byte(p.webhookSecret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func (p *SimulatedProvider) ParseWebhook(r *http.Request, body []byte) (*WebhookEvent, error) {
	if p.webhookSecret == "" {
		return nil, ErrInvalidWebhookSignature
	}
	sig := strings.TrimSpace(r.Header.Get(SimulatedSignatureHeader))
	expected := p.SignPayload(body)
	if !hmac.Equal([]byte(sig), []byte(expected)) {
		return nil, ErrInvalidWebhookSignature
	}
	var payload struct {
		EventID          string `json:"event_id"`
		ProviderChargeID string `json:"provider_charge_id"`
		InvoiceID        string `json:"invoice_id"`
		Method           string `json:"method"`
		Status           string `json:"status"`
		AmountCents      int64  `json:"amount_cents"`
		Currency         string `json:"currency"`
		PaidAt           string `json:"paid_at"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, fmt.Errorf("webhook JSON inválido: %w", err)
	}
	paidAt := time.Now().UTC()
	if payload.PaidAt != "" {
		if parsed, err := time.Parse(time.RFC3339, payload.PaidAt); err == nil {
			paidAt = parsed
		}
	}
	return &WebhookEvent{
		EventID:          payload.EventID,
		ProviderChargeID: payload.ProviderChargeID,
		InvoiceID:        payload.InvoiceID,
		Method:           payload.Method,
		Status:           strings.ToLower(payload.Status),
		AmountCents:      payload.AmountCents,
		Currency:         strings.ToUpper(payload.Currency),
		PaidAt:           paidAt,
		Raw:              json.RawMessage(body),
	}, nil
}

func emvField(id, val string) string {
	return fmt.Sprintf("%s%02d%s", id, len(val), val)
}

func asciiClean(s string, maxLen int) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(strings.TrimSpace(s)) {
		if r <= 127 && (unicode.IsLetter(r) || unicode.IsDigit(r) || r == ' ') {
			b.WriteRune(r)
		}
	}
	out := strings.TrimSpace(b.String())
	if out == "" {
		out = "KLOUD"
	}
	if len(out) > maxLen {
		out = out[:maxLen]
	}
	return out
}

// PixCRC16 computes CRC16-CCITT (polynomial 0x1021, init 0xFFFF) as required by EMVCo BR Code.
func PixCRC16(payload string) string {
	crc := uint16(0xFFFF)
	for i := 0; i < len(payload); i++ {
		crc ^= uint16(payload[i]) << 8
		for j := 0; j < 8; j++ {
			if (crc & 0x8000) != 0 {
				crc = (crc << 1) ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}
	return fmt.Sprintf("%04X", crc)
}

// BuildPixBRCode constructs a syntactically valid EMVCo static/dynamic Pix Copia-e-Cola string with CRC16.
func BuildPixBRCode(key, merchantName, merchantCity, txid string, amountCents int64) string {
	gui := emvField("00", "br.gov.bcb.pix")
	keyField := emvField("01", strings.TrimSpace(key))
	mai := emvField("26", gui+keyField)

	name := asciiClean(merchantName, 25)
	city := asciiClean(merchantCity, 15)
	if txid == "" {
		txid = "***"
	}

	var b strings.Builder
	b.WriteString(emvField("00", "01"))
	b.WriteString(mai)
	b.WriteString(emvField("52", "0000"))
	b.WriteString(emvField("53", "986"))
	if amountCents > 0 {
		amt := fmt.Sprintf("%d.%02d", amountCents/100, amountCents%100)
		b.WriteString(emvField("54", amt))
	}
	b.WriteString(emvField("58", "BR"))
	b.WriteString(emvField("59", name))
	b.WriteString(emvField("60", city))
	b.WriteString(emvField("62", emvField("05", txid)))
	b.WriteString("6304")
	b.WriteString(PixCRC16(b.String()))
	return b.String()
}

// BuildSandboxQRSVGDataURI renders a clean deterministic QR-style SVG badge encoded as a base64 data URI.
func BuildSandboxQRSVGDataURI(payload string) string {
	sum := sha256.Sum256([]byte(payload))
	const cells = 21
	const size = 210
	cell := size / cells

	var svg bytes.Buffer
	fmt.Fprintf(&svg, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d">`, size, size, size, size)
	fmt.Fprintf(&svg, `<rect width="%d" height="%d" rx="8" fill="#ffffff"/>`, size, size)

	drawFinder := func(ox, oy int) {
		fmt.Fprintf(&svg, `<rect x="%d" y="%d" width="%d" height="%d" fill="#111111"/>`, ox*cell, oy*cell, 7*cell, 7*cell)
		fmt.Fprintf(&svg, `<rect x="%d" y="%d" width="%d" height="%d" fill="#ffffff"/>`, (ox+1)*cell, (oy+1)*cell, 5*cell, 5*cell)
		fmt.Fprintf(&svg, `<rect x="%d" y="%d" width="%d" height="%d" fill="#111111"/>`, (ox+2)*cell, (oy+2)*cell, 3*cell, 3*cell)
	}
	drawFinder(0, 0)
	drawFinder(14, 0)
	drawFinder(0, 14)

	inFinder := func(x, y int) bool {
		return (x < 8 && y < 8) || (x > 12 && y < 8) || (x < 8 && y > 12)
	}
	bit := 0
	for y := 0; y < cells; y++ {
		for x := 0; x < cells; x++ {
			if inFinder(x, y) {
				continue
			}
			bIdx := (bit / 8) % len(sum)
			if ((sum[bIdx] >> uint(bit%8)) & 1) == 1 {
				fmt.Fprintf(&svg, `<rect x="%d" y="%d" width="%d" height="%d" fill="#111111"/>`, x*cell, y*cell, cell, cell)
			}
			bit++
		}
	}
	svg.WriteString(`</svg>`)
	return "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString(svg.Bytes())
}
