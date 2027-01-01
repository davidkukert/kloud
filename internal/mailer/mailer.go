package mailer

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"strings"
	"sync"
	"time"

	"github.com/davidkukert/kloud/internal/config"
)

// Message defines a transactional email payload.
type Message struct {
	To      string
	Subject string
	Text    string
	HTML    string
}

// SentRecord records a recently delivered message in log/dev mode.
type SentRecord struct {
	To      string    `json:"to"`
	Subject string    `json:"subject"`
	Text    string    `json:"text"`
	HTML    string    `json:"html"`
	SentAt  time.Time `json:"sent_at"`
}

// Sender transmits a formatted email message.
type Sender interface {
	Send(ctx context.Context, msg Message) error
}

// Service wraps the configured email backend and exposes templated pt-BR transactional emails.
type Service struct {
	driver string
	from   string
	sender Sender
	logRef *LogSender
}

func NewFromConfig(cfg *config.Config) *Service {
	from := strings.TrimSpace(cfg.MailFrom)
	if from == "" {
		from = "Kloud <no-reply@kloud.local>"
	}
	driver := strings.ToLower(strings.TrimSpace(cfg.MailDriver))
	switch driver {
	case "resend":
		return &Service{
			driver: "resend",
			from:   from,
			sender: NewResendSender(from, cfg.ResendAPIKey, cfg.ResendBaseURL),
		}
	case "smtp":
		return &Service{
			driver: "smtp",
			from:   from,
			sender: NewSMTPSender(from, cfg.SMTPHost, cfg.SMTPPort, cfg.SMTPUser, cfg.SMTPPass, cfg.SMTPTLS),
		}
	default:
		ls := NewLogSender(50)
		return &Service{
			driver: "log",
			from:   from,
			sender: ls,
			logRef: ls,
		}
	}
}

func NewWithSender(driver, from string, sender Sender) *Service {
	if from == "" {
		from = "Kloud <no-reply@kloud.local>"
	}
	ls, _ := sender.(*LogSender)
	return &Service{
		driver: driver,
		from:   from,
		sender: sender,
		logRef: ls,
	}
}

func (s *Service) Driver() string {
	if s == nil {
		return "log"
	}
	return s.driver
}

func (s *Service) From() string {
	if s == nil {
		return ""
	}
	return s.from
}

func (s *Service) Send(ctx context.Context, msg Message) error {
	if s == nil || s.sender == nil {
		return nil
	}
	msg.To = sanitizeHeader(msg.To)
	msg.Subject = sanitizeHeader(msg.Subject)
	if msg.To == "" {
		return fmt.Errorf("destinatário de e-mail vazio")
	}
	return s.sender.Send(ctx, msg)
}

// Recent returns captured emails when using the log driver (useful in dev and tests).
func (s *Service) Recent() []SentRecord {
	if s == nil || s.logRef == nil {
		return nil
	}
	return s.logRef.Recent()
}

// LogSender logs outgoing messages via slog and keeps a bounded ring buffer.
type LogSender struct {
	mu      sync.Mutex
	limit   int
	records []SentRecord
}

func NewLogSender(limit int) *LogSender {
	if limit <= 0 {
		limit = 50
	}
	return &LogSender{limit: limit}
}

func (l *LogSender) Send(_ context.Context, msg Message) error {
	rec := SentRecord{
		To:      msg.To,
		Subject: msg.Subject,
		Text:    msg.Text,
		HTML:    msg.HTML,
		SentAt:  time.Now().UTC(),
	}
	l.mu.Lock()
	l.records = append(l.records, rec)
	if len(l.records) > l.limit {
		l.records = l.records[len(l.records)-l.limit:]
	}
	l.mu.Unlock()
	slog.Info("email transacional (modo log)", "to", msg.To, "subject", msg.Subject)
	return nil
}

func (l *LogSender) Recent() []SentRecord {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]SentRecord, len(l.records))
	copy(out, l.records)
	return out
}

// SMTPSender delivers multipart MIME messages using net/smtp with starttls, tls, or plain TCP.
type SMTPSender struct {
	from    string
	host    string
	port    int
	user    string
	pass    string
	tlsMode string
}

func NewSMTPSender(from, host string, port int, user, pass, tlsMode string) *SMTPSender {
	if port <= 0 {
		port = 587
	}
	if tlsMode == "" {
		tlsMode = "starttls"
	}
	return &SMTPSender{
		from:    from,
		host:    host,
		port:    port,
		user:    user,
		pass:    pass,
		tlsMode: strings.ToLower(tlsMode),
	}
}

func (s *SMTPSender) Send(ctx context.Context, msg Message) error {
	if s.host == "" {
		return fmt.Errorf("KLOUD_SMTP_HOST não configurado")
	}
	fromAddr := extractEmailAddr(s.from)
	toAddr := extractEmailAddr(msg.To)
	if fromAddr == "" || toAddr == "" {
		return fmt.Errorf("endereço de e-mail inválido")
	}
	addr := net.JoinHostPort(s.host, fmt.Sprintf("%d", s.port))
	raw := buildMIMEMessage(s.from, msg.To, msg.Subject, msg.Text, msg.HTML)

	dialer := &net.Dialer{Timeout: 10 * time.Second}
	var conn net.Conn
	var err error
	if s.tlsMode == "tls" {
		td := &tls.Dialer{
			NetDialer: dialer,
			Config:    &tls.Config{ServerName: s.host, MinVersion: tls.VersionTLS12},
		}
		conn, err = td.DialContext(ctx, "tcp", addr)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("conectar SMTP %s: %w", addr, err)
	}
	deadline := time.Now().Add(30 * time.Second)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)

	client, err := smtp.NewClient(conn, s.host)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("inicializar cliente SMTP: %w", err)
	}
	defer func() { _ = client.Close() }()

	if s.tlsMode == "starttls" {
		ok, _ := client.Extension("STARTTLS")
		if !ok {
			return fmt.Errorf("servidor SMTP não suporta STARTTLS obrigatório")
		}
		if err := client.StartTLS(&tls.Config{ServerName: s.host, MinVersion: tls.VersionTLS12}); err != nil {
			return fmt.Errorf("negociar STARTTLS: %w", err)
		}
	}

	if s.user != "" {
		auth := smtp.PlainAuth("", s.user, s.pass, s.host)
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("autenticar SMTP: %w", err)
		}
	}

	if err := client.Mail(fromAddr); err != nil {
		return fmt.Errorf("SMTP MAIL FROM: %w", err)
	}
	if err := client.Rcpt(toAddr); err != nil {
		return fmt.Errorf("SMTP RCPT TO: %w", err)
	}
	w, err := client.Data()
	if err != nil {
		return fmt.Errorf("SMTP DATA: %w", err)
	}
	if _, err := w.Write(raw); err != nil {
		_ = w.Close()
		return fmt.Errorf("escrever corpo SMTP: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("finalizar corpo SMTP: %w", err)
	}
	return client.Quit()
}

// ResendSender delivers transactional emails through Resend's REST API.
type ResendSender struct {
	from    string
	apiKey  string
	baseURL string
	client  *http.Client
}

func NewResendSender(from, apiKey, baseURL string) *ResendSender {
	if baseURL == "" {
		baseURL = "https://api.resend.com"
	}
	return &ResendSender{
		from:    from,
		apiKey:  apiKey,
		baseURL: strings.TrimRight(baseURL, "/"),
		client:  &http.Client{Timeout: 10 * time.Second},
	}
}

func (r *ResendSender) Send(ctx context.Context, msg Message) error {
	if r.apiKey == "" {
		return fmt.Errorf("KLOUD_RESEND_API_KEY não configurada")
	}
	payload := map[string]any{
		"from":    r.from,
		"to":      []string{msg.To},
		"subject": msg.Subject,
		"text":    msg.Text,
		"html":    msg.HTML,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.baseURL+"/emails", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+r.apiKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err := r.client.Do(req)
	if err != nil {
		return fmt.Errorf("enviar via Resend: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("Resend HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	return nil
}

func sanitizeHeader(v string) string {
	v = strings.ReplaceAll(v, "\r", "")
	v = strings.ReplaceAll(v, "\n", "")
	return strings.TrimSpace(v)
}

func extractEmailAddr(raw string) string {
	raw = sanitizeHeader(raw)
	if a, err := mail.ParseAddress(raw); err == nil {
		return a.Address
	}
	return raw
}

func buildMIMEMessage(from, to, subject, textBody, htmlBody string) []byte {
	var b bytes.Buffer
	bRand := make([]byte, 12)
	_, _ = rand.Read(bRand)
	boundary := "kloud-" + hex.EncodeToString(bRand)

	fmt.Fprintf(&b, "From: %s\r\n", sanitizeHeader(from))
	fmt.Fprintf(&b, "To: %s\r\n", sanitizeHeader(to))
	fmt.Fprintf(&b, "Subject: %s\r\n", mime.QEncoding.Encode("UTF-8", sanitizeHeader(subject)))
	fmt.Fprintf(&b, "Date: %s\r\n", time.Now().UTC().Format(time.RFC1123Z))
	fmt.Fprintf(&b, "MIME-Version: 1.0\r\n")
	fmt.Fprintf(&b, "Content-Type: multipart/alternative; boundary=%q\r\n", boundary)
	fmt.Fprintf(&b, "\r\n")

	fmt.Fprintf(&b, "--%s\r\n", boundary)
	fmt.Fprintf(&b, "Content-Type: text/plain; charset=UTF-8\r\n")
	fmt.Fprintf(&b, "Content-Transfer-Encoding: 8bit\r\n\r\n")
	b.WriteString(normalizeCRLF(textBody))
	b.WriteString("\r\n\r\n")

	fmt.Fprintf(&b, "--%s\r\n", boundary)
	fmt.Fprintf(&b, "Content-Type: text/html; charset=UTF-8\r\n")
	fmt.Fprintf(&b, "Content-Transfer-Encoding: 8bit\r\n\r\n")
	b.WriteString(normalizeCRLF(htmlBody))
	b.WriteString("\r\n\r\n")

	fmt.Fprintf(&b, "--%s--\r\n", boundary)
	return b.Bytes()
}

func normalizeCRLF(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return strings.ReplaceAll(s, "\n", "\r\n")
}
