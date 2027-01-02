package events

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/davidkukert/kloud/internal/crypto"
	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/netutil"
	"github.com/google/uuid"
)

const (
	maxResponseBodyBytes = 4096
	maxErrorMessageBytes = 1024
)

// DeliveryRecorder persists webhook delivery outcomes.
type DeliveryRecorder interface {
	InsertDelivery(ctx context.Context, d *model.WebhookDelivery) error
}

// Notification describes an S3-style object event payload dispatched to matching webhooks.
type Notification struct {
	EventName string            `json:"event_name"`
	EventTime string            `json:"event_time"`
	Bucket    string            `json:"bucket"`
	Key       string            `json:"key"`
	VersionID string            `json:"version_id,omitempty"`
	Size      int64             `json:"size,omitempty"`
	ETag      string            `json:"etag,omitempty"`
	Metadata  map[string]string `json:"metadata,omitempty"`
}

type job struct {
	bucketID   uuid.UUID
	bucketName string
	eventName  string
	rule       model.WebhookRule
	payload    []byte
}

// Dispatcher delivers HMAC-signed webhook notifications asynchronously with bounded retries.
type Dispatcher struct {
	mu           sync.RWMutex
	client       *http.Client
	cipher       *crypto.Cipher
	recorder     DeliveryRecorder
	allowPrivate bool
	ch           chan job
	wg           sync.WaitGroup
}

func NewDispatcher(bufferSize int, workers int) *Dispatcher {
	if bufferSize <= 0 {
		bufferSize = 256
	}
	if workers <= 0 {
		workers = 2
	}
	d := &Dispatcher{
		client: netutil.SafeHTTPClient(8*time.Second, false, false),
		ch:     make(chan job, bufferSize),
	}
	for i := 0; i < workers; i++ {
		d.wg.Add(1)
		go d.loop()
	}
	return d
}

// SetCipher configures the cipher used to decrypt WebhookRule.SecretEnc values.
func (d *Dispatcher) SetCipher(c *crypto.Cipher) {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.cipher = c
	d.mu.Unlock()
}

// SetDeliveryRecorder configures optional persistence of webhook delivery history.
func (d *Dispatcher) SetDeliveryRecorder(r DeliveryRecorder) {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.recorder = r
	d.mu.Unlock()
}

// SetAllowPrivateTargets toggles whether private/loopback webhook destinations are permitted (for tests/internal networks).
func (d *Dispatcher) SetAllowPrivateTargets(allow bool) {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.allowPrivate = allow
	d.client = netutil.SafeHTTPClient(8*time.Second, allow, false)
	d.mu.Unlock()
}

func (d *Dispatcher) Close() {
	close(d.ch)
	d.wg.Wait()
}

// Emit evaluates bucket webhook rules and enqueues matching notifications without blocking callers.
func (d *Dispatcher) Emit(bucket *model.Bucket, n Notification) {
	if d == nil || bucket == nil || len(bucket.WebhooksJSON) == 0 {
		return
	}
	var rules []model.WebhookRule
	if err := json.Unmarshal(bucket.WebhooksJSON, &rules); err != nil {
		return
	}
	if n.EventTime == "" {
		n.EventTime = time.Now().UTC().Format(time.RFC3339Nano)
	}
	payload, err := json.Marshal(n)
	if err != nil {
		return
	}
	for _, rule := range rules {
		if !rule.Enabled || rule.URL == "" {
			continue
		}
		if rule.Prefix != "" && !strings.HasPrefix(n.Key, rule.Prefix) {
			continue
		}
		if rule.Suffix != "" && !strings.HasSuffix(n.Key, rule.Suffix) {
			continue
		}
		if !matchAnyEvent(rule.Events, n.EventName) {
			continue
		}
		select {
		case d.ch <- job{
			bucketID:   bucket.ID,
			bucketName: bucket.Name,
			eventName:  n.EventName,
			rule:       rule,
			payload:    payload,
		}:
		default:
			slog.Warn("fila de webhooks cheia; descartando evento", "bucket", bucket.Name, "url", rule.URL)
		}
	}
}

// DeliverOnce performs a single synchronous delivery attempt (used for manual retries) and persists the outcome.
func (d *Dispatcher) DeliverOnce(
	ctx context.Context,
	bucketID uuid.UUID,
	bucketName string,
	rule model.WebhookRule,
	eventName string,
	payload []byte,
	retriedFromID *uuid.UUID,
) *model.WebhookDelivery {
	return d.executeDelivery(ctx, bucketID, bucketName, rule, eventName, payload, []time.Duration{0}, retriedFromID)
}

func (d *Dispatcher) loop() {
	defer d.wg.Done()
	for j := range d.ch {
		d.deliver(j)
	}
}

func (d *Dispatcher) deliver(j job) {
	backoffs := []time.Duration{0, 200 * time.Millisecond, 800 * time.Millisecond}
	d.executeDelivery(context.Background(), j.bucketID, j.bucketName, j.rule, j.eventName, j.payload, backoffs, nil)
}

func (d *Dispatcher) executeDelivery(
	ctx context.Context,
	bucketID uuid.UUID,
	bucketName string,
	rule model.WebhookRule,
	eventName string,
	payload []byte,
	backoffs []time.Duration,
	retriedFromID *uuid.UUID,
) *model.WebhookDelivery {
	d.mu.RLock()
	client := d.client
	cipher := d.cipher
	recorder := d.recorder
	allowPrivate := d.allowPrivate
	d.mu.RUnlock()

	start := time.Now()
	var bidPtr *uuid.UUID
	if bucketID != uuid.Nil {
		idCopy := bucketID
		bidPtr = &idCopy
	}
	delivery := &model.WebhookDelivery{
		ID:            uuid.New(),
		Kind:          model.WebhookKindBucket,
		BucketID:      bidPtr,
		BucketName:    bucketName,
		WebhookID:     rule.ID,
		EventName:     eventName,
		TargetURL:     rule.URL,
		PayloadJSON:   append(json.RawMessage(nil), payload...),
		Status:        model.WebhookDeliveryFailed,
		Attempts:      0,
		RetriedFromID: retriedFromID,
		CreatedAt:     start.UTC(),
	}

	persist := func() *model.WebhookDelivery {
		delivery.DurationMS = time.Since(start).Milliseconds()
		if recorder != nil {
			recCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := recorder.InsertDelivery(recCtx, delivery); err != nil {
				slog.Warn("falha ao registrar entrega de webhook", "bucket", bucketName, "url", rule.URL, "err", err)
			}
		}
		return delivery
	}

	if err := netutil.ValidateExternalURL(rule.URL, allowPrivate); err != nil {
		slog.Warn("webhook bloqueado por política SSRF", "url", rule.URL, "err", err)
		delivery.ErrorMessage = sanitizeText("bloqueado por política SSRF: "+err.Error(), maxErrorMessageBytes)
		return persist()
	}

	secret := rule.Secret
	if rule.SecretEnc != "" {
		if cipher == nil {
			slog.Warn("cipher indisponível para descriptografar segredo do webhook", "rule_id", rule.ID)
			delivery.ErrorMessage = "cipher indisponível para descriptografar segredo do webhook"
			return persist()
		}
		dec, err := cipher.Decrypt(rule.SecretEnc)
		if err != nil {
			slog.Warn("falha ao descriptografar segredo do webhook", "rule_id", rule.ID, "err", err)
			delivery.ErrorMessage = "falha ao descriptografar segredo do webhook"
			return persist()
		}
		secret = dec
	}

	sig := ""
	if secret != "" {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(payload)
		sig = "sha256=" + hex.EncodeToString(mac.Sum(nil))
	}

	if ctx == nil {
		ctx = context.Background()
	}
	if len(backoffs) == 0 {
		backoffs = []time.Duration{0}
	}

	for attempt, wait := range backoffs {
		if wait > 0 {
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				delivery.ErrorMessage = sanitizeText(ctx.Err().Error(), maxErrorMessageBytes)
				return persist()
			case <-timer.C:
			}
		}
		delivery.Attempts++

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, rule.URL, bytes.NewReader(payload))
		if err != nil {
			delivery.HTTPStatus = 0
			delivery.ResponseBody = ""
			delivery.ErrorMessage = sanitizeText(err.Error(), maxErrorMessageBytes)
			return persist()
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "kloud-webhooks/1.0")
		if eventName != "" {
			req.Header.Set("X-Kloud-Event", eventName)
		}
		if sig != "" {
			req.Header.Set("X-Kloud-Signature-256", sig)
		}

		resp, err := client.Do(req)
		if err == nil {
			respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
			_ = resp.Body.Close()
			delivery.HTTPStatus = resp.StatusCode
			delivery.ResponseBody = sanitizeText(string(respBytes), maxResponseBodyBytes)
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				delivery.Status = model.WebhookDeliverySuccess
				delivery.ErrorMessage = ""
				return persist()
			}
			delivery.ErrorMessage = fmt.Sprintf("HTTP %d", resp.StatusCode)
		} else {
			delivery.HTTPStatus = 0
			delivery.ResponseBody = ""
			delivery.ErrorMessage = sanitizeText(err.Error(), maxErrorMessageBytes)
		}

		if attempt == len(backoffs)-1 {
			slog.Warn("falha ao entregar webhook após tentativas", "url", rule.URL, "status", delivery.HTTPStatus, "err", delivery.ErrorMessage)
		}
	}
	return persist()
}

func sanitizeText(s string, maxBytes int) string {
	s = strings.ReplaceAll(s, "\x00", "")
	s = strings.ToValidUTF8(s, "")
	if len(s) <= maxBytes {
		return s
	}
	b := []byte(s[:maxBytes])
	for len(b) > 0 && !utf8.Valid(b) {
		b = b[:len(b)-1]
	}
	return string(b)
}

func matchAnyEvent(patterns []string, event string) bool {
	if len(patterns) == 0 {
		return true
	}
	ev := strings.ToLower(event)
	for _, p := range patterns {
		pat := strings.ToLower(strings.TrimSpace(p))
		if pat == "*" || pat == ev {
			return true
		}
		if strings.HasSuffix(pat, "*") && strings.HasPrefix(ev, strings.TrimSuffix(pat, "*")) {
			return true
		}
	}
	return false
}
