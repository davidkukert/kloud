package events

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/davidkukert/kloud/internal/model"
)

// Notification describes an S3-style object event payload dispatched to matching webhooks.
type Notification struct {
	EventName  string            `json:"event_name"`
	EventTime  string            `json:"event_time"`
	Bucket     string            `json:"bucket"`
	Key        string            `json:"key"`
	VersionID  string            `json:"version_id,omitempty"`
	Size       int64             `json:"size,omitempty"`
	ETag       string            `json:"etag,omitempty"`
	Metadata   map[string]string `json:"metadata,omitempty"`
}

type job struct {
	rule    model.WebhookRule
	payload []byte
}

// Dispatcher delivers HMAC-signed webhook notifications asynchronously with bounded retries.
type Dispatcher struct {
	client *http.Client
	ch     chan job
	wg     sync.WaitGroup
}

func NewDispatcher(bufferSize int, workers int) *Dispatcher {
	if bufferSize <= 0 {
		bufferSize = 256
	}
	if workers <= 0 {
		workers = 2
	}
	d := &Dispatcher{
		client: &http.Client{Timeout: 8 * time.Second},
		ch:     make(chan job, bufferSize),
	}
	for i := 0; i < workers; i++ {
		d.wg.Add(1)
		go d.loop()
	}
	return d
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
		case d.ch <- job{rule: rule, payload: payload}:
		default:
			slog.Warn("fila de webhooks cheia; descartando evento", "bucket", bucket.Name, "url", rule.URL)
		}
	}
}

func (d *Dispatcher) loop() {
	defer d.wg.Done()
	for j := range d.ch {
		d.deliver(j)
	}
}

func (d *Dispatcher) deliver(j job) {
	backoffs := []time.Duration{0, 200 * time.Millisecond, 800 * time.Millisecond}
	sig := ""
	if j.rule.Secret != "" {
		mac := hmac.New(sha256.New, []byte(j.rule.Secret))
		mac.Write(j.payload)
		sig = "sha256=" + hex.EncodeToString(mac.Sum(nil))
	}
	for attempt, wait := range backoffs {
		if wait > 0 {
			time.Sleep(wait)
		}
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, j.rule.URL, bytes.NewReader(j.payload))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "kloud-webhooks/1.0")
		if sig != "" {
			req.Header.Set("X-Kloud-Signature-256", sig)
		}
		resp, err := d.client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				return
			}
		}
		if attempt == len(backoffs)-1 {
			slog.Warn("falha ao entregar webhook após tentativas", "url", j.rule.URL, "err", err)
		}
	}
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
