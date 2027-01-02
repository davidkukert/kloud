package events

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/davidkukert/kloud/internal/crypto"
	"github.com/davidkukert/kloud/internal/model"
	"github.com/google/uuid"
)

type memDeliveryRecorder struct {
	mu    sync.Mutex
	items []*model.WebhookDelivery
}

func (m *memDeliveryRecorder) InsertDelivery(_ context.Context, d *model.WebhookDelivery) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *d
	m.items = append(m.items, &cp)
	return nil
}

func (m *memDeliveryRecorder) list() []*model.WebhookDelivery {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*model.WebhookDelivery, len(m.items))
	copy(out, m.items)
	return out
}

func TestDispatcherHMACAndFiltering(t *testing.T) {
	received := make(chan struct {
		sig  string
		body []byte
	}, 2)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		received <- struct {
			sig  string
			body []byte
		}{sig: r.Header.Get("X-Kloud-Signature-256"), body: b}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	d := NewDispatcher(16, 1)
	d.SetAllowPrivateTargets(true)
	rulesRaw, _ := json.Marshal([]model.WebhookRule{{
		ID:      "r1",
		URL:     srv.URL,
		Secret:  "topsecret",
		Events:  []string{"s3:ObjectCreated:*"},
		Prefix:  "images/",
		Suffix:  ".png",
		Enabled: true,
	}})
	bucket := &model.Bucket{Name: "media", WebhooksJSON: rulesRaw}

	// Non-matching prefix should be ignored.
	d.Emit(bucket, Notification{EventName: "s3:ObjectCreated:Put", Bucket: "media", Key: "docs/a.png"})
	// Matching event.
	d.Emit(bucket, Notification{EventName: "s3:ObjectCreated:Put", Bucket: "media", Key: "images/cat.png", Size: 42})
	d.Close()

	select {
	case got := <-received:
		mac := hmac.New(sha256.New, []byte("topsecret"))
		mac.Write(got.body)
		wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		if got.sig != wantSig {
			t.Fatalf("HMAC mismatch: got %q want %q", got.sig, wantSig)
		}
		var n Notification
		if err := json.Unmarshal(got.body, &n); err != nil || n.Key != "images/cat.png" {
			t.Fatalf("unexpected notification payload: %s err=%v", got.body, err)
		}
	default:
		t.Fatal("expected webhook delivery")
	}
	select {
	case extra := <-received:
		t.Fatalf("unexpected extra webhook delivery: %s", extra.body)
	default:
	}
}

func TestDispatcherSecretEncAndSSRFBlock(t *testing.T) {
	cipher, err := crypto.NewCipher("events-test-cipher-32-bytes-key!")
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	encSecret, err := cipher.Encrypt("enc-hook-secret")
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	gotSig := make(chan string, 1)
	gotBody := make(chan []byte, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotSig <- r.Header.Get("X-Kloud-Signature-256")
		gotBody <- b
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	rulesRaw, _ := json.Marshal([]model.WebhookRule{{
		ID:        "enc1",
		URL:       srv.URL,
		SecretEnc: encSecret,
		Events:    []string{"s3:ObjectCreated:*"},
		Enabled:   true,
	}})
	bucket := &model.Bucket{Name: "sec", WebhooksJSON: rulesRaw}

	// Default dispatcher blocks loopback SSRF targets and records failure.
	strictRec := &memDeliveryRecorder{}
	strict := NewDispatcher(8, 1)
	strict.SetCipher(cipher)
	strict.SetDeliveryRecorder(strictRec)
	strict.Emit(bucket, Notification{EventName: "s3:ObjectCreated:Put", Bucket: "sec", Key: "a.txt"})
	strict.Close()
	select {
	case <-gotSig:
		t.Fatal("expected strict dispatcher to block loopback SSRF webhook target")
	default:
	}
	strictItems := strictRec.list()
	if len(strictItems) != 1 || strictItems[0].Status != model.WebhookDeliveryFailed || !strings.Contains(strictItems[0].ErrorMessage, "SSRF") {
		t.Fatalf("expected SSRF failure delivery recorded, got %+v", strictItems)
	}

	// When allowed, SecretEnc is decrypted and used for HMAC signature.
	allowedRec := &memDeliveryRecorder{}
	allowed := NewDispatcher(8, 1)
	allowed.SetCipher(cipher)
	allowed.SetDeliveryRecorder(allowedRec)
	allowed.SetAllowPrivateTargets(true)
	allowed.Emit(bucket, Notification{EventName: "s3:ObjectCreated:Put", Bucket: "sec", Key: "a.txt"})
	allowed.Close()
	select {
	case sig := <-gotSig:
		body := <-gotBody
		mac := hmac.New(sha256.New, []byte("enc-hook-secret"))
		mac.Write(body)
		want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		if sig != want {
			t.Fatalf("SecretEnc HMAC mismatch: got %q want %q", sig, want)
		}
	default:
		t.Fatal("expected webhook delivery with decrypted SecretEnc")
	}
	allowedItems := allowedRec.list()
	if len(allowedItems) != 1 || allowedItems[0].Status != model.WebhookDeliverySuccess || allowedItems[0].HTTPStatus != 200 || allowedItems[0].Attempts != 1 {
		t.Fatalf("expected success delivery recorded, got %+v", allowedItems)
	}
}

func TestDispatcherDeliveryRecordingAndDeliverOnce(t *testing.T) {
	cipher, err := crypto.NewCipher("events-test-retry-cipher-32-key!")
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	encSecret, err := cipher.Encrypt("retry-secret-val")
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	var statusCode atomic.Int32
	statusCode.Store(http.StatusInternalServerError)
	var lastSig, lastEvent atomic.Value
	var lastBody atomic.Value

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		lastSig.Store(r.Header.Get("X-Kloud-Signature-256"))
		lastEvent.Store(r.Header.Get("X-Kloud-Event"))
		lastBody.Store(string(b))
		code := int(statusCode.Load())
		w.WriteHeader(code)
		if code >= 500 {
			_, _ = w.Write([]byte("upstream exploded"))
		} else {
			_, _ = w.Write([]byte("accepted"))
		}
	}))
	defer srv.Close()

	rec := &memDeliveryRecorder{}
	d := NewDispatcher(8, 1)
	d.SetCipher(cipher)
	d.SetDeliveryRecorder(rec)
	d.SetAllowPrivateTargets(true)

	bucketID := uuid.New()
	rule := model.WebhookRule{
		ID:        "wh-retry-1",
		URL:       srv.URL,
		SecretEnc: encSecret,
		Events:    []string{"s3:ObjectCreated:*"},
		Enabled:   true,
	}
	rulesRaw, _ := json.Marshal([]model.WebhookRule{rule})
	bucket := &model.Bucket{ID: bucketID, Name: "logs", WebhooksJSON: rulesRaw}

	d.Emit(bucket, Notification{EventName: "s3:ObjectCreated:Put", Bucket: "logs", Key: "app.log"})
	d.Close()

	items := rec.list()
	if len(items) != 1 {
		t.Fatalf("expected 1 failed delivery recorded, got %d", len(items))
	}
	failed := items[0]
	if failed.Status != model.WebhookDeliveryFailed || failed.HTTPStatus != 500 || failed.Attempts != 3 || failed.ResponseBody != "upstream exploded" {
		t.Fatalf("unexpected failed delivery: %+v", failed)
	}
	if failed.BucketID == nil || *failed.BucketID != bucketID || failed.WebhookID != "wh-retry-1" {
		t.Fatalf("unexpected delivery metadata: %+v", failed)
	}

	// Flip server to 200 and execute synchronous manual retry.
	statusCode.Store(http.StatusOK)
	origID := failed.ID
	retried := d.DeliverOnce(context.Background(), bucketID, "logs", rule, failed.EventName, failed.PayloadJSON, &origID)
	if retried.Status != model.WebhookDeliverySuccess || retried.HTTPStatus != 200 || retried.Attempts != 1 || retried.ResponseBody != "accepted" {
		t.Fatalf("unexpected retried delivery: %+v", retried)
	}
	if retried.RetriedFromID == nil || *retried.RetriedFromID != origID {
		t.Fatalf("expected retried_from_id=%s, got %v", origID, retried.RetriedFromID)
	}
	if got := lastEvent.Load().(string); got != "s3:ObjectCreated:Put" {
		t.Fatalf("expected X-Kloud-Event header, got %q", got)
	}
	mac := hmac.New(sha256.New, []byte("retry-secret-val"))
	mac.Write([]byte(lastBody.Load().(string)))
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if got := lastSig.Load().(string); got != wantSig {
		t.Fatalf("retry HMAC mismatch: got %q want %q", got, wantSig)
	}
	if len(rec.list()) != 2 {
		t.Fatalf("expected 2 total deliveries recorded, got %d", len(rec.list()))
	}
}
