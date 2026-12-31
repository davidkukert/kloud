package events

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/davidkukert/kloud/internal/crypto"
	"github.com/davidkukert/kloud/internal/model"
)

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

	// Default dispatcher blocks loopback SSRF targets.
	strict := NewDispatcher(8, 1)
	strict.SetCipher(cipher)
	strict.Emit(bucket, Notification{EventName: "s3:ObjectCreated:Put", Bucket: "sec", Key: "a.txt"})
	strict.Close()
	select {
	case <-gotSig:
		t.Fatal("expected strict dispatcher to block loopback SSRF webhook target")
	default:
	}

	// When allowed, SecretEnc is decrypted and used for HMAC signature.
	allowed := NewDispatcher(8, 1)
	allowed.SetCipher(cipher)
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
}
