package console_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/davidkukert/kloud/internal/config"
	"github.com/davidkukert/kloud/internal/model"
)

func TestConsoleBucketWebhookDeliveriesAndRetry(t *testing.T) {
	env := setupConsoleEnv(t, func(cfg *config.Config) {
		cfg.AllowPrivateTargets = true
	})

	var upstreamStatus atomic.Int32
	upstreamStatus.Store(http.StatusInternalServerError)
	var mu sync.Mutex
	var lastSig, lastEvent string
	var lastBody []byte

	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		lastSig = r.Header.Get("X-Kloud-Signature-256")
		lastEvent = r.Header.Get("X-Kloud-Event")
		lastBody = b
		mu.Unlock()
		code := int(upstreamStatus.Load())
		w.WriteHeader(code)
		if code >= 500 {
			_, _ = w.Write([]byte("downstream error"))
		} else {
			_, _ = w.Write([]byte("ok"))
		}
	}))
	defer hookSrv.Close()

	adminJar, _ := cookiejar.New(nil)
	adminClient := &http.Client{Jar: adminJar}
	resp, err := adminClient.Post(env.consoleSrv.URL+"/api/v1/auth/login", "application/json", strings.NewReader(`{"identifier":"admin","password":"kloudadmin123"}`))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("admin login failed: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	// Create two buckets: wh-src and wh-other.
	for _, bname := range []string{"wh-src", "wh-other"} {
		r, err := adminClient.Post(env.consoleSrv.URL+"/api/v1/buckets", "application/json", strings.NewReader(fmt.Sprintf(`{"name":%q,"is_public":false}`, bname)))
		if err != nil || r.StatusCode != http.StatusCreated {
			t.Fatalf("create bucket %s failed: %v %v", bname, r, err)
		}
		_ = r.Body.Close()
	}

	// Configure a webhook rule on wh-src with HMAC secret.
	putBody := fmt.Sprintf(`{"rules":[{"id":"wh-1","url":%q,"secret":"bucket-hmac-secret","events":["s3:ObjectCreated:*"],"enabled":true}]}`, hookSrv.URL)
	req, _ := http.NewRequest(http.MethodPut, env.consoleSrv.URL+"/api/v1/buckets/wh-src/webhooks", strings.NewReader(putBody))
	req.Header.Set("Content-Type", "application/json")
	putResp, err := adminClient.Do(req)
	if err != nil || putResp.StatusCode != http.StatusOK {
		t.Fatalf("put bucket webhooks failed: %v %v", putResp, err)
	}
	_ = putResp.Body.Close()

	// Upload an object via Console to trigger s3:ObjectCreated:Put.
	var upBuf bytes.Buffer
	mw := multipart.NewWriter(&upBuf)
	_ = mw.WriteField("key", "hello.txt")
	part, _ := mw.CreateFormFile("file", "hello.txt")
	_, _ = part.Write([]byte("webhook test content"))
	_ = mw.Close()
	upResp, err := adminClient.Post(env.consoleSrv.URL+"/api/v1/buckets/wh-src/objects/upload", mw.FormDataContentType(), &upBuf)
	if err != nil || upResp.StatusCode != http.StatusCreated {
		t.Fatalf("upload failed: %v %v", upResp, err)
	}
	_ = upResp.Body.Close()

	// Poll until the failed delivery is recorded (after 3 async attempts).
	var deliveries []model.WebhookDelivery
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		r, err := adminClient.Get(env.consoleSrv.URL + "/api/v1/buckets/wh-src/webhooks/deliveries")
		if err == nil && r.StatusCode == http.StatusOK {
			var out struct {
				Deliveries []model.WebhookDelivery `json:"deliveries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&out)
			_ = r.Body.Close()
			if len(out.Deliveries) > 0 {
				deliveries = out.Deliveries
				break
			}
		} else if r != nil {
			_ = r.Body.Close()
		}
		time.Sleep(100 * time.Millisecond)
	}
	if len(deliveries) != 1 {
		t.Fatalf("expected 1 recorded failed delivery, got %d", len(deliveries))
	}
	orig := deliveries[0]
	if orig.Status != model.WebhookDeliveryFailed || orig.HTTPStatus != 500 || orig.Attempts != 3 || orig.ResponseBody != "downstream error" {
		t.Fatalf("unexpected failed delivery: %+v", orig)
	}

	// Verify status filter.
	rSucc, _ := adminClient.Get(env.consoleSrv.URL + "/api/v1/buckets/wh-src/webhooks/deliveries?status=success")
	var succOut struct {
		Deliveries []model.WebhookDelivery `json:"deliveries"`
	}
	_ = json.NewDecoder(rSucc.Body).Decode(&succOut)
	_ = rSucc.Body.Close()
	if len(succOut.Deliveries) != 0 {
		t.Fatalf("expected 0 success deliveries before retry, got %d", len(succOut.Deliveries))
	}

	// Cross-bucket retry isolation: wh-other cannot retry wh-src's delivery.
	crossResp, _ := adminClient.Post(env.consoleSrv.URL+"/api/v1/buckets/wh-other/webhooks/deliveries/"+orig.ID.String()+"/retry", "application/json", nil)
	if crossResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-bucket retry, got %d", crossResp.StatusCode)
	}
	_ = crossResp.Body.Close()

	// RBAC: non-owner regular user cannot list or retry wh-src deliveries.
	createUserResp, _ := adminClient.Post(env.consoleSrv.URL+"/api/v1/users", "application/json", strings.NewReader(`{"username":"outsider","email":"outsider@kloud.local","password":"password123","role":"user"}`))
	if createUserResp.StatusCode != http.StatusCreated {
		t.Fatalf("create outsider user failed: %d", createUserResp.StatusCode)
	}
	_ = createUserResp.Body.Close()
	outJar, _ := cookiejar.New(nil)
	outClient := &http.Client{Jar: outJar}
	outLogin, _ := outClient.Post(env.consoleSrv.URL+"/api/v1/auth/login", "application/json", strings.NewReader(`{"identifier":"outsider","password":"password123"}`))
	if outLogin.StatusCode != http.StatusOK {
		t.Fatalf("outsider login failed: %d", outLogin.StatusCode)
	}
	_ = outLogin.Body.Close()

	outListResp, _ := outClient.Get(env.consoleSrv.URL + "/api/v1/buckets/wh-src/webhooks/deliveries")
	if outListResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for outsider listing bucket deliveries, got %d", outListResp.StatusCode)
	}
	_ = outListResp.Body.Close()

	outRetryResp, _ := outClient.Post(env.consoleSrv.URL+"/api/v1/buckets/wh-src/webhooks/deliveries/"+orig.ID.String()+"/retry", "application/json", nil)
	if outRetryResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for outsider retrying bucket delivery, got %d", outRetryResp.StatusCode)
	}
	_ = outRetryResp.Body.Close()

	// Flip upstream to 200 and manually retry as admin.
	upstreamStatus.Store(http.StatusOK)
	retryResp, err := adminClient.Post(env.consoleSrv.URL+"/api/v1/buckets/wh-src/webhooks/deliveries/"+orig.ID.String()+"/retry", "application/json", nil)
	if err != nil || retryResp.StatusCode != http.StatusOK {
		t.Fatalf("manual retry failed: resp=%v err=%v", retryResp, err)
	}
	var retryOut struct {
		Delivery model.WebhookDelivery `json:"delivery"`
	}
	_ = json.NewDecoder(retryResp.Body).Decode(&retryOut)
	_ = retryResp.Body.Close()

	retried := retryOut.Delivery
	if retried.Status != model.WebhookDeliverySuccess || retried.HTTPStatus != 200 || retried.Attempts != 1 || retried.ResponseBody != "ok" {
		t.Fatalf("unexpected retry result: %+v", retried)
	}
	if retried.RetriedFromID == nil || *retried.RetriedFromID != orig.ID {
		t.Fatalf("expected retried_from_id=%s, got %v", orig.ID, retried.RetriedFromID)
	}

	mu.Lock()
	gotSig := lastSig
	gotEv := lastEvent
	gotBody := append([]byte(nil), lastBody...)
	mu.Unlock()
	if gotEv != "s3:ObjectCreated:Put" {
		t.Fatalf("expected X-Kloud-Event=s3:ObjectCreated:Put, got %q", gotEv)
	}
	mac := hmac.New(sha256.New, []byte("bucket-hmac-secret"))
	mac.Write(gotBody)
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if gotSig != wantSig {
		t.Fatalf("HMAC mismatch on manual retry: got %q want %q", gotSig, wantSig)
	}

	// Remove webhook rules from wh-src; retrying should now fail with 400.
	clearReq, _ := http.NewRequest(http.MethodPut, env.consoleSrv.URL+"/api/v1/buckets/wh-src/webhooks", strings.NewReader(`{"rules":[]}`))
	clearReq.Header.Set("Content-Type", "application/json")
	clearResp, _ := adminClient.Do(clearReq)
	_ = clearResp.Body.Close()

	missingRuleResp, _ := adminClient.Post(env.consoleSrv.URL+"/api/v1/buckets/wh-src/webhooks/deliveries/"+orig.ID.String()+"/retry", "application/json", nil)
	if missingRuleResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 when rule was removed, got %d", missingRuleResp.StatusCode)
	}
	_ = missingRuleResp.Body.Close()
}

func TestConsoleBillingWebhookDeliveriesAndRetry(t *testing.T) {
	env := setupConsoleEnv(t, func(cfg *config.Config) {
		cfg.AllowPrivateTargets = true
	})

	var upstreamStatus atomic.Int32
	upstreamStatus.Store(http.StatusBadGateway)
	var mu sync.Mutex
	var lastSig, lastEvent string
	var lastBody []byte

	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		lastSig = r.Header.Get("X-Kloud-Signature-256")
		lastEvent = r.Header.Get("X-Kloud-Event")
		lastBody = b
		mu.Unlock()
		code := int(upstreamStatus.Load())
		w.WriteHeader(code)
		if code >= 500 {
			_, _ = w.Write([]byte("bad gateway"))
		} else {
			_, _ = w.Write([]byte("billing-ok"))
		}
	}))
	defer hookSrv.Close()

	adminJar, _ := cookiejar.New(nil)
	adminClient := &http.Client{Jar: adminJar}
	resp, err := adminClient.Post(env.consoleSrv.URL+"/api/v1/auth/login", "application/json", strings.NewReader(`{"identifier":"admin","password":"kloudadmin123"}`))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("admin login failed: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	// Create billing webhook.
	createBody := fmt.Sprintf(`{"name":"ERP","url":%q,"secret":"billing-hmac-secret","events":["invoice.*"],"is_active":true}`, hookSrv.URL)
	whResp, err := adminClient.Post(env.consoleSrv.URL+"/api/v1/admin/billing/webhooks", "application/json", strings.NewReader(createBody))
	if err != nil || whResp.StatusCode != http.StatusCreated {
		t.Fatalf("create billing webhook failed: resp=%v err=%v", whResp, err)
	}
	var createdWH model.BillingWebhook
	_ = json.NewDecoder(whResp.Body).Decode(&createdWH)
	_ = whResp.Body.Close()

	// Emit billing event.
	env.billingSvc.EmitWebhook(context.Background(), "invoice.created", map[string]any{"invoice_number": "INV-2027-01"})

	// Wait for failed delivery to be recorded.
	var deliveries []model.WebhookDelivery
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		r, err := adminClient.Get(env.consoleSrv.URL + "/api/v1/admin/billing/webhooks/deliveries?status=failed")
		if err == nil && r.StatusCode == http.StatusOK {
			var out struct {
				Deliveries []model.WebhookDelivery `json:"deliveries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&out)
			_ = r.Body.Close()
			if len(out.Deliveries) > 0 {
				deliveries = out.Deliveries
				break
			}
		} else if r != nil {
			_ = r.Body.Close()
		}
		time.Sleep(100 * time.Millisecond)
	}
	if len(deliveries) != 1 {
		t.Fatalf("expected 1 failed billing delivery, got %d", len(deliveries))
	}
	orig := deliveries[0]
	if orig.Status != model.WebhookDeliveryFailed || orig.HTTPStatus != 502 || orig.Attempts != 3 || orig.ResponseBody != "bad gateway" {
		t.Fatalf("unexpected failed billing delivery: %+v", orig)
	}

	// Non-admin cannot access billing webhook deliveries or retry.
	uResp, _ := adminClient.Post(env.consoleSrv.URL+"/api/v1/users", "application/json", strings.NewReader(`{"username":"member1","email":"member1@kloud.local","password":"password123","role":"user"}`))
	_ = uResp.Body.Close()
	uJar, _ := cookiejar.New(nil)
	uClient := &http.Client{Jar: uJar}
	lResp, _ := uClient.Post(env.consoleSrv.URL+"/api/v1/auth/login", "application/json", strings.NewReader(`{"identifier":"member1","password":"password123"}`))
	_ = lResp.Body.Close()

	nonAdminList, _ := uClient.Get(env.consoleSrv.URL + "/api/v1/admin/billing/webhooks/deliveries")
	if nonAdminList.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin listing billing deliveries, got %d", nonAdminList.StatusCode)
	}
	_ = nonAdminList.Body.Close()

	nonAdminRetry, _ := uClient.Post(env.consoleSrv.URL+"/api/v1/admin/billing/webhooks/deliveries/"+orig.ID.String()+"/retry", "application/json", nil)
	if nonAdminRetry.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin retrying billing delivery, got %d", nonAdminRetry.StatusCode)
	}
	_ = nonAdminRetry.Body.Close()

	// Flip upstream to 200 and retry as admin.
	upstreamStatus.Store(http.StatusOK)
	retryResp, err := adminClient.Post(env.consoleSrv.URL+"/api/v1/admin/billing/webhooks/deliveries/"+orig.ID.String()+"/retry", "application/json", nil)
	if err != nil || retryResp.StatusCode != http.StatusOK {
		t.Fatalf("admin billing retry failed: resp=%v err=%v", retryResp, err)
	}
	var retryOut struct {
		Delivery model.WebhookDelivery `json:"delivery"`
	}
	_ = json.NewDecoder(retryResp.Body).Decode(&retryOut)
	_ = retryResp.Body.Close()

	retried := retryOut.Delivery
	if retried.Status != model.WebhookDeliverySuccess || retried.HTTPStatus != 200 || retried.Attempts != 1 || retried.ResponseBody != "billing-ok" {
		t.Fatalf("unexpected billing retry result: %+v", retried)
	}
	if retried.RetriedFromID == nil || *retried.RetriedFromID != orig.ID {
		t.Fatalf("expected retried_from_id=%s, got %v", orig.ID, retried.RetriedFromID)
	}

	mu.Lock()
	gotSig := lastSig
	gotEv := lastEvent
	gotBody := append([]byte(nil), lastBody...)
	mu.Unlock()
	if gotEv != "invoice.created" {
		t.Fatalf("expected X-Kloud-Event=invoice.created, got %q", gotEv)
	}
	mac := hmac.New(sha256.New, []byte("billing-hmac-secret"))
	mac.Write(gotBody)
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if gotSig != wantSig {
		t.Fatalf("billing retry HMAC mismatch: got %q want %q", gotSig, wantSig)
	}

	// Delete billing webhook; subsequent retry must return 400.
	delReq, _ := http.NewRequest(http.MethodDelete, env.consoleSrv.URL+"/api/v1/admin/billing/webhooks/"+createdWH.ID.String(), nil)
	delResp, _ := adminClient.Do(delReq)
	_ = delResp.Body.Close()

	goneResp, _ := adminClient.Post(env.consoleSrv.URL+"/api/v1/admin/billing/webhooks/deliveries/"+orig.ID.String()+"/retry", "application/json", nil)
	if goneResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 when billing webhook was deleted, got %d", goneResp.StatusCode)
	}
	_ = goneResp.Body.Close()
}
