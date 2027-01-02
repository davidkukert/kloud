package console_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/textproto"
	"strings"
	"testing"

	"github.com/davidkukert/kloud/internal/model"
)

func TestConsoleGlobalObjectAndTagSearch(t *testing.T) {
	env := setupConsoleEnv(t, nil)

	loginClient := func(identifier, password string) *http.Client {
		t.Helper()
		jar, _ := cookiejar.New(nil)
		c := &http.Client{Jar: jar}
		r, err := c.Post(env.consoleSrv.URL+"/api/v1/auth/login", "application/json", strings.NewReader(fmt.Sprintf(`{"identifier":%q,"password":%q}`, identifier, password)))
		if err != nil || r.StatusCode != http.StatusOK {
			t.Fatalf("login %s failed: resp=%v err=%v", identifier, r, err)
		}
		_ = r.Body.Close()
		return c
	}

	uploadObj := func(c *http.Client, bucket, key, contentType string, body []byte, orgID string) {
		t.Helper()
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		_ = mw.WriteField("key", key)
		hdr := make(textproto.MIMEHeader)
		hdr.Set("Content-Disposition", fmt.Sprintf(`form-data; name="file"; filename=%q`, key))
		hdr.Set("Content-Type", contentType)
		part, err := mw.CreatePart(hdr)
		if err != nil {
			t.Fatalf("CreatePart: %v", err)
		}
		_, _ = part.Write(body)
		_ = mw.Close()

		req, _ := http.NewRequest(http.MethodPost, env.consoleSrv.URL+"/api/v1/buckets/"+bucket+"/objects/upload", &buf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		if orgID != "" {
			req.Header.Set("X-Kloud-Org", orgID)
		}
		resp, err := c.Do(req)
		if err != nil || resp.StatusCode != http.StatusCreated {
			t.Fatalf("upload %s/%s failed: resp=%v err=%v", bucket, key, resp, err)
		}
		_ = resp.Body.Close()
	}

	putTags := func(c *http.Client, bucket, key string, tags map[string]string) {
		t.Helper()
		raw, _ := json.Marshal(map[string]any{"key": key, "tags": tags})
		req, _ := http.NewRequest(http.MethodPut, env.consoleSrv.URL+"/api/v1/buckets/"+bucket+"/objects/tags", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.Do(req)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("putTags %s/%s failed: resp=%v err=%v", bucket, key, resp, err)
		}
		_ = resp.Body.Close()
	}

	search := func(c *http.Client, query string, orgID string) (int, model.ObjectSearchResult) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, env.consoleSrv.URL+"/api/v1/objects/search"+query, nil)
		if orgID != "" {
			req.Header.Set("X-Kloud-Org", orgID)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("search %q failed: %v", query, err)
		}
		defer func() { _ = resp.Body.Close() }()
		var out model.ObjectSearchResult
		if resp.StatusCode == http.StatusOK {
			if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
				t.Fatalf("decode search result: %v", err)
			}
		}
		return resp.StatusCode, out
	}

	adminClient := loginClient("admin", "kloudadmin123")

	// Create two buckets: one encrypted + compressed + versioned, one plain.
	for _, payload := range []string{
		`{"name":"search-docs","is_public":false,"versioning_status":"Enabled","default_encryption":"AES256","compression":"zstd"}`,
		`{"name":"search-media","is_public":false}`,
	} {
		r, err := adminClient.Post(env.consoleSrv.URL+"/api/v1/buckets", "application/json", strings.NewReader(payload))
		if err != nil || r.StatusCode != http.StatusCreated {
			t.Fatalf("create bucket failed: %v %v", r, err)
		}
		_ = r.Body.Close()
	}

	// Upload objects across both buckets.
	uploadObj(adminClient, "search-docs", "reports/2026/q1_report.pdf", "application/pdf", bytes.Repeat([]byte("A"), 2048), "")
	putTags(adminClient, "search-docs", "reports/2026/q1_report.pdf", map[string]string{"env": "prod", "dept": "finance"})

	uploadObj(adminClient, "search-docs", "reports/2026/q2_draft.txt", "text/plain", bytes.Repeat([]byte("B"), 128), "")
	putTags(adminClient, "search-docs", "reports/2026/q2_draft.txt", map[string]string{"env": "staging", "dept": "finance"})

	// Upload and delete an object in versioned bucket to verify delete markers are excluded.
	uploadObj(adminClient, "search-docs", "secret/deleted.txt", "text/plain", []byte("gone"), "")
	delReq, _ := http.NewRequest(http.MethodDelete, env.consoleSrv.URL+"/api/v1/buckets/search-docs/objects?key=secret/deleted.txt", nil)
	delResp, _ := adminClient.Do(delReq)
	_ = delResp.Body.Close()

	uploadObj(adminClient, "search-media", "photos/banner_prod.png", "image/png", bytes.Repeat([]byte("C"), 4096), "")
	putTags(adminClient, "search-media", "photos/banner_prod.png", map[string]string{"env": "prod", "team": "marketing"})

	uploadObj(adminClient, "search-media", "videos/demo.mp4", "video/mp4", bytes.Repeat([]byte("D"), 8192), "")
	putTags(adminClient, "search-media", "videos/demo.mp4", map[string]string{"team": "marketing"})

	// 1. Unfiltered search returns all 4 active objects (deleted object excluded).
	code, res := search(adminClient, "", "")
	if code != http.StatusOK || res.Total != 4 || len(res.Items) != 4 {
		t.Fatalf("expected 4 active objects, got code=%d total=%d len=%d", code, res.Total, len(res.Items))
	}

	// 2. Case-insensitive key substring + LIKE wildcard escaping.
	_, res = search(adminClient, "?q=Q1_REPORT", "")
	if res.Total != 1 || res.Items[0].Key != "reports/2026/q1_report.pdf" || res.Items[0].BucketName != "search-docs" {
		t.Fatalf("unexpected q=Q1_REPORT result: %+v", res)
	}
	_, res = search(adminClient, "?q=q1Xreport", "")
	if res.Total != 0 {
		t.Fatalf("expected literal underscore match (no wildcard bleed), got %d", res.Total)
	}

	// 3. Tag filters: exact k=v, multiple CSV tags, and key-existence.
	_, res = search(adminClient, "?tag=env=prod", "")
	if res.Total != 2 {
		t.Fatalf("expected 2 objects with env=prod, got %d", res.Total)
	}
	_, res = search(adminClient, "?tag=env=prod,dept=finance", "")
	if res.Total != 1 || res.Items[0].Key != "reports/2026/q1_report.pdf" {
		t.Fatalf("expected 1 object with env=prod,dept=finance, got %+v", res)
	}
	_, res = search(adminClient, "?tag=dept", "")
	if res.Total != 2 {
		t.Fatalf("expected 2 objects with tag key dept, got %d", res.Total)
	}

	// 4. MIME, bucket, size range, SSE, compression filters.
	_, res = search(adminClient, "?content_type=image/", "")
	if res.Total != 1 || res.Items[0].Key != "photos/banner_prod.png" {
		t.Fatalf("unexpected image/ search result: %+v", res)
	}
	_, res = search(adminClient, "?bucket=search-media", "")
	if res.Total != 2 {
		t.Fatalf("expected 2 objects in search-media, got %d", res.Total)
	}
	_, res = search(adminClient, "?min_size=2000&max_size=5000", "")
	if res.Total != 2 {
		t.Fatalf("expected 2 objects between 2000 and 5000 bytes, got %d", res.Total)
	}
	_, res = search(adminClient, "?sse=AES256", "")
	if res.Total != 2 {
		t.Fatalf("expected 2 AES256 objects, got %d", res.Total)
	}
	_, res = search(adminClient, "?sse=AES256&compression=zstd", "")
	if res.Total != 1 || res.Items[0].Key != "reports/2026/q2_draft.txt" {
		t.Fatalf("expected 1 encrypted+zstd object (q2_draft.txt), got %+v", res)
	}
	_, res = search(adminClient, "?sse=AES256&compression=none", "")
	if res.Total != 1 || res.Items[0].Key != "reports/2026/q1_report.pdf" {
		t.Fatalf("expected 1 encrypted uncompressed pdf (q1_report.pdf), got %+v", res)
	}
	_, res = search(adminClient, "?sse=none&compression=none", "")
	if res.Total != 2 {
		t.Fatalf("expected 2 plain objects, got %d", res.Total)
	}

	// 5. Sorting and pagination.
	_, res = search(adminClient, "?sort=largest&limit=2&offset=0", "")
	if res.Total != 4 || len(res.Items) != 2 || res.Items[0].Key != "videos/demo.mp4" || res.Items[1].Key != "photos/banner_prod.png" {
		t.Fatalf("unexpected sort=largest page 1: %+v", res)
	}
	_, res = search(adminClient, "?sort=largest&limit=2&offset=2", "")
	if res.Total != 4 || len(res.Items) != 2 || res.Items[0].Key != "reports/2026/q1_report.pdf" || res.Items[1].Key != "reports/2026/q2_draft.txt" {
		t.Fatalf("unexpected sort=largest page 2: %+v", res)
	}
	_, res = search(adminClient, "?sort=smallest&limit=1", "")
	if len(res.Items) != 1 || res.Items[0].Key != "reports/2026/q2_draft.txt" {
		t.Fatalf("unexpected sort=smallest: %+v", res)
	}

	// 6. Invalid query params return 400.
	for _, bad := range []string{"?min_size=500&max_size=100", "?sort=bogus", "?sse=invalid", "?compression=gzip", "?limit=999"} {
		if status, _ := search(adminClient, bad, ""); status != http.StatusBadRequest {
			t.Fatalf("expected 400 for %q, got %d", bad, status)
		}
	}

	// 7. RBAC and org isolation.
	for _, u := range []string{
		`{"username":"alice","email":"alice@kloud.local","password":"password123","role":"user"}`,
		`{"username":"bob","email":"bob@kloud.local","password":"password123","role":"user"}`,
	} {
		r, _ := adminClient.Post(env.consoleSrv.URL+"/api/v1/users", "application/json", strings.NewReader(u))
		if r.StatusCode != http.StatusCreated {
			t.Fatalf("create user failed: %d", r.StatusCode)
		}
		_ = r.Body.Close()
	}

	aliceClient := loginClient("alice", "password123")
	bobClient := loginClient("bob", "password123")

	rAliceBucket, _ := aliceClient.Post(env.consoleSrv.URL+"/api/v1/buckets", "application/json", strings.NewReader(`{"name":"alice-bucket","is_public":false}`))
	if rAliceBucket.StatusCode != http.StatusCreated {
		t.Fatalf("alice create bucket failed: %d", rAliceBucket.StatusCode)
	}
	_ = rAliceBucket.Body.Close()
	uploadObj(aliceClient, "alice-bucket", "notes/alice.txt", "text/plain", []byte("alice private"), "")
	putTags(aliceClient, "alice-bucket", "notes/alice.txt", map[string]string{"env": "prod"})

	// Bob has no buckets and cannot see admin's or alice's objects.
	code, res = search(bobClient, "?tag=env=prod", "")
	if code != http.StatusOK || res.Total != 0 || len(res.Items) != 0 {
		t.Fatalf("expected 0 results for bob, got code=%d total=%d", code, res.Total)
	}
	if code, _ = search(bobClient, "?bucket=search-docs", ""); code != http.StatusForbidden {
		t.Fatalf("expected 403 for bob searching search-docs, got %d", code)
	}
	if code, _ = search(bobClient, "?bucket=does-not-exist", ""); code != http.StatusNotFound {
		t.Fatalf("expected 404 for nonexistent bucket, got %d", code)
	}

	// Alice only sees her own bucket's matching object.
	code, res = search(aliceClient, "?tag=env=prod", "")
	if code != http.StatusOK || res.Total != 1 || res.Items[0].BucketName != "alice-bucket" || res.Items[0].Key != "notes/alice.txt" {
		t.Fatalf("expected only alice's object, got code=%d res=%+v", code, res)
	}

	// Team org isolation via X-Kloud-Org header.
	orgResp, err := adminClient.Post(env.consoleSrv.URL+"/api/v1/orgs", "application/json", strings.NewReader(`{"name":"Search Team"}`))
	if err != nil || orgResp.StatusCode != http.StatusCreated {
		t.Fatalf("create org failed: resp=%v err=%v", orgResp, err)
	}
	var teamOrg model.Organization
	_ = json.NewDecoder(orgResp.Body).Decode(&teamOrg)
	_ = orgResp.Body.Close()

	tbReq, _ := http.NewRequest(http.MethodPost, env.consoleSrv.URL+"/api/v1/buckets", strings.NewReader(`{"name":"team-search-bkt","is_public":false}`))
	tbReq.Header.Set("Content-Type", "application/json")
	tbReq.Header.Set("X-Kloud-Org", teamOrg.ID.String())
	tbResp, _ := adminClient.Do(tbReq)
	if tbResp.StatusCode != http.StatusCreated {
		t.Fatalf("create team bucket failed: %d", tbResp.StatusCode)
	}
	_ = tbResp.Body.Close()
	uploadObj(adminClient, "team-search-bkt", "team-only.txt", "text/plain", []byte("team data"), teamOrg.ID.String())

	code, res = search(adminClient, "", teamOrg.ID.String())
	if code != http.StatusOK || res.Total != 1 || res.Items[0].BucketName != "team-search-bkt" || res.Items[0].Key != "team-only.txt" {
		t.Fatalf("expected X-Kloud-Org to scope results to team org only, got code=%d res=%+v", code, res)
	}
}
