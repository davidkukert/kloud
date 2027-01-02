package console_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/davidkukert/kloud/internal/config"
	"github.com/davidkukert/kloud/internal/model"
)

func TestConsoleSecurity_Round4AuthOrgStatsAndInvites(t *testing.T) {
	env := setupConsoleEnv(t, func(c *config.Config) {
		c.SignupEnabled = true
		c.RequireEmailVerification = false
	})
	ctx := context.Background()

	// 1. Case-insensitive duplicate username/email registration returns 409.
	reg1 := consoleReq(t, http.DefaultClient, env.consoleSrv.URL, http.MethodPost, "/api/v1/auth/register", "",
		`{"username":"AliceR4","email":"Alice.R4@Example.com","password":"Password123!"}`)
	defer reg1.Body.Close()
	if reg1.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(reg1.Body)
		t.Fatalf("first register failed: status=%d body=%s", reg1.StatusCode, string(b))
	}

	regDupUser := consoleReq(t, http.DefaultClient, env.consoleSrv.URL, http.MethodPost, "/api/v1/auth/register", "",
		`{"username":"alicer4","email":"other@example.com","password":"Password123!"}`)
	defer regDupUser.Body.Close()
	if regDupUser.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 on case-insensitive duplicate username, got %d", regDupUser.StatusCode)
	}

	regDupEmail := consoleReq(t, http.DefaultClient, env.consoleSrv.URL, http.MethodPost, "/api/v1/auth/register", "",
		`{"username":"aliceother","email":"alice.r4@example.com","password":"Password123!"}`)
	defer regDupEmail.Body.Close()
	if regDupEmail.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 on case-insensitive duplicate email, got %d", regDupEmail.StatusCode)
	}

	// Register a second user (Bob) to test org RBAC and invite revocation.
	regBob := consoleReq(t, http.DefaultClient, env.consoleSrv.URL, http.MethodPost, "/api/v1/auth/register", "",
		`{"username":"bobr4","email":"bob.r4@example.com","password":"Password123!"}`)
	defer regBob.Body.Close()
	if regBob.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(regBob.Body)
		t.Fatalf("register bob failed: status=%d body=%s", regBob.StatusCode, string(b))
	}

	aliceCli := loginClient(t, env.consoleSrv.URL, "AliceR4", "Password123!")
	bobCli := loginClient(t, env.consoleSrv.URL, "bobr4", "Password123!")

	// Alice creates a team organization and a bucket inside it.
	orgResp := consoleReq(t, aliceCli, env.consoleSrv.URL, http.MethodPost, "/api/v1/orgs", "",
		`{"name":"Team R4","slug":"team-r4"}`)
	defer orgResp.Body.Close()
	if orgResp.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(orgResp.Body)
		t.Fatalf("create org failed: status=%d body=%s", orgResp.StatusCode, string(b))
	}
	var orgOut struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(orgResp.Body).Decode(&orgOut); err != nil {
		t.Fatalf("decode org: %v", err)
	}

	// Create a bucket in Team R4.
	bktReq, _ := http.NewRequest(http.MethodPost, env.consoleSrv.URL+"/api/v1/buckets", strings.NewReader(`{"name":"team-r4-secret","region":"us-east-1"}`))
	bktReq.Header.Set("Content-Type", "application/json")
	bktReq.Header.Set("X-Kloud-Org", orgOut.ID)
	bktResp, err := aliceCli.Do(bktReq)
	if err != nil {
		t.Fatalf("create bucket: %v", err)
	}
	_ = bktResp.Body.Close()
	if bktResp.StatusCode != http.StatusCreated {
		t.Fatalf("create bucket status=%d", bktResp.StatusCode)
	}

	// Add Bob as billing-only member in Team R4.
	bobUser, err := env.svc.Users.GetUserByUsernameOrEmail(ctx, "bobr4")
	if err != nil {
		t.Fatalf("get bob: %v", err)
	}
	addResp := consoleReq(t, aliceCli, env.consoleSrv.URL, http.MethodPost, "/api/v1/orgs/"+orgOut.ID+"/members", "",
		`{"identifier":"bobr4","role":"billing"}`)
	defer addResp.Body.Close()
	if addResp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(addResp.Body)
		t.Fatalf("add bob billing failed: status=%d body=%s", addResp.StatusCode, string(b))
	}

	// 2. Billing-only member calling /api/v1/stats with X-Kloud-Org must NOT see org bucket count.
	statsReq, _ := http.NewRequest(http.MethodGet, env.consoleSrv.URL+"/api/v1/stats", nil)
	statsReq.Header.Set("X-Kloud-Org", orgOut.ID)
	statsResp, err := bobCli.Do(statsReq)
	if err != nil {
		t.Fatalf("get stats: %v", err)
	}
	defer statsResp.Body.Close()
	if statsResp.StatusCode != http.StatusOK {
		t.Fatalf("stats status=%d", statsResp.StatusCode)
	}
	var statsOut struct {
		Buckets int64 `json:"buckets"`
	}
	if err := json.NewDecoder(statsResp.Body).Decode(&statsOut); err != nil {
		t.Fatalf("decode stats: %v", err)
	}
	if statsOut.Buckets != 0 {
		t.Fatalf("expected billing-only member to see 0 buckets in /stats, got %d", statsOut.Buckets)
	}

	// 3. Pending org invite for Bob is revoked when Alice removes Bob from the org.
	invResp := consoleReq(t, aliceCli, env.consoleSrv.URL, http.MethodPost, "/api/v1/orgs/"+orgOut.ID+"/invites", "",
		`{"email":"bob.r4@example.com","role":"admin"}`)
	defer invResp.Body.Close()
	if invResp.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(invResp.Body)
		t.Fatalf("create invite failed: status=%d body=%s", invResp.StatusCode, string(b))
	}
	var invOut struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(invResp.Body).Decode(&invOut); err != nil {
		t.Fatalf("decode invite: %v", err)
	}

	delMemResp := consoleReq(t, aliceCli, env.consoleSrv.URL, http.MethodDelete, "/api/v1/orgs/"+orgOut.ID+"/members/"+bobUser.ID.String(), "", "")
	defer delMemResp.Body.Close()
	if delMemResp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(delMemResp.Body)
		t.Fatalf("remove bob failed: status=%d body=%s", delMemResp.StatusCode, string(b))
	}

	// Bob attempting to replay the old invite token must fail.
	acceptOld := consoleReq(t, bobCli, env.consoleSrv.URL, http.MethodPost, "/api/v1/orgs/invites/accept", "",
		`{"token":"`+invOut.Token+`"}`)
	defer acceptOld.Body.Close()
	if acceptOld.StatusCode == http.StatusOK {
		t.Fatalf("expected revoked invite token to be rejected after member removal, got 200")
	}

	// 4. When RequireEmailVerification is enabled, an unverified user cannot accept a new invite.
	env.svc.Cfg.RequireEmailVerification = true
	if _, err := env.pool.Exec(ctx, `UPDATE users SET email_verified = false WHERE id = $1`, bobUser.ID); err != nil {
		t.Fatalf("unverify bob: %v", err)
	}
	inv2Resp := consoleReq(t, aliceCli, env.consoleSrv.URL, http.MethodPost, "/api/v1/orgs/"+orgOut.ID+"/invites", "",
		`{"email":"bob.r4@example.com","role":"`+model.OrgRoleDeveloper+`"}`)
	defer inv2Resp.Body.Close()
	if inv2Resp.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(inv2Resp.Body)
		t.Fatalf("create invite 2 failed: status=%d body=%s", inv2Resp.StatusCode, string(b))
	}
	var inv2Out struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(inv2Resp.Body).Decode(&inv2Out); err != nil {
		t.Fatalf("decode invite 2: %v", err)
	}
	acceptUnverified := consoleReq(t, bobCli, env.consoleSrv.URL, http.MethodPost, "/api/v1/orgs/invites/accept", "",
		`{"token":"`+inv2Out.Token+`"}`)
	defer acceptUnverified.Body.Close()
	if acceptUnverified.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for unverified user accepting org invite, got %d", acceptUnverified.StatusCode)
	}
}
