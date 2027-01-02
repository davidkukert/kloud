package billing

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/davidkukert/kloud/internal/config"
	"github.com/davidkukert/kloud/internal/crypto"
	"github.com/davidkukert/kloud/internal/db"
	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/repo"
	"github.com/davidkukert/kloud/internal/service"
	"github.com/google/uuid"
)

func setupBillingTest(t *testing.T) (*Service, *repo.UserRepo, *repo.BucketRepo, func()) {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	pool, err := db.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("connect db: %v", err)
	}
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatalf("migrate db: %v", err)
	}
	_, _ = pool.Exec(ctx, `TRUNCATE webhook_deliveries, bucket_migrations, payment_transactions, organization_invites, organization_members, organizations, auth_tokens, billing_credit_ledger, billing_invoices, billing_webhooks, usage_daily, billing_accounts, billing_plans, audit_logs, share_links, replication_rules, multipart_parts, multipart_uploads, objects, buckets, access_keys, sessions, users RESTART IDENTITY CASCADE`)

	cipher, err := crypto.NewCipher("test-billing-encryption-key")
	if err != nil {
		t.Fatalf("cipher: %v", err)
	}
	cfg := &config.Config{
		BillingCurrency:       "BRL",
		BillingDueDays:        10,
		UsageSnapshotInterval: time.Hour,
		BillingCheckInterval:  time.Hour,
		AllowPrivateTargets:   true,
	}
	userRepo := repo.NewUserRepo(pool)
	bucketRepo := repo.NewBucketRepo(pool)
	auditRepo := repo.NewAuditRepo(pool)
	billingRepo := repo.NewBillingRepo(pool)
	svc := NewService(cfg, billingRepo, userRepo, auditRepo, cipher)
	if err := svc.Seed(ctx); err != nil {
		t.Fatalf("seed plans: %v", err)
	}
	return svc, userRepo, bucketRepo, func() {
		svc.Close()
		pool.Close()
	}
}

func TestBillingService_LifecycleCreditsOverdueAndWebhooks(t *testing.T) {
	svc, userRepo, bucketRepo, cleanup := setupBillingTest(t)
	defer cleanup()
	ctx := context.Background()

	var mu sync.Mutex
	var gotEvents []string
	var gotSigValid bool
	const whSecret = "super-secret-hmac"
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mac := hmac.New(sha256.New, []byte(whSecret))
		mac.Write(body)
		wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		mu.Lock()
		gotEvents = append(gotEvents, r.Header.Get("X-Kloud-Event"))
		if r.Header.Get("X-Kloud-Signature-256") == wantSig {
			gotSigValid = true
		}
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	encSecret, err := svc.cipher.Encrypt(whSecret)
	if err != nil {
		t.Fatalf("encrypt secret: %v", err)
	}
	if err := svc.Repo().CreateWebhook(ctx, &model.BillingWebhook{
		Name:      "test-hook",
		URL:       whSrv.URL,
		SecretEnc: encSecret,
		Events:    []string{"*"},
		IsActive:  true,
	}); err != nil {
		t.Fatalf("create webhook: %v", err)
	}

	u := &model.User{
		ID:           uuid.New(),
		Username:     "cliente",
		Email:        "cliente@example.com",
		PasswordHash: "x",
		Role:         model.RoleUser,
		IsActive:     true,
	}
	if err := userRepo.CreateUser(ctx, u); err != nil {
		t.Fatalf("create user: %v", err)
	}
	b := &model.Bucket{
		ID:               uuid.New(),
		Name:             "cliente-bkt",
		OwnerID:          u.ID,
		Region:           "us-east-1",
		VersioningStatus: model.VersioningUnversioned,
	}
	if err := bucketRepo.CreateBucket(ctx, b); err != nil {
		t.Fatalf("create bucket: %v", err)
	}

	// Ensure default free plan blocks overage while allowing exempt deletes.
	acct, err := svc.Repo().EnsureAccount(ctx, u.ID, false)
	if err != nil {
		t.Fatalf("ensure account: %v", err)
	}
	if acct.Plan.Slug != "free" {
		t.Fatalf("expected free plan for regular user, got %q", acct.Plan.Slug)
	}
	if err := svc.CheckAccess(ctx, u.ID, "write", 10*1024*1024*1024); !errors.Is(err, service.ErrPlanLimitExceeded) {
		t.Fatalf("expected ErrPlanLimitExceeded on 10 GiB write under free plan, got %v", err)
	}
	if err := svc.CheckAccess(ctx, u.ID, "exempt", 0); err != nil {
		t.Fatalf("expected exempt op to remain allowed, got %v", err)
	}

	// Record usage and flush.
	svc.RecordUsage(u.ID, b.ID, b.Name, 1024*1024, 2048, 3, 5)
	if err := svc.Flush(ctx); err != nil {
		t.Fatalf("flush: %v", err)
	}

	// Upgrade to Pro and add R$ 20,00 credit.
	pro, err := svc.Repo().GetPlanBySlug(ctx, "pro")
	if err != nil {
		t.Fatalf("get pro plan: %v", err)
	}
	if _, err := svc.Repo().UpdateAccountAdmin(ctx, u.ID, pro.ID, model.BillingStatusActive, "", 80); err != nil {
		t.Fatalf("upgrade to pro: %v", err)
	}
	if _, err := svc.Repo().AdjustCredits(ctx, u.ID, 2000, "Bônus de boas-vindas", nil, nil); err != nil {
		t.Fatalf("adjust credits: %v", err)
	}
	svc.InvalidateCache(u.ID)

	period := time.Now().UTC().Format("2006-01")
	inv, err := svc.GenerateInvoiceForUser(ctx, u.ID, period, nil, "test")
	if err != nil {
		t.Fatalf("generate invoice: %v", err)
	}
	if inv.CreditsAppliedCents != 2000 || inv.TotalCents != 2990 || inv.Status != model.InvoiceStatusOpen {
		t.Fatalf("unexpected invoice: credits=%d total=%d status=%s", inv.CreditsAppliedCents, inv.TotalCents, inv.Status)
	}

	// Verify HTML invoice renders cleanly.
	htmlOut := RenderInvoiceHTML(inv)
	if !strings.Contains(htmlOut, inv.InvoiceNumber) || !strings.Contains(htmlOut, "R$ 29,90") {
		t.Fatalf("html invoice missing expected fields")
	}

	// Force overdue past grace period and check suspension + 402 enforcement.
	if _, err := userRepo.Pool().Exec(ctx, `UPDATE billing_invoices SET due_at = $2 WHERE id = $1`, inv.ID, time.Now().UTC().Add(-10*24*time.Hour)); err != nil {
		t.Fatalf("backdate due_at: %v", err)
	}
	marked, susp, err := svc.RunOverdueCheck(ctx, time.Now().UTC())
	if err != nil || marked != 1 || susp != 1 {
		t.Fatalf("RunOverdueCheck = (%d, %d, %v), want (1, 1, nil)", marked, susp, err)
	}
	if err := svc.CheckAccess(ctx, u.ID, "read", 0); !errors.Is(err, service.ErrPaymentRequired) {
		t.Fatalf("expected ErrPaymentRequired while suspended, got %v", err)
	}

	// Pay invoice and verify reactivation.
	paid, err := svc.MarkInvoicePaid(ctx, inv.ID, "pix", "E2E-123", "Confirmado", time.Now().UTC(), nil, "admin")
	if err != nil || paid.Status != model.InvoiceStatusPaid {
		t.Fatalf("MarkInvoicePaid failed: %v %+v", err, paid)
	}
	if err := svc.CheckAccess(ctx, u.ID, "read", 0); err != nil {
		t.Fatalf("expected access restored after payment, got %v", err)
	}

	// Wait for async webhooks.
	svc.Close()
	mu.Lock()
	defer mu.Unlock()
	if !gotSigValid {
		t.Fatalf("expected valid HMAC webhook signature, events=%v", gotEvents)
	}
	if len(gotEvents) < 3 {
		t.Fatalf("expected multiple billing webhook events, got %v", gotEvents)
	}
}

func TestBillingChangePlanBlockedGuards(t *testing.T) {
	svc, userRepo, bucketRepo, cleanup := setupBillingTest(t)
	defer cleanup()
	ctx := context.Background()

	u := &model.User{
		ID:           uuid.New(),
		Username:     "plan-guard",
		Email:        "plan-guard@example.com",
		PasswordHash: "x",
		Role:         model.RoleUser,
		IsActive:     true,
	}
	if err := userRepo.CreateUser(ctx, u); err != nil {
		t.Fatalf("create user: %v", err)
	}
	b := &model.Bucket{
		ID:               uuid.New(),
		Name:             "guard-bkt",
		OwnerID:          u.ID,
		Region:           "us-east-1",
		VersioningStatus: model.VersioningUnversioned,
	}
	if err := bucketRepo.CreateBucket(ctx, b); err != nil {
		t.Fatalf("create bucket: %v", err)
	}

	free, err := svc.Repo().GetPlanBySlug(ctx, "free")
	if err != nil {
		t.Fatalf("get free plan: %v", err)
	}
	pro, err := svc.Repo().GetPlanBySlug(ctx, "pro")
	if err != nil {
		t.Fatalf("get pro plan: %v", err)
	}
	if _, err := svc.Repo().EnsureAccount(ctx, u.ID, false); err != nil {
		t.Fatalf("ensure account: %v", err)
	}

	// Upgrade to pro succeeds when active and no overdue invoices.
	if _, err := svc.ChangePlan(ctx, u.ID, pro.ID, &u.ID, u.Username); err != nil {
		t.Fatalf("upgrade to pro failed: %v", err)
	}

	// Downgrade blocked when open invoice exists.
	if _, err := svc.GenerateInvoiceForUser(ctx, u.ID, time.Now().UTC().Format("2006-01"), &u.ID, "test"); err != nil {
		t.Fatalf("generate open invoice: %v", err)
	}
	if _, err := svc.ChangePlan(ctx, u.ID, free.ID, &u.ID, u.Username); !errors.Is(err, ErrPlanChangeBlocked) {
		t.Fatalf("expected ErrPlanChangeBlocked on downgrade with open invoice, got %v", err)
	}

	// ChangePlan blocked when account is suspended/past_due.
	if err := svc.Repo().SetAccountStatus(ctx, u.ID, model.BillingStatusSuspended); err != nil {
		t.Fatalf("suspend: %v", err)
	}
	if _, err := svc.ChangePlan(ctx, u.ID, free.ID, &u.ID, u.Username); !errors.Is(err, ErrPlanChangeBlocked) {
		t.Fatalf("expected ErrPlanChangeBlocked when suspended, got %v", err)
	}
	if err := svc.Repo().SetAccountStatus(ctx, u.ID, model.BillingStatusPastDue); err != nil {
		t.Fatalf("past_due: %v", err)
	}
	if _, err := svc.ChangePlan(ctx, u.ID, free.ID, &u.ID, u.Username); !errors.Is(err, ErrPlanChangeBlocked) {
		t.Fatalf("expected ErrPlanChangeBlocked when past_due, got %v", err)
	}

	// Set active, mark invoice paid, then seed storage above free hard limit (OverageBlock).
	invs, err := svc.Repo().ListInvoices(ctx, &u.ID, "", 10)
	if err != nil || len(invs) == 0 {
		t.Fatalf("list invoices: %v len=%d", err, len(invs))
	}
	if _, err := svc.MarkInvoicePaid(ctx, invs[0].ID, "pix", "E2E-G1", "ok", time.Now().UTC(), &u.ID, "admin"); err != nil {
		t.Fatalf("mark paid: %v", err)
	}
	if _, err := userRepo.Pool().Exec(ctx, `INSERT INTO objects (id, bucket_id, object_key, version_id, is_latest, is_delete_marker, size, stored_size, etag, content_type, storage_key) VALUES ($1, $2, 'big.bin', 'v1', true, false, $3, $3, 'abc', 'application/octet-stream', 'p')`, uuid.New(), b.ID, free.IncludedStorageBytes+1024); err != nil {
		t.Fatalf("insert oversized object: %v", err)
	}
	if _, err := svc.ChangePlan(ctx, u.ID, free.ID, &u.ID, u.Username); !errors.Is(err, ErrPlanChangeBlocked) {
		t.Fatalf("expected ErrPlanChangeBlocked on downgrade exceeding target OverageBlock storage limit, got %v", err)
	}
}

func TestBillingRound3Regressions(t *testing.T) {
	svc, userRepo, bucketRepo, cleanup := setupBillingTest(t)
	defer cleanup()
	ctx := context.Background()
	orgRepo := repo.NewOrgRepo(userRepo.Pool())

	founder := &model.User{ID: uuid.New(), Username: "founder1", Email: "founder1@example.com", PasswordHash: "x", Role: model.RoleUser, IsActive: true}
	successor := &model.User{ID: uuid.New(), Username: "succ1", Email: "succ1@example.com", PasswordHash: "x", Role: model.RoleUser, IsActive: true}
	if err := userRepo.CreateUser(ctx, founder); err != nil {
		t.Fatalf("create founder: %v", err)
	}
	if err := userRepo.CreateUser(ctx, successor); err != nil {
		t.Fatalf("create successor: %v", err)
	}
	if _, err := orgRepo.EnsurePersonalOrg(ctx, founder); err != nil {
		t.Fatalf("personal org founder: %v", err)
	}
	if _, err := orgRepo.EnsurePersonalOrg(ctx, successor); err != nil {
		t.Fatalf("personal org successor: %v", err)
	}

	team := &model.Organization{ID: uuid.New(), Name: "TeamR3", Slug: "team-r3", IsPersonal: false, OwnerUserID: founder.ID}
	if err := orgRepo.CreateOrg(ctx, team); err != nil {
		t.Fatalf("create team: %v", err)
	}
	if err := orgRepo.UpsertMember(ctx, team.ID, successor.ID, model.OrgRoleOwner); err != nil {
		t.Fatalf("add successor owner: %v", err)
	}
	teamBkt := &model.Bucket{ID: uuid.New(), Name: "team-r3-bkt", OwnerID: founder.ID, OrgID: team.ID, Region: "us-east-1", VersioningStatus: model.VersioningUnversioned}
	if err := bucketRepo.CreateBucket(ctx, teamBkt); err != nil {
		t.Fatalf("create team bucket: %v", err)
	}
	if _, err := userRepo.Pool().Exec(ctx, `INSERT INTO objects (id, bucket_id, object_key, version_id, is_latest, is_delete_marker, size, stored_size, etag, content_type, storage_key) VALUES ($1, $2, 'live.bin', 'v1', true, false, 1073741824, 1073741824, 'e1', 'application/octet-stream', 'k1')`, uuid.New(), teamBkt.ID); err != nil {
		t.Fatalf("insert live object: %v", err)
	}

	// 1. Flush skips deleted orgs without blocking surviving orgs.
	deletedOrgID := uuid.New()
	svc.RecordUsage(deletedOrgID, uuid.New(), "gone-bkt", 100, 200, 1, 1)
	svc.RecordUsage(team.ID, teamBkt.ID, teamBkt.Name, 512, 1024, 2, 3)
	if err := svc.Flush(ctx); err != nil {
		t.Fatalf("Flush failed with deleted org in batch: %v", err)
	}
	curMonth := time.Now().UTC().Format("2006-01")
	_, curUsage, _, err := svc.EstimateForUser(ctx, team.ID, curMonth)
	if err != nil {
		t.Fatalf("EstimateForUser current month: %v", err)
	}
	if curUsage.EgressBytes != 512 || curUsage.IngressBytes != 1024 {
		t.Fatalf("expected surviving org usage flushed, got egress=%d ingress=%d", curUsage.EgressBytes, curUsage.IngressBytes)
	}

	// 2. Empty past month bills 0 GiB-months even when live storage > 0.
	pastMonth := time.Now().UTC().AddDate(0, -2, 0).Format("2006-01")
	_, pastUsage, pastEst, err := svc.EstimateForUser(ctx, team.ID, pastMonth)
	if err != nil {
		t.Fatalf("EstimateForUser past month: %v", err)
	}
	if pastUsage.StorageGBMonths != 0 || pastUsage.PeakStorageBytes != 0 || pastEst.StorageGBMonths != 0 {
		t.Fatalf("expected empty past month storage=0 GiB-months, got usage_gb=%f peak=%d est_gb=%f", pastUsage.StorageGBMonths, pastUsage.PeakStorageBytes, pastEst.StorageGBMonths)
	}

	// 3. Deleting former founder after ownership transfer preserves team org billing account & invoice.
	inv, err := svc.GenerateInvoiceForUser(ctx, team.ID, curMonth, &founder.ID, founder.Username)
	if err != nil {
		t.Fatalf("GenerateInvoiceForUser team: %v", err)
	}
	if _, err := userRepo.Pool().Exec(ctx, `UPDATE organizations SET owner_user_id = $2 WHERE id = $1`, team.ID, successor.ID); err != nil {
		t.Fatalf("transfer org owner_user_id: %v", err)
	}
	if err := orgRepo.RemoveMember(ctx, team.ID, founder.ID); err != nil {
		t.Fatalf("remove founder from team: %v", err)
	}
	if _, err := userRepo.Pool().Exec(ctx, `UPDATE buckets SET owner_id = $2 WHERE id = $1`, teamBkt.ID, successor.ID); err != nil {
		t.Fatalf("transfer bucket owner_id: %v", err)
	}
	if _, err := userRepo.Pool().Exec(ctx, `DELETE FROM organizations WHERE id = $1`, founder.ID); err != nil {
		t.Fatalf("delete founder personal org: %v", err)
	}
	if err := userRepo.DeleteUser(ctx, founder.ID); err != nil {
		t.Fatalf("delete former founder: %v", err)
	}
	if _, err := svc.Repo().GetAccount(ctx, team.ID); err != nil {
		t.Fatalf("expected team billing account preserved after founder deletion, got: %v", err)
	}
	if _, err := svc.Repo().GetInvoice(ctx, inv.ID); err != nil {
		t.Fatalf("expected team billing invoice preserved after founder deletion, got: %v", err)
	}
	var acctUID, invUID *uuid.UUID
	if err := userRepo.Pool().QueryRow(ctx, `SELECT user_id FROM billing_accounts WHERE org_id = $1`, team.ID).Scan(&acctUID); err != nil || acctUID != nil {
		t.Fatalf("expected billing_accounts.user_id NULL after founder deletion, got %v err=%v", acctUID, err)
	}
	if err := userRepo.Pool().QueryRow(ctx, `SELECT user_id FROM billing_invoices WHERE id = $1`, inv.ID).Scan(&invUID); err != nil || invUID != nil {
		t.Fatalf("expected billing_invoices.user_id NULL after founder deletion, got %v err=%v", invUID, err)
	}
}
