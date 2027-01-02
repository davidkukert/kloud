package billing

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/davidkukert/kloud/internal/config"
	"github.com/davidkukert/kloud/internal/crypto"
	"github.com/davidkukert/kloud/internal/model"
	"github.com/davidkukert/kloud/internal/netutil"
	"github.com/davidkukert/kloud/internal/repo"
	"github.com/davidkukert/kloud/internal/service"
	"github.com/google/uuid"
)

// ErrPlanChangeBlocked is returned when self-service plan change is disallowed due to status, unpaid invoices, or usage over target hard limits.
var ErrPlanChangeBlocked = errors.New("alteração de plano bloqueada")

// ErrInvalidPeriod is returned when a requested billing month does not match YYYY-MM.
var ErrInvalidPeriod = errors.New("período inválido")

const (
	defaultFlushInterval = 5 * time.Second
	defaultCacheTTL      = 5 * time.Second
)

type usageKey struct {
	day        string
	userID     uuid.UUID
	bucketID   uuid.UUID
	bucketName string
}

type usageDelta struct {
	egress  int64
	ingress int64
	classA  int64
	classB  int64
}

type cachedEnforcement struct {
	expiresAt time.Time
	period    string
	acct      *model.BillingAccount
	usage     *model.UsageSummary
	est       *model.BillingEstimate
}

// BillingNotifier sends transactional billing emails (invoices, receipts, alerts).
type BillingNotifier interface {
	SendInvoiceCreated(ctx context.Context, to, orgName, invoiceNumber, totalBRL, dueDate, invoiceURL string) error
	SendInvoicePaid(ctx context.Context, to, orgName, invoiceNumber, totalBRL, method string) error
	SendBillingAlert(ctx context.Context, to, orgName, kind, detail string) error
}

// Service handles buffered usage metering, plan enforcement, monthly invoicing, overdue checks, and HMAC billing webhooks.
type Service struct {
	cfg        *config.Config
	repo       *repo.BillingRepo
	users      *repo.UserRepo
	audit      *repo.AuditRepo
	deliveries *repo.WebhookDeliveryRepo
	cipher     *crypto.Cipher
	notifier   BillingNotifier
	httpClient *http.Client

	bufMu  sync.Mutex
	buffer map[usageKey]*usageDelta

	cacheMu sync.RWMutex
	cache   map[uuid.UUID]*cachedEnforcement

	stopCh    chan struct{}
	startOnce sync.Once
	closeOnce sync.Once
	wg        sync.WaitGroup
}

func NewService(cfg *config.Config, billingRepo *repo.BillingRepo, users *repo.UserRepo, audit *repo.AuditRepo, cipher *crypto.Cipher) *Service {
	allowPrivate := cfg != nil && cfg.AllowPrivateTargets
	return &Service{
		cfg:        cfg,
		repo:       billingRepo,
		users:      users,
		audit:      audit,
		cipher:     cipher,
		httpClient: netutil.SafeHTTPClient(5*time.Second, allowPrivate, false),
		buffer:     make(map[usageKey]*usageDelta),
		cache:      make(map[uuid.UUID]*cachedEnforcement),
		stopCh:     make(chan struct{}),
	}
}

func (s *Service) Repo() *repo.BillingRepo { return s.repo }

func (s *Service) SetNotifier(n BillingNotifier) { s.notifier = n }

func (s *Service) SetDeliveryRepo(r *repo.WebhookDeliveryRepo) { s.deliveries = r }

// Seed initializes default billing plans idempotently.
func (s *Service) Seed(ctx context.Context) error {
	return s.repo.SeedDefaultPlans(ctx)
}

// Start launches background flush, storage snapshot, and overdue/monthly-close tickers.
func (s *Service) Start(ctx context.Context) {
	s.startOnce.Do(func() {
		snapInterval := s.cfg.UsageSnapshotInterval
		if snapInterval <= 0 {
			snapInterval = time.Hour
		}
		checkInterval := s.cfg.BillingCheckInterval
		if checkInterval <= 0 {
			checkInterval = time.Hour
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			flushTicker := time.NewTicker(defaultFlushInterval)
			snapTicker := time.NewTicker(snapInterval)
			checkTicker := time.NewTicker(checkInterval)
			defer flushTicker.Stop()
			defer snapTicker.Stop()
			defer checkTicker.Stop()

			for {
				select {
				case <-ctx.Done():
					return
				case <-s.stopCh:
					return
				case <-flushTicker.C:
					if err := s.Flush(context.Background()); err != nil {
						slog.Warn("billing flush failed", "error", err)
					}
				case <-snapTicker.C:
					if _, err := s.RunSnapshot(context.Background(), snapInterval.Hours()); err != nil {
						slog.Warn("billing storage snapshot failed", "error", err)
					}
				case <-checkTicker.C:
					if _, _, err := s.RunOverdueCheck(context.Background(), time.Now().UTC()); err != nil {
						slog.Warn("billing overdue check failed", "error", err)
					}
				}
			}
		}()
	})
}

// Close stops background loops, waits for in-flight workers, and flushes buffered usage.
func (s *Service) Close() {
	s.closeOnce.Do(func() {
		close(s.stopCh)
		s.wg.Wait()
		if err := s.Flush(context.Background()); err != nil {
			slog.Warn("billing final flush failed", "error", err)
		}
	})
}

// InvalidateCache clears the cached enforcement state for a single user.
func (s *Service) InvalidateCache(userID uuid.UUID) {
	s.cacheMu.Lock()
	delete(s.cache, userID)
	s.cacheMu.Unlock()
}

// InvalidateAll clears the enforcement cache across all users (e.g., after editing a plan).
func (s *Service) InvalidateAll() {
	s.cacheMu.Lock()
	s.cache = make(map[uuid.UUID]*cachedEnforcement)
	s.cacheMu.Unlock()
}

// RecordUsage queues metering counters in memory and updates live cached counters immediately.
func (s *Service) RecordUsage(ownerUserID, bucketID uuid.UUID, bucketName string, egressBytes, ingressBytes, classAOps, classBOps int64) {
	if ownerUserID == uuid.Nil {
		return
	}
	if egressBytes <= 0 && ingressBytes <= 0 && classAOps <= 0 && classBOps <= 0 {
		return
	}
	day := time.Now().UTC().Format("2006-01-02")
	k := usageKey{day: day, userID: ownerUserID, bucketID: bucketID, bucketName: bucketName}

	s.bufMu.Lock()
	d, ok := s.buffer[k]
	if !ok {
		d = &usageDelta{}
		s.buffer[k] = d
	}
	if egressBytes > 0 {
		d.egress += egressBytes
	}
	if ingressBytes > 0 {
		d.ingress += ingressBytes
	}
	if classAOps > 0 {
		d.classA += classAOps
	}
	if classBOps > 0 {
		d.classB += classBOps
	}
	s.bufMu.Unlock()

	// Keep cached enforcement view fresh within the 5s cache window.
	s.cacheMu.Lock()
	if c, exists := s.cache[ownerUserID]; exists && c.usage != nil {
		if egressBytes > 0 {
			c.usage.EgressBytes += egressBytes
		}
		if ingressBytes > 0 {
			c.usage.IngressBytes += ingressBytes
			c.usage.CurrentStorageBytes += ingressBytes
		}
		if classAOps > 0 {
			c.usage.ClassAOps += classAOps
		}
		if classBOps > 0 {
			c.usage.ClassBOps += classBOps
		}
	}
	s.cacheMu.Unlock()
}

// Flush drains buffered usage counters into PostgreSQL.
func (s *Service) Flush(ctx context.Context) error {
	s.bufMu.Lock()
	if len(s.buffer) == 0 {
		s.bufMu.Unlock()
		return nil
	}
	drained := s.buffer
	s.buffer = make(map[usageKey]*usageDelta)
	s.bufMu.Unlock()

	rows := make([]model.UsageDaily, 0, len(drained))
	for k, d := range drained {
		var bid *uuid.UUID
		if k.bucketID != uuid.Nil {
			idCopy := k.bucketID
			bid = &idCopy
		}
		rows = append(rows, model.UsageDaily{
			Day:          k.day,
			OrgID:        k.userID,
			BucketID:     bid,
			BucketName:   k.bucketName,
			EgressBytes:  d.egress,
			IngressBytes: d.ingress,
			ClassAOps:    d.classA,
			ClassBOps:    d.classB,
		})
	}
	if err := s.repo.UpsertUsageDailyBatch(ctx, rows); err != nil {
		// Re-queue counters on transient DB failure so usage is not dropped.
		s.bufMu.Lock()
		for k, d := range drained {
			cur, ok := s.buffer[k]
			if !ok {
				s.buffer[k] = d
			} else {
				cur.egress += d.egress
				cur.ingress += d.ingress
				cur.classA += d.classA
				cur.classB += d.classB
			}
		}
		s.bufMu.Unlock()
		return err
	}
	return nil
}

func (s *Service) pendingDeltasForUser(userID uuid.UUID, periodStart, periodEnd string) usageDelta {
	var sum usageDelta
	s.bufMu.Lock()
	for k, d := range s.buffer {
		if k.userID == userID && k.day >= periodStart && k.day <= periodEnd {
			sum.egress += d.egress
			sum.ingress += d.ingress
			sum.classA += d.classA
			sum.classB += d.classB
		}
	}
	s.bufMu.Unlock()
	return sum
}

func (s *Service) isUserAdmin(ctx context.Context, userID uuid.UUID) bool {
	if s.users == nil {
		return false
	}
	u, err := s.users.GetUserByID(ctx, userID)
	if err != nil {
		return false
	}
	return u.Role == model.RoleAdmin
}

func (s *Service) loadEnforcement(ctx context.Context, ownerUserID uuid.UUID) (*cachedEnforcement, error) {
	now := time.Now().UTC()
	period := now.Format("2006-01")

	s.cacheMu.RLock()
	if c, ok := s.cache[ownerUserID]; ok && now.Before(c.expiresAt) && c.period == period {
		acctCopy := *c.acct
		planCopy := *c.acct.Plan
		acctCopy.Plan = &planCopy
		usageCopy := *c.usage
		s.cacheMu.RUnlock()
		return &cachedEnforcement{
			expiresAt: c.expiresAt,
			period:    c.period,
			acct:      &acctCopy,
			usage:     &usageCopy,
		}, nil
	}
	s.cacheMu.RUnlock()

	acct, err := s.repo.EnsureAccount(ctx, ownerUserID, s.isUserAdmin(ctx, ownerUserID))
	if err != nil {
		return nil, err
	}
	start, end := MonthBounds(now)
	usage, err := s.repo.GetUsageSummary(ctx, ownerUserID, start, end)
	if err != nil {
		return nil, err
	}
	pending := s.pendingDeltasForUser(ownerUserID, start, end)
	usage.EgressBytes += pending.egress
	usage.IngressBytes += pending.ingress
	usage.ClassAOps += pending.classA
	usage.ClassBOps += pending.classB

	entry := &cachedEnforcement{
		expiresAt: now.Add(defaultCacheTTL),
		period:    period,
		acct:      acct,
		usage:     usage,
		est:       CalculateCharges(acct.Plan, acct, usage),
	}

	s.cacheMu.Lock()
	s.cache[ownerUserID] = entry
	s.cacheMu.Unlock()

	acctCopy := *acct
	planCopy := *acct.Plan
	acctCopy.Plan = &planCopy
	usageCopy := *usage
	return &cachedEnforcement{
		expiresAt: entry.expiresAt,
		period:    entry.period,
		acct:      &acctCopy,
		usage:     &usageCopy,
	}, nil
}

// CheckAccess enforces suspended account rules and per-plan overage policies.
// accessKind is "read", "write", or "exempt" (Delete* and ListBuckets remain allowed so users can free space).
func (s *Service) CheckAccess(ctx context.Context, ownerUserID uuid.UUID, accessKind string, incomingBytes int64) error {
	if ownerUserID == uuid.Nil || accessKind == "exempt" {
		return nil
	}
	entry, err := s.loadEnforcement(ctx, ownerUserID)
	if err != nil {
		slog.Warn("billing enforcement lookup failed; allowing request", "user_id", ownerUserID, "error", err)
		return nil
	}
	acct := entry.acct
	plan := acct.Plan
	usage := entry.usage

	if acct.Status == model.BillingStatusSuspended {
		return service.ErrPaymentRequired
	}

	var maxPct float64
	updatePct := func(cur, inc int64) {
		if inc > 0 {
			pct := (float64(cur) / float64(inc)) * 100
			if pct > maxPct {
				maxPct = pct
			}
		}
	}

	var exceededMetric string
	if accessKind == "write" {
		if plan.IncludedStorageBytes > 0 && usage.CurrentStorageBytes+incomingBytes > plan.IncludedStorageBytes {
			exceededMetric = "storage"
		}
		if plan.IncludedIngressBytes > 0 && usage.IngressBytes+incomingBytes > plan.IncludedIngressBytes {
			exceededMetric = "ingress"
		}
		if plan.IncludedClassAOps > 0 && usage.ClassAOps >= plan.IncludedClassAOps {
			exceededMetric = "class_a"
		}
		updatePct(usage.CurrentStorageBytes+incomingBytes, plan.IncludedStorageBytes)
		updatePct(usage.IngressBytes+incomingBytes, plan.IncludedIngressBytes)
		updatePct(usage.ClassAOps, plan.IncludedClassAOps)
	} else {
		if plan.IncludedEgressBytes > 0 && usage.EgressBytes >= plan.IncludedEgressBytes {
			exceededMetric = "egress"
		}
		if plan.IncludedClassBOps > 0 && usage.ClassBOps >= plan.IncludedClassBOps {
			exceededMetric = "class_b"
		}
		updatePct(usage.EgressBytes, plan.IncludedEgressBytes)
		updatePct(usage.ClassBOps, plan.IncludedClassBOps)
	}

	period := entry.period
	threshold := float64(acct.AlertThresholdPct)
	if threshold <= 0 {
		threshold = 80
	}

	if exceededMetric != "" {
		if acct.LastExceededPeriod != period {
			if err := s.repo.MarkPeriodAlertSent(ctx, ownerUserID, "exceeded", period); err == nil {
				s.InvalidateCache(ownerUserID)
			}
			s.EmitWebhook(ctx, "billing.limit.exceeded", map[string]any{
				"org_id":  ownerUserID.String(),
				"user_id": ownerUserID.String(),
				"period":  period,
				"metric":  exceededMetric,
				"policy":  EffectivePolicy(plan, acct),
				"plan":    plan.Slug,
			})
			s.notifyAlertAsync(acct, "exceeded", fmt.Sprintf("A métrica %s excedeu a franquia do plano %s no período %s.", exceededMetric, plan.Name, period))
		}
		policy := EffectivePolicy(plan, acct)
		if policy == model.OverageBlock {
			return service.ErrPlanLimitExceeded
		}
		if policy == model.OverageWarn && acct.Status == model.BillingStatusActive {
			if err := s.repo.SetAccountStatus(ctx, ownerUserID, model.BillingStatusWarning); err == nil {
				s.InvalidateCache(ownerUserID)
			}
		}
		return nil
	}

	if maxPct >= threshold && acct.LastWarningPeriod != period {
		if err := s.repo.MarkPeriodAlertSent(ctx, ownerUserID, "warning", period); err == nil {
			s.InvalidateCache(ownerUserID)
		}
		s.EmitWebhook(ctx, "billing.limit.warning", map[string]any{
			"org_id":  ownerUserID.String(),
			"user_id": ownerUserID.String(),
			"period":  period,
			"pct":     math.Round(maxPct*10) / 10,
			"plan":    plan.Slug,
		})
		s.notifyAlertAsync(acct, "warning", fmt.Sprintf("O uso atingiu %.1f%% da franquia do plano %s no período %s.", math.Round(maxPct*10)/10, plan.Name, period))
	}

	return nil
}

func (s *Service) notifyTarget(acct *model.BillingAccount) (email, orgName string) {
	if acct == nil {
		return "", ""
	}
	email = strings.TrimSpace(acct.BillingEmail)
	if email == "" {
		email = strings.TrimSpace(acct.Email)
	}
	orgName = acct.OrgName
	if orgName == "" {
		orgName = acct.CompanyName
	}
	if orgName == "" {
		orgName = acct.Username
	}
	return email, orgName
}

func (s *Service) notifyAlertAsync(acct *model.BillingAccount, kind, detail string) {
	if s.notifier == nil {
		return
	}
	to, orgName := s.notifyTarget(acct)
	if to == "" {
		return
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := s.notifier.SendBillingAlert(ctx, to, orgName, kind, detail); err != nil {
			slog.Warn("billing alert email failed", "to", to, "kind", kind, "err", err)
		}
	}()
}

// ChangePlan switches an organization's billing plan (self-service).
func (s *Service) ChangePlan(ctx context.Context, orgID, planID uuid.UUID, actorID *uuid.UUID, actorName string) (*model.BillingAccount, error) {
	plan, err := s.repo.GetPlanByID(ctx, planID)
	if err != nil {
		return nil, err
	}
	if !plan.IsActive {
		return nil, fmt.Errorf("%w: plano indisponível para contratação", ErrPlanChangeBlocked)
	}
	cur, err := s.repo.EnsureAccount(ctx, orgID, false)
	if err != nil {
		return nil, err
	}
	if cur.Status == model.BillingStatusSuspended || cur.Status == model.BillingStatusPastDue {
		return nil, fmt.Errorf("%w: regularize faturas pendentes antes de alterar o plano", ErrPlanChangeBlocked)
	}
	if cur.Plan != nil && plan.MonthlyPriceCents < cur.Plan.MonthlyPriceCents {
		for _, unpaidStatus := range []string{model.InvoiceStatusOpen, model.InvoiceStatusOverdue} {
			invs, ierr := s.repo.ListInvoices(ctx, &orgID, unpaidStatus, 50)
			if ierr != nil {
				return nil, ierr
			}
			for _, inv := range invs {
				if inv.TotalCents > 0 {
					return nil, fmt.Errorf("%w: existem faturas em aberto; quite-as antes de fazer downgrade", ErrPlanChangeBlocked)
				}
			}
		}
		if plan.OveragePolicy == model.OverageBlock {
			_ = s.Flush(ctx)
			start, end := MonthBounds(time.Now().UTC())
			usage, uerr := s.repo.GetUsageSummary(ctx, orgID, start, end)
			if uerr != nil {
				return nil, uerr
			}
			if usage != nil {
				storageUsed := usage.CurrentStorageBytes
				if usage.PeakStorageBytes > storageUsed {
					storageUsed = usage.PeakStorageBytes
				}
				if (plan.IncludedStorageBytes > 0 && storageUsed > plan.IncludedStorageBytes) ||
					(plan.IncludedEgressBytes > 0 && usage.EgressBytes > plan.IncludedEgressBytes) ||
					(plan.IncludedIngressBytes > 0 && usage.IngressBytes > plan.IncludedIngressBytes) ||
					(plan.IncludedClassAOps > 0 && usage.ClassAOps > plan.IncludedClassAOps) ||
					(plan.IncludedClassBOps > 0 && usage.ClassBOps > plan.IncludedClassBOps) {
					return nil, fmt.Errorf("%w: o uso atual excede os limites do plano selecionado", ErrPlanChangeBlocked)
				}
			}
		}
	}
	acct, err := s.repo.UpdateAccountPlan(ctx, orgID, planID)
	if err != nil {
		return nil, err
	}
	s.InvalidateCache(orgID)
	s.recordAudit(ctx, actorID, actorName, "billing.plan.changed", map[string]any{
		"org_id":    orgID.String(),
		"plan_id":   plan.ID.String(),
		"plan_slug": plan.Slug,
		"plan_name": plan.Name,
	})
	return acct, nil
}

// ParsePeriodMonth parses "YYYY-MM" into inclusive start and end YYYY-MM-DD bounds.
func ParsePeriodMonth(periodMonth string) (start, end, normalized string, err error) {
	periodMonth = strings.TrimSpace(periodMonth)
	var t time.Time
	if periodMonth == "" {
		t = time.Now().UTC()
	} else {
		t, err = time.Parse("2006-01", periodMonth)
		if err != nil {
			return "", "", "", fmt.Errorf("%w: %q (use YYYY-MM)", ErrInvalidPeriod, periodMonth)
		}
	}
	start, end = MonthBounds(t)
	return start, end, t.Format("2006-01"), nil
}

// EstimateForUser flushes pending usage and returns the account, usage summary, and live cost estimate.
func (s *Service) EstimateForUser(ctx context.Context, userID uuid.UUID, periodMonth string) (*model.BillingAccount, *model.UsageSummary, *model.BillingEstimate, error) {
	_ = s.Flush(ctx)
	start, end, _, err := ParsePeriodMonth(periodMonth)
	if err != nil {
		return nil, nil, nil, err
	}
	acct, err := s.repo.EnsureAccount(ctx, userID, s.isUserAdmin(ctx, userID))
	if err != nil {
		return nil, nil, nil, err
	}
	usage, err := s.repo.GetUsageSummary(ctx, userID, start, end)
	if err != nil {
		return nil, nil, nil, err
	}
	est := CalculateCharges(acct.Plan, acct, usage)
	return acct, usage, est, nil
}

// RunSnapshot records a point-in-time storage sample across all buckets.
func (s *Service) RunSnapshot(ctx context.Context, hours float64) (int, error) {
	day := time.Now().UTC().Format("2006-01-02")
	n, err := s.repo.RecordStorageSnapshot(ctx, day, hours)
	if err == nil {
		s.InvalidateAll()
	}
	return n, err
}

// GenerateInvoiceForUser creates a monthly invoice for the given organization/user ID and period ("YYYY-MM").
func (s *Service) GenerateInvoiceForUser(ctx context.Context, orgID uuid.UUID, periodMonth string, actorID *uuid.UUID, actorName string) (*model.BillingInvoice, error) {
	if err := s.Flush(ctx); err != nil {
		return nil, err
	}
	start, end, norm, err := ParsePeriodMonth(periodMonth)
	if err != nil {
		return nil, err
	}
	acct, err := s.repo.EnsureAccount(ctx, orgID, s.isUserAdmin(ctx, orgID))
	if err != nil {
		return nil, err
	}
	usage, err := s.repo.GetUsageSummary(ctx, orgID, start, end)
	if err != nil {
		return nil, err
	}
	est := CalculateCharges(acct.Plan, acct, usage)

	payloadBytes, _ := json.Marshal(map[string]any{
		"usage":    usage,
		"estimate": est,
	})

	dueDays := s.cfg.BillingDueDays
	if dueDays <= 0 {
		dueDays = 10
	}
	planID := acct.Plan.ID
	inv := &model.BillingInvoice{
		ID:                   uuid.New(),
		OrgID:                orgID,
		UserID:               acct.UserID,
		PlanID:               &planID,
		PlanName:             acct.Plan.Name,
		PeriodStart:          start,
		PeriodEnd:            end,
		Currency:             est.Currency,
		BaseCents:            est.BaseCents,
		StorageOverageCents:  est.StorageOverageCents,
		EgressOverageCents:   est.EgressOverageCents,
		IngressOverageCents:  est.IngressOverageCents,
		RequestsOverageCents: est.RequestsOverageCents,
		UsageSummaryJSON:     json.RawMessage(payloadBytes),
		DueAt:                time.Now().UTC().Add(time.Duration(dueDays) * 24 * time.Hour),
	}

	if err := s.repo.CreateInvoice(ctx, inv, true, actorID); err != nil {
		return nil, err
	}
	full, err := s.repo.GetInvoice(ctx, inv.ID)
	if err != nil {
		full = inv
	}
	s.InvalidateCache(orgID)
	s.recordAudit(ctx, actorID, actorName, "billing.invoice.generated", map[string]any{
		"invoice_id":     full.ID.String(),
		"invoice_number": full.InvoiceNumber,
		"org_id":         orgID.String(),
		"user_id":        acct.UserID.String(),
		"period":         norm,
		"total_cents":    full.TotalCents,
		"status":         full.Status,
	})
	s.EmitWebhook(ctx, "billing.invoice.created", map[string]any{
		"invoice_id":     full.ID.String(),
		"invoice_number": full.InvoiceNumber,
		"org_id":         orgID.String(),
		"user_id":        acct.UserID.String(),
		"period":         norm,
		"total_cents":    full.TotalCents,
		"status":         full.Status,
		"due_at":         full.DueAt.Format(time.RFC3339),
	})
	if s.notifier != nil && full.TotalCents > 0 {
		if to, orgName := s.notifyTarget(acct); to != "" {
			invURL := s.cfg.ConsolePublicURL + "/?view=billing"
			totalStr := FormatBRL(full.TotalCents)
			dueStr := full.DueAt.Format("02/01/2006")
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				mctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				if err := s.notifier.SendInvoiceCreated(mctx, to, orgName, full.InvoiceNumber, totalStr, dueStr, invURL); err != nil {
					slog.Warn("invoice created email failed", "to", to, "err", err)
				}
			}()
		}
	}
	return full, nil
}

// GenerateInvoicesForMonth generates missing invoices for every organization account in the requested month ("YYYY-MM").
func (s *Service) GenerateInvoicesForMonth(ctx context.Context, periodMonth string, actorID *uuid.UUID, actorName string) (created []model.BillingInvoice, skipped int, err error) {
	if _, _, _, err := ParsePeriodMonth(periodMonth); err != nil {
		return nil, 0, err
	}
	accounts, err := s.repo.ListAccounts(ctx)
	if err != nil {
		return nil, 0, err
	}
	created = make([]model.BillingInvoice, 0)
	var firstErr error
	for _, acct := range accounts {
		targetID := acct.OrgID
		if targetID == uuid.Nil {
			targetID = acct.UserID
		}
		inv, err := s.GenerateInvoiceForUser(ctx, targetID, periodMonth, actorID, actorName)
		if errors.Is(err, repo.ErrAlreadyExists) {
			skipped++
			continue
		}
		if err != nil {
			slog.Warn("falha ao gerar fatura para conta", "org_id", targetID.String(), "period", periodMonth, "err", err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		created = append(created, *inv)
	}
	return created, skipped, firstErr
}

// MarkInvoicePaid settles an open or overdue invoice and reactivates the account if no overdue invoices remain.
func (s *Service) MarkInvoicePaid(ctx context.Context, id uuid.UUID, method, ref, notes string, paidAt time.Time, actorID *uuid.UUID, actorName string) (*model.BillingInvoice, error) {
	inv, err := s.repo.MarkInvoicePaid(ctx, id, method, ref, notes, paidAt)
	if err != nil {
		return nil, err
	}
	orgID := inv.OrgID
	if orgID == uuid.Nil {
		orgID = inv.UserID
	}
	s.reconcileAccountAfterSettlement(ctx, orgID)
	s.InvalidateCache(orgID)
	s.recordAudit(ctx, actorID, actorName, "billing.invoice.paid", map[string]any{
		"invoice_id":     inv.ID.String(),
		"invoice_number": inv.InvoiceNumber,
		"org_id":         orgID.String(),
		"user_id":        inv.UserID.String(),
		"payment_method": inv.PaymentMethod,
		"payment_ref":    inv.PaymentRef,
		"total_cents":    inv.TotalCents,
	})
	s.EmitWebhook(ctx, "billing.invoice.paid", map[string]any{
		"invoice_id":     inv.ID.String(),
		"invoice_number": inv.InvoiceNumber,
		"org_id":         orgID.String(),
		"user_id":        inv.UserID.String(),
		"total_cents":    inv.TotalCents,
		"payment_method": inv.PaymentMethod,
		"paid_at":        inv.PaidAt,
	})
	if s.notifier != nil {
		to := strings.TrimSpace(inv.BillingEmail)
		if to == "" {
			to = strings.TrimSpace(inv.Email)
		}
		orgName := inv.OrgName
		if orgName == "" {
			orgName = inv.Username
		}
		if to != "" {
			totalStr := FormatBRL(inv.TotalCents)
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				mctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				if err := s.notifier.SendInvoicePaid(mctx, to, orgName, inv.InvoiceNumber, totalStr, inv.PaymentMethod); err != nil {
					slog.Warn("invoice paid email failed", "to", to, "err", err)
				}
			}()
		}
	}
	return inv, nil
}

// VoidInvoice cancels an open or overdue invoice, refunds applied credits, and reconciles account status.
func (s *Service) VoidInvoice(ctx context.Context, id uuid.UUID, notes string, actorID *uuid.UUID, actorName string) (*model.BillingInvoice, error) {
	inv, err := s.repo.VoidInvoice(ctx, id, notes, actorID)
	if err != nil {
		return nil, err
	}
	orgID := inv.OrgID
	if orgID == uuid.Nil {
		orgID = inv.UserID
	}
	s.reconcileAccountAfterSettlement(ctx, orgID)
	s.InvalidateCache(orgID)
	s.recordAudit(ctx, actorID, actorName, "billing.invoice.voided", map[string]any{
		"invoice_id":     inv.ID.String(),
		"invoice_number": inv.InvoiceNumber,
		"org_id":         orgID.String(),
		"user_id":        inv.UserID.String(),
		"notes":          notes,
	})
	return inv, nil
}

// ReopenRefundedInvoice reopens a previously paid invoice after a gateway refund and invalidates billing cache.
func (s *Service) ReopenRefundedInvoice(ctx context.Context, id uuid.UUID, notes string) (*model.BillingInvoice, error) {
	inv, err := s.repo.ReopenRefundedInvoice(ctx, id, notes)
	if err != nil {
		return nil, err
	}
	orgID := inv.OrgID
	if orgID == uuid.Nil {
		orgID = inv.UserID
	}
	s.InvalidateCache(orgID)
	s.recordAudit(ctx, nil, "payment-webhook", "billing.invoice.refunded", map[string]any{
		"invoice_id":     inv.ID.String(),
		"invoice_number": inv.InvoiceNumber,
		"org_id":         orgID.String(),
		"notes":          notes,
	})
	return inv, nil
}

func (s *Service) reconcileAccountAfterSettlement(ctx context.Context, orgID uuid.UUID) {
	overdue, err := s.repo.ListUsersWithOverdueInvoices(ctx)
	if err != nil {
		return
	}
	if _, stillOverdue := overdue[orgID]; stillOverdue {
		return
	}
	acct, err := s.repo.GetAccount(ctx, orgID)
	if err != nil {
		return
	}
	if acct.Status == model.BillingStatusPastDue || acct.Status == model.BillingStatusSuspended {
		_ = s.repo.SetAccountStatus(ctx, orgID, model.BillingStatusActive)
	}
}

// RunOverdueCheck marks expired open invoices as overdue, enforces grace periods/suspension, and closes previous month on day 1.
func (s *Service) RunOverdueCheck(ctx context.Context, now time.Time) (markedOverdue int, suspended int, err error) {
	overdueIDs, err := s.repo.MarkOverdueInvoices(ctx, now)
	if err != nil {
		return 0, 0, err
	}
	markedOverdue = len(overdueIDs)
	for _, id := range overdueIDs {
		if inv, err := s.repo.GetInvoice(ctx, id); err == nil {
			s.EmitWebhook(ctx, "billing.invoice.overdue", map[string]any{
				"invoice_id":     inv.ID.String(),
				"invoice_number": inv.InvoiceNumber,
				"org_id":         inv.OrgID.String(),
				"user_id":        inv.UserID.String(),
				"total_cents":    inv.TotalCents,
				"due_at":         inv.DueAt.Format(time.RFC3339),
			})
		}
	}

	overdueByOrg, err := s.repo.ListUsersWithOverdueInvoices(ctx)
	if err != nil {
		return markedOverdue, 0, err
	}
	for oid, earliestDue := range overdueByOrg {
		acct, err := s.repo.GetAccount(ctx, oid)
		if err != nil || acct.Plan == nil {
			continue
		}
		grace := time.Duration(acct.Plan.GracePeriodDays) * 24 * time.Hour
		if acct.Plan.BlockOnOverdue && now.After(earliestDue.Add(grace)) {
			if acct.Status != model.BillingStatusSuspended {
				if err := s.repo.SetAccountStatus(ctx, oid, model.BillingStatusSuspended); err == nil {
					suspended++
					s.InvalidateCache(oid)
					s.recordAudit(ctx, nil, "billing-worker", "billing.account.suspended", map[string]any{
						"org_id":       oid.String(),
						"earliest_due": earliestDue.Format(time.RFC3339),
					})
					s.EmitWebhook(ctx, "billing.account.suspended", map[string]any{
						"org_id":       oid.String(),
						"user_id":      acct.UserID.String(),
						"earliest_due": earliestDue.Format(time.RFC3339),
					})
					s.notifyAlertAsync(acct, "suspended", fmt.Sprintf("A conta foi suspensa devido a fatura vencida desde %s.", earliestDue.Format("02/01/2006")))
				}
			}
		} else if acct.Status == model.BillingStatusActive || acct.Status == model.BillingStatusWarning {
			if err := s.repo.SetAccountStatus(ctx, oid, model.BillingStatusPastDue); err == nil {
				s.InvalidateCache(oid)
			}
		}
	}

	if now.UTC().Day() <= 5 {
		prevMonth := now.UTC().AddDate(0, -1, 0).Format("2006-01")
		if _, _, genErr := s.GenerateInvoicesForMonth(ctx, prevMonth, nil, "billing-worker"); genErr != nil {
			slog.Warn("billing auto-invoicing failed", "month", prevMonth, "err", genErr)
		}
	}

	return markedOverdue, suspended, nil
}

func (s *Service) recordAudit(ctx context.Context, actorID *uuid.UUID, actorName, action string, details map[string]any) {
	if s.audit == nil {
		return
	}
	if actorName == "" {
		actorName = "system"
	}
	_ = s.audit.InsertAuditLog(ctx, &model.AuditLog{
		ActorUserID:   actorID,
		ActorUsername: actorName,
		Source:        model.AuditSourceBilling,
		Action:        action,
		StatusCode:    200,
		Details:       details,
	})
}

const (
	maxWebhookResponseBytes = 4096
	maxWebhookErrorBytes    = 1024
)

type webhookTarget struct {
	id         string
	url        string
	secret     string
	decryptErr string
	events     []string
}

func webhookMatches(patterns []string, event string) bool {
	if len(patterns) == 0 {
		return true
	}
	for _, p := range patterns {
		p = strings.TrimSpace(p)
		if p == "*" || p == event {
			return true
		}
		if strings.HasSuffix(p, "*") && strings.HasPrefix(event, strings.TrimSuffix(p, "*")) {
			return true
		}
	}
	return false
}

// EmitWebhook delivers HMAC-SHA256 signed billing events asynchronously to configured webhooks.
func (s *Service) EmitWebhook(ctx context.Context, eventType string, payload map[string]any) {
	var targets []webhookTarget
	if s.cfg != nil && s.cfg.BillingWebhookURL != "" {
		targets = append(targets, webhookTarget{
			id:     "env",
			url:    s.cfg.BillingWebhookURL,
			secret: s.cfg.BillingWebhookSecret,
			events: []string{"*"},
		})
	}
	if hooks, err := s.repo.ListWebhooks(ctx, true); err == nil {
		for _, h := range hooks {
			if !webhookMatches(h.Events, eventType) {
				continue
			}
			sec := ""
			decErr := ""
			if h.SecretEnc != "" {
				if s.cipher == nil {
					decErr = "cipher indisponível para descriptografar segredo do webhook"
				} else if plain, err := s.cipher.Decrypt(h.SecretEnc); err == nil {
					sec = plain
				} else {
					decErr = "falha ao descriptografar segredo do webhook"
				}
			}
			targets = append(targets, webhookTarget{
				id:         h.ID.String(),
				url:        h.URL,
				secret:     sec,
				decryptErr: decErr,
				events:     h.Events,
			})
		}
	}
	if len(targets) == 0 {
		return
	}

	envelope := map[string]any{
		"event":     eventType,
		"timestamp": time.Now().UTC().Format(time.RFC3339),
		"data":      payload,
		"event_id":  uuid.NewString(),
	}
	body, err := json.Marshal(envelope)
	if err != nil {
		return
	}

	for _, t := range targets {
		target := t
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.deliverWithRetry(target, eventType, body)
		}()
	}
}

// RetryWebhookDelivery re-sends a recorded billing webhook delivery synchronously using the webhook's current configuration and secret.
func (s *Service) RetryWebhookDelivery(ctx context.Context, original *model.WebhookDelivery) (*model.WebhookDelivery, error) {
	if original == nil || original.Kind != model.WebhookKindBilling {
		return nil, repo.ErrNotFound
	}
	var target webhookTarget
	switch original.WebhookID {
	case "env":
		if s.cfg == nil || strings.TrimSpace(s.cfg.BillingWebhookURL) == "" {
			return nil, repo.ErrNotFound
		}
		target = webhookTarget{
			id:     "env",
			url:    strings.TrimSpace(s.cfg.BillingWebhookURL),
			secret: s.cfg.BillingWebhookSecret,
		}
	default:
		whID, err := uuid.Parse(original.WebhookID)
		if err != nil {
			return nil, repo.ErrNotFound
		}
		h, err := s.repo.GetWebhook(ctx, whID)
		if err != nil {
			return nil, err
		}
		sec := ""
		decErr := ""
		if h.SecretEnc != "" {
			if s.cipher == nil {
				decErr = "cipher indisponível para descriptografar segredo do webhook"
			} else if plain, err := s.cipher.Decrypt(h.SecretEnc); err == nil {
				sec = plain
			} else {
				decErr = "falha ao descriptografar segredo do webhook"
			}
		}
		target = webhookTarget{
			id:         h.ID.String(),
			url:        h.URL,
			secret:     sec,
			decryptErr: decErr,
		}
	}

	origID := original.ID
	delivery := s.executeWebhookDelivery(ctx, target, original.EventName, original.PayloadJSON, []time.Duration{0}, &origID, false)
	return delivery, nil
}

func (s *Service) deliverWithRetry(target webhookTarget, eventType string, body []byte) {
	backoffs := []time.Duration{0, 200 * time.Millisecond, 600 * time.Millisecond}
	s.executeWebhookDelivery(context.Background(), target, eventType, body, backoffs, nil, true)
}

func (s *Service) executeWebhookDelivery(
	ctx context.Context,
	target webhookTarget,
	eventType string,
	body []byte,
	backoffs []time.Duration,
	retriedFromID *uuid.UUID,
	respectStopCh bool,
) *model.WebhookDelivery {
	start := time.Now()
	delivery := &model.WebhookDelivery{
		ID:            uuid.New(),
		Kind:          model.WebhookKindBilling,
		WebhookID:     target.id,
		EventName:     eventType,
		TargetURL:     target.url,
		PayloadJSON:   append(json.RawMessage(nil), body...),
		Status:        model.WebhookDeliveryFailed,
		Attempts:      0,
		RetriedFromID: retriedFromID,
		CreatedAt:     start.UTC(),
	}

	persist := func() *model.WebhookDelivery {
		delivery.DurationMS = time.Since(start).Milliseconds()
		if s.deliveries != nil {
			recCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := s.deliveries.InsertDelivery(recCtx, delivery); err != nil {
				slog.Warn("falha ao registrar entrega de webhook de cobrança", "url", target.url, "err", err)
			}
		}
		return delivery
	}

	allowPrivate := s.cfg != nil && s.cfg.AllowPrivateTargets
	if err := netutil.ValidateExternalURL(target.url, allowPrivate); err != nil {
		slog.Warn("billing webhook blocked by SSRF policy", "url", target.url, "error", err)
		delivery.ErrorMessage = sanitizeWebhookText("bloqueado por política SSRF: "+err.Error(), maxWebhookErrorBytes)
		return persist()
	}
	if target.decryptErr != "" {
		slog.Warn("billing webhook secret decrypt failed", "webhook_id", target.id, "error", target.decryptErr)
		delivery.ErrorMessage = target.decryptErr
		return persist()
	}

	var sig string
	if target.secret != "" {
		mac := hmac.New(sha256.New, []byte(target.secret))
		mac.Write(body)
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
			if respectStopCh {
				select {
				case <-s.stopCh:
					timer.Stop()
					delivery.ErrorMessage = "serviço de cobrança encerrado antes da conclusão das tentativas"
					return persist()
				case <-ctx.Done():
					timer.Stop()
					delivery.ErrorMessage = sanitizeWebhookText(ctx.Err().Error(), maxWebhookErrorBytes)
					return persist()
				case <-timer.C:
				}
			} else {
				select {
				case <-ctx.Done():
					timer.Stop()
					delivery.ErrorMessage = sanitizeWebhookText(ctx.Err().Error(), maxWebhookErrorBytes)
					return persist()
				case <-timer.C:
				}
			}
		}
		delivery.Attempts++

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.url, bytes.NewReader(body))
		if err != nil {
			slog.Warn("billing webhook invalid url", "url", target.url, "error", err)
			delivery.HTTPStatus = 0
			delivery.ResponseBody = ""
			delivery.ErrorMessage = sanitizeWebhookText(err.Error(), maxWebhookErrorBytes)
			return persist()
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "kloud-webhooks/1.0")
		req.Header.Set("X-Kloud-Event", eventType)
		if sig != "" {
			req.Header.Set("X-Kloud-Signature-256", sig)
		}
		resp, err := s.httpClient.Do(req)
		if err == nil {
			respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, maxWebhookResponseBytes))
			_ = resp.Body.Close()
			delivery.HTTPStatus = resp.StatusCode
			delivery.ResponseBody = sanitizeWebhookText(string(respBytes), maxWebhookResponseBytes)
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				delivery.Status = model.WebhookDeliverySuccess
				delivery.ErrorMessage = ""
				return persist()
			}
			delivery.ErrorMessage = fmt.Sprintf("HTTP %d", resp.StatusCode)
			slog.Warn("billing webhook non-2xx", "url", target.url, "event", eventType, "status", resp.StatusCode, "attempt", attempt+1)
		} else {
			delivery.HTTPStatus = 0
			delivery.ResponseBody = ""
			delivery.ErrorMessage = sanitizeWebhookText(err.Error(), maxWebhookErrorBytes)
			slog.Warn("billing webhook delivery failed", "url", target.url, "event", eventType, "attempt", attempt+1, "error", err)
		}
	}
	return persist()
}

func sanitizeWebhookText(s string, maxBytes int) string {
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
