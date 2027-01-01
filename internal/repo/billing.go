package repo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"math"
	"strings"
	"time"

	"github.com/davidkukert/kloud/internal/model"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const GiB = int64(1024 * 1024 * 1024)

var (
	ErrPlanInUse           = errors.New("plan is assigned to accounts")
	ErrInsufficientCredits = errors.New("insufficient credit balance")
)

// BillingRepo manages plans, billing accounts, daily usage rollups, invoices, credit ledger, and billing webhooks.
type BillingRepo struct {
	pool *pgxpool.Pool
}

func NewBillingRepo(pool *pgxpool.Pool) *BillingRepo {
	return &BillingRepo{pool: pool}
}

// SeedDefaultPlans ensures the default BRL plans (free, pro, enterprise) exist without overwriting customizations.
func (r *BillingRepo) SeedDefaultPlans(ctx context.Context) error {
	plans := []model.BillingPlan{
		{
			ID:                       uuid.New(),
			Slug:                     "free",
			Name:                     "Gratuito",
			Description:              "Ideal para testes, backups pessoais e projetos iniciais.",
			Currency:                 "BRL",
			MonthlyPriceCents:        0,
			IncludedStorageBytes:     5 * GiB,
			IncludedEgressBytes:      20 * GiB,
			IncludedIngressBytes:     0,
			IncludedClassAOps:        100_000,
			IncludedClassBOps:        1_000_000,
			OverageStorageCentsPerGB: 0,
			OverageEgressCentsPerGB:  0,
			OverageIngressCentsPerGB: 0,
			OverageClassACentsPer10k: 0,
			OverageClassBCentsPer10k: 0,
			OveragePolicy:            model.OverageBlock,
			BlockOnOverdue:           true,
			GracePeriodDays:          5,
			IsActive:                 true,
			IsDefault:                true,
		},
		{
			ID:                       uuid.New(),
			Slug:                     "pro",
			Name:                     "Pro",
			Description:              "Para aplicações em produção com franquia generosa e excedente sob demanda.",
			Currency:                 "BRL",
			MonthlyPriceCents:        4990,
			IncludedStorageBytes:     250 * GiB,
			IncludedEgressBytes:      1024 * GiB,
			IncludedIngressBytes:     0,
			IncludedClassAOps:        1_000_000,
			IncludedClassBOps:        10_000_000,
			OverageStorageCentsPerGB: 15,
			OverageEgressCentsPerGB:  45,
			OverageIngressCentsPerGB: 0,
			OverageClassACentsPer10k: 25,
			OverageClassBCentsPer10k: 5,
			OveragePolicy:            model.OverageCharge,
			BlockOnOverdue:           true,
			GracePeriodDays:          5,
			IsActive:                 true,
			IsDefault:                false,
		},
		{
			ID:                       uuid.New(),
			Slug:                     "enterprise",
			Name:                     "Enterprise",
			Description:              "Alta escala com tarifas reduzidas e carência estendida.",
			Currency:                 "BRL",
			MonthlyPriceCents:        29900,
			IncludedStorageBytes:     2048 * GiB,
			IncludedEgressBytes:      10240 * GiB,
			IncludedIngressBytes:     0,
			IncludedClassAOps:        10_000_000,
			IncludedClassBOps:        100_000_000,
			OverageStorageCentsPerGB: 10,
			OverageEgressCentsPerGB:  30,
			OverageIngressCentsPerGB: 0,
			OverageClassACentsPer10k: 15,
			OverageClassBCentsPer10k: 3,
			OveragePolicy:            model.OverageCharge,
			BlockOnOverdue:           false,
			GracePeriodDays:          15,
			IsActive:                 true,
			IsDefault:                false,
		},
	}

	for _, p := range plans {
		_, err := r.pool.Exec(ctx, `
			INSERT INTO billing_plans (
				id, slug, name, description, currency, monthly_price_cents,
				included_storage_bytes, included_egress_bytes, included_ingress_bytes,
				included_class_a_ops, included_class_b_ops,
				overage_storage_cents_per_gb, overage_egress_cents_per_gb, overage_ingress_cents_per_gb,
				overage_class_a_cents_per_10k, overage_class_b_cents_per_10k,
				overage_policy, block_on_overdue, grace_period_days, is_active, is_default
			) VALUES (
				$1, $2, $3, $4, $5, $6,
				$7, $8, $9,
				$10, $11,
				$12, $13, $14,
				$15, $16,
				$17, $18, $19, $20, $21
			)
			ON CONFLICT (slug) DO NOTHING
		`,
			p.ID, p.Slug, p.Name, p.Description, p.Currency, p.MonthlyPriceCents,
			p.IncludedStorageBytes, p.IncludedEgressBytes, p.IncludedIngressBytes,
			p.IncludedClassAOps, p.IncludedClassBOps,
			p.OverageStorageCentsPerGB, p.OverageEgressCentsPerGB, p.OverageIngressCentsPerGB,
			p.OverageClassACentsPer10k, p.OverageClassBCentsPer10k,
			p.OveragePolicy, p.BlockOnOverdue, p.GracePeriodDays, p.IsActive, p.IsDefault,
		)
		if err != nil {
			return err
		}
	}
	return nil
}

const planColumns = `
	id, slug, name, description, currency, monthly_price_cents,
	included_storage_bytes, included_egress_bytes, included_ingress_bytes,
	included_class_a_ops, included_class_b_ops,
	overage_storage_cents_per_gb, overage_egress_cents_per_gb, overage_ingress_cents_per_gb,
	overage_class_a_cents_per_10k, overage_class_b_cents_per_10k,
	overage_policy, block_on_overdue, grace_period_days, is_active, is_default,
	created_at, updated_at
`

func scanPlan(row pgx.Row) (*model.BillingPlan, error) {
	var p model.BillingPlan
	err := row.Scan(
		&p.ID, &p.Slug, &p.Name, &p.Description, &p.Currency, &p.MonthlyPriceCents,
		&p.IncludedStorageBytes, &p.IncludedEgressBytes, &p.IncludedIngressBytes,
		&p.IncludedClassAOps, &p.IncludedClassBOps,
		&p.OverageStorageCentsPerGB, &p.OverageEgressCentsPerGB, &p.OverageIngressCentsPerGB,
		&p.OverageClassACentsPer10k, &p.OverageClassBCentsPer10k,
		&p.OveragePolicy, &p.BlockOnOverdue, &p.GracePeriodDays, &p.IsActive, &p.IsDefault,
		&p.CreatedAt, &p.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

func (r *BillingRepo) ListPlans(ctx context.Context, includeInactive bool) ([]model.BillingPlan, error) {
	q := `SELECT ` + planColumns + ` FROM billing_plans`
	if !includeInactive {
		q += ` WHERE is_active = true`
	}
	q += ` ORDER BY monthly_price_cents ASC, name ASC`

	rows, err := r.pool.Query(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]model.BillingPlan, 0)
	for rows.Next() {
		p, err := scanPlan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

func (r *BillingRepo) GetPlanByID(ctx context.Context, id uuid.UUID) (*model.BillingPlan, error) {
	return scanPlan(r.pool.QueryRow(ctx, `SELECT `+planColumns+` FROM billing_plans WHERE id = $1`, id))
}

func (r *BillingRepo) GetPlanBySlug(ctx context.Context, slug string) (*model.BillingPlan, error) {
	return scanPlan(r.pool.QueryRow(ctx, `SELECT `+planColumns+` FROM billing_plans WHERE slug = $1`, slug))
}

func (r *BillingRepo) GetDefaultPlan(ctx context.Context) (*model.BillingPlan, error) {
	p, err := scanPlan(r.pool.QueryRow(ctx, `
		SELECT `+planColumns+` FROM billing_plans
		WHERE is_default = true
		ORDER BY updated_at DESC
		LIMIT 1
	`))
	if errors.Is(err, ErrNotFound) {
		return scanPlan(r.pool.QueryRow(ctx, `
			SELECT `+planColumns+` FROM billing_plans
			ORDER BY monthly_price_cents ASC
			LIMIT 1
		`))
	}
	return p, err
}

func (r *BillingRepo) CreatePlan(ctx context.Context, p *model.BillingPlan) error {
	if p.ID == uuid.Nil {
		p.ID = uuid.New()
	}
	if p.Currency == "" {
		p.Currency = "BRL"
	}
	if p.OveragePolicy == "" {
		p.OveragePolicy = model.OverageCharge
	}

	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if p.IsDefault {
		if _, err := tx.Exec(ctx, `UPDATE billing_plans SET is_default = false WHERE is_default = true`); err != nil {
			return err
		}
	}

	err = tx.QueryRow(ctx, `
		INSERT INTO billing_plans (
			id, slug, name, description, currency, monthly_price_cents,
			included_storage_bytes, included_egress_bytes, included_ingress_bytes,
			included_class_a_ops, included_class_b_ops,
			overage_storage_cents_per_gb, overage_egress_cents_per_gb, overage_ingress_cents_per_gb,
			overage_class_a_cents_per_10k, overage_class_b_cents_per_10k,
			overage_policy, block_on_overdue, grace_period_days, is_active, is_default
		) VALUES (
			$1, $2, $3, $4, $5, $6,
			$7, $8, $9,
			$10, $11,
			$12, $13, $14,
			$15, $16,
			$17, $18, $19, $20, $21
		)
		RETURNING created_at, updated_at
	`,
		p.ID, p.Slug, p.Name, p.Description, p.Currency, p.MonthlyPriceCents,
		p.IncludedStorageBytes, p.IncludedEgressBytes, p.IncludedIngressBytes,
		p.IncludedClassAOps, p.IncludedClassBOps,
		p.OverageStorageCentsPerGB, p.OverageEgressCentsPerGB, p.OverageIngressCentsPerGB,
		p.OverageClassACentsPer10k, p.OverageClassBCentsPer10k,
		p.OveragePolicy, p.BlockOnOverdue, p.GracePeriodDays, p.IsActive, p.IsDefault,
	).Scan(&p.CreatedAt, &p.UpdatedAt)
	if isUniqueViolation(err) {
		return ErrAlreadyExists
	}
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (r *BillingRepo) UpdatePlan(ctx context.Context, p *model.BillingPlan) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if p.IsDefault {
		if _, err := tx.Exec(ctx, `UPDATE billing_plans SET is_default = false WHERE is_default = true AND id <> $1`, p.ID); err != nil {
			return err
		}
	}

	err = tx.QueryRow(ctx, `
		UPDATE billing_plans SET
			slug = $2,
			name = $3,
			description = $4,
			currency = $5,
			monthly_price_cents = $6,
			included_storage_bytes = $7,
			included_egress_bytes = $8,
			included_ingress_bytes = $9,
			included_class_a_ops = $10,
			included_class_b_ops = $11,
			overage_storage_cents_per_gb = $12,
			overage_egress_cents_per_gb = $13,
			overage_ingress_cents_per_gb = $14,
			overage_class_a_cents_per_10k = $15,
			overage_class_b_cents_per_10k = $16,
			overage_policy = $17,
			block_on_overdue = $18,
			grace_period_days = $19,
			is_active = $20,
			is_default = $21,
			updated_at = NOW()
		WHERE id = $1
		RETURNING created_at, updated_at
	`,
		p.ID, p.Slug, p.Name, p.Description, p.Currency, p.MonthlyPriceCents,
		p.IncludedStorageBytes, p.IncludedEgressBytes, p.IncludedIngressBytes,
		p.IncludedClassAOps, p.IncludedClassBOps,
		p.OverageStorageCentsPerGB, p.OverageEgressCentsPerGB, p.OverageIngressCentsPerGB,
		p.OverageClassACentsPer10k, p.OverageClassBCentsPer10k,
		p.OveragePolicy, p.BlockOnOverdue, p.GracePeriodDays, p.IsActive, p.IsDefault,
	).Scan(&p.CreatedAt, &p.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if isUniqueViolation(err) {
		return ErrAlreadyExists
	}
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (r *BillingRepo) DeletePlan(ctx context.Context, id uuid.UUID) error {
	var inUse bool
	if err := r.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM billing_accounts WHERE plan_id = $1)`, id).Scan(&inUse); err != nil {
		return err
	}
	if inUse {
		return ErrPlanInUse
	}
	tag, err := r.pool.Exec(ctx, `DELETE FROM billing_plans WHERE id = $1`, id)
	if isForeignKeyViolation(err) {
		return ErrPlanInUse
	}
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

const accountJoinSelect = `
	SELECT
		a.org_id, o.name, o.slug, o.is_personal, o.owner_user_id, u.username, u.email, a.plan_id, a.status, a.credit_balance_cents,
		a.billing_email, a.tax_id, a.company_name, a.alert_threshold_pct,
		a.custom_overage_policy, a.last_warning_period, a.last_exceeded_period, a.updated_at,
		p.id, p.slug, p.name, p.description, p.currency, p.monthly_price_cents,
		p.included_storage_bytes, p.included_egress_bytes, p.included_ingress_bytes,
		p.included_class_a_ops, p.included_class_b_ops,
		p.overage_storage_cents_per_gb, p.overage_egress_cents_per_gb, p.overage_ingress_cents_per_gb,
		p.overage_class_a_cents_per_10k, p.overage_class_b_cents_per_10k,
		p.overage_policy, p.block_on_overdue, p.grace_period_days, p.is_active, p.is_default,
		p.created_at, p.updated_at
	FROM billing_accounts a
	JOIN organizations o ON o.id = a.org_id
	JOIN users u ON u.id = o.owner_user_id
	JOIN billing_plans p ON p.id = a.plan_id
`

func scanAccount(row pgx.Row) (*model.BillingAccount, error) {
	var a model.BillingAccount
	var p model.BillingPlan
	err := row.Scan(
		&a.OrgID, &a.OrgName, &a.OrgSlug, &a.IsPersonal, &a.UserID, &a.Username, &a.Email, &a.PlanID, &a.Status, &a.CreditBalanceCents,
		&a.BillingEmail, &a.TaxID, &a.CompanyName, &a.AlertThresholdPct,
		&a.CustomOveragePolicy, &a.LastWarningPeriod, &a.LastExceededPeriod, &a.UpdatedAt,
		&p.ID, &p.Slug, &p.Name, &p.Description, &p.Currency, &p.MonthlyPriceCents,
		&p.IncludedStorageBytes, &p.IncludedEgressBytes, &p.IncludedIngressBytes,
		&p.IncludedClassAOps, &p.IncludedClassBOps,
		&p.OverageStorageCentsPerGB, &p.OverageEgressCentsPerGB, &p.OverageIngressCentsPerGB,
		&p.OverageClassACentsPer10k, &p.OverageClassBCentsPer10k,
		&p.OveragePolicy, &p.BlockOnOverdue, &p.GracePeriodDays, &p.IsActive, &p.IsDefault,
		&p.CreatedAt, &p.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	a.Plan = &p
	if a.CustomOveragePolicy != "" {
		a.EffectiveOveragePolicy = a.CustomOveragePolicy
	} else {
		a.EffectiveOveragePolicy = p.OveragePolicy
	}
	return &a, nil
}

func (r *BillingRepo) EnsureAccount(ctx context.Context, orgID uuid.UUID, isAdmin bool) (*model.BillingAccount, error) {
	acct, err := r.GetAccount(ctx, orgID)
	if err == nil {
		return acct, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return nil, err
	}

	// If orgID doesn't exist in organizations yet, check if it's a user ID and create its personal org.
	var exists bool
	if err := r.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM organizations WHERE id = $1)`, orgID).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		var uname string
		if err := r.pool.QueryRow(ctx, `SELECT username FROM users WHERE id = $1`, orgID).Scan(&uname); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, ErrNotFound
			}
			return nil, err
		}
		slug := SlugifyOrg(uname) + "-" + orgID.String()[:6]
		if _, err := r.pool.Exec(ctx, `
			INSERT INTO organizations (id, name, slug, is_personal, owner_user_id)
			VALUES ($1, $2, $3, true, $1)
			ON CONFLICT (id) DO NOTHING
		`, orgID, uname, slug); err != nil {
			return nil, err
		}
		if _, err := r.pool.Exec(ctx, `
			INSERT INTO organization_members (org_id, user_id, role)
			VALUES ($1, $1, 'owner')
			ON CONFLICT (org_id, user_id) DO NOTHING
		`, orgID); err != nil {
			return nil, err
		}
	}

	var plan *model.BillingPlan
	if isAdmin {
		plan, err = r.GetPlanBySlug(ctx, "enterprise")
	}
	if plan == nil || errors.Is(err, ErrNotFound) {
		plan, err = r.GetDefaultPlan(ctx)
	}
	if err != nil {
		return nil, err
	}

	_, err = r.pool.Exec(ctx, `
		INSERT INTO billing_accounts (org_id, user_id, plan_id, status, billing_email)
		SELECT o.id, o.owner_user_id, $2, 'active', u.email
		FROM organizations o
		JOIN users u ON u.id = o.owner_user_id
		WHERE o.id = $1
		ON CONFLICT (org_id) DO NOTHING
	`, orgID, plan.ID)
	if err != nil {
		return nil, err
	}
	return r.GetAccount(ctx, orgID)
}

func (r *BillingRepo) GetAccount(ctx context.Context, orgID uuid.UUID) (*model.BillingAccount, error) {
	return scanAccount(r.pool.QueryRow(ctx, accountJoinSelect+` WHERE a.org_id = $1`, orgID))
}

func (r *BillingRepo) ListAccounts(ctx context.Context) ([]model.BillingAccount, error) {
	defaultPlan, err := r.GetDefaultPlan(ctx)
	if err != nil {
		return nil, err
	}
	adminPlanID := defaultPlan.ID
	if ent, err := r.GetPlanBySlug(ctx, "enterprise"); err == nil && ent != nil {
		adminPlanID = ent.ID
	}

	// Ensure personal orgs exist for all users.
	if _, err := r.pool.Exec(ctx, `
		INSERT INTO organizations (id, name, slug, is_personal, owner_user_id)
		SELECT u.id, u.username,
		       lower(trim(both '-' FROM regexp_replace(u.username, '[^a-zA-Z0-9-]+', '-', 'g'))) || '-' || substr(u.id::text, 1, 6),
		       true, u.id
		FROM users u
		WHERE NOT EXISTS (SELECT 1 FROM organizations o WHERE o.id = u.id)
		ON CONFLICT (id) DO NOTHING
	`); err != nil {
		return nil, err
	}
	if _, err := r.pool.Exec(ctx, `
		INSERT INTO organization_members (org_id, user_id, role)
		SELECT o.id, o.owner_user_id, 'owner'
		FROM organizations o
		WHERE o.is_personal = true
		ON CONFLICT (org_id, user_id) DO NOTHING
	`); err != nil {
		return nil, err
	}

	// Ensure billing accounts exist for all organizations.
	if _, err := r.pool.Exec(ctx, `
		INSERT INTO billing_accounts (org_id, user_id, plan_id, status, billing_email)
		SELECT o.id, o.owner_user_id,
		       CASE WHEN o.is_personal AND u.role = 'admin' THEN $1::uuid ELSE $2::uuid END,
		       'active', u.email
		FROM organizations o
		JOIN users u ON u.id = o.owner_user_id
		WHERE NOT EXISTS (SELECT 1 FROM billing_accounts a WHERE a.org_id = o.id)
		ON CONFLICT (org_id) DO NOTHING
	`, adminPlanID, defaultPlan.ID); err != nil {
		return nil, err
	}

	rows, err := r.pool.Query(ctx, accountJoinSelect+` ORDER BY o.is_personal DESC, lower(o.name) ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]model.BillingAccount, 0)
	for rows.Next() {
		a, err := scanAccount(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

func (r *BillingRepo) UpdateAccountProfile(ctx context.Context, orgID uuid.UUID, billingEmail, taxID, companyName string, alertThresholdPct int) (*model.BillingAccount, error) {
	if alertThresholdPct <= 0 || alertThresholdPct > 100 {
		alertThresholdPct = 80
	}
	tag, err := r.pool.Exec(ctx, `
		UPDATE billing_accounts
		SET billing_email = $2,
			tax_id = $3,
			company_name = $4,
			alert_threshold_pct = $5,
			updated_at = NOW()
		WHERE org_id = $1
	`, orgID, billingEmail, taxID, companyName, alertThresholdPct)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrNotFound
	}
	return r.GetAccount(ctx, orgID)
}

func (r *BillingRepo) UpdateAccountPlan(ctx context.Context, orgID, planID uuid.UUID) (*model.BillingAccount, error) {
	tag, err := r.pool.Exec(ctx, `
		UPDATE billing_accounts SET plan_id = $2, updated_at = NOW() WHERE org_id = $1
	`, orgID, planID)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrNotFound
	}
	return r.GetAccount(ctx, orgID)
}

func (r *BillingRepo) UpdateAccountAdmin(ctx context.Context, orgID, planID uuid.UUID, status, customOveragePolicy string, alertThresholdPct int) (*model.BillingAccount, error) {
	if alertThresholdPct <= 0 || alertThresholdPct > 100 {
		alertThresholdPct = 80
	}
	tag, err := r.pool.Exec(ctx, `
		UPDATE billing_accounts
		SET plan_id = $2,
			status = $3,
			custom_overage_policy = $4,
			alert_threshold_pct = $5,
			updated_at = NOW()
		WHERE org_id = $1
	`, orgID, planID, status, customOveragePolicy, alertThresholdPct)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrNotFound
	}
	return r.GetAccount(ctx, orgID)
}

func (r *BillingRepo) SetAccountStatus(ctx context.Context, orgID uuid.UUID, status string) error {
	tag, err := r.pool.Exec(ctx, `
		UPDATE billing_accounts
		SET status = $2, updated_at = NOW()
		WHERE org_id = $1
	`, orgID, status)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *BillingRepo) MarkPeriodAlertSent(ctx context.Context, orgID uuid.UUID, kind, period string) error {
	var q string
	switch kind {
	case "warning":
		q = `UPDATE billing_accounts SET last_warning_period = $2, updated_at = NOW() WHERE org_id = $1`
	case "exceeded":
		q = `UPDATE billing_accounts SET last_exceeded_period = $2, updated_at = NOW() WHERE org_id = $1`
	default:
		return nil
	}
	_, err := r.pool.Exec(ctx, q, orgID, period)
	return err
}

func (r *BillingRepo) AdjustCredits(ctx context.Context, orgID uuid.UUID, amountCents int64, reason string, invoiceID, createdBy *uuid.UUID) (*model.BillingCreditEntry, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var balance int64
	var ownerID *uuid.UUID
	if err := tx.QueryRow(ctx, `
		SELECT credit_balance_cents, user_id FROM billing_accounts WHERE org_id = $1 FOR UPDATE
	`, orgID).Scan(&balance, &ownerID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}

	nextBalance := balance + amountCents
	if nextBalance < 0 {
		return nil, ErrInsufficientCredits
	}

	if _, err := tx.Exec(ctx, `
		UPDATE billing_accounts SET credit_balance_cents = $2, updated_at = NOW() WHERE org_id = $1
	`, orgID, nextBalance); err != nil {
		return nil, err
	}

	uid := uuid.Nil
	if ownerID != nil {
		uid = *ownerID
	}
	entry := &model.BillingCreditEntry{
		ID:                uuid.New(),
		OrgID:             orgID,
		UserID:            uid,
		AmountCents:       amountCents,
		BalanceAfterCents: nextBalance,
		Reason:            reason,
		InvoiceID:         invoiceID,
		CreatedBy:         createdBy,
	}
	if err := tx.QueryRow(ctx, `
		INSERT INTO billing_credit_ledger (id, org_id, user_id, amount_cents, balance_after_cents, reason, invoice_id, created_by)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING created_at
	`, entry.ID, entry.OrgID, ownerID, entry.AmountCents, entry.BalanceAfterCents, entry.Reason, entry.InvoiceID, entry.CreatedBy).Scan(&entry.CreatedAt); err != nil {
		return nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return entry, nil
}

func (r *BillingRepo) ListCreditLedger(ctx context.Context, orgID uuid.UUID, limit int) ([]model.BillingCreditEntry, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := r.pool.Query(ctx, `
		SELECT id, org_id, COALESCE(user_id, org_id), amount_cents, balance_after_cents, reason, invoice_id, created_by, created_at
		FROM billing_credit_ledger
		WHERE org_id = $1
		ORDER BY created_at DESC
		LIMIT $2
	`, orgID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]model.BillingCreditEntry, 0)
	for rows.Next() {
		var e model.BillingCreditEntry
		if err := rows.Scan(&e.ID, &e.OrgID, &e.UserID, &e.AmountCents, &e.BalanceAfterCents, &e.Reason, &e.InvoiceID, &e.CreatedBy, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (r *BillingRepo) UpsertUsageDailyBatch(ctx context.Context, rows []model.UsageDaily) error {
	if len(rows) == 0 {
		return nil
	}
	batch := &pgx.Batch{}
	for _, row := range rows {
		orgID := row.OrgID
		if orgID == uuid.Nil {
			orgID = row.UserID
		}
		batch.Queue(`
			INSERT INTO usage_daily (
				day, org_id, user_id, bucket_id, bucket_name,
				egress_bytes, ingress_bytes, class_a_ops, class_b_ops
			)
			SELECT $1::date, o.id, o.owner_user_id,
			       (SELECT b.id FROM buckets b WHERE b.id = $3),
			       $4, $5, $6, $7, $8
			FROM organizations o
			WHERE o.id = $2
			ON CONFLICT (day, org_id, bucket_name) DO UPDATE SET
				bucket_id = COALESCE(EXCLUDED.bucket_id, usage_daily.bucket_id),
				egress_bytes = usage_daily.egress_bytes + EXCLUDED.egress_bytes,
				ingress_bytes = usage_daily.ingress_bytes + EXCLUDED.ingress_bytes,
				class_a_ops = usage_daily.class_a_ops + EXCLUDED.class_a_ops,
				class_b_ops = usage_daily.class_b_ops + EXCLUDED.class_b_ops
		`, row.Day, orgID, row.BucketID, row.BucketName, row.EgressBytes, row.IngressBytes, row.ClassAOps, row.ClassBOps)
	}
	br := r.pool.SendBatch(ctx, batch)
	defer br.Close()

	for range rows {
		if _, err := br.Exec(); err != nil {
			return err
		}
	}
	return nil
}

// RecordStorageSnapshot adds a point-in-time storage sample for every bucket with non-zero stored bytes.
func (r *BillingRepo) RecordStorageSnapshot(ctx context.Context, day string, hours float64) (int, error) {
	if hours <= 0 {
		hours = 1.0
	}
	rows, err := r.pool.Query(ctx, `
		SELECT COALESCE(b.org_id, b.owner_id), b.owner_id, b.id, b.name, COALESCE(SUM(o.size), 0) AS total_bytes
		FROM buckets b
		LEFT JOIN objects o ON o.bucket_id = b.id AND o.is_delete_marker = false
		GROUP BY COALESCE(b.org_id, b.owner_id), b.owner_id, b.id, b.name
		HAVING COALESCE(SUM(o.size), 0) > 0
	`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	type snap struct {
		orgID      uuid.UUID
		userID     uuid.UUID
		bucketID   uuid.UUID
		bucketName string
		totalBytes int64
	}
	var snaps []snap
	for rows.Next() {
		var s snap
		if err := rows.Scan(&s.orgID, &s.userID, &s.bucketID, &s.bucketName, &s.totalBytes); err != nil {
			return 0, err
		}
		snaps = append(snaps, s)
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if len(snaps) == 0 {
		return 0, nil
	}

	batch := &pgx.Batch{}
	for _, s := range snaps {
		byteHours := int64(math.Round(float64(s.totalBytes) * hours))
		if byteHours < 0 {
			byteHours = 0
		}
		batch.Queue(`
			INSERT INTO usage_daily (
				day, org_id, user_id, bucket_id, bucket_name,
				storage_byte_hours, storage_samples, peak_storage_bytes
			) VALUES ($1::date, $2, $3, $4, $5, $6, 1, $7)
			ON CONFLICT (day, org_id, bucket_name) DO UPDATE SET
				bucket_id = EXCLUDED.bucket_id,
				storage_byte_hours = usage_daily.storage_byte_hours + EXCLUDED.storage_byte_hours,
				storage_samples = usage_daily.storage_samples + 1,
				peak_storage_bytes = GREATEST(usage_daily.peak_storage_bytes, EXCLUDED.peak_storage_bytes)
		`, day, s.orgID, s.userID, s.bucketID, s.bucketName, byteHours, s.totalBytes)
	}
	br := r.pool.SendBatch(ctx, batch)
	defer br.Close()

	for range snaps {
		if _, err := br.Exec(); err != nil {
			return 0, err
		}
	}
	return len(snaps), nil
}

func (r *BillingRepo) GetUsageSummary(ctx context.Context, orgID uuid.UUID, periodStart, periodEnd string) (*model.UsageSummary, error) {
	summary := &model.UsageSummary{
		PeriodStart: periodStart,
		PeriodEnd:   periodEnd,
		Daily:       make([]model.UsageDaily, 0),
		Buckets:     make([]model.UsageBucketBreakdown, 0),
	}

	if err := r.pool.QueryRow(ctx, `
		SELECT COALESCE(SUM(o.size), 0)
		FROM objects o
		JOIN buckets b ON b.id = o.bucket_id
		WHERE COALESCE(b.org_id, b.owner_id) = $1 AND o.is_delete_marker = false
	`, orgID).Scan(&summary.CurrentStorageBytes); err != nil {
		return nil, err
	}

	dailyRows, err := r.pool.Query(ctx, `
		SELECT
			to_char(day, 'YYYY-MM-DD') AS day_str,
			COALESCE(SUM(storage_byte_hours), 0),
			COALESCE(SUM(storage_samples), 0),
			COALESCE(MAX(peak_storage_bytes), 0),
			COALESCE(SUM(egress_bytes), 0),
			COALESCE(SUM(ingress_bytes), 0),
			COALESCE(SUM(class_a_ops), 0),
			COALESCE(SUM(class_b_ops), 0)
		FROM usage_daily
		WHERE org_id = $1 AND day >= $2::date AND day <= $3::date
		GROUP BY day
		ORDER BY day ASC
	`, orgID, periodStart, periodEnd)
	if err != nil {
		return nil, err
	}
	defer dailyRows.Close()

	for dailyRows.Next() {
		var d model.UsageDaily
		d.OrgID = orgID
		d.UserID = orgID
		if err := dailyRows.Scan(
			&d.Day, &d.StorageByteHours, &d.StorageSamples, &d.PeakStorageBytes,
			&d.EgressBytes, &d.IngressBytes, &d.ClassAOps, &d.ClassBOps,
		); err != nil {
			return nil, err
		}
		summary.StorageByteHours += d.StorageByteHours
		if d.PeakStorageBytes > summary.PeakStorageBytes {
			summary.PeakStorageBytes = d.PeakStorageBytes
		}
		summary.EgressBytes += d.EgressBytes
		summary.IngressBytes += d.IngressBytes
		summary.ClassAOps += d.ClassAOps
		summary.ClassBOps += d.ClassBOps
		summary.Daily = append(summary.Daily, d)
	}
	if err := dailyRows.Err(); err != nil {
		return nil, err
	}

	bucketRows, err := r.pool.Query(ctx, `
		SELECT
			bucket_name,
			COALESCE(SUM(storage_byte_hours), 0),
			COALESCE(MAX(peak_storage_bytes), 0),
			COALESCE(SUM(egress_bytes), 0),
			COALESCE(SUM(ingress_bytes), 0),
			COALESCE(SUM(class_a_ops), 0),
			COALESCE(SUM(class_b_ops), 0)
		FROM usage_daily
		WHERE org_id = $1 AND day >= $2::date AND day <= $3::date AND bucket_name <> ''
		GROUP BY bucket_name
		ORDER BY SUM(egress_bytes + ingress_bytes) DESC, bucket_name ASC
	`, orgID, periodStart, periodEnd)
	if err != nil {
		return nil, err
	}
	defer bucketRows.Close()

	for bucketRows.Next() {
		var b model.UsageBucketBreakdown
		if err := bucketRows.Scan(
			&b.BucketName, &b.StorageByteHours, &b.PeakStorageBytes,
			&b.EgressBytes, &b.IngressBytes, &b.ClassAOps, &b.ClassBOps,
		); err != nil {
			return nil, err
		}
		summary.Buckets = append(summary.Buckets, b)
	}
	if err := bucketRows.Err(); err != nil {
		return nil, err
	}

	hours := periodHours(periodStart, periodEnd)
	includesToday := periodIncludesToday(periodStart, periodEnd, time.Now().UTC())
	if summary.StorageByteHours > 0 {
		summary.StorageGBMonths = float64(summary.StorageByteHours) / (float64(GiB) * hours)
	} else if includesToday && summary.CurrentStorageBytes > 0 {
		summary.StorageGBMonths = float64(summary.CurrentStorageBytes) / float64(GiB)
	}
	if includesToday && summary.CurrentStorageBytes > summary.PeakStorageBytes {
		summary.PeakStorageBytes = summary.CurrentStorageBytes
	}

	return summary, nil
}

func periodIncludesToday(periodStart, periodEnd string, now time.Time) bool {
	if periodStart == "" || periodEnd == "" {
		return true
	}
	today := now.UTC().Format("2006-01-02")
	return today >= periodStart && today <= periodEnd
}

func periodHours(periodStart, periodEnd string) float64 {
	s, err1 := time.Parse("2006-01-02", periodStart)
	e, err2 := time.Parse("2006-01-02", periodEnd)
	if err1 != nil || err2 != nil || e.Before(s) {
		return 720
	}
	days := int(e.Sub(s).Hours()/24) + 1
	if days < 1 {
		days = 1
	}
	return float64(days * 24)
}

func advisoryLockKey(s string) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte("kloud-invoice:" + s))
	return int64(h.Sum64())
}

// CreateInvoice creates an invoice atomically and optionally applies credits from the organization's balance.
func (r *BillingRepo) CreateInvoice(ctx context.Context, inv *model.BillingInvoice, applyCredits bool, actorID *uuid.UUID) error {
	if inv.ID == uuid.Nil {
		inv.ID = uuid.New()
	}
	if inv.OrgID == uuid.Nil {
		inv.OrgID = inv.UserID
	}
	if inv.Currency == "" {
		inv.Currency = "BRL"
	}
	if len(inv.UsageSummaryJSON) == 0 {
		inv.UsageSummaryJSON = json.RawMessage(`{}`)
	}

	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var balance int64
	var ownerID *uuid.UUID
	if err := tx.QueryRow(ctx, `
		SELECT credit_balance_cents, user_id FROM billing_accounts WHERE org_id = $1 FOR UPDATE
	`, inv.OrgID).Scan(&balance, &ownerID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if inv.UserID == uuid.Nil && ownerID != nil {
		inv.UserID = *ownerID
	}
	var userIDArg *uuid.UUID
	if inv.UserID != uuid.Nil {
		uCopy := inv.UserID
		userIDArg = &uCopy
	}

	if inv.InvoiceNumber == "" {
		yyyymm := strings.ReplaceAll(inv.PeriodStart[:7], "-", "")
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, advisoryLockKey(yyyymm)); err != nil {
			return err
		}
		var nextSeq int
		prefix := "KLD-" + yyyymm + "-%"
		if err := tx.QueryRow(ctx, `
			SELECT COALESCE(MAX(NULLIF(regexp_replace(invoice_number, '^KLD-[0-9]{6}-', ''), '')::INT), 0) + 1
			FROM billing_invoices
			WHERE invoice_number LIKE $1
		`, prefix).Scan(&nextSeq); err != nil {
			return err
		}
		inv.InvoiceNumber = fmt.Sprintf("KLD-%s-%04d", yyyymm, nextSeq)
	}

	inv.SubtotalCents = inv.BaseCents + inv.StorageOverageCents + inv.EgressOverageCents + inv.IngressOverageCents + inv.RequestsOverageCents
	creditsApplied := int64(0)
	if applyCredits && balance > 0 && inv.SubtotalCents > 0 {
		creditsApplied = balance
		if creditsApplied > inv.SubtotalCents {
			creditsApplied = inv.SubtotalCents
		}
	}
	inv.CreditsAppliedCents = creditsApplied
	inv.TotalCents = inv.SubtotalCents - creditsApplied

	if inv.TotalCents == 0 {
		inv.Status = model.InvoiceStatusPaid
		now := time.Now().UTC()
		inv.PaidAt = &now
		if inv.PaymentMethod == "" {
			if creditsApplied > 0 {
				inv.PaymentMethod = "credit"
			} else {
				inv.PaymentMethod = "free"
			}
		}
	} else if inv.Status == "" {
		inv.Status = model.InvoiceStatusOpen
	}

	err = tx.QueryRow(ctx, `
		INSERT INTO billing_invoices (
			id, invoice_number, org_id, user_id, plan_id, plan_name,
			period_start, period_end, currency,
			base_cents, storage_overage_cents, egress_overage_cents,
			ingress_overage_cents, requests_overage_cents,
			credits_applied_cents, subtotal_cents, total_cents,
			usage_summary_json, status, due_at, paid_at,
			payment_method, payment_ref, notes
		) VALUES (
			$1, $2, $3, $4, $5, $6,
			$7::date, $8::date, $9,
			$10, $11, $12,
			$13, $14,
			$15, $16, $17,
			$18, $19, $20, $21,
			$22, $23, $24
		)
		RETURNING created_at
	`,
		inv.ID, inv.InvoiceNumber, inv.OrgID, userIDArg, inv.PlanID, inv.PlanName,
		inv.PeriodStart, inv.PeriodEnd, inv.Currency,
		inv.BaseCents, inv.StorageOverageCents, inv.EgressOverageCents,
		inv.IngressOverageCents, inv.RequestsOverageCents,
		inv.CreditsAppliedCents, inv.SubtotalCents, inv.TotalCents,
		[]byte(inv.UsageSummaryJSON), inv.Status, inv.DueAt, inv.PaidAt,
		inv.PaymentMethod, inv.PaymentRef, inv.Notes,
	).Scan(&inv.CreatedAt)
	if isUniqueViolation(err) {
		return ErrAlreadyExists
	}
	if err != nil {
		return err
	}

	if creditsApplied > 0 {
		nextBalance := balance - creditsApplied
		if _, err := tx.Exec(ctx, `
			UPDATE billing_accounts SET credit_balance_cents = $2, updated_at = NOW() WHERE org_id = $1
		`, inv.OrgID, nextBalance); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO billing_credit_ledger (id, org_id, user_id, amount_cents, balance_after_cents, reason, invoice_id, created_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		`, uuid.New(), inv.OrgID, userIDArg, -creditsApplied, nextBalance, fmt.Sprintf("Aplicação na fatura %s", inv.InvoiceNumber), inv.ID, actorID); err != nil {
			return err
		}
	}

	return tx.Commit(ctx)
}

const invoiceSelect = `
	SELECT
		i.id, i.invoice_number, i.org_id, o.name, o.slug, o.is_personal, o.owner_user_id, u.username, u.email,
		COALESCE(a.billing_email, ''), COALESCE(a.company_name, ''), COALESCE(a.tax_id, ''),
		i.plan_id, i.plan_name,
		to_char(i.period_start, 'YYYY-MM-DD'), to_char(i.period_end, 'YYYY-MM-DD'),
		i.currency, i.base_cents, i.storage_overage_cents, i.egress_overage_cents,
		i.ingress_overage_cents, i.requests_overage_cents,
		i.credits_applied_cents, i.subtotal_cents, i.total_cents,
		i.usage_summary_json, i.status, i.due_at, i.paid_at,
		i.payment_method, i.payment_ref, i.notes, i.created_at
	FROM billing_invoices i
	JOIN organizations o ON o.id = i.org_id
	JOIN users u ON u.id = o.owner_user_id
	LEFT JOIN billing_accounts a ON a.org_id = i.org_id
`

func scanInvoice(row pgx.Row) (*model.BillingInvoice, error) {
	var inv model.BillingInvoice
	var rawSummary []byte
	err := row.Scan(
		&inv.ID, &inv.InvoiceNumber, &inv.OrgID, &inv.OrgName, &inv.OrgSlug, &inv.IsPersonal, &inv.UserID, &inv.Username, &inv.Email,
		&inv.BillingEmail, &inv.CompanyName, &inv.TaxID,
		&inv.PlanID, &inv.PlanName,
		&inv.PeriodStart, &inv.PeriodEnd,
		&inv.Currency, &inv.BaseCents, &inv.StorageOverageCents, &inv.EgressOverageCents,
		&inv.IngressOverageCents, &inv.RequestsOverageCents,
		&inv.CreditsAppliedCents, &inv.SubtotalCents, &inv.TotalCents,
		&rawSummary, &inv.Status, &inv.DueAt, &inv.PaidAt,
		&inv.PaymentMethod, &inv.PaymentRef, &inv.Notes, &inv.CreatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if len(rawSummary) > 0 {
		inv.UsageSummaryJSON = json.RawMessage(rawSummary)
	}
	return &inv, nil
}

func (r *BillingRepo) GetInvoice(ctx context.Context, id uuid.UUID) (*model.BillingInvoice, error) {
	return scanInvoice(r.pool.QueryRow(ctx, invoiceSelect+` WHERE i.id = $1`, id))
}

func (r *BillingRepo) ListInvoices(ctx context.Context, orgID *uuid.UUID, status string, limit int) ([]model.BillingInvoice, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	where := make([]string, 0, 2)
	args := make([]any, 0, 3)
	if orgID != nil {
		args = append(args, *orgID)
		where = append(where, fmt.Sprintf("i.org_id = $%d", len(args)))
	}
	if status != "" {
		args = append(args, status)
		where = append(where, fmt.Sprintf("i.status = $%d", len(args)))
	}
	q := invoiceSelect
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	args = append(args, limit)
	q += fmt.Sprintf(" ORDER BY i.period_start DESC, i.created_at DESC LIMIT $%d", len(args))

	rows, err := r.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]model.BillingInvoice, 0)
	for rows.Next() {
		inv, err := scanInvoice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *inv)
	}
	return out, rows.Err()
}

func (r *BillingRepo) MarkInvoicePaid(ctx context.Context, id uuid.UUID, method, ref, notes string, paidAt time.Time) (*model.BillingInvoice, error) {
	if paidAt.IsZero() {
		paidAt = time.Now().UTC()
	}
	tag, err := r.pool.Exec(ctx, `
		UPDATE billing_invoices
		SET status = 'paid',
			paid_at = $2,
			payment_method = CASE WHEN $3 <> '' THEN $3 ELSE payment_method END,
			payment_ref = CASE WHEN $4 <> '' THEN $4 ELSE payment_ref END,
			notes = CASE WHEN $5 <> '' THEN $5 ELSE notes END
		WHERE id = $1 AND status IN ('open', 'overdue')
	`, id, paidAt, method, ref, notes)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		if _, err := r.GetInvoice(ctx, id); errors.Is(err, ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, ErrInvalidTransition
	}
	return r.GetInvoice(ctx, id)
}

func (r *BillingRepo) ReopenRefundedInvoice(ctx context.Context, id uuid.UUID, notes string) (*model.BillingInvoice, error) {
	tag, err := r.pool.Exec(ctx, `
		UPDATE billing_invoices
		SET status = CASE WHEN due_at < NOW() THEN 'overdue' ELSE 'open' END,
		    paid_at = NULL,
		    notes = CASE
		        WHEN $2 = '' THEN notes
		        WHEN notes = '' THEN $2
		        ELSE notes || E'\n' || $2
		    END
		WHERE id = $1 AND status = 'paid'
	`, id, notes)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		if _, err := r.GetInvoice(ctx, id); errors.Is(err, ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, ErrInvalidTransition
	}
	return r.GetInvoice(ctx, id)
}

func (r *BillingRepo) VoidInvoice(ctx context.Context, id uuid.UUID, notes string, actorID *uuid.UUID) (*model.BillingInvoice, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var orgID uuid.UUID
	var ownerID *uuid.UUID
	var invNum, status string
	var creditsApplied int64
	if err := tx.QueryRow(ctx, `
		SELECT org_id, user_id, invoice_number, status, credits_applied_cents
		FROM billing_invoices
		WHERE id = $1
		FOR UPDATE
	`, id).Scan(&orgID, &ownerID, &invNum, &status, &creditsApplied); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if status != model.InvoiceStatusOpen && status != model.InvoiceStatusOverdue {
		return nil, ErrInvalidTransition
	}

	if _, err := tx.Exec(ctx, `
		UPDATE billing_invoices
		SET status = 'void',
			notes = CASE WHEN $2 <> '' THEN $2 ELSE notes END
		WHERE id = $1
	`, id, notes); err != nil {
		return nil, err
	}

	if creditsApplied > 0 {
		var balance int64
		if err := tx.QueryRow(ctx, `
			SELECT credit_balance_cents FROM billing_accounts WHERE org_id = $1 FOR UPDATE
		`, orgID).Scan(&balance); err != nil {
			return nil, err
		}
		nextBalance := balance + creditsApplied
		if _, err := tx.Exec(ctx, `
			UPDATE billing_accounts SET credit_balance_cents = $2, updated_at = NOW() WHERE org_id = $1
		`, orgID, nextBalance); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO billing_credit_ledger (id, org_id, user_id, amount_cents, balance_after_cents, reason, invoice_id, created_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		`, uuid.New(), orgID, ownerID, creditsApplied, nextBalance, fmt.Sprintf("Estorno por cancelamento da fatura %s", invNum), id, actorID); err != nil {
			return nil, err
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return r.GetInvoice(ctx, id)
}

func (r *BillingRepo) MarkOverdueInvoices(ctx context.Context, now time.Time) ([]uuid.UUID, error) {
	rows, err := r.pool.Query(ctx, `
		UPDATE billing_invoices
		SET status = 'overdue'
		WHERE status = 'open' AND due_at < $1
		RETURNING id
	`, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (r *BillingRepo) ListUsersWithOverdueInvoices(ctx context.Context) (map[uuid.UUID]time.Time, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT org_id, MIN(due_at)
		FROM billing_invoices
		WHERE status = 'overdue'
		GROUP BY org_id
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[uuid.UUID]time.Time)
	for rows.Next() {
		var orgID uuid.UUID
		var earliest time.Time
		if err := rows.Scan(&orgID, &earliest); err != nil {
			return nil, err
		}
		out[orgID] = earliest
	}
	return out, rows.Err()
}

func (r *BillingRepo) GetOverviewAdmin(ctx context.Context, monthStart, monthEnd string) (*model.BillingOverviewAdmin, error) {
	ov := &model.BillingOverviewAdmin{}
	err := r.pool.QueryRow(ctx, `
		SELECT
			COUNT(*),
			COUNT(*) FILTER (WHERE status = 'active'),
			COUNT(*) FILTER (WHERE status = 'past_due'),
			COUNT(*) FILTER (WHERE status = 'suspended')
		FROM billing_accounts
	`).Scan(&ov.Accounts, &ov.ActiveAccounts, &ov.PastDueCount, &ov.SuspendedCount)
	if err != nil {
		return nil, err
	}
	err = r.pool.QueryRow(ctx, `
		SELECT
			COUNT(*) FILTER (WHERE status = 'open'),
			COALESCE(SUM(total_cents) FILTER (WHERE status = 'open'), 0),
			COUNT(*) FILTER (WHERE status = 'overdue'),
			COALESCE(SUM(total_cents) FILTER (WHERE status = 'overdue'), 0),
			COALESCE(SUM(total_cents) FILTER (WHERE status = 'paid' AND paid_at >= $1::date AND paid_at < ($2::date + INTERVAL '1 day')), 0)
		FROM billing_invoices
	`, monthStart, monthEnd).Scan(&ov.OpenInvoices, &ov.OpenCents, &ov.OverdueCount, &ov.OverdueCents, &ov.PaidMonthCents)
	if err != nil {
		return nil, err
	}
	return ov, nil
}

func (r *BillingRepo) CreateWebhook(ctx context.Context, w *model.BillingWebhook) error {
	if w.ID == uuid.Nil {
		w.ID = uuid.New()
	}
	if w.Events == nil {
		w.Events = []string{"*"}
	}
	w.HasSecret = w.SecretEnc != ""
	return r.pool.QueryRow(ctx, `
		INSERT INTO billing_webhooks (id, name, url, secret_enc, events, is_active)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING created_at
	`, w.ID, w.Name, w.URL, w.SecretEnc, w.Events, w.IsActive).Scan(&w.CreatedAt)
}

func (r *BillingRepo) ListWebhooks(ctx context.Context, activeOnly bool) ([]model.BillingWebhook, error) {
	q := `SELECT id, name, url, secret_enc, events, is_active, created_at FROM billing_webhooks`
	if activeOnly {
		q += ` WHERE is_active = true`
	}
	q += ` ORDER BY created_at DESC`

	rows, err := r.pool.Query(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]model.BillingWebhook, 0)
	for rows.Next() {
		var w model.BillingWebhook
		if err := rows.Scan(&w.ID, &w.Name, &w.URL, &w.SecretEnc, &w.Events, &w.IsActive, &w.CreatedAt); err != nil {
			return nil, err
		}
		w.HasSecret = w.SecretEnc != ""
		out = append(out, w)
	}
	return out, rows.Err()
}

func (r *BillingRepo) GetWebhook(ctx context.Context, id uuid.UUID) (*model.BillingWebhook, error) {
	var w model.BillingWebhook
	err := r.pool.QueryRow(ctx, `
		SELECT id, name, url, secret_enc, events, is_active, created_at
		FROM billing_webhooks WHERE id = $1
	`, id).Scan(&w.ID, &w.Name, &w.URL, &w.SecretEnc, &w.Events, &w.IsActive, &w.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	w.HasSecret = w.SecretEnc != ""
	return &w, nil
}

func (r *BillingRepo) UpdateWebhook(ctx context.Context, w *model.BillingWebhook, updateSecret bool) error {
	var tagRows int64
	if updateSecret {
		tag, err := r.pool.Exec(ctx, `
			UPDATE billing_webhooks
			SET name = $2, url = $3, secret_enc = $4, events = $5, is_active = $6
			WHERE id = $1
		`, w.ID, w.Name, w.URL, w.SecretEnc, w.Events, w.IsActive)
		if err != nil {
			return err
		}
		tagRows = tag.RowsAffected()
	} else {
		tag, err := r.pool.Exec(ctx, `
			UPDATE billing_webhooks
			SET name = $2, url = $3, events = $4, is_active = $5
			WHERE id = $1
		`, w.ID, w.Name, w.URL, w.Events, w.IsActive)
		if err != nil {
			return err
		}
		tagRows = tag.RowsAffected()
	}
	if tagRows == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *BillingRepo) UpdateWebhookSecret(ctx context.Context, id uuid.UUID, secretEnc string) error {
	tag, err := r.pool.Exec(ctx, `UPDATE billing_webhooks SET secret_enc = $2 WHERE id = $1`, id, secretEnc)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *BillingRepo) DeleteWebhook(ctx context.Context, id uuid.UUID) error {
	tag, err := r.pool.Exec(ctx, `DELETE FROM billing_webhooks WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}
