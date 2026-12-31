ALTER TABLE audit_logs DROP CONSTRAINT IF EXISTS audit_logs_source_check;
ALTER TABLE audit_logs ADD CONSTRAINT audit_logs_source_check
    CHECK (source IN ('s3', 'console', 'lifecycle', 'billing'));

CREATE TABLE IF NOT EXISTS billing_plans (
    id UUID PRIMARY KEY,
    slug TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    currency TEXT NOT NULL DEFAULT 'BRL',
    monthly_price_cents BIGINT NOT NULL DEFAULT 0,
    included_storage_bytes BIGINT NOT NULL DEFAULT 0,
    included_egress_bytes BIGINT NOT NULL DEFAULT 0,
    included_ingress_bytes BIGINT NOT NULL DEFAULT 0,
    included_class_a_ops BIGINT NOT NULL DEFAULT 0,
    included_class_b_ops BIGINT NOT NULL DEFAULT 0,
    overage_storage_cents_per_gb BIGINT NOT NULL DEFAULT 0,
    overage_egress_cents_per_gb BIGINT NOT NULL DEFAULT 0,
    overage_ingress_cents_per_gb BIGINT NOT NULL DEFAULT 0,
    overage_class_a_cents_per_10k BIGINT NOT NULL DEFAULT 0,
    overage_class_b_cents_per_10k BIGINT NOT NULL DEFAULT 0,
    overage_policy TEXT NOT NULL DEFAULT 'charge'
        CHECK (overage_policy IN ('charge', 'warn', 'block')),
    block_on_overdue BOOLEAN NOT NULL DEFAULT true,
    grace_period_days INT NOT NULL DEFAULT 5,
    is_active BOOLEAN NOT NULL DEFAULT true,
    is_default BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS billing_accounts (
    user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    plan_id UUID NOT NULL REFERENCES billing_plans(id) ON DELETE RESTRICT,
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'warning', 'past_due', 'suspended')),
    credit_balance_cents BIGINT NOT NULL DEFAULT 0,
    billing_email TEXT NOT NULL DEFAULT '',
    tax_id TEXT NOT NULL DEFAULT '',
    company_name TEXT NOT NULL DEFAULT '',
    alert_threshold_pct INT NOT NULL DEFAULT 80,
    custom_overage_policy TEXT NOT NULL DEFAULT ''
        CHECK (custom_overage_policy IN ('', 'charge', 'warn', 'block')),
    last_warning_period TEXT NOT NULL DEFAULT '',
    last_exceeded_period TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS usage_daily (
    day DATE NOT NULL,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    bucket_id UUID REFERENCES buckets(id) ON DELETE SET NULL,
    bucket_name TEXT NOT NULL DEFAULT '',
    storage_byte_hours BIGINT NOT NULL DEFAULT 0,
    storage_samples INT NOT NULL DEFAULT 0,
    peak_storage_bytes BIGINT NOT NULL DEFAULT 0,
    egress_bytes BIGINT NOT NULL DEFAULT 0,
    ingress_bytes BIGINT NOT NULL DEFAULT 0,
    class_a_ops BIGINT NOT NULL DEFAULT 0,
    class_b_ops BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (day, user_id, bucket_name)
);

CREATE INDEX IF NOT EXISTS idx_usage_daily_user_day
    ON usage_daily (user_id, day DESC);

CREATE TABLE IF NOT EXISTS billing_invoices (
    id UUID PRIMARY KEY,
    invoice_number TEXT NOT NULL UNIQUE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    plan_id UUID REFERENCES billing_plans(id) ON DELETE SET NULL,
    plan_name TEXT NOT NULL,
    period_start DATE NOT NULL,
    period_end DATE NOT NULL,
    currency TEXT NOT NULL DEFAULT 'BRL',
    base_cents BIGINT NOT NULL DEFAULT 0,
    storage_overage_cents BIGINT NOT NULL DEFAULT 0,
    egress_overage_cents BIGINT NOT NULL DEFAULT 0,
    ingress_overage_cents BIGINT NOT NULL DEFAULT 0,
    requests_overage_cents BIGINT NOT NULL DEFAULT 0,
    credits_applied_cents BIGINT NOT NULL DEFAULT 0,
    subtotal_cents BIGINT NOT NULL DEFAULT 0,
    total_cents BIGINT NOT NULL DEFAULT 0,
    usage_summary_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    status TEXT NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'paid', 'overdue', 'void')),
    due_at TIMESTAMPTZ NOT NULL,
    paid_at TIMESTAMPTZ,
    payment_method TEXT NOT NULL DEFAULT '',
    payment_ref TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (user_id, period_start, period_end)
);

CREATE INDEX IF NOT EXISTS idx_billing_invoices_user_created
    ON billing_invoices (user_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_billing_invoices_status_due
    ON billing_invoices (status, due_at);

CREATE TABLE IF NOT EXISTS billing_credit_ledger (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    amount_cents BIGINT NOT NULL,
    balance_after_cents BIGINT NOT NULL,
    reason TEXT NOT NULL,
    invoice_id UUID REFERENCES billing_invoices(id) ON DELETE SET NULL,
    created_by UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_billing_credit_ledger_user
    ON billing_credit_ledger (user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS billing_webhooks (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL,
    url TEXT NOT NULL,
    secret_enc TEXT NOT NULL DEFAULT '',
    events TEXT[] NOT NULL DEFAULT '{}',
    is_active BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
