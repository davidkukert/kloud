ALTER TABLE audit_logs DROP CONSTRAINT IF EXISTS audit_logs_source_check;
ALTER TABLE audit_logs ADD CONSTRAINT audit_logs_source_check
    CHECK (source IN ('s3', 'console', 'lifecycle', 'billing', 'payment', 'migration'));

-- Self-service auth: email verification & one-time tokens
ALTER TABLE users ADD COLUMN IF NOT EXISTS email_verified BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE users ADD COLUMN IF NOT EXISTS email_verified_at TIMESTAMPTZ;

UPDATE users
SET email_verified = true,
    email_verified_at = COALESCE(email_verified_at, created_at)
WHERE email_verified = false;

CREATE TABLE IF NOT EXISTS auth_tokens (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    purpose TEXT NOT NULL CHECK (purpose IN ('verify_email', 'password_reset')),
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_auth_tokens_user_purpose
    ON auth_tokens (user_id, purpose, created_at DESC);

-- Organizations & RBAC
CREATE TABLE IF NOT EXISTS organizations (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL,
    slug TEXT NOT NULL UNIQUE,
    is_personal BOOLEAN NOT NULL DEFAULT false,
    owner_user_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    quota_bytes BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS organization_members (
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'developer', 'billing', 'viewer')),
    joined_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (org_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_org_members_user
    ON organization_members (user_id);

CREATE TABLE IF NOT EXISTS organization_invites (
    id UUID PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    email TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'developer', 'billing', 'viewer')),
    token_hash TEXT NOT NULL UNIQUE,
    invited_by UUID REFERENCES users(id) ON DELETE SET NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    accepted_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_org_invites_org
    ON organization_invites (org_id, created_at DESC);

-- Backfill personal org (id = user.id) for every existing user
INSERT INTO organizations (id, name, slug, is_personal, owner_user_id)
SELECT
    u.id,
    u.username,
    lower(trim(both '-' FROM regexp_replace(u.username, '[^a-zA-Z0-9-]+', '-', 'g'))) || '-' || substr(u.id::text, 1, 6),
    true,
    u.id
FROM users u
WHERE NOT EXISTS (SELECT 1 FROM organizations o WHERE o.id = u.id)
ON CONFLICT (id) DO NOTHING;

INSERT INTO organization_members (org_id, user_id, role)
SELECT o.id, o.owner_user_id, 'owner'
FROM organizations o
WHERE o.is_personal = true
ON CONFLICT (org_id, user_id) DO NOTHING;

-- Attach org_id to buckets & access_keys
ALTER TABLE buckets ADD COLUMN IF NOT EXISTS org_id UUID REFERENCES organizations(id) ON DELETE RESTRICT;
UPDATE buckets SET org_id = owner_id WHERE org_id IS NULL;
ALTER TABLE buckets ALTER COLUMN org_id SET NOT NULL;
CREATE INDEX IF NOT EXISTS idx_buckets_org_id ON buckets (org_id);

ALTER TABLE access_keys ADD COLUMN IF NOT EXISTS org_id UUID REFERENCES organizations(id) ON DELETE SET NULL;
UPDATE access_keys SET org_id = user_id WHERE org_id IS NULL;
CREATE INDEX IF NOT EXISTS idx_access_keys_org_id ON access_keys (org_id);

-- Organization-scoped Billing (personal org id = user.id keeps backwards compatibility)
ALTER TABLE billing_accounts ADD COLUMN IF NOT EXISTS org_id UUID REFERENCES organizations(id) ON DELETE CASCADE;
UPDATE billing_accounts SET org_id = user_id WHERE org_id IS NULL;
ALTER TABLE billing_accounts ALTER COLUMN org_id SET NOT NULL;
ALTER TABLE billing_accounts DROP CONSTRAINT IF EXISTS billing_accounts_pkey;
ALTER TABLE billing_accounts ADD PRIMARY KEY (org_id);
ALTER TABLE billing_accounts ALTER COLUMN user_id DROP NOT NULL;

ALTER TABLE usage_daily ADD COLUMN IF NOT EXISTS org_id UUID REFERENCES organizations(id) ON DELETE CASCADE;
UPDATE usage_daily SET org_id = user_id WHERE org_id IS NULL;
ALTER TABLE usage_daily ALTER COLUMN org_id SET NOT NULL;
ALTER TABLE usage_daily DROP CONSTRAINT IF EXISTS usage_daily_pkey;
ALTER TABLE usage_daily ADD PRIMARY KEY (day, org_id, bucket_name);
ALTER TABLE usage_daily ALTER COLUMN user_id DROP NOT NULL;
CREATE INDEX IF NOT EXISTS idx_usage_daily_org_day ON usage_daily (org_id, day DESC);

ALTER TABLE billing_invoices ADD COLUMN IF NOT EXISTS org_id UUID REFERENCES organizations(id) ON DELETE CASCADE;
UPDATE billing_invoices SET org_id = user_id WHERE org_id IS NULL;
ALTER TABLE billing_invoices ALTER COLUMN org_id SET NOT NULL;
ALTER TABLE billing_invoices DROP CONSTRAINT IF EXISTS billing_invoices_user_id_period_start_period_end_key;
ALTER TABLE billing_invoices DROP CONSTRAINT IF EXISTS billing_invoices_org_period_unique;
ALTER TABLE billing_invoices ADD CONSTRAINT billing_invoices_org_period_unique UNIQUE (org_id, period_start, period_end);
ALTER TABLE billing_invoices ALTER COLUMN user_id DROP NOT NULL;
CREATE INDEX IF NOT EXISTS idx_billing_invoices_org_created ON billing_invoices (org_id, created_at DESC);

ALTER TABLE billing_credit_ledger ADD COLUMN IF NOT EXISTS org_id UUID REFERENCES organizations(id) ON DELETE CASCADE;
UPDATE billing_credit_ledger SET org_id = user_id WHERE org_id IS NULL;
ALTER TABLE billing_credit_ledger ALTER COLUMN org_id SET NOT NULL;
ALTER TABLE billing_credit_ledger ALTER COLUMN user_id DROP NOT NULL;
CREATE INDEX IF NOT EXISTS idx_billing_credit_ledger_org ON billing_credit_ledger (org_id, created_at DESC);

-- Payment gateway transactions (Pix / Card)
CREATE TABLE IF NOT EXISTS payment_transactions (
    id UUID PRIMARY KEY,
    invoice_id UUID NOT NULL REFERENCES billing_invoices(id) ON DELETE CASCADE,
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    provider TEXT NOT NULL CHECK (provider IN ('simulated', 'asaas', 'stripe')),
    provider_charge_id TEXT NOT NULL,
    method TEXT NOT NULL CHECK (method IN ('pix', 'card')),
    amount_cents BIGINT NOT NULL,
    currency TEXT NOT NULL DEFAULT 'BRL',
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'paid', 'failed', 'expired', 'refunded')),
    pix_qr_code TEXT NOT NULL DEFAULT '',
    pix_copy_paste TEXT NOT NULL DEFAULT '',
    checkout_url TEXT NOT NULL DEFAULT '',
    expires_at TIMESTAMPTZ,
    paid_at TIMESTAMPTZ,
    last_webhook_event_id TEXT NOT NULL DEFAULT '',
    raw_response JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (provider, provider_charge_id)
);

CREATE INDEX IF NOT EXISTS idx_payment_tx_invoice
    ON payment_transactions (invoice_id, created_at DESC);

-- Bucket Migrations (S3 / R2 / MinIO / Spaces / B2 / Custom)
CREATE TABLE IF NOT EXISTS bucket_migrations (
    id UUID PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    dest_bucket_id UUID NOT NULL REFERENCES buckets(id) ON DELETE CASCADE,
    dest_bucket_name TEXT NOT NULL,
    created_by UUID REFERENCES users(id) ON DELETE SET NULL,
    provider_preset TEXT NOT NULL DEFAULT 's3' CHECK (provider_preset IN ('s3', 'r2', 'minio', 'spaces', 'b2', 'custom')),
    source_endpoint TEXT NOT NULL DEFAULT '',
    source_region TEXT NOT NULL DEFAULT 'us-east-1',
    source_bucket TEXT NOT NULL,
    source_prefix TEXT NOT NULL DEFAULT '',
    dest_prefix TEXT NOT NULL DEFAULT '',
    source_access_key TEXT NOT NULL,
    source_secret_enc TEXT NOT NULL,
    use_path_style BOOLEAN NOT NULL DEFAULT true,
    overwrite_existing BOOLEAN NOT NULL DEFAULT false,
    preserve_metadata BOOLEAN NOT NULL DEFAULT true,
    preserve_tags BOOLEAN NOT NULL DEFAULT false,
    dry_run BOOLEAN NOT NULL DEFAULT false,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'running', 'completed', 'failed', 'canceled')),
    total_objects BIGINT NOT NULL DEFAULT 0,
    copied_objects BIGINT NOT NULL DEFAULT 0,
    skipped_objects BIGINT NOT NULL DEFAULT 0,
    failed_objects BIGINT NOT NULL DEFAULT 0,
    total_bytes BIGINT NOT NULL DEFAULT 0,
    copied_bytes BIGINT NOT NULL DEFAULT 0,
    current_key TEXT NOT NULL DEFAULT '',
    last_error TEXT NOT NULL DEFAULT '',
    started_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_bucket_migrations_org
    ON bucket_migrations (org_id, created_at DESC);
