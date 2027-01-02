-- Case-insensitive unique constraints on users to prevent login/lookup collisions across case variants.
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_lower
    ON users (lower(username));

CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_lower
    ON users (lower(email));

-- Persist last consumed TOTP time-step in PostgreSQL to prevent replay across restarts and replicas.
ALTER TABLE users
    ADD COLUMN IF NOT EXISTS totp_last_used_step BIGINT NOT NULL DEFAULT 0;

-- Allow regenerating an invoice for a period after voiding an erroneous invoice.
ALTER TABLE billing_invoices
    DROP CONSTRAINT IF EXISTS billing_invoices_org_period_unique;

CREATE UNIQUE INDEX IF NOT EXISTS billing_invoices_org_period_active_unique
    ON billing_invoices (org_id, period_start, period_end)
    WHERE status <> 'void';
