-- Round 3 security & data-integrity fixes.

-- 1. Prevent deleted organizations from escalating access keys to org_id = NULL (cross-org access).
UPDATE access_keys ak
SET org_id = ak.user_id
WHERE ak.org_id IS NULL
  AND EXISTS (SELECT 1 FROM organizations o WHERE o.id = ak.user_id);

DELETE FROM access_keys WHERE org_id IS NULL;

ALTER TABLE access_keys DROP CONSTRAINT IF EXISTS access_keys_org_id_fkey;
ALTER TABLE access_keys
    ADD CONSTRAINT access_keys_org_id_fkey
    FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE;

-- 2. Prevent deleting a former team founder user from cascading and wiping team org billing history.
ALTER TABLE billing_accounts DROP CONSTRAINT IF EXISTS billing_accounts_user_id_fkey;
ALTER TABLE billing_accounts
    ADD CONSTRAINT billing_accounts_user_id_fkey
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL;

ALTER TABLE usage_daily DROP CONSTRAINT IF EXISTS usage_daily_user_id_fkey;
ALTER TABLE usage_daily
    ADD CONSTRAINT usage_daily_user_id_fkey
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL;

ALTER TABLE billing_invoices DROP CONSTRAINT IF EXISTS billing_invoices_user_id_fkey;
ALTER TABLE billing_invoices
    ADD CONSTRAINT billing_invoices_user_id_fkey
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL;

ALTER TABLE billing_credit_ledger DROP CONSTRAINT IF EXISTS billing_credit_ledger_user_id_fkey;
ALTER TABLE billing_credit_ledger
    ADD CONSTRAINT billing_credit_ledger_user_id_fkey
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL;

-- 3. Prevent unverified custom domain squatting: only verified domains are globally unique.
ALTER TABLE bucket_domains DROP CONSTRAINT IF EXISTS bucket_domains_domain_key;
CREATE UNIQUE INDEX IF NOT EXISTS idx_bucket_domains_verified_domain
    ON bucket_domains (domain) WHERE is_verified = true;
CREATE UNIQUE INDEX IF NOT EXISTS idx_bucket_domains_bucket_domain
    ON bucket_domains (bucket_id, domain);
