ALTER TABLE users
    ADD COLUMN IF NOT EXISTS quota_bytes BIGINT NOT NULL DEFAULT 0;

ALTER TABLE buckets
    ADD COLUMN IF NOT EXISTS quota_bytes BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS policy_json JSONB,
    ADD COLUMN IF NOT EXISTS cors_json JSONB,
    ADD COLUMN IF NOT EXISTS lifecycle_json JSONB,
    ADD COLUMN IF NOT EXISTS default_encryption TEXT NOT NULL DEFAULT ''
        CHECK (default_encryption IN ('', 'AES256'));

ALTER TABLE objects
    ADD COLUMN IF NOT EXISTS sse_algorithm TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS sse_key_enc TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS tags JSONB NOT NULL DEFAULT '{}'::jsonb;

ALTER TABLE multipart_uploads
    ADD COLUMN IF NOT EXISTS sse_algorithm TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS tags JSONB NOT NULL DEFAULT '{}'::jsonb;

CREATE TABLE IF NOT EXISTS audit_logs (
    id BIGSERIAL PRIMARY KEY,
    actor_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    actor_username TEXT NOT NULL DEFAULT 'anonymous',
    source TEXT NOT NULL CHECK (source IN ('s3', 'console', 'lifecycle')),
    action TEXT NOT NULL,
    bucket_name TEXT NOT NULL DEFAULT '',
    object_key TEXT NOT NULL DEFAULT '',
    status_code INT NOT NULL DEFAULT 200,
    remote_ip TEXT NOT NULL DEFAULT '',
    request_id TEXT NOT NULL DEFAULT '',
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at
    ON audit_logs (created_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_logs_bucket_created
    ON audit_logs (bucket_name, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_logs_action_created
    ON audit_logs (action, created_at DESC);
