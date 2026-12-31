ALTER TABLE users
    ADD COLUMN IF NOT EXISTS totp_secret_enc TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS totp_enabled BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS oidc_subject TEXT NOT NULL DEFAULT '';

ALTER TABLE access_keys
    ADD COLUMN IF NOT EXISTS allowed_buckets TEXT[] NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS allowed_prefix TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS permissions TEXT NOT NULL DEFAULT 'readwrite'
        CHECK (permissions IN ('read', 'write', 'readwrite')),
    ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;

ALTER TABLE buckets
    ADD COLUMN IF NOT EXISTS object_lock_enabled BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS default_retention_mode TEXT NOT NULL DEFAULT ''
        CHECK (default_retention_mode IN ('', 'GOVERNANCE', 'COMPLIANCE')),
    ADD COLUMN IF NOT EXISTS default_retention_days INT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS compression TEXT NOT NULL DEFAULT ''
        CHECK (compression IN ('', 'zstd')),
    ADD COLUMN IF NOT EXISTS website_json JSONB,
    ADD COLUMN IF NOT EXISTS webhooks_json JSONB;

ALTER TABLE objects
    ADD COLUMN IF NOT EXISTS compression TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS stored_size BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS retention_mode TEXT NOT NULL DEFAULT ''
        CHECK (retention_mode IN ('', 'GOVERNANCE', 'COMPLIANCE')),
    ADD COLUMN IF NOT EXISTS retain_until TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS legal_hold BOOLEAN NOT NULL DEFAULT false;

UPDATE objects SET stored_size = size WHERE stored_size = 0 AND size > 0;

ALTER TABLE multipart_uploads
    ADD COLUMN IF NOT EXISTS compression TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS share_links (
    id UUID PRIMARY KEY,
    slug TEXT NOT NULL UNIQUE,
    bucket_id UUID NOT NULL REFERENCES buckets(id) ON DELETE CASCADE,
    object_key TEXT NOT NULL,
    version_id TEXT NOT NULL DEFAULT '',
    created_by UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    password_hash TEXT NOT NULL DEFAULT '',
    max_downloads INT NOT NULL DEFAULT 0,
    download_count INT NOT NULL DEFAULT 0,
    expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS replication_rules (
    id UUID PRIMARY KEY,
    source_bucket_id UUID NOT NULL REFERENCES buckets(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    prefix TEXT NOT NULL DEFAULT '',
    dest_type TEXT NOT NULL CHECK (dest_type IN ('local', 's3')),
    dest_bucket TEXT NOT NULL,
    dest_endpoint TEXT NOT NULL DEFAULT '',
    dest_region TEXT NOT NULL DEFAULT 'us-east-1',
    dest_access_key TEXT NOT NULL DEFAULT '',
    dest_secret_enc TEXT NOT NULL DEFAULT '',
    replicate_deletes BOOLEAN NOT NULL DEFAULT false,
    is_active BOOLEAN NOT NULL DEFAULT true,
    last_synced_at TIMESTAMPTZ,
    last_error TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_objects_dedup
    ON objects (checksum_sha256, compression)
    WHERE sse_algorithm = '' AND is_delete_marker = false;

CREATE INDEX IF NOT EXISTS idx_objects_storage_key
    ON objects (storage_key)
    WHERE storage_key <> '';

CREATE INDEX IF NOT EXISTS idx_share_links_bucket
    ON share_links (bucket_id);

CREATE INDEX IF NOT EXISTS idx_replication_rules_source
    ON replication_rules (source_bucket_id);
