CREATE TABLE IF NOT EXISTS bucket_domains (
    id UUID PRIMARY KEY,
    bucket_id UUID NOT NULL REFERENCES buckets(id) ON DELETE CASCADE,
    domain TEXT NOT NULL UNIQUE,
    prefix TEXT NOT NULL DEFAULT '',
    mode TEXT NOT NULL DEFAULT 'auto'
        CHECK (mode IN ('auto', 'objects', 'website')),
    cache_control TEXT NOT NULL DEFAULT '',
    force_https BOOLEAN NOT NULL DEFAULT false,
    verification_token TEXT NOT NULL,
    is_verified BOOLEAN NOT NULL DEFAULT false,
    verified_at TIMESTAMPTZ,
    last_check_at TIMESTAMPTZ,
    last_error TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_bucket_domains_bucket_id
    ON bucket_domains (bucket_id, created_at DESC);
