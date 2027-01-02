CREATE TABLE IF NOT EXISTS webhook_deliveries (
    id UUID PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('bucket', 'billing')),
    bucket_id UUID REFERENCES buckets(id) ON DELETE CASCADE,
    bucket_name TEXT NOT NULL DEFAULT '',
    webhook_id TEXT NOT NULL DEFAULT '',
    event_name TEXT NOT NULL,
    target_url TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('success', 'failed')),
    http_status INT NOT NULL DEFAULT 0,
    attempts INT NOT NULL DEFAULT 1,
    duration_ms BIGINT NOT NULL DEFAULT 0,
    response_body TEXT NOT NULL DEFAULT '',
    error_message TEXT NOT NULL DEFAULT '',
    retried_from_id UUID REFERENCES webhook_deliveries(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_kind_created
    ON webhook_deliveries (kind, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_bucket_created
    ON webhook_deliveries (bucket_id, created_at DESC)
    WHERE bucket_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_webhook_created
    ON webhook_deliveries (webhook_id, created_at DESC)
    WHERE webhook_id <> '';
