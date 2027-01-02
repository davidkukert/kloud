CREATE INDEX IF NOT EXISTS idx_objects_tags_gin
    ON objects USING GIN (tags)
    WHERE is_latest = true AND is_delete_marker = false;

CREATE INDEX IF NOT EXISTS idx_objects_latest_created
    ON objects (bucket_id, created_at DESC, id DESC)
    WHERE is_latest = true AND is_delete_marker = false;

CREATE INDEX IF NOT EXISTS idx_objects_latest_size
    ON objects (bucket_id, size DESC, id DESC)
    WHERE is_latest = true AND is_delete_marker = false;
