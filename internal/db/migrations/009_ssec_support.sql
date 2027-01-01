-- SSE-C (Server-Side Encryption with Customer-Provided Keys) metadata columns.
ALTER TABLE objects
    ADD COLUMN IF NOT EXISTS sse_customer_key_md5 TEXT NOT NULL DEFAULT '';

ALTER TABLE multipart_uploads
    ADD COLUMN IF NOT EXISTS sse_customer_key_md5 TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS sse_key_enc TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS sse_temp_key_enc TEXT NOT NULL DEFAULT '';
