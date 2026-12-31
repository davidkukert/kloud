-- Enforce unique OIDC subject (link accounts strictly by sub)
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_oidc_subject_unique
    ON users (oidc_subject)
    WHERE oidc_subject <> '';

-- Store display_name from /userinfo (synced on every OIDC login)
ALTER TABLE users
    ADD COLUMN IF NOT EXISTS display_name TEXT NOT NULL DEFAULT '';

-- Store server-side AES-256-GCM encrypted ID token on session for /end_session id_token_hint
ALTER TABLE sessions
    ADD COLUMN IF NOT EXISTS oidc_id_token_enc TEXT NOT NULL DEFAULT '';
