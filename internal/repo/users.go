package repo

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/davidkukert/kloud/internal/model"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrNotFound          = errors.New("not found")
	ErrAlreadyExists     = errors.New("already exists")
	ErrBucketNotEmpty    = errors.New("bucket not empty")
	ErrUserHasBuckets    = errors.New("user still owns buckets")
	ErrInvalidTransition = errors.New("invalid state transition")
)

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func isForeignKeyViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23503"
}

// UserRepo manages users, scoped access keys, TOTP 2FA, OIDC links, and sessions.
type UserRepo struct {
	pool *pgxpool.Pool
}

func NewUserRepo(pool *pgxpool.Pool) *UserRepo {
	return &UserRepo{pool: pool}
}

func (r *UserRepo) CountUsers(ctx context.Context) (int64, error) {
	var count int64
	if err := r.pool.QueryRow(ctx, `SELECT COUNT(*) FROM users`).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

func (r *UserRepo) CreateUser(ctx context.Context, u *model.User) error {
	if u.ID == uuid.Nil {
		u.ID = uuid.New()
	}
	if u.EmailVerified && u.EmailVerifiedAt == nil {
		now := time.Now().UTC()
		u.EmailVerifiedAt = &now
	}
	err := r.pool.QueryRow(ctx, `
		INSERT INTO users (id, username, display_name, email, email_verified, email_verified_at, password_hash, role, is_active, quota_bytes, totp_secret_enc, totp_enabled, oidc_subject)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
		RETURNING created_at, updated_at
	`, u.ID, u.Username, u.DisplayName, u.Email, u.EmailVerified, u.EmailVerifiedAt, u.PasswordHash, u.Role, u.IsActive, u.QuotaBytes, u.TOTPSecretEnc, u.TOTPEnabled, u.OIDCSubject).Scan(&u.CreatedAt, &u.UpdatedAt)
	if isUniqueViolation(err) {
		return ErrAlreadyExists
	}
	return err
}

func (r *UserRepo) GetUserByID(ctx context.Context, id uuid.UUID) (*model.User, error) {
	u := &model.User{}
	err := r.pool.QueryRow(ctx, `
		SELECT u.id, u.username, u.display_name, u.email, u.email_verified, u.email_verified_at, u.password_hash, u.role, u.is_active, u.quota_bytes,
		       COALESCE(agg.used_bytes, 0), u.totp_secret_enc, u.totp_enabled, u.oidc_subject,
		       u.created_at, u.updated_at
		FROM users u
		LEFT JOIN (
			SELECT COALESCE(b.org_id, b.owner_id) AS org_id, COALESCE(SUM(o.size), 0) AS used_bytes
			FROM buckets b
			LEFT JOIN objects o ON o.bucket_id = b.id AND o.is_delete_marker = false
			GROUP BY COALESCE(b.org_id, b.owner_id)
		) agg ON agg.org_id = u.id
		WHERE u.id = $1
	`, id).Scan(&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.EmailVerified, &u.EmailVerifiedAt, &u.PasswordHash, &u.Role, &u.IsActive, &u.QuotaBytes, &u.UsedBytes, &u.TOTPSecretEnc, &u.TOTPEnabled, &u.OIDCSubject, &u.CreatedAt, &u.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return u, err
}

func (r *UserRepo) GetUserByUsernameOrEmail(ctx context.Context, identifier string) (*model.User, error) {
	u := &model.User{}
	err := r.pool.QueryRow(ctx, `
		SELECT id, username, display_name, email, email_verified, email_verified_at, password_hash, role, is_active, quota_bytes,
		       totp_secret_enc, totp_enabled, oidc_subject, created_at, updated_at
		FROM users
		WHERE lower(username) = lower($1) OR lower(email) = lower($1)
	`, identifier).Scan(&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.EmailVerified, &u.EmailVerifiedAt, &u.PasswordHash, &u.Role, &u.IsActive, &u.QuotaBytes, &u.TOTPSecretEnc, &u.TOTPEnabled, &u.OIDCSubject, &u.CreatedAt, &u.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return u, err
}

func (r *UserRepo) GetUserByOIDCSubject(ctx context.Context, sub string) (*model.User, error) {
	u := &model.User{}
	err := r.pool.QueryRow(ctx, `
		SELECT id, username, display_name, email, email_verified, email_verified_at, password_hash, role, is_active, quota_bytes,
		       totp_secret_enc, totp_enabled, oidc_subject, created_at, updated_at
		FROM users
		WHERE oidc_subject = $1 AND oidc_subject <> ''
	`, sub).Scan(&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.EmailVerified, &u.EmailVerifiedAt, &u.PasswordHash, &u.Role, &u.IsActive, &u.QuotaBytes, &u.TOTPSecretEnc, &u.TOTPEnabled, &u.OIDCSubject, &u.CreatedAt, &u.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return u, err
}

func (r *UserRepo) LinkUserOIDCSubject(ctx context.Context, userID uuid.UUID, sub string) (bool, error) {
	tag, err := r.pool.Exec(ctx, `
		UPDATE users
		SET oidc_subject = $2, updated_at = NOW()
		WHERE id = $1 AND oidc_subject = '' AND email_verified = true
	`, userID, sub)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (r *UserRepo) SyncOIDCUserProfile(ctx context.Context, userID uuid.UUID, email string, emailVerified bool, displayName, role string) (*model.User, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	displayName = strings.TrimSpace(displayName)
	if email != "" {
		_, err := r.pool.Exec(ctx, `
			UPDATE users
			SET email = $2,
			    email_verified = $3,
			    email_verified_at = CASE WHEN $3 THEN NOW() ELSE NULL END,
			    updated_at = NOW()
			WHERE id = $1 AND lower(email) <> $2
		`, userID, email, emailVerified)
		if isUniqueViolation(err) {
			slog.Warn("oidc email sync skipped due to conflict", "user_id", userID, "email", email)
		} else if err != nil {
			return nil, err
		}
	}
	if role != "" {
		if _, err := r.pool.Exec(ctx, `
			UPDATE users
			SET display_name = CASE WHEN $2 <> '' THEN $2 ELSE display_name END,
			    email_verified = CASE WHEN $4 THEN true ELSE email_verified END,
			    email_verified_at = CASE WHEN $4 THEN COALESCE(email_verified_at, NOW()) ELSE email_verified_at END,
			    role = $3,
			    updated_at = NOW()
			WHERE id = $1
		`, userID, displayName, role, emailVerified); err != nil {
			return nil, err
		}
	} else {
		if _, err := r.pool.Exec(ctx, `
			UPDATE users
			SET display_name = CASE WHEN $2 <> '' THEN $2 ELSE display_name END,
			    email_verified = CASE WHEN $3 THEN true ELSE email_verified END,
			    email_verified_at = CASE WHEN $3 THEN COALESCE(email_verified_at, NOW()) ELSE email_verified_at END,
			    updated_at = NOW()
			WHERE id = $1
		`, userID, displayName, emailVerified); err != nil {
			return nil, err
		}
	}
	return r.GetUserByID(ctx, userID)
}

func (r *UserRepo) ListUsers(ctx context.Context) ([]model.User, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT u.id, u.username, u.display_name, u.email, u.email_verified, u.email_verified_at, u.password_hash, u.role, u.is_active, u.quota_bytes,
		       COALESCE(agg.used_bytes, 0), u.totp_secret_enc, u.totp_enabled, u.oidc_subject,
		       u.created_at, u.updated_at
		FROM users u
		LEFT JOIN (
			SELECT COALESCE(b.org_id, b.owner_id) AS org_id, COALESCE(SUM(o.size), 0) AS used_bytes
			FROM buckets b
			LEFT JOIN objects o ON o.bucket_id = b.id AND o.is_delete_marker = false
			GROUP BY COALESCE(b.org_id, b.owner_id)
		) agg ON agg.org_id = u.id
		ORDER BY u.created_at ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var users []model.User
	for rows.Next() {
		var u model.User
		if err := rows.Scan(&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.EmailVerified, &u.EmailVerifiedAt, &u.PasswordHash, &u.Role, &u.IsActive, &u.QuotaBytes, &u.UsedBytes, &u.TOTPSecretEnc, &u.TOTPEnabled, &u.OIDCSubject, &u.CreatedAt, &u.UpdatedAt); err != nil {
			return nil, err
		}
		users = append(users, u)
	}
	return users, rows.Err()
}

func (r *UserRepo) UpdateUser(ctx context.Context, id uuid.UUID, role *string, isActive *bool, passwordHash *string, quotaBytes *int64) (*model.User, error) {
	u, err := r.GetUserByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if role != nil {
		u.Role = *role
	}
	if isActive != nil {
		u.IsActive = *isActive
	}
	if passwordHash != nil {
		u.PasswordHash = *passwordHash
	}
	if quotaBytes != nil {
		u.QuotaBytes = *quotaBytes
	}
	err = r.pool.QueryRow(ctx, `
		UPDATE users
		SET role = $2, is_active = $3, password_hash = $4, quota_bytes = $5, updated_at = NOW()
		WHERE id = $1
		RETURNING updated_at
	`, u.ID, u.Role, u.IsActive, u.PasswordHash, u.QuotaBytes).Scan(&u.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return u, nil
}

func (r *UserRepo) SetUserEmailVerified(ctx context.Context, id uuid.UUID, verified bool) error {
	var q string
	if verified {
		q = `UPDATE users SET email_verified = true, email_verified_at = COALESCE(email_verified_at, NOW()), updated_at = NOW() WHERE id = $1`
	} else {
		q = `UPDATE users SET email_verified = false, email_verified_at = NULL, updated_at = NOW() WHERE id = $1`
	}
	tag, err := r.pool.Exec(ctx, q, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *UserRepo) UpdateUserPassword(ctx context.Context, id uuid.UUID, passwordHash string) error {
	tag, err := r.pool.Exec(ctx, `
		UPDATE users SET password_hash = $2, updated_at = NOW() WHERE id = $1
	`, id, passwordHash)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *UserRepo) SetUserTOTP(ctx context.Context, id uuid.UUID, secretEnc string, enabled bool) error {
	tag, err := r.pool.Exec(ctx, `
		UPDATE users SET totp_secret_enc = $2, totp_enabled = $3, updated_at = NOW()
		WHERE id = $1
	`, id, secretEnc, enabled)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ConsumeTOTPStep atomically records step if strictly greater than the user's previously consumed step.
func (r *UserRepo) ConsumeTOTPStep(ctx context.Context, id uuid.UUID, step int64) (bool, error) {
	tag, err := r.pool.Exec(ctx, `
		UPDATE users
		SET totp_last_used_step = $2
		WHERE id = $1 AND totp_last_used_step < $2
	`, id, step)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// ResetTOTPStep clears the last consumed TOTP step (used during 2FA re-enrollment or disable).
func (r *UserRepo) ResetTOTPStep(ctx context.Context, id uuid.UUID) error {
	_, err := r.pool.Exec(ctx, `UPDATE users SET totp_last_used_step = 0 WHERE id = $1`, id)
	return err
}

func (r *UserRepo) DeleteUser(ctx context.Context, id uuid.UUID) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Remove the user's personal org first; FK RESTRICT rejects if buckets exist.
	if _, err := tx.Exec(ctx, `DELETE FROM organizations WHERE id = $1 AND is_personal = true`, id); err != nil {
		if isForeignKeyViolation(err) {
			return ErrUserHasBuckets
		}
		return err
	}
	tag, err := tx.Exec(ctx, `DELETE FROM users WHERE id = $1`, id)
	if isForeignKeyViolation(err) {
		return ErrUserHasBuckets
	}
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return tx.Commit(ctx)
}

func (r *UserRepo) CreateAuthToken(ctx context.Context, t *model.AuthToken) error {
	if t.ID == uuid.Nil {
		t.ID = uuid.New()
	}
	return r.pool.QueryRow(ctx, `
		INSERT INTO auth_tokens (id, user_id, purpose, token_hash, expires_at)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING created_at
	`, t.ID, t.UserID, t.Purpose, t.TokenHash, t.ExpiresAt).Scan(&t.CreatedAt)
}

func (r *UserRepo) ConsumeAuthToken(ctx context.Context, purpose, tokenHash string) (*model.AuthToken, error) {
	var t model.AuthToken
	err := r.pool.QueryRow(ctx, `
		UPDATE auth_tokens
		SET used_at = NOW()
		WHERE token_hash = $1 AND purpose = $2 AND used_at IS NULL AND expires_at > NOW()
		RETURNING id, user_id, purpose, token_hash, expires_at, used_at, created_at
	`, tokenHash, purpose).Scan(&t.ID, &t.UserID, &t.Purpose, &t.TokenHash, &t.ExpiresAt, &t.UsedAt, &t.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func (r *UserRepo) InvalidateAuthTokens(ctx context.Context, userID uuid.UUID, purpose string) error {
	_, err := r.pool.Exec(ctx, `
		UPDATE auth_tokens SET used_at = NOW()
		WHERE user_id = $1 AND purpose = $2 AND used_at IS NULL
	`, userID, purpose)
	return err
}

func (r *UserRepo) CreateAccessKey(ctx context.Context, k *model.AccessKey) error {
	if k.ID == uuid.Nil {
		k.ID = uuid.New()
	}
	if k.Permissions == "" {
		k.Permissions = model.KeyPermReadWrite
	}
	allowed := k.AllowedBuckets
	if allowed == nil {
		allowed = []string{}
	}
	orgID := k.OrgID
	if orgID == nil || *orgID == uuid.Nil {
		uCopy := k.UserID
		orgID = &uCopy
	}
	if *orgID == k.UserID {
		var uname string
		_ = r.pool.QueryRow(ctx, `SELECT username FROM users WHERE id = $1`, k.UserID).Scan(&uname)
		if uname == "" {
			uname = "user"
		}
		slug := SlugifyOrg(uname) + "-" + k.UserID.String()[:6]
		_, _ = r.pool.Exec(ctx, `
			INSERT INTO organizations (id, name, slug, is_personal, owner_user_id)
			VALUES ($1, $2, $3, true, $1)
			ON CONFLICT (id) DO NOTHING
		`, k.UserID, uname, slug)
		_, _ = r.pool.Exec(ctx, `
			INSERT INTO organization_members (org_id, user_id, role)
			VALUES ($1, $1, 'owner')
			ON CONFLICT (org_id, user_id) DO NOTHING
		`, k.UserID)
	}
	err := r.pool.QueryRow(ctx, `
		INSERT INTO access_keys (id, user_id, org_id, access_key_id, secret_key_enc, name, is_active, allowed_buckets, allowed_prefix, permissions, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		RETURNING created_at
	`, k.ID, k.UserID, orgID, k.AccessKeyID, k.SecretKeyEnc, k.Name, k.IsActive, allowed, k.AllowedPrefix, k.Permissions, k.ExpiresAt).Scan(&k.CreatedAt)
	if isUniqueViolation(err) {
		return ErrAlreadyExists
	}
	return err
}

func (r *UserRepo) GetAccessKeyByKeyID(ctx context.Context, accessKeyID string) (*model.AccessKey, *model.User, error) {
	k := &model.AccessKey{}
	u := &model.User{}
	err := r.pool.QueryRow(ctx, `
		SELECT ak.id, ak.user_id, ak.org_id, ak.access_key_id, ak.secret_key_enc, ak.name, ak.is_active,
		       ak.allowed_buckets, ak.allowed_prefix, ak.permissions, ak.expires_at,
		       ak.last_used_at, ak.created_at,
		       u.id, u.username, u.display_name, u.email, u.email_verified, u.email_verified_at, u.password_hash, u.role, u.is_active, u.quota_bytes,
		       u.totp_secret_enc, u.totp_enabled, u.oidc_subject, u.created_at, u.updated_at
		FROM access_keys ak
		JOIN users u ON u.id = ak.user_id
		WHERE ak.access_key_id = $1
	`, accessKeyID).Scan(
		&k.ID, &k.UserID, &k.OrgID, &k.AccessKeyID, &k.SecretKeyEnc, &k.Name, &k.IsActive,
		&k.AllowedBuckets, &k.AllowedPrefix, &k.Permissions, &k.ExpiresAt,
		&k.LastUsedAt, &k.CreatedAt,
		&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.EmailVerified, &u.EmailVerifiedAt, &u.PasswordHash, &u.Role, &u.IsActive, &u.QuotaBytes,
		&u.TOTPSecretEnc, &u.TOTPEnabled, &u.OIDCSubject, &u.CreatedAt, &u.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	k.Username = u.Username
	return k, u, nil
}

func (r *UserRepo) GetAccessKeyByID(ctx context.Context, id uuid.UUID) (*model.AccessKey, error) {
	k := &model.AccessKey{}
	err := r.pool.QueryRow(ctx, `
		SELECT ak.id, ak.user_id, ak.org_id, u.username, ak.access_key_id, ak.secret_key_enc, ak.name, ak.is_active,
		       ak.allowed_buckets, ak.allowed_prefix, ak.permissions, ak.expires_at,
		       ak.last_used_at, ak.created_at
		FROM access_keys ak
		JOIN users u ON u.id = ak.user_id
		WHERE ak.id = $1
	`, id).Scan(&k.ID, &k.UserID, &k.OrgID, &k.Username, &k.AccessKeyID, &k.SecretKeyEnc, &k.Name, &k.IsActive,
		&k.AllowedBuckets, &k.AllowedPrefix, &k.Permissions, &k.ExpiresAt, &k.LastUsedAt, &k.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return k, err
}

func (r *UserRepo) ListAccessKeys(ctx context.Context, userID *uuid.UUID) ([]model.AccessKey, error) {
	var (
		rows pgx.Rows
		err  error
	)
	base := `
		SELECT ak.id, ak.user_id, ak.org_id, u.username, ak.access_key_id, ak.secret_key_enc, ak.name, ak.is_active,
		       ak.allowed_buckets, ak.allowed_prefix, ak.permissions, ak.expires_at,
		       ak.last_used_at, ak.created_at
		FROM access_keys ak
		JOIN users u ON u.id = ak.user_id
	`
	if userID != nil {
		rows, err = r.pool.Query(ctx, base+` WHERE ak.user_id = $1 ORDER BY ak.created_at DESC`, *userID)
	} else {
		rows, err = r.pool.Query(ctx, base+` ORDER BY ak.created_at DESC`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	keys := make([]model.AccessKey, 0)
	for rows.Next() {
		var k model.AccessKey
		if err := rows.Scan(&k.ID, &k.UserID, &k.OrgID, &k.Username, &k.AccessKeyID, &k.SecretKeyEnc, &k.Name, &k.IsActive,
			&k.AllowedBuckets, &k.AllowedPrefix, &k.Permissions, &k.ExpiresAt, &k.LastUsedAt, &k.CreatedAt); err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	return keys, rows.Err()
}

func (r *UserRepo) ListAccessKeysByOrg(ctx context.Context, orgID uuid.UUID) ([]model.AccessKey, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT ak.id, ak.user_id, ak.org_id, u.username, ak.access_key_id, ak.secret_key_enc, ak.name, ak.is_active,
		       ak.allowed_buckets, ak.allowed_prefix, ak.permissions, ak.expires_at,
		       ak.last_used_at, ak.created_at
		FROM access_keys ak
		JOIN users u ON u.id = ak.user_id
		WHERE ak.org_id = $1
		ORDER BY ak.created_at DESC
	`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	keys := make([]model.AccessKey, 0)
	for rows.Next() {
		var k model.AccessKey
		if err := rows.Scan(&k.ID, &k.UserID, &k.OrgID, &k.Username, &k.AccessKeyID, &k.SecretKeyEnc, &k.Name, &k.IsActive,
			&k.AllowedBuckets, &k.AllowedPrefix, &k.Permissions, &k.ExpiresAt, &k.LastUsedAt, &k.CreatedAt); err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	return keys, rows.Err()
}

func (r *UserRepo) UpdateAccessKeyActive(ctx context.Context, id uuid.UUID, active bool) (*model.AccessKey, error) {
	k := &model.AccessKey{}
	err := r.pool.QueryRow(ctx, `
		UPDATE access_keys
		SET is_active = $2
		WHERE id = $1
		RETURNING id, user_id, org_id, access_key_id, secret_key_enc, name, is_active,
		          allowed_buckets, allowed_prefix, permissions, expires_at, last_used_at, created_at
	`, id, active).Scan(&k.ID, &k.UserID, &k.OrgID, &k.AccessKeyID, &k.SecretKeyEnc, &k.Name, &k.IsActive,
		&k.AllowedBuckets, &k.AllowedPrefix, &k.Permissions, &k.ExpiresAt, &k.LastUsedAt, &k.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return k, err
}

func (r *UserRepo) TouchAccessKeyLastUsed(ctx context.Context, id uuid.UUID) {
	_, _ = r.pool.Exec(ctx, `UPDATE access_keys SET last_used_at = NOW() WHERE id = $1`, id)
}

func (r *UserRepo) DeleteAccessKey(ctx context.Context, id uuid.UUID) error {
	tag, err := r.pool.Exec(ctx, `DELETE FROM access_keys WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *UserRepo) DeactivateAccessKeysForOrgUser(ctx context.Context, orgID, userID uuid.UUID) error {
	_, err := r.pool.Exec(ctx, `UPDATE access_keys SET is_active = FALSE WHERE org_id = $1 AND user_id = $2`, orgID, userID)
	return err
}

func (r *UserRepo) CreateSession(ctx context.Context, tokenHash string, userID uuid.UUID, expiresAt time.Time) error {
	return r.CreateSessionWithIDToken(ctx, tokenHash, userID, expiresAt, "")
}

func (r *UserRepo) CreateSessionWithIDToken(ctx context.Context, tokenHash string, userID uuid.UUID, expiresAt time.Time, oidcIDTokenEnc string) error {
	_, err := r.pool.Exec(ctx, `
		INSERT INTO sessions (token_hash, user_id, expires_at, oidc_id_token_enc)
		VALUES ($1, $2, $3, $4)
	`, tokenHash, userID, expiresAt, oidcIDTokenEnc)
	return err
}

func (r *UserRepo) GetSessionUser(ctx context.Context, tokenHash string) (*model.User, error) {
	u := &model.User{}
	err := r.pool.QueryRow(ctx, `
		SELECT u.id, u.username, u.display_name, u.email, u.email_verified, u.email_verified_at, u.password_hash, u.role, u.is_active, u.quota_bytes,
		       u.totp_secret_enc, u.totp_enabled, u.oidc_subject, u.created_at, u.updated_at
		FROM sessions s
		JOIN users u ON u.id = s.user_id
		WHERE s.token_hash = $1 AND s.expires_at > NOW() AND u.is_active = true
	`, tokenHash).Scan(&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.EmailVerified, &u.EmailVerifiedAt, &u.PasswordHash, &u.Role, &u.IsActive, &u.QuotaBytes,
		&u.TOTPSecretEnc, &u.TOTPEnabled, &u.OIDCSubject, &u.CreatedAt, &u.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get session user: %w", err)
	}
	return u, nil
}

func (r *UserRepo) DeleteSession(ctx context.Context, tokenHash string) error {
	_, err := r.pool.Exec(ctx, `DELETE FROM sessions WHERE token_hash = $1`, tokenHash)
	return err
}

func (r *UserRepo) DeleteSessionReturningIDToken(ctx context.Context, tokenHash string) (string, error) {
	var enc string
	err := r.pool.QueryRow(ctx, `
		DELETE FROM sessions WHERE token_hash = $1 RETURNING oidc_id_token_enc
	`, tokenHash).Scan(&enc)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return enc, err
}

func (r *UserRepo) DeleteUserSessions(ctx context.Context, userID uuid.UUID) error {
	_, err := r.pool.Exec(ctx, `DELETE FROM sessions WHERE user_id = $1`, userID)
	return err
}

// DeleteUserSessionsExcept revokes all active sessions for userID except keepTokenHash.
func (r *UserRepo) DeleteUserSessionsExcept(ctx context.Context, userID uuid.UUID, keepTokenHash string) error {
	if keepTokenHash == "" {
		return r.DeleteUserSessions(ctx, userID)
	}
	_, err := r.pool.Exec(ctx, `DELETE FROM sessions WHERE user_id = $1 AND token_hash <> $2`, userID, keepTokenHash)
	return err
}

func (r *UserRepo) DeleteExpiredSessions(ctx context.Context) (int64, error) {
	tag, err := r.pool.Exec(ctx, `DELETE FROM sessions WHERE expires_at <= NOW()`)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

func (r *UserRepo) DeleteExpiredAuthTokens(ctx context.Context) (int64, error) {
	tag, err := r.pool.Exec(ctx, `DELETE FROM auth_tokens WHERE expires_at < NOW() OR used_at < NOW() - INTERVAL '7 days'`)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

func (r *UserRepo) Pool() *pgxpool.Pool {
	return r.pool
}
