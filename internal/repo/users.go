package repo

import (
	"context"
	"errors"
	"fmt"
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
	err := r.pool.QueryRow(ctx, `
		INSERT INTO users (id, username, email, password_hash, role, is_active, quota_bytes, totp_secret_enc, totp_enabled, oidc_subject)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		RETURNING created_at, updated_at
	`, u.ID, u.Username, u.Email, u.PasswordHash, u.Role, u.IsActive, u.QuotaBytes, u.TOTPSecretEnc, u.TOTPEnabled, u.OIDCSubject).Scan(&u.CreatedAt, &u.UpdatedAt)
	if isUniqueViolation(err) {
		return ErrAlreadyExists
	}
	return err
}

func (r *UserRepo) GetUserByID(ctx context.Context, id uuid.UUID) (*model.User, error) {
	u := &model.User{}
	err := r.pool.QueryRow(ctx, `
		SELECT u.id, u.username, u.email, u.password_hash, u.role, u.is_active, u.quota_bytes,
		       COALESCE(agg.used_bytes, 0), u.totp_secret_enc, u.totp_enabled, u.oidc_subject,
		       u.created_at, u.updated_at
		FROM users u
		LEFT JOIN (
			SELECT b.owner_id, COALESCE(SUM(o.size), 0) AS used_bytes
			FROM buckets b
			LEFT JOIN objects o ON o.bucket_id = b.id AND o.is_delete_marker = false
			GROUP BY b.owner_id
		) agg ON agg.owner_id = u.id
		WHERE u.id = $1
	`, id).Scan(&u.ID, &u.Username, &u.Email, &u.PasswordHash, &u.Role, &u.IsActive, &u.QuotaBytes, &u.UsedBytes, &u.TOTPSecretEnc, &u.TOTPEnabled, &u.OIDCSubject, &u.CreatedAt, &u.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return u, err
}

func (r *UserRepo) GetUserByUsernameOrEmail(ctx context.Context, identifier string) (*model.User, error) {
	u := &model.User{}
	err := r.pool.QueryRow(ctx, `
		SELECT id, username, email, password_hash, role, is_active, quota_bytes,
		       totp_secret_enc, totp_enabled, oidc_subject, created_at, updated_at
		FROM users
		WHERE lower(username) = lower($1) OR lower(email) = lower($1)
	`, identifier).Scan(&u.ID, &u.Username, &u.Email, &u.PasswordHash, &u.Role, &u.IsActive, &u.QuotaBytes, &u.TOTPSecretEnc, &u.TOTPEnabled, &u.OIDCSubject, &u.CreatedAt, &u.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return u, err
}

func (r *UserRepo) GetUserByOIDCSubject(ctx context.Context, sub string) (*model.User, error) {
	u := &model.User{}
	err := r.pool.QueryRow(ctx, `
		SELECT id, username, email, password_hash, role, is_active, quota_bytes,
		       totp_secret_enc, totp_enabled, oidc_subject, created_at, updated_at
		FROM users
		WHERE oidc_subject = $1 AND oidc_subject <> ''
	`, sub).Scan(&u.ID, &u.Username, &u.Email, &u.PasswordHash, &u.Role, &u.IsActive, &u.QuotaBytes, &u.TOTPSecretEnc, &u.TOTPEnabled, &u.OIDCSubject, &u.CreatedAt, &u.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return u, err
}

func (r *UserRepo) ListUsers(ctx context.Context) ([]model.User, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT u.id, u.username, u.email, u.password_hash, u.role, u.is_active, u.quota_bytes,
		       COALESCE(agg.used_bytes, 0), u.totp_secret_enc, u.totp_enabled, u.oidc_subject,
		       u.created_at, u.updated_at
		FROM users u
		LEFT JOIN (
			SELECT b.owner_id, COALESCE(SUM(o.size), 0) AS used_bytes
			FROM buckets b
			LEFT JOIN objects o ON o.bucket_id = b.id AND o.is_delete_marker = false
			GROUP BY b.owner_id
		) agg ON agg.owner_id = u.id
		ORDER BY u.created_at ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var users []model.User
	for rows.Next() {
		var u model.User
		if err := rows.Scan(&u.ID, &u.Username, &u.Email, &u.PasswordHash, &u.Role, &u.IsActive, &u.QuotaBytes, &u.UsedBytes, &u.TOTPSecretEnc, &u.TOTPEnabled, &u.OIDCSubject, &u.CreatedAt, &u.UpdatedAt); err != nil {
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

func (r *UserRepo) DeleteUser(ctx context.Context, id uuid.UUID) error {
	tag, err := r.pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, id)
	if isForeignKeyViolation(err) {
		return ErrUserHasBuckets
	}
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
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
	err := r.pool.QueryRow(ctx, `
		INSERT INTO access_keys (id, user_id, access_key_id, secret_key_enc, name, is_active, allowed_buckets, allowed_prefix, permissions, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		RETURNING created_at
	`, k.ID, k.UserID, k.AccessKeyID, k.SecretKeyEnc, k.Name, k.IsActive, allowed, k.AllowedPrefix, k.Permissions, k.ExpiresAt).Scan(&k.CreatedAt)
	if isUniqueViolation(err) {
		return ErrAlreadyExists
	}
	return err
}

func (r *UserRepo) GetAccessKeyByKeyID(ctx context.Context, accessKeyID string) (*model.AccessKey, *model.User, error) {
	k := &model.AccessKey{}
	u := &model.User{}
	err := r.pool.QueryRow(ctx, `
		SELECT ak.id, ak.user_id, ak.access_key_id, ak.secret_key_enc, ak.name, ak.is_active,
		       ak.allowed_buckets, ak.allowed_prefix, ak.permissions, ak.expires_at,
		       ak.last_used_at, ak.created_at,
		       u.id, u.username, u.email, u.password_hash, u.role, u.is_active, u.quota_bytes,
		       u.totp_secret_enc, u.totp_enabled, u.oidc_subject, u.created_at, u.updated_at
		FROM access_keys ak
		JOIN users u ON u.id = ak.user_id
		WHERE ak.access_key_id = $1
	`, accessKeyID).Scan(
		&k.ID, &k.UserID, &k.AccessKeyID, &k.SecretKeyEnc, &k.Name, &k.IsActive,
		&k.AllowedBuckets, &k.AllowedPrefix, &k.Permissions, &k.ExpiresAt,
		&k.LastUsedAt, &k.CreatedAt,
		&u.ID, &u.Username, &u.Email, &u.PasswordHash, &u.Role, &u.IsActive, &u.QuotaBytes,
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
		SELECT ak.id, ak.user_id, u.username, ak.access_key_id, ak.secret_key_enc, ak.name, ak.is_active,
		       ak.allowed_buckets, ak.allowed_prefix, ak.permissions, ak.expires_at,
		       ak.last_used_at, ak.created_at
		FROM access_keys ak
		JOIN users u ON u.id = ak.user_id
		WHERE ak.id = $1
	`, id).Scan(&k.ID, &k.UserID, &k.Username, &k.AccessKeyID, &k.SecretKeyEnc, &k.Name, &k.IsActive,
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
		SELECT ak.id, ak.user_id, u.username, ak.access_key_id, ak.secret_key_enc, ak.name, ak.is_active,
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
		if err := rows.Scan(&k.ID, &k.UserID, &k.Username, &k.AccessKeyID, &k.SecretKeyEnc, &k.Name, &k.IsActive,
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
		RETURNING id, user_id, access_key_id, secret_key_enc, name, is_active,
		          allowed_buckets, allowed_prefix, permissions, expires_at, last_used_at, created_at
	`, id, active).Scan(&k.ID, &k.UserID, &k.AccessKeyID, &k.SecretKeyEnc, &k.Name, &k.IsActive,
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

func (r *UserRepo) CreateSession(ctx context.Context, tokenHash string, userID uuid.UUID, expiresAt time.Time) error {
	_, err := r.pool.Exec(ctx, `
		INSERT INTO sessions (token_hash, user_id, expires_at)
		VALUES ($1, $2, $3)
	`, tokenHash, userID, expiresAt)
	return err
}

func (r *UserRepo) GetSessionUser(ctx context.Context, tokenHash string) (*model.User, error) {
	u := &model.User{}
	err := r.pool.QueryRow(ctx, `
		SELECT u.id, u.username, u.email, u.password_hash, u.role, u.is_active, u.quota_bytes,
		       u.totp_secret_enc, u.totp_enabled, u.oidc_subject, u.created_at, u.updated_at
		FROM sessions s
		JOIN users u ON u.id = s.user_id
		WHERE s.token_hash = $1 AND s.expires_at > NOW() AND u.is_active = true
	`, tokenHash).Scan(&u.ID, &u.Username, &u.Email, &u.PasswordHash, &u.Role, &u.IsActive, &u.QuotaBytes,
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

func (r *UserRepo) DeleteExpiredSessions(ctx context.Context) (int64, error) {
	tag, err := r.pool.Exec(ctx, `DELETE FROM sessions WHERE expires_at <= NOW()`)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

func (r *UserRepo) Pool() *pgxpool.Pool {
	return r.pool
}
