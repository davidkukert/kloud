package repo

import (
	"context"
	"errors"

	"github.com/davidkukert/kloud/internal/model"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ShareRepo manages friendly short share links (/s/<slug>).
type ShareRepo struct {
	pool *pgxpool.Pool
}

func NewShareRepo(pool *pgxpool.Pool) *ShareRepo {
	return &ShareRepo{pool: pool}
}

func (r *ShareRepo) CreateShare(ctx context.Context, s *model.ShareLink) error {
	if s.ID == uuid.Nil {
		s.ID = uuid.New()
	}
	err := r.pool.QueryRow(ctx, `
		INSERT INTO share_links (id, slug, bucket_id, object_key, version_id, created_by, password_hash, max_downloads, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		RETURNING created_at
	`, s.ID, s.Slug, s.BucketID, s.ObjectKey, s.VersionID, s.CreatedBy, s.PasswordHash, s.MaxDownloads, s.ExpiresAt).Scan(&s.CreatedAt)
	if isUniqueViolation(err) {
		return ErrAlreadyExists
	}
	s.HasPassword = s.PasswordHash != ""
	return err
}

func (r *ShareRepo) GetShareBySlug(ctx context.Context, slug string) (*model.ShareLink, error) {
	s := &model.ShareLink{}
	err := r.pool.QueryRow(ctx, `
		SELECT sl.id, sl.slug, sl.bucket_id, b.name, sl.object_key, sl.version_id, sl.created_by,
		       sl.password_hash, sl.max_downloads, sl.download_count, sl.expires_at, sl.created_at
		FROM share_links sl
		JOIN buckets b ON b.id = sl.bucket_id
		WHERE sl.slug = $1
	`, slug).Scan(&s.ID, &s.Slug, &s.BucketID, &s.BucketName, &s.ObjectKey, &s.VersionID, &s.CreatedBy,
		&s.PasswordHash, &s.MaxDownloads, &s.DownloadCount, &s.ExpiresAt, &s.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	s.HasPassword = s.PasswordHash != ""
	return s, err
}

func (r *ShareRepo) GetShareByID(ctx context.Context, id uuid.UUID) (*model.ShareLink, error) {
	s := &model.ShareLink{}
	err := r.pool.QueryRow(ctx, `
		SELECT sl.id, sl.slug, sl.bucket_id, b.name, sl.object_key, sl.version_id, sl.created_by,
		       sl.password_hash, sl.max_downloads, sl.download_count, sl.expires_at, sl.created_at
		FROM share_links sl
		JOIN buckets b ON b.id = sl.bucket_id
		WHERE sl.id = $1
	`, id).Scan(&s.ID, &s.Slug, &s.BucketID, &s.BucketName, &s.ObjectKey, &s.VersionID, &s.CreatedBy,
		&s.PasswordHash, &s.MaxDownloads, &s.DownloadCount, &s.ExpiresAt, &s.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	s.HasPassword = s.PasswordHash != ""
	return s, err
}

func (r *ShareRepo) ListSharesByOrg(ctx context.Context, orgID uuid.UUID) ([]model.ShareLink, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT sl.id, sl.slug, sl.bucket_id, b.name, sl.object_key, sl.version_id, sl.created_by,
		       sl.password_hash, sl.max_downloads, sl.download_count, sl.expires_at, sl.created_at
		FROM share_links sl
		JOIN buckets b ON b.id = sl.bucket_id
		WHERE COALESCE(b.org_id, b.owner_id) = $1
		ORDER BY sl.created_at DESC
	`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]model.ShareLink, 0)
	for rows.Next() {
		var s model.ShareLink
		if err := rows.Scan(&s.ID, &s.Slug, &s.BucketID, &s.BucketName, &s.ObjectKey, &s.VersionID, &s.CreatedBy,
			&s.PasswordHash, &s.MaxDownloads, &s.DownloadCount, &s.ExpiresAt, &s.CreatedAt); err != nil {
			return nil, err
		}
		s.HasPassword = s.PasswordHash != ""
		out = append(out, s)
	}
	return out, rows.Err()
}

func (r *ShareRepo) ListShares(ctx context.Context, userID *uuid.UUID) ([]model.ShareLink, error) {
	base := `
		SELECT sl.id, sl.slug, sl.bucket_id, b.name, sl.object_key, sl.version_id, sl.created_by,
		       sl.password_hash, sl.max_downloads, sl.download_count, sl.expires_at, sl.created_at
		FROM share_links sl
		JOIN buckets b ON b.id = sl.bucket_id
	`
	var (
		rows pgx.Rows
		err  error
	)
	if userID != nil {
		rows, err = r.pool.Query(ctx, base+` WHERE sl.created_by = $1 OR b.owner_id = $1 ORDER BY sl.created_at DESC`, *userID)
	} else {
		rows, err = r.pool.Query(ctx, base+` ORDER BY sl.created_at DESC`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]model.ShareLink, 0)
	for rows.Next() {
		var s model.ShareLink
		if err := rows.Scan(&s.ID, &s.Slug, &s.BucketID, &s.BucketName, &s.ObjectKey, &s.VersionID, &s.CreatedBy,
			&s.PasswordHash, &s.MaxDownloads, &s.DownloadCount, &s.ExpiresAt, &s.CreatedAt); err != nil {
			return nil, err
		}
		s.HasPassword = s.PasswordHash != ""
		out = append(out, s)
	}
	return out, rows.Err()
}

// IncrementShareDownload atomically increments download_count only if below max_downloads (when > 0) and not expired.
func (r *ShareRepo) IncrementShareDownload(ctx context.Context, id uuid.UUID) error {
	tag, err := r.pool.Exec(ctx, `
		UPDATE share_links
		SET download_count = download_count + 1
		WHERE id = $1
		  AND (expires_at IS NULL OR expires_at > NOW())
		  AND (max_downloads = 0 OR download_count < max_downloads)
	`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrForbiddenOrExpired
	}
	return nil
}

var ErrForbiddenOrExpired = errors.New("share link expired or download limit reached")

func (r *ShareRepo) DeleteShare(ctx context.Context, id uuid.UUID, userID *uuid.UUID) error {
	var (
		tag interface{ RowsAffected() int64 }
		err error
	)
	if userID != nil {
		tag, err = r.pool.Exec(ctx, `DELETE FROM share_links WHERE id = $1 AND created_by = $2`, id, *userID)
	} else {
		tag, err = r.pool.Exec(ctx, `DELETE FROM share_links WHERE id = $1`, id)
	}
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}
