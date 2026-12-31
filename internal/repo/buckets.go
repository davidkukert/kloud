package repo

import (
	"context"
	"errors"

	"github.com/davidkukert/kloud/internal/model"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// BucketRepo manages bucket metadata and aggregate storage stats.
type BucketRepo struct {
	pool *pgxpool.Pool
}

func NewBucketRepo(pool *pgxpool.Pool) *BucketRepo {
	return &BucketRepo{pool: pool}
}

func (r *BucketRepo) CreateBucket(ctx context.Context, b *model.Bucket) error {
	if b.ID == uuid.Nil {
		b.ID = uuid.New()
	}
	if b.VersioningStatus == "" {
		b.VersioningStatus = model.VersioningUnversioned
	}
	err := r.pool.QueryRow(ctx, `
		INSERT INTO buckets (id, name, owner_id, region, is_public, versioning_status)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING created_at
	`, b.ID, b.Name, b.OwnerID, b.Region, b.IsPublic, b.VersioningStatus).Scan(&b.CreatedAt)
	if isUniqueViolation(err) {
		return ErrAlreadyExists
	}
	return err
}

func (r *BucketRepo) GetBucketByName(ctx context.Context, name string) (*model.Bucket, error) {
	b := &model.Bucket{}
	err := r.pool.QueryRow(ctx, `
		SELECT b.id, b.name, b.owner_id, u.username, b.region, b.is_public, b.versioning_status, b.created_at,
		       COALESCE(agg.obj_count, 0), COALESCE(agg.total_size, 0)
		FROM buckets b
		JOIN users u ON u.id = b.owner_id
		LEFT JOIN (
			SELECT bucket_id, COUNT(*) AS obj_count, COALESCE(SUM(size), 0) AS total_size
			FROM objects
			WHERE is_latest = true AND is_delete_marker = false
			GROUP BY bucket_id
		) agg ON agg.bucket_id = b.id
		WHERE b.name = $1
	`, name).Scan(&b.ID, &b.Name, &b.OwnerID, &b.OwnerUsername, &b.Region, &b.IsPublic, &b.VersioningStatus, &b.CreatedAt, &b.ObjectCount, &b.TotalSize)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return b, err
}

func (r *BucketRepo) ListBuckets(ctx context.Context, ownerID *uuid.UUID) ([]model.Bucket, error) {
	baseQuery := `
		SELECT b.id, b.name, b.owner_id, u.username, b.region, b.is_public, b.versioning_status, b.created_at,
		       COALESCE(agg.obj_count, 0), COALESCE(agg.total_size, 0)
		FROM buckets b
		JOIN users u ON u.id = b.owner_id
		LEFT JOIN (
			SELECT bucket_id, COUNT(*) AS obj_count, COALESCE(SUM(size), 0) AS total_size
			FROM objects
			WHERE is_latest = true AND is_delete_marker = false
			GROUP BY bucket_id
		) agg ON agg.bucket_id = b.id
	`
	var (
		rows pgx.Rows
		err  error
	)
	if ownerID != nil {
		rows, err = r.pool.Query(ctx, baseQuery+` WHERE b.owner_id = $1 ORDER BY b.name COLLATE "C" ASC`, *ownerID)
	} else {
		rows, err = r.pool.Query(ctx, baseQuery+` ORDER BY b.name COLLATE "C" ASC`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	buckets := make([]model.Bucket, 0)
	for rows.Next() {
		var b model.Bucket
		if err := rows.Scan(&b.ID, &b.Name, &b.OwnerID, &b.OwnerUsername, &b.Region, &b.IsPublic, &b.VersioningStatus, &b.CreatedAt, &b.ObjectCount, &b.TotalSize); err != nil {
			return nil, err
		}
		buckets = append(buckets, b)
	}
	return buckets, rows.Err()
}

func (r *BucketRepo) UpdateBucketPublic(ctx context.Context, id uuid.UUID, isPublic bool) error {
	tag, err := r.pool.Exec(ctx, `UPDATE buckets SET is_public = $2 WHERE id = $1`, id, isPublic)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *BucketRepo) UpdateBucketVersioning(ctx context.Context, id uuid.UUID, status string) error {
	if status != model.VersioningEnabled && status != model.VersioningSuspended {
		return ErrInvalidTransition
	}
	tag, err := r.pool.Exec(ctx, `UPDATE buckets SET versioning_status = $2 WHERE id = $1`, id, status)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteBucket removes a bucket only if it has no objects/versions and no active multipart uploads.
func (r *BucketRepo) DeleteBucket(ctx context.Context, id uuid.UUID) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var hasContent bool
	err = tx.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM objects WHERE bucket_id = $1)
		    OR EXISTS (SELECT 1 FROM multipart_uploads WHERE bucket_id = $1)
	`, id).Scan(&hasContent)
	if err != nil {
		return err
	}
	if hasContent {
		return ErrBucketNotEmpty
	}

	tag, err := tx.Exec(ctx, `DELETE FROM buckets WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return tx.Commit(ctx)
}

// ForceDeleteBucket deletes a bucket and returns all object and multipart part storage keys to remove from disk.
func (r *BucketRepo) ForceDeleteBucket(ctx context.Context, id uuid.UUID) (storageKeys []string, uploadIDs []string, err error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	rows, err := tx.Query(ctx, `SELECT storage_key FROM objects WHERE bucket_id = $1 AND storage_key <> ''`, id)
	if err != nil {
		return nil, nil, err
	}
	for rows.Next() {
		var sk string
		if err := rows.Scan(&sk); err != nil {
			rows.Close()
			return nil, nil, err
		}
		storageKeys = append(storageKeys, sk)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}

	urows, err := tx.Query(ctx, `SELECT upload_id FROM multipart_uploads WHERE bucket_id = $1`, id)
	if err != nil {
		return nil, nil, err
	}
	for urows.Next() {
		var uid string
		if err := urows.Scan(&uid); err != nil {
			urows.Close()
			return nil, nil, err
		}
		uploadIDs = append(uploadIDs, uid)
	}
	urows.Close()
	if err := urows.Err(); err != nil {
		return nil, nil, err
	}

	tag, err := tx.Exec(ctx, `DELETE FROM buckets WHERE id = $1`, id)
	if err != nil {
		return nil, nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, nil, ErrNotFound
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, nil, err
	}
	return storageKeys, uploadIDs, nil
}

func (r *BucketRepo) GetStats(ctx context.Context, user *model.User) (*model.Stats, error) {
	st := &model.Stats{}
	if user.Role == model.RoleAdmin {
		err := r.pool.QueryRow(ctx, `
			SELECT
				(SELECT COUNT(*) FROM buckets),
				(SELECT COUNT(*) FROM objects WHERE is_latest = true AND is_delete_marker = false),
				(SELECT COALESCE(SUM(size), 0) FROM objects WHERE is_latest = true AND is_delete_marker = false),
				(SELECT COUNT(*) FROM access_keys),
				(SELECT COUNT(*) FROM users)
		`).Scan(&st.BucketCount, &st.ObjectCount, &st.TotalSize, &st.AccessKeyCount, &st.UserCount)
		return st, err
	}
	err := r.pool.QueryRow(ctx, `
		SELECT
			(SELECT COUNT(*) FROM buckets WHERE owner_id = $1),
			(SELECT COUNT(*) FROM objects o JOIN buckets b ON b.id = o.bucket_id WHERE b.owner_id = $1 AND o.is_latest = true AND o.is_delete_marker = false),
			(SELECT COALESCE(SUM(o.size), 0) FROM objects o JOIN buckets b ON b.id = o.bucket_id WHERE b.owner_id = $1 AND o.is_latest = true AND o.is_delete_marker = false),
			(SELECT COUNT(*) FROM access_keys WHERE user_id = $1)
	`, user.ID).Scan(&st.BucketCount, &st.ObjectCount, &st.TotalSize, &st.AccessKeyCount)
	return st, err
}
