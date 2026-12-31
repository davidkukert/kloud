package repo

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/davidkukert/kloud/internal/model"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// BucketRepo manages bucket metadata, policies, CORS, lifecycle, encryption, Object Lock, compression, website, and webhooks.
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
	if b.ObjectLockEnabled {
		b.VersioningStatus = model.VersioningEnabled
	}
	err := r.pool.QueryRow(ctx, `
		INSERT INTO buckets (
			id, name, owner_id, region, is_public, versioning_status,
			quota_bytes, default_encryption, object_lock_enabled,
			default_retention_mode, default_retention_days, compression
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		RETURNING created_at
	`, b.ID, b.Name, b.OwnerID, b.Region, b.IsPublic, b.VersioningStatus,
		b.QuotaBytes, b.DefaultEncryption, b.ObjectLockEnabled,
		b.DefaultRetentionMode, b.DefaultRetentionDays, b.Compression).Scan(&b.CreatedAt)
	if isUniqueViolation(err) {
		return ErrAlreadyExists
	}
	return err
}

const bucketSelectSQL = `
	SELECT b.id, b.name, b.owner_id, u.username, b.region, b.is_public, b.versioning_status,
	       b.quota_bytes, b.policy_json, b.cors_json, b.lifecycle_json, b.default_encryption,
	       b.object_lock_enabled, b.default_retention_mode, b.default_retention_days,
	       b.compression, b.website_json, b.webhooks_json,
	       b.created_at, COALESCE(agg.obj_count, 0), COALESCE(agg.total_size, 0),
	       COALESCE((SELECT COUNT(*) FROM bucket_domains bd WHERE bd.bucket_id = b.id AND bd.is_verified = true), 0)
	FROM buckets b
	JOIN users u ON u.id = b.owner_id
	LEFT JOIN (
		SELECT bucket_id, COUNT(*) FILTER (WHERE is_latest = true AND is_delete_marker = false) AS obj_count,
		       COALESCE(SUM(size) FILTER (WHERE is_delete_marker = false), 0) AS total_size
		FROM objects
		GROUP BY bucket_id
	) agg ON agg.bucket_id = b.id
`

func scanBucket(row rowScanner) (*model.Bucket, error) {
	b := &model.Bucket{}
	var policyRaw, corsRaw, lifecycleRaw, websiteRaw, webhooksRaw []byte
	err := row.Scan(
		&b.ID, &b.Name, &b.OwnerID, &b.OwnerUsername, &b.Region, &b.IsPublic, &b.VersioningStatus,
		&b.QuotaBytes, &policyRaw, &corsRaw, &lifecycleRaw, &b.DefaultEncryption,
		&b.ObjectLockEnabled, &b.DefaultRetentionMode, &b.DefaultRetentionDays,
		&b.Compression, &websiteRaw, &webhooksRaw,
		&b.CreatedAt, &b.ObjectCount, &b.TotalSize, &b.CustomDomainCount,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if len(policyRaw) > 0 {
		b.PolicyJSON = json.RawMessage(policyRaw)
	}
	if len(corsRaw) > 0 {
		b.CORSJSON = json.RawMessage(corsRaw)
	}
	if len(lifecycleRaw) > 0 {
		b.LifecycleJSON = json.RawMessage(lifecycleRaw)
	}
	if len(websiteRaw) > 0 {
		b.WebsiteJSON = json.RawMessage(websiteRaw)
	}
	if len(webhooksRaw) > 0 {
		b.WebhooksJSON = json.RawMessage(webhooksRaw)
	}
	return b, nil
}

func (r *BucketRepo) GetBucketByName(ctx context.Context, name string) (*model.Bucket, error) {
	row := r.pool.QueryRow(ctx, bucketSelectSQL+` WHERE b.name = $1`, name)
	return scanBucket(row)
}

func (r *BucketRepo) GetBucketByID(ctx context.Context, id uuid.UUID) (*model.Bucket, error) {
	row := r.pool.QueryRow(ctx, bucketSelectSQL+` WHERE b.id = $1`, id)
	return scanBucket(row)
}

func (r *BucketRepo) ListBuckets(ctx context.Context, ownerID *uuid.UUID) ([]model.Bucket, error) {
	var (
		rows pgx.Rows
		err  error
	)
	if ownerID != nil {
		rows, err = r.pool.Query(ctx, bucketSelectSQL+` WHERE b.owner_id = $1 ORDER BY b.name COLLATE "C" ASC`, *ownerID)
	} else {
		rows, err = r.pool.Query(ctx, bucketSelectSQL+` ORDER BY b.name COLLATE "C" ASC`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	buckets := make([]model.Bucket, 0)
	for rows.Next() {
		b, err := scanBucket(rows)
		if err != nil {
			return nil, err
		}
		buckets = append(buckets, *b)
	}
	return buckets, rows.Err()
}

func (r *BucketRepo) UpdateBucketPublic(ctx context.Context, id uuid.UUID, isPublic bool) error {
	return r.execUpdate(ctx, `UPDATE buckets SET is_public = $2 WHERE id = $1`, id, isPublic)
}

func (r *BucketRepo) UpdateBucketVersioning(ctx context.Context, id uuid.UUID, status string) error {
	if status != model.VersioningEnabled && status != model.VersioningSuspended {
		return ErrInvalidTransition
	}
	return r.execUpdate(ctx, `UPDATE buckets SET versioning_status = $2 WHERE id = $1`, id, status)
}

func (r *BucketRepo) UpdateBucketQuota(ctx context.Context, id uuid.UUID, quotaBytes int64) error {
	return r.execUpdate(ctx, `UPDATE buckets SET quota_bytes = $2 WHERE id = $1`, id, quotaBytes)
}

func (r *BucketRepo) UpdateBucketEncryption(ctx context.Context, id uuid.UUID, algorithm string) error {
	return r.execUpdate(ctx, `UPDATE buckets SET default_encryption = $2 WHERE id = $1`, id, algorithm)
}

func (r *BucketRepo) UpdateBucketCompression(ctx context.Context, id uuid.UUID, compression string) error {
	return r.execUpdate(ctx, `UPDATE buckets SET compression = $2 WHERE id = $1`, id, compression)
}

func (r *BucketRepo) UpdateBucketObjectLock(ctx context.Context, id uuid.UUID, enabled bool, mode string, days int) error {
	if enabled {
		return r.execUpdate(ctx, `UPDATE buckets SET object_lock_enabled = true, versioning_status = 'Enabled', default_retention_mode = $2, default_retention_days = $3 WHERE id = $1`, id, mode, days)
	}
	return r.execUpdate(ctx, `UPDATE buckets SET default_retention_mode = $2, default_retention_days = $3 WHERE id = $1`, id, mode, days)
}

func (r *BucketRepo) UpdateBucketPolicy(ctx context.Context, id uuid.UUID, raw json.RawMessage) error {
	return r.execUpdateJSON(ctx, `UPDATE buckets SET policy_json = $2 WHERE id = $1`, id, raw)
}

func (r *BucketRepo) UpdateBucketCORS(ctx context.Context, id uuid.UUID, raw json.RawMessage) error {
	return r.execUpdateJSON(ctx, `UPDATE buckets SET cors_json = $2 WHERE id = $1`, id, raw)
}

func (r *BucketRepo) UpdateBucketLifecycle(ctx context.Context, id uuid.UUID, raw json.RawMessage) error {
	return r.execUpdateJSON(ctx, `UPDATE buckets SET lifecycle_json = $2 WHERE id = $1`, id, raw)
}

func (r *BucketRepo) UpdateBucketWebsite(ctx context.Context, id uuid.UUID, raw json.RawMessage) error {
	return r.execUpdateJSON(ctx, `UPDATE buckets SET website_json = $2 WHERE id = $1`, id, raw)
}

func (r *BucketRepo) UpdateBucketWebhooks(ctx context.Context, id uuid.UUID, raw json.RawMessage) error {
	return r.execUpdateJSON(ctx, `UPDATE buckets SET webhooks_json = $2 WHERE id = $1`, id, raw)
}

func (r *BucketRepo) execUpdate(ctx context.Context, q string, args ...any) error {
	tag, err := r.pool.Exec(ctx, q, args...)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *BucketRepo) execUpdateJSON(ctx context.Context, q string, id uuid.UUID, raw json.RawMessage) error {
	var arg any
	if len(raw) > 0 {
		arg = []byte(raw)
	}
	return r.execUpdate(ctx, q, id, arg)
}

func (r *BucketRepo) GetBucketTotalStoredBytes(ctx context.Context, bucketID uuid.UUID) (int64, error) {
	var total int64
	err := r.pool.QueryRow(ctx, `
		SELECT COALESCE(SUM(size), 0) FROM objects
		WHERE bucket_id = $1 AND is_delete_marker = false
	`, bucketID).Scan(&total)
	return total, err
}

func (r *BucketRepo) GetUserTotalStoredBytes(ctx context.Context, ownerID uuid.UUID) (int64, error) {
	var total int64
	err := r.pool.QueryRow(ctx, `
		SELECT COALESCE(SUM(o.size), 0)
		FROM objects o
		JOIN buckets b ON b.id = o.bucket_id
		WHERE b.owner_id = $1 AND o.is_delete_marker = false
	`, ownerID).Scan(&total)
	return total, err
}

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

func (r *BucketRepo) ForceDeleteBucket(ctx context.Context, id uuid.UUID) (storageKeys []string, uploadIDs []string, err error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	rows, err := tx.Query(ctx, `
		SELECT DISTINCT o.storage_key FROM objects o
		WHERE o.bucket_id = $1 AND o.storage_key <> ''
		  AND NOT EXISTS (
		      SELECT 1 FROM objects other
		      WHERE other.storage_key = o.storage_key AND other.bucket_id <> $1
		  )
	`, id)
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
	if user == nil || user.Role == model.RoleAdmin {
		err := r.pool.QueryRow(ctx, `
			SELECT
				(SELECT COUNT(*) FROM buckets),
				(SELECT COUNT(*) FROM objects WHERE is_latest = true AND is_delete_marker = false),
				(SELECT COUNT(*) FROM objects),
				(SELECT COALESCE(SUM(size), 0) FROM objects WHERE is_delete_marker = false),
				(SELECT COUNT(*) FROM access_keys),
				(SELECT COUNT(*) FROM users)
		`).Scan(&st.BucketCount, &st.ObjectCount, &st.VersionCount, &st.TotalSize, &st.AccessKeyCount, &st.UserCount)
		return st, err
	}
	err := r.pool.QueryRow(ctx, `
		SELECT
			(SELECT COUNT(*) FROM buckets WHERE owner_id = $1),
			(SELECT COUNT(*) FROM objects o JOIN buckets b ON b.id = o.bucket_id WHERE b.owner_id = $1 AND o.is_latest = true AND o.is_delete_marker = false),
			(SELECT COUNT(*) FROM objects o JOIN buckets b ON b.id = o.bucket_id WHERE b.owner_id = $1),
			(SELECT COALESCE(SUM(o.size), 0) FROM objects o JOIN buckets b ON b.id = o.bucket_id WHERE b.owner_id = $1 AND o.is_delete_marker = false),
			(SELECT COUNT(*) FROM access_keys WHERE user_id = $1)
	`, user.ID).Scan(&st.BucketCount, &st.ObjectCount, &st.VersionCount, &st.TotalSize, &st.AccessKeyCount)
	return st, err
}

func (r *BucketRepo) ListBucketsWithLifecycle(ctx context.Context) ([]model.Bucket, error) {
	rows, err := r.pool.Query(ctx, bucketSelectSQL+` WHERE b.lifecycle_json IS NOT NULL ORDER BY b.name COLLATE "C" ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	buckets := make([]model.Bucket, 0)
	for rows.Next() {
		b, err := scanBucket(rows)
		if err != nil {
			return nil, err
		}
		buckets = append(buckets, *b)
	}
	return buckets, rows.Err()
}
