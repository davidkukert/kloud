package repo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/davidkukert/kloud/internal/model"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// MultipartRepo manages in-progress multipart uploads and their parts.
type MultipartRepo struct {
	pool *pgxpool.Pool
}

func NewMultipartRepo(pool *pgxpool.Pool) *MultipartRepo {
	return &MultipartRepo{pool: pool}
}

func (r *MultipartRepo) CreateMultipartUpload(ctx context.Context, m *model.MultipartUpload) error {
	meta := m.UserMetadata
	if meta == nil {
		meta = map[string]string{}
	}
	metaJSON, err := json.Marshal(meta)
	if err != nil {
		return fmt.Errorf("marshal metadata: %w", err)
	}
	tags := m.Tags
	if tags == nil {
		tags = map[string]string{}
	}
	tagsJSON, err := json.Marshal(tags)
	if err != nil {
		return fmt.Errorf("marshal tags: %w", err)
	}
	if m.ContentType == "" {
		m.ContentType = "application/octet-stream"
	}
	return r.pool.QueryRow(ctx, `
		INSERT INTO multipart_uploads (upload_id, bucket_id, object_key, initiator_id, content_type, user_metadata, sse_algorithm, sse_customer_key_md5, sse_key_enc, sse_temp_key_enc, compression, tags)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		RETURNING created_at
	`, m.UploadID, m.BucketID, m.Key, m.InitiatorID, m.ContentType, metaJSON, m.SSEAlgorithm, m.SSECustomerKeyMD5, m.SSEKeyEnc, m.SSETempKeyEnc, m.Compression, tagsJSON).Scan(&m.CreatedAt)
}

func (r *MultipartRepo) GetMultipartUpload(ctx context.Context, bucketID uuid.UUID, key, uploadID string) (*model.MultipartUpload, error) {
	m := &model.MultipartUpload{}
	var metaJSON, tagsJSON []byte
	err := r.pool.QueryRow(ctx, `
		SELECT upload_id, bucket_id, object_key, initiator_id, content_type, user_metadata, sse_algorithm, sse_customer_key_md5, sse_key_enc, sse_temp_key_enc, compression, tags, created_at
		FROM multipart_uploads
		WHERE upload_id = $1 AND bucket_id = $2 AND object_key = $3
	`, uploadID, bucketID, key).Scan(&m.UploadID, &m.BucketID, &m.Key, &m.InitiatorID, &m.ContentType, &metaJSON, &m.SSEAlgorithm, &m.SSECustomerKeyMD5, &m.SSEKeyEnc, &m.SSETempKeyEnc, &m.Compression, &tagsJSON, &m.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if len(metaJSON) > 0 {
		_ = json.Unmarshal(metaJSON, &m.UserMetadata)
	}
	if m.UserMetadata == nil {
		m.UserMetadata = map[string]string{}
	}
	if len(tagsJSON) > 0 {
		_ = json.Unmarshal(tagsJSON, &m.Tags)
	}
	if m.Tags == nil {
		m.Tags = map[string]string{}
	}
	return m, nil
}

func (r *MultipartRepo) ListMultipartUploads(ctx context.Context, bucketID uuid.UUID, prefix string, maxUploads int) ([]model.MultipartUpload, bool, error) {
	if maxUploads <= 0 || maxUploads > 1000 {
		maxUploads = 1000
	}
	rows, err := r.pool.Query(ctx, `
		SELECT upload_id, bucket_id, object_key, initiator_id, content_type, user_metadata, sse_algorithm, sse_customer_key_md5, sse_key_enc, sse_temp_key_enc, compression, tags, created_at
		FROM multipart_uploads
		WHERE bucket_id = $1 AND ($2 = '' OR starts_with(object_key, $2))
		ORDER BY object_key COLLATE "C" ASC, created_at ASC
		LIMIT $3
	`, bucketID, prefix, maxUploads+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()

	uploads := make([]model.MultipartUpload, 0)
	for rows.Next() {
		var m model.MultipartUpload
		var metaJSON, tagsJSON []byte
		if err := rows.Scan(&m.UploadID, &m.BucketID, &m.Key, &m.InitiatorID, &m.ContentType, &metaJSON, &m.SSEAlgorithm, &m.SSECustomerKeyMD5, &m.SSEKeyEnc, &m.SSETempKeyEnc, &m.Compression, &tagsJSON, &m.CreatedAt); err != nil {
			return nil, false, err
		}
		if len(metaJSON) > 0 {
			_ = json.Unmarshal(metaJSON, &m.UserMetadata)
		}
		if len(tagsJSON) > 0 {
			_ = json.Unmarshal(tagsJSON, &m.Tags)
		}
		uploads = append(uploads, m)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}

	truncated := false
	if len(uploads) > maxUploads {
		truncated = true
		uploads = uploads[:maxUploads]
	}
	return uploads, truncated, nil
}

func (r *MultipartRepo) ListExpiredMultipartUploads(ctx context.Context, bucketID uuid.UUID, prefix string, cutoff time.Time) ([]model.MultipartUpload, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT upload_id, bucket_id, object_key, initiator_id, content_type, user_metadata, sse_algorithm, sse_customer_key_md5, sse_key_enc, sse_temp_key_enc, tags, created_at
		FROM multipart_uploads
		WHERE bucket_id = $1 AND ($2 = '' OR starts_with(object_key, $2)) AND created_at <= $3
		ORDER BY created_at ASC
		LIMIT 500
	`, bucketID, prefix, cutoff)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]model.MultipartUpload, 0)
	for rows.Next() {
		var m model.MultipartUpload
		var metaJSON, tagsJSON []byte
		if err := rows.Scan(&m.UploadID, &m.BucketID, &m.Key, &m.InitiatorID, &m.ContentType, &metaJSON, &m.SSEAlgorithm, &m.SSECustomerKeyMD5, &m.SSEKeyEnc, &m.SSETempKeyEnc, &tagsJSON, &m.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (r *MultipartRepo) ListActiveMultipartIDs(ctx context.Context) (map[string]struct{}, error) {
	rows, err := r.pool.Query(ctx, `SELECT upload_id FROM multipart_uploads`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := make(map[string]struct{})
	for rows.Next() {
		var uid string
		if err := rows.Scan(&uid); err != nil {
			return nil, err
		}
		ids[uid] = struct{}{}
	}
	return ids, rows.Err()
}

func (r *MultipartRepo) UpsertMultipartPart(ctx context.Context, p *model.MultipartPart) (oldStorageKey string, err error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	_ = tx.QueryRow(ctx, `
		SELECT storage_key FROM multipart_parts
		WHERE upload_id = $1 AND part_number = $2
	`, p.UploadID, p.PartNumber).Scan(&oldStorageKey)

	p.ETag = strings.Trim(p.ETag, `"`)
	err = tx.QueryRow(ctx, `
		INSERT INTO multipart_parts (upload_id, part_number, size, etag, storage_key)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (upload_id, part_number)
		DO UPDATE SET size = EXCLUDED.size, etag = EXCLUDED.etag, storage_key = EXCLUDED.storage_key, created_at = NOW()
		RETURNING created_at
	`, p.UploadID, p.PartNumber, p.Size, p.ETag, p.StorageKey).Scan(&p.CreatedAt)
	if err != nil {
		return "", err
	}
	if err := tx.Commit(ctx); err != nil {
		return "", err
	}
	if oldStorageKey == p.StorageKey {
		oldStorageKey = ""
	}
	return oldStorageKey, nil
}

func (r *MultipartRepo) ListMultipartParts(ctx context.Context, uploadID string) ([]model.MultipartPart, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT upload_id, part_number, size, etag, storage_key, created_at
		FROM multipart_parts
		WHERE upload_id = $1
		ORDER BY part_number ASC
	`, uploadID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	parts := make([]model.MultipartPart, 0)
	for rows.Next() {
		var p model.MultipartPart
		if err := rows.Scan(&p.UploadID, &p.PartNumber, &p.Size, &p.ETag, &p.StorageKey, &p.CreatedAt); err != nil {
			return nil, err
		}
		parts = append(parts, p)
	}
	return parts, rows.Err()
}

func (r *MultipartRepo) TotalPendingPartBytesForBucket(ctx context.Context, bucketID uuid.UUID) (int64, error) {
	var total int64
	err := r.pool.QueryRow(ctx, `
		SELECT COALESCE(SUM(mp.size), 0)
		FROM multipart_parts mp
		JOIN multipart_uploads mu ON mu.upload_id = mp.upload_id
		WHERE mu.bucket_id = $1
	`, bucketID).Scan(&total)
	return total, err
}

func (r *MultipartRepo) GetMultipartPartSize(ctx context.Context, uploadID string, partNumber int) (int64, error) {
	var size int64
	err := r.pool.QueryRow(ctx, `
		SELECT size FROM multipart_parts WHERE upload_id = $1 AND part_number = $2
	`, uploadID, partNumber).Scan(&size)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	return size, err
}

func (r *MultipartRepo) DeleteMultipartUpload(ctx context.Context, uploadID string) error {
	_, err := r.pool.Exec(ctx, `DELETE FROM multipart_uploads WHERE upload_id = $1`, uploadID)
	return err
}
