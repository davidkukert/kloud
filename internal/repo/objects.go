package repo

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/davidkukert/kloud/internal/crypto"
	"github.com/davidkukert/kloud/internal/model"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ObjectRepo manages object versions, delete markers, and S3-compatible listings.
type ObjectRepo struct {
	pool *pgxpool.Pool
}

func NewObjectRepo(pool *pgxpool.Pool) *ObjectRepo {
	return &ObjectRepo{pool: pool}
}

type PutObjectParams struct {
	BucketID         uuid.UUID
	Key              string
	VersioningStatus string
	Size             int64
	ETag             string
	ContentType      string
	StorageKey       string
	UserMetadata     map[string]string
	ChecksumSHA256   string
}

type PutObjectResult struct {
	Version            *model.ObjectVersion
	ObsoleteStorageKey string
}

// PutObjectVersion atomically creates a new object version honoring bucket versioning rules.
func (r *ObjectRepo) PutObjectVersion(ctx context.Context, p PutObjectParams) (*PutObjectResult, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, p.BucketID.String()+":"+p.Key); err != nil {
		return nil, err
	}

	// Re-read current versioning status inside the transaction to prevent race conditions.
	var vStatus string
	if err := tx.QueryRow(ctx, `SELECT versioning_status FROM buckets WHERE id = $1`, p.BucketID).Scan(&vStatus); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}

	meta := p.UserMetadata
	if meta == nil {
		meta = map[string]string{}
	}
	metaJSON, err := json.Marshal(meta)
	if err != nil {
		return nil, fmt.Errorf("marshal metadata: %w", err)
	}

	contentType := p.ContentType
	if contentType == "" {
		contentType = "application/octet-stream"
	}

	res := &PutObjectResult{}
	var versionID string

	switch vStatus {
	case model.VersioningEnabled:
		versionID, err = crypto.GenerateVersionID()
		if err != nil {
			return nil, err
		}
		if _, err := tx.Exec(ctx, `
			UPDATE objects SET is_latest = false
			WHERE bucket_id = $1 AND object_key = $2 AND is_latest = true
		`, p.BucketID, p.Key); err != nil {
			return nil, err
		}
	case model.VersioningSuspended:
		versionID = model.NullVersionID
		var existingID uuid.UUID
		var existingStorage string
		qErr := tx.QueryRow(ctx, `
			SELECT id, storage_key FROM objects
			WHERE bucket_id = $1 AND object_key = $2 AND version_id = 'null'
		`, p.BucketID, p.Key).Scan(&existingID, &existingStorage)
		if qErr == nil {
			res.ObsoleteStorageKey = existingStorage
			if _, err := tx.Exec(ctx, `DELETE FROM objects WHERE id = $1`, existingID); err != nil {
				return nil, err
			}
		} else if !errors.Is(qErr, pgx.ErrNoRows) {
			return nil, qErr
		}
		if _, err := tx.Exec(ctx, `
			UPDATE objects SET is_latest = false
			WHERE bucket_id = $1 AND object_key = $2 AND is_latest = true
		`, p.BucketID, p.Key); err != nil {
			return nil, err
		}
	default: // Unversioned
		versionID = model.NullVersionID
		var existingStorage string
		qErr := tx.QueryRow(ctx, `
			SELECT storage_key FROM objects
			WHERE bucket_id = $1 AND object_key = $2 AND is_latest = true
		`, p.BucketID, p.Key).Scan(&existingStorage)
		if qErr == nil {
			res.ObsoleteStorageKey = existingStorage
			if _, err := tx.Exec(ctx, `
				DELETE FROM objects WHERE bucket_id = $1 AND object_key = $2 AND is_latest = true
			`, p.BucketID, p.Key); err != nil {
				return nil, err
			}
		} else if !errors.Is(qErr, pgx.ErrNoRows) {
			return nil, qErr
		}
	}

	obj := &model.ObjectVersion{
		ID:             uuid.New(),
		BucketID:       p.BucketID,
		Key:            p.Key,
		VersionID:      versionID,
		IsLatest:       true,
		IsDeleteMarker: false,
		Size:           p.Size,
		ETag:           strings.Trim(p.ETag, `"`),
		ContentType:    contentType,
		StorageKey:     p.StorageKey,
		UserMetadata:   meta,
		ChecksumSHA256: p.ChecksumSHA256,
	}

	err = tx.QueryRow(ctx, `
		INSERT INTO objects (
			id, bucket_id, object_key, version_id, is_latest, is_delete_marker,
			size, etag, content_type, storage_key, user_metadata, checksum_sha256
		)
		VALUES ($1, $2, $3, $4, true, false, $5, $6, $7, $8, $9, $10)
		RETURNING created_at
	`, obj.ID, obj.BucketID, obj.Key, obj.VersionID, obj.Size, obj.ETag,
		obj.ContentType, obj.StorageKey, metaJSON, obj.ChecksumSHA256).Scan(&obj.CreatedAt)
	if err != nil {
		return nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	res.Version = obj
	return res, nil
}

func (r *ObjectRepo) GetLatestObject(ctx context.Context, bucketID uuid.UUID, key string) (*model.ObjectVersion, error) {
	row := r.pool.QueryRow(ctx, `
		SELECT id, bucket_id, object_key, version_id, is_latest, is_delete_marker,
		       size, etag, content_type, storage_key, user_metadata, checksum_sha256, created_at
		FROM objects
		WHERE bucket_id = $1 AND object_key = $2 AND is_latest = true
	`, bucketID, key)
	return scanObjectVersion(row)
}

func (r *ObjectRepo) GetObjectByVersion(ctx context.Context, bucketID uuid.UUID, key, versionID string) (*model.ObjectVersion, error) {
	row := r.pool.QueryRow(ctx, `
		SELECT id, bucket_id, object_key, version_id, is_latest, is_delete_marker,
		       size, etag, content_type, storage_key, user_metadata, checksum_sha256, created_at
		FROM objects
		WHERE bucket_id = $1 AND object_key = $2 AND version_id = $3
	`, bucketID, key, versionID)
	return scanObjectVersion(row)
}

type DeleteObjectResult struct {
	Found               bool
	VersionID           string
	DeleteMarkerCreated bool
	WasDeleteMarker     bool
	ObsoleteStorageKey  string
}

// DeleteObjectVersion deletes an object or creates a delete marker according to bucket versioning semantics.
func (r *ObjectRepo) DeleteObjectVersion(ctx context.Context, bucketID uuid.UUID, key, versionID string) (*DeleteObjectResult, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, bucketID.String()+":"+key); err != nil {
		return nil, err
	}

	var vStatus string
	if err := tx.QueryRow(ctx, `SELECT versioning_status FROM buckets WHERE id = $1`, bucketID).Scan(&vStatus); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}

	res := &DeleteObjectResult{}

	// Explicit version deletion (permanent delete).
	if versionID != "" {
		var wasLatest, wasDeleteMarker bool
		var storageKey string
		err := tx.QueryRow(ctx, `
			DELETE FROM objects
			WHERE bucket_id = $1 AND object_key = $2 AND version_id = $3
			RETURNING is_latest, is_delete_marker, storage_key
		`, bucketID, key, versionID).Scan(&wasLatest, &wasDeleteMarker, &storageKey)
		if errors.Is(err, pgx.ErrNoRows) {
			return res, tx.Commit(ctx)
		}
		if err != nil {
			return nil, err
		}
		res.Found = true
		res.VersionID = versionID
		res.WasDeleteMarker = wasDeleteMarker
		if !wasDeleteMarker {
			res.ObsoleteStorageKey = storageKey
		}

		if wasLatest {
			_, err = tx.Exec(ctx, `
				UPDATE objects SET is_latest = true
				WHERE id = (
					SELECT id FROM objects
					WHERE bucket_id = $1 AND object_key = $2
					ORDER BY created_at DESC, id DESC
					LIMIT 1
				)
			`, bucketID, key)
			if err != nil {
				return nil, err
			}
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, err
		}
		return res, nil
	}

	// Unversioned delete: remove permanently.
	switch vStatus {
	case model.VersioningEnabled:
		newVID, err := crypto.GenerateVersionID()
		if err != nil {
			return nil, err
		}
		if _, err := tx.Exec(ctx, `
			UPDATE objects SET is_latest = false
			WHERE bucket_id = $1 AND object_key = $2 AND is_latest = true
		`, bucketID, key); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO objects (
				id, bucket_id, object_key, version_id, is_latest, is_delete_marker,
				size, etag, content_type, storage_key, user_metadata, checksum_sha256
			)
			VALUES ($1, $2, $3, $4, true, true, 0, '', '', '', '{}'::jsonb, '')
		`, uuid.New(), bucketID, key, newVID); err != nil {
			return nil, err
		}
		res.Found = true
		res.VersionID = newVID
		res.DeleteMarkerCreated = true

	case model.VersioningSuspended:
		var existingID uuid.UUID
		var existingStorage string
		var wasDM bool
		qErr := tx.QueryRow(ctx, `
			SELECT id, storage_key, is_delete_marker FROM objects
			WHERE bucket_id = $1 AND object_key = $2 AND version_id = 'null'
		`, bucketID, key).Scan(&existingID, &existingStorage, &wasDM)
		if qErr == nil {
			if !wasDM {
				res.ObsoleteStorageKey = existingStorage
			}
			if _, err := tx.Exec(ctx, `DELETE FROM objects WHERE id = $1`, existingID); err != nil {
				return nil, err
			}
		} else if !errors.Is(qErr, pgx.ErrNoRows) {
			return nil, qErr
		}
		if _, err := tx.Exec(ctx, `
			UPDATE objects SET is_latest = false
			WHERE bucket_id = $1 AND object_key = $2 AND is_latest = true
		`, bucketID, key); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO objects (
				id, bucket_id, object_key, version_id, is_latest, is_delete_marker,
				size, etag, content_type, storage_key, user_metadata, checksum_sha256
			)
			VALUES ($1, $2, $3, 'null', true, true, 0, '', '', '', '{}'::jsonb, '')
		`, uuid.New(), bucketID, key); err != nil {
			return nil, err
		}
		res.Found = true
		res.VersionID = model.NullVersionID
		res.DeleteMarkerCreated = true

	default: // Unversioned
		var storageKey string
		err := tx.QueryRow(ctx, `
			DELETE FROM objects
			WHERE bucket_id = $1 AND object_key = $2 AND is_latest = true
			RETURNING storage_key
		`, bucketID, key).Scan(&storageKey)
		if errors.Is(err, pgx.ErrNoRows) {
			return res, tx.Commit(ctx)
		}
		if err != nil {
			return nil, err
		}
		res.Found = true
		res.ObsoleteStorageKey = storageKey
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return res, nil
}

type listCursor struct {
	AfterKey   string `json:"a"`
	SkipPrefix string `json:"p,omitempty"`
}

func encodeCursor(c listCursor) string {
	b, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodeCursor(token string) (listCursor, error) {
	b, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return listCursor{}, err
	}
	var c listCursor
	if err := json.Unmarshal(b, &c); err != nil {
		return listCursor{}, err
	}
	return c, nil
}

// ListObjects implements S3 ListObjectsV2 / ListObjects v1 with COLLATE "C" ordering and exact prefix pagination.
func (r *ObjectRepo) ListObjects(ctx context.Context, in model.ListObjectsInput) (*model.ListObjectsOutput, error) {
	maxKeys := in.MaxKeys
	if maxKeys <= 0 {
		maxKeys = 1000
	}
	if maxKeys > 1000 {
		maxKeys = 1000
	}

	var cur listCursor
	if in.ContinuationToken != "" {
		decoded, err := decodeCursor(in.ContinuationToken)
		if err != nil {
			return nil, fmt.Errorf("invalid continuation token: %w", err)
		}
		cur = decoded
	} else if in.StartAfter != "" {
		cur.AfterKey = in.StartAfter
		if in.Delimiter != "" && strings.HasSuffix(in.StartAfter, in.Delimiter) {
			cur.SkipPrefix = in.StartAfter
		}
	}

	out := &model.ListObjectsOutput{
		Objects:        make([]model.ObjectVersion, 0),
		CommonPrefixes: make([]string, 0),
	}

	// Read in batches so delimiter collapsing never stalls pagination or loads huge buckets into memory.
	const batchSize = 512
	var (
		lastCommonPrefix string
		lastEmittedCur   listCursor
		emittedCount     int
	)

	for {
		rows, err := r.pool.Query(ctx, `
			SELECT id, bucket_id, object_key, version_id, is_latest, is_delete_marker,
			       size, etag, content_type, storage_key, user_metadata, checksum_sha256, created_at
			FROM objects
			WHERE bucket_id = $1
			  AND is_latest = true
			  AND is_delete_marker = false
			  AND ($2 = '' OR starts_with(object_key, $2))
			  AND ($3 = '' OR object_key COLLATE "C" > $3)
			  AND ($4 = '' OR NOT starts_with(object_key, $4))
			ORDER BY object_key COLLATE "C" ASC
			LIMIT $5
		`, in.BucketID, in.Prefix, cur.AfterKey, cur.SkipPrefix, batchSize)
		if err != nil {
			return nil, err
		}

		batchCount := 0
		var lastKeyInBatch string
		for rows.Next() {
			batchCount++
			obj, err := scanObjectVersion(rows)
			if err != nil {
				rows.Close()
				return nil, err
			}
			lastKeyInBatch = obj.Key

			if in.Delimiter != "" {
				rest := strings.TrimPrefix(obj.Key, in.Prefix)
				if idx := strings.Index(rest, in.Delimiter); idx >= 0 {
					cp := in.Prefix + rest[:idx+len(in.Delimiter)]
					if cp == lastCommonPrefix {
						// Still inside the already-emitted common prefix group.
						if emittedCount == maxKeys {
							continue
						}
						lastEmittedCur = listCursor{AfterKey: obj.Key, SkipPrefix: cp}
						continue
					}
					if emittedCount == maxKeys {
						out.IsTruncated = true
						out.NextContinuationToken = encodeCursor(lastEmittedCur)
						out.KeyCount = emittedCount
						rows.Close()
						return out, nil
					}
					lastCommonPrefix = cp
					out.CommonPrefixes = append(out.CommonPrefixes, cp)
					emittedCount++
					lastEmittedCur = listCursor{AfterKey: obj.Key, SkipPrefix: cp}
					continue
				}
			}

			if emittedCount == maxKeys {
				out.IsTruncated = true
				out.NextContinuationToken = encodeCursor(lastEmittedCur)
				out.KeyCount = emittedCount
				rows.Close()
				return out, nil
			}
			out.Objects = append(out.Objects, *obj)
			emittedCount++
			lastEmittedCur = listCursor{AfterKey: obj.Key}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}

		if batchCount < batchSize {
			break
		}
		cur.AfterKey = lastKeyInBatch
		if in.Delimiter != "" && lastCommonPrefix != "" && strings.HasPrefix(lastKeyInBatch, lastCommonPrefix) {
			cur.SkipPrefix = lastCommonPrefix
		} else {
			cur.SkipPrefix = ""
		}
	}

	out.KeyCount = emittedCount
	return out, nil
}

// ListObjectVersions implements S3 ListObjectVersions ordered by object_key ASC, created_at DESC, id DESC.
func (r *ObjectRepo) ListObjectVersions(ctx context.Context, in model.ListVersionsInput) (*model.ListVersionsOutput, error) {
	maxKeys := in.MaxKeys
	if maxKeys <= 0 {
		maxKeys = 1000
	}
	if maxKeys > 1000 {
		maxKeys = 1000
	}

	out := &model.ListVersionsOutput{
		Versions:       make([]model.ObjectVersion, 0),
		DeleteMarkers:  make([]model.ObjectVersion, 0),
		CommonPrefixes: make([]string, 0),
	}

	rows, err := r.pool.Query(ctx, `
		SELECT id, bucket_id, object_key, version_id, is_latest, is_delete_marker,
		       size, etag, content_type, storage_key, user_metadata, checksum_sha256, created_at
		FROM objects
		WHERE bucket_id = $1
		  AND ($2 = '' OR starts_with(object_key, $2))
		  AND ($3 = '' OR ($4 <> '' AND object_key COLLATE "C" >= $3) OR ($4 = '' AND object_key COLLATE "C" > $3))
		ORDER BY object_key COLLATE "C" ASC, created_at DESC, id DESC
	`, in.BucketID, in.Prefix, in.KeyMarker, in.VersionIDMarker)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	skippingSameKey := in.KeyMarker != "" && in.VersionIDMarker != ""
	var (
		lastCommonPrefix string
		lastKey          string
		lastVersionID    string
		emittedCount     int
	)

	for rows.Next() {
		obj, err := scanObjectVersion(rows)
		if err != nil {
			return nil, err
		}

		if skippingSameKey {
			if obj.Key == in.KeyMarker {
				if obj.VersionID == in.VersionIDMarker {
					skippingSameKey = false
				}
				continue
			}
			skippingSameKey = false
		}

		if in.Delimiter != "" && in.KeyMarker != "" && strings.HasSuffix(in.KeyMarker, in.Delimiter) && strings.HasPrefix(obj.Key, in.KeyMarker) {
			continue
		}

		if in.Delimiter != "" {
			rest := strings.TrimPrefix(obj.Key, in.Prefix)
			if idx := strings.Index(rest, in.Delimiter); idx >= 0 {
				cp := in.Prefix + rest[:idx+len(in.Delimiter)]
				if cp == lastCommonPrefix {
					continue
				}
				if emittedCount == maxKeys {
					out.IsTruncated = true
					out.NextKeyMarker = lastKey
					out.NextVersionIDMarker = lastVersionID
					return out, nil
				}
				lastCommonPrefix = cp
				out.CommonPrefixes = append(out.CommonPrefixes, cp)
				lastKey = cp
				lastVersionID = ""
				emittedCount++
				continue
			}
		}

		if emittedCount == maxKeys {
			out.IsTruncated = true
			out.NextKeyMarker = lastKey
			out.NextVersionIDMarker = lastVersionID
			return out, nil
		}

		if obj.IsDeleteMarker {
			out.DeleteMarkers = append(out.DeleteMarkers, *obj)
		} else {
			out.Versions = append(out.Versions, *obj)
		}
		lastKey = obj.Key
		lastVersionID = obj.VersionID
		emittedCount++
	}

	return out, rows.Err()
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanObjectVersion(row rowScanner) (*model.ObjectVersion, error) {
	obj := &model.ObjectVersion{}
	var metaJSON []byte
	err := row.Scan(
		&obj.ID, &obj.BucketID, &obj.Key, &obj.VersionID, &obj.IsLatest, &obj.IsDeleteMarker,
		&obj.Size, &obj.ETag, &obj.ContentType, &obj.StorageKey, &metaJSON, &obj.ChecksumSHA256, &obj.CreatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if len(metaJSON) > 0 {
		_ = json.Unmarshal(metaJSON, &obj.UserMetadata)
	}
	if obj.UserMetadata == nil {
		obj.UserMetadata = map[string]string{}
	}
	return obj, nil
}
