package repo

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/davidkukert/kloud/internal/crypto"
	"github.com/davidkukert/kloud/internal/model"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrObjectLocked       = errors.New("object is locked by retention or legal hold")
	ErrPreconditionFailed = errors.New("precondition failed")
	ErrConditionNotFound  = errors.New("conditional target object does not exist")
)

func etagHeaderMatches(header, rawETag string) bool {
	targetClean := strings.Trim(strings.TrimPrefix(strings.TrimSpace(rawETag), "W/"), `"`)
	for _, candidate := range strings.Split(header, ",") {
		c := strings.Trim(strings.TrimPrefix(strings.TrimSpace(candidate), "W/"), `"`)
		if c != "" && strings.EqualFold(c, targetClean) {
			return true
		}
	}
	return false
}

func isObjectLocked(legalHold bool, retMode string, retainUntil *time.Time, bypassGovernance bool, now time.Time) bool {
	if legalHold {
		return true
	}
	if retainUntil != nil && retainUntil.After(now) {
		if retMode == model.RetentionCompliance {
			return true
		}
		if retMode == model.RetentionGovernance && !bypassGovernance {
			return true
		}
	}
	return false
}

// ObjectRepo manages object versions, delete markers, tags, encryption, compression, dedup, and Object Lock.
type ObjectRepo struct {
	pool *pgxpool.Pool
}

func NewObjectRepo(pool *pgxpool.Pool) *ObjectRepo {
	return &ObjectRepo{pool: pool}
}

type PutObjectParams struct {
	BucketID          uuid.UUID
	Key               string
	VersioningStatus  string
	Size              int64
	StoredSize        int64
	ETag              string
	ContentType       string
	StorageKey        string
	UserMetadata      map[string]string
	ChecksumSHA256    string
	SSEAlgorithm      string
	SSEKeyEnc         string
	SSECustomerKeyMD5 string
	Compression       string
	RetentionMode     string
	RetainUntil       *time.Time
	LegalHold         bool
	Tags              map[string]string
	DedupEnabled      bool
	IfMatch           string
	IfNoneMatch       string
}

type PutObjectResult struct {
	Version             *model.ObjectVersion
	ObsoleteStorageKey  string
	RedundantStorageKey string
}

const objectSelectColumns = `
	id, bucket_id, object_key, version_id, is_latest, is_delete_marker,
	size, stored_size, etag, content_type, storage_key, user_metadata, checksum_sha256,
	sse_algorithm, sse_key_enc, sse_customer_key_md5, compression, retention_mode, retain_until, legal_hold,
	tags, created_at
`

// FindReusableBlob locates an unencrypted blob with identical SHA-256 and compression mode for safe deduplication.
func (r *ObjectRepo) FindReusableBlob(ctx context.Context, sha256Hex, compression string) (storageKey string, storedSize int64, etag string, found bool) {
	if sha256Hex == "" {
		return "", 0, "", false
	}
	err := r.pool.QueryRow(ctx, `
		SELECT storage_key, stored_size, etag
		FROM objects
		WHERE checksum_sha256 = $1
		  AND compression = $2
		  AND sse_algorithm = ''
		  AND is_delete_marker = false
		  AND storage_key <> ''
		LIMIT 1
	`, sha256Hex, compression).Scan(&storageKey, &storedSize, &etag)
	if err != nil {
		return "", 0, "", false
	}
	return storageKey, storedSize, etag, true
}

// PutObjectVersion atomically creates a new object version honoring versioning, conditional writes, and dedup reference safety.
func (r *ObjectRepo) PutObjectVersion(ctx context.Context, p PutObjectParams) (*PutObjectResult, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, p.BucketID.String()+":"+p.Key); err != nil {
		return nil, err
	}

	var vStatus string
	if err := tx.QueryRow(ctx, `SELECT versioning_status FROM buckets WHERE id = $1`, p.BucketID).Scan(&vStatus); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}

	ifMatch := strings.TrimSpace(p.IfMatch)
	ifNoneMatch := strings.TrimSpace(p.IfNoneMatch)
	if ifMatch != "" || ifNoneMatch != "" {
		var latestETag string
		var latestDM bool
		latestExists := false
		qErr := tx.QueryRow(ctx, `
			SELECT etag, is_delete_marker
			FROM objects
			WHERE bucket_id = $1 AND object_key = $2 AND is_latest = true
			FOR UPDATE
		`, p.BucketID, p.Key).Scan(&latestETag, &latestDM)
		if qErr == nil {
			latestExists = !latestDM
		} else if !errors.Is(qErr, pgx.ErrNoRows) {
			return nil, qErr
		}
		if ifNoneMatch != "" {
			if ifNoneMatch == "*" {
				if latestExists {
					return nil, ErrPreconditionFailed
				}
			} else if latestExists && etagHeaderMatches(ifNoneMatch, latestETag) {
				return nil, ErrPreconditionFailed
			}
		}
		if ifMatch != "" {
			if !latestExists {
				return nil, ErrConditionNotFound
			}
			if ifMatch != "*" && !etagHeaderMatches(ifMatch, latestETag) {
				return nil, ErrPreconditionFailed
			}
		}
	}

	meta := p.UserMetadata
	if meta == nil {
		meta = map[string]string{}
	}
	metaJSON, err := json.Marshal(meta)
	if err != nil {
		return nil, fmt.Errorf("marshal metadata: %w", err)
	}
	tags := p.Tags
	if tags == nil {
		tags = map[string]string{}
	}
	tagsJSON, err := json.Marshal(tags)
	if err != nil {
		return nil, fmt.Errorf("marshal tags: %w", err)
	}
	contentType := p.ContentType
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	storedSize := p.StoredSize
	if storedSize == 0 && p.Size > 0 {
		storedSize = p.Size
	}

	res := &PutObjectResult{}
	var maybeObsolete, oldChecksum, oldComp, oldSSE string
	var versionID string
	var existingID uuid.UUID
	var hasExisting bool
	storageKey := p.StorageKey

	// Consistent lock order: bucket:key lock is acquired above; inspect existing row before acquiring sorted dedup locks.
	switch vStatus {
	case model.VersioningEnabled:
		versionID, err = crypto.GenerateVersionID()
		if err != nil {
			return nil, err
		}
	case model.VersioningSuspended:
		versionID = model.NullVersionID
		var wasDM, legalHold bool
		var retMode string
		var retainUntil *time.Time
		qErr := tx.QueryRow(ctx, `
			SELECT id, storage_key, checksum_sha256, compression, sse_algorithm, is_delete_marker, legal_hold, retention_mode, retain_until
			FROM objects
			WHERE bucket_id = $1 AND object_key = $2 AND version_id = 'null'
			FOR UPDATE
		`, p.BucketID, p.Key).Scan(&existingID, &maybeObsolete, &oldChecksum, &oldComp, &oldSSE, &wasDM, &legalHold, &retMode, &retainUntil)
		if qErr == nil {
			if !wasDM && isObjectLocked(legalHold, retMode, retainUntil, false, time.Now().UTC()) {
				return nil, ErrObjectLocked
			}
			hasExisting = true
			if wasDM {
				maybeObsolete = ""
			}
		} else if !errors.Is(qErr, pgx.ErrNoRows) {
			return nil, qErr
		}
	default: // Unversioned
		versionID = model.NullVersionID
		var wasDM, legalHold bool
		var retMode string
		var retainUntil *time.Time
		qErr := tx.QueryRow(ctx, `
			SELECT id, storage_key, checksum_sha256, compression, sse_algorithm, is_delete_marker, legal_hold, retention_mode, retain_until
			FROM objects
			WHERE bucket_id = $1 AND object_key = $2 AND is_latest = true
			FOR UPDATE
		`, p.BucketID, p.Key).Scan(&existingID, &maybeObsolete, &oldChecksum, &oldComp, &oldSSE, &wasDM, &legalHold, &retMode, &retainUntil)
		if qErr == nil {
			if !wasDM && isObjectLocked(legalHold, retMode, retainUntil, false, time.Now().UTC()) {
				return nil, ErrObjectLocked
			}
			hasExisting = true
			if wasDM {
				maybeObsolete = ""
			}
		} else if !errors.Is(qErr, pgx.ErrNoRows) {
			return nil, qErr
		}
	}

	var dedupLocks []string
	addDedupLock := func(k string) {
		for _, ex := range dedupLocks {
			if ex == k {
				return
			}
		}
		dedupLocks = append(dedupLocks, k)
	}
	if p.DedupEnabled && p.SSEAlgorithm == "" && p.ChecksumSHA256 != "" {
		addDedupLock("dedup:" + p.ChecksumSHA256 + ":" + p.Compression)
	}
	if maybeObsolete != "" && oldSSE == "" && oldChecksum != "" {
		addDedupLock("dedup:" + oldChecksum + ":" + oldComp)
	}
	if len(dedupLocks) == 2 && dedupLocks[1] < dedupLocks[0] {
		dedupLocks[0], dedupLocks[1] = dedupLocks[1], dedupLocks[0]
	}
	for _, lk := range dedupLocks {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, lk); err != nil {
			return nil, err
		}
	}

	if p.DedupEnabled && p.SSEAlgorithm == "" && p.ChecksumSHA256 != "" {
		var existingKey string
		var existingStored int64
		dErr := tx.QueryRow(ctx, `
			SELECT storage_key, stored_size
			FROM objects
			WHERE checksum_sha256 = $1
			  AND compression = $2
			  AND sse_algorithm = ''
			  AND is_delete_marker = false
			  AND storage_key <> ''
			LIMIT 1
		`, p.ChecksumSHA256, p.Compression).Scan(&existingKey, &existingStored)
		if dErr == nil && existingKey != "" && existingKey != p.StorageKey {
			storageKey = existingKey
			storedSize = existingStored
			res.RedundantStorageKey = p.StorageKey
		} else if dErr != nil && !errors.Is(dErr, pgx.ErrNoRows) {
			return nil, dErr
		}
	}

	switch vStatus {
	case model.VersioningEnabled:
		if _, err := tx.Exec(ctx, `
			UPDATE objects SET is_latest = false
			WHERE bucket_id = $1 AND object_key = $2 AND is_latest = true
		`, p.BucketID, p.Key); err != nil {
			return nil, err
		}
	case model.VersioningSuspended:
		if hasExisting {
			if _, err := tx.Exec(ctx, `DELETE FROM objects WHERE id = $1`, existingID); err != nil {
				return nil, err
			}
		}
		if _, err := tx.Exec(ctx, `
			UPDATE objects SET is_latest = false
			WHERE bucket_id = $1 AND object_key = $2 AND is_latest = true
		`, p.BucketID, p.Key); err != nil {
			return nil, err
		}
	default: // Unversioned
		if hasExisting {
			if _, err := tx.Exec(ctx, `DELETE FROM objects WHERE id = $1`, existingID); err != nil {
				return nil, err
			}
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
		StoredSize:     storedSize,
		ETag:           strings.Trim(p.ETag, `"`),
		ContentType:    contentType,
		StorageKey:     storageKey,
		UserMetadata:   meta,
		ChecksumSHA256: p.ChecksumSHA256,
		SSEAlgorithm:      p.SSEAlgorithm,
		SSEKeyEnc:         p.SSEKeyEnc,
		SSECustomerKeyMD5: p.SSECustomerKeyMD5,
		Compression:       p.Compression,
		RetentionMode:     p.RetentionMode,
		RetainUntil:       p.RetainUntil,
		LegalHold:         p.LegalHold,
		Tags:              tags,
	}

	err = tx.QueryRow(ctx, `
		INSERT INTO objects (
			id, bucket_id, object_key, version_id, is_latest, is_delete_marker,
			size, stored_size, etag, content_type, storage_key, user_metadata, checksum_sha256,
			sse_algorithm, sse_key_enc, sse_customer_key_md5, compression, retention_mode, retain_until, legal_hold, tags
		)
		VALUES ($1, $2, $3, $4, true, false, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)
		RETURNING created_at
	`, obj.ID, obj.BucketID, obj.Key, obj.VersionID, obj.Size, obj.StoredSize, obj.ETag,
		obj.ContentType, obj.StorageKey, metaJSON, obj.ChecksumSHA256,
		obj.SSEAlgorithm, obj.SSEKeyEnc, obj.SSECustomerKeyMD5, obj.Compression, obj.RetentionMode, obj.RetainUntil, obj.LegalHold, tagsJSON).Scan(&obj.CreatedAt)
	if err != nil {
		return nil, err
	}

	// Safe dedup cleanup: only return obsolete storage key when zero rows reference it and query succeeds.
	if maybeObsolete != "" && maybeObsolete != storageKey {
		var stillUsed bool
		if qErr := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM objects WHERE storage_key = $1)`, maybeObsolete).Scan(&stillUsed); qErr == nil && !stillUsed {
			res.ObsoleteStorageKey = maybeObsolete
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	res.Version = obj
	return res, nil
}

func (r *ObjectRepo) GetLatestObject(ctx context.Context, bucketID uuid.UUID, key string) (*model.ObjectVersion, error) {
	row := r.pool.QueryRow(ctx, `SELECT `+objectSelectColumns+` FROM objects WHERE bucket_id = $1 AND object_key = $2 AND is_latest = true`, bucketID, key)
	return scanObjectVersion(row)
}

func (r *ObjectRepo) GetObjectByVersion(ctx context.Context, bucketID uuid.UUID, key, versionID string) (*model.ObjectVersion, error) {
	row := r.pool.QueryRow(ctx, `SELECT `+objectSelectColumns+` FROM objects WHERE bucket_id = $1 AND object_key = $2 AND version_id = $3`, bucketID, key, versionID)
	return scanObjectVersion(row)
}

func (r *ObjectRepo) UpdateObjectTags(ctx context.Context, bucketID uuid.UUID, key, versionID string, tags map[string]string) (*model.ObjectVersion, error) {
	if tags == nil {
		tags = map[string]string{}
	}
	tagsJSON, err := json.Marshal(tags)
	if err != nil {
		return nil, err
	}
	var row pgx.Row
	if versionID != "" {
		row = r.pool.QueryRow(ctx, `
			UPDATE objects SET tags = $4
			WHERE bucket_id = $1 AND object_key = $2 AND version_id = $3 AND is_delete_marker = false
			RETURNING `+objectSelectColumns, bucketID, key, versionID, tagsJSON)
	} else {
		row = r.pool.QueryRow(ctx, `
			UPDATE objects SET tags = $3
			WHERE bucket_id = $1 AND object_key = $2 AND is_latest = true AND is_delete_marker = false
			RETURNING `+objectSelectColumns, bucketID, key, tagsJSON)
	}
	return scanObjectVersion(row)
}

func (r *ObjectRepo) UpdateObjectMetadata(ctx context.Context, bucketID uuid.UUID, key, versionID, contentType string, userMeta map[string]string) (*model.ObjectVersion, error) {
	if userMeta == nil {
		userMeta = map[string]string{}
	}
	metaJSON, err := json.Marshal(userMeta)
	if err != nil {
		return nil, err
	}
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, bucketID.String()+":"+key); err != nil {
		return nil, err
	}

	var id uuid.UUID
	var isDM, legalHold bool
	var retMode string
	var retainUntil *time.Time
	var qErr error
	if versionID != "" {
		qErr = tx.QueryRow(ctx, `
			SELECT id, is_delete_marker, legal_hold, retention_mode, retain_until
			FROM objects
			WHERE bucket_id = $1 AND object_key = $2 AND version_id = $3
			FOR UPDATE
		`, bucketID, key, versionID).Scan(&id, &isDM, &legalHold, &retMode, &retainUntil)
	} else {
		qErr = tx.QueryRow(ctx, `
			SELECT id, is_delete_marker, legal_hold, retention_mode, retain_until
			FROM objects
			WHERE bucket_id = $1 AND object_key = $2 AND is_latest = true
			FOR UPDATE
		`, bucketID, key).Scan(&id, &isDM, &legalHold, &retMode, &retainUntil)
	}
	if errors.Is(qErr, pgx.ErrNoRows) || (qErr == nil && isDM) {
		return nil, ErrNotFound
	}
	if qErr != nil {
		return nil, qErr
	}
	if isObjectLocked(legalHold, retMode, retainUntil, false, time.Now().UTC()) {
		return nil, ErrObjectLocked
	}
	updated, err := scanObjectVersion(tx.QueryRow(ctx, `
		UPDATE objects SET content_type = $2, user_metadata = $3
		WHERE id = $1
		RETURNING `+objectSelectColumns, id, contentType, metaJSON))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return updated, nil
}

func (r *ObjectRepo) UpdateObjectRetention(ctx context.Context, bucketID uuid.UUID, key, versionID, mode string, retainUntil *time.Time) (*model.ObjectVersion, error) {
	return r.UpdateObjectRetentionChecked(ctx, bucketID, key, versionID, mode, retainUntil, false)
}

func (r *ObjectRepo) UpdateObjectRetentionChecked(ctx context.Context, bucketID uuid.UUID, key, versionID, mode string, retainUntil *time.Time, bypassGovernance bool) (*model.ObjectVersion, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, bucketID.String()+":"+key); err != nil {
		return nil, err
	}

	var id uuid.UUID
	var isDM bool
	var curMode string
	var curUntil *time.Time
	var qErr error
	if versionID != "" {
		qErr = tx.QueryRow(ctx, `
			SELECT id, is_delete_marker, retention_mode, retain_until
			FROM objects
			WHERE bucket_id = $1 AND object_key = $2 AND version_id = $3
			FOR UPDATE
		`, bucketID, key, versionID).Scan(&id, &isDM, &curMode, &curUntil)
	} else {
		qErr = tx.QueryRow(ctx, `
			SELECT id, is_delete_marker, retention_mode, retain_until
			FROM objects
			WHERE bucket_id = $1 AND object_key = $2 AND is_latest = true
			FOR UPDATE
		`, bucketID, key).Scan(&id, &isDM, &curMode, &curUntil)
	}
	if errors.Is(qErr, pgx.ErrNoRows) || (qErr == nil && isDM) {
		return nil, ErrNotFound
	}
	if qErr != nil {
		return nil, qErr
	}
	now := time.Now().UTC()
	if curMode == model.RetentionCompliance && curUntil != nil && curUntil.After(now) {
		if mode != model.RetentionCompliance || retainUntil == nil || retainUntil.Before(*curUntil) {
			return nil, ErrObjectLocked
		}
	}
	if curMode == model.RetentionGovernance && curUntil != nil && curUntil.After(now) {
		reducing := (mode != model.RetentionGovernance && mode != model.RetentionCompliance) || retainUntil == nil || retainUntil.Before(*curUntil)
		if reducing && !bypassGovernance {
			return nil, ErrObjectLocked
		}
	}
	updated, err := scanObjectVersion(tx.QueryRow(ctx, `
		UPDATE objects SET retention_mode = $2, retain_until = $3
		WHERE id = $1
		RETURNING `+objectSelectColumns, id, mode, retainUntil))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return updated, nil
}

func (r *ObjectRepo) UpdateObjectLegalHold(ctx context.Context, bucketID uuid.UUID, key, versionID string, legalHold bool) (*model.ObjectVersion, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, bucketID.String()+":"+key); err != nil {
		return nil, err
	}

	var id uuid.UUID
	var isDM bool
	var qErr error
	if versionID != "" {
		qErr = tx.QueryRow(ctx, `
			SELECT id, is_delete_marker FROM objects
			WHERE bucket_id = $1 AND object_key = $2 AND version_id = $3
			FOR UPDATE
		`, bucketID, key, versionID).Scan(&id, &isDM)
	} else {
		qErr = tx.QueryRow(ctx, `
			SELECT id, is_delete_marker FROM objects
			WHERE bucket_id = $1 AND object_key = $2 AND is_latest = true
			FOR UPDATE
		`, bucketID, key).Scan(&id, &isDM)
	}
	if errors.Is(qErr, pgx.ErrNoRows) || (qErr == nil && isDM) {
		return nil, ErrNotFound
	}
	if qErr != nil {
		return nil, qErr
	}
	updated, err := scanObjectVersion(tx.QueryRow(ctx, `
		UPDATE objects SET legal_hold = $2
		WHERE id = $1
		RETURNING `+objectSelectColumns, id, legalHold))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return updated, nil
}

type DeleteObjectResult struct {
	Found               bool
	VersionID           string
	DeleteMarkerCreated bool
	WasDeleteMarker     bool
	ObsoleteStorageKey  string
}

func (r *ObjectRepo) DeleteObjectVersion(ctx context.Context, bucketID uuid.UUID, key, versionID string) (*DeleteObjectResult, error) {
	return r.DeleteObjectVersionWithBypass(ctx, bucketID, key, versionID, false)
}

func (r *ObjectRepo) DeleteObjectVersionWithBypass(ctx context.Context, bucketID uuid.UUID, key, versionID string, bypassGovernance bool) (*DeleteObjectResult, error) {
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
	var maybeObsolete string
	now := time.Now().UTC()

	if versionID != "" {
		var targetID uuid.UUID
		var wasDM, legalHold bool
		var retMode, checksum, comp, sseAlgo string
		var retainUntil *time.Time
		qErr := tx.QueryRow(ctx, `
			SELECT id, storage_key, checksum_sha256, compression, sse_algorithm, is_delete_marker, legal_hold, retention_mode, retain_until
			FROM objects
			WHERE bucket_id = $1 AND object_key = $2 AND version_id = $3
			FOR UPDATE
		`, bucketID, key, versionID).Scan(&targetID, &maybeObsolete, &checksum, &comp, &sseAlgo, &wasDM, &legalHold, &retMode, &retainUntil)
		if errors.Is(qErr, pgx.ErrNoRows) {
			return res, tx.Commit(ctx)
		}
		if qErr != nil {
			return nil, qErr
		}
		if !wasDM && isObjectLocked(legalHold, retMode, retainUntil, bypassGovernance, now) {
			return nil, ErrObjectLocked
		}
		if wasDM {
			maybeObsolete = ""
		}
		if maybeObsolete != "" && sseAlgo == "" && checksum != "" {
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, "dedup:"+checksum+":"+comp); err != nil {
				return nil, err
			}
		}

		var wasLatest, wasDeleteMarker bool
		err := tx.QueryRow(ctx, `
			DELETE FROM objects
			WHERE id = $1
			RETURNING is_latest, is_delete_marker, storage_key
		`, targetID).Scan(&wasLatest, &wasDeleteMarker, &maybeObsolete)
		if errors.Is(err, pgx.ErrNoRows) {
			return res, tx.Commit(ctx)
		}
		if err != nil {
			return nil, err
		}
		res.Found = true
		res.VersionID = versionID
		res.WasDeleteMarker = wasDeleteMarker
		if wasDeleteMarker {
			maybeObsolete = ""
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
		if maybeObsolete != "" {
			var stillUsed bool
			if qErr := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM objects WHERE storage_key = $1)`, maybeObsolete).Scan(&stillUsed); qErr == nil && !stillUsed {
				res.ObsoleteStorageKey = maybeObsolete
			}
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, err
		}
		return res, nil
	}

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
				size, stored_size, etag, content_type, storage_key, user_metadata, checksum_sha256,
				sse_algorithm, sse_key_enc, compression, retention_mode, legal_hold, tags
			)
			VALUES ($1, $2, $3, $4, true, true, 0, 0, '', '', '', '{}'::jsonb, '', '', '', '', '', false, '{}'::jsonb)
		`, uuid.New(), bucketID, key, newVID); err != nil {
			return nil, err
		}
		res.Found = true
		res.VersionID = newVID
		res.DeleteMarkerCreated = true

	case model.VersioningSuspended:
		var existingID uuid.UUID
		var wasDM, legalHold bool
		var retMode, checksum, comp, sseAlgo string
		var retainUntil *time.Time
		qErr := tx.QueryRow(ctx, `
			SELECT id, storage_key, checksum_sha256, compression, sse_algorithm, is_delete_marker, legal_hold, retention_mode, retain_until
			FROM objects
			WHERE bucket_id = $1 AND object_key = $2 AND version_id = 'null'
			FOR UPDATE
		`, bucketID, key).Scan(&existingID, &maybeObsolete, &checksum, &comp, &sseAlgo, &wasDM, &legalHold, &retMode, &retainUntil)
		if qErr == nil {
			if !wasDM && isObjectLocked(legalHold, retMode, retainUntil, bypassGovernance, now) {
				return nil, ErrObjectLocked
			}
			if wasDM {
				maybeObsolete = ""
			}
			if maybeObsolete != "" && sseAlgo == "" && checksum != "" {
				if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, "dedup:"+checksum+":"+comp); err != nil {
					return nil, err
				}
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
				size, stored_size, etag, content_type, storage_key, user_metadata, checksum_sha256,
				sse_algorithm, sse_key_enc, compression, retention_mode, legal_hold, tags
			)
			VALUES ($1, $2, $3, 'null', true, true, 0, 0, '', '', '', '{}'::jsonb, '', '', '', '', '', false, '{}'::jsonb)
		`, uuid.New(), bucketID, key); err != nil {
			return nil, err
		}
		res.Found = true
		res.VersionID = model.NullVersionID
		res.DeleteMarkerCreated = true

	default:
		var existingID uuid.UUID
		var wasDM, legalHold bool
		var retMode, checksum, comp, sseAlgo string
		var retainUntil *time.Time
		qErr := tx.QueryRow(ctx, `
			SELECT id, storage_key, checksum_sha256, compression, sse_algorithm, is_delete_marker, legal_hold, retention_mode, retain_until
			FROM objects
			WHERE bucket_id = $1 AND object_key = $2 AND is_latest = true
			FOR UPDATE
		`, bucketID, key).Scan(&existingID, &maybeObsolete, &checksum, &comp, &sseAlgo, &wasDM, &legalHold, &retMode, &retainUntil)
		if errors.Is(qErr, pgx.ErrNoRows) {
			return res, tx.Commit(ctx)
		}
		if qErr != nil {
			return nil, qErr
		}
		if !wasDM && isObjectLocked(legalHold, retMode, retainUntil, bypassGovernance, now) {
			return nil, ErrObjectLocked
		}
		if wasDM {
			maybeObsolete = ""
		}
		if maybeObsolete != "" && sseAlgo == "" && checksum != "" {
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, "dedup:"+checksum+":"+comp); err != nil {
				return nil, err
			}
		}
		err := tx.QueryRow(ctx, `
			DELETE FROM objects
			WHERE id = $1
			RETURNING storage_key
		`, existingID).Scan(&maybeObsolete)
		if errors.Is(err, pgx.ErrNoRows) {
			return res, tx.Commit(ctx)
		}
		if err != nil {
			return nil, err
		}
		res.Found = true
	}

	if maybeObsolete != "" {
		var stillUsed bool
		if qErr := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM objects WHERE storage_key = $1)`, maybeObsolete).Scan(&stillUsed); qErr == nil && !stillUsed {
			res.ObsoleteStorageKey = maybeObsolete
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return res, nil
}

func (r *ObjectRepo) SearchObjects(ctx context.Context, bucketID uuid.UUID, prefix, query string, limit int) (*model.ListObjectsOutput, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	escaped := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(query)
	rows, err := r.pool.Query(ctx, `
		SELECT `+objectSelectColumns+`
		FROM objects
		WHERE bucket_id = $1
		  AND is_latest = true
		  AND is_delete_marker = false
		  AND ($2 = '' OR starts_with(object_key, $2))
		  AND object_key ILIKE $3 ESCAPE '\'
		ORDER BY object_key COLLATE "C" ASC
		LIMIT $4
	`, bucketID, prefix, "%"+escaped+"%", limit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := &model.ListObjectsOutput{
		Objects:        make([]model.ObjectVersion, 0),
		CommonPrefixes: make([]string, 0),
	}
	for rows.Next() {
		obj, err := scanObjectVersion(rows)
		if err != nil {
			return nil, err
		}
		out.Objects = append(out.Objects, *obj)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out.Objects) > limit {
		out.IsTruncated = true
		out.Objects = out.Objects[:limit]
	}
	out.KeyCount = len(out.Objects)
	return out, nil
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

	const batchSize = 512
	var (
		lastCommonPrefix string
		lastEmittedCur   listCursor
		emittedCount     int
	)

	for {
		rows, err := r.pool.Query(ctx, `
			SELECT `+objectSelectColumns+`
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
		SELECT `+objectSelectColumns+`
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

func (r *ObjectRepo) ListExpiredLatestObjects(ctx context.Context, bucketID uuid.UUID, prefix string, cutoff time.Time) ([]model.ObjectVersion, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT `+objectSelectColumns+`
		FROM objects
		WHERE bucket_id = $1 AND is_latest = true AND is_delete_marker = false
		  AND legal_hold = false
		  AND (retain_until IS NULL OR retain_until <= NOW())
		  AND ($2 = '' OR starts_with(object_key, $2))
		  AND created_at <= $3
		ORDER BY created_at ASC LIMIT 500
	`, bucketID, prefix, cutoff)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanObjects(rows)
}

func (r *ObjectRepo) ListExpiredNoncurrentVersions(ctx context.Context, bucketID uuid.UUID, prefix string, cutoff time.Time) ([]model.ObjectVersion, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT `+objectSelectColumns+`
		FROM objects
		WHERE bucket_id = $1 AND is_latest = false
		  AND legal_hold = false
		  AND (retain_until IS NULL OR retain_until <= NOW())
		  AND ($2 = '' OR starts_with(object_key, $2))
		  AND created_at <= $3
		ORDER BY created_at ASC LIMIT 500
	`, bucketID, prefix, cutoff)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanObjects(rows)
}

func (r *ObjectRepo) ListLoneDeleteMarkers(ctx context.Context, bucketID uuid.UUID, prefix string) ([]model.ObjectVersion, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT `+objectSelectColumns+`
		FROM objects o
		WHERE o.bucket_id = $1 AND o.is_latest = true AND o.is_delete_marker = true
		  AND ($2 = '' OR starts_with(o.object_key, $2))
		  AND NOT EXISTS (
		      SELECT 1 FROM objects prev
		      WHERE prev.bucket_id = o.bucket_id AND prev.object_key = o.object_key AND prev.id <> o.id
		  )
		LIMIT 500
	`, bucketID, prefix)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanObjects(rows)
}

func (r *ObjectRepo) ListAllObjectsForScrub(ctx context.Context) ([]model.ObjectVersion, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT `+objectSelectColumns+`
		FROM objects
		WHERE is_delete_marker = false AND storage_key <> ''
		ORDER BY created_at ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanObjects(rows)
}

func (r *ObjectRepo) HasStorageKeyReference(ctx context.Context, storageKey string) (bool, error) {
	var exists bool
	err := r.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM objects WHERE storage_key = $1)`, storageKey).Scan(&exists)
	return exists, err
}

func (r *ObjectRepo) ListReferencedStorageKeys(ctx context.Context) (map[string]struct{}, error) {
	rows, err := r.pool.Query(ctx, `SELECT storage_key FROM objects WHERE storage_key <> ''`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	refs := make(map[string]struct{})
	for rows.Next() {
		var sk string
		if err := rows.Scan(&sk); err != nil {
			return nil, err
		}
		refs[sk] = struct{}{}
	}
	return refs, rows.Err()
}

func escapeLikePattern(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `%`, `\%`)
	s = strings.ReplaceAll(s, `_`, `\_`)
	return s
}

// SearchObjectsGlobal searches latest non-deleted objects across the caller-authorized buckets with optional key, tag, MIME, size, and storage filters.
func (r *ObjectRepo) SearchObjectsGlobal(ctx context.Context, f model.ObjectSearchFilter) (*model.ObjectSearchResult, error) {
	limit := f.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	if len(f.BucketIDs) == 0 {
		return &model.ObjectSearchResult{
			Items:  make([]model.ObjectSearchItem, 0),
			Total:  0,
			Limit:  limit,
			Offset: offset,
		}, nil
	}

	conds := []string{
		"o.bucket_id = ANY($1)",
		"o.is_latest = true",
		"o.is_delete_marker = false",
	}
	args := []any{f.BucketIDs}
	argIdx := 2

	if q := strings.TrimSpace(f.Query); q != "" {
		conds = append(conds, fmt.Sprintf(`o.object_key ILIKE $%d ESCAPE '\'`, argIdx))
		args = append(args, "%"+escapeLikePattern(q)+"%")
		argIdx++
	}
	if p := strings.TrimSpace(f.Prefix); p != "" {
		conds = append(conds, fmt.Sprintf(`o.object_key LIKE $%d ESCAPE '\'`, argIdx))
		args = append(args, escapeLikePattern(p)+"%")
		argIdx++
	}
	if ct := strings.TrimSpace(f.ContentType); ct != "" {
		conds = append(conds, fmt.Sprintf(`o.content_type ILIKE $%d ESCAPE '\'`, argIdx))
		args = append(args, "%"+escapeLikePattern(ct)+"%")
		argIdx++
	}
	for _, tk := range f.TagKeys {
		tk = strings.TrimSpace(tk)
		if tk == "" {
			continue
		}
		conds = append(conds, fmt.Sprintf(`o.tags ? $%d`, argIdx))
		args = append(args, tk)
		argIdx++
	}
	if len(f.Tags) > 0 {
		rawTags, err := json.Marshal(f.Tags)
		if err != nil {
			return nil, fmt.Errorf("marshal tag filter: %w", err)
		}
		conds = append(conds, fmt.Sprintf(`o.tags @> $%d::jsonb`, argIdx))
		args = append(args, string(rawTags))
		argIdx++
	}
	if f.MinSize != nil {
		conds = append(conds, fmt.Sprintf(`o.size >= $%d`, argIdx))
		args = append(args, *f.MinSize)
		argIdx++
	}
	if f.MaxSize != nil {
		conds = append(conds, fmt.Sprintf(`o.size <= $%d`, argIdx))
		args = append(args, *f.MaxSize)
		argIdx++
	}
	switch strings.ToLower(strings.TrimSpace(f.Compression)) {
	case model.CompressionZstd:
		conds = append(conds, `o.compression = 'zstd'`)
	case "none":
		conds = append(conds, `o.compression = ''`)
	}
	switch strings.ToUpper(strings.TrimSpace(f.SSE)) {
	case model.SSEAES256:
		conds = append(conds, `o.sse_algorithm = 'AES256'`)
	case "NONE":
		conds = append(conds, `o.sse_algorithm = ''`)
	}

	whereClause := " WHERE " + strings.Join(conds, " AND ")

	var total int64
	if err := r.pool.QueryRow(ctx, `SELECT COUNT(*) FROM objects o`+whereClause, args...).Scan(&total); err != nil {
		return nil, err
	}

	orderBy := "o.created_at DESC, o.id DESC"
	switch strings.ToLower(strings.TrimSpace(f.SortBy)) {
	case "oldest":
		orderBy = "o.created_at ASC, o.id ASC"
	case "largest":
		orderBy = "o.size DESC, o.created_at DESC, o.id DESC"
	case "smallest":
		orderBy = "o.size ASC, o.created_at DESC, o.id DESC"
	case "key":
		orderBy = `o.object_key COLLATE "C" ASC, b.name ASC`
	}

	query := fmt.Sprintf(`
		SELECT o.bucket_id, b.name, o.object_key, o.version_id, o.size, o.stored_size,
		       o.etag, o.content_type, o.sse_algorithm, o.compression, o.legal_hold, o.tags, o.created_at
		FROM objects o
		JOIN buckets b ON b.id = o.bucket_id
		%s
		ORDER BY %s
		LIMIT $%d OFFSET $%d
	`, whereClause, orderBy, argIdx, argIdx+1)
	queryArgs := append(append([]any{}, args...), limit, offset)

	rows, err := r.pool.Query(ctx, query, queryArgs...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := make([]model.ObjectSearchItem, 0)
	for rows.Next() {
		var it model.ObjectSearchItem
		var tagsJSON []byte
		if err := rows.Scan(
			&it.BucketID, &it.BucketName, &it.Key, &it.VersionID, &it.Size, &it.StoredSize,
			&it.ETag, &it.ContentType, &it.SSEAlgorithm, &it.Compression, &it.LegalHold, &tagsJSON, &it.CreatedAt,
		); err != nil {
			return nil, err
		}
		if len(tagsJSON) > 0 {
			_ = json.Unmarshal(tagsJSON, &it.Tags)
		}
		if it.Tags == nil {
			it.Tags = map[string]string{}
		}
		items = append(items, it)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return &model.ObjectSearchResult{
		Items:  items,
		Total:  total,
		Limit:  limit,
		Offset: offset,
	}, nil
}

func scanObjects(rows pgx.Rows) ([]model.ObjectVersion, error) {
	out := make([]model.ObjectVersion, 0)
	for rows.Next() {
		o, err := scanObjectVersion(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *o)
	}
	return out, rows.Err()
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanObjectVersion(row rowScanner) (*model.ObjectVersion, error) {
	obj := &model.ObjectVersion{}
	var metaJSON, tagsJSON []byte
	err := row.Scan(
		&obj.ID, &obj.BucketID, &obj.Key, &obj.VersionID, &obj.IsLatest, &obj.IsDeleteMarker,
		&obj.Size, &obj.StoredSize, &obj.ETag, &obj.ContentType, &obj.StorageKey, &metaJSON, &obj.ChecksumSHA256,
		&obj.SSEAlgorithm, &obj.SSEKeyEnc, &obj.SSECustomerKeyMD5, &obj.Compression, &obj.RetentionMode, &obj.RetainUntil, &obj.LegalHold,
		&tagsJSON, &obj.CreatedAt,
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
	if len(tagsJSON) > 0 {
		_ = json.Unmarshal(tagsJSON, &obj.Tags)
	}
	if obj.Tags == nil {
		obj.Tags = map[string]string{}
	}
	return obj, nil
}
