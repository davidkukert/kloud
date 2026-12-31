package repo

import (
	"context"
	"errors"
	"time"

	"github.com/davidkukert/kloud/internal/model"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// MigrationRepo persists asynchronous S3/R2/MinIO bucket import jobs.
type MigrationRepo struct {
	pool *pgxpool.Pool
}

func NewMigrationRepo(pool *pgxpool.Pool) *MigrationRepo {
	return &MigrationRepo{pool: pool}
}

const migrationColumns = `
	id, org_id, dest_bucket_id, dest_bucket_name, created_by,
	provider_preset, source_endpoint, source_region, source_bucket,
	source_prefix, dest_prefix, source_access_key, source_secret_enc,
	use_path_style, overwrite_existing, preserve_metadata, preserve_tags,
	dry_run, status, total_objects, copied_objects, skipped_objects,
	failed_objects, total_bytes, copied_bytes, current_key, last_error,
	started_at, finished_at, created_at, updated_at
`

func scanMigration(row rowScanner) (*model.BucketMigration, error) {
	var m model.BucketMigration
	err := row.Scan(
		&m.ID, &m.OrgID, &m.DestBucketID, &m.DestBucketName, &m.CreatedBy,
		&m.ProviderPreset, &m.SourceEndpoint, &m.SourceRegion, &m.SourceBucket,
		&m.SourcePrefix, &m.DestPrefix, &m.SourceAccessKey, &m.SourceSecretEnc,
		&m.UsePathStyle, &m.OverwriteExisting, &m.PreserveMetadata, &m.PreserveTags,
		&m.DryRun, &m.Status, &m.TotalObjects, &m.CopiedObjects, &m.SkippedObjects,
		&m.FailedObjects, &m.TotalBytes, &m.CopiedBytes, &m.CurrentKey, &m.LastError,
		&m.StartedAt, &m.FinishedAt, &m.CreatedAt, &m.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &m, nil
}

func (r *MigrationRepo) CreateJob(ctx context.Context, m *model.BucketMigration) error {
	if m.ID == uuid.Nil {
		m.ID = uuid.New()
	}
	if m.Status == "" {
		m.Status = "pending"
	}
	if m.ProviderPreset == "" {
		m.ProviderPreset = "s3"
	}
	if m.SourceRegion == "" {
		m.SourceRegion = "us-east-1"
	}
	return r.pool.QueryRow(ctx, `
		INSERT INTO bucket_migrations (
			id, org_id, dest_bucket_id, dest_bucket_name, created_by,
			provider_preset, source_endpoint, source_region, source_bucket,
			source_prefix, dest_prefix, source_access_key, source_secret_enc,
			use_path_style, overwrite_existing, preserve_metadata, preserve_tags,
			dry_run, status
		) VALUES (
			$1, $2, $3, $4, $5,
			$6, $7, $8, $9,
			$10, $11, $12, $13,
			$14, $15, $16, $17,
			$18, $19
		)
		RETURNING created_at, updated_at
	`,
		m.ID, m.OrgID, m.DestBucketID, m.DestBucketName, m.CreatedBy,
		m.ProviderPreset, m.SourceEndpoint, m.SourceRegion, m.SourceBucket,
		m.SourcePrefix, m.DestPrefix, m.SourceAccessKey, m.SourceSecretEnc,
		m.UsePathStyle, m.OverwriteExisting, m.PreserveMetadata, m.PreserveTags,
		m.DryRun, m.Status,
	).Scan(&m.CreatedAt, &m.UpdatedAt)
}

func (r *MigrationRepo) GetJob(ctx context.Context, id uuid.UUID) (*model.BucketMigration, error) {
	return scanMigration(r.pool.QueryRow(ctx, `SELECT `+migrationColumns+` FROM bucket_migrations WHERE id = $1`, id))
}

func (r *MigrationRepo) ListJobsByOrg(ctx context.Context, orgID uuid.UUID, limit int) ([]model.BucketMigration, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := r.pool.Query(ctx, `
		SELECT `+migrationColumns+` FROM bucket_migrations
		WHERE org_id = $1
		ORDER BY created_at DESC
		LIMIT $2
	`, orgID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]model.BucketMigration, 0)
	for rows.Next() {
		m, err := scanMigration(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *m)
	}
	return out, rows.Err()
}

func (r *MigrationRepo) UpdateJobStatus(ctx context.Context, id uuid.UUID, status, lastError string, startedAt, finishedAt *time.Time) error {
	_, err := r.pool.Exec(ctx, `
		UPDATE bucket_migrations
		SET status = $2,
		    last_error = $3,
		    started_at = COALESCE($4, started_at),
		    finished_at = COALESCE($5, finished_at),
		    updated_at = NOW()
		WHERE id = $1
	`, id, status, lastError, startedAt, finishedAt)
	return err
}

func (r *MigrationRepo) UpdateJobProgress(ctx context.Context, id uuid.UUID, totalObjs, copiedObjs, skippedObjs, failedObjs, totalBytes, copiedBytes int64, currentKey string) error {
	_, err := r.pool.Exec(ctx, `
		UPDATE bucket_migrations
		SET total_objects = $2,
		    copied_objects = $3,
		    skipped_objects = $4,
		    failed_objects = $5,
		    total_bytes = $6,
		    copied_bytes = $7,
		    current_key = $8,
		    updated_at = NOW()
		WHERE id = $1
	`, id, totalObjs, copiedObjs, skippedObjs, failedObjs, totalBytes, copiedBytes, currentKey)
	return err
}

func (r *MigrationRepo) DeleteJob(ctx context.Context, id, orgID uuid.UUID) error {
	tag, err := r.pool.Exec(ctx, `DELETE FROM bucket_migrations WHERE id = $1 AND org_id = $2`, id, orgID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *MigrationRepo) FailInterruptedJobs(ctx context.Context) (int64, error) {
	tag, err := r.pool.Exec(ctx, `
		UPDATE bucket_migrations
		SET status = 'failed',
		    last_error = 'interrompida por reinicialização do servidor',
		    finished_at = NOW(),
		    updated_at = NOW()
		WHERE status IN ('pending', 'running')
	`)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
