package repo

import (
	"context"
	"errors"

	"github.com/davidkukert/kloud/internal/model"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ReplicationRepo manages bucket-to-bucket and bucket-to-remote-S3 replication rules.
type ReplicationRepo struct {
	pool *pgxpool.Pool
}

func NewReplicationRepo(pool *pgxpool.Pool) *ReplicationRepo {
	return &ReplicationRepo{pool: pool}
}

func (r *ReplicationRepo) CreateRule(ctx context.Context, rule *model.ReplicationRule) error {
	if rule.ID == uuid.Nil {
		rule.ID = uuid.New()
	}
	if rule.DestRegion == "" {
		rule.DestRegion = "us-east-1"
	}
	return r.pool.QueryRow(ctx, `
		INSERT INTO replication_rules (
			id, source_bucket_id, name, prefix, dest_type, dest_bucket,
			dest_endpoint, dest_region, dest_access_key, dest_secret_enc,
			replicate_deletes, is_active
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		RETURNING created_at
	`, rule.ID, rule.SourceBucketID, rule.Name, rule.Prefix, rule.DestType, rule.DestBucket,
		rule.DestEndpoint, rule.DestRegion, rule.DestAccessKey, rule.DestSecretEnc,
		rule.ReplicateDeletes, rule.IsActive).Scan(&rule.CreatedAt)
}

func (r *ReplicationRepo) GetRuleByID(ctx context.Context, id uuid.UUID) (*model.ReplicationRule, error) {
	rl := &model.ReplicationRule{}
	err := r.pool.QueryRow(ctx, `
		SELECT rr.id, rr.source_bucket_id, b.name, rr.name, rr.prefix, rr.dest_type, rr.dest_bucket,
		       rr.dest_endpoint, rr.dest_region, rr.dest_access_key, rr.dest_secret_enc,
		       rr.replicate_deletes, rr.is_active, rr.last_synced_at, rr.last_error, rr.created_at
		FROM replication_rules rr
		JOIN buckets b ON b.id = rr.source_bucket_id
		WHERE rr.id = $1
	`, id).Scan(&rl.ID, &rl.SourceBucketID, &rl.SourceBucketName, &rl.Name, &rl.Prefix, &rl.DestType, &rl.DestBucket,
		&rl.DestEndpoint, &rl.DestRegion, &rl.DestAccessKey, &rl.DestSecretEnc,
		&rl.ReplicateDeletes, &rl.IsActive, &rl.LastSyncedAt, &rl.LastError, &rl.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return rl, err
}

func (r *ReplicationRepo) ListRulesByBucket(ctx context.Context, bucketID uuid.UUID) ([]model.ReplicationRule, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT rr.id, rr.source_bucket_id, b.name, rr.name, rr.prefix, rr.dest_type, rr.dest_bucket,
		       rr.dest_endpoint, rr.dest_region, rr.dest_access_key, rr.dest_secret_enc,
		       rr.replicate_deletes, rr.is_active, rr.last_synced_at, rr.last_error, rr.created_at
		FROM replication_rules rr
		JOIN buckets b ON b.id = rr.source_bucket_id
		WHERE rr.source_bucket_id = $1
		ORDER BY rr.created_at ASC
	`, bucketID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]model.ReplicationRule, 0)
	for rows.Next() {
		var rl model.ReplicationRule
		if err := rows.Scan(&rl.ID, &rl.SourceBucketID, &rl.SourceBucketName, &rl.Name, &rl.Prefix, &rl.DestType, &rl.DestBucket,
			&rl.DestEndpoint, &rl.DestRegion, &rl.DestAccessKey, &rl.DestSecretEnc,
			&rl.ReplicateDeletes, &rl.IsActive, &rl.LastSyncedAt, &rl.LastError, &rl.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, rl)
	}
	return out, rows.Err()
}

func (r *ReplicationRepo) UpdateRuleStatus(ctx context.Context, id uuid.UUID, lastErr string) {
	_, _ = r.pool.Exec(ctx, `
		UPDATE replication_rules
		SET last_synced_at = NOW(), last_error = $2
		WHERE id = $1
	`, id, lastErr)
}

func (r *ReplicationRepo) DeleteRule(ctx context.Context, bucketID, id uuid.UUID) error {
	tag, err := r.pool.Exec(ctx, `DELETE FROM replication_rules WHERE id = $1 AND source_bucket_id = $2`, id, bucketID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}
