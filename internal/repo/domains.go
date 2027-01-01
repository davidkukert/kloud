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

// DomainRepo manages per-bucket custom domain records and DNS verification state.
type DomainRepo struct {
	pool *pgxpool.Pool
}

func NewDomainRepo(pool *pgxpool.Pool) *DomainRepo {
	return &DomainRepo{pool: pool}
}

const domainSelectSQL = `
	SELECT d.id, d.bucket_id, b.name, d.domain, d.prefix, d.mode,
	       d.cache_control, d.force_https, d.verification_token,
	       d.is_verified, d.verified_at, d.last_check_at, d.last_error,
	       d.created_at, d.updated_at
	FROM bucket_domains d
	JOIN buckets b ON b.id = d.bucket_id
`

func scanDomain(row pgx.Row) (*model.BucketDomain, error) {
	var d model.BucketDomain
	err := row.Scan(
		&d.ID, &d.BucketID, &d.BucketName, &d.Domain, &d.Prefix, &d.Mode,
		&d.CacheControl, &d.ForceHTTPS, &d.VerificationToken,
		&d.IsVerified, &d.VerifiedAt, &d.LastCheckAt, &d.LastError,
		&d.CreatedAt, &d.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &d, nil
}

func (r *DomainRepo) CreateDomain(ctx context.Context, d *model.BucketDomain) error {
	if d.ID == uuid.Nil {
		d.ID = uuid.New()
	}
	if d.Mode == "" {
		d.Mode = model.DomainModeAuto
	}
	var alreadyVerified bool
	if err := r.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM bucket_domains WHERE domain = $1 AND is_verified = true)`, d.Domain).Scan(&alreadyVerified); err != nil {
		return err
	}
	if alreadyVerified {
		return ErrAlreadyExists
	}
	err := r.pool.QueryRow(ctx, `
		INSERT INTO bucket_domains (
			id, bucket_id, domain, prefix, mode, cache_control,
			force_https, verification_token, is_verified, verified_at,
			last_check_at, last_error
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		RETURNING created_at, updated_at
	`,
		d.ID, d.BucketID, d.Domain, d.Prefix, d.Mode, d.CacheControl,
		d.ForceHTTPS, d.VerificationToken, d.IsVerified, d.VerifiedAt,
		d.LastCheckAt, d.LastError,
	).Scan(&d.CreatedAt, &d.UpdatedAt)
	if isUniqueViolation(err) {
		return ErrAlreadyExists
	}
	return err
}

func (r *DomainRepo) GetDomainByID(ctx context.Context, id uuid.UUID) (*model.BucketDomain, error) {
	return scanDomain(r.pool.QueryRow(ctx, domainSelectSQL+` WHERE d.id = $1`, id))
}

func (r *DomainRepo) GetDomainByHost(ctx context.Context, domain string) (*model.BucketDomain, error) {
	return scanDomain(r.pool.QueryRow(ctx, domainSelectSQL+` WHERE d.domain = $1 ORDER BY d.is_verified DESC, d.created_at DESC LIMIT 1`, domain))
}

func (r *DomainRepo) ListDomainsByBucket(ctx context.Context, bucketID uuid.UUID) ([]model.BucketDomain, error) {
	rows, err := r.pool.Query(ctx, domainSelectSQL+` WHERE d.bucket_id = $1 ORDER BY d.created_at DESC`, bucketID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]model.BucketDomain, 0)
	for rows.Next() {
		d, err := scanDomain(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *d)
	}
	return out, rows.Err()
}

func (r *DomainRepo) ListAllVerifiedDomains(ctx context.Context) ([]model.BucketDomain, error) {
	rows, err := r.pool.Query(ctx, domainSelectSQL+` WHERE d.is_verified = true ORDER BY d.domain ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]model.BucketDomain, 0)
	for rows.Next() {
		d, err := scanDomain(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *d)
	}
	return out, rows.Err()
}

func (r *DomainRepo) UpdateDomain(ctx context.Context, d *model.BucketDomain) (*model.BucketDomain, error) {
	tag, err := r.pool.Exec(ctx, `
		UPDATE bucket_domains
		SET prefix = $2,
			mode = $3,
			cache_control = $4,
			force_https = $5,
			updated_at = NOW()
		WHERE id = $1
	`, d.ID, d.Prefix, d.Mode, d.CacheControl, d.ForceHTTPS)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrNotFound
	}
	return r.GetDomainByID(ctx, d.ID)
}

func (r *DomainRepo) SetDomainVerification(ctx context.Context, id uuid.UUID, verified bool, lastErr string, checkedAt time.Time) (*model.BucketDomain, error) {
	if verified {
		tx, err := r.pool.Begin(ctx)
		if err != nil {
			return nil, err
		}
		defer func() { _ = tx.Rollback(ctx) }()

		var domain string
		err = tx.QueryRow(ctx, `
			UPDATE bucket_domains
			SET is_verified = true,
				verified_at = $2,
				last_check_at = $2,
				last_error = $3,
				updated_at = NOW()
			WHERE id = $1
			RETURNING domain
		`, id, checkedAt, lastErr).Scan(&domain)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		if isUniqueViolation(err) {
			return nil, ErrAlreadyExists
		}
		if err != nil {
			return nil, err
		}
		// Evict any unverified squatter claims for the same domain now that ownership is verified.
		if _, err := tx.Exec(ctx, `
			DELETE FROM bucket_domains
			WHERE domain = $1 AND id <> $2 AND is_verified = false
		`, domain, id); err != nil {
			return nil, err
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, err
		}
		return r.GetDomainByID(ctx, id)
	}
	tag, err := r.pool.Exec(ctx, `
		UPDATE bucket_domains
		SET is_verified = false,
			last_check_at = $2,
			last_error = $3,
			updated_at = NOW()
		WHERE id = $1
	`, id, checkedAt, lastErr)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrNotFound
	}
	return r.GetDomainByID(ctx, id)
}

func (r *DomainRepo) DeleteDomain(ctx context.Context, id uuid.UUID) error {
	tag, err := r.pool.Exec(ctx, `DELETE FROM bucket_domains WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}
