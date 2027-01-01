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

// WebhookDeliveryRepo persists and queries bucket and billing webhook delivery attempts.
type WebhookDeliveryRepo struct {
	pool *pgxpool.Pool
}

func NewWebhookDeliveryRepo(pool *pgxpool.Pool) *WebhookDeliveryRepo {
	return &WebhookDeliveryRepo{pool: pool}
}

func (r *WebhookDeliveryRepo) InsertDelivery(ctx context.Context, d *model.WebhookDelivery) error {
	if d.ID == uuid.Nil {
		d.ID = uuid.New()
	}
	payload := d.PayloadJSON
	if len(payload) == 0 || !json.Valid(payload) {
		payload = json.RawMessage(`{}`)
	}
	return r.pool.QueryRow(ctx, `
		INSERT INTO webhook_deliveries (
			id, kind, bucket_id, bucket_name, webhook_id, event_name, target_url,
			payload_json, status, http_status, attempts, duration_ms,
			response_body, error_message, retried_from_id
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
		RETURNING created_at
	`,
		d.ID, d.Kind, d.BucketID, d.BucketName, d.WebhookID, d.EventName, d.TargetURL,
		[]byte(payload), d.Status, d.HTTPStatus, d.Attempts, d.DurationMS,
		d.ResponseBody, d.ErrorMessage, d.RetriedFromID,
	).Scan(&d.CreatedAt)
}

func (r *WebhookDeliveryRepo) GetDeliveryByID(ctx context.Context, id uuid.UUID) (*model.WebhookDelivery, error) {
	var d model.WebhookDelivery
	var rawPayload []byte
	err := r.pool.QueryRow(ctx, `
		SELECT id, kind, bucket_id, bucket_name, webhook_id, event_name, target_url,
		       payload_json, status, http_status, attempts, duration_ms,
		       response_body, error_message, retried_from_id, created_at
		FROM webhook_deliveries
		WHERE id = $1
	`, id).Scan(
		&d.ID, &d.Kind, &d.BucketID, &d.BucketName, &d.WebhookID, &d.EventName, &d.TargetURL,
		&rawPayload, &d.Status, &d.HTTPStatus, &d.Attempts, &d.DurationMS,
		&d.ResponseBody, &d.ErrorMessage, &d.RetriedFromID, &d.CreatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	d.PayloadJSON = json.RawMessage(rawPayload)
	return &d, nil
}

func (r *WebhookDeliveryRepo) ListDeliveries(ctx context.Context, f model.WebhookDeliveryFilter) ([]model.WebhookDelivery, error) {
	limit := f.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}

	var conds []string
	var args []any
	argIdx := 1

	if f.Kind != "" {
		conds = append(conds, fmt.Sprintf("kind = $%d", argIdx))
		args = append(args, f.Kind)
		argIdx++
	}
	if f.BucketID != nil {
		conds = append(conds, fmt.Sprintf("bucket_id = $%d", argIdx))
		args = append(args, *f.BucketID)
		argIdx++
	}
	if f.WebhookID != "" {
		conds = append(conds, fmt.Sprintf("webhook_id = $%d", argIdx))
		args = append(args, f.WebhookID)
		argIdx++
	}
	if f.Status != "" {
		conds = append(conds, fmt.Sprintf("status = $%d", argIdx))
		args = append(args, f.Status)
		argIdx++
	}
	if f.EventName != "" {
		conds = append(conds, fmt.Sprintf("event_name ILIKE $%d", argIdx))
		args = append(args, "%"+f.EventName+"%")
		argIdx++
	}

	query := `
		SELECT id, kind, bucket_id, bucket_name, webhook_id, event_name, target_url,
		       payload_json, status, http_status, attempts, duration_ms,
		       response_body, error_message, retried_from_id, created_at
		FROM webhook_deliveries
	`
	if len(conds) > 0 {
		query += " WHERE " + strings.Join(conds, " AND ")
	}
	query += fmt.Sprintf(" ORDER BY created_at DESC, id DESC LIMIT $%d OFFSET $%d", argIdx, argIdx+1)
	args = append(args, limit, offset)

	rows, err := r.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]model.WebhookDelivery, 0)
	for rows.Next() {
		var d model.WebhookDelivery
		var rawPayload []byte
		if err := rows.Scan(
			&d.ID, &d.Kind, &d.BucketID, &d.BucketName, &d.WebhookID, &d.EventName, &d.TargetURL,
			&rawPayload, &d.Status, &d.HTTPStatus, &d.Attempts, &d.DurationMS,
			&d.ResponseBody, &d.ErrorMessage, &d.RetriedFromID, &d.CreatedAt,
		); err != nil {
			return nil, err
		}
		d.PayloadJSON = json.RawMessage(rawPayload)
		out = append(out, d)
	}
	return out, rows.Err()
}

func (r *WebhookDeliveryRepo) DeleteOldDeliveries(ctx context.Context, cutoff time.Time) (int64, error) {
	tag, err := r.pool.Exec(ctx, `DELETE FROM webhook_deliveries WHERE created_at < $1`, cutoff)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
