package repo

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/davidkukert/kloud/internal/model"
	"github.com/jackc/pgx/v5/pgxpool"
)

// AuditRepo persists and queries security and operational audit logs.
type AuditRepo struct {
	pool *pgxpool.Pool
}

func NewAuditRepo(pool *pgxpool.Pool) *AuditRepo {
	return &AuditRepo{pool: pool}
}

func (r *AuditRepo) InsertAuditLog(ctx context.Context, entry *model.AuditLog) error {
	details := entry.Details
	if details == nil {
		details = map[string]any{}
	}
	detailsJSON, err := json.Marshal(details)
	if err != nil {
		detailsJSON = []byte("{}")
	}
	actor := entry.ActorUsername
	if actor == "" {
		actor = "anonymous"
	}
	_, err = r.pool.Exec(ctx, `
		INSERT INTO audit_logs (
			actor_user_id, actor_username, source, action,
			bucket_name, object_key, status_code, remote_ip, request_id, details
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
	`, entry.ActorUserID, actor, entry.Source, entry.Action,
		entry.BucketName, entry.ObjectKey, entry.StatusCode, entry.RemoteIP, entry.RequestID, detailsJSON)
	return err
}

func (r *AuditRepo) ListAuditLogs(ctx context.Context, f model.AuditFilter) ([]model.AuditLog, error) {
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}

	var conds []string
	var args []any
	argIdx := 1

	if f.Source != "" {
		conds = append(conds, fmt.Sprintf("source = $%d", argIdx))
		args = append(args, f.Source)
		argIdx++
	}
	if f.BucketName != "" {
		conds = append(conds, fmt.Sprintf("bucket_name = $%d", argIdx))
		args = append(args, f.BucketName)
		argIdx++
	}
	if f.Action != "" {
		conds = append(conds, fmt.Sprintf("action ILIKE $%d", argIdx))
		args = append(args, "%"+f.Action+"%")
		argIdx++
	}
	if f.OwnerUserID != nil {
		conds = append(conds, fmt.Sprintf("(actor_user_id = $%d OR bucket_name = ANY($%d))", argIdx, argIdx+1))
		args = append(args, *f.OwnerUserID, f.BucketNames)
		argIdx += 2
	}

	query := `
		SELECT id, actor_user_id, actor_username, source, action, bucket_name, object_key,
		       status_code, remote_ip, request_id, details, created_at
		FROM audit_logs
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

	logs := make([]model.AuditLog, 0)
	for rows.Next() {
		var l model.AuditLog
		var rawDetails []byte
		if err := rows.Scan(
			&l.ID, &l.ActorUserID, &l.ActorUsername, &l.Source, &l.Action,
			&l.BucketName, &l.ObjectKey, &l.StatusCode, &l.RemoteIP, &l.RequestID,
			&rawDetails, &l.CreatedAt,
		); err != nil {
			return nil, err
		}
		if len(rawDetails) > 0 {
			_ = json.Unmarshal(rawDetails, &l.Details)
		}
		logs = append(logs, l)
	}
	return logs, rows.Err()
}

func (r *AuditRepo) DeleteOldAuditLogs(ctx context.Context, cutoff time.Time) (int64, error) {
	tag, err := r.pool.Exec(ctx, `DELETE FROM audit_logs WHERE created_at < $1`, cutoff)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
