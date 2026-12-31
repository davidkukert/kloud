package repo

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/davidkukert/kloud/internal/model"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PaymentRepo manages Pix/Card payment gateway transactions linked to billing invoices.
type PaymentRepo struct {
	pool *pgxpool.Pool
}

func NewPaymentRepo(pool *pgxpool.Pool) *PaymentRepo {
	return &PaymentRepo{pool: pool}
}

const paymentTxColumns = `
	id, invoice_id, org_id, provider, provider_charge_id, method,
	amount_cents, currency, status, pix_qr_code, pix_copy_paste,
	checkout_url, expires_at, paid_at, last_webhook_event_id,
	raw_response, created_at, updated_at
`

func scanPaymentTx(row rowScanner) (*model.PaymentTransaction, error) {
	var tx model.PaymentTransaction
	var raw []byte
	err := row.Scan(
		&tx.ID, &tx.InvoiceID, &tx.OrgID, &tx.Provider, &tx.ProviderChargeID, &tx.Method,
		&tx.AmountCents, &tx.Currency, &tx.Status, &tx.PixQRCode, &tx.PixCopyPaste,
		&tx.CheckoutURL, &tx.ExpiresAt, &tx.PaidAt, &tx.LastWebhookEventID,
		&raw, &tx.CreatedAt, &tx.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if len(raw) > 0 {
		tx.RawResponse = json.RawMessage(raw)
	}
	return &tx, nil
}

func (r *PaymentRepo) CreateTransaction(ctx context.Context, tx *model.PaymentTransaction) error {
	if tx.ID == uuid.Nil {
		tx.ID = uuid.New()
	}
	if tx.Currency == "" {
		tx.Currency = "BRL"
	}
	if tx.Status == "" {
		tx.Status = "pending"
	}
	if len(tx.RawResponse) == 0 {
		tx.RawResponse = json.RawMessage(`{}`)
	}
	err := r.pool.QueryRow(ctx, `
		INSERT INTO payment_transactions (
			id, invoice_id, org_id, provider, provider_charge_id, method,
			amount_cents, currency, status, pix_qr_code, pix_copy_paste,
			checkout_url, expires_at, paid_at, last_webhook_event_id, raw_response
		) VALUES (
			$1, $2, $3, $4, $5, $6,
			$7, $8, $9, $10, $11,
			$12, $13, $14, $15, $16
		)
		RETURNING created_at, updated_at
	`,
		tx.ID, tx.InvoiceID, tx.OrgID, tx.Provider, tx.ProviderChargeID, tx.Method,
		tx.AmountCents, tx.Currency, tx.Status, tx.PixQRCode, tx.PixCopyPaste,
		tx.CheckoutURL, tx.ExpiresAt, tx.PaidAt, tx.LastWebhookEventID, []byte(tx.RawResponse),
	).Scan(&tx.CreatedAt, &tx.UpdatedAt)
	if isUniqueViolation(err) {
		return ErrAlreadyExists
	}
	return err
}

func (r *PaymentRepo) GetTransactionByID(ctx context.Context, id uuid.UUID) (*model.PaymentTransaction, error) {
	return scanPaymentTx(r.pool.QueryRow(ctx, `SELECT `+paymentTxColumns+` FROM payment_transactions WHERE id = $1`, id))
}

func (r *PaymentRepo) GetTransactionByProviderCharge(ctx context.Context, provider, chargeID string) (*model.PaymentTransaction, error) {
	return scanPaymentTx(r.pool.QueryRow(ctx, `
		SELECT `+paymentTxColumns+` FROM payment_transactions
		WHERE provider = $1 AND provider_charge_id = $2
	`, provider, chargeID))
}

func (r *PaymentRepo) FindActivePendingTransaction(ctx context.Context, invoiceID uuid.UUID, provider, method string) (*model.PaymentTransaction, error) {
	return scanPaymentTx(r.pool.QueryRow(ctx, `
		SELECT `+paymentTxColumns+` FROM payment_transactions
		WHERE invoice_id = $1 AND provider = $2 AND method = $3
		  AND status = 'pending' AND (expires_at IS NULL OR expires_at > NOW())
		ORDER BY created_at DESC
		LIMIT 1
	`, invoiceID, provider, method))
}

func (r *PaymentRepo) ListTransactionsByInvoice(ctx context.Context, invoiceID uuid.UUID) ([]model.PaymentTransaction, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT `+paymentTxColumns+` FROM payment_transactions
		WHERE invoice_id = $1
		ORDER BY created_at DESC
	`, invoiceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]model.PaymentTransaction, 0)
	for rows.Next() {
		tx, err := scanPaymentTx(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *tx)
	}
	return out, rows.Err()
}

func (r *PaymentRepo) UpdateTransactionStatus(ctx context.Context, id uuid.UUID, status string, paidAt *time.Time, webhookEventID string, raw json.RawMessage) (*model.PaymentTransaction, error) {
	if len(raw) == 0 {
		raw = json.RawMessage(`{}`)
	}
	return scanPaymentTx(r.pool.QueryRow(ctx, `
		UPDATE payment_transactions
		SET status = $2,
		    paid_at = COALESCE($3, paid_at),
		    last_webhook_event_id = CASE WHEN $4 <> '' THEN $4 ELSE last_webhook_event_id END,
		    raw_response = CASE WHEN $5::text <> '{}' THEN $5::jsonb ELSE raw_response END,
		    updated_at = NOW()
		WHERE id = $1
		RETURNING `+paymentTxColumns,
		id, status, paidAt, webhookEventID, string(raw),
	))
}
