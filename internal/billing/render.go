package billing

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"strconv"
	"strings"

	"github.com/davidkukert/kloud/internal/model"
)

type invoiceSnapshot struct {
	Usage    *model.UsageSummary    `json:"usage"`
	Estimate *model.BillingEstimate `json:"estimate"`
}

func invoiceStatusLabel(status string) string {
	switch status {
	case model.InvoiceStatusPaid:
		return "Paga"
	case model.InvoiceStatusOpen:
		return "Em aberto"
	case model.InvoiceStatusOverdue:
		return "Vencida"
	case model.InvoiceStatusVoid:
		return "Cancelada"
	default:
		return status
	}
}

func formatBytesHuman(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit && exp < 4; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.2f %ciB", float64(b)/float64(div), "KMGT"[exp])
}

// RenderInvoiceHTML renders a self-contained printable invoice styled in Obsidian Carbon (#111111) + Mineral Teal on screen and crisp black-on-white when printed.
func RenderInvoiceHTML(inv *model.BillingInvoice) string {
	var snap invoiceSnapshot
	if len(inv.UsageSummaryJSON) > 0 {
		_ = json.Unmarshal(inv.UsageSummaryJSON, &snap)
	}

	items := make([]model.InvoiceLineItem, 0)
	if snap.Estimate != nil && len(snap.Estimate.Items) > 0 {
		items = snap.Estimate.Items
	} else {
		items = append(items, model.InvoiceLineItem{
			Code:           "base_plan",
			Description:    fmt.Sprintf("Assinatura mensal — Plano %s", inv.PlanName),
			Quantity:       1,
			Unit:           "mês",
			UnitPriceCents: inv.BaseCents,
			AmountCents:    inv.BaseCents,
		})
		if inv.StorageOverageCents > 0 {
			items = append(items, model.InvoiceLineItem{Code: "overage_storage", Description: "Excedente de armazenamento", Quantity: 1, Unit: "lote", UnitPriceCents: inv.StorageOverageCents, AmountCents: inv.StorageOverageCents})
		}
		if inv.EgressOverageCents > 0 {
			items = append(items, model.InvoiceLineItem{Code: "overage_egress", Description: "Excedente de saída (egress)", Quantity: 1, Unit: "lote", UnitPriceCents: inv.EgressOverageCents, AmountCents: inv.EgressOverageCents})
		}
		if inv.IngressOverageCents > 0 {
			items = append(items, model.InvoiceLineItem{Code: "overage_ingress", Description: "Excedente de entrada (ingress)", Quantity: 1, Unit: "lote", UnitPriceCents: inv.IngressOverageCents, AmountCents: inv.IngressOverageCents})
		}
		if inv.RequestsOverageCents > 0 {
			items = append(items, model.InvoiceLineItem{Code: "overage_requests", Description: "Excedente de requisições", Quantity: 1, Unit: "lote", UnitPriceCents: inv.RequestsOverageCents, AmountCents: inv.RequestsOverageCents})
		}
		if inv.CreditsAppliedCents > 0 {
			items = append(items, model.InvoiceLineItem{Code: "credits_applied", Description: "Créditos em conta aplicados", Quantity: 1, Unit: "crédito", UnitPriceCents: -inv.CreditsAppliedCents, AmountCents: -inv.CreditsAppliedCents})
		}
	}

	var rows strings.Builder
	for _, it := range items {
		qtyStr := fmt.Sprintf("%.2f", it.Quantity)
		if it.Quantity == float64(int64(it.Quantity)) {
			qtyStr = fmt.Sprintf("%.0f", it.Quantity)
		}
		rows.WriteString(fmt.Sprintf(
			`<tr><td>%s</td><td class="num">%s %s</td><td class="num">%s</td><td class="num">%s</td></tr>`,
			html.EscapeString(it.Description),
			html.EscapeString(qtyStr),
			html.EscapeString(it.Unit),
			html.EscapeString(FormatBRL(it.UnitPriceCents)),
			html.EscapeString(FormatBRL(it.AmountCents)),
		))
	}

	customer := inv.CompanyName
	if customer == "" {
		customer = inv.Username
	}
	contact := inv.BillingEmail
	if contact == "" {
		contact = inv.Email
	}

	usageBlock := ""
	if snap.Usage != nil {
		usageBlock = fmt.Sprintf(`
		<section class="card">
			<h2>Resumo de Consumo</h2>
			<div class="metrics">
				<div><span>Armazenamento (média)</span><strong>%.3f GiB-mês</strong></div>
				<div><span>Pico de armazenamento</span><strong>%s</strong></div>
				<div><span>Saída (egress)</span><strong>%s</strong></div>
				<div><span>Entrada (ingress)</span><strong>%s</strong></div>
				<div><span>Requisições Classe A</span><strong>%d</strong></div>
				<div><span>Requisições Classe B</span><strong>%d</strong></div>
			</div>
		</section>`,
			snap.Usage.StorageGBMonths,
			html.EscapeString(formatBytesHuman(snap.Usage.PeakStorageBytes)),
			html.EscapeString(formatBytesHuman(snap.Usage.EgressBytes)),
			html.EscapeString(formatBytesHuman(snap.Usage.IngressBytes)),
			snap.Usage.ClassAOps,
			snap.Usage.ClassBOps,
		)
	}

	paymentBlock := ""
	if inv.PaidAt != nil {
		paymentBlock = fmt.Sprintf(`<p class="meta-line"><strong>Pago em:</strong> %s · <strong>Método:</strong> %s`,
			inv.PaidAt.UTC().Format("02/01/2006 15:04 UTC"),
			html.EscapeString(inv.PaymentMethod),
		)
		if inv.PaymentRef != "" {
			paymentBlock += ` · <strong>Ref.:</strong> ` + html.EscapeString(inv.PaymentRef)
		}
		paymentBlock += `</p>`
	}
	if inv.Notes != "" {
		paymentBlock += `<p class="meta-line"><strong>Observações:</strong> ` + html.EscapeString(inv.Notes) + `</p>`
	}

	taxLine := ""
	if inv.TaxID != "" {
		taxLine = `<div>` + html.EscapeString(inv.TaxID) + `</div>`
	}

	return fmt.Sprintf(`<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<title>Fatura %s — Kloud</title>
<style>
  :root {
    --bg: #111111;
    --surface: #1a1a1a;
    --border: #2e2e2e;
    --text: #f3f4f6;
    --muted: #9ca3af;
    --accent: #14b8a6;
    --accent-soft: #2dd4bf;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 32px 16px;
    background: var(--bg);
    color: var(--text);
    font-family: Inter, system-ui, -apple-system, sans-serif;
    line-height: 1.5;
  }
  .sheet {
    max-width: 820px;
    margin: 0 auto;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 32px;
  }
  header {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 16px;
    border-bottom: 1px solid var(--border);
    padding-bottom: 20px;
    margin-bottom: 24px;
  }
  .brand { font-size: 22px; font-weight: 700; letter-spacing: -0.02em; color: var(--accent-soft); }
  .inv-num { font-size: 14px; color: var(--muted); margin-top: 4px; }
  .badge {
    display: inline-block;
    padding: 5px 12px;
    border-radius: 999px;
    font-size: 12px;
    font-weight: 600;
    background: rgba(20, 184, 166, 0.16);
    color: var(--accent-soft);
    border: 1px solid rgba(20, 184, 166, 0.35);
  }
  .badge.overdue { background: rgba(248, 113, 113, 0.16); color: #fca5a5; border-color: rgba(248, 113, 113, 0.35); }
  .badge.void { background: rgba(156, 163, 175, 0.16); color: #d1d5db; border-color: rgba(156, 163, 175, 0.35); }
  .cols {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 20px;
    margin-bottom: 24px;
    font-size: 14px;
  }
  .label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); margin-bottom: 6px; }
  h2 { font-size: 14px; margin: 0 0 12px; color: var(--accent-soft); }
  table { width: 100%%; border-collapse: collapse; margin-bottom: 20px; font-size: 14px; }
  th, td { padding: 10px 8px; border-bottom: 1px solid var(--border); text-align: left; }
  th { font-size: 12px; color: var(--muted); font-weight: 600; }
  .num { text-align: right; font-variant-numeric: tabular-nums; }
  .totals { max-width: 320px; margin-left: auto; font-size: 14px; }
  .totals .row { display: flex; justify-content: space-between; padding: 6px 0; }
  .totals .grand {
    border-top: 1px solid var(--border);
    margin-top: 6px;
    padding-top: 10px;
    font-size: 18px;
    font-weight: 700;
    color: var(--accent-soft);
  }
  .card {
    margin-top: 24px;
    padding: 16px;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 10px;
  }
  .metrics {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
    gap: 12px;
    font-size: 13px;
  }
  .metrics span { display: block; color: var(--muted); font-size: 11px; }
  .meta-line { font-size: 13px; color: var(--muted); margin: 12px 0 0; }
  .actions { margin-top: 24px; display: flex; justify-content: flex-end; gap: 10px; }
  button {
    background: var(--accent);
    color: #071312;
    border: 0;
    border-radius: 8px;
    padding: 9px 16px;
    font-weight: 600;
    cursor: pointer;
  }
  @media print {
    body { background: #ffffff; color: #111111; padding: 0; }
    .sheet { background: #ffffff; border: 0; padding: 0; border-radius: 0; }
    .brand, h2, .totals .grand { color: #111111; }
    .card { background: #f8f8f8; border-color: #d4d4d4; }
    th, td, header, .totals .grand { border-color: #d4d4d4; }
    .badge { color: #111111; background: #eeeeee; border-color: #cccccc; }
    .actions { display: none; }
  }
</style>
</head>
<body>
  <div class="sheet">
    <header>
      <div>
        <div class="brand">Kloud Cloud Storage</div>
        <div class="inv-num">Fatura %s · Período %s a %s</div>
      </div>
      <div>
        <span class="badge %s">%s</span>
      </div>
    </header>
    <div class="cols">
      <div>
        <div class="label">Cobrado para</div>
        <div><strong>%s</strong></div>
        <div>%s</div>
        %s
      </div>
      <div>
        <div class="label">Detalhes da fatura</div>
        <div>Plano: <strong>%s</strong></div>
        <div>Vencimento: %s</div>
        <div>Emitida em: %s</div>
      </div>
    </div>
    <table>
      <thead>
        <tr><th>Descrição</th><th class="num">Quantidade</th><th class="num">Unitário</th><th class="num">Total</th></tr>
      </thead>
      <tbody>%s</tbody>
    </table>
    <div class="totals">
      <div class="row"><span>Subtotal</span><span>%s</span></div>
      <div class="row"><span>Créditos aplicados</span><span>-%s</span></div>
      <div class="row grand"><span>Total (%s)</span><span>%s</span></div>
    </div>
    %s
    %s
    <div class="actions">
      <button type="button" onclick="window.print()">Imprimir / Salvar PDF</button>
    </div>
  </div>
</body>
</html>`,
		html.EscapeString(inv.InvoiceNumber),
		html.EscapeString(inv.InvoiceNumber),
		html.EscapeString(inv.PeriodStart),
		html.EscapeString(inv.PeriodEnd),
		html.EscapeString(inv.Status),
		html.EscapeString(invoiceStatusLabel(inv.Status)),
		html.EscapeString(customer),
		html.EscapeString(contact),
		taxLine,
		html.EscapeString(inv.PlanName),
		inv.DueAt.UTC().Format("02/01/2006"),
		inv.CreatedAt.UTC().Format("02/01/2006"),
		rows.String(),
		html.EscapeString(FormatBRL(inv.SubtotalCents)),
		html.EscapeString(FormatBRL(inv.CreditsAppliedCents)),
		html.EscapeString(inv.Currency),
		html.EscapeString(FormatBRL(inv.TotalCents)),
		usageBlock,
		paymentBlock,
	)
}

func sanitizeCSVCell(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	default:
		return s
	}
}

// WriteUsageCSV writes daily usage rows as CSV.
func WriteUsageCSV(w io.Writer, usage *model.UsageSummary) error {
	cw := csv.NewWriter(w)
	if err := cw.Write([]string{
		"dia", "storage_byte_hours", "storage_samples", "peak_storage_bytes",
		"egress_bytes", "ingress_bytes", "class_a_ops", "class_b_ops",
	}); err != nil {
		return err
	}
	for _, d := range usage.Daily {
		if err := cw.Write([]string{
			sanitizeCSVCell(d.Day),
			strconv.FormatInt(d.StorageByteHours, 10),
			strconv.Itoa(d.StorageSamples),
			strconv.FormatInt(d.PeakStorageBytes, 10),
			strconv.FormatInt(d.EgressBytes, 10),
			strconv.FormatInt(d.IngressBytes, 10),
			strconv.FormatInt(d.ClassAOps, 10),
			strconv.FormatInt(d.ClassBOps, 10),
		}); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// WriteInvoicesCSV writes invoices as CSV.
func WriteInvoicesCSV(w io.Writer, invoices []model.BillingInvoice) error {
	cw := csv.NewWriter(w)
	if err := cw.Write([]string{
		"numero", "usuario", "plano", "inicio", "fim", "status", "moeda",
		"base_centavos", "excedente_storage_centavos", "excedente_egress_centavos",
		"excedente_ingress_centavos", "excedente_requests_centavos",
		"creditos_centavos", "total_centavos", "vencimento", "pago_em", "metodo",
	}); err != nil {
		return err
	}
	for _, inv := range invoices {
		paidAt := ""
		if inv.PaidAt != nil {
			paidAt = inv.PaidAt.UTC().Format("2006-01-02T15:04:05Z")
		}
		if err := cw.Write([]string{
			sanitizeCSVCell(inv.InvoiceNumber),
			sanitizeCSVCell(inv.Username),
			sanitizeCSVCell(inv.PlanName),
			sanitizeCSVCell(inv.PeriodStart),
			sanitizeCSVCell(inv.PeriodEnd),
			sanitizeCSVCell(inv.Status),
			sanitizeCSVCell(inv.Currency),
			strconv.FormatInt(inv.BaseCents, 10),
			strconv.FormatInt(inv.StorageOverageCents, 10),
			strconv.FormatInt(inv.EgressOverageCents, 10),
			strconv.FormatInt(inv.IngressOverageCents, 10),
			strconv.FormatInt(inv.RequestsOverageCents, 10),
			strconv.FormatInt(inv.CreditsAppliedCents, 10),
			strconv.FormatInt(inv.TotalCents, 10),
			inv.DueAt.UTC().Format("2006-01-02"),
			paidAt,
			sanitizeCSVCell(inv.PaymentMethod),
		}); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}
