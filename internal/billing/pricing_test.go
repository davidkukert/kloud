package billing

import (
	"bytes"
	"encoding/csv"
	"testing"
	"time"

	"github.com/davidkukert/kloud/internal/model"
)

func TestCalculateCharges_HybridOverageAndCredits(t *testing.T) {
	plan := &model.BillingPlan{
		Name:                     "Pro",
		Currency:                 "BRL",
		MonthlyPriceCents:        4990,
		IncludedStorageBytes:     250 * 1024 * 1024 * 1024,
		IncludedEgressBytes:      1024 * 1024 * 1024 * 1024,
		IncludedIngressBytes:     0,
		IncludedClassAOps:        1_000_000,
		IncludedClassBOps:        10_000_000,
		OverageStorageCentsPerGB: 15,
		OverageEgressCentsPerGB:  45,
		OverageIngressCentsPerGB: 0,
		OverageClassACentsPer10k: 25,
		OverageClassBCentsPer10k: 5,
		OveragePolicy:            model.OverageCharge,
	}
	acct := &model.BillingAccount{
		CreditBalanceCents: 2000, // R$ 20,00
	}
	usage := &model.UsageSummary{
		PeriodStart:         "2026-12-01",
		PeriodEnd:           "2026-12-31",
		CurrentStorageBytes: 260 * 1024 * 1024 * 1024,
		StorageGBMonths:     260, // +10 GiB -> 150 cents
		EgressBytes:         1034 * 1024 * 1024 * 1024, // +10 GiB -> 450 cents
		ClassAOps:           1_020_000,                 // +20k -> 50 cents
		ClassBOps:           10_100_000,                // +100k -> 50 cents
	}

	est := CalculateCharges(plan, acct, usage)
	if est.BaseCents != 4990 {
		t.Fatalf("base = %d, want 4990", est.BaseCents)
	}
	if est.StorageOverageCents != 150 {
		t.Fatalf("storage overage = %d, want 150", est.StorageOverageCents)
	}
	if est.EgressOverageCents != 450 {
		t.Fatalf("egress overage = %d, want 450", est.EgressOverageCents)
	}
	if est.RequestsOverageCents != 100 {
		t.Fatalf("requests overage = %d, want 100", est.RequestsOverageCents)
	}
	if est.SubtotalCents != 5690 {
		t.Fatalf("subtotal = %d, want 5690", est.SubtotalCents)
	}
	if est.CreditsAppliedCents != 2000 {
		t.Fatalf("credits = %d, want 2000", est.CreditsAppliedCents)
	}
	if est.TotalCents != 3690 {
		t.Fatalf("total = %d, want 3690", est.TotalCents)
	}
	if est.StoragePct <= 100 || est.EgressPct <= 100 || est.ClassAPct <= 100 || est.ClassBPct <= 100 {
		t.Fatalf("expected all percentages > 100%%: %+v", est)
	}
	if len(est.Items) != 6 {
		t.Fatalf("items len = %d, want 6", len(est.Items))
	}
}

func TestCalculateCharges_WarnPolicySkipsOverages(t *testing.T) {
	plan := &model.BillingPlan{
		Name:                     "Custom",
		Currency:                 "BRL",
		MonthlyPriceCents:        1000,
		IncludedStorageBytes:     1024 * 1024 * 1024,
		OverageStorageCentsPerGB: 50,
		OveragePolicy:            model.OverageCharge,
	}
	acct := &model.BillingAccount{
		CustomOveragePolicy: model.OverageWarn,
		CreditBalanceCents:  5000,
	}
	usage := &model.UsageSummary{
		PeriodStart:         "2026-12-01",
		PeriodEnd:           "2026-12-31",
		CurrentStorageBytes: 5 * 1024 * 1024 * 1024,
		StorageGBMonths:     5,
	}

	est := CalculateCharges(plan, acct, usage)
	if est.EffectivePolicy != model.OverageWarn {
		t.Fatalf("effective policy = %q, want warn", est.EffectivePolicy)
	}
	if est.StorageOverageCents != 0 {
		t.Fatalf("expected 0 overage under warn policy, got %d", est.StorageOverageCents)
	}
	if est.CreditsAppliedCents != 1000 || est.TotalCents != 0 {
		t.Fatalf("expected credits capped at subtotal 1000 and total 0, got credits=%d total=%d", est.CreditsAppliedCents, est.TotalCents)
	}
}

func TestFormatBRL(t *testing.T) {
	cases := []struct {
		cents int64
		want  string
	}{
		{0, "R$ 0,00"},
		{5, "R$ 0,05"},
		{4990, "R$ 49,90"},
		{123456, "R$ 1.234,56"},
		{-2500, "-R$ 25,00"},
	}
	for _, tc := range cases {
		if got := FormatBRL(tc.cents); got != tc.want {
			t.Errorf("FormatBRL(%d) = %q, want %q", tc.cents, got, tc.want)
		}
	}
}

func TestMonthBoundsAndPeriodHours(t *testing.T) {
	s, e := MonthBounds(time.Date(2026, 2, 15, 10, 0, 0, 0, time.UTC))
	if s != "2026-02-01" || e != "2026-02-28" {
		t.Fatalf("MonthBounds = %s..%s", s, e)
	}
	if h := PeriodHours(s, e); h != 28*24 {
		t.Fatalf("PeriodHours = %v, want %v", h, 28*24)
	}
}

func TestCSVFormulaInjectionSanitization(t *testing.T) {
	var buf bytes.Buffer
	due := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	invoices := []model.BillingInvoice{
		{
			InvoiceNumber: "=1+1",
			Username:      "+cmd|' /C calc'!A0",
			PlanName:      "@SUM(1,2)",
			PeriodStart:   "2026-12-01",
			PeriodEnd:     "2026-12-31",
			Status:        "-open",
			Currency:      "BRL",
			DueAt:         due,
			PaymentMethod: "\tpix",
		},
	}
	if err := WriteInvoicesCSV(&buf, invoices); err != nil {
		t.Fatalf("WriteInvoicesCSV: %v", err)
	}
	rows, err := csv.NewReader(&buf).ReadAll()
	if err != nil || len(rows) != 2 {
		t.Fatalf("read CSV: rows=%d err=%v", len(rows), err)
	}
	r := rows[1]
	wantPrefix := []struct {
		idx  int
		want string
	}{
		{0, "'=1+1"},
		{1, "'+cmd|' /C calc'!A0"},
		{2, "'@SUM(1,2)"},
		{5, "'-open"},
		{16, "'\tpix"},
	}
	for _, tc := range wantPrefix {
		if r[tc.idx] != tc.want {
			t.Fatalf("column %d = %q, want %q", tc.idx, r[tc.idx], tc.want)
		}
	}

	var ubuf bytes.Buffer
	if err := WriteUsageCSV(&ubuf, &model.UsageSummary{
		Daily: []model.UsageDaily{{Day: "=2+2"}},
	}); err != nil {
		t.Fatalf("WriteUsageCSV: %v", err)
	}
	urows, err := csv.NewReader(&ubuf).ReadAll()
	if err != nil || len(urows) != 2 || urows[1][0] != "'=2+2" {
		t.Fatalf("unexpected usage CSV rows: %+v err=%v", urows, err)
	}
}
