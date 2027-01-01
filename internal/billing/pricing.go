package billing

import (
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/davidkukert/kloud/internal/model"
)

const GiB = float64(1024 * 1024 * 1024)

// EffectivePolicy returns the account override policy when set, otherwise the plan policy.
func EffectivePolicy(plan *model.BillingPlan, acct *model.BillingAccount) string {
	if acct != nil && acct.CustomOveragePolicy != "" {
		return acct.CustomOveragePolicy
	}
	if plan != nil && plan.OveragePolicy != "" {
		return plan.OveragePolicy
	}
	return model.OverageCharge
}

// MonthBounds returns the inclusive YYYY-MM-DD start and end dates for a given month time.
func MonthBounds(t time.Time) (start, end string) {
	u := t.UTC()
	first := time.Date(u.Year(), u.Month(), 1, 0, 0, 0, 0, time.UTC)
	last := first.AddDate(0, 1, -1)
	return first.Format("2006-01-02"), last.Format("2006-01-02")
}

// PeriodHours returns the total number of hours in the inclusive [periodStart, periodEnd] date range.
func PeriodHours(periodStart, periodEnd string) float64 {
	s, err1 := time.Parse("2006-01-02", periodStart)
	e, err2 := time.Parse("2006-01-02", periodEnd)
	if err1 != nil || err2 != nil || e.Before(s) {
		return 720
	}
	days := int(e.Sub(s).Hours()/24) + 1
	if days < 1 {
		days = 1
	}
	return float64(days * 24)
}

func periodIncludesToday(periodStart, periodEnd string, now time.Time) bool {
	if periodStart == "" || periodEnd == "" {
		return true
	}
	today := now.UTC().Format("2006-01-02")
	return today >= periodStart && today <= periodEnd
}

// CalculateCharges computes the hybrid monthly fee, overage items, allowance utilization percentages, and credit application.
func CalculateCharges(plan *model.BillingPlan, acct *model.BillingAccount, usage *model.UsageSummary) *model.BillingEstimate {
	policy := EffectivePolicy(plan, acct)
	currency := plan.Currency
	if currency == "" {
		currency = "BRL"
	}

	hours := PeriodHours(usage.PeriodStart, usage.PeriodEnd)
	includesToday := periodIncludesToday(usage.PeriodStart, usage.PeriodEnd, time.Now().UTC())
	storageGBMonths := usage.StorageGBMonths
	if storageGBMonths == 0 {
		if usage.StorageByteHours > 0 {
			storageGBMonths = float64(usage.StorageByteHours) / (GiB * hours)
		} else if includesToday && usage.CurrentStorageBytes > 0 {
			storageGBMonths = float64(usage.CurrentStorageBytes) / GiB
		}
	}

	est := &model.BillingEstimate{
		PeriodStart:     usage.PeriodStart,
		PeriodEnd:       usage.PeriodEnd,
		Currency:        currency,
		BaseCents:       plan.MonthlyPriceCents,
		EffectivePolicy: policy,
		StorageGBMonths: storageGBMonths,
		Items:           make([]model.InvoiceLineItem, 0, 6),
	}

	// Utilization percentages based on live storage for enforcement/UI visibility
	// (only when period includes today), or GB-months when higher.
	includedStorageGB := float64(plan.IncludedStorageBytes) / GiB
	effectiveStorageForPct := storageGBMonths
	if includesToday {
		currentStorageGB := float64(usage.CurrentStorageBytes) / GiB
		effectiveStorageForPct = math.Max(storageGBMonths, currentStorageGB)
	}
	if plan.IncludedStorageBytes > 0 {
		est.StoragePct = (effectiveStorageForPct / includedStorageGB) * 100
	}
	if plan.IncludedEgressBytes > 0 {
		est.EgressPct = (float64(usage.EgressBytes) / float64(plan.IncludedEgressBytes)) * 100
	}
	if plan.IncludedIngressBytes > 0 {
		est.IngressPct = (float64(usage.IngressBytes) / float64(plan.IncludedIngressBytes)) * 100
	}
	if plan.IncludedClassAOps > 0 {
		est.ClassAPct = (float64(usage.ClassAOps) / float64(plan.IncludedClassAOps)) * 100
	}
	if plan.IncludedClassBOps > 0 {
		est.ClassBPct = (float64(usage.ClassBOps) / float64(plan.IncludedClassBOps)) * 100
	}

	est.Items = append(est.Items, model.InvoiceLineItem{
		Code:           "base_plan",
		Description:    fmt.Sprintf("Assinatura mensal — Plano %s", plan.Name),
		Quantity:       1,
		Unit:           "mês",
		UnitPriceCents: plan.MonthlyPriceCents,
		AmountCents:    plan.MonthlyPriceCents,
	})

	if policy == model.OverageCharge {
		if plan.OverageStorageCentsPerGB > 0 {
			extraGB := storageGBMonths - includedStorageGB
			if extraGB > 0 {
				amount := int64(math.Round(extraGB * float64(plan.OverageStorageCentsPerGB)))
				if amount > 0 {
					est.StorageOverageCents = amount
					est.Items = append(est.Items, model.InvoiceLineItem{
						Code:           "overage_storage",
						Description:    "Excedente de armazenamento",
						Quantity:       extraGB,
						Unit:           "GiB-mês",
						UnitPriceCents: plan.OverageStorageCentsPerGB,
						AmountCents:    amount,
					})
				}
			}
		}

		if plan.OverageEgressCentsPerGB > 0 {
			extraBytes := usage.EgressBytes - plan.IncludedEgressBytes
			if extraBytes > 0 {
				extraGB := float64(extraBytes) / GiB
				amount := int64(math.Round(extraGB * float64(plan.OverageEgressCentsPerGB)))
				if amount > 0 {
					est.EgressOverageCents = amount
					est.Items = append(est.Items, model.InvoiceLineItem{
						Code:           "overage_egress",
						Description:    "Excedente de saída (egress)",
						Quantity:       extraGB,
						Unit:           "GiB",
						UnitPriceCents: plan.OverageEgressCentsPerGB,
						AmountCents:    amount,
					})
				}
			}
		}

		if plan.OverageIngressCentsPerGB > 0 {
			extraBytes := usage.IngressBytes - plan.IncludedIngressBytes
			if extraBytes > 0 {
				extraGB := float64(extraBytes) / GiB
				amount := int64(math.Round(extraGB * float64(plan.OverageIngressCentsPerGB)))
				if amount > 0 {
					est.IngressOverageCents = amount
					est.Items = append(est.Items, model.InvoiceLineItem{
						Code:           "overage_ingress",
						Description:    "Excedente de entrada (ingress)",
						Quantity:       extraGB,
						Unit:           "GiB",
						UnitPriceCents: plan.OverageIngressCentsPerGB,
						AmountCents:    amount,
					})
				}
			}
		}

		if plan.OverageClassACentsPer10k > 0 {
			extraOps := usage.ClassAOps - plan.IncludedClassAOps
			if extraOps > 0 {
				blocks := float64(extraOps) / 10000.0
				amount := int64(math.Round(blocks * float64(plan.OverageClassACentsPer10k)))
				if amount > 0 {
					est.RequestsOverageCents += amount
					est.Items = append(est.Items, model.InvoiceLineItem{
						Code:           "overage_class_a",
						Description:    "Excedente de requisições Classe A",
						Quantity:       blocks,
						Unit:           "× 10 mil req",
						UnitPriceCents: plan.OverageClassACentsPer10k,
						AmountCents:    amount,
					})
				}
			}
		}

		if plan.OverageClassBCentsPer10k > 0 {
			extraOps := usage.ClassBOps - plan.IncludedClassBOps
			if extraOps > 0 {
				blocks := float64(extraOps) / 10000.0
				amount := int64(math.Round(blocks * float64(plan.OverageClassBCentsPer10k)))
				if amount > 0 {
					est.RequestsOverageCents += amount
					est.Items = append(est.Items, model.InvoiceLineItem{
						Code:           "overage_class_b",
						Description:    "Excedente de requisições Classe B",
						Quantity:       blocks,
						Unit:           "× 10 mil req",
						UnitPriceCents: plan.OverageClassBCentsPer10k,
						AmountCents:    amount,
					})
				}
			}
		}
	}

	est.SubtotalCents = est.BaseCents + est.StorageOverageCents + est.EgressOverageCents + est.IngressOverageCents + est.RequestsOverageCents

	if acct != nil && acct.CreditBalanceCents > 0 && est.SubtotalCents > 0 {
		applied := acct.CreditBalanceCents
		if applied > est.SubtotalCents {
			applied = est.SubtotalCents
		}
		est.CreditsAppliedCents = applied
		est.Items = append(est.Items, model.InvoiceLineItem{
			Code:           "credits_applied",
			Description:    "Créditos em conta aplicados",
			Quantity:       1,
			Unit:           "crédito",
			UnitPriceCents: -applied,
			AmountCents:    -applied,
		})
	}

	est.TotalCents = est.SubtotalCents - est.CreditsAppliedCents
	if est.TotalCents < 0 {
		est.TotalCents = 0
	}
	return est
}

// FormatBRL formats integer cents into Brazilian Real notation (e.g., "R$ 1.234,56").
func FormatBRL(cents int64) string {
	neg := cents < 0
	if neg {
		cents = -cents
	}
	reais := cents / 100
	rem := cents % 100

	digits := fmt.Sprintf("%d", reais)
	var b strings.Builder
	for i, ch := range digits {
		if i > 0 && (len(digits)-i)%3 == 0 {
			b.WriteByte('.')
		}
		b.WriteRune(ch)
	}
	out := fmt.Sprintf("R$ %s,%02d", b.String(), rem)
	if neg {
		return "-" + out
	}
	return out
}
