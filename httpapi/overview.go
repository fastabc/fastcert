package httpapi

import (
	"net/http"
	"sort"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/internal/presentation"
	"github.com/fastabc/fastkit/httpx"
)

func (a *api) getCapabilities(w http.ResponseWriter, r *http.Request) {
	settings, err := a.cfg.Manager.GetSettings(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	providers := a.cfg.Manager.DNSProviderDescriptors()
	challenges := a.cfg.Manager.SupportedChallenges()
	hasDomainProof := a.cfg.Manager.HasDomainProof()
	hasPublish := len(a.targets) > 0
	hasStepUp := a.cfg.StepUpHook != nil
	hasDNS := len(providers) > 0

	resp := map[string]any{
		"supported_cas": []string{
			fastcert.CALetsEncrypt,
			fastcert.CALetsEncryptStaging,
			fastcert.CASelfSigned,
			fastcert.CACustom,
		},
		"supported_key_types": []string{
			fastcert.KeyTypeEC256,
			fastcert.KeyTypeEC384,
			fastcert.KeyTypeRSA2048,
		},
		"supported_challenges": challenges,
		"dns_providers":        providers,
		"features": map[string]bool{
			"operations":         true,
			"batch":              true,
			"archive":            true,
			"step_up_export_key": hasStepUp,
			"preflight":          true,
			"events":             true,
			"labels":             true,
			"manual_import":      false,
			"domain_proof":       hasDomainProof,
			"publish":            hasPublish,
			"dns_test":           hasDNS,
			"discover_zone":      hasDNS,
			"conditional_writes": true,
			"acme_accounts":      true,
			"self_signed":        true,
			"custom_ca":          true,
		},
		"supports_labels":              true,
		"supports_manual_import":       false,
		"supports_domain_proof":        hasDomainProof,
		"supports_publish":             hasPublish,
		"supports_dns_test":            hasDNS,
		"supports_conditional_writes":  true,
		"default_renew_before_seconds": settings.DefaultRenewBeforeSeconds,
	}
	_ = httpx.WriteJSON(w, http.StatusOK, resp)
}

type overviewExpiringItem struct {
	ID          string    `json:"id"`
	Name        string    `json:"name,omitempty"`
	Domains     []string  `json:"domains,omitempty"`
	IPs         []string  `json:"ips,omitempty"`
	ExpiresAt   time.Time `json:"expires_at"`
	Status      string    `json:"status,omitempty"`
	Observation string    `json:"observation"`
	AutoRenew   bool      `json:"auto_renew"`
}

func (a *api) getOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	certs, err := a.cfg.Manager.ListCertificateRecords(ctx)
	if err != nil {
		writeError(w, err)
		return
	}
	activities, err := a.cfg.Manager.LatestActivities(ctx, certs)
	if err != nil {
		writeError(w, err)
		return
	}
	now := time.Now().UTC()
	var (
		validCount, expiringSoon, expiring7d, expiring30d, expiredCount int
		issuingCount, failedCount, missingCount, disabledCount          int
		activeOps, attentionOps, pendingDNSCleanup, reconcileReq        int
	)
	certNames := make(map[string]string, len(certs))
	nextExpiring := make([]overviewExpiringItem, 0, len(certs))

	for i, rec := range certs {
		if rec.Name != "" {
			certNames[rec.ID] = rec.Name
		} else if len(rec.Domains) > 0 {
			certNames[rec.ID] = rec.Domains[0]
		} else {
			certNames[rec.ID] = rec.ID
		}
		view := a.observedCertificate(r, rec, activities[i])
		obs := observeViewState(view, now)

		if activities[i].Activity == fastcert.ActivityActive {
			issuingCount++
			activeOps++
		} else if activities[i].Activity == fastcert.ActivityAttention {
			failedCount++
			attentionOps++
		}

		if !rec.Enabled {
			disabledCount++
			continue
		}
		switch obs {
		case "expired":
			expiredCount++
		case "missing", "unobserved":
			missingCount++
		case "error":
			if activities[i].Activity != fastcert.ActivityAttention {
				failedCount++
			}
		default:
			rem := rec.CurrentInfo.NotAfter.Sub(now)
			switch {
			case rem <= 7*24*time.Hour:
				expiring7d++
				expiringSoon++
			case rem <= 30*24*time.Hour || obs == "expiring":
				expiring30d++
				expiringSoon++
			default:
				validCount++
			}
		}

		if rec.CurrentInfo.Present && !rec.CurrentInfo.NotAfter.IsZero() {
			nextExpiring = append(nextExpiring, overviewExpiringItem{
				ID:          rec.ID,
				Name:        rec.Name,
				Domains:     rec.Domains,
				IPs:         rec.IPs,
				ExpiresAt:   rec.CurrentInfo.NotAfter,
				Status:      rec.Status,
				Observation: obs,
				AutoRenew:   rec.AutoRenew,
			})
		}
	}

	sort.Slice(nextExpiring, func(i, j int) bool {
		if !nextExpiring[i].ExpiresAt.Equal(nextExpiring[j].ExpiresAt) {
			return nextExpiring[i].ExpiresAt.Before(nextExpiring[j].ExpiresAt)
		}
		return nextExpiring[i].ID < nextExpiring[j].ID
	})
	if len(nextExpiring) > 10 {
		nextExpiring = nextExpiring[:10]
	}

	ops, err := a.cfg.Manager.ListOperations(ctx, "")
	if err != nil {
		writeError(w, err)
		return
	}
	for _, op := range ops {
		if op.ReconcileRequired && op.State != fastcert.StateSuperseded {
			reconcileReq++
		}
		for _, rec := range op.DNSRecords {
			if rec.CleanupStatus == "pending" || rec.CleanupStatus == "cleanup_pending" {
				pendingDNSCleanup++
			}
		}
	}

	recentOps := make([]presentation.Operation, 0)
	canReadOps := a.cfg.AuthHook == nil || a.cfg.AuthHook(r, ActionCertificatesOperations) == nil
	if canReadOps {
		limit := min(len(ops), 10)
		for i := 0; i < limit; i++ {
			recentOps = append(recentOps, presentation.OperationRecordWithName(ops[i], certNames[ops[i].CertID]))
		}
	}

	providers := a.cfg.Manager.DNSProviderDescriptors()
	_ = httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"total":                 len(certs),
		"valid":                 validCount,
		"expiring_soon":         expiringSoon,
		"expiring_7d":           expiring7d,
		"expiring_30d":          expiring30d,
		"expired":               expiredCount,
		"issuing":               issuingCount,
		"failed":                failedCount,
		"missing":               missingCount,
		"disabled":              disabledCount,
		"active_operations":     activeOps,
		"attention_operations":  attentionOps,
		"pending_dns_cleanup":   pendingDNSCleanup,
		"reconcile_required":    reconcileReq,
		"next_expiring":         nextExpiring,
		"recent_operations":     recentOps,
		"http01_ready":          true,
		"tls_alpn_ready":        a.cfg.Manager.TLSALPNEnabled(),
		"scheduler_ready":       a.cfg.Manager.SchedulerReady(),
		"publish_targets_count": len(a.targets),
		"dns_providers_count":   len(providers),
	})
}

func (a *api) listACMEAccounts(w http.ResponseWriter, r *http.Request) {
	accounts, err := a.cfg.Manager.ListACMEAccounts(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	views := make([]presentation.ACMEAccount, 0, len(accounts))
	for _, acc := range accounts {
		views = append(views, presentation.ACMEAccountRecord(acc))
	}
	_ = httpx.WriteJSON(w, http.StatusOK, views)
}
