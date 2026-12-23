package fastcert

import (
	"context"
	"math/rand/v2"
	"time"
)

// RenewDue inspects all enabled certificates and issues renewals for any certificate
// whose validity is missing, expired, drifted in SANs, or inside its renewal lead window.
func (m *Manager) RenewDue(ctx context.Context) (int, error) {
	certs, err := m.List(ctx)
	if err != nil {
		return 0, err
	}
	now := m.now()
	renewed := 0
	var firstErr error
	for _, rec := range certs {
		if !rec.Enabled {
			continue
		}
		if rec.Status == StateUnknown {
			continue
		}
		_, ips, err := NormalizeTargets(rec.Domains, rec.IPs)
		if err != nil {
			continue
		}
		lead := time.Duration(rec.RenewBeforeSeconds) * time.Second
		due, _ := NeedsRenewal(rec.CurrentInfo, rec.Domains, ips, lead, now)
		if !due {
			continue
		}
		if rec.LastRunID != "" {
			if op, err := m.GetRun(ctx, rec.LastRunID); err == nil {
				if !op.RetryAt.IsZero() && now.Before(op.RetryAt) {
					continue
				}
			}
		}
		// Apply up to 2% small jitter on non-urgent renewals to avoid fleet thundering herd.
		if rec.CurrentInfo.Present && now.Before(rec.CurrentInfo.NotAfter) && lead > time.Hour {
			jitter := time.Duration(rand.Int64N(int64(lead/50 + 1)))
			if rec.CurrentInfo.NotAfter.Sub(now) > lead-jitter {
				continue
			}
		}
		if _, err := m.Issue(ctx, rec.ID, IssueOptions{Trigger: "scheduler", Purpose: "renew"}); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		renewed++
	}
	return renewed, firstErr
}

// Recover reconciles interrupted operations left by crashes or restarts:
//   - Operations with Order.Ordering=true and empty Location move to StateUnknown (order_unconfirmed).
//   - Pending DNS-01 TXT records are cleaned up (or marked cleanup_pending when StatefulOnly).
func (m *Manager) Recover(ctx context.Context) error {
	rows, err := m.store.List(ctx, CollOperations)
	if err != nil {
		return err
	}
	now := m.now()
	for _, row := range rows {
		var op Operation
		if err := unmarshalJSON(row.Data, &op); err != nil {
			continue
		}
		dirty := false
		if op.Order.Ordering && op.Order.Location == "" && op.State != StateUnknown && op.State != StateSuperseded {
			op.State = StateUnknown
			op.ErrorCode = "order_unconfirmed"
			op.ErrorDetail = FailureDetail(ErrOrderUnconfirmed)
			op.FinishedAt = now
			op.UpdatedAt = now
			dirty = true
			var rec CertificateRecord
			if gerr := getJSON(ctx, m.store, CollCerts, op.CertID, &rec); gerr == nil {
				rec.Status = StateUnknown
				rec.LastError = op.ErrorDetail
				rec.UpdatedAt = now
				_ = putJSON(ctx, m.store, CollCerts, rec.ID, rec)
			}
		}
		for i := range op.DNSRecords {
			r := &op.DNSRecords[i]
			if r.CleanupStatus != "pending" {
				continue
			}
			if r.StatefulOnly {
				r.CleanupStatus = "cleanup_pending"
				dirty = true
				continue
			}
			prov, stateful, perr := m.resolveDNSProvider(ctx, r.Provider, r.CredentialID)
			if perr != nil || stateful {
				r.CleanupStatus = "cleanup_pending"
				dirty = true
				continue
			}
			cleanCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
			cerr := prov.CleanUp(cleanCtx, DNSTarget{
				Identifier:    r.Identifier,
				FQDN:          r.FQDN,
				EffectiveFQDN: r.EffectiveFQDN,
				Value:         r.Value,
				Zone:          r.Zone,
			})
			cancel()
			if cerr != nil {
				r.CleanupStatus = "cleanup_pending"
			} else {
				r.CleanupStatus = "cleaned"
			}
			dirty = true
		}
		if dirty {
			op.UpdatedAt = now
			_ = m.store.WithTx(ctx, func(tx Tx) error {
				if err := tx.Fence(ctx, "cert:"+op.CertID); err != nil {
					return err
				}
				return putJSON(ctx, tx, CollOperations, op.OperationID, op)
			})
		}
	}
	return nil
}
