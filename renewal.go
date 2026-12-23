package fastcert

import (
	"context"
	"errors"
	"math/rand/v2"
	"time"
)

// RenewDue inspects enabled certificates with AutoRenew and issues renewals for any certificate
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
		if err := ctx.Err(); err != nil {
			return renewed, err
		}
		if !rec.Enabled || !rec.AutoRenew {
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
				if (isActiveOperationState(op.State) && now.Before(op.Deadline)) || now.Before(op.RetryAt) {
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

func isActiveOperationState(state string) bool {
	switch state {
	case StateAccepted, StateIssuing, StateCandidate, StateDeploying:
		return true
	}
	return false
}

// Recover skips local runs and unexpired operations on other replicas.
// It marks unconfirmed orders unknown, fails interrupted runs while retaining
// deployable candidates, and cleans up pending DNS records of inactive runs.
func (m *Manager) Recover(ctx context.Context) error {
	rows, err := m.store.List(ctx, CollOperations)
	if err != nil {
		return err
	}
	now := m.now()
	for _, row := range rows {
		if err := ctx.Err(); err != nil {
			return err
		}
		var op Operation
		if err := unmarshalJSON(row.Data, &op); err != nil {
			continue
		}
		active := isActiveOperationState(op.State)
		if m.broker.hasActiveRun(op.CertID, op.OperationID) || (active && now.Before(op.Deadline)) {
			continue
		}
		previousState := op.State
		switch {
		case op.Order.Ordering && op.Order.Location == "" && op.State != StateUnknown && op.State != StateSuperseded:
			op.State = StateUnknown
			op.ErrorCode = "order_unconfirmed"
			op.ErrorDetail = FailureDetail(ErrOrderUnconfirmed)
		case active:
			op.State = StateIssueFailed
			op.Order.KeyPEM = nil
			if op.Candidate != nil {
				op.State = StateDeployFailed
			}
			op.ErrorCode = "interrupted"
			op.ErrorDetail = "operation was interrupted before completion"
		}
		interrupted := op.State != previousState
		if interrupted {
			op.FinishedAt = now
		}
		dirty := interrupted
		for i := range op.DNSRecords {
			r := &op.DNSRecords[i]
			if r.CleanupStatus != "pending" {
				continue
			}
			dirty = true
			if r.StatefulOnly {
				r.CleanupStatus = "cleanup_pending"
				continue
			}
			prov, stateful, perr := m.resolveDNSProvider(ctx, r.Provider, r.CredentialID)
			if perr != nil || stateful {
				r.CleanupStatus = "cleanup_pending"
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
		}
		if !dirty {
			continue
		}
		op.UpdatedAt = now
		if err := m.store.WithTx(ctx, func(tx Tx) error {
			if err := tx.Fence(ctx, "cert:"+op.CertID); err != nil {
				return err
			}
			// DNS cleanup runs outside the transaction. Do not overwrite a
			// newer checkpoint or resurrect an operation pruned in the meantime.
			current, err := tx.Get(ctx, CollOperations, op.OperationID)
			if errors.Is(err, ErrNotFound) || (err == nil && current.Revision != row.Revision) {
				return nil
			}
			if err != nil {
				return err
			}
			if err := putJSON(ctx, tx, CollOperations, op.OperationID, op); err != nil || !interrupted {
				return err
			}
			var rec CertificateRecord
			err = getJSON(ctx, tx, CollCerts, op.CertID, &rec)
			if errors.Is(err, ErrNotFound) || (err == nil && rec.LastRunID != op.OperationID) {
				return nil
			}
			if err != nil {
				return err
			}
			if op.State == StateUnknown || rec.CurrentGeneration == 0 {
				rec.Status = op.State
			}
			rec.LastError, rec.UpdatedAt = op.ErrorDetail, now
			return putJSON(ctx, tx, CollCerts, rec.ID, rec)
		}); err != nil {
			return err
		}
	}
	return nil
}
