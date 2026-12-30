package fastcert

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
)

// RenewalOptions selects automatic policy or an explicitly named renewal.
type RenewalOptions struct {
	Automatic bool
	Force     bool
	Lead      time.Duration // optional positive override
}

// RenewalDecision is the effective eligibility and renewal window at Manager's clock.
type RenewalDecision struct {
	Due     bool      `json:"due"`
	Reason  string    `json:"reason,omitempty"`
	RenewAt time.Time `json:"renew_at,omitempty"`
	RetryAt time.Time `json:"retry_at,omitempty"`
}

// Renewal evaluates a record with its current run. Force bypasses the due
// window, not disabled/active state, an unconfirmed order or CA backoff.
func (m *Manager) Renewal(ctx context.Context, rec CertificateRecord, opts RenewalOptions) (RenewalDecision, error) {
	var prev Operation
	if rec.LastOperationID != "" {
		err := readStoredOperation(ctx, m.ledgerFor(ctx), rec.LastOperationID, &prev)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				return RenewalDecision{Reason: "latest operation unavailable; reconcile ledger"}, nil
			}
			return RenewalDecision{}, err
		}
		if prev.CertID != rec.ID {
			return RenewalDecision{}, ErrConflict
		}
	}
	return m.renewalDecision(rec, prev, opts, m.now())
}

func (m *Manager) renewalDecision(rec CertificateRecord, prev Operation, opts RenewalOptions, now time.Time) (RenewalDecision, error) {
	// Keep public leaf metadata intact; renew by the actual serving lifetime,
	// including shorter-lived intermediates verified by Refresh.
	m.mu.RLock()
	w, ok := m.servingWindows[rec.ID]
	m.mu.RUnlock()
	if ok && w.generation == rec.CurrentGeneration && strings.EqualFold(w.fingerprint, rec.CurrentInfo.SHA256Fingerprint) {
		rec.CurrentInfo.NotBefore, rec.CurrentInfo.NotAfter = w.begin, w.end
	}
	if !rec.Enabled {
		return RenewalDecision{Reason: "certificate disabled"}, nil
	}
	if opts.Automatic && !rec.AutoRenew {
		return RenewalDecision{Reason: "automatic renewal disabled"}, nil
	}
	if prev.hasUnresolvedOrder() || rec.Status == StateUnknown {
		return RenewalDecision{Reason: "unconfirmed order requires reset"}, nil
	}
	if isActiveOperationState(prev.State) && now.Before(prev.Deadline) {
		return RenewalDecision{Reason: "operation in progress"}, nil
	}
	if prev.requiresDeployReset() {
		return RenewalDecision{Reason: "unconfirmed deployment requires reset"}, nil
	}
	lead := opts.Lead
	if lead <= 0 {
		if rec.RenewBeforeSeconds < 0 || rec.RenewBeforeSeconds > math.MaxInt64/int64(time.Second) {
			return RenewalDecision{}, fmt.Errorf("%w: invalid renewal lead", ErrValidation)
		}
		lead = time.Duration(rec.RenewBeforeSeconds) * time.Second
	}
	domains, ips, err := NormalizeTargets(rec.Domains, rec.IPs)
	if err != nil {
		return RenewalDecision{}, err
	}
	due, reason := NeedsRenewal(rec.CurrentInfo, domains, ips, lead, now)
	decision := RenewalDecision{Due: due, Reason: reason}
	if opts.Force {
		decision.Due = true
		decision.Reason = "forced renewal"
		decision.RenewAt = now
	} else if prev.Candidate != nil {
		decision.Due = true
		decision.Reason = "candidate deployment retry"
		decision.RenewAt = now
	} else if rec.AdoptedSpec != "" && rec.AdoptedSpec != certificateIdentity(rec) {
		decision.Due = true
		decision.Reason = "certificate signing configuration changed"
		decision.RenewAt = now
	} else if rec.CurrentInfo.Present && now.Before(rec.CurrentInfo.NotBefore) {
		decision.Due = true
		decision.Reason = "certificate not yet valid"
		decision.RenewAt = now
	} else if due && !strings.HasPrefix(reason, "remaining lifetime") {
		decision.RenewAt = now
	} else {
		threshold := renewalLead(rec.CurrentInfo, lead)
		decision.RenewAt = rec.CurrentInfo.NotAfter.Add(-threshold)
		// Stable per-certificate jitter avoids herd behavior without giving
		// CLI/scheduler different answers on successive checks.
		if opts.Automatic && threshold > time.Hour {
			sum := sha256.Sum256([]byte(rec.ID + "|" + rec.CurrentInfo.SHA256Fingerprint))
			jitter := time.Duration(binary.BigEndian.Uint64(sum[:8]) % uint64(threshold/50+1))
			decision.RenewAt = decision.RenewAt.Add(jitter)
		}
		decision.Due = !now.Before(decision.RenewAt)
		if !decision.Due {
			decision.Reason = "not due for renewal"
		}
	}
	if now.Before(prev.RetryAt) {
		decision.Due = false
		decision.Reason = "CA retry backoff is active"
		decision.RetryAt = prev.RetryAt
		if decision.RenewAt.Before(prev.RetryAt) {
			decision.RenewAt = prev.RetryAt
		}
	}
	return decision, nil
}

// RenewDueOptions customizes a RenewDueDetailed execution.
type RenewDueOptions struct {
	DryRun bool `json:"dry_run,omitempty"`
}

// RenewDueItem captures the per-certificate decision or execution result of RenewDueDetailed.
type RenewDueItem struct {
	CertID      string `json:"cert_id"`
	CertName    string `json:"cert_name,omitempty"`
	Status      string `json:"status"` // due | renewed | skipped | failed
	Reason      string `json:"reason,omitempty"`
	OperationID string `json:"operation_id,omitempty"`
	Code        string `json:"code,omitempty"`
	Error       string `json:"error,omitempty"`
}

// RenewDueReport summarizes a RenewDueDetailed run (live or dry-run).
type RenewDueReport struct {
	DryRun         bool           `json:"dry_run"`
	Renewed        int            `json:"renewed"`
	Due            int            `json:"due"`
	Skipped        int            `json:"skipped"`
	Failed         int            `json:"failed"`
	PartialFailure bool           `json:"partial_failure"`
	Error          string         `json:"error,omitempty"`
	Items          []RenewDueItem `json:"items"`
}

// RenewDue issues enabled/automatic eligible renewals, rechecking eligibility
// in the fenced acceptance transaction before any external operation.
func (m *Manager) RenewDue(ctx context.Context) (int, error) {
	report, firstErr := m.renewDue(ctx, RenewDueOptions{})
	return report.Renewed, firstErr
}

// RenewDueDetailed evaluates automatic renewal eligibility for every managed
// certificate, optionally executing renewals when opts.DryRun is false.
func (m *Manager) RenewDueDetailed(ctx context.Context, opts RenewDueOptions) (RenewDueReport, error) {
	report, err := m.renewDue(ctx, opts)
	if err != nil && report.Items == nil {
		return RenewDueReport{}, err
	}
	return report, err
}

func (m *Manager) renewDue(ctx context.Context, opts RenewDueOptions) (RenewDueReport, error) {
	certs, err := m.ListCertificateRecords(ctx)
	if err != nil {
		return RenewDueReport{}, err
	}
	report := RenewDueReport{
		DryRun: opts.DryRun,
		Items:  make([]RenewDueItem, 0, len(certs)),
	}
	var firstErr error
	for _, rec := range certs {
		if err := ctx.Err(); err != nil {
			report.PartialFailure = report.Failed > 0 || err != nil
			return report, err
		}
		decision, err := m.Renewal(ctx, rec, RenewalOptions{Automatic: true})
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			report.Failed++
			report.Items = append(report.Items, RenewDueItem{
				CertID:   rec.ID,
				CertName: rec.Name,
				Status:   "failed",
				Code:     "RENEWAL_EVAL_FAILED",
				Error:    FailureDetail(err),
			})
			continue
		}
		if !decision.Due {
			report.Skipped++
			report.Items = append(report.Items, RenewDueItem{
				CertID:   rec.ID,
				CertName: rec.Name,
				Status:   "skipped",
				Reason:   decision.Reason,
			})
			continue
		}
		report.Due++
		if opts.DryRun {
			report.Items = append(report.Items, RenewDueItem{
				CertID:   rec.ID,
				CertName: rec.Name,
				Status:   "due",
				Reason:   decision.Reason,
			})
			continue
		}
		op, err := m.Issue(ctx, rec.ID, IssueOptions{Automatic: true, Trigger: "scheduler", Purpose: "renew"})
		if errors.Is(err, ErrRenewalNotDue) || errors.Is(err, ErrConflict) {
			report.Skipped++
			report.Items = append(report.Items, RenewDueItem{
				CertID:   rec.ID,
				CertName: rec.Name,
				Status:   "skipped",
				Reason:   FailureDetail(err),
			})
			continue
		}
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			report.Failed++
			code := "RENEWAL_FAILED"
			if op.ErrorCode != "" {
				code = op.ErrorCode
			}
			report.Items = append(report.Items, RenewDueItem{
				CertID:      rec.ID,
				CertName:    rec.Name,
				Status:      "failed",
				OperationID: op.OperationID,
				Code:        code,
				Error:       FailureDetail(err),
			})
			continue
		}
		report.Renewed++
		report.Items = append(report.Items, RenewDueItem{
			CertID:      rec.ID,
			CertName:    rec.Name,
			Status:      "renewed",
			OperationID: op.OperationID,
			Reason:      decision.Reason,
		})
	}
	report.PartialFailure = firstErr != nil
	return report, firstErr
}

func isActiveOperationState(state string) bool {
	switch state {
	case StateAccepted, StateIssuing, StateCandidate, StateDeploying:
		return true
	}
	return false
}

// interruptOperation derives recovery state exclusively from a persisted,
// expired execution. It never trusts a late external return.
func interruptOperation(op Operation, now time.Time) Operation {
	if op.State == StateDeploying {
		op.ReconcileRequired = true
	}
	if op.Order.unconfirmed() {
		op.State = StateUnknown
		op.ErrorCode = "order_unconfirmed"
		op.ErrorDetail = FailureDetail(ErrOrderUnconfirmed)
	} else {
		op.State = StateIssueFailed
		if op.Candidate != nil || op.ReconcileRequired {
			op.State = StateDeployFailed
		}
		op.ErrorCode = "interrupted"
		op.ErrorDetail = "operation was interrupted before completion"
		op.Order.releaseMaterial()
	}
	op.FinishedAt = now
	op.UpdatedAt = now
	return op
}

// Recover transitions expired active operations under the certificate fence,
// then retries independently claimed terminal DNS cleanup. Unexpired runs
// are never touched, and locally registered expired runs lose ownership too.
func (m *Manager) Recover(ctx context.Context) error {
	rows, err := m.ledgerFor(ctx).List(ctx, CollOperations)
	if err != nil {
		return err
	}
	for _, row := range rows {
		if err := ctx.Err(); err != nil {
			return err
		}
		var observed Operation
		if err := decodeStoredOperation(row.Data, row.Key.Name, &observed); err != nil {
			return err
		}
		if isActiveOperationState(observed.State) && m.now().Before(observed.Deadline) {
			continue
		}
		if !isActiveOperationState(observed.State) {
			// Terminal history without cleanup is read-only. Do not acquire
			// a write fence or decrypt every record again on each poll.
			if hasPendingDNSCleanup(observed) {
				if err := m.recoverDNSRecords(ctx, observed); err != nil {
					return err
				}
			}
			continue
		}
		var current Operation
		var interrupted bool
		err := m.withTx(ctx, func(tx *storeTx) error {
			// The previous attempt may have lost to another recovery.
			current, interrupted = Operation{}, false
			if err := tx.Fence(ctx, "cert:"+observed.CertID); err != nil {
				return err
			}
			err := readStoredOperation(ctx, tx, observed.OperationID, &current)
			if errors.Is(err, ErrNotFound) {
				return nil
			}
			if err != nil {
				return err
			}
			if current.CertID != observed.CertID || current.Dispatch != observed.Dispatch {
				return ErrConflict
			}
			if !isActiveOperationState(current.State) {
				return nil
			}
			now := m.now()
			if now.Before(current.Deadline) {
				return nil
			}
			current = interruptOperation(current, now)
			interrupted = true
			if err := putJSON(ctx, tx, CollOperations, current.OperationID, current); err != nil {
				return err
			}
			var rec CertificateRecord
			err = readStoredCertificate(ctx, tx, current.CertID, &rec)
			if errors.Is(err, ErrNotFound) || (err == nil && rec.LastOperationID != current.OperationID) {
				return nil
			}
			if err != nil {
				return err
			}
			if current.State == StateUnknown || rec.CurrentGeneration == 0 {
				rec.Status = current.State
			}
			rec.LastError = current.ErrorDetail
			rec.UpdatedAt = now
			return putJSON(ctx, tx, CollCerts, rec.ID, rec)
		})
		if err != nil {
			return err
		}
		if interrupted {
			m.broker.Cancel(current.CertID, current.OperationID)
			m.broker.Publish(OperationEvent{Event: current.State, CertID: current.CertID, OperationID: current.OperationID, Stage: current.Stage, State: current.State, Message: current.ErrorDetail, Timestamp: m.now()})
		}
		if current.OperationID != "" && !isActiveOperationState(current.State) && hasPendingDNSCleanup(current) {
			if err := m.recoverDNSRecords(ctx, current); err != nil {
				return err
			}
		}
	}
	return nil
}

func hasPendingDNSCleanup(op Operation) bool {
	for _, r := range op.DNSRecords {
		if r.CleanupStatus == "pending" || r.CleanupStatus == "cleanup_pending" {
			return true
		}
	}
	return false
}
