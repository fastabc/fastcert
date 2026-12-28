package fastcert

import (
	"context"
	"errors"
	"fmt"
	"time"
)

func (run *flight) step(ctx context.Context, stage, san string) error {
	run.op.Stage = stage
	run.op.SAN = san
	return run.checkpoint(ctx)
}

// loadOwned holds the certificate fence and re-reads authoritative state.
// Every external effect and state write passes this predicate; a stale executor
// cannot overwrite a terminal operation, another generation or an edited spec.
func (run *flight) loadOwned(ctx context.Context, tx *storeTx) (CertificateRecord, Operation, error) {
	var rec CertificateRecord
	var saved Operation
	if err := tx.Fence(ctx, "cert:"+run.cert.ID); err != nil {
		return rec, saved, err
	}
	if err := readStoredCertificate(ctx, tx, run.cert.ID, &rec); err != nil {
		return rec, saved, err
	}
	if err := readStoredOperation(ctx, tx, run.op.OperationID, &saved); err != nil {
		return rec, saved, err
	}
	normalized, _, _, normErr := normalizeCertificateSpec(rec, run.settings.DefaultCA)
	if normErr != nil {
		return rec, saved, ErrConflict
	}
	if rec.LastOperationID != run.op.OperationID || saved.OperationID != run.op.OperationID ||
		saved.CertID != rec.ID || saved.Dispatch != run.op.Dispatch || saved.Owner != run.op.Owner ||
		saved.Generation != run.op.Generation || rec.CurrentGeneration == ^uint64(0) ||
		saved.Generation != rec.CurrentGeneration+1 || !isActiveOperationState(saved.State) ||
		!run.manager.now().Before(saved.Deadline) || saved.CandidateSpec != run.op.CandidateSpec ||
		rec.IssuanceVersion != run.cert.IssuanceVersion || !sameOperationalSpec(normalized, run.cert) {
		return rec, saved, ErrConflict
	}
	return rec, saved, nil
}

func (run *flight) assertOwnership(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return run.manager.withReadCheck(ctx, func(tx *storeTx) error {
		_, _, err := run.loadOwned(ctx, tx)
		return err
	})
}

func allowedFlightTransition(from, to string) bool {
	if from == to {
		return isActiveOperationState(from)
	}
	switch from {
	case StateAccepted:
		return to == StateIssuing || to == StateCandidate
	case StateIssuing:
		return to == StateCandidate
	case StateCandidate:
		return to == StateDeploying || to == StateAdopted
	case StateDeploying:
		return to == StateAdopted
	}
	return false
}

func (run *flight) checkpoint(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return run.manager.withTx(ctx, func(tx *storeTx) error {
		_, saved, err := run.loadOwned(ctx, tx)
		if err != nil {
			return err
		}
		if !allowedFlightTransition(saved.State, run.op.State) {
			return ErrConflict
		}
		run.op.Deadline = saved.Deadline
		run.op.UpdatedAt = run.manager.now()
		return putJSON(ctx, tx, CollOperations, run.op.OperationID, run.op)
	})
}

func (run *flight) failIssue(ctx context.Context, code string, err error) error {
	if run.op.Order.Finalizing {
		return run.markOrderUnconfirmed(ctx, err)
	}
	return run.finishFailure(ctx, StateIssueFailed, code, err)
}

func (run *flight) failDeploy(ctx context.Context, code string, err error) error {
	return run.finishFailure(ctx, StateDeployFailed, code, err)
}

func (run *flight) markOrderUnconfirmed(ctx context.Context, err error) error {
	return run.finishFailure(ctx, StateUnknown, "order_unconfirmed", err)
}

func (run *flight) finishFailure(ctx context.Context, state, code string, err error) error {
	now := run.manager.now()
	if state == StateUnknown && run.op.Order.Finalizing && !errors.Is(err, errOrderPollBudget) {
		err = &DiagnosticError{
			Detail: "ACME finalization is unconfirmed; reconcile the existing order before retrying",
			Err:    errors.Join(ErrOrderUnconfirmed, err),
		}
	}
	if state == StateUnknown && !errors.Is(err, ErrOrderUnconfirmed) {
		err = errors.Join(ErrOrderUnconfirmed, err)
	}
	detail := FailureDetail(err)
	proposed := run.op
	proposed.State = state
	proposed.ErrorCode = code
	proposed.ErrorDetail = detail
	if state == StateIssueFailed || proposed.Candidate != nil {
		proposed.Order.releaseMaterial()
	}
	proposed.FinishedAt = now
	proposed.UpdatedAt = now
	run.failureIntent = &proposed
	if persistErr := run.recordFailure(ctx, proposed); persistErr != nil {
		return errors.Join(err, fmt.Errorf("record terminal operation: %w", persistErr))
	}
	if run.op.State == StateUnknown && !errors.Is(err, ErrOrderUnconfirmed) {
		err = errors.Join(ErrOrderUnconfirmed, err)
	}
	if err != nil {
		return err
	}
	return errors.New(code)
}

// recordFailure serializes terminal reconciliation with the same fence as
// admission. It may run after the execution context is canceled, but cannot
// overwrite a newer generation, resurrect a deleted record, or invent a
// successful result when the store did not commit.
func (run *flight) recordFailure(ctx context.Context, proposed Operation) error {
	persistCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	var result Operation
	var alreadyTerminal bool
	err := run.manager.withTx(persistCtx, func(tx *storeTx) error {
		if err := tx.Fence(persistCtx, "cert:"+run.cert.ID); err != nil {
			return err
		}
		var saved Operation
		if err := readStoredOperation(persistCtx, tx, run.op.OperationID, &saved); err != nil {
			return err
		}
		if saved.CertID != proposed.CertID || saved.Dispatch != proposed.Dispatch ||
			saved.Generation != proposed.Generation || saved.Owner != proposed.Owner || saved.OperationID != proposed.OperationID {
			return ErrConflict
		}
		if !isActiveOperationState(saved.State) {
			// Adoption or another terminal transition may have committed
			// even when its caller lost the transaction result.
			result = saved
			alreadyTerminal = true
			return nil
		}
		var latest CertificateRecord
		if err := readStoredCertificate(persistCtx, tx, run.cert.ID, &latest); err != nil {
			return err
		}
		normalized, _, _, normErr := normalizeCertificateSpec(latest, run.settings.DefaultCA)
		if normErr != nil {
			return ErrConflict
		}
		if latest.LastOperationID != proposed.OperationID || latest.CurrentGeneration == ^uint64(0) ||
			latest.CurrentGeneration+1 != saved.Generation || latest.IssuanceVersion != run.cert.IssuanceVersion ||
			!sameOperationalSpec(normalized, run.cert) {
			return ErrConflict
		}
		if !run.manager.now().Before(saved.Deadline) {
			// Lease expiry is a recovery transition based on persisted facts,
			// never a late execution result.
			proposed = interruptOperation(saved, run.manager.now())
		}
		if proposed.Candidate == nil && saved.Candidate != nil {
			proposed.Candidate = saved.Candidate
		}
		if proposed.Candidate != nil {
			proposed.Order.Finalizing = false
			proposed.Order.releaseMaterial()
			if proposed.State == StateIssueFailed {
				proposed.State = StateDeployFailed
			}
		}
		if latest.CurrentGeneration == 0 || proposed.State == StateUnknown {
			latest.Status = proposed.State
		}
		if proposed.ErrorDetail != "" {
			latest.LastError = proposed.ErrorDetail
		} else {
			latest.LastError = proposed.ErrorCode
		}
		latest.UpdatedAt = proposed.UpdatedAt
		if err := putJSON(persistCtx, tx, CollOperations, proposed.OperationID, proposed); err != nil {
			return err
		}
		if err := putJSON(persistCtx, tx, CollCerts, run.cert.ID, latest); err != nil {
			return err
		}
		result = proposed
		return nil
	})
	if err != nil {
		return err
	}
	run.op = result
	run.terminalRecorded = true
	if result.State == StateAdopted {
		run.manager.refreshAfterCommit(persistCtx)
	} else if alreadyTerminal {
		// Recovery already owned and published this terminal transition.
		return ErrConflict
	}
	run.publish(result.State, result.ErrorDetail)
	return nil
}

func (run *flight) failureCode(err error) string {
	if errors.Is(err, ErrInvalidOrder) && !run.op.Order.Finalizing {
		// Preserve a confirmed invalid finalized order's locator for history.
		// Unknown finalization (including malformed responses) is not invalid.
		if run.op.Stage != "finalize" {
			run.op.Order = OrderCheckpoint{}
		}
		run.op.Stage = "order_invalid"
	}
	var problem *CAProblem
	if errors.As(err, &problem) && problem != nil {
		switch problem.Kind {
		case "rateLimited":
			delay := problem.RetryAfter
			if delay <= 0 {
				delay = time.Hour
			}
			run.op.RetryAt = run.manager.now().Add(delay)
			return "ca_rate_limited"
		case "caa":
			return "ca_caa_denied"
		case "externalAccountRequired":
			return "eab_required"
		case "dns":
			return "ca_dns_failed"
		case "unauthorized":
			return "ca_unauthorized"
		case "connection":
			return "ca_connection_failed"
		case "tls":
			return "tls_validation_failed"
		}
	}
	switch run.op.Stage {
	case "order_invalid":
		return "order_invalid"
	case "validation":
		switch run.op.ChallengeType {
		case ChallengeDNS01:
			return "dns_validation_failed"
		case ChallengeTLSALPN01:
			return "tls_validation_failed"
		default:
			return "http_validation_failed"
		}
	case "propagation":
		return "dns_propagation_timeout"
	case "dns_present":
		return "dns_present_failed"
	case "":
		return "issuance_failed"
	default:
		return run.op.Stage + "_failed"
	}
}

func (run *flight) publish(event, msg string) {
	run.manager.broker.Publish(OperationEvent{
		Event:       event,
		CertID:      run.cert.ID,
		OperationID: run.op.OperationID,
		Stage:       run.op.Stage,
		State:       run.op.State,
		Message:     msg,
		Timestamp:   run.manager.now(),
	})
}
