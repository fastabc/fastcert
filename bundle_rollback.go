package fastcert

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/fastabc/fastkit/cryptox"
)

// RollbackOptions carries audit actor and optional optimistic config version
// guard for RollbackBundleVersion.
type RollbackOptions struct {
	Actor                 string
	ExpectedConfigVersion string
}

// RollbackBundleVersion restores an archived bundle generation as a new
// monotonic CurrentGeneration, enforcing fail-closed pre-audit, optional
// atomic ConfigVersion checking, and (when DeployHook is configured) a fenced
// deploying operation lock + exact DeployReceipt verification before adoption.
func (m *Manager) RollbackBundleVersion(ctx context.Context, certID string, generation uint64, opts RollbackOptions) (CertificateRecord, error) {
	if !isSafeID(certID) || generation == 0 {
		return CertificateRecord{}, fmt.Errorf("%w: invalid certificate id or generation", ErrValidation)
	}
	if err := m.emitAudit(ctx, AuditEvent{
		Action:  "certificate.rollback",
		CertID:  certID,
		Actor:   opts.Actor,
		Outcome: "requested",
		Metadata: map[string]string{
			"source_generation": strconv.FormatUint(generation, 10),
		},
	}); err != nil {
		return CertificateRecord{}, err
	}
	settings, err := m.GetSettings(ctx)
	if err != nil {
		return CertificateRecord{}, err
	}
	maxVersions := m.effectiveMaxBundleVersions(settings)

	var updated CertificateRecord
	if m.deployHook == nil {
		err = m.withTx(ctx, func(tx *storeTx) error {
			rec, archived, bundle, _, err := m.prepareRollbackTx(ctx, tx, certID, generation, opts.ExpectedConfigVersion)
			if err != nil {
				return err
			}
			now := m.now()
			rec.CurrentGeneration = bundle.Generation
			rec.CurrentInfo = bundle.Info
			if archived.AdoptedSpec != "" {
				rec.AdoptedSpec = archived.AdoptedSpec
			}
			rec.Status = StateAdopted
			rec.LastError = ""
			rec.UpdatedAt = now
			if err := putJSON(ctx, tx, CollBundles, certID, bundle); err != nil {
				return err
			}
			if err := putJSON(ctx, tx, CollCerts, certID, rec); err != nil {
				return err
			}
			if err := m.archiveBundleVersionTx(ctx, tx, certID, rec.AdoptedSpec, bundle, now, maxVersions); err != nil {
				return err
			}
			updated = rec
			return nil
		})
		if err != nil {
			return CertificateRecord{}, err
		}
	} else {
		opID, err := cryptox.RandomID("rollback_")
		if err != nil {
			return CertificateRecord{}, err
		}
		// Once the hook is called, deployment and adoption must not be split
		// by the caller (for example an HTTP client disconnect). The manager
		// still bounds the run by operationTTL and cancels it on Shutdown.
		runCtx, done, err := m.broker.beginOperation(context.WithoutCancel(ctx), certID, opID)
		if err != nil {
			return CertificateRecord{}, err
		}
		defer done()
		updated, err = m.rollbackWithDeployHook(ctx, runCtx, certID, opID, generation, opts, maxVersions)
		if err != nil {
			return CertificateRecord{}, err
		}
	}

	m.refreshAfterCommit(ctx)
	_ = m.emitAudit(ctx, AuditEvent{
		Action:  "certificate.rollback",
		CertID:  certID,
		Actor:   opts.Actor,
		Outcome: "ok",
		Metadata: map[string]string{
			"source_generation": strconv.FormatUint(generation, 10),
			"new_generation":    strconv.FormatUint(updated.CurrentGeneration, 10),
		},
	})
	m.broker.PublishEvent(ControlEvent{Kind: "cert.updated", Resource: "cert", CertID: certID, State: StateAdopted, Timestamp: m.now()})
	return updated, nil
}

func (m *Manager) prepareRollbackTx(ctx context.Context, tx *storeTx, certID string, generation uint64, expectedVersion string) (CertificateRecord, archivedBundleRecord, CertificateBundle, Operation, error) {
	if err := tx.Fence(ctx, "cert:"+certID); err != nil {
		return CertificateRecord{}, archivedBundleRecord{}, CertificateBundle{}, Operation{}, err
	}
	var rec CertificateRecord
	if err := readStoredCertificate(ctx, tx, certID, &rec); err != nil {
		return CertificateRecord{}, archivedBundleRecord{}, CertificateBundle{}, Operation{}, err
	}
	if expectedVersion != "" && rec.ConfigVersion != expectedVersion {
		return CertificateRecord{}, archivedBundleRecord{}, CertificateBundle{}, Operation{}, ErrPreconditionFailed
	}
	prev, err := requireInactive(ctx, tx, rec)
	if err != nil {
		return CertificateRecord{}, archivedBundleRecord{}, CertificateBundle{}, Operation{}, err
	}
	if prev.hasUnresolvedOrder() || rec.Status == StateUnknown {
		return CertificateRecord{}, archivedBundleRecord{}, CertificateBundle{}, Operation{}, ErrOrderUnconfirmed
	}
	if prev.Candidate != nil || prev.requiresDeployReset() {
		return CertificateRecord{}, archivedBundleRecord{}, CertificateBundle{}, Operation{}, ErrCandidateNeedsReview
	}
	key := bundleVersionKey(certID, generation)
	var archived archivedBundleRecord
	if err := getJSON(ctx, tx, CollBundleVersions, key, &archived); err != nil {
		return CertificateRecord{}, archivedBundleRecord{}, CertificateBundle{}, Operation{}, err
	}
	if !archived.matches(certID, key) {
		return CertificateRecord{}, archivedBundleRecord{}, CertificateBundle{}, Operation{}, ErrConflict
	}
	if rec.CurrentGeneration == ^uint64(0) || prev.Dispatch == ^uint64(0) {
		return CertificateRecord{}, archivedBundleRecord{}, CertificateBundle{}, Operation{}, fmt.Errorf("%w: operation generation exhausted", ErrConflict)
	}
	bundle := archived.Bundle
	bundle.Generation = rec.CurrentGeneration + 1
	checkRec := rec
	checkRec.CurrentGeneration = bundle.Generation
	checkRec.CurrentInfo = bundle.Info
	if _, info, _, err := validateAdoptedBundle(checkRec, bundle, m.now()); err != nil {
		return CertificateRecord{}, archivedBundleRecord{}, CertificateBundle{}, Operation{}, err
	} else {
		bundle.Info = info
	}
	// Only the full chain has been validated. Rebuild the two derived
	// files before either the host or a new archive can use them.
	bundle.LeafPEM, bundle.ChainPEM = SplitPEMChain(bundle.FullchainPEM)
	return rec, archived, bundle, prev, nil
}

// rollbackWithDeployHook honors callerCtx only until the external call; ctx is
// the manager-owned run context used for deployment and adoption.
func (m *Manager) rollbackWithDeployHook(callerCtx, ctx context.Context, certID, opID string, generation uint64, opts RollbackOptions, maxVersions int) (CertificateRecord, error) {
	admitCtx, cancelAdmit := context.WithCancel(ctx)
	defer cancelAdmit()
	stopAdmit := context.AfterFunc(callerCtx, cancelAdmit)
	defer stopAdmit()
	var (
		archived archivedBundleRecord
		bundle   CertificateBundle
		request  DeployRequest
		op       Operation
	)
	// Phase A: atomically lock CurrentGeneration+1 under the cert fence via a
	// deploying operation so no concurrent Issue or Rollback can deploy the same generation.
	admissionErr := m.withTx(admitCtx, func(tx *storeTx) error {
		rec, arch, candidate, prev, err := m.prepareRollbackTx(admitCtx, tx, certID, generation, opts.ExpectedConfigVersion)
		if err != nil {
			return err
		}
		now := m.now()
		op = Operation{
			OperationID:       opID,
			CertID:            certID,
			Owner:             opID,
			Dispatch:          prev.Dispatch + 1,
			Deadline:          now.Add(operationTTL),
			Trigger:           "rollback",
			Purpose:           "rollback",
			CA:                rec.CA,
			ChallengeType:     rec.ChallengeType,
			State:             StateDeploying,
			Stage:             "deploying",
			ReconcileRequired: true,
			Generation:        candidate.Generation,
			StartedAt:         now,
			UpdatedAt:         now,
		}
		rec.LastOperationID = opID
		rec.UpdatedAt = now
		if err := putJSON(admitCtx, tx, CollOperations, opID, op); err != nil {
			return err
		}
		if err := putJSON(admitCtx, tx, CollCerts, certID, rec); err != nil {
			return err
		}
		archived, bundle = arch, candidate
		request = newDeployRequest(rec, opID, bundle, &BundleVersionRef{CertID: arch.CertID, Generation: arch.Generation})
		return nil
	})
	if admissionErr != nil && (!errors.Is(admissionErr, ErrCommitPending) || op.OperationID == "") {
		return CertificateRecord{}, admissionErr
	}

	// Phase B: a lost admission reply may still have committed. Verify the
	// exact live owner under CAS before making the sole external call.
	// Until then no deployment has started, so a failure needs no reset.
	if err := m.withReadCheck(admitCtx, func(tx *storeTx) error {
		_, _, err := m.loadDeployingRollback(admitCtx, tx, op)
		return err
	}); err != nil {
		return m.settleRollback(ctx, op, false, "", "interrupted", errors.Join(admissionErr, err))
	}
	if !stopAdmit() {
		return m.settleRollback(ctx, op, false, "", "interrupted", errors.Join(admissionErr, context.Cause(callerCtx)))
	}
	receipt, deployErr := m.deployHook(ctx, request)
	if deployErr != nil {
		return m.settleRollback(ctx, op, true, "", "deploy_hook_failed", deployErr)
	}
	if receipt.OperationID != opID || receipt.Generation != bundle.Generation ||
		!strings.EqualFold(receipt.SHA256Fingerprint, bundle.Info.SHA256Fingerprint) {
		mismatch := &DiagnosticError{
			Detail: "deploy hook receipt did not match rollback operation, generation, and fingerprint",
		}
		return m.settleRollback(ctx, op, true, "", "deploy_receipt_mismatch", mismatch)
	}

	// Phase C: verify ownership & commit adoption atomically.
	var updated CertificateRecord
	if err := m.withTx(ctx, func(tx *storeTx) error {
		rec, saved, err := m.loadDeployingRollback(ctx, tx, op)
		if err != nil {
			return err
		}
		now := m.now()
		checkRec := rec
		checkRec.CurrentGeneration = bundle.Generation
		checkRec.CurrentInfo = bundle.Info
		if _, info, _, err := validateAdoptedBundle(checkRec, bundle, now); err != nil {
			return err
		} else {
			bundle.Info = info
		}
		rec.CurrentGeneration = bundle.Generation
		rec.CurrentInfo = bundle.Info
		if archived.AdoptedSpec != "" {
			rec.AdoptedSpec = archived.AdoptedSpec
		}
		rec.Status = StateAdopted
		rec.LastError = ""
		rec.UpdatedAt = now
		saved.State = StateAdopted
		saved.Stage = "adopted"
		saved.ReconcileRequired = false
		saved.ErrorCode = ""
		saved.ErrorDetail = ""
		saved.FinishedAt = now
		saved.UpdatedAt = now
		if err := putJSON(ctx, tx, CollBundles, certID, bundle); err != nil {
			return err
		}
		if err := putJSON(ctx, tx, CollCerts, certID, rec); err != nil {
			return err
		}
		if err := putJSON(ctx, tx, CollOperations, opID, saved); err != nil {
			return err
		}
		if err := m.archiveBundleVersionTx(ctx, tx, certID, rec.AdoptedSpec, bundle, now, maxVersions); err != nil {
			return err
		}
		updated = rec
		return nil
	}); err != nil {
		return m.settleRollback(ctx, op, true, bundle.Info.SHA256Fingerprint, "adoption_failed", err)
	}
	return updated, nil
}

func loadRollbackRecords(ctx context.Context, tx *storeTx, op Operation) (CertificateRecord, Operation, error) {
	var rec CertificateRecord
	var saved Operation
	if err := tx.Fence(ctx, "cert:"+op.CertID); err != nil {
		return rec, saved, err
	}
	if err := readStoredOperation(ctx, tx, op.OperationID, &saved); err != nil {
		return rec, saved, err
	}
	if err := readStoredCertificate(ctx, tx, op.CertID, &rec); err != nil {
		return rec, saved, err
	}
	if rec.LastOperationID != op.OperationID || saved.CertID != op.CertID || saved.Owner != op.Owner ||
		saved.Dispatch != op.Dispatch || saved.Generation != op.Generation {
		return rec, saved, ErrConflict
	}
	return rec, saved, nil
}

func (m *Manager) loadDeployingRollback(ctx context.Context, tx *storeTx, op Operation) (CertificateRecord, Operation, error) {
	rec, saved, err := loadRollbackRecords(ctx, tx, op)
	if err != nil {
		return rec, saved, err
	}
	if saved.State != StateDeploying || rec.CurrentGeneration+1 != op.Generation || !m.now().Before(saved.Deadline) {
		return rec, saved, ErrConflict
	}
	return rec, saved, nil
}

// settleRollback never repeats external deployment. A lost adoption response
// counts as success only after an exact receipt and a checked durable reread.
// Otherwise leave the previous generation serving. Reconciliation is required
// only when the deploy hook was called; a run that stopped before it fails as
// a plain admission failure so renewals and later rollbacks are not blocked.
func (m *Manager) settleRollback(ctx context.Context, op Operation, deployed bool, fingerprint, code string, cause error) (CertificateRecord, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	var adopted CertificateRecord
	err := m.withReadCheck(ctx, func(tx *storeTx) error {
		adopted = CertificateRecord{}
		rec, saved, err := loadRollbackRecords(ctx, tx, op)
		if err != nil {
			return err
		}
		if saved.State == StateAdopted && !saved.ReconcileRequired && fingerprint != "" &&
			rec.CurrentGeneration == op.Generation && strings.EqualFold(rec.CurrentInfo.SHA256Fingerprint, fingerprint) {
			adopted = rec
			return nil
		}
		if saved.State != StateDeploying || rec.CurrentGeneration+1 != op.Generation {
			return ErrConflict
		}
		now := m.now()
		switch {
		case !deployed:
			saved.State = StateIssueFailed
			saved.ReconcileRequired = false
			saved.ErrorCode = code
			saved.ErrorDetail = FailureDetail(cause)
			saved.FinishedAt = now
			saved.UpdatedAt = now
		case !now.Before(saved.Deadline):
			saved = interruptOperation(saved, now)
		default:
			saved.State = StateDeployFailed
			saved.ReconcileRequired = true
			saved.ErrorCode = code
			saved.ErrorDetail = FailureDetail(cause)
			saved.FinishedAt = now
			saved.UpdatedAt = now
		}
		if err := putJSON(ctx, tx, CollOperations, op.OperationID, saved); err != nil {
			return err
		}
		rec.LastError = saved.ErrorDetail
		if rec.LastError == "" {
			rec.LastError = saved.ErrorCode
		}
		rec.UpdatedAt = now
		return putJSON(ctx, tx, CollCerts, op.CertID, rec)
	})
	if err != nil {
		return CertificateRecord{}, errors.Join(cause, fmt.Errorf("settle rollback: %w", err))
	}
	if adopted.ID != "" {
		return adopted, nil
	}
	return CertificateRecord{}, cause
}
