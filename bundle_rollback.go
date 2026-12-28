package fastcert

import (
	"context"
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
		updated, err = m.rollbackWithDeployHook(ctx, certID, generation, opts, maxVersions)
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
	return rec, archived, bundle, prev, nil
}

func (m *Manager) rollbackWithDeployHook(ctx context.Context, certID string, generation uint64, opts RollbackOptions, maxVersions int) (CertificateRecord, error) {
	opID, err := cryptox.RandomID("rollback_")
	if err != nil {
		return CertificateRecord{}, err
	}
	var (
		archived archivedBundleRecord
		bundle   CertificateBundle
		request  DeployRequest
		op       Operation
	)
	// Phase A: atomically lock CurrentGeneration+1 under the cert fence via a
	// deploying operation so no concurrent Issue or Rollback can deploy the same generation.
	if err := m.withTx(ctx, func(tx *storeTx) error {
		rec, arch, candidate, prev, err := m.prepareRollbackTx(ctx, tx, certID, generation, opts.ExpectedConfigVersion)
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
		if err := putJSON(ctx, tx, CollOperations, opID, op); err != nil {
			return err
		}
		if err := putJSON(ctx, tx, CollCerts, certID, rec); err != nil {
			return err
		}
		archived, bundle = arch, candidate
		request = newDeployRequest(rec, opID, bundle, &BundleVersionRef{CertID: arch.CertID, Generation: arch.Generation})
		return nil
	}); err != nil {
		return CertificateRecord{}, err
	}

	recordDeployFailure := func(code string, cause error) error {
		failCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		detail := FailureDetail(cause)
		_ = m.withTx(failCtx, func(tx *storeTx) error {
			if err := tx.Fence(failCtx, "cert:"+certID); err != nil {
				return err
			}
			var saved Operation
			if err := readStoredOperation(failCtx, tx, opID, &saved); err != nil {
				return err
			}
			if saved.CertID != certID || saved.Owner != opID || saved.State != StateDeploying {
				return nil
			}
			now := m.now()
			saved.State = StateDeployFailed
			saved.ErrorCode = code
			saved.ErrorDetail = detail
			saved.FinishedAt = now
			saved.UpdatedAt = now
			if err := putJSON(failCtx, tx, CollOperations, opID, saved); err != nil {
				return err
			}
			var latest CertificateRecord
			if err := readStoredCertificate(failCtx, tx, certID, &latest); err == nil && latest.LastOperationID == opID {
				if detail != "" {
					latest.LastError = detail
				} else {
					latest.LastError = code
				}
				latest.UpdatedAt = now
				return putJSON(failCtx, tx, CollCerts, certID, latest)
			}
			return nil
		})
		return cause
	}

	// Phase B: deploy outside transaction and strictly verify DeployReceipt.
	receipt, deployErr := m.deployHook(ctx, request)
	if deployErr != nil {
		return CertificateRecord{}, recordDeployFailure("deploy_hook_failed", deployErr)
	}
	if receipt.OperationID != opID || receipt.Generation != bundle.Generation ||
		!strings.EqualFold(receipt.SHA256Fingerprint, bundle.Info.SHA256Fingerprint) {
		mismatch := &DiagnosticError{
			Detail: "deploy hook receipt did not match rollback operation, generation, and fingerprint",
		}
		return CertificateRecord{}, recordDeployFailure("deploy_receipt_mismatch", mismatch)
	}

	// Phase C: verify ownership & commit adoption atomically.
	var updated CertificateRecord
	if err := m.withTx(ctx, func(tx *storeTx) error {
		if err := tx.Fence(ctx, "cert:"+certID); err != nil {
			return err
		}
		var rec CertificateRecord
		if err := readStoredCertificate(ctx, tx, certID, &rec); err != nil {
			return err
		}
		var saved Operation
		if err := readStoredOperation(ctx, tx, opID, &saved); err != nil {
			return err
		}
		now := m.now()
		if rec.LastOperationID != opID || saved.CertID != certID || saved.Owner != opID || saved.State != StateDeploying ||
			saved.Generation != bundle.Generation || rec.CurrentGeneration+1 != bundle.Generation || !now.Before(saved.Deadline) {
			return ErrConflict
		}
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
		return CertificateRecord{}, err
	}
	return updated, nil
}
