package fastcert

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"

	"github.com/fastabc/fastkit/cryptox"
)

// UpsertCertificate validates and creates or updates a managed certificate specification.
func (m *Manager) UpsertCertificate(ctx context.Context, in CertificateRecord) (CertificateRecord, error) {
	return m.UpsertCertificateWithEAB(ctx, in, &in.EAB)
}

// UpsertCertificateWithEAB is the explicit SDK upsert. Nil retains existing credentials.
func (m *Manager) UpsertCertificateWithEAB(ctx context.Context, in CertificateRecord, eab *EABConfig) (CertificateRecord, error) {
	return m.configure(ctx, in, eab, false, nil)
}

// CreateCertificate creates only an absent certificate ID.
func (m *Manager) CreateCertificate(ctx context.Context, in CertificateRecord, eab *EABConfig) (CertificateRecord, error) {
	return m.configure(ctx, in, eab, true, nil)
}

// UpdateCertificateIfVersion updates only an existing certificate at the expected configuration version.
func (m *Manager) UpdateCertificateIfVersion(ctx context.Context, in CertificateRecord, eab *EABConfig, expectedVersion string) (CertificateRecord, error) {
	return m.configure(ctx, in, eab, false, &expectedVersion)
}

// Stored records must carry the opaque configuration and issuance tokens minted
// on creation. Never derive missing identity/version data while reading.
func decodeStoredCertificate(data []byte, id string, rec *CertificateRecord) error {
	if err := unmarshalJSON(data, rec); err != nil {
		return err
	}
	if !validCertificateLabels(rec.Labels) {
		return errors.New("fastcert: invalid persisted certificate labels")
	}
	if !isSafeID(id) || rec.ID != id || strings.TrimSpace(rec.ConfigVersion) == "" || strings.TrimSpace(rec.IssuanceVersion) == "" {
		return errors.New("fastcert: invalid persisted certificate identity or version")
	}
	return nil
}

func readStoredCertificate(ctx context.Context, store ledgerReader, id string, rec *CertificateRecord) error {
	row, err := store.Get(ctx, CollCerts, id)
	if err != nil {
		return err
	}
	return decodeStoredCertificate(row.Data, id, rec)
}

func sameIssuanceSpec(a, b CertificateRecord) bool {
	return slices.Equal(a.Domains, b.Domains) && slices.Equal(a.IPs, b.IPs) &&
		a.CA == b.CA && a.CustomDirectoryURL == b.CustomDirectoryURL && a.Email == b.Email &&
		a.ChallengeType == b.ChallengeType && a.KeyType == b.KeyType && a.Profile == b.Profile &&
		a.DNSProvider == b.DNSProvider && a.DNSCredentialID == b.DNSCredentialID &&
		a.DNSZone == b.DNSZone && a.DNSCNAMETarget == b.DNSCNAMETarget && a.EAB == b.EAB
}

func sameDeploymentSpec(a, b CertificateRecord) bool {
	return a.Deploy == b.Deploy && maps.Equal(a.Labels, b.Labels)
}

func sameOperationalSpec(a, b CertificateRecord) bool {
	return sameIssuanceSpec(a, b) && sameDeploymentSpec(a, b) && a.Enabled == b.Enabled
}

func (m *Manager) configure(ctx context.Context, in CertificateRecord, eab *EABConfig, createOnly bool, expected *string) (CertificateRecord, error) {
	if !isSafeID(in.ID) {
		return CertificateRecord{}, fmt.Errorf("%w: invalid certificate id", ErrValidation)
	}
	settings, err := m.GetSettings(ctx)
	if err != nil {
		return CertificateRecord{}, err
	}
	if strings.TrimSpace(in.KeyType) == "" && settings.DefaultKeyType != "" {
		in.KeyType = settings.DefaultKeyType
	}
	spec, _, _, err := normalizeCertificateSpec(in, settings.DefaultCA)
	if err != nil {
		return CertificateRecord{}, err
	}
	if err := m.checkDirectoryPolicy(spec); err != nil {
		return CertificateRecord{}, err
	}
	spec.Labels = maps.Clone(spec.Labels)
	version, err := cryptox.RandomID("cfg_")
	if err != nil {
		return CertificateRecord{}, err
	}
	now := m.now()
	var saved CertificateRecord
	var refresh bool
	err = m.withTx(ctx, func(tx *storeTx) error {
		// On conflict, inherit omitted fields from this attempt's fenced read.
		in := spec
		if err := tx.Fence(ctx, "cert:"+in.ID); err != nil {
			return err
		}
		var previous CertificateRecord
		err := readStoredCertificate(ctx, tx, in.ID, &previous)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		exists := err == nil
		if createOnly && exists {
			return ErrConflict
		}
		if expected != nil {
			if !exists {
				return ErrNotFound
			}
			if *expected == "" || previous.ConfigVersion != *expected {
				return ErrPreconditionFailed
			}
		}
		if in.Labels == nil {
			in.Labels = previous.Labels
		}
		in.EAB = previous.EAB
		if eab != nil {
			in.EAB = *eab
		}
		if !validEAB(in.EAB) {
			return fmt.Errorf("%w: incomplete EAB credentials", ErrValidation)
		}
		// All lifecycle fields are server-owned, including on create.
		in.ConfigVersion = version
		in.IssuanceVersion = version
		in.AdoptedSpec = ""
		in.CurrentGeneration = 0
		in.CurrentInfo = CertInfo{}
		in.Status = StatePending
		in.LastError = ""
		in.LastOperationID = ""
		in.CreatedAt = now
		if exists {
			if !sameOperationalSpec(previous, in) {
				latest, err := requireInactive(ctx, tx, previous)
				if err != nil {
					return err
				}
				// The candidate's certificate remains valid across deployment
				// edits, but a receipt at a new destination cannot reconcile an
				// uncertain external effect at the old destination. Require an
				// explicit reset before editing that target; its historical
				// reconciliation flag remains independent of the new operation.
				if !sameDeploymentSpec(previous, in) && latest.ReconcileRequired && latest.State != StateSuperseded {
					return ErrCandidateNeedsReview
				}
			}
			if sameIssuanceSpec(previous, in) {
				in.IssuanceVersion = previous.IssuanceVersion
			}
			in.CurrentGeneration = previous.CurrentGeneration
			in.CurrentInfo = previous.CurrentInfo
			in.Status = previous.Status
			in.LastError = previous.LastError
			in.LastOperationID = previous.LastOperationID
			in.CreatedAt = previous.CreatedAt
			in.AdoptedSpec = previous.AdoptedSpec
			refresh = previous.Enabled != in.Enabled
		}
		in.UpdatedAt = now
		saved = in
		return putJSON(ctx, tx, CollCerts, in.ID, saved)
	})
	if err != nil {
		return CertificateRecord{}, err
	}
	if refresh {
		if !saved.Enabled {
			m.removeServingID(saved.ID)
		}
		m.refreshAfterCommit(ctx)
	}
	_ = m.emitAudit(ctx, AuditEvent{Action: "certificate.configure", CertID: saved.ID, Outcome: "ok"})
	m.broker.PublishEvent(ControlEvent{Kind: "cert.updated", Resource: "cert", CertID: saved.ID, Timestamp: m.now()})
	return saved, nil
}

func requireInactive(ctx context.Context, tx *storeTx, rec CertificateRecord) (Operation, error) {
	if rec.LastOperationID == "" {
		return Operation{}, nil
	}
	var op Operation
	if err := readStoredOperation(ctx, tx, rec.LastOperationID, &op); err != nil {
		// A missing last operation cannot prove the certificate has no active
		// writer (adopted status can coexist with a renewal). Fail closed.
		if errors.Is(err, ErrNotFound) {
			return Operation{}, fmt.Errorf("%w: latest operation unavailable; reconcile ledger", ErrConflict)
		}
		return Operation{}, err
	}
	if op.CertID != rec.ID || isActiveOperationState(op.State) {
		return Operation{}, ErrConflict
	}
	return op, nil
}

// GetCertificateRecord returns the metadata record for certID.
func (m *Manager) GetCertificateRecord(ctx context.Context, certID string) (CertificateRecord, error) {
	var rec CertificateRecord
	if err := readStoredCertificate(ctx, m.ledger(), certID, &rec); err != nil {
		return CertificateRecord{}, err
	}
	return rec, nil
}

// ListCertificateRecords returns all managed certificate records sorted by ID.
func (m *Manager) ListCertificateRecords(ctx context.Context) ([]CertificateRecord, error) {
	return listCertificateRecords(ctx, m.ledger())
}

func listCertificateRecords(ctx context.Context, store ledgerReader) ([]CertificateRecord, error) {
	rows, err := store.List(ctx, CollCerts)
	if err != nil {
		return nil, err
	}
	out := make([]CertificateRecord, 0, len(rows))
	for _, r := range rows {
		var rec CertificateRecord
		if err := decodeStoredCertificate(r.Data, r.Key.Name, &rec); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// DeleteCertificate removes a certificate and its adopted bundle. Active runs conflict.
func (m *Manager) DeleteCertificate(ctx context.Context, certID string) error {
	return m.deleteCertificate(ctx, certID, nil)
}

// DeleteCertificateIfVersion atomically deletes only the expected certificate version.
func (m *Manager) DeleteCertificateIfVersion(ctx context.Context, certID, expectedVersion string) error {
	return m.deleteCertificate(ctx, certID, &expectedVersion)
}
func (m *Manager) deleteCertificate(ctx context.Context, certID string, expected *string) error {
	if !isSafeID(certID) {
		return fmt.Errorf("%w: invalid certificate id", ErrValidation)
	}
	// Reserve slots for fence, cert, latest operation check, bundle, and current archived version.
	batchLimit := m.maxBatchDeletes(6)
	for {
		var done bool
		err := m.withTx(ctx, func(tx *storeTx) error {
			// A retry may need more batches than the conflicting attempt.
			done = false
			if err := tx.Fence(ctx, "cert:"+certID); err != nil {
				return err
			}
			var rec CertificateRecord
			if err := readStoredCertificate(ctx, tx, certID, &rec); err != nil {
				return err
			}
			if expected != nil && (*expected == "" || rec.ConfigVersion != *expected) {
				return ErrPreconditionFailed
			}
			if _, err := requireInactive(ctx, tx, rec); err != nil {
				return err
			}
			budget := batchLimit
			// A removed certificate cannot reuse historical candidate key material.
			// Pending DNS cleanup and ambiguous orders remain independently protected.
			rows, err := tx.List(ctx, CollOperations)
			if err != nil {
				return err
			}
			for _, row := range rows {
				var op Operation
				if err := decodeStoredOperation(row.Data, row.Key.Name, &op); err != nil {
					return err
				}
				if op.CertID != certID {
					continue
				}
				if isActiveOperationState(op.State) {
					return ErrConflict
				}
				if op.Candidate == nil && len(op.Order.KeyPEM) == 0 && len(op.Order.CSRDER) == 0 {
					continue
				}
				if budget == 0 {
					return nil
				}
				op.releaseMaterial("delete")
				if err := putJSON(ctx, tx, CollOperations, op.OperationID, op); err != nil {
					return err
				}
				budget--
			}
			versions, err := tx.ListPrefix(ctx, CollBundleVersions, bundleVersionPrefix(certID))
			if err != nil {
				return err
			}
			currentVersionKey := ""
			if rec.CurrentGeneration > 0 {
				currentVersionKey = bundleVersionKey(certID, rec.CurrentGeneration)
			}
			hasCurrentVersion := false
			for _, v := range versions {
				if v.Key.Name == currentVersionKey {
					hasCurrentVersion = true
					continue
				}
				if budget == 0 {
					return nil
				}
				if err := tx.Delete(ctx, CollBundleVersions, v.Key.Name); err != nil {
					return err
				}
				budget--
			}
			if hasCurrentVersion {
				if err := tx.Delete(ctx, CollBundleVersions, currentVersionKey); err != nil {
					return err
				}
			}
			if err := tx.Delete(ctx, CollCerts, certID); err != nil {
				return err
			}
			if err := tx.Delete(ctx, CollBundles, certID); err != nil {
				return err
			}
			if err := tx.DeleteFence(ctx, "cert:"+certID); err != nil {
				return err
			}
			done = true
			return nil
		})
		if err != nil {
			return err
		}
		if done {
			break
		}
	}
	m.removeServingID(certID)
	m.refreshAfterCommit(ctx)
	_ = m.emitAudit(ctx, AuditEvent{Action: "certificate.delete", CertID: certID, Outcome: "ok"})
	m.broker.PublishEvent(ControlEvent{Kind: "cert.deleted", Resource: "cert", CertID: certID, Timestamp: m.now()})
	return nil
}

// Reset explicitly abandons the latest failed/unconfirmed operation (SDK/CLI).
func (m *Manager) Reset(ctx context.Context, certID string) error {
	return m.resetOperation(ctx, certID, "", false)
}

// ResetOperation abandons only the exact latest failed/unconfirmed operation.
func (m *Manager) ResetOperation(ctx context.Context, certID, operationID string) error {
	return m.resetOperation(ctx, certID, operationID, true)
}
func (m *Manager) resetOperation(ctx context.Context, certID, operationID string, conditional bool) error {
	var abandoned string
	var expired bool
	err := m.withTx(ctx, func(tx *storeTx) error {
		expired = false
		if err := tx.Fence(ctx, "cert:"+certID); err != nil {
			return err
		}
		var rec CertificateRecord
		if err := readStoredCertificate(ctx, tx, certID, &rec); err != nil {
			return err
		}
		if rec.LastOperationID == "" || (conditional && (operationID == "" || operationID != rec.LastOperationID)) {
			return ErrConflict
		}
		var op Operation
		if err := readStoredOperation(ctx, tx, rec.LastOperationID, &op); err != nil {
			return err
		}
		if op.CertID != rec.ID {
			return ErrConflict
		}
		now := m.now()
		if isActiveOperationState(op.State) && !now.Before(op.Deadline) {
			// The owner has lost its lease. Apply the same transition as
			// Recover so the error that asked for a reset can be resolved.
			op = interruptOperation(op, now)
			expired = true
		}
		switch op.State {
		case StateUnknown, StateIssueFailed, StateDeployFailed:
		default:
			return ErrConflict
		}
		op.State = StateSuperseded
		op.releaseMaterial("reset")
		op.UpdatedAt = now
		if op.FinishedAt.IsZero() {
			op.FinishedAt = now
		}
		if err := putJSON(ctx, tx, CollOperations, op.OperationID, op); err != nil {
			return err
		}
		rec.Status = StatePending
		if rec.CurrentGeneration > 0 {
			rec.Status = StateAdopted
		}
		rec.LastError = ""
		rec.UpdatedAt = now
		if err := putJSON(ctx, tx, CollCerts, certID, rec); err != nil {
			return err
		}
		abandoned = op.OperationID
		return nil
	})
	if err == nil && expired {
		m.broker.Cancel(certID, abandoned)
	}
	if err == nil {
		_ = m.emitAudit(ctx, AuditEvent{Action: "certificate.reset", CertID: certID, Outcome: "ok", Metadata: map[string]string{"operation_id": abandoned}})
		m.broker.PublishEvent(ControlEvent{Kind: "cert.updated", Resource: "cert", CertID: certID, OperationID: abandoned, State: StateSuperseded, Timestamp: m.now()})
	}
	return err
}
