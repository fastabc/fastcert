package fastcert

import (
	"context"
	"errors"
	"math"
	"slices"
	"sort"
	"time"
)

// HistoryConfig bounds retained operation history and bundle versions per certificate.
type HistoryConfig struct {
	RetainDays        int `json:"retain_days,omitempty" yaml:"retain_days,omitempty"`
	MaxOperations     int `json:"max_operations_per_cert,omitempty" yaml:"max_operations_per_cert,omitempty"`
	MaxBundleVersions int `json:"max_bundle_versions,omitempty" yaml:"max_bundle_versions,omitempty"`
}

// Operations are addressed by an immutable run ID. Reject mismatched records
// before returning history or using their contents to direct another write.
func decodeStoredOperation(data []byte, id string, op *Operation) error {
	if err := unmarshalJSON(data, op); err != nil {
		return err
	}
	if !isSafeID(id) || op.OperationID != id || !isSafeID(op.CertID) {
		return errors.New("fastcert: invalid persisted operation identity")
	}
	return nil
}

func readStoredOperation(ctx context.Context, store ledgerGetter, id string, op *Operation) error {
	row, err := store.Get(ctx, CollOperations, id)
	if err != nil {
		return err
	}
	if row.Key.Name != id || row.Key.Kind != CollOperations {
		return errors.New("fastcert: invalid persisted operation key")
	}
	return decodeStoredOperation(row.Data, id, op)
}

// ListOperations returns persisted operations for certID sorted newest-first.
func (m *Manager) ListOperations(ctx context.Context, certID string) ([]Operation, error) {
	rows, err := m.ledgerFor(ctx).List(ctx, CollOperations)
	if err != nil {
		return nil, err
	}
	out := make([]Operation, 0)
	for _, row := range rows {
		var op Operation
		if err := decodeStoredOperation(row.Data, row.Key.Name, &op); err != nil {
			return nil, err
		}
		if certID == "" || op.CertID == certID {
			out = append(out, sanitizeOperationForRead(op))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].StartedAt.Equal(out[j].StartedAt) {
			return out[i].StartedAt.After(out[j].StartedAt)
		}
		return out[i].OperationID > out[j].OperationID
	})
	return out, nil
}

// GetOperation returns one persisted operation by its operation ID.
func (m *Manager) GetOperation(ctx context.Context, operationID string) (Operation, error) {
	var op Operation
	if err := readStoredOperation(ctx, m.ledgerFor(ctx), operationID, &op); err != nil {
		return Operation{}, err
	}
	return sanitizeOperationForRead(op), nil
}

func sanitizeOperationForRead(op Operation) Operation {
	// Never expose raw private keys via operation history APIs.
	op.Order.releaseMaterial()
	op.DNSRecords = slices.Clone(op.DNSRecords)
	for i := range op.DNSRecords {
		op.DNSRecords[i].Value = ""
		op.DNSRecords[i].CleanupClaim = ""
		op.DNSRecords[i].Metadata = nil
	}
	if op.Candidate != nil {
		cp := *op.Candidate
		cp.KeyPEM = nil
		op.Candidate = &cp
	}
	return op
}

func (m *Manager) pruneOperations(ctx context.Context) error {
	settings, err := m.GetSettings(ctx)
	if err != nil {
		return err
	}
	if int64(settings.History.RetainDays) > math.MaxInt64/int64(24*time.Hour) {
		return ErrValidation
	}
	retain := time.Duration(settings.History.RetainDays) * 24 * time.Hour
	maxOperations := settings.History.MaxOperations
	rows, err := m.ledgerFor(ctx).List(ctx, CollOperations)
	if err != nil {
		return err
	}
	byCert := make(map[string][]Operation)
	for _, row := range rows {
		var op Operation
		if err := decodeStoredOperation(row.Data, row.Key.Name, &op); err != nil {
			return err
		}
		// Never prune active or unconfirmed/candidate operations needed for recovery.
		if isProtectedOperation(op) {
			continue
		}
		byCert[op.CertID] = append(byCert[op.CertID], op)
	}
	cutoff := m.now().Add(-retain)
	for _, ops := range byCert {
		sort.Slice(ops, func(i, j int) bool { return ops[i].StartedAt.After(ops[j].StartedAt) })
		for i, op := range ops {
			if (maxOperations > 0 && i >= maxOperations) || (retain > 0 && !op.FinishedAt.IsZero() && op.FinishedAt.Before(cutoff)) {
				if err := m.withTx(ctx, func(tx *storeTx) error {
					if err := tx.Fence(ctx, "cert:"+op.CertID); err != nil {
						return err
					}
					var latest Operation
					err := readStoredOperation(ctx, tx, op.OperationID, &latest)
					if errors.Is(err, ErrNotFound) {
						return nil
					}
					if err != nil {
						return err
					}
					if latest.CertID != op.CertID || latest.Dispatch != op.Dispatch || isProtectedOperation(latest) {
						return nil
					}
					var rec CertificateRecord
					err = readStoredCertificate(ctx, tx, op.CertID, &rec)
					if err != nil && !errors.Is(err, ErrNotFound) {
						return err
					}
					if err == nil && rec.LastOperationID == op.OperationID {
						return nil
					}
					return tx.Delete(ctx, CollOperations, op.OperationID)
				}); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func isProtectedOperation(op Operation) bool {
	if isActiveOperationState(op.State) || op.State == StatePending || op.Candidate != nil || op.hasUnresolvedOrder() || op.ReconcileRequired {
		return true
	}
	for _, r := range op.DNSRecords {
		if r.CleanupStatus == "pending" || r.CleanupStatus == "cleanup_pending" {
			return true
		}
	}
	return false
}
