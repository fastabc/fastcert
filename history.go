package fastcert

import (
	"context"
	"sort"
	"time"
)

// HistoryConfig bounds retained operation history per certificate.
type HistoryConfig struct {
	RetainDays int `json:"retain_days,omitempty" yaml:"retain_days,omitempty"`
	MaxRuns    int `json:"max_runs_per_cert,omitempty" yaml:"max_runs_per_cert,omitempty"`
}

// ListRuns returns persisted operations for certID sorted newest-first.
func (m *Manager) ListRuns(ctx context.Context, certID string) ([]Operation, error) {
	rows, err := m.store.List(ctx, CollOperations)
	if err != nil {
		return nil, err
	}
	out := make([]Operation, 0)
	for _, row := range rows {
		var op Operation
		if err := unmarshalJSON(row.Data, &op); err != nil {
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

// GetRun returns one persisted operation by its operation ID.
func (m *Manager) GetRun(ctx context.Context, runID string) (Operation, error) {
	var op Operation
	if err := getJSON(ctx, m.store, CollOperations, runID, &op); err != nil {
		return Operation{}, err
	}
	return sanitizeOperationForRead(op), nil
}

func sanitizeOperationForRead(op Operation) Operation {
	// Never expose raw private keys via operation history APIs.
	op.Order.KeyPEM = nil
	if op.Candidate != nil {
		cp := *op.Candidate
		cp.KeyPEM = nil
		op.Candidate = &cp
	}
	return op
}

func (m *Manager) pruneRuns(ctx context.Context) error {
	settings, err := m.GetSettings(ctx)
	if err != nil {
		return err
	}
	retain := time.Duration(settings.History.RetainDays) * 24 * time.Hour
	maxRuns := settings.History.MaxRuns
	rows, err := m.store.List(ctx, CollOperations)
	if err != nil {
		return err
	}
	byCert := make(map[string][]Operation)
	for _, row := range rows {
		var op Operation
		if err := unmarshalJSON(row.Data, &op); err != nil {
			continue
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
			if (maxRuns > 0 && i >= maxRuns) || (retain > 0 && !op.FinishedAt.IsZero() && op.FinishedAt.Before(cutoff)) {
				_ = m.store.Delete(ctx, CollOperations, op.OperationID)
			}
		}
	}
	return nil
}

func isProtectedOperation(op Operation) bool {
	switch op.State {
	case StatePending, StateAccepted, StateIssuing, StateCandidate, StateDeploying, StateDeployFailed, StateUnknown:
		return true
	}
	for _, r := range op.DNSRecords {
		if r.CleanupStatus == "pending" || r.CleanupStatus == "cleanup_pending" {
			return true
		}
	}
	return false
}
