package fastcert

import (
	"context"
	"errors"
	"slices"
	"time"
)

// CertificateActivity is a read-only observation, not authority to start,
// reset or cancel a run. Activity is independent of the serving generation.
type CertificateActivity struct {
	Activity       string // idle, active, attention or unavailable
	OperationState string // empty if no run or its identity could not be verified
	RenewAt        time.Time
}

// Decode only inputs to policy and status; do not materialize order keys,
// challenge tokens, candidate chains or logs to draw a list row.
type observedOperation struct {
	OperationID       string    `json:"operation_id"`
	CertID            string    `json:"cert_id"`
	State             string    `json:"state"`
	Deadline          time.Time `json:"deadline"`
	RetryAt           time.Time `json:"retry_at"`
	ReconcileRequired bool      `json:"reconcile_required"`
	Candidate         *struct{} `json:"candidate"`
	Order             struct {
		Ordering   bool   `json:"ordering"`
		Finalizing bool   `json:"finalizing"`
		Location   string `json:"location"`
	} `json:"order"`
}

func (m *Manager) observeCertificate(rec CertificateRecord, prev observedOperation, now time.Time) CertificateActivity {
	result := CertificateActivity{Activity: ActivityIdle}
	if rec.LastOperationID != "" {
		if rec.LastOperationID != prev.OperationID || prev.CertID != rec.ID {
			return CertificateActivity{Activity: ActivityUnavailable}
		}
		switch prev.State {
		case StateAccepted, StateIssuing, StateCandidate, StateDeploying:
			result.Activity = ActivityActive
		case StateIssueFailed, StateDeployFailed, StateUnknown:
			result.Activity = ActivityAttention
		case StateAdopted, StateSuperseded:
		default:
			return CertificateActivity{Activity: ActivityUnavailable}
		}
		result.OperationState = prev.State
	}
	// Reuse the authoritative renewal policy, including the actual serving
	// chain lifetime. This reduced operation never escapes the read model.
	op := Operation{State: prev.State, Deadline: prev.Deadline, RetryAt: prev.RetryAt, ReconcileRequired: prev.ReconcileRequired}
	op.Order.Ordering, op.Order.Finalizing, op.Order.Location = prev.Order.Ordering, prev.Order.Finalizing, prev.Order.Location
	if prev.Candidate != nil {
		op.Candidate = &CertificateBundle{}
	}
	decision, err := m.renewalDecision(rec, op, RenewalOptions{Automatic: rec.AutoRenew}, now)
	if err == nil {
		result.RenewAt = decision.RenewAt
	}
	return result
}

// LatestActivities returns one observation per input in the same order using
// individual lookups deduplicated within chunks of up to 100 records.
// A missing or foreign operation produces ActivityUnavailable, never ActivityIdle.
func (m *Manager) LatestActivities(ctx context.Context, certs []CertificateRecord) ([]CertificateActivity, error) {
	out := make([]CertificateActivity, 0, len(certs))
	now := m.now()
	for chunk := range slices.Chunk(certs, 100) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		ids := make([]string, 0, len(chunk))
		seen := make(map[string]bool, len(chunk))
		for _, rec := range chunk {
			if rec.LastOperationID != "" && !seen[rec.LastOperationID] {
				seen[rec.LastOperationID] = true
				ids = append(ids, rec.LastOperationID)
			}
		}
		found := make(map[string]observedOperation, len(ids))
		if len(ids) != 0 {
			adapter := storeAdapter{store: m.storeFor(ctx), scope: m.storeScope}
			for _, id := range ids {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				row, err := adapter.Get(ctx, CollOperations, id)
				if errors.Is(err, ErrNotFound) {
					continue
				}
				if err != nil {
					return nil, err
				}
				if row.Key.Normalized().Scope != m.storeScope || row.Key.Kind != CollOperations || row.Key.Name != id {
					return nil, ErrConflict
				}
				var op observedOperation
				if unmarshalJSON(row.Data, &op) == nil && op.OperationID == id {
					found[id] = op
				}
			}
		}
		for _, rec := range chunk {
			out = append(out, m.observeCertificate(rec, found[rec.LastOperationID], now))
		}
	}
	return out, nil
}
