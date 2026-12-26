package fastcert

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/fastabc/fastkit/objstore"
)

// CertificateActivity is a read-only observation, not authority to start,
// reset or cancel a run. Activity is independent of the serving generation.
type CertificateActivity struct {
	Activity string // idle, active, attention or unavailable
	RunState string // empty if no run or its identity could not be verified
	RenewAt  time.Time
}

// Decode only inputs to policy and status; do not materialize order keys,
// challenge tokens, candidate chains or logs to draw a list row.
type observedRun struct {
	OperationID string    `json:"operation_id"`
	CertID      string    `json:"cert_id"`
	State       string    `json:"state"`
	Deadline    time.Time `json:"deadline"`
	RetryAt     time.Time `json:"retry_at"`
	Candidate   *struct{} `json:"candidate"`
	Order       struct {
		Ordering   bool   `json:"ordering"`
		Finalizing bool   `json:"finalizing"`
		Location   string `json:"location"`
	} `json:"order"`
}

func (m *Manager) observeCertificate(rec CertificateRecord, prev observedRun, now time.Time) CertificateActivity {
	result := CertificateActivity{Activity: "idle"}
	if rec.LastRunID != "" {
		if rec.LastRunID != prev.OperationID || prev.CertID != rec.ID {
			return CertificateActivity{Activity: "unavailable"}
		}
		switch prev.State {
		case StateAccepted, StateIssuing, StateCandidate, StateDeploying:
			result.Activity = "active"
		case StateIssueFailed, StateDeployFailed, StateUnknown:
			result.Activity = "attention"
		case StateAdopted, StateSuperseded:
		default:
			return CertificateActivity{Activity: "unavailable"}
		}
		result.RunState = prev.State
	}
	// Reuse the authoritative renewal policy, including the actual serving
	// chain lifetime. This reduced operation never escapes the read model.
	op := Operation{State: prev.State, Deadline: prev.Deadline, RetryAt: prev.RetryAt}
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

// LatestActivities returns one observation per input in the same order. For
// custom stores Get is sufficient; stores with GetMany can read 100 IDs at a
// time. A missing or foreign operation produces "unavailable", never idle.
func (m *Manager) LatestActivities(ctx context.Context, certs []CertificateRecord) ([]CertificateActivity, error) {
	out := make([]CertificateActivity, 0, len(certs))
	now := m.now()
	for chunk := range slices.Chunk(certs, 100) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		ids := make([]string, 0, len(chunk))
		want := make(map[string]bool, len(chunk))
		for _, rec := range chunk {
			if rec.LastRunID != "" && !want[rec.LastRunID] {
				want[rec.LastRunID] = true
				ids = append(ids, rec.LastRunID)
			}
		}
		found := make(map[string]observedRun, len(ids))
		if len(ids) != 0 {
			rows, err := getBatch(ctx, m.store, m.storeScope, CollOperations, ids)
			if err != nil {
				return nil, err
			}
			for _, row := range rows {
				if row.Key.Normalized().Scope != m.storeScope || row.Key.Kind != CollOperations || !want[row.Key.Name] {
					return nil, ErrConflict
				}
				delete(want, row.Key.Name) // rejects duplicate and out-of-request rows
				var op observedRun
				if unmarshalJSON(row.Data, &op) == nil && op.OperationID == row.Key.Name {
					found[row.Key.Name] = op
				}
			}
		}
		for _, rec := range chunk {
			out = append(out, m.observeCertificate(rec, found[rec.LastRunID], now))
		}
	}
	return out, nil
}

func getBatch(ctx context.Context, s objstore.Store, scope, collection string, ids []string) ([]objstore.Object, error) {
	if b, ok := s.(BatchGetter); ok {
		keys := make([]objstore.Key, len(ids))
		for i, id := range ids {
			keys[i] = objstore.Key{Scope: scope, Kind: collection, Name: id}
		}
		rows, err := b.GetMany(ctx, keys)
		if err != nil {
			return nil, translateStoreErr(err)
		}
		return rows, nil
	}
	adapter := storeAdapter{store: s, scope: scope}
	return collectBatch(ctx, ids, func(id string) (objstore.Object, error) { return adapter.Get(ctx, collection, id) })
}

func collectBatch(ctx context.Context, ids []string, get func(string) (objstore.Object, error)) ([]objstore.Object, error) {
	out := make([]objstore.Object, 0, len(ids))
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		r, err := get(id)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}
