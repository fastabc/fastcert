package fastcert

import (
	"context"
	"errors"
	"time"

	"github.com/fastabc/fastkit/objstore"
)

// Both challenge records share Expires. A malformed record gets the original
// five-minute grace period; deleting by observed revision protects a concurrent
// renewal or replacement even when the old body cannot be decoded.
func (m *Manager) pruneChallenges(ctx context.Context, collection string) error {
	rows, err := m.ledgerFor(ctx).List(ctx, collection)
	if err != nil {
		return err
	}
	now := m.now()
	for _, row := range rows {
		var lifetime struct {
			Expires time.Time `json:"expires"`
		}
		if err := unmarshalJSON(row.Data, &lifetime); err != nil || lifetime.Expires.IsZero() {
			if now.Sub(row.UpdatedAt) <= 5*time.Minute {
				continue
			}
		} else if now.Before(lifetime.Expires) {
			continue
		}
		if err := m.deleteChallengeRevision(ctx, collection, row.Key.Name, row.Revision); err != nil {
			return err
		}
	}
	return nil
}

func (m *Manager) deleteChallengeRevision(ctx context.Context, collection, id string, revision int64) error {
	ledger := m.ledgerFor(ctx)
	err := ledger.store.DeleteIfRevision(ctx, ledger.key(collection, id), revision)
	// Another maintenance pass removed it, or issuance installed a newer
	// revision. Do not confuse either condition with lease loss or uncertain durability.
	switch {
	case objstore.IsFenceRejected(err), errors.Is(err, objstore.ErrCommitUncertain):
		return translateStoreErr(err)
	case errors.Is(err, objstore.ErrNotFound), errors.Is(err, objstore.ErrConflict):
		return nil
	default:
		return translateStoreErr(err)
	}
}
