package fastcert

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/fastabc/fastkit/objstore"
	"github.com/fastabc/fastkit/syncx"
)

const maxTxAttempts = 64

type fencedStoreContextKey struct{}

func withFencedStore(ctx context.Context, st objstore.Store) context.Context {
	if st == nil {
		return ctx
	}
	return context.WithValue(ctx, fencedStoreContextKey{}, st)
}

func (m *Manager) storeFor(ctx context.Context) objstore.Store {
	if ctx != nil {
		if st, ok := ctx.Value(fencedStoreContextKey{}).(objstore.Store); ok && st != nil {
			return st
		}
	}
	return m.store
}

func (m *Manager) ledgerFor(ctx context.Context) storeAdapter {
	return storeAdapter{store: m.storeFor(ctx), scope: m.storeScope}
}

const maxInlineVersionPrunes = 32

func (m *Manager) maxBatchDeletes(reserved int) int {
	limit := objstore.MaxTransactionChanges(m.store)
	if limit <= 0 {
		return maxInlineVersionPrunes
	}
	avail := limit - reserved
	if avail < 1 {
		return 1
	}
	return min(avail, maxInlineVersionPrunes)
}

type ledgerReader interface {
	Get(ctx context.Context, collection, id string) (objstore.Object, error)
	List(ctx context.Context, collection string) ([]objstore.Object, error)
	ListMeta(ctx context.Context, collection string) ([]objstore.ObjectMeta, error)
}

type ledgerWriter interface {
	Put(ctx context.Context, collection, id string, data []byte) error
}

// storeAdapter exposes collection/id helpers bound to Manager's objstore.Store
// and scope while translating objstore sentinels into fastcert domain errors.
type storeAdapter struct {
	store objstore.Store
	scope string
}

func (a storeAdapter) key(collection, id string) objstore.Key {
	return objstore.Key{Scope: a.scope, Kind: collection, Name: id}
}

func (a storeAdapter) rng(collection string) objstore.Range {
	return objstore.Range{Scope: a.scope, Kind: collection}
}

func (a storeAdapter) Get(ctx context.Context, collection, id string) (objstore.Object, error) {
	obj, err := a.store.Get(ctx, a.key(collection, id))
	if err != nil {
		return objstore.Object{}, translateStoreErr(err)
	}
	return obj, nil
}

func (a storeAdapter) Put(ctx context.Context, collection, id string, data []byte) error {
	_, err := a.store.Put(ctx, objstore.Object{Key: a.key(collection, id), Data: data})
	return translateStoreErr(err)
}

func (a storeAdapter) Delete(ctx context.Context, collection, id string) error {
	return translateStoreErr(a.store.Delete(ctx, a.key(collection, id)))
}

func (a storeAdapter) List(ctx context.Context, collection string) ([]objstore.Object, error) {
	objs, err := a.store.List(ctx, a.rng(collection))
	if err != nil {
		return nil, translateStoreErr(err)
	}
	return objs, nil
}

func (a storeAdapter) ListPrefix(ctx context.Context, collection, prefix string) ([]objstore.Object, error) {
	objs, err := a.store.List(ctx, objstore.Range{Scope: a.scope, Kind: collection, NamePrefix: prefix})
	if err != nil {
		return nil, translateStoreErr(err)
	}
	return objs, nil
}

func (a storeAdapter) ListMeta(ctx context.Context, collection string) ([]objstore.ObjectMeta, error) {
	metas, err := objstore.ListMeta(ctx, a.store, a.rng(collection))
	if err != nil {
		return nil, translateStoreErr(err)
	}
	return metas, nil
}

func translateStoreErr(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, objstore.ErrNotFound):
		return errors.Join(ErrNotFound, err)
	case errors.Is(err, objstore.ErrCommitUncertain):
		return errors.Join(ErrCommitPending, err)
	case errors.Is(err, objstore.ErrReadOnly):
		return errors.Join(ErrForbidden, err)
	case errors.Is(err, objstore.ErrFenceRejected):
		return errors.Join(ErrConflict, err)
	case errors.Is(err, objstore.ErrConflict):
		return errors.Join(ErrConflict, err)
	case errors.Is(err, objstore.ErrInvalidKey), errors.Is(err, objstore.ErrTransactionTooLarge):
		return errors.Join(ErrValidation, err)
	default:
		return err
	}
}

type txWrite struct {
	data []byte
	del  bool
}

// storeTx buffers reads, fences, and mutations for one optimistic CAS
// transaction committed atomically via objstore.Store.Apply.
type storeTx struct {
	store        objstore.Store
	scope        string
	reads        map[objstore.Key]int64
	listed       map[objstore.Key]int64
	writes       map[objstore.Key]txWrite
	fences       map[objstore.Key]struct{}
	deleteFences map[objstore.Key]struct{}
}

func newStoreTx(store objstore.Store, scope string) *storeTx {
	return &storeTx{
		store:        store,
		scope:        scope,
		reads:        make(map[objstore.Key]int64),
		listed:       make(map[objstore.Key]int64),
		writes:       make(map[objstore.Key]txWrite),
		fences:       make(map[objstore.Key]struct{}),
		deleteFences: make(map[objstore.Key]struct{}),
	}
}

func (tx *storeTx) key(collection, id string) objstore.Key {
	return objstore.Key{Scope: tx.scope, Kind: collection, Name: id}
}

func (tx *storeTx) fenceObjectKey(fenceKey string) objstore.Key {
	sum := sha256.Sum256([]byte(fenceKey))
	return objstore.Key{Scope: tx.scope, Kind: CollFences, Name: hex.EncodeToString(sum[:16])}
}

// Fence serializes concurrent transactions targeting the same logical entity
// by reading and atomically bumping a dedicated fence object on commit.
func (tx *storeTx) Fence(ctx context.Context, fenceKey string) error {
	fk := tx.fenceObjectKey(fenceKey)
	if _, seen := tx.reads[fk]; !seen {
		obj, err := tx.store.Get(ctx, fk)
		if errors.Is(err, objstore.ErrNotFound) {
			tx.reads[fk] = 0
		} else if err != nil {
			return translateStoreErr(err)
		} else {
			tx.reads[fk] = obj.Revision
		}
	}
	tx.fences[fk] = struct{}{}
	return nil
}

// DeleteFence marks a fenced entity's fence object for CAS deletion on commit
// (instead of bumping it) so deleted certificates do not leave permanent tombstones.
func (tx *storeTx) DeleteFence(ctx context.Context, fenceKey string) error {
	if err := tx.Fence(ctx, fenceKey); err != nil {
		return err
	}
	tx.deleteFences[tx.fenceObjectKey(fenceKey)] = struct{}{}
	return nil
}

func (tx *storeTx) Get(ctx context.Context, collection, id string) (objstore.Object, error) {
	k := tx.key(collection, id)
	if w, ok := tx.writes[k]; ok {
		if w.del {
			return objstore.Object{}, ErrNotFound
		}
		return objstore.Object{Key: k, Data: append([]byte(nil), w.data...)}, nil
	}
	obj, err := tx.store.Get(ctx, k)
	if errors.Is(err, objstore.ErrNotFound) {
		if _, seen := tx.reads[k]; !seen {
			tx.reads[k] = 0
		}
		return objstore.Object{}, translateStoreErr(err)
	}
	if err != nil {
		return objstore.Object{}, translateStoreErr(err)
	}
	if _, seen := tx.reads[k]; !seen {
		tx.reads[k] = obj.Revision
	}
	return obj, nil
}

func (tx *storeTx) Put(_ context.Context, collection, id string, data []byte) error {
	k := tx.key(collection, id)
	tx.writes[k] = txWrite{data: append([]byte(nil), data...)}
	return nil
}

func (tx *storeTx) Delete(_ context.Context, collection, id string) error {
	k := tx.key(collection, id)
	tx.writes[k] = txWrite{del: true}
	return nil
}

func (tx *storeTx) List(ctx context.Context, collection string) ([]objstore.Object, error) {
	return tx.ListPrefix(ctx, collection, "")
}

func (tx *storeTx) ListPrefix(ctx context.Context, collection, prefix string) ([]objstore.Object, error) {
	objs, err := tx.store.List(ctx, objstore.Range{Scope: tx.scope, Kind: collection, NamePrefix: prefix})
	if err != nil {
		return nil, translateStoreErr(err)
	}
	byKey := make(map[objstore.Key]objstore.Object, len(objs))
	for _, obj := range objs {
		if _, seen := tx.reads[obj.Key]; !seen {
			if _, seenList := tx.listed[obj.Key]; !seenList {
				tx.listed[obj.Key] = obj.Revision
			}
		}
		byKey[obj.Key] = obj
	}
	for k, w := range tx.writes {
		if k.Scope != tx.scope || k.Kind != collection {
			continue
		}
		if prefix != "" && (len(k.Name) < len(prefix) || k.Name[:len(prefix)] != prefix) {
			continue
		}
		if w.del {
			delete(byKey, k)
		} else {
			byKey[k] = objstore.Object{Key: k, Data: append([]byte(nil), w.data...)}
		}
	}
	out := make([]objstore.Object, 0, len(byKey))
	for _, obj := range byKey {
		out = append(out, obj)
	}
	objstore.SortObjects(out)
	return out, nil
}

func (tx *storeTx) ListMeta(ctx context.Context, collection string) ([]objstore.ObjectMeta, error) {
	metas, err := objstore.ListMeta(ctx, tx.store, objstore.Range{Scope: tx.scope, Kind: collection})
	if err != nil {
		return nil, translateStoreErr(err)
	}
	return metas, nil
}

func sortChanges(changes []objstore.Change) {
	sort.Slice(changes, func(i, j int) bool {
		a, b := changes[i].Object.Key, changes[j].Object.Key
		if a.Scope != b.Scope {
			return a.Scope < b.Scope
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Name < b.Name
	})
}

func (tx *storeTx) buildChanges(verifyReads bool) []objstore.Change {
	if len(tx.writes) == 0 && len(tx.deleteFences) == 0 {
		if !verifyReads || len(tx.reads) == 0 {
			return nil
		}
		changes := make([]objstore.Change, 0, len(tx.reads))
		for k, rev := range tx.reads {
			changes = append(changes, objstore.Change{CheckOnly: true, Object: objstore.Object{Key: k, Revision: rev}})
		}
		sortChanges(changes)
		return changes
	}
	changes := make([]objstore.Change, 0, len(tx.fences)+len(tx.writes)+len(tx.reads))
	for fk := range tx.fences {
		rev := tx.reads[fk]
		if _, del := tx.deleteFences[fk]; del {
			if rev > 0 {
				changes = append(changes, objstore.Change{Delete: true, Object: objstore.Object{Key: fk, Revision: rev}})
			} else {
				changes = append(changes, objstore.Change{CheckOnly: true, Object: objstore.Object{Key: fk, Revision: 0}})
			}
			continue
		}
		changes = append(changes, objstore.Change{
			Object: objstore.Object{Key: fk, Revision: rev, Data: []byte("1")},
		})
	}
	for k, w := range tx.writes {
		if _, isFence := tx.fences[k]; isFence {
			continue
		}
		rev, observed := tx.reads[k]
		if !observed {
			rev, observed = tx.listed[k]
		}
		if w.del {
			switch {
			case observed && rev > 0:
				changes = append(changes, objstore.Change{Delete: true, Object: objstore.Object{Key: k, Revision: rev}})
			case observed && rev == 0:
				changes = append(changes, objstore.Change{CheckOnly: true, Object: objstore.Object{Key: k, Revision: 0}})
			default:
				changes = append(changes, objstore.Change{Delete: true, Unconditional: true, Object: objstore.Object{Key: k}})
			}
			continue
		}
		if observed {
			changes = append(changes, objstore.Change{Object: objstore.Object{Key: k, Revision: rev, Data: w.data}})
		} else {
			changes = append(changes, objstore.Change{Unconditional: true, Object: objstore.Object{Key: k, Data: w.data}})
		}
	}
	for k, rev := range tx.reads {
		if _, written := tx.writes[k]; written {
			continue
		}
		if _, isFence := tx.fences[k]; isFence {
			continue
		}
		changes = append(changes, objstore.Change{CheckOnly: true, Object: objstore.Object{Key: k, Revision: rev}})
	}
	sortChanges(changes)
	return changes
}

func (m *Manager) ledger() storeAdapter {
	return storeAdapter{store: m.store, scope: m.storeScope}
}

func (m *Manager) withTx(ctx context.Context, fn func(tx *storeTx) error) error {
	return m.runTx(ctx, false, fn)
}

func (m *Manager) withReadCheck(ctx context.Context, fn func(tx *storeTx) error) error {
	return m.runTx(ctx, true, fn)
}

func (m *Manager) runTx(ctx context.Context, verifyReads bool, fn func(tx *storeTx) error) error {
	var lastErr error
	bo := syncx.Backoff{
		Base: 500 * time.Microsecond,
		Max:  15 * time.Millisecond,
	}
	st := m.storeFor(ctx)
	for attempt := range maxTxAttempts {
		if err := ctx.Err(); err != nil {
			return err
		}
		tx := newStoreTx(st, m.storeScope)
		if err := fn(tx); err != nil {
			return err
		}
		changes := tx.buildChanges(verifyReads)
		if len(changes) == 0 {
			return nil
		}
		_, err := st.Apply(ctx, changes)
		if err == nil {
			return nil
		}
		if errors.Is(err, objstore.ErrCommitUncertain) {
			return translateStoreErr(err)
		}
		if errors.Is(err, objstore.ErrConflict) && !objstore.IsFenceRejected(err) {
			lastErr = err
			if attempt+1 < maxTxAttempts {
				if sleepErr := bo.Wait(ctx); sleepErr != nil {
					return sleepErr
				}
			}
			continue
		}
		return translateStoreErr(err)
	}
	return fmt.Errorf("%w: transaction contention after %d attempts: %w", ErrConflict, maxTxAttempts, lastErr)
}
