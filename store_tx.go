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
	case errors.Is(err, objstore.ErrConflict):
		return errors.Join(ErrConflict, err)
	case errors.Is(err, objstore.ErrInvalidKey):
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
	store  objstore.Store
	scope  string
	reads  map[objstore.Key]int64
	listed map[objstore.Key]int64
	writes map[objstore.Key]txWrite
	fences map[objstore.Key]struct{}
}

func newStoreTx(store objstore.Store, scope string) *storeTx {
	return &storeTx{
		store:  store,
		scope:  scope,
		reads:  make(map[objstore.Key]int64),
		listed: make(map[objstore.Key]int64),
		writes: make(map[objstore.Key]txWrite),
		fences: make(map[objstore.Key]struct{}),
	}
}

func (tx *storeTx) key(collection, id string) objstore.Key {
	return objstore.Key{Scope: tx.scope, Kind: collection, Name: id}
}

// Fence serializes concurrent transactions targeting the same logical entity
// by reading and atomically bumping a dedicated fence object on commit.
func (tx *storeTx) Fence(ctx context.Context, fenceKey string) error {
	sum := sha256.Sum256([]byte(fenceKey))
	fk := objstore.Key{Scope: tx.scope, Kind: CollFences, Name: hex.EncodeToString(sum[:16])}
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

func (tx *storeTx) buildChanges() []objstore.Change {
	if len(tx.writes) == 0 {
		return nil
	}
	changes := make([]objstore.Change, 0, len(tx.fences)+len(tx.writes)+len(tx.reads))
	for fk := range tx.fences {
		changes = append(changes, objstore.Change{
			Object: objstore.Object{Key: fk, Revision: tx.reads[fk], Data: []byte("1")},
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
	return changes
}

func (tx *storeTx) checkReadSet(ctx context.Context) error {
	if len(tx.reads) == 0 {
		return nil
	}
	changes := make([]objstore.Change, 0, len(tx.reads))
	for k, rev := range tx.reads {
		changes = append(changes, objstore.Change{CheckOnly: true, Object: objstore.Object{Key: k, Revision: rev}})
	}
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
	_, err := tx.store.Apply(ctx, changes)
	return translateStoreErr(err)
}

func (m *Manager) ledger() storeAdapter {
	return storeAdapter{store: m.store, scope: m.storeScope}
}

func (m *Manager) withTx(ctx context.Context, fn func(tx *storeTx) error) error {
	var lastErr error
	bo := syncx.Backoff{
		Base: 500 * time.Microsecond,
		Max:  15 * time.Millisecond,
	}
	for attempt := range maxTxAttempts {
		if err := ctx.Err(); err != nil {
			return err
		}
		tx := newStoreTx(m.store, m.storeScope)
		if err := fn(tx); err != nil {
			return err
		}
		changes := tx.buildChanges()
		if len(changes) == 0 {
			return nil
		}
		_, err := m.store.Apply(ctx, changes)
		if err == nil {
			return nil
		}
		if errors.Is(err, objstore.ErrCommitUncertain) {
			return translateStoreErr(err)
		}
		if errors.Is(err, objstore.ErrConflict) && !objstore.IsNotFenced(err) {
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

// NewReadOnlyStore wraps inner so every mutating and lease operation fails closed
// with ErrForbidden while read and watch operations continue normally.
func NewReadOnlyStore(inner objstore.Store) objstore.Store {
	if inner == nil {
		return nil
	}
	return &readOnlyStore{inner: inner}
}

type readOnlyStore struct {
	inner objstore.Store
}

var (
	_ objstore.Store         = (*readOnlyStore)(nil)
	_ objstore.MetaLister    = (*readOnlyStore)(nil)
	_ objstore.ResumeWatcher = (*readOnlyStore)(nil)
)

func (r *readOnlyStore) Get(ctx context.Context, key objstore.Key) (objstore.Object, error) {
	return r.inner.Get(ctx, key)
}
func (r *readOnlyStore) List(ctx context.Context, rng objstore.Range) ([]objstore.Object, error) {
	return r.inner.List(ctx, rng)
}
func (r *readOnlyStore) ListMeta(ctx context.Context, rng objstore.Range) ([]objstore.ObjectMeta, error) {
	return objstore.ListMeta(ctx, r.inner, rng)
}
func (r *readOnlyStore) View(ctx context.Context, ranges []objstore.Range) (objstore.View, error) {
	return r.inner.View(ctx, ranges)
}
func (r *readOnlyStore) Watch(ctx context.Context, ranges ...objstore.Range) (<-chan objstore.RevisionBatch, error) {
	return r.inner.Watch(ctx, ranges...)
}
func (r *readOnlyStore) WatchFrom(ctx context.Context, afterRevision int64, ranges ...objstore.Range) (<-chan objstore.RevisionBatch, error) {
	return objstore.WatchFrom(ctx, r.inner, afterRevision, ranges...)
}
func (r *readOnlyStore) Put(context.Context, objstore.Object) (objstore.Object, error) {
	return objstore.Object{}, ErrForbidden
}
func (r *readOnlyStore) Create(context.Context, objstore.Object) (objstore.Object, error) {
	return objstore.Object{}, ErrForbidden
}
func (r *readOnlyStore) Delete(context.Context, objstore.Key) error { return ErrForbidden }
func (r *readOnlyStore) DeleteIfRevision(context.Context, objstore.Key, int64) error {
	return ErrForbidden
}
func (r *readOnlyStore) DeleteBatch(context.Context, []objstore.Key) (int, error) {
	return 0, ErrForbidden
}
func (r *readOnlyStore) Apply(context.Context, []objstore.Change) (int64, error) {
	return 0, ErrForbidden
}
func (r *readOnlyStore) GrantLease(context.Context, time.Duration) (objstore.LeaseID, error) {
	return 0, ErrForbidden
}
func (r *readOnlyStore) KeepAlive(context.Context, objstore.LeaseID) error   { return ErrForbidden }
func (r *readOnlyStore) RevokeLease(context.Context, objstore.LeaseID) error { return ErrForbidden }
func (r *readOnlyStore) PutWithLease(context.Context, objstore.Object, objstore.LeaseID) (objstore.Object, error) {
	return objstore.Object{}, ErrForbidden
}
func (r *readOnlyStore) CreateWithLease(context.Context, objstore.Object, objstore.LeaseID) (objstore.Object, error) {
	return objstore.Object{}, ErrForbidden
}
func (r *readOnlyStore) Fenced(source objstore.FenceTokenSource) objstore.Store {
	return &readOnlyStore{inner: r.inner.Fenced(source)}
}
