package fastcert

import (
	"context"
	"errors"
	"fmt"
	"reflect"

	"github.com/fastabc/fastkit/objstore"
)

// configureStorage binds optional coordination at construction, before any
// goroutine can use the store. A native lease must fence its own writes.
func (m *Manager) configureStorage() error {
	if nilStore(m.store) {
		return fmt.Errorf("%w: store cannot be nil", ErrValidation)
	}
	if m.storeScope == "" {
		m.storeScope = objstore.DefaultScope
	}
	if err := (objstore.Key{Scope: m.storeScope, Kind: CollCerts, Name: "check"}).Validate(); err != nil {
		return fmt.Errorf("%w: invalid store scope", ErrValidation)
	}
	if m.leaseStoreSet && m.leaseStore == nil {
		return nil // explicitly disabled
	}
	if m.leaseStoreSet && nilStore(m.leaseStore) {
		return fmt.Errorf("%w: explicit lease store is a nil pointer", ErrValidation)
	}
	ls, ok := objstore.LeaseStoreOf(m.store)
	if !ok {
		return nil
	}
	if nilStore(ls) {
		return fmt.Errorf("%w: native lease store is nil", ErrValidation)
	}
	if !m.leaseStoreSet {
		m.leaseStore, m.leaseStoreNative = ls, true
		return nil
	}
	a, b := reflect.ValueOf(m.leaseStore), reflect.ValueOf(ls)
	if a.Type() == b.Type() {
		// Never silently downgrade a potentially native coordinator to
		// unfenced writes because its concrete value cannot be compared.
		if !a.Comparable() || !b.Comparable() {
			return fmt.Errorf("%w: cannot identify explicit lease store; omit WithLeaseStore for native coordination or pass a comparable coordinator", ErrValidation)
		}
		m.leaseStoreNative = a.Equal(b)
	}
	return nil
}

func nilStore(s any) bool {
	v := reflect.ValueOf(s)
	return !v.IsValid() || (v.Kind() == reflect.Pointer && v.IsNil())
}

// A host may pass one callback context to several Managers, including nested
// maintenance callbacks. Only the Manager owning a lease may use its store.
type fencedStoreContextKey struct{ owner *Manager }

func (m *Manager) withFencedStore(ctx context.Context, st objstore.Store) context.Context {
	if st == nil {
		return ctx
	}
	return context.WithValue(ctx, fencedStoreContextKey{owner: m}, st)
}

func (m *Manager) storeFor(ctx context.Context) objstore.Store {
	if ctx != nil {
		if st, ok := ctx.Value(fencedStoreContextKey{owner: m}).(objstore.Store); ok && st != nil {
			return st
		}
	}
	return m.store
}

func (m *Manager) ledgerFor(ctx context.Context) storeAdapter {
	return storeAdapter{store: m.storeFor(ctx), scope: m.storeScope}
}

type ledgerGetter interface {
	Get(ctx context.Context, collection, id string) (objstore.Object, error)
}

type ledgerLister interface {
	List(ctx context.Context, collection string) ([]objstore.Object, error)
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

func (a storeAdapter) List(ctx context.Context, collection string) ([]objstore.Object, error) {
	return a.ListPrefix(ctx, collection, "")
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
