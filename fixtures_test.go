package fastcert

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/fastabc/fastkit/objstore"
)

func exactReceipt(req DeployRequest) DeployReceipt {
	return DeployReceipt{OperationID: req.OperationID, Generation: req.Generation, SHA256Fingerprint: req.Bundle.Info.SHA256Fingerprint}
}

func closeIfOpen(ch chan struct{}) {
	select {
	case <-ch:
	default:
		close(ch)
	}
}

func configureTestCert(t *testing.T, m *Manager, id string, autoRenew bool) {
	t.Helper()
	_, err := m.UpsertCertificate(t.Context(), CertificateRecord{
		ID: id, Domains: []string{id + ".example.test"}, CA: CASelfSigned, Enabled: true, AutoRenew: autoRenew,
	})
	if err != nil {
		t.Fatal(err)
	}
}

func (m *Manager) ledger() storeAdapter {
	return storeAdapter{store: m.store, scope: m.storeScope}
}

// Direct writes are test-only for seeding recovery and corruption fixtures;
// production ledger mutations go through storeTx.
func (a storeAdapter) Put(ctx context.Context, collection, id string, data []byte) error {
	_, err := a.store.Put(ctx, objstore.Object{Key: a.key(collection, id), Data: data})
	return translateStoreErr(err)
}

// limitedTxStore advertises a transaction size limit. beforeApply, when set,
// runs once before the next Apply, e.g. to let a competing writer win after
// the callback prepared its mutations; the real store checks stale revisions.
type limitedTxStore struct {
	objstore.Store
	maxChanges  int
	maxObserved atomic.Int32
	beforeApply func()
}

func (s *limitedTxStore) MaxTransactionChanges() int { return s.maxChanges }

func (s *limitedTxStore) Apply(ctx context.Context, changes []objstore.Change) (int64, error) {
	if fn := s.beforeApply; fn != nil {
		s.beforeApply = nil
		fn()
	}
	n := int32(len(changes))
	for {
		cur := s.maxObserved.Load()
		if n <= cur || s.maxObserved.CompareAndSwap(cur, n) {
			break
		}
	}
	if len(changes) > s.maxChanges {
		return 0, objstore.ErrTransactionTooLarge
	}
	return s.Store.Apply(ctx, changes)
}

// hookStore wraps a store with test hooks. Hooks ending in Once run at most
// once; beforeApply runs before every Apply.
type hookStore struct {
	objstore.Store
	onCertGetOnce func()       // after the next successful certificate read
	beforeApply   func()       // before every Apply
	failOnce      func() error // replaces the next Apply when it returns an error
	afterOnce     func()       // after the next successful Apply
	applies       atomic.Int32
}

func (s *hookStore) Get(ctx context.Context, key objstore.Key) (objstore.Object, error) {
	obj, err := s.Store.Get(ctx, key)
	if fn := s.onCertGetOnce; err == nil && key.Kind == CollCerts && fn != nil {
		s.onCertGetOnce = nil
		fn()
	}
	return obj, err
}

func (s *hookStore) Apply(ctx context.Context, changes []objstore.Change) (int64, error) {
	s.applies.Add(1)
	if s.beforeApply != nil {
		s.beforeApply()
	}
	if fn := s.failOnce; fn != nil {
		s.failOnce = nil
		if err := fn(); err != nil {
			return 0, err
		}
	}
	rev, err := s.Store.Apply(ctx, changes)
	if fn := s.afterOnce; err == nil && fn != nil {
		s.afterOnce = nil
		fn()
	}
	return rev, err
}

// changedOperations decodes the operation records written by changes.
func changedOperations(changes []objstore.Change) ([]Operation, error) {
	var ops []Operation
	for _, ch := range changes {
		if ch.Delete || ch.CheckOnly || ch.Object.Key.Kind != CollOperations {
			continue
		}
		var op Operation
		if err := unmarshalJSON(ch.Object.Data, &op); err != nil {
			return nil, err
		}
		ops = append(ops, op)
	}
	return ops, nil
}

type exactCleanupFixture struct {
	calls int
	fail  bool
	last  DNSTarget
}

func (*exactCleanupFixture) Present(context.Context, DNSTarget) error { return nil }

func (p *exactCleanupFixture) CleanUp(_ context.Context, t DNSTarget) error {
	p.calls++
	p.last = t
	if p.fail {
		p.fail = false
		return errors.New("synthetic cleanup failure")
	}
	return nil
}

func (*exactCleanupFixture) ExactCleanup() bool { return true }

func (*exactCleanupFixture) PrepareTarget(_ context.Context, t DNSTarget) (DNSTarget, error) {
	return t, nil
}

func (b *OperationBroker) hasActiveOperation(certID, operationID string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	run, ok := b.active[certID]
	return ok && run.operationID == operationID
}
