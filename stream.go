package fastcert

import (
	"context"
	"slices"
	"sync"
	"time"
)

const (
	operationRingLimit         = 64
	operationRingMaxOperations = 256
)

type operationStreamKey struct {
	certID      string
	operationID string
}

type activeOperation struct {
	operationID string
	cancel      context.CancelFunc
}

// OperationBroker fans out real-time issuance progress events per (certID, operationID)
// and per certID, with a bounded replay ring and cancellation registry.
type OperationBroker struct {
	mu        sync.Mutex
	closed    bool
	nextSub   uint64
	subs      map[operationStreamKey]map[uint64]chan OperationEvent
	certSubs  map[string]map[uint64]chan OperationEvent
	rings     map[operationStreamKey][]OperationEvent
	ringOrder []operationStreamKey
	active    map[string]activeOperation
	runs      sync.WaitGroup
}

// NewOperationBroker creates an in-process OperationBroker.
func NewOperationBroker() *OperationBroker {
	return &OperationBroker{
		subs:     make(map[operationStreamKey]map[uint64]chan OperationEvent),
		certSubs: make(map[string]map[uint64]chan OperationEvent),
		rings:    make(map[operationStreamKey][]OperationEvent),
		active:   make(map[string]activeOperation),
	}
}

// SubscribeCert attaches to live events for any run belonging to certID.
func (b *OperationBroker) SubscribeCert(certID string) (<-chan OperationEvent, func()) {
	b.mu.Lock()
	defer b.mu.Unlock()
	ch := make(chan OperationEvent, 32)
	if b.closed {
		close(ch)
		return ch, func() {}
	}
	b.nextSub++
	id := b.nextSub
	if b.certSubs[certID] == nil {
		b.certSubs[certID] = make(map[uint64]chan OperationEvent)
	}
	b.certSubs[certID][id] = ch
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			b.mu.Lock()
			defer b.mu.Unlock()
			if m, ok := b.certSubs[certID]; ok {
				if sub, exists := m[id]; exists {
					delete(m, id)
					close(sub)
				}
				if len(m) == 0 {
					delete(b.certSubs, certID)
				}
			}
		})
	}
}

// Subscribe attaches to events for (certID, operationID), replaying buffered events first.
func (b *OperationBroker) Subscribe(certID, operationID string) (<-chan OperationEvent, func()) {
	b.mu.Lock()
	defer b.mu.Unlock()
	ch := make(chan OperationEvent, operationRingLimit)
	if b.closed {
		close(ch)
		return ch, func() {}
	}
	k := operationStreamKey{certID: certID, operationID: operationID}
	for _, ev := range b.rings[k] {
		select {
		case ch <- ev:
		default:
		}
	}
	b.nextSub++
	id := b.nextSub
	if b.subs[k] == nil {
		b.subs[k] = make(map[uint64]chan OperationEvent)
	}
	b.subs[k][id] = ch
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			b.mu.Lock()
			defer b.mu.Unlock()
			if m, ok := b.subs[k]; ok {
				if sub, exists := m[id]; exists {
					delete(m, id)
					close(sub)
				}
				if len(m) == 0 {
					delete(b.subs, k)
				}
			}
		})
	}
}

// Publish records ev in the bounded ring and sends non-blockingly to active subscribers.
func (b *OperationBroker) Publish(ev OperationEvent) {
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	k := operationStreamKey{certID: ev.CertID, operationID: ev.OperationID}
	ring, exists := b.rings[k]
	ring = append(ring, ev)
	if len(ring) > operationRingLimit {
		ring = append([]OperationEvent(nil), ring[len(ring)-operationRingLimit:]...)
	}
	b.rings[k] = ring
	if !exists {
		b.ringOrder = append(b.ringOrder, k)
		b.evictRingsLocked()
	}
	for _, ch := range b.subs[k] {
		select {
		case ch <- ev:
		default:
		}
	}
	for _, ch := range b.certSubs[ev.CertID] {
		select {
		case ch <- ev:
		default:
		}
	}
}

func (b *OperationBroker) evictRingsLocked() {
	for len(b.ringOrder) > operationRingMaxOperations {
		i := slices.IndexFunc(b.ringOrder, func(k operationStreamKey) bool {
			run, ok := b.active[k.certID]
			return !ok || run.operationID != k.operationID
		})
		if i < 0 {
			return // All retained runs are still active.
		}
		delete(b.rings, b.ringOrder[i])
		b.ringOrder = slices.Delete(b.ringOrder, i, i+1)
	}
}

// beginOperation keeps deployment and its terminal ledger write inside the
// same cancellation and shutdown boundary for issuance and rollback.
func (b *OperationBroker) beginOperation(ctx context.Context, certID, operationID string) (context.Context, func(), error) {
	runCtx, cancel := context.WithTimeout(ctx, operationTTL)
	if err := b.registerOperation(certID, operationID, cancel); err != nil {
		cancel()
		return nil, nil, err
	}
	done := func() {
		cancel()
		b.unregisterOperation(certID, operationID)
	}
	return runCtx, done, nil
}

func (b *OperationBroker) registerOperation(certID, operationID string, cancel context.CancelFunc) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, busy := b.active[certID]; b.closed || busy {
		return ErrConflict
	}
	// Close takes the same lock before Shutdown waits for registered runs.
	b.runs.Add(1)
	b.active[certID] = activeOperation{operationID: operationID, cancel: cancel}
	return nil
}

func (b *OperationBroker) unregisterOperation(certID, operationID string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if run, ok := b.active[certID]; ok && run.operationID == operationID {
		delete(b.active, certID)
		b.evictRingsLocked()
		b.runs.Done()
	}
}

// Cancel cancels an active run matching (certID, operationID).
func (b *OperationBroker) Cancel(certID, operationID string) bool {
	b.mu.Lock()
	run, ok := b.active[certID]
	b.mu.Unlock()
	if ok && run.operationID == operationID && run.cancel != nil {
		run.cancel()
		return true
	}
	return false
}

// Close closes all active subscriber channels and cancels active runs.
func (b *OperationBroker) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	b.closed = true
	for _, run := range b.active {
		if run.cancel != nil {
			run.cancel()
		}
	}
	b.rings = nil
	b.ringOrder = nil
	for k, m := range b.subs {
		for id, ch := range m {
			close(ch)
			delete(m, id)
		}
		delete(b.subs, k)
	}
	for k, m := range b.certSubs {
		for id, ch := range m {
			close(ch)
			delete(m, id)
		}
		delete(b.certSubs, k)
	}
}
