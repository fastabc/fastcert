package fastcert

import (
	"context"
	"sync"
	"time"
)

const runRingLimit = 64

type runStreamKey struct {
	certID string
	runID  string
}

// RunBroker fans out real-time issuance progress events per (certID, runID)
// and per certID, with a bounded replay ring and cancellation registry.
type RunBroker struct {
	mu       sync.Mutex
	closed   bool
	nextSub  uint64
	subs     map[runStreamKey]map[uint64]chan RunEvent
	certSubs map[string]map[uint64]chan RunEvent
	rings    map[runStreamKey][]RunEvent
	cancels  map[runStreamKey]context.CancelFunc
}

// NewRunBroker creates an in-process RunBroker.
func NewRunBroker() *RunBroker {
	return &RunBroker{
		subs:     make(map[runStreamKey]map[uint64]chan RunEvent),
		certSubs: make(map[string]map[uint64]chan RunEvent),
		rings:    make(map[runStreamKey][]RunEvent),
		cancels:  make(map[runStreamKey]context.CancelFunc),
	}
}

// SubscribeCert attaches to live events for any run belonging to certID.
func (b *RunBroker) SubscribeCert(certID string) (<-chan RunEvent, func()) {
	b.mu.Lock()
	defer b.mu.Unlock()
	ch := make(chan RunEvent, 32)
	if b.closed {
		close(ch)
		return ch, func() {}
	}
	b.nextSub++
	id := b.nextSub
	if b.certSubs[certID] == nil {
		b.certSubs[certID] = make(map[uint64]chan RunEvent)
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

// Subscribe attaches to events for (certID, runID), replaying buffered events first.
func (b *RunBroker) Subscribe(certID, runID string) (<-chan RunEvent, func()) {
	b.mu.Lock()
	defer b.mu.Unlock()
	ch := make(chan RunEvent, 32)
	if b.closed {
		close(ch)
		return ch, func() {}
	}
	k := runStreamKey{certID: certID, runID: runID}
	for _, ev := range b.rings[k] {
		select {
		case ch <- ev:
		default:
		}
	}
	b.nextSub++
	id := b.nextSub
	if b.subs[k] == nil {
		b.subs[k] = make(map[uint64]chan RunEvent)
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
func (b *RunBroker) Publish(ev RunEvent) {
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	k := runStreamKey{certID: ev.CertID, runID: ev.RunID}
	ring := append(b.rings[k], ev)
	if len(ring) > runRingLimit {
		ring = append([]RunEvent(nil), ring[len(ring)-runRingLimit:]...)
	}
	b.rings[k] = ring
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

func (b *RunBroker) registerCancel(certID, runID string, cancel context.CancelFunc) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.cancels[runStreamKey{certID: certID, runID: runID}] = cancel
}

func (b *RunBroker) unregisterCancel(certID, runID string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.cancels, runStreamKey{certID: certID, runID: runID})
}

// Cancel cancels an active run matching (certID, runID).
func (b *RunBroker) Cancel(certID, runID string) bool {
	b.mu.Lock()
	cancel, ok := b.cancels[runStreamKey{certID: certID, runID: runID}]
	b.mu.Unlock()
	if ok && cancel != nil {
		cancel()
		return true
	}
	return false
}

// Close closes all active subscriber channels and cancels active runs.
func (b *RunBroker) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	b.closed = true
	for _, cancel := range b.cancels {
		if cancel != nil {
			cancel()
		}
	}
	b.cancels = nil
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
