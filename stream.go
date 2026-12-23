package fastcert

import (
	"context"
	"slices"
	"sync"
	"time"
)

const (
	runRingLimit   = 64
	runRingMaxRuns = 256
)

type runStreamKey struct {
	certID string
	runID  string
}

type activeRun struct {
	runID  string
	cancel context.CancelFunc
}

// RunBroker fans out real-time issuance progress events per (certID, runID)
// and per certID, with a bounded replay ring and cancellation registry.
type RunBroker struct {
	mu        sync.Mutex
	closed    bool
	nextSub   uint64
	subs      map[runStreamKey]map[uint64]chan RunEvent
	certSubs  map[string]map[uint64]chan RunEvent
	rings     map[runStreamKey][]RunEvent
	ringOrder []runStreamKey
	active    map[string]activeRun
	runs      sync.WaitGroup
}

// NewRunBroker creates an in-process RunBroker.
func NewRunBroker() *RunBroker {
	return &RunBroker{
		subs:     make(map[runStreamKey]map[uint64]chan RunEvent),
		certSubs: make(map[string]map[uint64]chan RunEvent),
		rings:    make(map[runStreamKey][]RunEvent),
		active:   make(map[string]activeRun),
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
	ch := make(chan RunEvent, runRingLimit)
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
	ring, exists := b.rings[k]
	ring = append(ring, ev)
	if len(ring) > runRingLimit {
		ring = append([]RunEvent(nil), ring[len(ring)-runRingLimit:]...)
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

func (b *RunBroker) evictRingsLocked() {
	for len(b.ringOrder) > runRingMaxRuns {
		i := slices.IndexFunc(b.ringOrder, func(k runStreamKey) bool {
			run, ok := b.active[k.certID]
			return !ok || run.runID != k.runID
		})
		if i < 0 {
			return // All retained runs are still active.
		}
		delete(b.rings, b.ringOrder[i])
		b.ringOrder = slices.Delete(b.ringOrder, i, i+1)
	}
}

func (b *RunBroker) registerRun(certID, runID string, cancel context.CancelFunc) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, busy := b.active[certID]; b.closed || busy {
		return ErrConflict
	}
	// Close takes the same lock before Shutdown waits for registered runs.
	b.runs.Add(1)
	b.active[certID] = activeRun{runID: runID, cancel: cancel}
	return nil
}

func (b *RunBroker) unregisterRun(certID, runID string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if run, ok := b.active[certID]; ok && run.runID == runID {
		delete(b.active, certID)
		b.evictRingsLocked()
		b.runs.Done()
	}
}

func (b *RunBroker) hasActiveRun(certID, runID string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	run, ok := b.active[certID]
	return ok && run.runID == runID
}

// Cancel cancels an active run matching (certID, runID).
func (b *RunBroker) Cancel(certID, runID string) bool {
	b.mu.Lock()
	run, ok := b.active[certID]
	b.mu.Unlock()
	if ok && run.runID == runID && run.cancel != nil {
		run.cancel()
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
