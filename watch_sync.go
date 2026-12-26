package fastcert

import (
	"context"
	"sync"
	"time"

	"github.com/fastabc/fastkit/objstore"
)

const watchSyncDebounce = 10 * time.Millisecond

func (m *Manager) watchSyncLoop(ctx context.Context) {
	defer m.wg.Done()
	certsRng := objstore.Range{Scope: m.storeScope, Kind: CollCerts}
	bundlesRng := objstore.Range{Scope: m.storeScope, Kind: CollBundles}

	dirty := make(chan struct{}, 1)
	timerReset := make(chan struct{}, 1)
	notify := func(ch chan struct{}) {
		select {
		case ch <- struct{}{}:
		default:
		}
	}

	var workerWg sync.WaitGroup
	workerWg.Add(1)
	go func() {
		defer workerWg.Done()
		m.runWatchRefreshWorker(ctx, dirty, timerReset)
	}()
	defer workerWg.Wait()

	err := objstore.Follow(ctx, m.store, objstore.FollowOptions{
		Ranges: []objstore.Range{certsRng, bundlesRng},
		OnReset: func(ctx context.Context, view objstore.View) error {
			if err := m.applyWatchServingView(ctx, view, certsRng, bundlesRng); err != nil {
				m.logger.Warn("fastcert: watch sync reset refresh failed", "err", FailureDetail(err))
			}
			notify(timerReset)
			return nil
		},
		OnBatch: func(_ context.Context, batch objstore.RevisionBatch) error {
			if len(batch.Events) > 0 {
				notify(dirty)
			}
			return nil
		},
		OnDisconnect: func(err error) {
			if ctx.Err() == nil {
				m.logger.Warn("fastcert: watch sync disconnected", "err", FailureDetail(translateStoreErr(err)))
			}
		},
	})
	if err != nil && ctx.Err() == nil {
		m.logger.Warn("fastcert: watch sync exited; continuing periodic fallback", "err", FailureDetail(translateStoreErr(err)))
	}
}

func (m *Manager) runWatchRefreshWorker(ctx context.Context, dirty, timerReset <-chan struct{}) {
	timer := time.NewTimer(m.nextWatchWait())
	defer timer.Stop()

	resetTimer := func() {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(m.nextWatchWait())
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-timerReset:
			resetTimer()
		case <-dirty:
			debounce := time.NewTimer(watchSyncDebounce)
			select {
			case <-ctx.Done():
				debounce.Stop()
				return
			case <-debounce.C:
			}
			// Drain any signal accumulated during the debounce window.
			select {
			case <-dirty:
			default:
			}
			if err := m.Refresh(ctx); err != nil && ctx.Err() == nil {
				m.logger.Warn("fastcert: watch sync refresh failed", "err", FailureDetail(err))
			}
			resetTimer()
		case <-timer.C:
			if err := m.SyncIfChanged(ctx); err != nil && ctx.Err() == nil {
				m.logger.Warn("fastcert: sync failed", "err", FailureDetail(err))
			}
			resetTimer()
		}
	}
}

func (m *Manager) nextWatchWait() time.Duration {
	wait := m.syncInterval
	if wait <= 0 {
		wait = defaultSyncInterval
	}
	m.mu.RLock()
	nextChange := m.nextValidityChange
	m.mu.RUnlock()
	if !nextChange.IsZero() {
		until := nextChange.Sub(m.now())
		if until <= 0 {
			until = watchSyncDebounce
		}
		if until < wait {
			wait = until
		}
	}
	return wait
}
