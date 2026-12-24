package fastcert

import (
	"context"
	"errors"
	"fmt"
	"time"
)

func (m *Manager) syncLoop(ctx context.Context) {
	defer m.wg.Done()
	t := time.NewTicker(m.syncInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := m.SyncIfChanged(ctx); err != nil && ctx.Err() == nil {
				m.logger.Warn("fastcert: sync failed", "err", FailureDetail(err))
			}
		}
	}
}

func (m *Manager) renewLoop(ctx context.Context) {
	defer m.wg.Done()
	t := time.NewTicker(m.renewInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := m.runMaintenanceLeader(ctx); err != nil && ctx.Err() == nil {
				m.logger.Warn("fastcert: renewal cycle failed", "err", FailureDetail(err))
			}
		}
	}
}

func (m *Manager) runMaintenanceLeader(ctx context.Context) (retErr error) {
	if !m.maintenanceMu.TryLock() {
		return nil
	}
	defer m.maintenanceMu.Unlock()
	lease, ok, err := m.leaser.Acquire(ctx, "fastcert:maintenance", maintenanceLeaseTTL)
	if err != nil || !ok {
		return err
	}
	ctx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(maintenanceLeaseTTL / 3)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				renewCtx, cancel := context.WithTimeout(ctx, maintenanceLeaseTTL/3)
				err := lease.Renew(renewCtx, maintenanceLeaseTTL)
				cancel()
				if err != nil {
					if ctx.Err() == nil {
						stop()
						m.logger.Warn("fastcert: maintenance lease lost", "err", FailureDetail(err))
					}
					return
				}
			}
		}
	}()
	defer func() {
		stop()
		<-done
		relCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := lease.Release(relCtx); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("fastcert: release maintenance lease: %w", err))
		}
	}()
	if err := m.Recover(ctx); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := errors.Join(m.pruneHTTP01Tokens(ctx), m.pruneTLSALPNChallenges(ctx), m.pruneRuns(ctx)); err != nil {
		return err
	}
	_, err = m.RenewDue(ctx)
	return err
}
