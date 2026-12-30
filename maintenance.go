package fastcert

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/fastabc/fastkit/lifecycle"
	"github.com/fastabc/fastkit/objstore"
)

func (m *Manager) maintenanceLeaseName() string {
	return "fastcert:" + m.storeScope + ":maintenance"
}

func (m *Manager) syncLoop(ctx context.Context) {
	defer m.wg.Done()
	lifecycle.RunPeriodic(ctx, lifecycle.PeriodicOptions{
		Every: m.syncInterval,
		OnError: func(err error) {
			if ctx.Err() == nil {
				m.logger.Warn("fastcert: sync failed", "err", FailureDetail(err))
			}
		},
	}, m.SyncIfChanged)
}

func (m *Manager) renewLoop(ctx context.Context) {
	defer m.wg.Done()
	lifecycle.RunPeriodic(ctx, lifecycle.PeriodicOptions{
		Every: m.renewInterval,
		OnError: func(err error) {
			if ctx.Err() == nil {
				m.logger.Warn("fastcert: renewal cycle failed", "err", FailureDetail(err))
			}
		},
	}, m.runMaintenanceLeader)
}

func (m *Manager) runMaintenanceLeader(ctx context.Context) (retErr error) {
	if !m.maintenanceMu.TryLock() {
		return nil
	}
	defer m.maintenanceMu.Unlock()

	if ls := m.leaseStore; ls != nil {
		leaseName := m.maintenanceLeaseName()
		lease, ok, err := ls.AcquireLease(ctx, objstore.LeaseRequest{
			Name:   leaseName,
			Holder: m.nodeID,
			TTL:    maintenanceLeaseTTL,
			Now:    m.now(),
		})
		if err != nil {
			return translateStoreErr(err)
		}
		if !ok {
			return nil
		}
		var activeToken atomic.Int64
		var leaseLost atomic.Bool
		activeToken.Store(lease.Token)

		var stop context.CancelFunc
		ctx, stop = context.WithCancel(ctx)
		if m.leaseStoreNative {
			ctx = m.withFencedStore(ctx, m.store.Fenced(func(context.Context) objstore.FenceToken {
				return objstore.FenceToken{
					Name:   leaseName,
					Holder: m.nodeID,
					Token:  activeToken.Load(),
				}
			}))
		}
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
					renewed, renewedOK, renewErr := ls.RenewLease(renewCtx, objstore.LeaseRequest{
						Name:   leaseName,
						Holder: m.nodeID,
						Token:  activeToken.Load(),
						TTL:    maintenanceLeaseTTL,
						Now:    m.now(),
					})
					cancel()
					if renewErr != nil || !renewedOK {
						leaseLost.Store(true)
						if ctx.Err() == nil {
							stop()
							if renewErr == nil {
								renewErr = objstore.ErrFenceRejected
							}
							m.logger.Warn("fastcert: maintenance lease lost", "lease", leaseName, "err", FailureDetail(translateStoreErr(renewErr)))
						}
						return
					}
					activeToken.Store(renewed.Token)
				}
			}
		}()
		defer func() {
			stop()
			<-done
			if leaseLost.Load() {
				return
			}
			relCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			if err := ls.ReleaseLease(relCtx, objstore.LeaseRequest{
				Name:   leaseName,
				Holder: m.nodeID,
				Token:  activeToken.Load(),
			}); err != nil && !errors.Is(err, objstore.ErrNotFound) {
				retErr = errors.Join(retErr, fmt.Errorf("fastcert: release maintenance lease: %w", translateStoreErr(err)))
			}
		}()
	}

	if err := m.Recover(ctx); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := errors.Join(m.pruneChallenges(ctx, CollHTTP01), m.pruneChallenges(ctx, CollTLSALPN01), m.pruneOperations(ctx), m.pruneBundleVersions(ctx)); err != nil {
		return err
	}
	_, err := m.RenewDue(ctx)
	return err
}
