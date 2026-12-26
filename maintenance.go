package fastcert

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/fastabc/fastkit/lifecycle"
	"github.com/fastabc/fastkit/objstore"
)

const maintenanceLeaseName = "fastcert:maintenance"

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
		lease, ok, err := ls.AcquireLease(ctx, objstore.LeaseRequest{
			Name:   maintenanceLeaseName,
			Holder: m.nodeID,
			TTL:    maintenanceLeaseTTL,
			Now:    m.now(),
		})
		if err != nil || !ok {
			return err
		}
		var stop context.CancelFunc
		ctx, stop = context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			ticker := time.NewTicker(maintenanceLeaseTTL / 3)
			defer ticker.Stop()
			token := lease.Token
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					renewCtx, cancel := context.WithTimeout(ctx, maintenanceLeaseTTL/3)
					renewed, renewedOK, renewErr := ls.RenewLease(renewCtx, objstore.LeaseRequest{
						Name:   maintenanceLeaseName,
						Holder: m.nodeID,
						Token:  token,
						TTL:    maintenanceLeaseTTL,
						Now:    m.now(),
					})
					cancel()
					if renewErr != nil || !renewedOK {
						if ctx.Err() == nil {
							stop()
							if renewErr == nil {
								renewErr = ErrConflict
							}
							m.logger.Warn("fastcert: maintenance lease lost", "err", FailureDetail(renewErr))
						}
						return
					}
					token = renewed.Token
				}
			}
		}()
		defer func() {
			stop()
			<-done
			relCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			if err := ls.ReleaseLease(relCtx, objstore.LeaseRequest{
				Name:   maintenanceLeaseName,
				Holder: m.nodeID,
				Token:  lease.Token,
			}); err != nil {
				retErr = errors.Join(retErr, fmt.Errorf("fastcert: release maintenance lease: %w", err))
			}
		}()
	}

	if err := m.Recover(ctx); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := errors.Join(m.pruneHTTP01Tokens(ctx), m.pruneTLSALPNChallenges(ctx), m.pruneRuns(ctx), m.pruneBundleVersions(ctx)); err != nil {
		return err
	}
	_, err := m.RenewDue(ctx)
	return err
}
