package fastcert

import (
	"context"
	"crypto/tls"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func configureTestCert(t *testing.T, m *Manager, id string, autoRenew bool) {
	t.Helper()
	_, err := m.Configure(t.Context(), CertificateRecord{
		ID: id, Domains: []string{id + ".example.test"}, CA: CASelfSigned, Enabled: true, AutoRenew: autoRenew,
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestRenewDueRespectsAutoRenew(t *testing.T) {
	m, _ := New()
	configureTestCert(t, m, "manual", false)
	configureTestCert(t, m, "auto", true)
	if n, err := m.RenewDue(t.Context()); err != nil || n != 1 {
		t.Fatalf("renewed %d, want 1, err=%v", n, err)
	}
	rec, err := m.Get(t.Context(), "manual")
	if err != nil || rec.LastRunID != "" {
		t.Fatalf("manual certificate unexpectedly renewed, err=%v", err)
	}
	if _, err := m.Issue(t.Context(), "manual", IssueOptions{}); err != nil {
		t.Fatal(err)
	}
}

func TestIssueExcludesConcurrentRuns(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	entered, release := make(chan struct{}, 1), make(chan struct{})
	store := NewMemoryStore()
	m, _ := New(WithStore(store), WithDeployHook(func(ctx context.Context, r DeployRequest) (DeployReceipt, error) {
		entered <- struct{}{}
		select {
		case <-release:
			return DeployReceipt{OperationID: r.OperationID, Generation: r.Generation, SHA256Fingerprint: r.Bundle.Info.SHA256Fingerprint}, nil
		case <-ctx.Done():
			return DeployReceipt{}, ctx.Err()
		}
	}))
	configureTestCert(t, m, "busy", true)
	done := make(chan error, 1)
	go func() {
		op, err := m.Issue(ctx, "busy", IssueOptions{})
		if err == nil && op.State != StateAdopted {
			err = errors.New("first issue was not adopted")
		}
		done <- err
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	peer, _ := New(WithStore(store))
	for _, mgr := range []*Manager{m, peer} {
		if _, err := mgr.Issue(ctx, "busy", IssueOptions{}); !errors.Is(err, ErrConflict) {
			t.Errorf("concurrent issue: %v", err)
		}
		if id, err := mgr.IssueAsync(ctx, "busy", IssueOptions{}); id != "" || !errors.Is(err, ErrConflict) {
			t.Errorf("concurrent async issue: id=%q err=%v", id, err)
		}
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	runs, err := m.ListRuns(ctx, "busy")
	if err != nil || len(runs) != 1 {
		t.Fatalf("got %d runs, err=%v", len(runs), err)
	}
}

func TestIssueAsyncAdmissionAndShutdown(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	old, _ := New(WithClock(func() time.Time { return time.Time{} }))
	configureTestCert(t, old, "clock", true)
	if id, err := old.IssueAsync(ctx, "clock", IssueOptions{}); id != "" || !errors.Is(err, ErrSystemClockInvalid) {
		t.Fatalf("bad clock: id=%q err=%v", id, err)
	}

	m, _ := New()
	if id, err := m.IssueAsync(ctx, "async", IssueOptions{}); id != "" || !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing certificate: id=%q err=%v", id, err)
	}
	// A failed acceptance transaction must release the registration for a retry.
	configureTestCert(t, m, "async", true)
	id, err := m.IssueAsync(ctx, "async", IssueOptions{})
	if err != nil || id == "" {
		t.Fatalf("start: id=%q err=%v", id, err)
	}
	op, err := m.GetRun(ctx, id)
	if err != nil || op.OperationID != id {
		t.Fatalf("missing accepted run: %v", err)
	}
	events, unsubscribe := m.Broker().Subscribe("async", id)
	defer unsubscribe()
	for {
		select {
		case ev := <-events:
			if ev.Event != "adopted" {
				continue
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		break
	}
	rec, err := m.Get(ctx, "async")
	if err != nil || rec.Status != StateAdopted || rec.LastRunID != id {
		t.Fatalf("adoption not visible: %v", err)
	}
	if err := m.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Issue(ctx, "async", IssueOptions{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("issue after shutdown: %v", err)
	}
	if id, err := m.IssueAsync(ctx, "async", IssueOptions{}); id != "" || !errors.Is(err, ErrConflict) {
		t.Fatalf("async after shutdown: id=%q err=%v", id, err)
	}
}

func TestShutdownCancelsAsyncDeployment(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	entered := make(chan struct{})
	m, _ := New(WithDeployHook(func(ctx context.Context, _ DeployRequest) (DeployReceipt, error) {
		close(entered)
		<-ctx.Done()
		return DeployReceipt{}, ctx.Err()
	}))
	configureTestCert(t, m, "shutdown", true)
	id, err := m.IssueAsync(ctx, "shutdown", IssueOptions{})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := m.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	op, err := m.GetRun(t.Context(), id)
	if err != nil || op.State != StateDeployFailed {
		t.Fatalf("deployment not stopped: state=%q err=%v", op.State, err)
	}
}

type slowStore struct{ Store }

func (s slowStore) WithTx(ctx context.Context, fn func(Tx) error) error {
	time.Sleep(200 * time.Millisecond)
	return s.Store.WithTx(ctx, fn)
}

func TestIssueAsyncWaitsForSlowAcceptance(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, _ := New(WithStore(slowStore{NewMemoryStore()}), WithClock(func() time.Time {
			return time.Now().AddDate(26, 0, 0)
		}))
		configureTestCert(t, m, "slow", true)
		prev, err := m.Issue(t.Context(), "slow", IssueOptions{})
		if err != nil {
			t.Fatal(err)
		}
		id, err := m.IssueAsync(t.Context(), "slow", IssueOptions{})
		if err != nil || id == "" || id == prev.OperationID {
			t.Fatalf("expected a new run ID, got %q, err=%v", id, err)
		}
		if _, err := m.GetRun(t.Context(), id); err != nil {
			t.Fatal(err)
		}
		if err := m.Shutdown(t.Context()); err != nil {
			t.Fatal(err)
		}
	})
}

func TestACMEChallengeWithoutHandshakeContext(t *testing.T) {
	m, _ := New(WithTLSALPNEnabled(true))
	_, err := m.ACMEChallenge(&tls.ClientHelloInfo{ServerName: "a.example.test", SupportedProtos: []string{ACMEProtocol}})
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("unexpected challenge lookup error: %v", err)
	}
}

type maintenanceLease struct {
	noopLease
	renewals, releases int
}

func (l *maintenanceLease) Acquire(context.Context, string, time.Duration) (Lease, bool, error) {
	return l, true, nil
}

func (l *maintenanceLease) Renew(context.Context, time.Duration) error {
	l.renewals++
	if l.renewals == 2 {
		return ErrConflict
	}
	return nil
}

func (l *maintenanceLease) Release(ctx context.Context) error {
	if ctx.Err() == nil {
		l.releases++
	}
	return ctx.Err()
}

func TestMaintenanceLeaseLossStopsRenewal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lease := &maintenanceLease{}
		var attempts int
		m, _ := New(WithLeaser(lease), WithClock(func() time.Time { return time.Now().AddDate(26, 0, 0) }),
			WithDeployHook(func(ctx context.Context, _ DeployRequest) (DeployReceipt, error) {
				attempts++
				<-ctx.Done()
				return DeployReceipt{}, ctx.Err()
			}))
		configureTestCert(t, m, "a", true)
		configureTestCert(t, m, "b", true)
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
		defer cancel()
		err := m.runMaintenanceLeader(ctx)
		if !errors.Is(err, context.Canceled) || attempts != 1 || lease.renewals != 2 || lease.releases != 1 {
			t.Fatalf("err=%v attempts=%d renewals=%d releases=%d", err, attempts, lease.renewals, lease.releases)
		}
	})
}
