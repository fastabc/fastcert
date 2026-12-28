package fastcert

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/fastabc/fastkit/objstore/memory"
)

func TestIssueExcludesConcurrentOperations(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	entered, release := make(chan struct{}, 1), make(chan struct{})
	store := memory.New()
	m, _ := New(WithStore(store), WithDeployHook(func(ctx context.Context, r DeployRequest) (DeployReceipt, error) {
		entered <- struct{}{}
		select {
		case <-release:
			return exactReceipt(r), nil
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
	runs, err := m.ListOperations(ctx, "busy")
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
	op, err := m.GetOperation(ctx, id)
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
	rec, err := m.GetCertificateRecord(ctx, "async")
	if err != nil || rec.Status != StateAdopted || rec.LastOperationID != id {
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
	op, err := m.GetOperation(t.Context(), id)
	if err != nil || op.State != StateDeployFailed {
		t.Fatalf("deployment not stopped: state=%q err=%v", op.State, err)
	}
}

func TestIssueAsyncWaitsForSlowAcceptance(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, _ := New(WithStore(&hookStore{Store: memory.New(), beforeApply: func() { time.Sleep(200 * time.Millisecond) }}), WithClock(func() time.Time {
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
		if _, err := m.GetOperation(t.Context(), id); err != nil {
			t.Fatal(err)
		}
		if err := m.Shutdown(t.Context()); err != nil {
			t.Fatal(err)
		}
	})
}

func TestConcurrentBootstrapSelfSignedStart(t *testing.T) {
	ctx := t.Context()
	shared := memory.New()
	m1, err := New(WithStore(shared), WithBootstrapSelfSigned(true))
	if err != nil {
		t.Fatal(err)
	}
	m2, err := New(WithStore(shared), WithBootstrapSelfSigned(true))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = m1.Shutdown(context.Background())
		_ = m2.Shutdown(context.Background())
	}()

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, m := range []*Manager{m1, m2} {
		wg.Add(1)
		go func(mgr *Manager) {
			defer wg.Done()
			errs <- mgr.Start(ctx)
		}(m)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent bootstrap Start failed: %v", err)
		}
	}
	for _, m := range []*Manager{m1, m2} {
		if err := m.Refresh(ctx); err != nil {
			t.Fatal(err)
		}
		if pair, err := m.GetCertificate(&tls.ClientHelloInfo{ServerName: "localhost"}); err != nil || pair == nil {
			t.Fatalf("bootstrap certificate missing after concurrent start: %v", err)
		}
	}
}

type fixturePeriodicRegistrar struct {
	mu     sync.Mutex
	specs  []PeriodicSpec
	failAt int
}

func (d *fixturePeriodicRegistrar) RegisterPeriodic(spec PeriodicSpec) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.specs = append(d.specs, spec)
	if len(d.specs) == d.failAt {
		return errors.New("fixture register failure")
	}
	return nil
}

func TestManagerStartFailureDisablesResidualCallbacks(t *testing.T) {
	for _, failAt := range []int{1, 2} {
		t.Run(fmt.Sprint(failAt), func(t *testing.T) {
			d := &fixturePeriodicRegistrar{failAt: failAt}
			var deployed atomic.Int32
			m, _ := New(WithPeriodicRegistrar(d), WithDeployHook(func(_ context.Context, req DeployRequest) (DeployReceipt, error) {
				deployed.Add(1)
				return exactReceipt(req), nil
			}))
			configureTestCert(t, m, "scheduled", true)
			if err := m.Start(t.Context()); err == nil {
				t.Fatal("registration failure ignored")
			}
			old := append([]PeriodicSpec(nil), d.specs...)
			for _, spec := range old {
				if err := spec.Run(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			if deployed.Load() != 0 {
				t.Fatal("failed startup callback performed work")
			}
			if err := m.Start(t.Context()); err != nil {
				t.Fatal(err)
			}
			for _, spec := range old {
				if err := spec.Run(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			if deployed.Load() != 0 {
				t.Fatal("stale startup callback became active")
			}
			if err := d.specs[len(d.specs)-1].Run(t.Context()); err != nil {
				t.Fatal(err)
			}
			if deployed.Load() != 1 {
				t.Fatal("registered renewal did not run")
			}
			if err := m.Shutdown(t.Context()); err != nil {
				t.Fatal(err)
			}
			if err := m.Shutdown(t.Context()); err != nil {
				t.Fatal(err)
			}
			if err := m.Start(t.Context()); !errors.Is(err, ErrManagerClosed) {
				t.Fatal("closed manager restarted", err)
			}
		})
	}
}
