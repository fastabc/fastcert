package fastcert

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/fastabc/fastkit/objstore"
	"github.com/fastabc/fastkit/objstore/memory"
)

func configureTestCert(t *testing.T, m *Manager, id string, autoRenew bool) {
	t.Helper()
	_, err := m.UpsertCertificate(t.Context(), CertificateRecord{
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
	rec, err := m.GetCertificateRecord(t.Context(), "manual")
	if err != nil || rec.LastOperationID != "" {
		t.Fatalf("manual certificate unexpectedly renewed, err=%v", err)
	}
	if _, err := m.Issue(t.Context(), "manual", IssueOptions{}); err != nil {
		t.Fatal(err)
	}
}

// Exercise the public embedded lifecycle without a PeriodicRegistrar or manually
// invoking RenewDue: issue once, skip a not-due tick, and rotate the serving
// slot at a later tick. Virtual time keeps this entirely local and fast.
func TestEmbeddedManagerRenewsAndRotatesWithoutDispatcher(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const tick = 180 * 24 * time.Hour
		m, err := New(WithRenewInterval(tick), WithSyncInterval(2*tick),
			WithClock(func() time.Time { return time.Now().AddDate(26, 0, 0) }))
		if err != nil {
			t.Fatal(err)
		}
		configureTestCert(t, m, "auto", true)
		configureTestCert(t, m, "manual", false)
		if err := m.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := m.Shutdown(t.Context()); err != nil {
				t.Error(err)
			}
		}()
		synctest.Wait()
		var previousFingerprint string
		for i, wantGeneration := range []uint64{1, 1, 2} {
			time.Sleep(tick)
			synctest.Wait()
			rec, err := m.GetCertificateRecord(t.Context(), "auto")
			if err != nil || rec.CurrentGeneration != wantGeneration || rec.Status != StateAdopted {
				t.Fatalf("tick %d: generation=%d status=%s err=%v", i+1, rec.CurrentGeneration, rec.Status, err)
			}
			pair, err := m.GetCertificate(&tls.ClientHelloInfo{ServerName: "auto.example.test"})
			if err != nil || pair == nil || len(pair.Certificate) == 0 {
				t.Fatalf("tick %d: serving certificate missing: %v", i+1, err)
			}
			fingerprint := rec.CurrentInfo.SHA256Fingerprint
			if fingerprint == "" || (i == 1 && fingerprint != previousFingerprint) || (i == 2 && fingerprint == previousFingerprint) {
				t.Fatalf("tick %d: unexpected certificate rotation", i+1)
			}
			leaf, err := x509.ParseCertificate(pair.Certificate[0])
			if err != nil || leaf.SerialNumber.Text(16) != rec.CurrentInfo.Serial {
				t.Fatalf("tick %d: serving identity differs from adopted generation", i+1)
			}
			previousFingerprint = fingerprint
		}
		manual, err := m.GetCertificateRecord(t.Context(), "manual")
		if err != nil || manual.CurrentGeneration != 0 || manual.LastOperationID != "" {
			t.Fatal("manual certificate scheduled automatically", err)
		}
	})
}

func TestEmbeddedColdStartAfterCertificateExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const day = 24 * time.Hour
		ctx := t.Context()
		now := func() time.Time { return time.Now().AddDate(26, 0, 0) }
		store := memory.New()
		writer, err := New(WithStore(store), WithClock(now))
		if err != nil {
			t.Fatal(err)
		}
		issue := func(id string) {
			t.Helper()
			configureTestCert(t, writer, id, true)
			if _, err := writer.Issue(ctx, id, IssueOptions{}); err != nil {
				t.Fatal(err)
			}
		}
		issue("expired")
		time.Sleep(330 * day)
		issue("healthy")
		if err := writer.Shutdown(ctx); err != nil {
			t.Fatal(err)
		}
		time.Sleep(36 * day)
		newManager := func() *Manager {
			t.Helper()
			m, err := New(WithStore(store), WithClock(now), WithRenewInterval(time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			return m
		}
		// Time alone is a recoverable condition. A corrupt identity, even
		// when expired, must not be mistaken for a healthy-but-overdue pair.
		row, err := writer.GetBundle(ctx, "expired", true)
		if err != nil {
			t.Fatal(err)
		}
		bad := row
		bad.Info.SHA256Fingerprint = "invalid-fixture-identity"
		if err := putJSON(ctx, writer.ledger(), CollBundles, "expired", bad); err != nil {
			t.Fatal(err)
		}
		broken := newManager()
		if err := broken.Start(ctx); err == nil {
			t.Fatal("corrupt identity passed as ordinary expiry")
		}
		if err := broken.Shutdown(ctx); err != nil {
			t.Fatal(err)
		}
		if err := putJSON(ctx, writer.ledger(), CollBundles, "expired", row); err != nil {
			t.Fatal(err)
		}
		m := newManager()
		if err := m.Start(ctx); err != nil {
			t.Fatalf("cold start: %v", err)
		}
		defer func() {
			if err := m.Shutdown(ctx); err != nil {
				t.Error(err)
			}
		}()
		synctest.Wait()
		lookup := func(id string) bool {
			pair, err := m.LookupCertificate(&tls.ClientHelloInfo{ServerName: id + ".example.test"})
			return err == nil && pair != nil
		}
		if lookup("expired") || !lookup("healthy") {
			t.Fatal("expired pair served or healthy sibling missing")
		}
		time.Sleep(time.Hour)
		synctest.Wait()
		fresh, err := m.GetCertificateRecord(ctx, "expired")
		if err != nil || fresh.CurrentGeneration != 2 || fresh.CurrentInfo.SHA256Fingerprint == row.Info.SHA256Fingerprint || !lookup("expired") {
			t.Fatal("embedded renewal did not restore expired slot", err)
		}
		healthy, err := m.GetCertificateRecord(ctx, "healthy")
		if err != nil || healthy.CurrentGeneration != 1 || !lookup("healthy") {
			t.Fatal("healthy sibling was disturbed", err)
		}
	})
}

func TestIssueExcludesConcurrentOperations(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	entered, release := make(chan struct{}, 1), make(chan struct{})
	store := memory.New()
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

type slowStore struct{ objstore.Store }

func (s slowStore) Apply(ctx context.Context, changes []objstore.Change) (int64, error) {
	time.Sleep(200 * time.Millisecond)
	return s.Store.Apply(ctx, changes)
}

func TestIssueAsyncWaitsForSlowAcceptance(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, _ := New(WithStore(slowStore{memory.New()}), WithClock(func() time.Time {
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

func TestACMEChallengeWithoutHandshakeContext(t *testing.T) {
	m, _ := New(WithTLSALPNEnabled(true))
	_, err := m.ACMEChallenge(&tls.ClientHelloInfo{ServerName: "a.example.test", SupportedProtos: []string{ACMEProtocol}})
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("unexpected challenge lookup error: %v", err)
	}
}

type maintenanceLease struct {
	renewals, releases int
}

func (l *maintenanceLease) GetLease(context.Context, string) (objstore.Lease, error) {
	return objstore.Lease{}, objstore.ErrNotFound
}

func (l *maintenanceLease) AcquireLease(_ context.Context, req objstore.LeaseRequest) (objstore.Lease, bool, error) {
	now := req.EffectiveTime()
	return objstore.Lease{Name: req.Name, Holder: req.Holder, Token: 1, ExpiresAt: now.Add(req.TTL), UpdatedAt: now}, true, nil
}

func (l *maintenanceLease) RenewLease(_ context.Context, req objstore.LeaseRequest) (objstore.Lease, bool, error) {
	l.renewals++
	if l.renewals == 2 {
		return objstore.Lease{}, false, nil
	}
	now := req.EffectiveTime()
	return objstore.Lease{Name: req.Name, Holder: req.Holder, Token: req.Token, ExpiresAt: now.Add(req.TTL), UpdatedAt: now}, true, nil
}

func (l *maintenanceLease) ReleaseLease(ctx context.Context, _ objstore.LeaseRequest) error {
	if ctx.Err() == nil {
		l.releases++
	}
	return ctx.Err()
}

func TestMaintenanceLeaseLossStopsRenewal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lease := &maintenanceLease{}
		var attempts int
		m, _ := New(WithLeaseStore(lease), WithClock(func() time.Time { return time.Now().AddDate(26, 0, 0) }),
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
		if !errors.Is(err, context.Canceled) || attempts != 1 || lease.renewals != 2 || lease.releases != 0 {
			t.Fatalf("err=%v attempts=%d renewals=%d releases=%d", err, attempts, lease.renewals, lease.releases)
		}
	})
}
