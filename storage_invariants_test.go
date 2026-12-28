package fastcert

import (
	"context"
	"crypto/tls"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fastabc/fastkit/objstore"
	"github.com/fastabc/fastkit/objstore/memory"
)

type limitedTxStore struct {
	objstore.Store
	maxChanges  int
	maxObserved atomic.Int32
}

func (s *limitedTxStore) MaxTransactionChanges() int { return s.maxChanges }

func (s *limitedTxStore) Apply(ctx context.Context, changes []objstore.Change) (int64, error) {
	n := int32(len(changes))
	for {
		cur := s.maxObserved.Load()
		if n <= cur || s.maxObserved.CompareAndSwap(cur, n) {
			break
		}
	}
	if len(changes) > s.maxChanges {
		return 0, objstore.ErrTransactionTooLarge
	}
	return s.Store.Apply(ctx, changes)
}

func TestDeleteAndPruneRespectTransactionLimiterAndCleanFence(t *testing.T) {
	ctx := t.Context()
	base := memory.New()
	limited := &limitedTxStore{Store: base, maxChanges: 10}
	m, err := New(WithStore(limited), WithMaxBundleVersions(25))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.UpsertCertificate(ctx, CertificateRecord{
		ID: "big", Domains: []string{"big.example.test"}, CA: CASelfSigned, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	for range 25 {
		if _, err := m.Issue(ctx, "big", IssueOptions{Force: true}); err != nil {
			t.Fatal(err)
		}
	}
	// Shrink retention and verify pruneBundleVersions obeys TransactionLimiter.
	m.maxBundleVersions = 12
	if err := m.pruneBundleVersions(ctx); err != nil {
		t.Fatalf("pruneBundleVersions under limiter: %v", err)
	}
	if err := m.DeleteCertificate(ctx, "big"); err != nil {
		t.Fatalf("Delete under limiter: %v", err)
	}
	if got := int(limited.maxObserved.Load()); got > 10 {
		t.Fatalf("Apply exceeded TransactionLimiter: maxObserved=%d > 10", got)
	}
	versions, err := m.ListBundleVersions(ctx, "big")
	if err != nil || len(versions) != 0 {
		t.Fatalf("expected 0 bundle versions after delete, got %d (err=%v)", len(versions), err)
	}
	fences, err := base.List(ctx, objstore.Range{Scope: objstore.DefaultScope, Kind: CollFences})
	if err != nil || len(fences) != 0 {
		t.Fatalf("expected CollFences cleaned up after delete, got %d (err=%v)", len(fences), err)
	}
}

type interceptOwnershipStore struct {
	objstore.Store
	onCertGet func()
	applyCnt  atomic.Int32
}

func (s *interceptOwnershipStore) Get(ctx context.Context, key objstore.Key) (objstore.Object, error) {
	obj, err := s.Store.Get(ctx, key)
	if err == nil && key.Kind == CollCerts && s.onCertGet != nil {
		fn := s.onCertGet
		s.onCertGet = nil
		fn()
	}
	return obj, err
}

func (s *interceptOwnershipStore) Apply(ctx context.Context, changes []objstore.Change) (int64, error) {
	s.applyCnt.Add(1)
	return s.Store.Apply(ctx, changes)
}

func TestAssertOwnershipEnforcesAtomicReadSet(t *testing.T) {
	ctx := t.Context()
	base := memory.New()
	st := &interceptOwnershipStore{Store: base}
	m, err := New(WithStore(st))
	if err != nil {
		t.Fatal(err)
	}
	configureTestCert(t, m, "own", true)
	run := &flight{manager: m}
	runCtx, done, err := run.beginIssue(ctx, "own", IssueOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer done()

	beforeApplies := st.applyCnt.Load()
	// Between CollCerts Get and CollOperations Get, mutate CollCerts to a newer config & run.
	st.onCertGet = func() {
		rec, err := m.GetCertificateRecord(ctx, "own")
		if err != nil {
			return
		}
		rec.LastOperationID = "hijacked"
		rec.CurrentGeneration = 2
		_ = putJSON(ctx, storeAdapter{store: base, scope: objstore.DefaultScope}, CollCerts, "own", rec)
	}
	if err := run.assertOwnership(runCtx); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict from atomic read-set check, got %v", err)
	}
	if st.applyCnt.Load() <= beforeApplies {
		t.Fatal("assertOwnership skipped Apply(CheckOnly)")
	}
}

func TestMaintenanceLeaseIsolatedByStoreScopeAndFenced(t *testing.T) {
	ctx := t.Context()
	shared := memory.New()
	enteredA, releaseA := make(chan struct{}), make(chan struct{})
	enteredB := make(chan struct{})

	mA, err := New(WithStore(shared), WithStoreScope("tenant-a"), WithDeployHook(func(ctx context.Context, r DeployRequest) (DeployReceipt, error) {
		close(enteredA)
		<-releaseA
		return DeployReceipt{OperationID: r.OperationID, Generation: r.Generation, SHA256Fingerprint: r.Bundle.Info.SHA256Fingerprint}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	mB, err := New(WithStore(shared), WithStoreScope("tenant-b"), WithDeployHook(func(ctx context.Context, r DeployRequest) (DeployReceipt, error) {
		close(enteredB)
		return DeployReceipt{OperationID: r.OperationID, Generation: r.Generation, SHA256Fingerprint: r.Bundle.Info.SHA256Fingerprint}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	configureTestCert(t, mA, "a", true)
	configureTestCert(t, mB, "b", true)

	doneA := make(chan error, 1)
	go func() { doneA <- mA.runMaintenanceLeader(ctx) }()
	<-enteredA

	// Tenant B must run maintenance concurrently without blocking on tenant A's lease.
	if err := mB.runMaintenanceLeader(ctx); err != nil {
		close(releaseA)
		t.Fatalf("tenant-b maintenance blocked or failed: %v", err)
	}
	<-enteredB

	// Hijack tenant-a's lease via a second holder after expiry to confirm Store.Fenced rejects stale writes.
	ls, ok := objstore.LeaseStoreOf(shared)
	if !ok {
		close(releaseA)
		t.Fatal("expected LeaseStore")
	}
	if _, acquired, err := ls.AcquireLease(ctx, objstore.LeaseRequest{
		Name:   mA.maintenanceLeaseName(),
		Holder: "peer-node",
		TTL:    time.Minute,
		Now:    time.Now().UTC().Add(maintenanceLeaseTTL + time.Second),
	}); err != nil || !acquired {
		close(releaseA)
		t.Fatalf("hijack lease failed: acquired=%v err=%v", acquired, err)
	}
	close(releaseA)
	if err := <-doneA; err == nil {
		// Stale adoption must be fenced by Store.Fenced and rejected with ErrConflict/ErrFenceRejected.
		t.Fatal("expected stale leader maintenance to fail when lease was hijacked")
	}
}

type viewCountingStore struct {
	objstore.Store
	views atomic.Int32
	gets  atomic.Int32
	lists atomic.Int32
}

func (s *viewCountingStore) View(ctx context.Context, ranges []objstore.Range) (objstore.View, error) {
	s.views.Add(1)
	return s.Store.View(ctx, ranges)
}
func (s *viewCountingStore) Get(ctx context.Context, key objstore.Key) (objstore.Object, error) {
	s.gets.Add(1)
	return s.Store.Get(ctx, key)
}
func (s *viewCountingStore) List(ctx context.Context, rng objstore.Range) ([]objstore.Object, error) {
	s.lists.Add(1)
	return s.Store.List(ctx, rng)
}

func TestRefreshUsesSingleAtomicView(t *testing.T) {
	ctx := t.Context()
	st := &viewCountingStore{Store: memory.New()}
	m, err := New(WithStore(st))
	if err != nil {
		t.Fatal(err)
	}
	for i := range 5 {
		id := string(rune('a' + i))
		configureTestCert(t, m, id, true)
		if _, err := m.Issue(ctx, id, IssueOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	st.views.Store(0)
	st.gets.Store(0)
	st.lists.Store(0)
	if err := m.Refresh(ctx); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if st.views.Load() != 1 || st.gets.Load() != 0 || st.lists.Load() != 0 {
		t.Fatalf("expected 1 View and 0 Get/List, got views=%d gets=%d lists=%d", st.views.Load(), st.gets.Load(), st.lists.Load())
	}
}

// pauseOneViewStore models an in-flight read with an already captured revision.
type pauseOneViewStore struct {
	objstore.Store
	hold     atomic.Bool
	fail     atomic.Bool
	captured chan objstore.View
	release  chan struct{}
}

func (s *pauseOneViewStore) View(ctx context.Context, ranges []objstore.Range) (objstore.View, error) {
	if s.fail.Load() {
		return objstore.View{}, errors.New("fixture: snapshot temporarily unavailable")
	}
	view, err := s.Store.View(ctx, ranges)
	if err != nil || !s.hold.CompareAndSwap(true, false) {
		return view, err
	}
	select {
	case s.captured <- view:
	case <-ctx.Done():
		return objstore.View{}, ctx.Err()
	}
	select {
	case <-s.release:
		return view, nil
	case <-ctx.Done():
		return objstore.View{}, ctx.Err()
	}
}

func TestWithdrawalIsNotBlockedByStalledRefresh(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	st := &pauseOneViewStore{Store: memory.New(), captured: make(chan objstore.View), release: make(chan struct{})}
	m, err := New(WithStore(st))
	if err != nil {
		t.Fatal(err)
	}
	configureTestCert(t, m, "withdrawing", true)
	if _, err := m.Issue(ctx, "withdrawing", IssueOptions{}); err != nil {
		t.Fatal(err)
	}
	rec, err := m.GetCertificateRecord(ctx, "withdrawing")
	if err != nil {
		t.Fatal(err)
	}
	st.hold.Store(true)
	done := make(chan error, 1)
	go func() { done <- m.Refresh(ctx) }()
	var older objstore.View
	select {
	case older = <-st.captured:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	st.fail.Store(true)
	if err := m.DeleteCertificateIfVersion(ctx, rec.ID, rec.ConfigVersion); err != nil {
		t.Fatal(err)
	}
	certs := objstore.Range{Scope: m.storeScope, Kind: CollCerts}
	bundles := objstore.Range{Scope: m.storeScope, Kind: CollBundles}
	if err := m.applyWatchServingView(ctx, older, certs, bundles); err == nil {
		t.Fatal("stale reset accepted despite an outstanding local withdrawal")
	}
	hello := &tls.ClientHelloInfo{ServerName: "withdrawing.example.test"}
	if _, err := m.LookupCertificate(hello); err == nil {
		t.Fatal("stale reset restored a withdrawn slot")
	}
	st.fail.Store(false)
	close(st.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := m.LookupCertificate(hello); err == nil {
		t.Fatal("in-flight read restored a withdrawn slot")
	}
}

func TestWithPublishedBundleWorksOnReadOnlyStore(t *testing.T) {
	ctx := t.Context()
	base := memory.New()
	rw, err := New(WithStore(base))
	if err != nil {
		t.Fatal(err)
	}
	configureTestCert(t, rw, "pub", true)
	if _, err := rw.Issue(ctx, "pub", IssueOptions{}); err != nil {
		t.Fatal(err)
	}
	rec, err := rw.GetCertificateRecord(ctx, "pub")
	if err != nil {
		t.Fatal(err)
	}

	ro, err := New(WithStore(objstore.NewReadOnly(base)))
	if err != nil {
		t.Fatal(err)
	}
	var gotGen uint64
	if err := ro.WithPublishedBundle(ctx, "pub", rec.CurrentGeneration, rec.CurrentInfo.SHA256Fingerprint, true, "ops", func(_ context.Context, b CertificateBundle) error {
		gotGen = b.Generation
		return nil
	}); err != nil || gotGen != 1 {
		t.Fatalf("WithPublishedBundle on read-only store failed: gen=%d err=%v", gotGen, err)
	}

	// Concurrent adoption during callback must fail post-check with ErrConflict.
	err = ro.WithPublishedBundle(ctx, "pub", rec.CurrentGeneration, rec.CurrentInfo.SHA256Fingerprint, false, "ops", func(ctx context.Context, _ CertificateBundle) error {
		_, issueErr := rw.Issue(ctx, "pub", IssueOptions{Force: true})
		return issueErr
	})
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on concurrent change during WithPublishedBundle, got %v", err)
	}
}

func TestHTTP01AndTLSALPNPruneRespectsExpiresAndLeavesNoFences(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	base := memory.New()
	m, err := New(WithStore(base), WithClock(func() time.Time { return now }), WithTLSALPNEnabled(true))
	if err != nil {
		t.Fatal(err)
	}
	tok := "token-12345678901234567890"
	if err := m.setHTTP01Token(ctx, "run-1", "a.example.test", tok, tok+".thumb"); err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, err := generateTLSALPNCertificateAt("a.example.test", tok+".thumb", now)
	if err != nil {
		t.Fatal(err)
	}
	entry := tlsChallengeEntry{Host: "a.example.test", Operation: "run-1", Owner: "run-1", Dispatch: 1, Cert: certPEM, Key: keyPEM, Expires: now.Add(5 * time.Minute)}
	if err := m.setTLSALPNChallenge(ctx, entry); err != nil {
		t.Fatal(err)
	}
	// Pruning before Expires must retain active challenges even if store wall clock differs.
	if err := m.pruneHTTP01Tokens(ctx); err != nil {
		t.Fatal(err)
	}
	if err := m.pruneTLSALPNChallenges(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := base.Get(ctx, objstore.Key{Scope: objstore.DefaultScope, Kind: CollHTTP01, Name: tok}); err != nil {
		t.Fatalf("active HTTP-01 token prematurely pruned: %v", err)
	}
	if _, err := base.Get(ctx, objstore.Key{Scope: objstore.DefaultScope, Kind: CollTLSALPN01, Name: tlsChallengeID("a.example.test")}); err != nil {
		t.Fatalf("active TLS-ALPN-01 challenge prematurely pruned: %v", err)
	}

	// Advancing clock past Expires prunes both cleanly and leaves 0 CollFences.
	now = now.Add(6 * time.Minute)
	if err := m.pruneHTTP01Tokens(ctx); err != nil {
		t.Fatal(err)
	}
	if err := m.pruneTLSALPNChallenges(ctx); err != nil {
		t.Fatal(err)
	}
	if rows, err := base.List(ctx, objstore.Range{Scope: objstore.DefaultScope, Kind: CollHTTP01}); err != nil || len(rows) != 0 {
		t.Fatalf("expired HTTP-01 token remained: %d err=%v", len(rows), err)
	}
	if rows, err := base.List(ctx, objstore.Range{Scope: objstore.DefaultScope, Kind: CollTLSALPN01}); err != nil || len(rows) != 0 {
		t.Fatalf("expired TLS-ALPN challenge remained: %d err=%v", len(rows), err)
	}
	if fences, err := base.List(ctx, objstore.Range{Scope: objstore.DefaultScope, Kind: CollFences}); err != nil || len(fences) != 0 {
		t.Fatalf("single-key challenge ops leaked CollFences: %d err=%v", len(fences), err)
	}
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

func TestConfigureRetainsLatestLabelsAfterContention(t *testing.T) {
	ctx := t.Context()
	store := &interceptOwnershipStore{Store: memory.New()}
	m, err := New(WithStore(store))
	if err != nil {
		t.Fatal(err)
	}
	spec := CertificateRecord{ID: "app", CA: CASelfSigned, Domains: []string{"app.example.test"}, Labels: map[string]string{"tenant": "before"}}
	if _, err := m.UpsertCertificate(ctx, spec); err != nil {
		t.Fatal(err)
	}
	store.onCertGet = func() {
		update := spec
		update.Labels = map[string]string{"tenant": "after"}
		if _, err := m.UpsertCertificate(ctx, update); err != nil {
			t.Fatal(err)
		}
	}
	spec.Labels = nil
	spec.Name = "new name"
	saved, err := m.UpsertCertificate(ctx, spec)
	if err != nil || saved.Labels["tenant"] != "after" || saved.Name != spec.Name {
		t.Fatal("retry overwrote a concurrent routing change", err)
	}
}

type admissionConflict struct {
	objstore.Store
	conflictOnce bool
}

func (s *admissionConflict) Apply(ctx context.Context, changes []objstore.Change) (int64, error) {
	if s.conflictOnce {
		s.conflictOnce = false
		return 0, objstore.ErrConflict
	}
	return s.Store.Apply(ctx, changes)
}

type proofIPs struct{ ips []string }

func (p *proofIPs) Check(_ context.Context, _ []string, ips []string) ([]DomainProofCheckItem, error) {
	p.ips = slices.Clone(ips)
	items := make([]DomainProofCheckItem, len(ips))
	for i, ip := range ips {
		items[i] = DomainProofCheckItem{Identifier: ip, Verified: true}
	}
	return items, nil
}

func TestRetriedAdmissionKeepsOneCanonicalIP(t *testing.T) {
	st := &admissionConflict{Store: memory.New()}
	proof := new(proofIPs)
	m, err := New(WithStore(st), WithDomainProof(proof))
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	want := []string{"192.0.2.17"}
	if _, err := m.UpsertCertificate(ctx, CertificateRecord{ID: "ip-retry", IPs: want, CA: CASelfSigned, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	st.conflictOnce = true
	if _, err := m.Issue(ctx, "ip-retry", IssueOptions{}); err != nil || !slices.Equal(proof.ips, want) || st.conflictOnce {
		t.Fatalf("proof identifiers after admission retry: %v, %v", proof.ips, err)
	}
}
