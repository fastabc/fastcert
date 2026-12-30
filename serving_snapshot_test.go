package fastcert

import (
	"context"
	"crypto/tls"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fastabc/fastkit/objstore"
	"github.com/fastabc/fastkit/objstore/memory"
)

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

// Reject a backend read that materializes private bundles for prefix siblings.
type boundedBundleView struct{ objstore.Store }

func (s boundedBundleView) View(ctx context.Context, ranges []objstore.Range) (objstore.View, error) {
	for _, r := range ranges {
		if r.NamePrefix != "" && r.Limit != 1 {
			return objstore.View{}, errors.New("unbounded named bundle read")
		}
	}
	return s.Store.View(ctx, ranges)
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

	ro, err := New(WithStore(boundedBundleView{objstore.NewReadOnly(base)}))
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

	// A prefix-only hit must not invoke the callback for the wrong certificate.
	err = ro.WithPublishedBundle(ctx, "pu", rec.CurrentGeneration, rec.CurrentInfo.SHA256Fingerprint, true, "ops", func(context.Context, CertificateBundle) error {
		t.Fatal("published material from a different certificate")
		return nil
	})
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("WithPublishedBundle(prefix only) = %v, want ErrNotFound", err)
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

func TestServingLookupBindsIdentityAndSAN(t *testing.T) {
	ctx := t.Context()
	m, err := New()
	if err != nil {
		t.Fatal(err)
	}
	const host = "shared.example.test"
	for _, id := range []string{"a-control", "z-edge"} {
		if _, err := m.UpsertCertificate(ctx, CertificateRecord{ID: id, Domains: []string{host}, CA: CASelfSigned, Enabled: true}); err != nil {
			t.Fatal(err)
		}
		if _, err := m.Issue(ctx, id, IssueOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	a, err := m.LookupCertificateForID("a-control", host)
	if err != nil {
		t.Fatal(err)
	}
	b, err := m.LookupCertificateForID("z-edge", host)
	if err != nil || a.Leaf.Equal(b.Leaf) {
		t.Fatal("same SAN routed across IDs", err)
	}
	for _, tc := range [][2]string{{"missing", host}, {"a-control", "other.example.test"}, {"a-control", ""}, {"a-control", "*.example.test"}} {
		if c, err := m.LookupCertificateForID(tc[0], tc[1]); err == nil || c != nil {
			t.Fatal("invalid identity/name accepted")
		}
	}
	rec, err := m.GetCertificateRecord(ctx, "a-control")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.DeleteCertificateIfVersion(ctx, rec.ID, rec.ConfigVersion); err != nil {
		t.Fatal(err)
	}
	if c, err := m.LookupCertificateForID(rec.ID, host); err == nil || c != nil {
		t.Fatal("withdrawn identity remained available")
	}
	if remaining, err := m.LookupCertificateForID("z-edge", host); err != nil || !remaining.Leaf.Equal(b.Leaf) {
		t.Fatal("withdrawal affected sibling")
	}
}

func TestRefreshKeepsOnlyStillEnabledLastGoodGeneration(t *testing.T) {
	m, _ := New()
	ctx := t.Context()
	for _, id := range []string{"a", "b"} {
		configureTestCert(t, m, id, true)
		if _, err := m.Issue(ctx, id, IssueOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	b, err := m.GetBundle(ctx, "b", true)
	if err != nil {
		t.Fatal(err)
	}
	bad := b
	bad.Info.SHA256Fingerprint = "synthetic wrong fingerprint"
	if err := putJSON(ctx, m.ledger(), CollBundles, "b", bad); err != nil {
		t.Fatal(err)
	}
	if err := m.Refresh(ctx); err == nil {
		t.Fatal("invalid bundle accepted")
	}
	if _, err := m.LookupCertificate(&tls.ClientHelloInfo{ServerName: "b.example.test"}); err != nil {
		t.Fatal("valid last-good slot lost", err)
	}
	rec, err := m.GetCertificateRecord(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	rec.Enabled = false
	if _, err := m.UpdateCertificateIfVersion(ctx, rec, nil, rec.ConfigVersion); err != nil {
		t.Fatal(err)
	}
	if _, err := m.LookupCertificate(&tls.ClientHelloInfo{ServerName: "a.example.test"}); err == nil {
		t.Fatal("disabled cert still served despite other failure")
	}
	if _, err := m.LookupCertificate(&tls.ClientHelloInfo{ServerName: "b.example.test"}); err != nil {
		t.Fatal("unrelated last-good lost", err)
	}
	if err := putJSON(ctx, m.ledger(), CollBundles, "b", b); err != nil {
		t.Fatal(err)
	}
	if err := m.SyncIfChanged(ctx); err != nil {
		t.Fatal("dirty watermark did not retry", err)
	}
	rec, err = m.GetCertificateRecord(ctx, "b")
	if err != nil {
		t.Fatal(err)
	}
	rec.CurrentGeneration++
	if err := putJSON(ctx, m.ledger(), CollCerts, "b", rec); err != nil {
		t.Fatal(err)
	}
	if err := m.Refresh(ctx); err == nil {
		t.Fatal("generation mismatch accepted")
	}
	if _, err := m.LookupCertificate(&tls.ClientHelloInfo{ServerName: "b.example.test"}); err == nil {
		t.Fatal("wrong-generation LKG still served")
	}
}

func TestRefreshDoesNotReapplyOlderView(t *testing.T) {
	ctx := t.Context()
	m, err := New()
	if err != nil {
		t.Fatal(err)
	}
	configureTestCert(t, m, "rotated", true)
	if _, err := m.Issue(ctx, "rotated", IssueOptions{}); err != nil {
		t.Fatal(err)
	}
	certs := objstore.Range{Scope: m.storeScope, Kind: CollCerts}
	bundles := objstore.Range{Scope: m.storeScope, Kind: CollBundles}
	older, err := m.store.View(ctx, []objstore.Range{certs, bundles})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := m.GetCertificateRecord(ctx, "rotated")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.DeleteCertificateIfVersion(ctx, rec.ID, rec.ConfigVersion); err != nil {
		t.Fatal(err)
	}
	// A coherent watch reset can finish after a newer local refresh.
	if err := m.applyWatchServingView(ctx, older, certs, bundles); err != nil {
		t.Fatal(err)
	}
	if _, err := m.LookupCertificate(&tls.ClientHelloInfo{ServerName: "rotated.example.test"}); err == nil {
		t.Fatal("older view replaced the current serving snapshot")
	}
}

func TestRefreshIsolatesUnreadableCertificateRecord(t *testing.T) {
	ctx := t.Context()
	m, err := New()
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"corrupt", "disabled", "healthy"} {
		configureTestCert(t, m, id, true)
		if _, err := m.Issue(ctx, id, IssueOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	// Model two writes made by another process; only one row is unreadable.
	if err := m.ledger().Put(ctx, CollCerts, "corrupt", []byte("{")); err != nil {
		t.Fatal(err)
	}
	rec, err := m.GetCertificateRecord(ctx, "disabled")
	if err != nil {
		t.Fatal(err)
	}
	rec.Enabled = false
	if err := putJSON(ctx, m.ledger(), CollCerts, rec.ID, rec); err != nil {
		t.Fatal(err)
	}
	if err := m.Refresh(ctx); err == nil {
		t.Fatal("corrupt metadata did not mark refresh incomplete")
	}
	for _, id := range []string{"corrupt", "disabled", "healthy"} {
		_, err := m.LookupCertificate(&tls.ClientHelloInfo{ServerName: id + ".example.test"})
		if (err == nil) != (id == "healthy") {
			t.Errorf("%s: unexpected serving state: %v", id, err)
		}
	}
}
