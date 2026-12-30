package fastcert

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/fastabc/fastkit/objstore"
	"github.com/fastabc/fastkit/objstore/memory"
)

func TestDeleteRetryAfterConcurrentArchiveGrowth(t *testing.T) {
	ctx := t.Context()
	st := &limitedTxStore{Store: memory.New(), maxChanges: 8}
	m, err := New(WithStore(st))
	if err != nil {
		t.Fatal(err)
	}
	const id = "grow"
	configureTestCert(t, m, id, true)
	issue := func() {
		if _, err := m.Issue(ctx, id, IssueOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	issue()
	// The first attempt could delete everything at once. The retry must
	// commit at least one intermediate batch before removing the record.
	st.beforeApply = func() {
		for range 3 {
			issue()
		}
	}
	if err := m.DeleteCertificate(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := m.GetCertificateRecord(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deletion returned success with certificate still present: %v", err)
	}
	if versions, err := m.ListBundleVersions(ctx, id); err != nil || len(versions) != 0 {
		t.Fatalf("orphaned versions=%d err=%v", len(versions), err)
	}
}

func TestRecoverOnlyWinningAttemptPublishesInterruption(t *testing.T) {
	ctx := t.Context()
	st := &limitedTxStore{Store: memory.New(), maxChanges: 8}
	m, err := New(WithStore(st))
	if err != nil {
		t.Fatal(err)
	}
	op := Operation{CertID: "recover", OperationID: "expired", State: StateIssuing, Deadline: time.Now().Add(-time.Minute)}
	if err := putJSON(ctx, m.ledger(), CollOperations, op.OperationID, op); err != nil {
		t.Fatal(err)
	}
	events, unsubscribe := m.Broker().Subscribe(op.CertID, op.OperationID)
	defer unsubscribe()
	recoverOnce := func() {
		if err := m.Recover(ctx); err != nil {
			t.Fatal(err)
		}
	}
	st.beforeApply = recoverOnce
	recoverOnce()
	if len(events) != 1 {
		t.Fatalf("got %d terminal events for one committed transition", len(events))
	}
	if ev := <-events; ev.State != StateIssueFailed || ev.OperationID != op.OperationID {
		t.Fatalf("wrong event state=%s", ev.State)
	}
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

func TestArchiveKeyProjectionKeepsStagedWritesAndDeleteCAS(t *testing.T) {
	ctx := t.Context()
	st := memory.New()
	tx := newStoreTx(st, objstore.DefaultScope)
	key := tx.key(CollBundleVersions, "app/1")
	if _, err := st.Put(ctx, objstore.Object{Key: key, Data: []byte("archive1")}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"app/2", "app/3", "app2/1"} {
		if err := tx.Put(ctx, CollBundleVersions, name, []byte("staged")); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Delete(ctx, CollBundleVersions, "app/3"); err != nil {
		t.Fatal(err)
	}
	rows, err := tx.listKeysByPrefix(ctx, CollBundleVersions, "app/")
	if err != nil || len(rows) != 2 || rows[0].Key != key || rows[1].Key.Name != "app/2" || rows[0].Revision == 0 || rows[0].Data != nil || rows[1].Data != nil {
		t.Fatalf("expected sorted key-only projection of committed and staged generations; count=%d err=%v", len(rows), err)
	}
	if err := tx.Delete(ctx, CollBundleVersions, key.Name); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Put(ctx, objstore.Object{Key: key, Data: []byte("replacement")}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Apply(ctx, tx.buildChanges(false)); !errors.Is(err, objstore.ErrConflict) {
		t.Fatalf("stale projected revision must not delete replacement: got %v", err)
	}
}

func TestAssertOwnershipEnforcesAtomicReadSet(t *testing.T) {
	ctx := t.Context()
	base := memory.New()
	st := &hookStore{Store: base}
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

	beforeApplies := st.applies.Load()
	// Between CollCerts Get and CollOperations Get, mutate CollCerts to a newer config & run.
	st.onCertGetOnce = func() {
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
	if st.applies.Load() <= beforeApplies {
		t.Fatal("assertOwnership skipped Apply(CheckOnly)")
	}
}

func TestConfigureRetainsLatestLabelsAfterContention(t *testing.T) {
	ctx := t.Context()
	store := &hookStore{Store: memory.New()}
	m, err := New(WithStore(store))
	if err != nil {
		t.Fatal(err)
	}
	spec := CertificateRecord{ID: "app", CA: CASelfSigned, Domains: []string{"app.example.test"}, Labels: map[string]string{"tenant": "before"}}
	if _, err := m.UpsertCertificate(ctx, spec); err != nil {
		t.Fatal(err)
	}
	store.onCertGetOnce = func() {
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
	st := &hookStore{Store: memory.New()}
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
	st.failOnce = func() error { return objstore.ErrConflict }
	if _, err := m.Issue(ctx, "ip-retry", IssueOptions{}); err != nil || !slices.Equal(proof.ips, want) || st.failOnce != nil {
		t.Fatalf("proof identifiers after admission retry: %v, %v", proof.ips, err)
	}
}

func TestPruneSkipsRecreatedCertificateVersions(t *testing.T) {
	ctx := t.Context()
	st := &hookStore{Store: memory.New()}
	m, err := New(WithStore(st), WithMaxBundleVersions(4))
	if err != nil {
		t.Fatal(err)
	}
	const id = "reused"
	issue := func(n int) {
		configureTestCert(t, m, id, true)
		for range n {
			if _, err := m.Issue(ctx, id, IssueOptions{}); err != nil {
				t.Fatal(err)
			}
		}
	}
	issue(4)
	m.maxBundleVersions = 2
	// The scan selected generations 1 and 2 of the old record. Replace the
	// certificate before the first batch commits, forcing an optimistic retry.
	st.onCertGetOnce = func() {
		if err := m.DeleteCertificate(ctx, id); err != nil {
			t.Fatal(err)
		}
		issue(2)
	}
	if err := m.pruneBundleVersions(ctx); err != nil {
		t.Fatal(err)
	}
	versions, err := m.ListBundleVersions(ctx, id)
	if st.onCertGetOnce != nil || err != nil || len(versions) != 2 || versions[0].Generation != 2 || !versions[0].Current || versions[1].Generation != 1 {
		t.Fatalf("prune removed replacement history: remaining=%d err=%v", len(versions), err)
	}
}
