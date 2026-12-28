package fastcert

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/fastabc/fastkit/objstore"
	"github.com/fastabc/fastkit/objstore/memory"
)

// Let a competing transaction win exactly once, after the callback has
// prepared all its mutations. The real store checks the stale revisions.
type competingWriterStore struct {
	*limitedTxStore
	beforeApply func()
}

func (s *competingWriterStore) Apply(ctx context.Context, changes []objstore.Change) (int64, error) {
	if fn := s.beforeApply; fn != nil {
		s.beforeApply = nil
		fn()
	}
	return s.limitedTxStore.Apply(ctx, changes)
}

func TestDeleteRetryAfterConcurrentArchiveGrowth(t *testing.T) {
	ctx := t.Context()
	st := &competingWriterStore{limitedTxStore: &limitedTxStore{Store: memory.New(), maxChanges: 8}}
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
	st := &competingWriterStore{limitedTxStore: &limitedTxStore{Store: memory.New(), maxChanges: 8}}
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

func TestDNSCleanupRetryDiscardsLosingClaim(t *testing.T) {
	ctx := t.Context()
	st := &competingWriterStore{limitedTxStore: &limitedTxStore{Store: memory.New(), maxChanges: 8}}
	m, err := New(WithStore(st))
	if err != nil {
		t.Fatal(err)
	}
	dns := &cleanupCounter{}
	if err := m.RegisterDNSProviderFactory("test", func(map[string]string) (DNSProvider, error) { return dns, nil }); err != nil {
		t.Fatal(err)
	}
	target := BuildDNSTarget("app.example.test", "synthetic.thumb", "example.test", "", 60)
	pending, _, err := prepareDNSRecord(resolvedDNSProvider{provider: dns, name: "test"}, "", target)
	if err != nil {
		t.Fatal(err)
	}
	op := Operation{CertID: "cleanup", OperationID: "terminal", State: StateIssueFailed, DNSRecords: []PendingDNSRecord{pending}}
	if err := putJSON(ctx, m.ledger(), CollOperations, op.OperationID, op); err != nil {
		t.Fatal(err)
	}
	// The winner both claims and cleans the record before the loser's
	// original Apply returns a conflict. No second external call is needed.
	st.beforeApply = func() {
		if err := m.Recover(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := m.GetOperation(ctx, op.OperationID)
	if err != nil || len(got.DNSRecords) != 1 || got.DNSRecords[0].CleanupStatus != "cleaned" || dns.calls != 1 {
		t.Fatalf("cleanup calls=%d err=%v", dns.calls, err)
	}
}
