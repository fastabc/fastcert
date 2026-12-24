package fastcert

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// Only interrupt a single selected operation write, inside its transaction.
// All other operations, including a failure recorded after cancellation, use
// the real MemoryStore with its normal context enforcement.
type interruptionStore struct {
	Store
	target  string
	entered chan Operation
	tripped atomic.Bool
}

type interruptionTx struct {
	Tx
	store *interruptionStore
}

func (s *interruptionStore) WithTx(ctx context.Context, fn func(Tx) error) error {
	return s.Store.WithTx(ctx, func(tx Tx) error {
		return fn(&interruptionTx{Tx: tx, store: s})
	})
}

func (tx *interruptionTx) Put(ctx context.Context, collection, id string, data []byte) error {
	if collection == CollOperations {
		var op Operation
		if err := unmarshalJSON(data, &op); err != nil {
			return err
		}
		if op.State == tx.store.target && tx.store.tripped.CompareAndSwap(false, true) {
			select {
			case tx.store.entered <- op:
			case <-ctx.Done():
				return ctx.Err()
			}
			<-ctx.Done()
			return ctx.Err()
		}
	}
	return tx.Tx.Put(ctx, collection, id, data)
}

func waitLocalFlight(t *testing.T, m *Manager, id string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	for m.Broker().hasActiveRun("interrupt", id) {
		select {
		case <-ctx.Done():
			t.Fatal("run did not unregister")
		case <-time.After(time.Millisecond):
		}
	}
}

func TestCancelledCheckpointsBecomeDurableFailures(t *testing.T) {
	for _, target := range []string{StateIssuing, StateCandidate, StateDeploying, StateAdopted} {
		t.Run(target, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			s := &interruptionStore{Store: NewMemoryStore(), target: target, entered: make(chan Operation, 1)}
			m, err := New(WithStore(s))
			if err != nil {
				t.Fatal(err)
			}
			if target == StateDeploying {
				m.deployHook = func(_ context.Context, r DeployRequest) (DeployReceipt, error) {
					return DeployReceipt{OperationID: r.OperationID, Generation: r.Generation, SHA256Fingerprint: r.Bundle.Info.SHA256Fingerprint}, nil
				}
			}
			configureTestCert(t, m, "interrupt", true)
			id, err := m.IssueAsync(ctx, "interrupt", IssueOptions{})
			if err != nil {
				t.Fatal(err)
			}
			var before Operation
			select {
			case before = <-s.entered:
			case <-ctx.Done():
				t.Fatal("run did not reach target", target)
			}
			if !m.Broker().Cancel("interrupt", id) {
				t.Fatal("failed to cancel")
			}
			waitLocalFlight(t, m, id)
			var durable Operation
			if err := getJSON(ctx, s, CollOperations, id, &durable); err != nil {
				t.Fatal(err)
			}
			want := StateIssueFailed
			if target != StateIssuing {
				want = StateDeployFailed
			}
			if durable.State != want || durable.FinishedAt.IsZero() {
				t.Fatalf("cancelled run retained state=%q instead of %q", durable.State, want)
			}
			if target != StateIssuing {
				// Adoption discards Candidate in its local proposed DB update. The
				// earlier checkpoint is the source of the candidate in that case.
				if durable.Candidate == nil {
					t.Fatal("lost candidate")
				}
				if before.Candidate != nil && before.Candidate.Info.SHA256Fingerprint != durable.Candidate.Info.SHA256Fingerprint {
					t.Fatal("changed candidate")
				}
			}
			retry, err := m.Issue(ctx, "interrupt", IssueOptions{})
			if err != nil || retry.State != StateAdopted {
				t.Fatalf("retry not admitted: state=%q err=%v", retry.State, err)
			}
			if durable.Candidate != nil {
				record, err := m.Get(ctx, "interrupt")
				if err != nil || record.CurrentInfo.SHA256Fingerprint != durable.Candidate.Info.SHA256Fingerprint {
					t.Fatal("retry generated a new candidate", err)
				}
			}
		})
	}
}

func TestSynchronousCancelAfterReceiptPreservesCandidate(t *testing.T) {
	var m *Manager
	var calls int
	m, _ = New(WithDeployHook(func(_ context.Context, r DeployRequest) (DeployReceipt, error) {
		calls++
		if calls == 1 {
			m.Broker().Cancel(r.CertID, r.OperationID)
		}
		return DeployReceipt{OperationID: r.OperationID, Generation: r.Generation, SHA256Fingerprint: r.Bundle.Info.SHA256Fingerprint}, nil
	}))
	configureTestCert(t, m, "interrupt", true)
	op, err := m.Issue(t.Context(), "interrupt", IssueOptions{})
	if !errors.Is(err, context.Canceled) || op.State != StateDeployFailed {
		t.Fatalf("cancelled operation not finalized: state=%q err=%v", op.State, err)
	}
	var durable Operation
	if err := getJSON(t.Context(), m.store, CollOperations, op.OperationID, &durable); err != nil || durable.Candidate == nil {
		t.Fatal("candidate not preserved", err)
	}
	op, err = m.Issue(t.Context(), "interrupt", IssueOptions{})
	if err != nil || op.State != StateAdopted {
		t.Fatal("retry did not adopt", err)
	}
	record, err := m.Get(t.Context(), "interrupt")
	if err != nil || record.CurrentInfo.SHA256Fingerprint != durable.Candidate.Info.SHA256Fingerprint {
		t.Fatal("retry issued different bundle", err)
	}
}

var errUncertainCommit = errors.New("fixture lost commit response")

type uncertainCommitStore struct {
	Store
	lost atomic.Bool
}
type commitObserverTx struct {
	Tx
	adopted bool
}

func (tx *commitObserverTx) Put(ctx context.Context, col, id string, data []byte) error {
	if col == CollOperations {
		var op Operation
		if err := unmarshalJSON(data, &op); err != nil {
			return err
		}
		tx.adopted = op.State == StateAdopted
	}
	return tx.Tx.Put(ctx, col, id, data)
}
func (s *uncertainCommitStore) WithTx(ctx context.Context, fn func(Tx) error) error {
	var adopted bool
	err := s.Store.WithTx(ctx, func(tx Tx) error {
		observer := &commitObserverTx{Tx: tx}
		err := fn(observer)
		adopted = observer.adopted
		return err
	})
	if err == nil && adopted && s.lost.CompareAndSwap(false, true) {
		return errUncertainCommit
	}
	return err
}
func TestConfirmedAdoptionAfterLostCommitResponse(t *testing.T) {
	store := &uncertainCommitStore{Store: NewMemoryStore()}
	m, _ := New(WithStore(store))
	configureTestCert(t, m, "interrupt", true)
	run, err := m.Issue(t.Context(), "interrupt", IssueOptions{})
	if err != nil || run.State != StateAdopted || !store.lost.Load() {
		t.Fatalf("valid committed adoption not reconciled: state=%q err=%v", run.State, err)
	}
	rec, err := m.Get(t.Context(), "interrupt")
	if err != nil || rec.Status != StateAdopted || rec.CurrentGeneration != 1 {
		t.Fatal("adoption was overwritten", err)
	}
	runs, err := m.ListRuns(t.Context(), "interrupt")
	if err != nil || len(runs) != 1 {
		t.Fatal("duplicated operation", err)
	}
}
func TestTerminalFailureCannotOverwriteAnotherRun(t *testing.T) {
	m, _ := New()
	configureTestCert(t, m, "interrupt", true)
	run := &flight{manager: m}
	ctx, done, err := run.beginIssue(t.Context(), "interrupt", IssueOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	rec, err := m.Get(ctx, "interrupt")
	if err != nil {
		t.Fatal(err)
	}
	rec.LastRunID = "newer"
	rec.CurrentGeneration = 2
	rec.Status = StateAdopted
	if err := putJSON(ctx, m.store, CollCerts, rec.ID, rec); err != nil {
		t.Fatal(err)
	}
	err = run.finishFailure(ctx, StateIssueFailed, "interrupted", context.Canceled)
	if !errors.Is(err, ErrConflict) {
		t.Fatal("stale terminal failure should not commit", err)
	}
	fresh, err := m.Get(ctx, "interrupt")
	if err != nil || fresh.LastRunID != "newer" || fresh.CurrentGeneration != 2 || fresh.Status != StateAdopted {
		t.Fatal("successor overwritten", err)
	}
	saved, err := m.GetRun(ctx, run.op.OperationID)
	if err != nil || saved.State != StateAccepted {
		t.Fatal("stale terminal result recorded", err)
	}
}
