package fastcert

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/fastabc/fastkit/objstore/memory"
)

func TestPruneSkipsRecreatedCertificateVersions(t *testing.T) {
	ctx := t.Context()
	st := &interceptOwnershipStore{Store: memory.New()}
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
	st.onCertGet = func() {
		if err := m.DeleteCertificate(ctx, id); err != nil {
			t.Fatal(err)
		}
		issue(2)
	}
	if err := m.pruneBundleVersions(ctx); err != nil {
		t.Fatal(err)
	}
	versions, err := m.ListBundleVersions(ctx, id)
	if st.onCertGet != nil || err != nil || len(versions) != 2 || versions[0].Generation != 2 || !versions[0].Current || versions[1].Generation != 1 {
		t.Fatalf("prune removed replacement history: remaining=%d err=%v", len(versions), err)
	}
}

func TestRollbackCancelledAfterReceipt(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	m, err := New(WithDeployHook(func(_ context.Context, req DeployRequest) (DeployReceipt, error) {
		if req.IsRollback {
			cancel()
		}
		return exactReceipt(req), nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	configureTestCert(t, m, "cancel", true)
	if _, err := m.Issue(ctx, "cancel", IssueOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.RollbackBundleVersion(ctx, "cancel", 1, RollbackOptions{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("rollback error = %v", err)
	}
	checkUnconfirmedRollback(t, m, "cancel")
}

func checkUnconfirmedRollback(t *testing.T, m *Manager, id string) {
	t.Helper()
	ctx := t.Context()
	rec, err := m.GetCertificateRecord(ctx, id)
	if err != nil || rec.CurrentGeneration != 1 {
		t.Fatalf("generation=%d err=%v", rec.CurrentGeneration, err)
	}
	op, err := m.GetOperation(ctx, rec.LastOperationID)
	if err != nil || op.State != StateDeployFailed || !op.ReconcileRequired || op.FinishedAt.IsZero() {
		t.Fatalf("unsettled rollback: state=%s reconcile=%t err=%v", op.State, op.ReconcileRequired, err)
	}
	if _, err := m.RollbackBundleVersion(ctx, id, 1, RollbackOptions{}); !errors.Is(err, ErrCandidateNeedsReview) {
		t.Fatalf("unconfirmed deployment should block another rollback: %v", err)
	}
	if err := m.ResetOperation(ctx, id, op.OperationID); err != nil {
		t.Fatalf("explicit reset failed: %v", err)
	}
}

func TestShutdownDrainsRollback(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	entered := make(chan struct{})
	cancelled := make(chan struct{})
	release := make(chan struct{})
	defer closeIfOpen(release)
	m, err := New(WithDeployHook(func(runCtx context.Context, req DeployRequest) (DeployReceipt, error) {
		if req.IsRollback {
			close(entered)
			<-runCtx.Done()
			close(cancelled)
			<-release
			return DeployReceipt{}, runCtx.Err()
		}
		return exactReceipt(req), nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	configureTestCert(t, m, "shutdown", true)
	if _, err := m.Issue(ctx, "shutdown", IssueOptions{}); err != nil {
		t.Fatal(err)
	}
	rolled := make(chan error, 1)
	go func() {
		_, err := m.RollbackBundleVersion(ctx, "shutdown", 1, RollbackOptions{})
		rolled <- err
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	drained := make(chan error, 1)
	go func() { drained <- m.Shutdown(ctx) }()
	select {
	case err := <-drained:
		t.Fatalf("shutdown returned before deployment cleanup: %v", err)
	case <-cancelled:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	close(release)
	if err := <-drained; err != nil {
		t.Fatal(err)
	}
	if err := <-rolled; !errors.Is(err, context.Canceled) {
		t.Fatalf("rollback error = %v", err)
	}
	rec, err := m.GetCertificateRecord(ctx, "shutdown")
	if err != nil || rec.CurrentGeneration != 1 {
		t.Fatalf("unexpected adoption: %v", err)
	}
	op, err := m.GetOperation(ctx, rec.LastOperationID)
	if err != nil || op.State != StateDeployFailed || !op.ReconcileRequired {
		t.Fatalf("shutdown lost deployment outcome: %v", err)
	}
}

func TestRollbackReconcilesLostCommitResponse(t *testing.T) {
	for _, target := range []string{StateDeploying, StateAdopted} {
		t.Run(target, func(t *testing.T) { testRollbackLostReply(t, target, false) })
	}
	t.Run("expired before deploy", func(t *testing.T) { testRollbackLostReply(t, StateDeploying, true) })
}

func testRollbackLostReply(t *testing.T, target string, expire bool) {
	ctx := t.Context()
	now := time.Now()
	store := &uncertainCommitStore{Store: memory.New(), target: target}
	if expire {
		store.onLost = func() { now = now.Add(operationTTL) }
	}
	store.lost.Store(true) // Only lose the rollback response.
	deploys := 0
	m, err := New(WithStore(store), WithClock(func() time.Time { return now }), WithDeployHook(func(_ context.Context, req DeployRequest) (DeployReceipt, error) {
		deploys++
		return exactReceipt(req), nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	configureTestCert(t, m, "lost", true)
	if _, err := m.Issue(ctx, "lost", IssueOptions{}); err != nil {
		t.Fatal(err)
	}
	store.lost.Store(false)
	rec, err := m.RollbackBundleVersion(ctx, "lost", 1, RollbackOptions{})
	if expire {
		if !store.lost.Load() || !errors.Is(err, ErrConflict) || deploys != 1 {
			t.Fatalf("expired operation: deploys=%d err=%v", deploys, err)
		}
		checkUnconfirmedRollback(t, m, "lost")
		return
	}
	if err != nil || !store.lost.Load() || rec.CurrentGeneration != 2 || deploys != 2 || m.currentServing()["lost"].generation != 2 {
		t.Fatalf("lost reply: generation=%d deploys=%d err=%v", rec.CurrentGeneration, deploys, err)
	}
	op, err := m.GetOperation(ctx, rec.LastOperationID)
	if err != nil || op.State != StateAdopted || op.ReconcileRequired {
		t.Fatalf("committed rollback lost: %v", err)
	}
}

func TestRollbackDerivesSplitFilesFromVerifiedChain(t *testing.T) {
	ctx := t.Context()
	m, err := New(WithDeployHook(func(_ context.Context, req DeployRequest) (DeployReceipt, error) {
		if req.IsRollback && (!bytes.Equal(req.Bundle.LeafPEM, req.Bundle.FullchainPEM) || len(req.Bundle.ChainPEM) != 0) {
			t.Error("stale split files reached deploy hook")
		}
		return exactReceipt(req), nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	configureTestCert(t, m, "split", true)
	if _, err := m.Issue(ctx, "split", IssueOptions{}); err != nil {
		t.Fatal(err)
	}
	key := bundleVersionKey("split", 1)
	var archived archivedBundleRecord
	if err := getJSON(ctx, m.ledger(), CollBundleVersions, key, &archived); err != nil {
		t.Fatal(err)
	}
	archived.Bundle.LeafPEM = nil
	archived.Bundle.ChainPEM = []byte("stale")
	if err := putJSON(ctx, m.ledger(), CollBundleVersions, key, archived); err != nil {
		t.Fatal(err)
	}
	if _, err := m.RollbackBundleVersion(ctx, "split", 1, RollbackOptions{}); err != nil {
		t.Fatal(err)
	}
	got, err := m.GetBundle(ctx, "split", false)
	if err != nil || !bytes.Equal(got.LeafPEM, got.FullchainPEM) || len(got.ChainPEM) != 0 {
		t.Fatalf("adopted split files differ from verified chain: %v", err)
	}
}
