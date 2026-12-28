package fastcert

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/fastabc/fastkit/objstore/memory"
)

func TestRollbackCancelledAfterReceipt(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	m, err := New(WithDeployHook(func(_ context.Context, req DeployRequest) (DeployReceipt, error) {
		if req.IsRollback {
			cancel() // e.g. the HTTP client disconnects after deployment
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
	rec, err := m.RollbackBundleVersion(ctx, "cancel", 1, RollbackOptions{})
	if err != nil || rec.CurrentGeneration != 2 {
		t.Fatalf("deployed rollback must still be adopted: generation=%d err=%v", rec.CurrentGeneration, err)
	}
	op, err := m.GetOperation(t.Context(), rec.LastOperationID)
	if err != nil || op.State != StateAdopted || op.ReconcileRequired {
		t.Fatalf("rollback operation: state=%s reconcile=%t err=%v", op.State, op.ReconcileRequired, err)
	}
}

func TestRollbackCancelledBeforeDeployNeedsNoReset(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	st := &hookStore{Store: memory.New()}
	rollbacks := 0
	m, err := New(WithStore(st), WithDeployHook(func(_ context.Context, req DeployRequest) (DeployReceipt, error) {
		if req.IsRollback {
			rollbacks++
		}
		return exactReceipt(req), nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	configureTestCert(t, m, "early", true)
	if _, err := m.Issue(ctx, "early", IssueOptions{}); err != nil {
		t.Fatal(err)
	}
	// Admission is the rollback's first commit. The caller goes away right
	// after it, before the owner check and the deploy hook.
	st.afterOnce = cancel
	if _, err := m.RollbackBundleVersion(ctx, "early", 1, RollbackOptions{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("rollback error = %v", err)
	}
	checkAbandonedRollback(t, m, "early")
	if rollbacks != 1 {
		t.Fatalf("deploy hook calls = %d, want only the retry", rollbacks)
	}
}

// checkAbandonedRollback verifies a rollback that stopped before its deploy
// hook does not block renewals and a later rollback succeeds without reset.
func checkAbandonedRollback(t *testing.T, m *Manager, id string) {
	t.Helper()
	ctx := t.Context()
	rec, err := m.GetCertificateRecord(ctx, id)
	if err != nil || rec.CurrentGeneration != 1 {
		t.Fatalf("generation=%d err=%v", rec.CurrentGeneration, err)
	}
	op, err := m.GetOperation(ctx, rec.LastOperationID)
	if err != nil || op.State != StateIssueFailed || op.ReconcileRequired || op.requiresDeployReset() || op.FinishedAt.IsZero() {
		t.Fatalf("abandoned rollback: state=%s reconcile=%t err=%v", op.State, op.ReconcileRequired, err)
	}
	if rec, err = m.RollbackBundleVersion(ctx, id, 1, RollbackOptions{}); err != nil || rec.CurrentGeneration != 2 {
		t.Fatalf("rollback after abandoned admission: generation=%d err=%v", rec.CurrentGeneration, err)
	}
}

func TestRollbackHookFailureRequiresReset(t *testing.T) {
	ctx := t.Context()
	fail := errors.New("publisher unavailable")
	m, err := New(WithDeployHook(func(_ context.Context, req DeployRequest) (DeployReceipt, error) {
		if req.IsRollback {
			return DeployReceipt{}, fail
		}
		return exactReceipt(req), nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	configureTestCert(t, m, "hookfail", true)
	if _, err := m.Issue(ctx, "hookfail", IssueOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.RollbackBundleVersion(ctx, "hookfail", 1, RollbackOptions{}); !errors.Is(err, fail) {
		t.Fatalf("rollback error = %v", err)
	}
	checkUnconfirmedRollback(t, m, "hookfail")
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
		checkAbandonedRollback(t, m, "lost")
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

func TestRollbackReceiptAfterLeaseExpiryRequiresReconciliation(t *testing.T) {
	ctx := t.Context()
	now := time.Now().UTC()
	m, err := New(WithClock(func() time.Time { return now }), WithDeployHook(func(_ context.Context, r DeployRequest) (DeployReceipt, error) {
		if r.IsRollback {
			now = now.Add(operationTTL) // elapsed while the host published, before any recovery ran
		}
		return exactReceipt(r), nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	configureTestCert(t, m, "deadline", true)
	if _, err := m.Issue(ctx, "deadline", IssueOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.RollbackBundleVersion(ctx, "deadline", 1, RollbackOptions{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expired rollback adopted: %v", err)
	}
	if err := m.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	rec, err := m.GetCertificateRecord(ctx, "deadline")
	if err != nil || rec.CurrentGeneration != 1 {
		t.Fatalf("generation changed: %d, %v", rec.CurrentGeneration, err)
	}
	op, err := m.GetOperation(ctx, rec.LastOperationID)
	if err != nil || !op.ReconcileRequired || op.State != StateDeployFailed {
		t.Fatalf("recovery lost unconfirmed deploy: state=%s reconcile=%t err=%v", op.State, op.ReconcileRequired, err)
	}
}

func TestBundleArchiveBindsMaterialGenerationToHistoryKey(t *testing.T) {
	ctx := t.Context()
	deploys := 0
	m, err := New(WithDeployHook(func(_ context.Context, r DeployRequest) (DeployReceipt, error) {
		deploys++
		return exactReceipt(r), nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	const certID = "archive"
	configureTestCert(t, m, certID, true)
	if _, err := m.Issue(ctx, certID, IssueOptions{}); err != nil {
		t.Fatal(err)
	}
	key := bundleVersionKey(certID, 1)
	var original archivedBundleRecord
	if err := getJSON(ctx, m.ledger(), CollBundleVersions, key, &original); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"envelope", "material"} {
		saved := original
		if kind == "envelope" {
			saved.Generation++
			saved.Bundle.Generation++
		} else {
			saved.Bundle.Generation++
		}
		if err := putJSON(ctx, m.ledger(), CollBundleVersions, key, saved); err != nil {
			t.Fatal(err)
		}
		if _, err := m.ListBundleVersions(ctx, certID); !errors.Is(err, ErrConflict) {
			t.Fatalf("%s: listed mismatched version: %v", kind, err)
		}
		if _, err := m.GetBundleVersion(ctx, certID, 1); !errors.Is(err, ErrConflict) {
			t.Fatalf("%s: fetched mismatched version: %v", kind, err)
		}
		if key, err := m.ExportBundleVersionKey(ctx, certID, 1, "test"); len(key) != 0 || !errors.Is(err, ErrConflict) {
			t.Fatalf("%s: exported mismatched version: %v", kind, err)
		}
		if _, err := m.RollbackBundleVersion(ctx, certID, 1, RollbackOptions{}); !errors.Is(err, ErrConflict) || deploys != 1 {
			t.Fatalf("%s: mismatched source reached rollback: %v", kind, err)
		}
	}
}

func TestResetResolvesExpiredRollbackBeforeRecovery(t *testing.T) {
	ctx := t.Context()
	now := time.Now().UTC()
	m, err := New(WithClock(func() time.Time { return now }), WithDeployHook(func(_ context.Context, req DeployRequest) (DeployReceipt, error) {
		return exactReceipt(req), nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	const id = "crash"
	configureTestCert(t, m, id, true)
	if _, err := m.Issue(ctx, id, IssueOptions{}); err != nil {
		t.Fatal(err)
	}
	// Simulate a process that stopped while its rollback hook was running.
	const opID = "rollback_crash"
	if err := m.withTx(ctx, func(tx *storeTx) error {
		var rec CertificateRecord
		if err := readStoredCertificate(ctx, tx, id, &rec); err != nil {
			return err
		}
		op := Operation{
			OperationID: opID, CertID: id, Owner: opID, Dispatch: 2, Deadline: now.Add(operationTTL),
			Trigger: "rollback", Purpose: "rollback", State: StateDeploying, Stage: "deploying",
			ReconcileRequired: true, Generation: rec.CurrentGeneration + 1, StartedAt: now, UpdatedAt: now,
		}
		rec.LastOperationID = opID
		if err := putJSON(ctx, tx, CollOperations, opID, op); err != nil {
			return err
		}
		return putJSON(ctx, tx, CollCerts, id, rec)
	}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(operationTTL)
	if _, err := m.Issue(ctx, id, IssueOptions{}); !errors.Is(err, ErrCandidateNeedsReview) {
		t.Fatalf("issue before reset = %v", err)
	}
	// The error asks for a reset; it must succeed before Recover runs.
	if err := m.ResetOperation(ctx, id, opID); err != nil {
		t.Fatalf("reset of expired rollback: %v", err)
	}
	op, err := m.GetOperation(ctx, opID)
	if err != nil || op.State != StateSuperseded || op.FinishedAt.IsZero() {
		t.Fatalf("reset operation: state=%s err=%v", op.State, err)
	}
	if _, err := m.Issue(ctx, id, IssueOptions{}); err != nil {
		t.Fatalf("issue after reset: %v", err)
	}
}
