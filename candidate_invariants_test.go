package fastcert

import (
	"context"
	"crypto/tls"
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fastabc/fastkit/objstore"
	"github.com/fastabc/fastkit/objstore/file"
	"github.com/fastabc/fastkit/objstore/memory"
)

func exactReceipt(req DeployRequest) DeployReceipt {
	return DeployReceipt{OperationID: req.OperationID, Generation: req.Generation, SHA256Fingerprint: req.Bundle.Info.SHA256Fingerprint}
}

func closeIfOpen(ch chan struct{}) {
	select {
	case <-ch:
	default:
		close(ch)
	}
}

func TestExpiredExecutorCannotAdoptOrOverwriteSuccessor(t *testing.T) {
	for _, kind := range []string{"memory", "file"} {
		t.Run(kind, func(t *testing.T) {
			var store objstore.Store
			if kind == "file" {
				fs, err := file.Open(filepath.Join(t.TempDir(), "state"), file.Options{})
				if err != nil {
					t.Fatal(err)
				}
				defer fs.Close()
				store = fs
			} else {
				store = memory.New()
			}
			s1, s2 := store, store
			var now atomic.Int64
			now.Store(time.Now().UTC().UnixNano())
			clock := func() time.Time { return time.Unix(0, now.Load()).UTC() }
			entered := make(chan DeployRequest, 1)
			release := make(chan struct{})
			a, _ := New(WithStore(s1), WithClock(clock), WithDeployHook(func(_ context.Context, req DeployRequest) (DeployReceipt, error) {
				entered <- req
				<-release // a host that fails to honor cancellation must still be fenced
				return exactReceipt(req), nil
			}))
			defer closeIfOpen(release)
			b, _ := New(WithStore(s2), WithClock(clock), WithDeployHook(func(_ context.Context, req DeployRequest) (DeployReceipt, error) { return exactReceipt(req), nil }))
			configureTestCert(t, a, "fenced", true)
			done := make(chan error, 1)
			go func() { _, err := a.Issue(t.Context(), "fenced", IssueOptions{}); done <- err }()
			var req DeployRequest
			select {
			case req = <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("deploy hook did not run")
			}
			rec, err := b.GetCertificateRecord(t.Context(), "fenced")
			if err != nil {
				t.Fatal(err)
			}
			changed := rec
			changed.Domains = []string{"replacement.test"}
			if _, err := b.UpdateCertificateIfVersion(t.Context(), changed, nil, rec.ConfigVersion); !errors.Is(err, ErrConflict) {
				t.Fatal("active spec edit:", err)
			}
			if err := b.DeleteCertificateIfVersion(t.Context(), rec.ID, rec.ConfigVersion); !errors.Is(err, ErrConflict) {
				t.Fatal("active delete:", err)
			}
			if err := b.ResetOperation(t.Context(), rec.ID, req.OperationID); !errors.Is(err, ErrConflict) {
				t.Fatal("active reset:", err)
			}
			changed = rec
			changed.Name = "display name only"
			if _, err := b.UpdateCertificateIfVersion(t.Context(), changed, nil, rec.ConfigVersion); err != nil {
				t.Fatal("display-only edit:", err)
			}
			now.Add(int64(operationTTL + time.Minute))
			if err := b.Recover(t.Context()); err != nil {
				t.Fatal(err)
			}
			old, err := b.GetOperation(t.Context(), req.OperationID)
			if err != nil || old.State != StateDeployFailed || !old.ReconcileRequired {
				t.Fatal("expired operation not recovered", err)
			}
			next, err := b.Issue(t.Context(), rec.ID, IssueOptions{})
			if err != nil || next.State != StateAdopted || next.Generation != req.Generation {
				t.Fatal("successor retry:", err)
			}
			close(release)
			select {
			case err := <-done:
				if !errors.Is(err, ErrConflict) {
					t.Fatal("old deploy accepted:", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("stale executor hung")
			}
			old, err = b.GetOperation(t.Context(), req.OperationID)
			if err != nil || old.State != StateDeployFailed || old.Candidate != nil || old.CandidateReleasedBy != next.OperationID {
				t.Fatal("old terminal overwritten", err)
			}
			saved, err := b.GetCertificateRecord(t.Context(), rec.ID)
			if err != nil || saved.LastOperationID != next.OperationID || saved.CurrentInfo.SHA256Fingerprint != req.Bundle.Info.SHA256Fingerprint || saved.Name != "display name only" {
				t.Fatal("successor metadata mismatch", err)
			}
			if err := a.SyncIfChanged(t.Context()); err != nil {
				t.Fatal(err)
			}
			cert, err := a.LookupCertificate(&tls.ClientHelloInfo{ServerName: "fenced.example.test"})
			if err != nil || cert == nil {
				t.Fatal("peer SNI missing after sync", err)
			}
		})
	}
}

func TestCandidateExpirySpecMismatchAndMaterialTransfer(t *testing.T) {
	t.Run("expired", func(t *testing.T) {
		now := time.Now().UTC()
		attempts := 0
		m, _ := New(WithClock(func() time.Time { return now }), WithDeployHook(func(_ context.Context, req DeployRequest) (DeployReceipt, error) {
			attempts++
			if attempts == 1 {
				return DeployReceipt{}, errors.New("fixture deploy failure")
			}
			return exactReceipt(req), nil
		}))
		configureTestCert(t, m, "expired", true)
		old, err := m.Issue(t.Context(), "expired", IssueOptions{})
		if err == nil || old.Candidate == nil {
			t.Fatal("expected candidate failure")
		}
		now = old.Candidate.Info.NotAfter
		if _, err := m.Issue(t.Context(), "expired", IssueOptions{Force: true}); !errors.Is(err, ErrCandidateNeedsReview) || attempts != 1 {
			t.Fatalf("expired candidate reused: %v calls=%d", err, attempts)
		}
		if err := m.ResetOperation(t.Context(), "expired", old.OperationID); err != nil {
			t.Fatal(err)
		}
		next, err := m.Issue(t.Context(), "expired", IssueOptions{})
		if err != nil || next.State != StateAdopted || attempts != 2 {
			t.Fatal("reset failed to allow new issuance", err)
		}
	})
	for _, change := range []func(*CertificateRecord){
		func(r *CertificateRecord) { r.Domains = []string{"one.test"} },
		func(r *CertificateRecord) { r.KeyType = KeyTypeEC384 },
		func(r *CertificateRecord) {
			r.CA = CACustom
			r.CustomDirectoryURL = "https://ca.fixture.test/directory"
		},
		func(r *CertificateRecord) { r.IPs = []string{"192.0.2.9"} },
	} {
		m, _ := New(WithDeployHook(func(context.Context, DeployRequest) (DeployReceipt, error) {
			return DeployReceipt{}, errors.New("fixture deployment")
		}))
		rec, err := m.UpsertCertificate(t.Context(), CertificateRecord{ID: "changed", Domains: []string{"one.test", "two.test"}, CA: CASelfSigned, Enabled: true})
		if err != nil {
			t.Fatal(err)
		}
		old, err := m.Issue(t.Context(), rec.ID, IssueOptions{})
		if err == nil || old.Candidate == nil {
			t.Fatal("candidate not stored")
		}
		fresh, err := m.GetCertificateRecord(t.Context(), rec.ID)
		if err != nil {
			t.Fatal(err)
		}
		change(&fresh)
		if _, err := m.UpdateCertificateIfVersion(t.Context(), fresh, nil, fresh.ConfigVersion); err != nil {
			t.Fatal(err)
		}
		if _, err := m.Issue(t.Context(), rec.ID, IssueOptions{}); !errors.Is(err, ErrCandidateNeedsReview) {
			t.Fatal("changed signing inputs accepted stale candidate", err)
		}
		ops, err := m.ListOperations(t.Context(), rec.ID)
		if err != nil || len(ops) != 1 {
			t.Fatal("invalid retry accepted")
		}
	}
	t.Run("repeated", func(t *testing.T) {
		attempts := 0
		var fp string
		m, _ := New(WithDeployHook(func(_ context.Context, req DeployRequest) (DeployReceipt, error) {
			attempts++
			if fp == "" {
				fp = req.Bundle.Info.SHA256Fingerprint
			} else if fp != req.Bundle.Info.SHA256Fingerprint {
				return DeployReceipt{}, errors.New("candidate fingerprint changed")
			}
			if attempts < 10 {
				return DeployReceipt{}, errors.New("fixture failure")
			}
			return exactReceipt(req), nil
		}))
		configureTestCert(t, m, "retry", true)
		for i := 1; i <= 10; i++ {
			op, err := m.Issue(t.Context(), "retry", IssueOptions{})
			if i < 10 && (err == nil || op.State != StateDeployFailed) {
				t.Fatal("unexpected retry outcome", err)
			}
			if i == 10 && (err != nil || op.State != StateAdopted) {
				t.Fatal("last retry failed", err)
			}
			rows, err := m.ledger().List(t.Context(), CollOperations)
			if err != nil {
				t.Fatal(err)
			}
			candidates := 0
			for _, row := range rows {
				var durable Operation
				if err := unmarshalJSON(row.Data, &durable); err != nil {
					t.Fatal(err)
				}
				if durable.Candidate != nil {
					candidates++
				}
			}
			want := 1
			if i == 10 {
				want = 0
			}
			if candidates != want {
				t.Fatalf("attempt=%d retained candidates=%d want=%d", i, candidates, want)
			}
		}
	})
}

func TestLegacyCandidateRequiresReviewAndReset(t *testing.T) {
	m, _ := New()
	ctx := t.Context()
	rec, err := m.UpsertCertificate(ctx, CertificateRecord{ID: "legacy", Domains: []string{"legacy.test"}, CA: CASelfSigned, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	b, err := GenerateSelfSigned(rec.Domains, nil, KeyTypeEC256, 30, "")
	if err != nil {
		t.Fatal(err)
	}
	b.Generation = 1
	op := Operation{CertID: rec.ID, OperationID: "old", Generation: 1, State: StateDeployFailed, Candidate: &b}
	rec.LastOperationID = op.OperationID
	if err := putJSON(ctx, m.ledger(), CollCerts, rec.ID, rec); err != nil {
		t.Fatal(err)
	}
	if err := putJSON(ctx, m.ledger(), CollOperations, op.OperationID, op); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Issue(ctx, rec.ID, IssueOptions{}); !errors.Is(err, ErrCandidateNeedsReview) {
		t.Fatal("candidate with no provenance accepted", err)
	}
	if err := m.ResetOperation(ctx, rec.ID, op.OperationID); err != nil {
		t.Fatal(err)
	}
	old, err := m.GetOperation(ctx, op.OperationID)
	if err != nil || old.State != StateSuperseded || old.Candidate != nil {
		t.Fatal("reset did not release candidate", err)
	}
	if next, err := m.Issue(ctx, rec.ID, IssueOptions{}); err != nil || next.State != StateAdopted {
		t.Fatal("explicit reset did not permit new run", err)
	}
}

// A receipt from a replacement deployment target cannot reconcile an earlier
// uncertain external effect at another target. With an explicit reset the host
// may abandon that operation, while its historical reconciliation flag remains.
func TestDeploymentTargetChangeRequiresReconciliationReview(t *testing.T) {
	for _, kind := range []string{"memory", "file"} {
		t.Run(kind, func(t *testing.T) {
			ctx := t.Context()
			var store objstore.Store = memory.New()
			if kind == "file" {
				fs, err := file.Open(filepath.Join(t.TempDir(), "state"), file.Options{})
				if err != nil {
					t.Fatal(err)
				}
				defer fs.Close()
				store = fs
			}
			oldTarget := DeployConfig{FullchainFile: "old/fullchain.pem", KeyFile: "old/privkey.pem"}
			newTarget := DeployConfig{FullchainFile: "new/fullchain.pem", KeyFile: "new/privkey.pem"}
			var targets []DeployConfig
			m, err := New(WithStore(store), WithDeployHook(func(_ context.Context, req DeployRequest) (DeployReceipt, error) {
				targets = append(targets, req.Deploy)
				if len(targets) == 1 {
					return DeployReceipt{}, errors.New("fixture: old target outcome uncertain")
				}
				return exactReceipt(req), nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			rec, err := m.UpsertCertificate(ctx, CertificateRecord{ID: "target", Domains: []string{"target.example.test"}, Enabled: true, CA: CASelfSigned, Deploy: oldTarget})
			if err != nil {
				t.Fatal(err)
			}
			op, err := m.Issue(ctx, rec.ID, IssueOptions{})
			if err == nil || !op.ReconcileRequired || op.Candidate == nil {
				t.Fatal("expected uncertain deployment with retained candidate", err)
			}
			rec, err = m.GetCertificateRecord(ctx, rec.ID)
			if err != nil {
				t.Fatal(err)
			}
			edited := rec
			edited.Deploy = newTarget
			if _, err = m.UpdateCertificateIfVersion(ctx, edited, nil, rec.ConfigVersion); !errors.Is(err, ErrCandidateNeedsReview) {
				t.Fatal("changed target before reconciling old deployment", err)
			}
			current, err := m.GetCertificateRecord(ctx, rec.ID)
			if err != nil || current.Deploy != oldTarget || current.ConfigVersion != rec.ConfigVersion {
				t.Fatal("failed edit changed stored target or version", err)
			}
			if err = m.ResetOperation(ctx, rec.ID, op.OperationID); err != nil {
				t.Fatal(err)
			}
			history, err := m.GetOperation(ctx, op.OperationID)
			if err != nil || !history.ReconcileRequired || history.Candidate != nil || history.State != StateSuperseded {
				t.Fatal("reset falsely reconciled old target or retained material", err)
			}
			if _, err = m.UpdateCertificateIfVersion(ctx, edited, nil, rec.ConfigVersion); err != nil {
				t.Fatal("explicit reset did not permit target change", err)
			}
			next, err := m.Issue(ctx, rec.ID, IssueOptions{})
			if err != nil || next.State != StateAdopted || len(targets) != 2 || targets[0] != oldTarget || targets[1] != newTarget {
				t.Fatal("new target was not correctly deployed after reset", err)
			}
			history, err = m.GetOperation(ctx, op.OperationID)
			if err != nil || !history.ReconcileRequired {
				t.Fatal("new receipt discharged unrelated old target", err)
			}
		})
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
