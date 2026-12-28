package fastcert_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"path/filepath"
	"testing"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastkit/cryptox"
	"github.com/fastabc/fastkit/objstore/encrypted"
	"github.com/fastabc/fastkit/objstore/file"
)

func TestBundleVersionArchivingDefault20AndRollback(t *testing.T) {
	ctx := t.Context()
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	kr, err := cryptox.NewStaticKeyRing("v1", map[string][32]byte{"v1": key})
	if err != nil {
		t.Fatal(err)
	}
	defer kr.Close()

	dir := filepath.Join(t.TempDir(), "state")
	openMgr := func(audit fastcert.AuditHook) (*fastcert.Manager, func()) {
		t.Helper()
		raw, err := file.Open(dir, file.Options{})
		if err != nil {
			t.Fatal(err)
		}
		enc, err := encrypted.Wrap(raw, encrypted.Policy{Scope: "fastcert/versions-test", ProtectAll: true, Keys: kr})
		if err != nil {
			_ = raw.Close()
			t.Fatal(err)
		}
		opts := []fastcert.Option{fastcert.WithStore(enc)}
		if audit != nil {
			opts = append(opts, fastcert.WithAuditHook(audit))
		}
		m, err := fastcert.New(opts...)
		if err != nil {
			_ = enc.Close()
			_ = raw.Close()
			t.Fatal(err)
		}
		return m, func() {
			_ = m.Shutdown(context.Background())
			_ = enc.Close()
			_ = raw.Close()
		}
	}

	var rollbackRequested, rollbackOK int
	var rollbackActor string
	m, closeMgr := openMgr(func(_ context.Context, ev fastcert.AuditEvent) error {
		if ev.Action == "certificate.rollback" {
			rollbackActor = ev.Actor
			switch ev.Outcome {
			case "requested":
				rollbackRequested++
			case "ok":
				rollbackOK++
			}
		}
		return nil
	})
	if _, err := m.UpsertCertificate(ctx, fastcert.CertificateRecord{
		ID:      "web",
		Domains: []string{"web.example.test"},
		CA:      fastcert.CASelfSigned,
		Enabled: true,
	}); err != nil {
		closeMgr()
		t.Fatal(err)
	}

	// Issue 23 generations; default retention must keep exactly the latest 20 (generations 4..23).
	fps := make(map[uint64]string, 23)
	for gen := uint64(1); gen <= 23; gen++ {
		op, err := m.Issue(ctx, "web", fastcert.IssueOptions{Force: true})
		if err != nil || op.State != fastcert.StateAdopted || op.Generation != gen {
			closeMgr()
			t.Fatalf("issue gen %d: state=%s gen=%d err=%v", gen, op.State, op.Generation, err)
		}
		rec, err := m.GetCertificateRecord(ctx, "web")
		if err != nil {
			closeMgr()
			t.Fatal(err)
		}
		fps[gen] = rec.CurrentInfo.SHA256Fingerprint
	}
	closeMgr()

	// Reopen persisted encrypted store and inspect archived versions.
	m2, closeMgr2 := openMgr(func(_ context.Context, ev fastcert.AuditEvent) error {
		if ev.Action == "certificate.rollback" {
			rollbackActor = ev.Actor
			switch ev.Outcome {
			case "requested":
				rollbackRequested++
			case "ok":
				rollbackOK++
			}
		}
		return nil
	})
	defer closeMgr2()

	versions, err := m2.ListBundleVersions(ctx, "web")
	if err != nil {
		t.Fatalf("ListBundleVersions: %v", err)
	}
	if len(versions) != fastcert.DefaultMaxBundleVersions {
		t.Fatalf("retained versions = %d, want %d", len(versions), fastcert.DefaultMaxBundleVersions)
	}
	if versions[0].Generation != 23 || !versions[0].Current {
		t.Fatalf("newest version mismatch: %+v", versions[0])
	}
	if versions[len(versions)-1].Generation != 4 || versions[len(versions)-1].Current {
		t.Fatalf("oldest retained version mismatch: %+v", versions[len(versions)-1])
	}

	// Evicted generations return ErrNotFound.
	if _, err := m2.GetBundleVersion(ctx, "web", 3); !errors.Is(err, fastcert.ErrNotFound) {
		t.Fatalf("expected evicted gen 3 ErrNotFound, got %v", err)
	}

	// GetBundleVersion always clears KeyPEM; ExportBundleVersionKey audits and returns KeyPEM.
	pubGen10, err := m2.GetBundleVersion(ctx, "web", 10)
	if err != nil || len(pubGen10.KeyPEM) != 0 || pubGen10.Info.SHA256Fingerprint != fps[10] {
		t.Fatalf("GetBundleVersion(10) mismatch: fp=%q keyLen=%d err=%v", pubGen10.Info.SHA256Fingerprint, len(pubGen10.KeyPEM), err)
	}
	keyGen10, err := m2.ExportBundleVersionKey(ctx, "web", 10, "ops-user")
	if err != nil || len(keyGen10) == 0 {
		t.Fatalf("ExportBundleVersionKey(10) missing key: err=%v", err)
	}

	// Rollback to generation 10 advances CurrentGeneration monotonically to 24 and updates live SNI serving.
	rolled, err := m2.RollbackBundleVersion(ctx, "web", 10, fastcert.RollbackOptions{Actor: "ops-user"})
	if err != nil {
		t.Fatalf("RollbackBundleVersion(10): %v", err)
	}
	if rolled.CurrentGeneration != 24 || rolled.CurrentInfo.SHA256Fingerprint != fps[10] || rollbackRequested != 1 || rollbackOK != 1 || rollbackActor != "ops-user" {
		t.Fatalf("rollback result unexpected: gen=%d fp=%s req=%d ok=%d actor=%q", rolled.CurrentGeneration, rolled.CurrentInfo.SHA256Fingerprint, rollbackRequested, rollbackOK, rollbackActor)
	}
	pair, err := m2.GetCertificate(&tls.ClientHelloInfo{ServerName: "web.example.test"})
	if err != nil || pair == nil {
		t.Fatalf("GetCertificate after rollback: %v", err)
	}
	activeBundle, err := m2.GetBundle(ctx, "web", true)
	if err != nil || !bytes.Equal(activeBundle.FullchainPEM, pubGen10.FullchainPEM) || !bytes.Equal(activeBundle.KeyPEM, keyGen10) || activeBundle.Generation != 24 {
		t.Fatalf("active bundle after rollback mismatch: gen=%d err=%v", activeBundle.Generation, err)
	}

	// Deleting the certificate removes all archived bundle versions cleanly.
	if err := m2.DeleteCertificate(ctx, "web"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	remaining, err := m2.ListBundleVersions(ctx, "web")
	if err != nil || len(remaining) != 0 {
		t.Fatalf("expected 0 archived versions after delete, got %d (err=%v)", len(remaining), err)
	}
}

func TestBundleVersionArchivingOptionAndSettings(t *testing.T) {
	ctx := t.Context()

	// Negative option fails validation.
	if _, err := fastcert.New(fastcert.WithMaxBundleVersions(-1)); !errors.Is(err, fastcert.ErrValidation) {
		t.Fatalf("expected ErrValidation for negative max bundle versions, got %v", err)
	}

	// Explicitly disabled with 0 stores no versions.
	disabled, err := fastcert.New(fastcert.WithMaxBundleVersions(0))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := disabled.UpsertCertificate(ctx, fastcert.CertificateRecord{ID: "off", Domains: []string{"off.test"}, CA: fastcert.CASelfSigned, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := disabled.Issue(ctx, "off", fastcert.IssueOptions{}); err != nil {
		t.Fatal(err)
	}
	if vs, err := disabled.ListBundleVersions(ctx, "off"); err != nil || len(vs) != 0 {
		t.Fatalf("disabled archiving retained %d versions (err=%v)", len(vs), err)
	}

	// Custom Settings.History.MaxBundleVersions controls retention when option isn't pinned.
	m, err := fastcert.New()
	if err != nil {
		t.Fatal(err)
	}
	s := fastcert.DefaultSettings()
	if s.History.MaxBundleVersions != fastcert.DefaultMaxBundleVersions {
		t.Fatalf("default settings MaxBundleVersions = %d, want %d", s.History.MaxBundleVersions, fastcert.DefaultMaxBundleVersions)
	}
	s.History.MaxBundleVersions = 3
	if _, err := m.UpdateSettings(ctx, s); err != nil {
		t.Fatal(err)
	}
	if _, err := m.UpsertCertificate(ctx, fastcert.CertificateRecord{ID: "cfg", Domains: []string{"cfg.test"}, CA: fastcert.CASelfSigned, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	for range 5 {
		if _, err := m.Issue(ctx, "cfg", fastcert.IssueOptions{Force: true}); err != nil {
			t.Fatal(err)
		}
	}
	vs, err := m.ListBundleVersions(ctx, "cfg")
	if err != nil || len(vs) != 3 || vs[0].Generation != 5 || vs[2].Generation != 3 {
		t.Fatalf("expected versions [5,4,3], got %+v (err=%v)", vs, err)
	}
}

func TestRollbackEnforcesAuditDeployReceiptAndExpectedConfigVersion(t *testing.T) {
	ctx := t.Context()
	denyAudit := false
	badReceipt := false
	var deployedGens []uint64
	m, err := fastcert.New(
		fastcert.WithAuditHook(func(_ context.Context, ev fastcert.AuditEvent) error {
			if denyAudit && (ev.Action == "certificate.rollback" || ev.Action == "certificate.export_key") {
				return fastcert.ErrForbidden
			}
			return nil
		}),
		fastcert.WithDeployHook(func(_ context.Context, req fastcert.DeployRequest) (fastcert.DeployReceipt, error) {
			deployedGens = append(deployedGens, req.Generation)
			if req.IsRollback {
				if req.RollbackSource == nil || *req.RollbackSource != (fastcert.BundleVersionRef{CertID: "rb", Generation: 1}) || req.Generation != 3 {
					t.Errorf("unexpected rollback source %v -> %d", req.RollbackSource, req.Generation)
				}
			} else if req.RollbackSource != nil {
				t.Errorf("normal issuance has rollback source: %v", req.RollbackSource)
			}
			if badReceipt {
				return fastcert.DeployReceipt{OperationID: req.OperationID, Generation: req.Generation, SHA256Fingerprint: "WRONG"}, nil
			}
			return fastcert.DeployReceipt{
				OperationID:       req.OperationID,
				Generation:        req.Generation,
				SHA256Fingerprint: req.Bundle.Info.SHA256Fingerprint,
			}, nil
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := m.UpsertCertificate(ctx, fastcert.CertificateRecord{
		ID: "rb", Domains: []string{"rb.example.test"}, CA: fastcert.CASelfSigned, Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := m.Issue(ctx, "rb", fastcert.IssueOptions{Force: true}); err != nil {
			t.Fatal(err)
		}
	}
	gen1, err := m.GetBundleVersion(ctx, "rb", 1)
	if err != nil {
		t.Fatal(err)
	}
	// 1. Fail-closed audit rejects both ExportBundleVersionKey and RollbackBundleVersion.
	denyAudit = true
	if _, err := m.ExportBundleVersionKey(ctx, "rb", 1, "alice"); !errors.Is(err, fastcert.ErrForbidden) {
		t.Fatalf("expected ErrForbidden on denied version key export, got %v", err)
	}
	if _, err := m.RollbackBundleVersion(ctx, "rb", 1, fastcert.RollbackOptions{Actor: "alice"}); !errors.Is(err, fastcert.ErrForbidden) {
		t.Fatalf("expected ErrForbidden on denied rollback, got %v", err)
	}
	denyAudit = false

	// 2. Stale ExpectedConfigVersion returns ErrPreconditionFailed without invoking DeployHook.
	beforeDeploys := len(deployedGens)
	if _, err := m.RollbackBundleVersion(ctx, "rb", 1, fastcert.RollbackOptions{Actor: "alice", ExpectedConfigVersion: "stale"}); !errors.Is(err, fastcert.ErrPreconditionFailed) {
		t.Fatalf("expected ErrPreconditionFailed, got %v", err)
	}
	if len(deployedGens) != beforeDeploys {
		t.Fatal("deployHook must not run when ExpectedConfigVersion mismatches")
	}

	// 3. Mismatched DeployReceipt aborts rollback without advancing active generation.
	badReceipt = true
	if _, err := m.RollbackBundleVersion(ctx, "rb", 1, fastcert.RollbackOptions{Actor: "alice", ExpectedConfigVersion: rec.ConfigVersion}); err == nil {
		t.Fatal("expected rollback failure on bad DeployReceipt")
	}
	cur, err := m.GetCertificateRecord(ctx, "rb")
	if err != nil || cur.CurrentGeneration != 2 {
		t.Fatalf("failed rollback mutated active generation: gen=%d err=%v", cur.CurrentGeneration, err)
	}
	// No receipt: neither a second rollback nor forced issuance may publish a
	// different operation for generation 3 until the host reconciles and resets.
	count := len(deployedGens)
	if _, err := m.RollbackBundleVersion(ctx, "rb", 2, fastcert.RollbackOptions{}); !errors.Is(err, fastcert.ErrCandidateNeedsReview) {
		t.Fatalf("unconfirmed rollback permitted a new rollback: %v", err)
	}
	if _, err := m.Issue(ctx, "rb", fastcert.IssueOptions{Force: true}); !errors.Is(err, fastcert.ErrCandidateNeedsReview) {
		t.Fatalf("unconfirmed rollback permitted new issuance: %v", err)
	}
	if d, err := m.Renewal(ctx, cur, fastcert.RenewalOptions{Force: true}); err != nil || d.Due || len(deployedGens) != count {
		t.Fatalf("unconfirmed deployment scheduled or dispatched another operation: %+v, %v", d, err)
	}
	// Reset failed rollback operation before retrying.
	if err := m.Reset(ctx, "rb"); err != nil {
		t.Fatalf("Reset after failed rollback deploy: %v", err)
	}

	// 4. Valid DeployReceipt completes rollback atomically as generation 3.
	badReceipt = false
	rolled, err := m.RollbackBundleVersion(ctx, "rb", 1, fastcert.RollbackOptions{Actor: "alice", ExpectedConfigVersion: rec.ConfigVersion})
	if err != nil || rolled.CurrentGeneration != 3 || rolled.CurrentInfo.SHA256Fingerprint != gen1.Info.SHA256Fingerprint {
		t.Fatalf("rollback with valid receipt failed: rec=%+v err=%v", rolled, err)
	}
}
