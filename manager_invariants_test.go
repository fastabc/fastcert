package fastcert

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"path/filepath"
	"sync"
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
			rec, err := b.Get(t.Context(), "fenced")
			if err != nil {
				t.Fatal(err)
			}
			changed := rec
			changed.Domains = []string{"replacement.test"}
			if _, err := b.UpdateCertificate(t.Context(), changed, nil, rec.ConfigVersion); !errors.Is(err, ErrConflict) {
				t.Fatal("active spec edit:", err)
			}
			if err := b.DeleteCertificate(t.Context(), rec.ID, rec.ConfigVersion); !errors.Is(err, ErrConflict) {
				t.Fatal("active delete:", err)
			}
			if err := b.ResetRun(t.Context(), rec.ID, req.OperationID); !errors.Is(err, ErrConflict) {
				t.Fatal("active reset:", err)
			}
			changed = rec
			changed.Name = "display name only"
			if _, err := b.UpdateCertificate(t.Context(), changed, nil, rec.ConfigVersion); err != nil {
				t.Fatal("display-only edit:", err)
			}
			now.Add(int64(operationTTL + time.Minute))
			if err := b.Recover(t.Context()); err != nil {
				t.Fatal(err)
			}
			old, err := b.GetRun(t.Context(), req.OperationID)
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
			old, err = b.GetRun(t.Context(), req.OperationID)
			if err != nil || old.State != StateDeployFailed || old.Candidate != nil || old.CandidateReleasedBy != next.OperationID {
				t.Fatal("old terminal overwritten", err)
			}
			saved, err := b.Get(t.Context(), rec.ID)
			if err != nil || saved.LastRunID != next.OperationID || saved.CurrentInfo.SHA256Fingerprint != req.Bundle.Info.SHA256Fingerprint || saved.Name != "display name only" {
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
func closeIfOpen(ch chan struct{}) {
	select {
	case <-ch:
	default:
		close(ch)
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
		if err := m.ResetRun(t.Context(), "expired", old.OperationID); err != nil {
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
		rec, err := m.Configure(t.Context(), CertificateRecord{ID: "changed", Domains: []string{"one.test", "two.test"}, CA: CASelfSigned, Enabled: true})
		if err != nil {
			t.Fatal(err)
		}
		old, err := m.Issue(t.Context(), rec.ID, IssueOptions{})
		if err == nil || old.Candidate == nil {
			t.Fatal("candidate not stored")
		}
		fresh, err := m.Get(t.Context(), rec.ID)
		if err != nil {
			t.Fatal(err)
		}
		change(&fresh)
		if _, err := m.UpdateCertificate(t.Context(), fresh, nil, fresh.ConfigVersion); err != nil {
			t.Fatal(err)
		}
		if _, err := m.Issue(t.Context(), rec.ID, IssueOptions{}); !errors.Is(err, ErrCandidateNeedsReview) {
			t.Fatal("changed signing inputs accepted stale candidate", err)
		}
		ops, err := m.ListRuns(t.Context(), rec.ID)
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
	rec, err := m.Configure(ctx, CertificateRecord{ID: "legacy", Domains: []string{"legacy.test"}, CA: CASelfSigned, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	b, err := GenerateSelfSigned(rec.Domains, nil, KeyTypeEC256, 30, "")
	if err != nil {
		t.Fatal(err)
	}
	b.Generation = 1
	op := Operation{CertID: rec.ID, OperationID: "old", Generation: 1, State: StateDeployFailed, Candidate: &b}
	rec.LastRunID = op.OperationID
	if err := putJSON(ctx, m.ledger(), CollCerts, rec.ID, rec); err != nil {
		t.Fatal(err)
	}
	if err := putJSON(ctx, m.ledger(), CollOperations, op.OperationID, op); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Issue(ctx, rec.ID, IssueOptions{}); !errors.Is(err, ErrCandidateNeedsReview) {
		t.Fatal("candidate with no provenance accepted", err)
	}
	if err := m.ResetRun(ctx, rec.ID, op.OperationID); err != nil {
		t.Fatal(err)
	}
	old, err := m.GetRun(ctx, op.OperationID)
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
			rec, err := m.Configure(ctx, CertificateRecord{ID: "target", Domains: []string{"target.example.test"}, Enabled: true, CA: CASelfSigned, Deploy: oldTarget})
			if err != nil {
				t.Fatal(err)
			}
			op, err := m.Issue(ctx, rec.ID, IssueOptions{})
			if err == nil || !op.ReconcileRequired || op.Candidate == nil {
				t.Fatal("expected uncertain deployment with retained candidate", err)
			}
			rec, err = m.Get(ctx, rec.ID)
			if err != nil {
				t.Fatal(err)
			}
			edited := rec
			edited.Deploy = newTarget
			if _, err = m.UpdateCertificate(ctx, edited, nil, rec.ConfigVersion); !errors.Is(err, ErrCandidateNeedsReview) {
				t.Fatal("changed target before reconciling old deployment", err)
			}
			current, err := m.Get(ctx, rec.ID)
			if err != nil || current.Deploy != oldTarget || current.ConfigVersion != rec.ConfigVersion {
				t.Fatal("failed edit changed stored target or version", err)
			}
			if err = m.ResetRun(ctx, rec.ID, op.OperationID); err != nil {
				t.Fatal(err)
			}
			history, err := m.GetRun(ctx, op.OperationID)
			if err != nil || !history.ReconcileRequired || history.Candidate != nil || history.State != StateSuperseded {
				t.Fatal("reset falsely reconciled old target or retained material", err)
			}
			if _, err = m.UpdateCertificate(ctx, edited, nil, rec.ConfigVersion); err != nil {
				t.Fatal("explicit reset did not permit target change", err)
			}
			next, err := m.Issue(ctx, rec.ID, IssueOptions{})
			if err != nil || next.State != StateAdopted || len(targets) != 2 || targets[0] != oldTarget || targets[1] != newTarget {
				t.Fatal("new target was not correctly deployed after reset", err)
			}
			history, err = m.GetRun(ctx, op.OperationID)
			if err != nil || !history.ReconcileRequired {
				t.Fatal("new receipt discharged unrelated old target", err)
			}
		})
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
	rec, err := m.Get(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	rec.Enabled = false
	if _, err := m.UpdateCertificate(ctx, rec, nil, rec.ConfigVersion); err != nil {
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
	rec, err = m.Get(ctx, "b")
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

type fixturePeriodicRegistrar struct {
	mu     sync.Mutex
	specs  []PeriodicSpec
	failAt int
}

func (d *fixturePeriodicRegistrar) RegisterPeriodic(spec PeriodicSpec) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.specs = append(d.specs, spec)
	if len(d.specs) == d.failAt {
		return errors.New("fixture register failure")
	}
	return nil
}
func TestManagerStartFailureDisablesResidualCallbacks(t *testing.T) {
	for _, failAt := range []int{1, 2} {
		t.Run(fmt.Sprint(failAt), func(t *testing.T) {
			d := &fixturePeriodicRegistrar{failAt: failAt}
			var deployed atomic.Int32
			m, _ := New(WithPeriodicRegistrar(d), WithDeployHook(func(_ context.Context, req DeployRequest) (DeployReceipt, error) {
				deployed.Add(1)
				return exactReceipt(req), nil
			}))
			configureTestCert(t, m, "scheduled", true)
			if err := m.Start(t.Context()); err == nil {
				t.Fatal("registration failure ignored")
			}
			old := append([]PeriodicSpec(nil), d.specs...)
			for _, spec := range old {
				if err := spec.Run(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			if deployed.Load() != 0 {
				t.Fatal("failed startup callback performed work")
			}
			if err := m.Start(t.Context()); err != nil {
				t.Fatal(err)
			}
			for _, spec := range old {
				if err := spec.Run(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			if deployed.Load() != 0 {
				t.Fatal("stale startup callback became active")
			}
			if err := d.specs[len(d.specs)-1].Run(t.Context()); err != nil {
				t.Fatal(err)
			}
			if deployed.Load() != 1 {
				t.Fatal("registered renewal did not run")
			}
			if err := m.Shutdown(t.Context()); err != nil {
				t.Fatal(err)
			}
			if err := m.Shutdown(t.Context()); err != nil {
				t.Fatal(err)
			}
			if err := m.Start(t.Context()); !errors.Is(err, ErrManagerClosed) {
				t.Fatal("closed manager restarted", err)
			}
		})
	}
}

type incompleteProof struct{}

func (incompleteProof) Check(context.Context, []string, []string) ([]DomainProofCheckItem, error) {
	return []DomainProofCheckItem{{Identifier: "one.test", Verified: true}}, nil
}
func TestDomainProofMustCoverEveryTarget(t *testing.T) {
	ctx := t.Context()
	var deployed bool
	m, _ := New(WithDomainProof(incompleteProof{}), WithDeployHook(func(context.Context, DeployRequest) (DeployReceipt, error) {
		deployed = true
		return DeployReceipt{}, nil
	}))
	rec, err := m.Configure(ctx, CertificateRecord{ID: "proof", Domains: []string{"one.test", "two.test"}, CA: CASelfSigned, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	items, err := m.Preflight(ctx, rec)
	if err != nil {
		t.Fatal(err)
	}
	denied := false
	for _, item := range items {
		if item.Check == "domain_proof" && item.Status == "error" {
			denied = true
		}
	}
	if !denied {
		t.Fatal("preflight accepted incomplete proof")
	}
	op, err := m.Issue(ctx, rec.ID, IssueOptions{})
	if err == nil || op.State != StateIssueFailed || deployed {
		t.Fatal("issue accepted incomplete proof", err)
	}
}

// The serving window is the intersection across the presented chain. Persisted
// leaf dates by themselves must neither make an expired intermediate serve nor
// cause the fenced scheduler to reject a legitimate reissuance.
func TestEmbeddedRenewalUsesPresentedChainWindow(t *testing.T) {
	ctx := t.Context()
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := at
	m, err := New(WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	rec, err := m.Configure(ctx, CertificateRecord{ID: "chain", Domains: []string{"chain.example.test"}, Enabled: true, AutoRenew: true, CA: CALetsEncrypt})
	if err != nil {
		t.Fatal(err)
	}
	ca, _, err := GeneratePrivateKey(KeyTypeEC256)
	if err != nil {
		t.Fatal(err)
	}
	key, keyPEM, err := GeneratePrivateKey(KeyTypeEC256)
	if err != nil {
		t.Fatal(err)
	}
	inter := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fixture issuer"}, NotBefore: at.Add(time.Hour), NotAfter: at.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	issuerDER, err := x509.CreateCertificate(rand.Reader, inter, inter, ca.Public(), ca)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: rec.Domains[0]}, DNSNames: rec.Domains, NotBefore: at.Add(-time.Hour), NotAfter: at.Add(365 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, inter, key.Public(), ca)
	if err != nil {
		t.Fatal(err)
	}
	chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuerDER})...)
	parsed, err := parseIssuedBundle(chain, keyPEM, at)
	if err != nil || !bytes.Equal(parsed.LeafPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})) ||
		!bytes.Equal(parsed.ChainPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuerDER})) || parsed.Info.Serial != "2" {
		t.Fatal("multi-certificate bundle failed strict single-pass parsing", err)
	}
	_, badKey, err := GeneratePrivateKey(KeyTypeEC256)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		chain, key []byte
	}{
		{"missing", nil, keyPEM},
		{"non-certificate-prefix", append([]byte("unexpected text\n"), chain...), keyPEM},
		{"non-certificate-block", append(pem.EncodeToMemory(&pem.Block{Type: "FIXTURE", Bytes: []byte("synthetic")}), chain...), keyPEM},
		{"malformed-der", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("synthetic")}), keyPEM},
		{"mismatched-signer", chain, badKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseIssuedBundle(tc.chain, tc.key, at); err == nil {
				t.Fatal("invalid issued bundle parsed successfully")
			}
		})
	}

	rec.CurrentGeneration = 1
	rec.Status = StateAdopted
	rec.CurrentInfo, err = InspectPEMBytes(chain, at)
	if err != nil {
		t.Fatal(err)
	}
	if err = putJSON(ctx, m.ledger(), CollCerts, rec.ID, rec); err != nil {
		t.Fatal(err)
	}
	if err = putJSON(ctx, m.ledger(), CollBundles, rec.ID, CertificateBundle{Generation: 1, FullchainPEM: chain, KeyPEM: keyPEM, Info: rec.CurrentInfo}); err != nil {
		t.Fatal(err)
	}
	has := func() bool {
		p, e := m.LookupCertificate(&tls.ClientHelloInfo{ServerName: rec.Domains[0]})
		return p != nil && e == nil
	}
	if err = m.Refresh(ctx); err != nil || has() {
		t.Fatal("future chain served or blocked refresh", err)
	}
	now = inter.NotBefore
	if err = m.SyncIfChanged(ctx); err != nil || !has() {
		t.Fatal("newly valid chain not served on unchanged watermark", err)
	}
	d, err := m.Renewal(ctx, rec, RenewalOptions{Automatic: true})
	if err != nil || d.Due || !d.RenewAt.Before(inter.NotAfter) {
		t.Fatal("renewal ignored shorter intermediate lifetime", d, err)
	}
	// A transiently unreadable bundle keeps the same verified serving slot and
	// must retain its chain validity window for renewal, not Fall back to leaf dates.
	if err = m.ledger().Delete(ctx, CollBundles, rec.ID); err != nil {
		t.Fatal(err)
	}
	if err = m.Refresh(ctx); err == nil || !has() {
		t.Fatal("unreadable bundle should keep last-good but report refresh failure", err)
	}
	d, err = m.Renewal(ctx, rec, RenewalOptions{Automatic: true})
	if err != nil || d.Due || !d.RenewAt.Before(inter.NotAfter) {
		t.Fatal("last-good chain renewal window lost", d, err)
	}
	now = inter.NotAfter
	if has() {
		t.Fatal("expired issuer remained available")
	}
	if err = m.Refresh(ctx); err == nil {
		t.Fatal("expired last-good with unreadable bundle should remain dirty")
	}
	d, err = m.Renewal(ctx, rec, RenewalOptions{Automatic: true})
	if err != nil || !d.Due {
		t.Fatal("overdue chain skipped", d, err)
	}
	// No configured issuer: the scheduler must admit the due job but fail
	// locally before making any external request.
	op, err := m.Issue(ctx, rec.ID, IssueOptions{Automatic: true})
	if !errors.Is(err, ErrValidation) || op.OperationID == "" || op.State != StateIssueFailed {
		t.Fatal("fenced acceptance ignored verified chain lifetime", op.State, err)
	}
}

func TestStoredCertificateRequiresCurrentIdentityAndVersions(t *testing.T) {
	ctx := t.Context()
	for _, field := range []string{"identity", "config version", "issuance version"} {
		t.Run(field, func(t *testing.T) {
			m, e := New()
			if e != nil {
				t.Fatal(e)
			}
			rec, e := m.CreateCertificate(ctx, CertificateRecord{ID: "guard", Domains: []string{"guard.test"}, Enabled: true, CA: CASelfSigned}, nil)
			if e != nil {
				t.Fatal(e)
			}
			if rec.ConfigVersion == "" || rec.IssuanceVersion == "" {
				t.Fatal("new certificate missing tokens")
			}
			expected := rec.ConfigVersion
			switch field {
			case "identity":
				rec.ID = "wrong"
			case "config version":
				rec.ConfigVersion = ""
			case "issuance version":
				rec.IssuanceVersion = ""
			}
			if e = putJSON(ctx, m.ledger(), CollCerts, "guard", rec); e != nil {
				t.Fatal(e)
			}
			row, e := m.ledger().Get(ctx, CollCerts, "guard")
			if e != nil {
				t.Fatal(e)
			}
			for name, check := range map[string]func() error{
				"get":    func() error { _, e := m.Get(ctx, "guard"); return e },
				"list":   func() error { _, e := m.List(ctx); return e },
				"upsert": func() error { r := rec; r.ID = "guard"; _, e := m.Configure(ctx, r); return e },
				"update": func() error { r := rec; r.ID = "guard"; _, e := m.UpdateCertificate(ctx, r, nil, expected); return e },
				"delete": func() error { return m.Delete(ctx, "guard") },
				"issue":  func() error { _, e := m.Issue(ctx, "guard", IssueOptions{}); return e },
			} {
				if e := check(); e == nil || errors.Is(e, ErrNotFound) {
					t.Fatalf("%s silently accepted or ignored invalid persisted record: %v", name, e)
				}
				after, e := m.ledger().Get(ctx, CollCerts, "guard")
				if e != nil || after.Revision != row.Revision || string(after.Data) != string(row.Data) {
					t.Fatalf("%s rewrote malformed record", name)
				}
			}
		})
	}
}
