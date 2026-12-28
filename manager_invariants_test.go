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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fastabc/fastkit/objstore"
)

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
	rec, err := m.UpsertCertificate(ctx, CertificateRecord{ID: "proof", Domains: []string{"one.test", "two.test"}, CA: CASelfSigned, Enabled: true})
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
	rec, err := m.UpsertCertificate(ctx, CertificateRecord{ID: "chain", Domains: []string{"chain.example.test"}, Enabled: true, AutoRenew: true, CA: CALetsEncrypt})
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
				"get":    func() error { _, e := m.GetCertificateRecord(ctx, "guard"); return e },
				"list":   func() error { _, e := m.ListCertificateRecords(ctx); return e },
				"upsert": func() error { r := rec; r.ID = "guard"; _, e := m.UpsertCertificate(ctx, r); return e },
				"update": func() error {
					r := rec
					r.ID = "guard"
					_, e := m.UpdateCertificateIfVersion(ctx, r, nil, expected)
					return e
				},
				"delete": func() error { return m.DeleteCertificate(ctx, "guard") },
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
