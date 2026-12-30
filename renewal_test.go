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
	"math/big"
	"testing"
	"testing/synctest"
	"time"

	"github.com/fastabc/fastkit/objstore"
	"github.com/fastabc/fastkit/objstore/memory"
)

func TestRenewDueRespectsAutoRenew(t *testing.T) {
	m, _ := New()
	configureTestCert(t, m, "manual", false)
	configureTestCert(t, m, "auto", true)
	if n, err := m.RenewDue(t.Context()); err != nil || n != 1 {
		t.Fatalf("renewed %d, want 1, err=%v", n, err)
	}
	rec, err := m.GetCertificateRecord(t.Context(), "manual")
	if err != nil || rec.LastOperationID != "" {
		t.Fatalf("manual certificate unexpectedly renewed, err=%v", err)
	}
	if _, err := m.Issue(t.Context(), "manual", IssueOptions{}); err != nil {
		t.Fatal(err)
	}
}

// Exercise the public embedded lifecycle without a PeriodicRegistrar or manually
// invoking RenewDue: issue once, skip a not-due tick, and rotate the serving
// slot at a later tick. Virtual time keeps this entirely local and fast.
func TestEmbeddedManagerRenewsAndRotatesWithoutDispatcher(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const tick = 180 * 24 * time.Hour
		m, err := New(WithRenewInterval(tick), WithSyncInterval(2*tick),
			WithClock(func() time.Time { return time.Now().AddDate(26, 0, 0) }))
		if err != nil {
			t.Fatal(err)
		}
		configureTestCert(t, m, "auto", true)
		configureTestCert(t, m, "manual", false)
		if err := m.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := m.Shutdown(t.Context()); err != nil {
				t.Error(err)
			}
		}()
		synctest.Wait()
		var previousFingerprint string
		for i, wantGeneration := range []uint64{1, 1, 2} {
			time.Sleep(tick)
			synctest.Wait()
			rec, err := m.GetCertificateRecord(t.Context(), "auto")
			if err != nil || rec.CurrentGeneration != wantGeneration || rec.Status != StateAdopted {
				t.Fatalf("tick %d: generation=%d status=%s err=%v", i+1, rec.CurrentGeneration, rec.Status, err)
			}
			pair, err := m.GetCertificate(&tls.ClientHelloInfo{ServerName: "auto.example.test"})
			if err != nil || pair == nil || len(pair.Certificate) == 0 {
				t.Fatalf("tick %d: serving certificate missing: %v", i+1, err)
			}
			fingerprint := rec.CurrentInfo.SHA256Fingerprint
			if fingerprint == "" || (i == 1 && fingerprint != previousFingerprint) || (i == 2 && fingerprint == previousFingerprint) {
				t.Fatalf("tick %d: unexpected certificate rotation", i+1)
			}
			leaf, err := x509.ParseCertificate(pair.Certificate[0])
			if err != nil || leaf.SerialNumber.Text(16) != rec.CurrentInfo.Serial {
				t.Fatalf("tick %d: serving identity differs from adopted generation", i+1)
			}
			previousFingerprint = fingerprint
		}
		manual, err := m.GetCertificateRecord(t.Context(), "manual")
		if err != nil || manual.CurrentGeneration != 0 || manual.LastOperationID != "" {
			t.Fatal("manual certificate scheduled automatically", err)
		}
	})
}

func TestEmbeddedColdStartAfterCertificateExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const day = 24 * time.Hour
		ctx := t.Context()
		now := func() time.Time { return time.Now().AddDate(26, 0, 0) }
		store := memory.New()
		writer, err := New(WithStore(store), WithClock(now))
		if err != nil {
			t.Fatal(err)
		}
		issue := func(id string) {
			t.Helper()
			configureTestCert(t, writer, id, true)
			if _, err := writer.Issue(ctx, id, IssueOptions{}); err != nil {
				t.Fatal(err)
			}
		}
		issue("expired")
		time.Sleep(330 * day)
		issue("healthy")
		if err := writer.Shutdown(ctx); err != nil {
			t.Fatal(err)
		}
		time.Sleep(36 * day)
		newManager := func() *Manager {
			t.Helper()
			m, err := New(WithStore(store), WithClock(now), WithRenewInterval(time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			return m
		}
		// Time alone is a recoverable condition. A corrupt identity, even
		// when expired, must not be mistaken for a healthy-but-overdue pair.
		row, err := writer.GetBundle(ctx, "expired", true)
		if err != nil {
			t.Fatal(err)
		}
		bad := row
		bad.Info.SHA256Fingerprint = "invalid-fixture-identity"
		if err := putJSON(ctx, writer.ledger(), CollBundles, "expired", bad); err != nil {
			t.Fatal(err)
		}
		broken := newManager()
		if err := broken.Start(ctx); err == nil {
			t.Fatal("corrupt identity passed as ordinary expiry")
		}
		if err := broken.Shutdown(ctx); err != nil {
			t.Fatal(err)
		}
		if err := putJSON(ctx, writer.ledger(), CollBundles, "expired", row); err != nil {
			t.Fatal(err)
		}
		m := newManager()
		if err := m.Start(ctx); err != nil {
			t.Fatalf("cold start: %v", err)
		}
		defer func() {
			if err := m.Shutdown(ctx); err != nil {
				t.Error(err)
			}
		}()
		synctest.Wait()
		lookup := func(id string) bool {
			pair, err := m.LookupCertificate(&tls.ClientHelloInfo{ServerName: id + ".example.test"})
			return err == nil && pair != nil
		}
		if lookup("expired") || !lookup("healthy") {
			t.Fatal("expired pair served or healthy sibling missing")
		}
		time.Sleep(time.Hour)
		synctest.Wait()
		fresh, err := m.GetCertificateRecord(ctx, "expired")
		if err != nil || fresh.CurrentGeneration != 2 || fresh.CurrentInfo.SHA256Fingerprint == row.Info.SHA256Fingerprint || !lookup("expired") {
			t.Fatal("embedded renewal did not restore expired slot", err)
		}
		healthy, err := m.GetCertificateRecord(ctx, "healthy")
		if err != nil || healthy.CurrentGeneration != 1 || !lookup("healthy") {
			t.Fatal("healthy sibling was disturbed", err)
		}
	})
}

type maintenanceLease struct {
	renewals, releases int
}

func (l *maintenanceLease) GetLease(context.Context, string) (objstore.Lease, error) {
	return objstore.Lease{}, objstore.ErrNotFound
}

func (l *maintenanceLease) AcquireLease(_ context.Context, req objstore.LeaseRequest) (objstore.Lease, bool, error) {
	now := req.EffectiveTime()
	return objstore.Lease{Name: req.Name, Holder: req.Holder, Token: 1, ExpiresAt: now.Add(req.TTL), UpdatedAt: now}, true, nil
}

func (l *maintenanceLease) RenewLease(_ context.Context, req objstore.LeaseRequest) (objstore.Lease, bool, error) {
	l.renewals++
	if l.renewals == 2 {
		return objstore.Lease{}, false, nil
	}
	now := req.EffectiveTime()
	return objstore.Lease{Name: req.Name, Holder: req.Holder, Token: req.Token, ExpiresAt: now.Add(req.TTL), UpdatedAt: now}, true, nil
}

func (l *maintenanceLease) ReleaseLease(ctx context.Context, _ objstore.LeaseRequest) error {
	if ctx.Err() == nil {
		l.releases++
	}
	return ctx.Err()
}

func TestMaintenanceLeaseLossStopsRenewal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lease := &maintenanceLease{}
		var attempts int
		m, _ := New(WithLeaseStore(lease), WithClock(func() time.Time { return time.Now().AddDate(26, 0, 0) }),
			WithDeployHook(func(ctx context.Context, _ DeployRequest) (DeployReceipt, error) {
				attempts++
				<-ctx.Done()
				return DeployReceipt{}, ctx.Err()
			}))
		configureTestCert(t, m, "a", true)
		configureTestCert(t, m, "b", true)
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
		defer cancel()
		err := m.runMaintenanceLeader(ctx)
		if !errors.Is(err, context.Canceled) || attempts != 1 || lease.renewals != 2 || lease.releases != 0 {
			t.Fatalf("err=%v attempts=%d renewals=%d releases=%d", err, attempts, lease.renewals, lease.releases)
		}
	})
}

func TestExplicitLeaseCoordinatorIdentity(t *testing.T) {
	type decoratedStore struct {
		objstore.Store
		objstore.LeaseStore
		extra any
	}
	base := memory.New()
	st := decoratedStore{Store: base, LeaseStore: base}
	var typedNil *memory.Store
	for _, opt := range []Option{WithStore(typedNil), WithLeaseStore(typedNil)} {
		if _, err := New(opt); !errors.Is(err, ErrValidation) {
			t.Fatalf("accepted nil store pointer: %v", err)
		}
	}
	for _, tc := range []struct {
		name     string
		store    decoratedStore
		explicit bool
		wantErr  bool
	}{
		{"explicit comparable native", st, true, false},
		{"implicit opaque native", decoratedStore{base, base, []string{"opaque"}}, false, false},
		{"explicit opaque cannot safely identify fencing", decoratedStore{base, base, []string{"opaque"}}, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := []Option{WithStore(tc.store)}
			if tc.explicit {
				opts = append(opts, WithLeaseStore(tc.store))
			}
			m, err := New(opts...)
			if tc.wantErr {
				if !errors.Is(err, ErrValidation) {
					t.Fatalf("New error = %v, want ErrValidation", err)
				}
				return
			}
			if err != nil || !m.leaseStoreNative {
				t.Fatalf("expected native fencing, err = %v", err)
			}
		})
	}
}

func TestMaintenanceContextPreservesEachManagersStore(t *testing.T) {
	first, err := New()
	if err != nil {
		t.Fatal(err)
	}
	second, err := New()
	if err != nil {
		t.Fatal(err)
	}
	a, b := objstore.NewReadOnly(first.store), objstore.NewReadOnly(second.store)
	ctx := first.withFencedStore(t.Context(), a)
	if first.storeFor(ctx) != a || second.storeFor(ctx) != second.store {
		t.Fatal("callback context did not preserve the two independent store bindings")
	}
	ctx = second.withFencedStore(ctx, b)
	if first.storeFor(ctx) != a || second.storeFor(ctx) != b {
		t.Fatal("nested coordination lost its enclosing manager's store binding")
	}
}

func TestMaintenanceLeaseIsolatedByStoreScopeAndFenced(t *testing.T) {
	ctx := t.Context()
	shared := memory.New()
	enteredA, releaseA := make(chan struct{}), make(chan struct{})
	enteredB := make(chan struct{})

	mA, err := New(WithStore(shared), WithStoreScope("tenant-a"), WithDeployHook(func(ctx context.Context, r DeployRequest) (DeployReceipt, error) {
		close(enteredA)
		<-releaseA
		return exactReceipt(r), nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	mB, err := New(WithStore(shared), WithStoreScope("tenant-b"), WithDeployHook(func(ctx context.Context, r DeployRequest) (DeployReceipt, error) {
		close(enteredB)
		return exactReceipt(r), nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	configureTestCert(t, mA, "a", true)
	configureTestCert(t, mB, "b", true)

	doneA := make(chan error, 1)
	go func() { doneA <- mA.runMaintenanceLeader(ctx) }()
	<-enteredA

	// Tenant B must run maintenance concurrently without blocking on tenant A's lease.
	if err := mB.runMaintenanceLeader(ctx); err != nil {
		close(releaseA)
		t.Fatalf("tenant-b maintenance blocked or failed: %v", err)
	}
	<-enteredB

	// Hijack tenant-a's lease via a second holder after expiry to confirm Store.Fenced rejects stale writes.
	ls, ok := objstore.LeaseStoreOf(shared)
	if !ok {
		close(releaseA)
		t.Fatal("expected LeaseStore")
	}
	if _, acquired, err := ls.AcquireLease(ctx, objstore.LeaseRequest{
		Name:   mA.maintenanceLeaseName(),
		Holder: "peer-node",
		TTL:    time.Minute,
		Now:    time.Now().UTC().Add(maintenanceLeaseTTL + time.Second),
	}); err != nil || !acquired {
		close(releaseA)
		t.Fatalf("hijack lease failed: acquired=%v err=%v", acquired, err)
	}
	close(releaseA)
	if err := <-doneA; err == nil {
		// Stale adoption must be fenced by Store.Fenced and rejected with ErrConflict/ErrFenceRejected.
		t.Fatal("expected stale leader maintenance to fail when lease was hijacked")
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
	if err = m.store.Delete(ctx, m.ledger().key(CollBundles, rec.ID)); err != nil {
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
