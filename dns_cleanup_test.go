package fastcert

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fastabc/fastkit/cryptox"
	"github.com/fastabc/fastkit/objstore"
	"github.com/fastabc/fastkit/objstore/encrypted"
	"github.com/fastabc/fastkit/objstore/memory"
)

func TestDNSCleanupRetryAndNonExactManualReview(t *testing.T) {
	ctx := t.Context()
	now := time.Now().UTC()
	m, _ := New(WithClock(func() time.Time { return now }))
	provider := &exactCleanupFixture{fail: true}
	if err := m.RegisterDNSProviderFactory("fixture", func(map[string]string) (DNSProvider, error) { return provider, nil }); err != nil {
		t.Fatal(err)
	}
	tgt := BuildDNSTarget("*.app.example.test", "synthetic.token", "delegated.example.test", "challenge.delegated.example.test", 60)
	rec, _, err := prepareDNSRecord(ctx, resolvedDNSProvider{provider: provider, name: "fixture"}, "", tgt)
	if err != nil {
		t.Fatal(err)
	}
	nonExact := rec
	nonExact.CleanupMode = ""
	op := Operation{OperationID: "cleanup", CertID: "cert", State: StateIssueFailed, DNSRecords: []PendingDNSRecord{rec, nonExact}}
	if err := putJSON(ctx, m.ledger(), CollOperations, op.OperationID, op); err != nil {
		t.Fatal(err)
	}
	load := func() Operation {
		t.Helper()
		var latest Operation
		if err := getJSON(ctx, m.ledger(), CollOperations, op.OperationID, &latest); err != nil {
			t.Fatal(err)
		}
		return latest
	}
	if err := m.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	got := load()
	if provider.calls != 1 || got.DNSRecords[0].CleanupStatus != "cleanup_pending" || got.DNSRecords[0].CleanupAttempts != 1 || got.DNSRecords[1].CleanupMode != dnsCleanupManual {
		t.Fatal("first cleanup/recovery classification incorrect")
	}
	if err := m.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	if provider.calls != 1 {
		t.Fatal("retry before backoff")
	}
	now = now.Add(time.Minute)
	if err := m.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	got = load()
	if provider.calls != 2 || got.DNSRecords[0].CleanupStatus != "cleaned" || got.DNSRecords[0].CleanupAttempts != 2 || provider.last.Domain != tgt.Domain || provider.last.EffectiveFQDN != tgt.EffectiveFQDN || provider.last.Zone != tgt.Zone || provider.last.KeyAuth != "" || provider.last.Token != "" {
		t.Fatal("exact target was not safely reconstructed")
	}
	if err := m.Recover(ctx); err != nil || provider.calls != 2 {
		t.Fatal("completed cleanup repeated", err)
	}
}

func TestDNSCleanupCredentialReplacementNotReplayed(t *testing.T) {
	ctx := t.Context()
	m, _ := New()
	p := &exactCleanupFixture{}
	if err := m.RegisterDNSProviderFactory("fixture", func(map[string]string) (DNSProvider, error) { return p, nil }); err != nil {
		t.Fatal(err)
	}
	input := DNSCredentialRecord{ID: "cred", Provider: "fixture", Fields: map[string]string{"token": "synthetic"}}
	if _, err := m.UpsertDNSCredential(ctx, input); err != nil {
		t.Fatal(err)
	}
	r, err := m.resolveDNSProviderDetails(ctx, "fixture", "cred")
	if err != nil {
		t.Fatal(err)
	}
	rec, _, err := prepareDNSRecord(ctx, r, "cred", BuildDNSTarget("app.example.test", "token.digest", "example.test", "", 60))
	if err != nil {
		t.Fatal(err)
	}
	op := Operation{OperationID: "cleanup", CertID: "cert", State: StateIssueFailed, DNSRecords: []PendingDNSRecord{rec}}
	if err := putJSON(ctx, m.ledger(), CollOperations, op.OperationID, op); err != nil {
		t.Fatal(err)
	}
	if err := m.DeleteDNSCredential(ctx, "cred"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.UpsertDNSCredential(ctx, input); err != nil {
		t.Fatal(err)
	}
	if err := m.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	if err := getJSON(ctx, m.ledger(), CollOperations, op.OperationID, &op); err != nil {
		t.Fatal(err)
	}
	if p.calls != 0 || op.DNSRecords[0].CleanupMode != dnsCleanupManual {
		t.Fatal("stale credential cleanup was replayed")
	}
}

type blockingCleanupFixture struct {
	exactCleanupFixture
	entered chan struct{}
	resume  chan struct{}
	total   atomic.Int32
}

func (p *blockingCleanupFixture) CleanUp(ctx context.Context, t DNSTarget) error {
	if p.total.Add(1) != 1 {
		return errors.New("duplicate claim")
	}
	close(p.entered)
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-p.resume:
		return nil
	}
}

func TestDNSCleanupClaimAcrossManagers(t *testing.T) {
	ctx := t.Context()
	store := memory.New()
	a, _ := New(WithStore(store))
	b, _ := New(WithStore(store))
	p := &blockingCleanupFixture{entered: make(chan struct{}), resume: make(chan struct{})}
	for _, m := range []*Manager{a, b} {
		if err := m.RegisterDNSProviderFactory("fixture", func(map[string]string) (DNSProvider, error) { return p, nil }); err != nil {
			t.Fatal(err)
		}
	}
	rec, _, err := prepareDNSRecord(ctx, resolvedDNSProvider{provider: p, name: "fixture"}, "", BuildDNSTarget("app.example.test", "fixture.digest", "example.test", "", 60))
	if err != nil {
		t.Fatal(err)
	}
	op := Operation{CertID: "cert", OperationID: "claim", State: StateIssueFailed, DNSRecords: []PendingDNSRecord{rec}}
	if err := putJSON(ctx, a.ledger(), CollOperations, op.OperationID, op); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- a.Recover(ctx) }()
	select {
	case <-p.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("cleanup did not start")
	}
	if err := b.Recover(ctx); err != nil {
		close(p.resume)
		t.Fatal(err)
	}
	close(p.resume)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if p.total.Load() != 1 {
		t.Fatal("duplicate cleanup request")
	}
	if err := getJSON(ctx, a.ledger(), CollOperations, op.OperationID, &op); err != nil || op.DNSRecords[0].CleanupStatus != "cleaned" {
		t.Fatal("cleanup result not committed", err)
	}
}

func TestDNSCleanupSurvivesEncryptedStoreRekey(t *testing.T) {
	ctx := t.Context()
	var k1, k2 [32]byte
	for i := range k1 {
		k1[i] = byte(i + 1)
		k2[i] = byte(i + 65)
	}
	kr1, err := cryptox.NewStaticKeyRing("v1", map[string][32]byte{"v1": k1})
	if err != nil {
		t.Fatal(err)
	}
	defer kr1.Close()
	kr2, err := cryptox.NewStaticKeyRing("v2", map[string][32]byte{"v1": k1, "v2": k2})
	if err != nil {
		t.Fatal(err)
	}
	defer kr2.Close()

	base := memory.New()
	enc1, err := encrypted.Wrap(base, encrypted.Policy{Scope: "fastcert/rekey-test", ProtectAll: true, Keys: kr1})
	if err != nil {
		t.Fatal(err)
	}
	defer enc1.Close()

	m1, err := New(WithStore(enc1))
	if err != nil {
		t.Fatal(err)
	}
	p := &exactCleanupFixture{}
	if err := m1.RegisterDNSProviderFactory("fixture", func(map[string]string) (DNSProvider, error) { return p, nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := m1.UpsertDNSCredential(ctx, DNSCredentialRecord{ID: "cred", Provider: "fixture", Fields: map[string]string{"token": "synthetic"}}); err != nil {
		t.Fatal(err)
	}
	r, err := m1.resolveDNSProviderDetails(ctx, "fixture", "cred")
	if err != nil {
		t.Fatal(err)
	}
	rec, _, err := prepareDNSRecord(ctx, r, "cred", BuildDNSTarget("app.example.test", "token.digest", "example.test", "", 60))
	if err != nil {
		t.Fatal(err)
	}
	op := Operation{OperationID: "cleanup-rekey", CertID: "cert", State: StateIssueFailed, DNSRecords: []PendingDNSRecord{rec}}
	if err := putJSON(ctx, m1.ledger(), CollOperations, op.OperationID, op); err != nil {
		t.Fatal(err)
	}

	// Simulate key rotation rewriting CollDNSCreds with a higher physical Object.Revision.
	enc2, err := encrypted.Wrap(base, encrypted.Policy{Scope: "fastcert/rekey-test", ProtectAll: true, Keys: kr2})
	if err != nil {
		t.Fatal(err)
	}
	defer enc2.Close()
	credKey := objstore.Key{Scope: objstore.DefaultScope, Kind: CollDNSCreds, Name: "cred"}
	beforeCred, err := enc2.Get(ctx, credKey)
	if err != nil {
		t.Fatal(err)
	}
	afterCred, err := enc2.Put(ctx, beforeCred)
	if err != nil || afterCred.Revision <= beforeCred.Revision {
		t.Fatalf("expected physical revision bump after rekey rewrite: before=%d after=%d err=%v", beforeCred.Revision, afterCred.Revision, err)
	}

	m2, err := New(WithStore(enc2))
	if err != nil {
		t.Fatal(err)
	}
	if err := m2.RegisterDNSProviderFactory("fixture", func(map[string]string) (DNSProvider, error) { return p, nil }); err != nil {
		t.Fatal(err)
	}
	if err := m2.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	if err := getJSON(ctx, m2.ledger(), CollOperations, op.OperationID, &op); err != nil {
		t.Fatal(err)
	}
	if p.calls != 1 || op.DNSRecords[0].CleanupStatus != "cleaned" {
		t.Fatalf("expected automatic cleanup after rekey, got calls=%d status=%s mode=%s", p.calls, op.DNSRecords[0].CleanupStatus, op.DNSRecords[0].CleanupMode)
	}
}

func TestDNSCleanupRetryDiscardsLosingClaim(t *testing.T) {
	ctx := t.Context()
	st := &limitedTxStore{Store: memory.New(), maxChanges: 8}
	m, err := New(WithStore(st))
	if err != nil {
		t.Fatal(err)
	}
	dns := &exactCleanupFixture{}
	if err := m.RegisterDNSProviderFactory("test", func(map[string]string) (DNSProvider, error) { return dns, nil }); err != nil {
		t.Fatal(err)
	}
	target := BuildDNSTarget("app.example.test", "synthetic.thumb", "example.test", "", 60)
	pending, _, err := prepareDNSRecord(ctx, resolvedDNSProvider{provider: dns, name: "test"}, "", target)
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
