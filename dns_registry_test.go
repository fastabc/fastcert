package fastcert

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fastabc/fastkit/cryptox"
	"github.com/fastabc/fastkit/objstore"
	"github.com/fastabc/fastkit/objstore/encrypted"
	"github.com/fastabc/fastkit/objstore/file"
	"github.com/fastabc/fastkit/objstore/memory"
)

func TestDNSRegistryAliasesSnapshotsAndCredentials(t *testing.T) {
	m, _ := New()
	d := DNSProviderDescriptor{Name: "canonical", Aliases: []string{"alias"}, Fields: []DNSCredentialField{{Key: "key", Required: true, Aliases: []string{"token"}}}}
	if err := m.RegisterDNSProviderDescriptor(d); err != nil {
		t.Fatal(err)
	}
	a, b := &cleanupCounter{}, &cleanupCounter{}
	if err := m.RegisterDNSProviderFactory("canonical", func(map[string]string) (DNSProvider, error) { return a, nil }); err != nil {
		t.Fatal(err)
	}
	r, err := m.resolveDNSProviderDetails(t.Context(), "alias", "")
	if err != nil || r.provider != a || r.name != "canonical" || r.stateful || r.credentialVersion != "" {
		t.Fatal("descriptor-first alias not resolved", err)
	}
	if err := m.RegisterDNSProviderFactory("canonical", func(map[string]string) (DNSProvider, error) { return b, nil }); err != nil {
		t.Fatal(err)
	}
	r, err = m.resolveDNSProviderDetails(t.Context(), "alias", "")
	if err != nil || r.provider != b || r.name != "canonical" {
		t.Fatal("alias retained stale factory", err)
	}
	d.Aliases[0] = "changed"
	d.Fields[0].Aliases[0] = "changed"
	got := m.DNSProviderDescriptors()
	got[0].Aliases[0] = "mutated"
	got[0].Fields[0].Aliases[0] = "mutated"
	if got = m.DNSProviderDescriptors(); got[0].Aliases[0] != "alias" || got[0].Fields[0].Aliases[0] != "token" {
		t.Fatal("registry metadata was shallow copied")
	}
	if err := m.RegisterDNSProviderFactory("alias", func(map[string]string) (DNSProvider, error) { return a, nil }); !errors.Is(err, ErrConflict) {
		t.Fatalf("alias factory collision: %v", err)
	}
	if err := m.RegisterDNSProviderDescriptor(DNSProviderDescriptor{Name: "other", Aliases: []string{"alias"}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("descriptor collision: %v", err)
	}
	bad := []map[string]string{nil, {"invalid": "x"}, {"token": "one", "key": "two"}}
	for _, fields := range bad {
		if _, err := m.UpsertDNSCredential(t.Context(), DNSCredentialRecord{ID: "fixture", Provider: "alias", Fields: fields}); !errors.Is(err, ErrValidation) {
			t.Fatalf("bad credential accepted: %v", err)
		}
	}
	now := time.Now().UTC()
	m.nowFn = func() time.Time { return now }
	saved, err := m.UpsertDNSCredential(t.Context(), DNSCredentialRecord{ID: "fixture", Provider: "alias", Fields: map[string]string{"token": "synthetic"}, CreatedAt: time.Unix(1, 0)})
	if err != nil || saved.Provider != "canonical" || !saved.CreatedAt.Equal(now) || len(saved.FieldNames) != 1 || saved.FieldNames[0] != "key" {
		t.Fatalf("canonical credential save failed: %+v %v", saved, err)
	}
	var material DNSCredentialRecord
	if err = getJSON(t.Context(), m.ledger(), CollDNSCreds, "fixture", &material); err != nil || material.Version == "" || material.Fields["key"] != "synthetic" {
		t.Fatal("canonical storage missing")
	}
	if _, err = m.resolveDNSProviderDetails(t.Context(), "other", "fixture"); !errors.Is(err, ErrValidation) {
		t.Fatalf("credential ownership bypassed: %v", err)
	}
}

type statefulDNSFixture struct{ cleanupCounter }

func (*statefulDNSFixture) StatefulOnly() bool { return true }

func TestDNSCredentialVersionIdentity(t *testing.T) {
	ctx := t.Context()
	dir := filepath.Join(t.TempDir(), "state")
	var key [32]byte
	for i := range key {
		key[i] = 1
	}
	kr, err := cryptox.NewStaticKeyRing("fixture", map[string][32]byte{"fixture": key})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = kr.Close() })
	var calls int
	provider := &statefulDNSFixture{}
	open := func() (*Manager, objstore.Store, func()) {
		t.Helper()
		raw, err := file.Open(dir, file.Options{})
		if err != nil {
			t.Fatal(err)
		}
		enc, err := encrypted.Wrap(raw, encrypted.Policy{Scope: "fastcert/test", ProtectAll: true, Keys: kr})
		if err != nil {
			_ = raw.Close()
			t.Fatal(err)
		}
		m, err := New(WithStore(enc))
		if err != nil {
			_ = enc.Close()
			_ = raw.Close()
			t.Fatal(err)
		}
		cleanup := func() {
			if err := m.Shutdown(context.Background()); err != nil {
				t.Error(err)
			}
			_ = enc.Close()
			_ = raw.Close()
		}
		err = m.RegisterDNSProvider(DNSProviderDescriptor{Name: "fixture", Aliases: []string{"alias"}}, func(map[string]string) (DNSProvider, error) {
			calls++
			return provider, nil
		})
		if err != nil {
			cleanup()
			t.Fatal(err)
		}
		return m, enc, cleanup
	}
	m, _, closeFirst := open()
	rec := DNSCredentialRecord{ID: "profile", Provider: "alias", Version: "client-attempt"}
	saved, err := m.CreateDNSCredential(ctx, rec)
	if err != nil || saved.Version == "" || saved.Version == rec.Version {
		closeFirst()
		t.Fatal("server did not assign a version", err)
	}
	closeFirst()
	m, _, closeSecond := open()
	defer closeSecond()
	r, err := m.resolveDNSProviderDetails(ctx, "alias", rec.ID)
	if err != nil || r.name != "fixture" || r.provider != provider || !r.stateful || r.credentialVersion != saved.Version {
		t.Fatal("resolution did not preserve persisted identity", err)
	}
	listed, err := m.ListDNSCredentials(ctx)
	if err != nil || len(listed) != 1 || listed[0].Version != saved.Version {
		t.Fatal("version changed on reopen", err)
	}
	updated, err := m.UpdateDNSCredentialIfVersion(ctx, DNSCredentialRecord{ID: rec.ID, Name: "updated"}, saved.Version)
	if err != nil || updated.Version == saved.Version {
		t.Fatal("update did not advance token", err)
	}
	if err := m.DeleteDNSCredentialIfVersion(ctx, rec.ID, saved.Version); !errors.Is(err, ErrPreconditionFailed) {
		t.Fatal("stale deletion accepted", err)
	}
	if err := m.DeleteDNSCredentialIfVersion(ctx, rec.ID, updated.Version); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, id, version string }{
		{"missing version", rec.ID, ""}, {"missing identity", "", "versioned"}, {"foreign identity", "other", "versioned"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Deliberately seed malformed metadata via the Store fixture, not through
			// a public credential write path. Never adopt or repair it implicitly.
			bad := DNSCredentialRecord{ID: tc.id, Provider: "fixture", Version: tc.version}
			if err := putJSON(ctx, m.ledger(), CollDNSCreds, rec.ID, bad); err != nil {
				t.Fatal(err)
			}
			before, err := m.ledger().Get(ctx, CollDNSCreds, rec.ID)
			if err != nil {
				t.Fatal(err)
			}
			startCalls := calls
			_, err = m.ListDNSCredentials(ctx)
			if !errors.Is(err, ErrValidation) {
				t.Fatal("malformed profile was listed", err)
			}
			_, err = m.resolveDNSProviderDetails(ctx, "alias", rec.ID)
			if !errors.Is(err, ErrValidation) {
				t.Fatal("malformed profile was resolved", err)
			}
			items, err := m.Preflight(ctx, CertificateRecord{ID: "cert", CA: CALetsEncrypt, Domains: []string{"example.test"}, ChallengeType: ChallengeDNS01, DNSProvider: "alias", DNSCredentialID: rec.ID})
			if err != nil || !slices.ContainsFunc(items, func(p PreflightItem) bool { return p.Check == "dns_credentials" && p.Status == "error" }) {
				t.Fatal("preflight accepted malformed profile", err)
			}
			_, err = m.UpsertDNSCredential(ctx, rec)
			if !errors.Is(err, ErrValidation) {
				t.Fatal("malformed profile was rewritten", err)
			}
			_, err = m.UpdateDNSCredentialIfVersion(ctx, rec, "versioned")
			if !errors.Is(err, ErrValidation) {
				t.Fatal("malformed profile was patched", err)
			}
			if err := m.DeleteDNSCredentialIfVersion(ctx, rec.ID, "versioned"); !errors.Is(err, ErrValidation) {
				t.Fatal("malformed profile acquired a version", err)
			}
			after, err := m.ledger().Get(ctx, CollDNSCreds, rec.ID)
			if err != nil || before.Revision != after.Revision || !bytes.Equal(before.Data, after.Data) || calls != startCalls {
				t.Fatal("malformed metadata was changed or used", err)
			}
			// Explicit unconditional SDK deletion remains an operator repair,
			// rather than an automatically inferred version or migration.
			if err := m.DeleteDNSCredential(ctx, rec.ID); err != nil {
				t.Fatal(err)
			}
		})
	}
}

type exactCleanupFixture struct {
	calls int
	fail  bool
	last  DNSTarget
}

func (*exactCleanupFixture) Present(context.Context, DNSTarget) error { return nil }
func (p *exactCleanupFixture) CleanUp(_ context.Context, t DNSTarget) error {
	p.calls++
	p.last = t
	if p.fail {
		p.fail = false
		return errors.New("synthetic cleanup failure")
	}
	return nil
}
func (*exactCleanupFixture) ExactCleanup() bool                           { return true }
func (*exactCleanupFixture) PrepareTarget(t DNSTarget) (DNSTarget, error) { return t, nil }

func TestDNSCleanupRetryAndLegacyManualReview(t *testing.T) {
	ctx := t.Context()
	now := time.Now().UTC()
	m, _ := New(WithClock(func() time.Time { return now }))
	provider := &exactCleanupFixture{fail: true}
	if err := m.RegisterDNSProviderFactory("fixture", func(map[string]string) (DNSProvider, error) { return provider, nil }); err != nil {
		t.Fatal(err)
	}
	tgt := BuildDNSTarget("*.app.example.test", "synthetic.token", "delegated.example.test", "challenge.delegated.example.test", 60)
	rec, _, err := prepareDNSRecord(resolvedDNSProvider{provider: provider, name: "fixture"}, "", tgt)
	if err != nil {
		t.Fatal(err)
	}
	legacy := rec
	legacy.CleanupMode = ""
	op := Operation{OperationID: "cleanup", CertID: "cert", State: StateIssueFailed, DNSRecords: []PendingDNSRecord{rec, legacy}}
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
	rec, _, err := prepareDNSRecord(r, "cred", BuildDNSTarget("app.example.test", "token.digest", "example.test", "", 60))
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

func TestDNSDescriptorTypedDefaultsAndConditionalEdits(t *testing.T) {
	m, _ := New()
	ctx := t.Context()
	d := DNSProviderDescriptor{Name: "typed", Fields: []DNSCredentialField{
		{Key: "token", Type: "secret", Required: true},
		{Key: "count", Type: "integer", Default: "3"},
		{Key: "enabled", Type: "boolean"},
		{Key: "period", Type: "duration"},
	}}
	factory := func(map[string]string) (DNSProvider, error) { return &cleanupCounter{}, nil }
	if err := m.RegisterDNSProvider(d, factory); err != nil {
		t.Fatal(err)
	}
	if err := m.RegisterDNSProviderFactory("custom", factory); err != nil {
		t.Fatal(err)
	}
	got := m.DNSProviderDescriptors()
	if len(got) != 2 || got[0].Name != "custom" || got[0].SchemaKnown || !got[0].Available || !got[1].SchemaKnown || !got[1].Fields[0].Secret {
		t.Fatal("custom or typed metadata missing")
	}
	d.Fields[0].Default = "must-not-appear"
	if err := m.RegisterDNSProvider(d, factory); !errors.Is(err, ErrValidation) {
		t.Fatalf("secret default accepted: %v", err)
	}
	for _, field := range []map[string]string{{"count": "negative"}, {"count": "-1"}, {"period": "no"}, {"enabled": "1"}} {
		field["token"] = "synthetic"
		if _, err := m.CreateDNSCredential(ctx, DNSCredentialRecord{ID: "typed", Provider: "typed", Fields: field}); !errors.Is(err, ErrValidation) {
			t.Fatalf("invalid typed value accepted: %v", err)
		}
	}
	saved, err := m.CreateDNSCredential(ctx, DNSCredentialRecord{ID: "typed", Provider: "typed", Name: "name", Fields: map[string]string{"token": "synthetic"}})
	if err != nil || saved.Version == "" || len(saved.FieldNames) != 2 {
		t.Fatalf("typed defaults missing: %+v %v", saved, err)
	}
	updated, err := m.UpdateDNSCredentialIfVersion(ctx, DNSCredentialRecord{ID: "typed", Fields: map[string]string{"enabled": "true"}}, saved.Version)
	if err != nil || updated.Version == saved.Version || updated.Name != "name" || updated.Provider != "typed" || len(updated.FieldNames) != 3 {
		t.Fatalf("partial credential edit lost omitted fields: %+v %v", updated, err)
	}
	if _, err := m.UpdateDNSCredentialIfVersion(ctx, DNSCredentialRecord{ID: "typed"}, saved.Version); !errors.Is(err, ErrPreconditionFailed) {
		t.Fatalf("stale DNS edit accepted: %v", err)
	}
	if _, err := m.UpdateDNSCredentialIfVersion(ctx, DNSCredentialRecord{ID: "typed", Provider: "custom"}, updated.Version); !errors.Is(err, ErrConflict) {
		t.Fatalf("credential provider change accepted: %v", err)
	}
	if _, err := m.UpdateDNSCredentialIfVersion(ctx, DNSCredentialRecord{ID: "typed", Fields: map[string]string{"token": ""}}, updated.Version); !errors.Is(err, ErrValidation) {
		t.Fatalf("required secret clear accepted: %v", err)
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
	rec, _, err := prepareDNSRecord(resolvedDNSProvider{provider: p, name: "fixture"}, "", BuildDNSTarget("app.example.test", "fixture.digest", "example.test", "", 60))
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

func TestDNSCredentialLayerPrecedence(t *testing.T) {
	desc := &DNSProviderDescriptor{Fields: []DNSCredentialField{
		{Key: "token", Aliases: []string{"key"}, Secret: true, Required: true},
		{Key: "zone", Required: true},
		{Key: "count", Type: "integer", Default: "3"},
	}}
	low := map[string]string{"token": "synthetic-low"}
	high := map[string]string{"key": "synthetic-high", "zone": "example.test"}
	got, err := NormalizeDNSCredentialLayers(desc, low, nil, high)
	want := map[string]string{"token": "synthetic-high", "zone": "example.test", "count": "3"}
	if err != nil || !maps.Equal(got, want) || low["token"] != "synthetic-low" || len(high) != 2 {
		t.Fatal("layers did not preserve precedence, defaults, or inputs", err)
	}
	for _, layers := range [][]map[string]string{
		{low, {"key": "", "zone": "example.test"}},
		{low, {"token": "synthetic-other", "key": "synthetic-high", "zone": "example.test"}},
		{low, {"zone": "example.test", "unknown": "synthetic-high"}},
		{low, {"zone": "example.test", "count": "synthetic-high"}},
	} {
		got, err := NormalizeDNSCredentialLayers(desc, layers...)
		if got != nil || !errors.Is(err, ErrValidation) || strings.Contains(err.Error(), "synthetic-") {
			t.Fatal("invalid credential layering must fail without including any supplied values")
		}
	}
	custom, err := NormalizeDNSCredentialLayers(nil, low, map[string]string{"token": "synthetic-new"})
	if err != nil || len(custom) != 1 || custom["token"] != "synthetic-new" {
		t.Fatal("custom provider layering", err)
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
	rec, _, err := prepareDNSRecord(r, "cred", BuildDNSTarget("app.example.test", "token.digest", "example.test", "", 60))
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

func TestDNSFactoryRejectsNilProvider(t *testing.T) {
	m, err := New()
	if err != nil {
		t.Fatal(err)
	}
	var provider *cleanupCounter
	if err := m.RegisterDNSProviderFactory("nil-fixture", func(map[string]string) (DNSProvider, error) {
		return provider, nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.resolveDNSProviderDetails(t.Context(), "nil-fixture", ""); !errors.Is(err, ErrDNSUnavailable) {
		t.Fatalf("typed nil factory result = %v", err)
	}
}
