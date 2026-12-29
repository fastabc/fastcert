package fastcert

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fastabc/fastkit/cryptox"
	"github.com/fastabc/fastkit/objstore"
	"github.com/fastabc/fastkit/objstore/encrypted"
	"github.com/fastabc/fastkit/objstore/file"
)

func TestDNSRegistryAliasesSnapshotsAndCredentials(t *testing.T) {
	m, _ := New()
	d := DNSProviderDescriptor{Name: "canonical", Aliases: []string{"alias"}, Fields: []DNSCredentialField{{Key: "key", Required: true, Aliases: []string{"token"}}}}
	if err := m.RegisterDNSProviderDescriptor(d); err != nil {
		t.Fatal(err)
	}
	a, b := &exactCleanupFixture{}, &exactCleanupFixture{}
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

type statefulDNSFixture struct{ exactCleanupFixture }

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

func TestDNSDescriptorTypedDefaultsAndConditionalEdits(t *testing.T) {
	m, _ := New()
	ctx := t.Context()
	d := DNSProviderDescriptor{Name: "typed", Fields: []DNSCredentialField{
		{Key: "token", Type: "secret", Required: true},
		{Key: "count", Type: "integer", Default: "3"},
		{Key: "enabled", Type: "boolean"},
		{Key: "period", Type: "duration"},
	}}
	factory := func(map[string]string) (DNSProvider, error) { return &exactCleanupFixture{}, nil }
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

func TestDNSFactoryRejectsNilProvider(t *testing.T) {
	m, err := New()
	if err != nil {
		t.Fatal(err)
	}
	var provider *exactCleanupFixture
	if err := m.RegisterDNSProviderFactory("nil-fixture", func(map[string]string) (DNSProvider, error) {
		return provider, nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.resolveDNSProviderDetails(t.Context(), "nil-fixture", ""); !errors.Is(err, ErrDNSUnavailable) {
		t.Fatalf("typed nil factory result = %v", err)
	}
}

type plainDNSFixture struct{}

func (plainDNSFixture) Present(context.Context, DNSTarget) error { return nil }
func (plainDNSFixture) CleanUp(context.Context, DNSTarget) error { return nil }

type preflightZoneFixture struct {
	prepare func(DNSTarget) (DNSTarget, error)
}

func (preflightZoneFixture) Present(context.Context, DNSTarget) error { return nil }
func (preflightZoneFixture) CleanUp(context.Context, DNSTarget) error { return nil }
func (f preflightZoneFixture) PrepareTarget(_ context.Context, t DNSTarget) (DNSTarget, error) {
	return f.prepare(t)
}
func (preflightZoneFixture) ExactCleanup() bool { return false }

func TestPreflightChecksDNSZoneViaPrepareTarget(t *testing.T) {
	m, err := New()
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if err := m.RegisterDNSProvider(DNSProviderDescriptor{
		Name:         "zoned",
		RequiresZone: true,
	}, func(map[string]string) (DNSProvider, error) {
		return preflightZoneFixture{prepare: func(target DNSTarget) (DNSTarget, error) {
			if target.Zone == "" {
				return DNSTarget{}, &DiagnosticError{Detail: "zoned: explicit DNS zone is required", Err: ErrValidation}
			}
			zone := strings.TrimSuffix(target.Zone, ".") + "."
			if target.EffectiveFQDN != zone && !strings.HasSuffix(target.EffectiveFQDN, "."+zone) {
				return DNSTarget{}, &DiagnosticError{Detail: "zoned: challenge owner is outside configured DNS zone", Err: ErrValidation}
			}
			return target, nil
		}}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := m.RegisterDNSProviderFactory("opaque-zoned", func(map[string]string) (DNSProvider, error) {
		return preflightZoneFixture{prepare: func(DNSTarget) (DNSTarget, error) {
			return DNSTarget{}, errors.New("raw internal secret=should-not-leak")
		}}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := m.RegisterDNSProviderFactory("plain", func(map[string]string) (DNSProvider, error) {
		return plainDNSFixture{}, nil
	}); err != nil {
		t.Fatal(err)
	}

	findCheck := func(items []PreflightItem, name string) (PreflightItem, bool) {
		for _, it := range items {
			if it.Check == name {
				return it, true
			}
		}
		return PreflightItem{}, false
	}

	// Missing explicit zone is caught in preflight with vetted diagnostic detail.
	items, err := m.Preflight(ctx, CertificateRecord{
		CA: CALetsEncrypt, Domains: []string{"*.example.test", "example.test"},
		ChallengeType: ChallengeDNS01, DNSProvider: "zoned",
	})
	if err != nil {
		t.Fatal(err)
	}
	if it, ok := findCheck(items, "dns_zone"); !ok || it.Status != PreflightStatusError || !strings.Contains(it.Detail, "explicit DNS zone is required") {
		t.Fatalf("missing zone check = %+v (all=%+v)", it, items)
	}

	// Second domain outside zone is caught even when first domain matches.
	items, err = m.Preflight(ctx, CertificateRecord{
		CA: CALetsEncrypt, Domains: []string{"*.example.test", "other.test"},
		ChallengeType: ChallengeDNS01, DNSProvider: "zoned", DNSZone: "example.test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if it, ok := findCheck(items, "dns_zone"); !ok || it.Status != PreflightStatusError || !strings.Contains(it.Detail, "outside configured DNS zone") {
		t.Fatalf("mismatched zone check = %+v", it)
	}

	// Matching zone passes for apex + wildcard + subdomains.
	items, err = m.Preflight(ctx, CertificateRecord{
		CA: CALetsEncrypt, Domains: []string{"*.example.test", "*.sub.example.test", "example.test"},
		ChallengeType: ChallengeDNS01, DNSProvider: "zoned", DNSZone: "example.test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if it, ok := findCheck(items, "dns_zone"); !ok || it.Status != PreflightStatusOK {
		t.Fatalf("matching zone check = %+v", it)
	}

	// CNAME delegation checks EffectiveFQDN against DNSZone.
	items, err = m.Preflight(ctx, CertificateRecord{
		CA: CALetsEncrypt, Domains: []string{"app.customer.test"},
		ChallengeType: ChallengeDNS01, DNSProvider: "zoned",
		DNSZone: "auth.example.test", DNSCNAMETarget: "_acme-challenge.app.auth.example.test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if it, ok := findCheck(items, "dns_zone"); !ok || it.Status != PreflightStatusOK {
		t.Fatalf("cname delegated zone check = %+v", it)
	}

	// Untrusted raw error from custom PrepareTarget never leaks raw strings.
	items, err = m.Preflight(ctx, CertificateRecord{
		CA: CALetsEncrypt, Domains: []string{"example.test"},
		ChallengeType: ChallengeDNS01, DNSProvider: "opaque-zoned",
	})
	if err != nil {
		t.Fatal(err)
	}
	if it, ok := findCheck(items, "dns_zone"); !ok || it.Status != PreflightStatusError || strings.Contains(it.Detail, "should-not-leak") || it.Detail == "" {
		t.Fatalf("opaque PrepareTarget error leaked or empty: %+v", it)
	}

	// Non-DNSCleanupProvider does not emit dns_zone errors.
	items, err = m.Preflight(ctx, CertificateRecord{
		CA: CALetsEncrypt, Domains: []string{"example.test"},
		ChallengeType: ChallengeDNS01, DNSProvider: "plain",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := findCheck(items, "dns_zone"); ok {
		t.Fatalf("unexpected dns_zone check for plain provider: %+v", items)
	}
}
