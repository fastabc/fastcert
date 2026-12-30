package fastcert

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/fastabc/fastkit/objstore"
)

type dnsReadCounter struct {
	objstore.Store
	reads int
}

func (s *dnsReadCounter) Get(ctx context.Context, k objstore.Key) (objstore.Object, error) {
	if k.Kind == CollDNSCreds {
		s.reads++
	}
	return s.Store.Get(ctx, k)
}

type diagnosticDNSFixture struct {
	zoneFixture
	test func(context.Context) error
}

func (f diagnosticDNSFixture) Test(ctx context.Context) error { return f.test(ctx) }

func TestDNSDiagnosticCredentialSnapshot(t *testing.T) {
	m, err := New()
	if err != nil {
		t.Fatal(err)
	}
	s := &dnsReadCounter{Store: m.store}
	ctx := m.withFencedStore(t.Context(), s)
	var factoryCalls, probes int
	var factoryErr, prepareErr error
	probe := func(context.Context) error { probes++; return nil }
	f := diagnosticDNSFixture{zoneFixture: zoneFixture{prepare: func(_ context.Context, target DNSTarget) (DNSTarget, error) {
		target.Zone = "example.test"
		return target, prepareErr
	}}, test: func(ctx context.Context) error { return probe(ctx) }}
	if err := m.RegisterDNSProvider(DNSProviderDescriptor{Name: "fixture", RequiresZone: true, AutoZone: true},
		func(map[string]string) (DNSProvider, error) { factoryCalls++; return f, factoryErr }); err != nil {
		t.Fatal(err)
	}
	if _, err := m.CreateDNSCredential(ctx, DNSCredentialRecord{ID: "cred", Provider: "fixture"}); err != nil {
		t.Fatal(err)
	}
	s.reads = 0
	if _, err := m.TestDNSCredential(ctx, "cred", "not a domain"); !errors.Is(err, ErrValidation) || s.reads != 0 || factoryCalls != 0 || probes != 0 {
		t.Fatalf("invalid domain reached provider: err=%v reads=%d factory=%d probes=%d", err, s.reads, factoryCalls, probes)
	}
	res, err := m.TestDNSCredential(ctx, "cred", "APP.EXAMPLE.TEST")
	if err != nil || !res.OK || res.Zone != "example.test" || s.reads != 1 || probes != 1 {
		t.Fatalf("credential test: result=%+v err=%v reads=%d probes=%d", res, err, s.reads, probes)
	}
	s.reads = 0
	zones, err := m.DiscoverDNSZone(ctx, "", "cred", []string{"app.example.test"}, "")
	if err != nil || len(zones) != 1 || zones[0].Zone != "example.test" || s.reads != 1 {
		t.Fatalf("zone lookup: zones=%v err=%v reads=%d", zones, err, s.reads)
	}
	if _, err := m.DiscoverDNSZone(ctx, "", "missing", []string{"app.example.test"}, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing credential: %v", err)
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	probe = func(context.Context) error { cancel(); return nil }
	if _, err := m.TestDNSCredential(cancelCtx, "cred", ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("provider ignored observer cancellation: %v", err)
	}
	prepareErr = errors.New("mock zone lookup with secret")
	if _, err := m.DiscoverDNSZone(ctx, "", "cred", []string{"app.example.test"}, ""); !errors.Is(err, prepareErr) || strings.Contains(err.Error(), prepareErr.Error()) {
		t.Fatalf("zone lookup must hide provider text and preserve cause: %v", err)
	}
	factoryErr = errors.New("opaque mock provider credentials")
	if _, err := m.TestDNSCredential(ctx, "cred", ""); !errors.Is(err, factoryErr) || strings.Contains(err.Error(), factoryErr.Error()) {
		t.Fatalf("factory failure must hide provider text and preserve cause: %v", err)
	}
}
