package libdns_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fastabc/fastcert"
	clibdns "github.com/fastabc/fastcert/dns/libdns"
	"github.com/libdns/libdns"
)

type memZoneDriver struct {
	mu         sync.Mutex
	records    []libdns.TXT
	appendZone string
	deleteZone string
}

func (d *memZoneDriver) AppendRecords(_ context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.appendZone = zone
	for _, r := range recs {
		if txt, ok := r.(libdns.TXT); ok {
			d.records = append(d.records, txt)
		}
	}
	return recs, nil
}

func (d *memZoneDriver) DeleteRecords(_ context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.deleteZone = zone
	for _, r := range recs {
		txt, ok := r.(libdns.TXT)
		if !ok {
			continue
		}
		d.records = slices.DeleteFunc(d.records, func(cur libdns.TXT) bool {
			return cur.Name == txt.Name && cur.Text == txt.Text
		})
	}
	return recs, nil
}

func TestAdapterPreservesExistingTXTRecords(t *testing.T) {
	drv := &memZoneDriver{
		records: []libdns.TXT{{Name: "_acme-challenge.app", Text: "v=spf1 -all"}},
	}
	prov, err := clibdns.NewProvider(drv)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	t1 := fastcert.BuildDNSTarget("app.example.test", "tok1.thumb", "example.test", "", 60)
	t2 := fastcert.BuildDNSTarget("*.app.example.test", "tok2.thumb", "example.test", "", 60)
	if err := prov.Present(ctx, t1); err != nil {
		t.Fatal(err)
	}
	if err := prov.Present(ctx, t2); err != nil {
		t.Fatal(err)
	}
	if len(drv.records) != 3 {
		t.Fatalf("expected 3 TXT records (1 seed + 2 ACME), got %d", len(drv.records))
	}
	if err := prov.CleanUp(ctx, t1); err != nil {
		t.Fatal(err)
	}
	if err := prov.CleanUp(ctx, t2); err != nil {
		t.Fatal(err)
	}
	if len(drv.records) != 1 || drv.records[0].Text != "v=spf1 -all" {
		t.Fatalf("expected unrelated TXT preserved after cleanup, got %+v", drv.records)
	}
}

func TestAdapterWithMinTTLClampsShortValues(t *testing.T) {
	drv := &memZoneDriver{}
	prov, err := clibdns.NewProvider(drv, clibdns.WithMinTTL(600*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	short := fastcert.BuildDNSTarget("app.example.test", "tok1.thumb", "example.test", "", 60)
	prepared, err := prov.PrepareTarget(t.Context(), short)
	if err != nil {
		t.Fatalf("PrepareTarget: %v", err)
	}
	if prepared.TTL != 600 {
		t.Fatalf("PrepareTarget TTL = %d, want 600", prepared.TTL)
	}
	if err := prov.Present(context.Background(), short); err != nil {
		t.Fatalf("Present short TTL: %v", err)
	}
	longer := fastcert.BuildDNSTarget("app.example.test", "tok2.thumb", "example.test", "", 900)
	if err := prov.Present(context.Background(), longer); err != nil {
		t.Fatalf("Present longer TTL: %v", err)
	}
	if len(drv.records) != 2 {
		t.Fatalf("expected 2 records, got %d", len(drv.records))
	}
	if drv.records[0].TTL != 600*time.Second {
		t.Fatalf("clamped record TTL = %v, want 600s", drv.records[0].TTL)
	}
	if drv.records[1].TTL != 900*time.Second {
		t.Fatalf("longer record TTL = %v, want 900s", drv.records[1].TTL)
	}
}

func TestAdapterRejectsNilDriver(t *testing.T) {
	var drv *memZoneDriver
	if _, err := clibdns.NewProvider(drv); err == nil {
		t.Fatal("typed nil driver accepted")
	}
}

func TestAdapterRejectsCanceledOperations(t *testing.T) {
	target := fastcert.BuildDNSTarget("app.example.test", "tok.thumb", "example.test", "", 60)
	seed := libdns.TXT{Name: "_acme-challenge.app", Text: target.Value}
	drv := &memZoneDriver{records: []libdns.TXT{seed}}
	provider, err := clibdns.NewProvider(drv)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := provider.Present(ctx, target); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled append = %v", err)
	}
	if err := provider.CleanUp(ctx, target); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled cleanup = %v", err)
	}
	if len(drv.records) != 1 || drv.records[0].Name != seed.Name || drv.records[0].Text != seed.Text {
		t.Fatalf("canceled operations changed records: %v", drv.records)
	}
}

func TestAdapterZoneValidationErrorsAndPreflight(t *testing.T) {
	drv := &memZoneDriver{}
	noZone := clibdns.WithZoneResolver(func(context.Context, string) (string, error) {
		return "", errors.New("synthetic no SOA response")
	})
	prov, err := clibdns.NewProvider(drv, noZone)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := prov.PrepareTarget(t.Context(), fastcert.BuildDNSTarget("app.example.test", "tok.thumb", "", "", 60)); !errors.Is(err, fastcert.ErrValidation) || fastcert.FailureDetail(err) != "libdns: unable to discover authoritative DNS zone; configure DNS zone explicitly" {
		t.Fatalf("missing zone err = %v, detail = %q", err, fastcert.FailureDetail(err))
	}
	if _, err := prov.PrepareTarget(t.Context(), fastcert.BuildDNSTarget("app.other.test", "tok.thumb", "example.test", "", 60)); !errors.Is(err, fastcert.ErrValidation) || fastcert.FailureDetail(err) != "libdns: challenge owner is outside configured DNS zone" {
		t.Fatalf("outside zone err = %v, detail = %q", err, fastcert.FailureDetail(err))
	}

	m, err := fastcert.New()
	if err != nil {
		t.Fatal(err)
	}
	if err := m.RegisterDNSProviderFactory("mem-libdns", func(map[string]string) (fastcert.DNSProvider, error) {
		return clibdns.NewProvider(drv, noZone)
	}); err != nil {
		t.Fatal(err)
	}
	if err := m.RegisterDNSProviderFactory("mem-libdns-default", func(map[string]string) (fastcert.DNSProvider, error) {
		return clibdns.NewProvider(drv, clibdns.WithZone("example.test"))
	}); err != nil {
		t.Fatal(err)
	}

	ctx := t.Context()
	items, err := m.Preflight(ctx, fastcert.CertificateRecord{
		CA: fastcert.CALetsEncrypt, Domains: []string{"*.example.test", "example.test"},
		ChallengeType: fastcert.ChallengeDNS01, DNSProvider: "mem-libdns",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(items, func(it fastcert.PreflightItem) bool {
		return it.Check == "dns_zone" && it.Status == fastcert.PreflightStatusError && it.Detail == "libdns: unable to discover authoritative DNS zone; configure DNS zone explicitly"
	}) {
		t.Fatalf("expected dns_zone error in preflight: %+v", items)
	}

	items, err = m.Preflight(ctx, fastcert.CertificateRecord{
		CA: fastcert.CALetsEncrypt, Domains: []string{"*.example.test", "example.test"},
		ChallengeType: fastcert.ChallengeDNS01, DNSProvider: "mem-libdns", DNSZone: "example.test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(items, func(it fastcert.PreflightItem) bool {
		return it.Check == "dns_zone" && it.Status == fastcert.PreflightStatusOK
	}) {
		t.Fatalf("expected dns_zone ok in preflight: %+v", items)
	}

	// Provider constructed with WithZone satisfies preflight even without per-cert DNSZone.
	items, err = m.Preflight(ctx, fastcert.CertificateRecord{
		CA: fastcert.CALetsEncrypt, Domains: []string{"*.example.test"},
		ChallengeType: fastcert.ChallengeDNS01, DNSProvider: "mem-libdns-default",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(items, func(it fastcert.PreflightItem) bool {
		return it.Check == "dns_zone" && it.Status == fastcert.PreflightStatusOK
	}) {
		t.Fatalf("expected WithZone provider dns_zone ok in preflight: %+v", items)
	}
}

type listedZoneDriver struct {
	memZoneDriver
	zones     []libdns.Zone
	err       error
	listCalls int
}

func (d *listedZoneDriver) ListZones(context.Context) ([]libdns.Zone, error) {
	d.listCalls++
	return d.zones, d.err
}

func TestPrepareTargetAutoZonePinsEffectiveOwner(t *testing.T) {
	for _, tt := range []struct{ domain, cname, owner, zone, relative string }{
		{"*.app.sub.example.test", "", "_acme-challenge.app.sub.example.test.", "sub.example.test", "_acme-challenge.app"},
		{"app.customer.test", "_acme-challenge.app.auth.example.test", "_acme-challenge.app.auth.example.test.", "auth.example.test", "_acme-challenge.app"},
	} {
		t.Run(tt.domain, func(t *testing.T) {
			drv := &listedZoneDriver{zones: []libdns.Zone{{Name: "EXAMPLE.TEST"}, {Name: tt.zone + "."}}}
			calls := 0
			prov, err := clibdns.NewProvider(drv, clibdns.WithZoneResolver(func(_ context.Context, owner string) (string, error) {
				calls++
				if owner != tt.owner {
					t.Errorf("queried owner=%q want %q", owner, tt.owner)
				}
				return tt.zone + ".", nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			original := fastcert.BuildDNSTarget(tt.domain, "tok.thumb", "", tt.cname, 60)
			prepared, err := prov.PrepareTarget(t.Context(), original)
			if err != nil || prepared.Zone != tt.zone || prepared.EffectiveFQDN != original.EffectiveFQDN || prepared.Value != original.Value {
				t.Fatalf("pinned target = %+v, err=%v", prepared, err)
			}
			if calls != 1 || drv.listCalls != 1 || len(drv.records) != 0 {
				t.Fatalf("preparation must only query and list, resolver=%d list=%d records=%v", calls, drv.listCalls, drv.records)
			}
			// A persisted route never re-enters auto discovery or provider listing,
			// even if the provider's reported zones now change.
			drv.zones = nil
			reprepared, err := prov.PrepareTarget(t.Context(), prepared)
			if err != nil || reprepared.Zone != prepared.Zone {
				t.Fatalf("pinned target re-prepare failed: %v", err)
			}
			if err := prov.Present(t.Context(), original); !errors.Is(err, fastcert.ErrValidation) {
				t.Fatalf("unprepared mutation accepted: %v", err)
			}
			if err := prov.CleanUp(t.Context(), original); !errors.Is(err, fastcert.ErrValidation) {
				t.Fatalf("unprepared cleanup accepted: %v", err)
			}
			if err := prov.Present(t.Context(), prepared); err != nil {
				t.Fatal(err)
			}
			if len(drv.records) != 1 || drv.records[0].Name != tt.relative || drv.appendZone != tt.zone+"." {
				t.Fatalf("written zone=%q records=%v", drv.appendZone, drv.records)
			}
			if err := prov.CleanUp(t.Context(), prepared); err != nil {
				t.Fatal(err)
			}
			if calls != 1 || drv.listCalls != 1 || len(drv.records) != 0 || drv.deleteZone != drv.appendZone {
				t.Fatalf("cleanup lost pinned route; resolver=%d list=%d written=%q deleted=%q records=%v", calls, drv.listCalls, drv.appendZone, drv.deleteZone, drv.records)
			}
		})
	}
}

func TestPrepareTargetAutoZoneProviderMismatchAndOverrides(t *testing.T) {
	drv := &listedZoneDriver{zones: []libdns.Zone{{Name: "example.test"}}}
	calls := 0
	resolve := clibdns.WithZoneResolver(func(context.Context, string) (string, error) {
		calls++
		return "sub.example.test", nil
	})
	prov, err := clibdns.NewProvider(drv, resolve)
	if err != nil {
		t.Fatal(err)
	}
	target := fastcert.BuildDNSTarget("app.sub.example.test", "tok.thumb", "", "", 60)
	if _, err := prov.PrepareTarget(t.Context(), target); !errors.Is(err, fastcert.ErrValidation) || !strings.Contains(fastcert.FailureDetail(err), "not listed by provider") {
		t.Fatalf("provider did not confirm exact discovered zone: %v", err)
	}
	drv.err = errors.New("synthetic secret must not be exposed")
	if _, err := prov.PrepareTarget(t.Context(), target); !errors.Is(err, fastcert.ErrValidation) || strings.Contains(fastcert.FailureDetail(err), "synthetic secret") {
		t.Fatalf("provider error was not sanitized: %v", err)
	}
	prov, err = clibdns.NewProvider(drv, resolve, clibdns.WithZone("EXAMPLE.TEST."))
	if err != nil {
		t.Fatal(err)
	}
	got, err := prov.PrepareTarget(t.Context(), target)
	if err != nil || got.Zone != "example.test" {
		t.Fatalf("fixed provider zone = %q err=%v", got.Zone, err)
	}
	if err := prov.Present(t.Context(), target); err != nil {
		t.Fatal(err)
	}
	if err := prov.CleanUp(t.Context(), target); err != nil {
		t.Fatal(err)
	}
	target.Zone = "sub.example.test"
	got, err = prov.PrepareTarget(t.Context(), target)
	if err != nil || got.Zone != target.Zone || calls != 2 || drv.listCalls != 2 {
		t.Fatalf("explicit zone must override fixed and avoid network: zone=%q resolver=%d list=%d err=%v", got.Zone, calls, drv.listCalls, err)
	}
}

func TestPrepareTargetAutoZoneNoListerAndCancellation(t *testing.T) {
	t.Run("SOA-only, no listing support", func(t *testing.T) {
		prov, err := clibdns.NewProvider(&memZoneDriver{}, clibdns.WithZoneResolver(func(context.Context, string) (string, error) { return "example.test", nil }))
		if err != nil {
			t.Fatal(err)
		}
		got, err := prov.PrepareTarget(t.Context(), fastcert.BuildDNSTarget("example.test", "tok.thumb", "", "", 60))
		if err != nil || got.Zone != "example.test" {
			t.Fatalf("target=%+v err=%v", got, err)
		}
	})
	t.Run("context cancellation", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		prov, err := clibdns.NewProvider(&memZoneDriver{}, clibdns.WithZoneResolver(func(ctx context.Context, _ string) (string, error) { cancel(); return "", ctx.Err() }))
		if err != nil {
			t.Fatal(err)
		}
		_, err = prov.PrepareTarget(ctx, fastcert.BuildDNSTarget("example.test", "tok.thumb", "", "", 60))
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err=%v", err)
		}
	})
	t.Run("unrelated zone", func(t *testing.T) {
		prov, err := clibdns.NewProvider(&memZoneDriver{}, clibdns.WithZoneResolver(func(context.Context, string) (string, error) { return "other.test", nil }))
		if err != nil {
			t.Fatal(err)
		}
		_, err = prov.PrepareTarget(t.Context(), fastcert.BuildDNSTarget("example.test", "tok.thumb", "", "", 60))
		if !errors.Is(err, fastcert.ErrValidation) {
			t.Fatalf("err=%v", err)
		}
	})
}

func TestExplicitZoneProviderReportsFixedZoneWithoutDiscovery(t *testing.T) {
	root, err := clibdns.NewProvider(&memZoneDriver{}, clibdns.WithZone("."))
	if err != nil || root.DefaultZone() != "." {
		t.Fatalf("invalid configured root must not become absent: %v", err)
	}
	driver := &listedZoneDriver{}
	p, err := clibdns.NewProvider(driver, clibdns.WithExplicitZone(), clibdns.WithZone("Example.TEST."), clibdns.WithZoneResolver(func(context.Context, string) (string, error) {
		t.Fatal("explicit host default unexpectedly used resolver")
		return "", nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	if got := p.DefaultZone(); got != "example.test" {
		t.Fatalf("default zone = %q", got)
	}
	target := fastcert.BuildDNSTarget("app.sub.example.test", "test.value", "", "", 60)
	got, err := p.PrepareTarget(t.Context(), target)
	if err != nil || got.Zone != p.DefaultZone() || driver.listCalls != 0 {
		t.Fatalf("fixed explicit zone: %q err=%v lists=%d", got.Zone, err, driver.listCalls)
	}
	target.Zone = "sub.example.test"
	got, err = p.PrepareTarget(t.Context(), target)
	if err != nil || got.Zone != target.Zone || driver.listCalls != 0 {
		t.Fatalf("challenge override: %q err=%v lists=%d", got.Zone, err, driver.listCalls)
	}
}

func TestCustomRegistryPreservesExplicitZoneCapability(t *testing.T) {
	const name = "custom-explicit-zone-test"
	err := clibdns.Register(fastcert.DNSProviderDescriptor{Name: name, RequiresZone: true}, func(map[string]string) (fastcert.DNSProvider, error) {
		return clibdns.NewProvider(&memZoneDriver{}, clibdns.WithExplicitZone())
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range clibdns.Descriptors() {
		if d.Name == name {
			if !d.RequiresZone || d.AutoZone {
				t.Fatalf("explicit-only descriptor advertised discovery: %+v", d)
			}
			return
		}
	}
	t.Fatal("custom descriptor missing")
}

func TestNewRejectsFactoryFailureAndTypedNil(t *testing.T) {
	cause := errors.New("mock provider secret")
	for _, tc := range []struct {
		name string
		err  error
		want error
	}{{"failing-provider-test", cause, cause}, {"nil-provider-test", nil, fastcert.ErrDNSUnavailable}} {
		if err := clibdns.Register(fastcert.DNSProviderDescriptor{Name: tc.name}, func(map[string]string) (fastcert.DNSProvider, error) {
			return (*clibdns.Provider)(nil), tc.err
		}); err != nil {
			t.Fatal(err)
		}
		provider, err := clibdns.New(tc.name, nil)
		if provider != nil || !errors.Is(err, tc.want) || strings.Contains(err.Error(), cause.Error()) {
			t.Fatalf("New(%q): provider=%T err=%v", tc.name, provider, err)
		}
	}
}
