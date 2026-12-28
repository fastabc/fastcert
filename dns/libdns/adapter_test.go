package libdns_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/fastabc/fastcert"
	clibdns "github.com/fastabc/fastcert/dns/libdns"
	"github.com/libdns/libdns"
)

type memZoneDriver struct {
	mu      sync.Mutex
	records []libdns.TXT
}

func (d *memZoneDriver) AppendRecords(_ context.Context, _ string, recs []libdns.Record) ([]libdns.Record, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, r := range recs {
		if txt, ok := r.(libdns.TXT); ok {
			d.records = append(d.records, txt)
		}
	}
	return recs, nil
}

func (d *memZoneDriver) DeleteRecords(_ context.Context, _ string, recs []libdns.Record) ([]libdns.Record, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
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
	prepared, err := prov.PrepareTarget(short)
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
	prov, err := clibdns.NewProvider(drv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := prov.PrepareTarget(fastcert.BuildDNSTarget("app.example.test", "tok.thumb", "", "", 60)); !errors.Is(err, fastcert.ErrValidation) || fastcert.FailureDetail(err) != "libdns: explicit DNS zone is required" {
		t.Fatalf("missing zone err = %v, detail = %q", err, fastcert.FailureDetail(err))
	}
	if _, err := prov.PrepareTarget(fastcert.BuildDNSTarget("app.other.test", "tok.thumb", "example.test", "", 60)); !errors.Is(err, fastcert.ErrValidation) || fastcert.FailureDetail(err) != "libdns: challenge owner is outside configured DNS zone" {
		t.Fatalf("outside zone err = %v, detail = %q", err, fastcert.FailureDetail(err))
	}

	m, err := fastcert.New()
	if err != nil {
		t.Fatal(err)
	}
	if err := m.RegisterDNSProviderFactory("mem-libdns", func(map[string]string) (fastcert.DNSProvider, error) {
		return clibdns.NewProvider(drv)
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
		return it.Check == "dns_zone" && it.Status == fastcert.PreflightStatusError && it.Detail == "libdns: explicit DNS zone is required"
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
