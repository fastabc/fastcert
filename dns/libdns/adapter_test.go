package libdns_test

import (
	"context"
	"slices"
	"sync"
	"testing"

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
