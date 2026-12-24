//go:build all_dns

package all_test

import (
	"reflect"
	"testing"

	clibdns "github.com/fastabc/fastcert/dns/libdns"
	"github.com/fastabc/fastcert/dns/libdns/all"
)

func TestAllMatchesTaggedDescriptors(t *testing.T) {
	before := clibdns.Descriptors()
	if len(before) != 26 {
		t.Fatalf("expected 26 descriptors from -tags all_dns, got %d", len(before))
	}
	for _, d := range before {
		if err := checkProvider(d.Name); err != nil {
			t.Fatal(err)
		}
	}
	if err := all.Register(); err != nil {
		t.Fatal(err)
	}
	after := clibdns.Descriptors()
	for _, d := range after {
		if err := checkProvider(d.Name); err != nil {
			t.Fatal(err)
		}
	}
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("all.Register() descriptors diverged from -tags all_dns:\nbefore=%+v\nafter=%+v", before, after)
	}
}
