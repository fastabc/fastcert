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
	all.Register()
	after := clibdns.Descriptors()
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("all.Register() descriptors diverged from -tags all_dns:\nbefore=%+v\nafter=%+v", before, after)
	}
}
