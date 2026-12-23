//go:build all_dns

package libdns_test

import (
	"slices"
	"testing"

	clibdns "github.com/fastabc/fastcert/dns/libdns"
)

func TestLightweightProvidersRegistered(t *testing.T) {
	names := clibdns.ProviderNames()
	for _, want := range []string{
		"alidns", "cloudflare", "digitalocean", "duckdns", "godaddy", "hetzner", "tencentcloud",
	} {
		if !slices.Contains(names, want) {
			t.Fatalf("missing provider %q with -tags all_dns in %v", want, names)
		}
	}
	for _, forbidden := range []string{"route53", "googleclouddns"} {
		if slices.Contains(names, forbidden) {
			t.Fatalf("heavy provider %q must stay isolated from dns/libdns", forbidden)
		}
	}
}
