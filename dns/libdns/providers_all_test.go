//go:build all_dns

package libdns_test

import (
	"slices"
	"testing"

	clibdns "github.com/fastabc/fastcert/dns/libdns"
)

func TestLightweightProvidersRegistered(t *testing.T) {
	names := clibdns.ProviderNames()
	wantAll := []string{
		"acmedns", "alidns", "cloudflare", "cloudns", "duckdns", "dynv6",
		"easydns", "edgeone", "gandi", "godaddy", "he", "hetzner",
		"huaweicloud", "ionos", "namecheap", "namesilo", "netcup", "porkbun",
		"powerdns", "rfc2136", "spaceship", "tencentcloud", "unifi", "vercel",
		"volcengine", "westcn",
	}
	if len(names) != len(wantAll) {
		t.Fatalf("expected %d lightweight providers, got %d: %v", len(wantAll), len(names), names)
	}
	for _, want := range wantAll {
		if !slices.Contains(names, want) {
			t.Fatalf("missing provider %q with -tags all_dns in %v", want, names)
		}
		prov, err := clibdns.New(want, map[string]string{})
		if err != nil || prov == nil {
			t.Fatalf("New(%q) failed: prov=%v err=%v", want, prov, err)
		}
	}
	for _, forbidden := range []string{
		"digitalocean", "namedotcom", "bunny", "njalla", "desec",
		"route53", "googleclouddns", "azure", "oraclecloud", "linode", "netlify",
	} {
		if slices.Contains(names, forbidden) {
			t.Fatalf("provider %q must not be bundled in default dns/libdns", forbidden)
		}
	}
}
