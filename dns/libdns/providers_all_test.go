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
		"acmedns", "alidns", "bunny", "cloudflare", "cloudns", "desec",
		"digitalocean", "duckdns", "dynv6", "easydns", "edgeone", "gandi",
		"godaddy", "he", "hetzner", "huaweicloud", "ionos", "namecheap",
		"namedotcom", "namesilo", "netcup", "njalla", "porkbun", "powerdns",
		"rfc2136", "spaceship", "tencentcloud", "unifi", "vercel", "volcengine",
		"westcn",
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
	for _, forbidden := range []string{"route53", "googleclouddns", "azure", "oraclecloud", "linode", "netlify"} {
		if slices.Contains(names, forbidden) {
			t.Fatalf("heavy provider %q must stay isolated from dns/libdns", forbidden)
		}
	}
}
