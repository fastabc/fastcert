//go:build all_dns

package libdns_test

import (
	"slices"
	"testing"

	"github.com/fastabc/fastcert"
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

func TestTencentCloudDefaultMinTTL(t *testing.T) {
	prov, err := clibdns.New("tencentcloud", map[string]string{
		"secret_id":  "test-id",
		"secret_key": "test-key",
	})
	if err != nil {
		t.Fatalf("New(tencentcloud): %v", err)
	}
	cp, ok := prov.(fastcert.DNSCleanupProvider)
	if !ok {
		t.Fatalf("tencentcloud provider %T does not implement DNSCleanupProvider", prov)
	}
	got, err := cp.PrepareTarget(fastcert.BuildDNSTarget("fg-dev.apply.run", "tok.thumb", "apply.run", "", 60))
	if err != nil {
		t.Fatalf("PrepareTarget: %v", err)
	}
	if got.TTL != 600 {
		t.Fatalf("tencentcloud PrepareTarget TTL = %d, want 600", got.TTL)
	}
}
