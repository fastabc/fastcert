package all_test

import (
	"slices"
	"testing"

	clibdns "github.com/fastabc/fastcert/dns/libdns"
	"github.com/fastabc/fastcert/dns/libdns/all"
)

func TestRegisterAllLightweightProviders(t *testing.T) {
	all.Register()

	names := clibdns.ProviderNames()
	wantAll := []string{
		"acmedns", "alidns", "cloudflare", "cloudns", "duckdns", "dynv6",
		"easydns", "edgeone", "gandi", "godaddy", "he", "hetzner",
		"huaweicloud", "ionos", "namecheap", "namesilo", "netcup", "porkbun",
		"powerdns", "rfc2136", "spaceship", "tencentcloud", "unifi", "vercel",
		"volcengine", "westcn",
	}
	for _, want := range wantAll {
		if !slices.Contains(names, want) {
			t.Fatalf("missing provider %q after all.Register(); got %v", want, names)
		}
		prov, err := clibdns.New(want, map[string]string{})
		if err != nil || prov == nil {
			t.Fatalf("clibdns.New(%q) failed: prov=%v err=%v", want, prov, err)
		}
	}
	for _, desc := range clibdns.Descriptors() {
		for _, f := range desc.Fields {
			if f.EnvFallback == "" {
				t.Errorf("provider %q field %q is missing EnvFallback", desc.Name, f.Key)
			}
		}
	}
}
