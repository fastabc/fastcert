//go:build all_dns

package libdns_test

import (
	"errors"
	"testing"

	"github.com/fastabc/fastcert"
	clibdns "github.com/fastabc/fastcert/dns/libdns"
)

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
	got, err := cp.PrepareTarget(t.Context(), fastcert.BuildDNSTarget("fg-dev.apply.run", "tok.thumb", "apply.run", "", 60))
	if err != nil {
		t.Fatalf("PrepareTarget: %v", err)
	}
	if got.TTL != 600 {
		t.Fatalf("tencentcloud PrepareTarget TTL = %d, want 600", got.TTL)
	}
}

func TestTaggedExplicitZoneProviders(t *testing.T) {
	for name, fields := range map[string]map[string]string{
		"duckdns": {"api_token": "synthetic"},
		"acmedns": {"username": "synthetic", "password": "synthetic", "subdomain": "synthetic", "server_url": "https://example.invalid"},
	} {
		p, err := clibdns.New(name, fields)
		if err != nil {
			t.Fatal(err)
		}
		target := fastcert.BuildDNSTarget("example.test", "tok.thumb", "", "", 60)
		if _, err := p.(fastcert.DNSCleanupProvider).PrepareTarget(t.Context(), target); !errors.Is(err, fastcert.ErrValidation) || fastcert.FailureDetail(err) != "libdns: explicit DNS zone is required for this provider" {
			t.Fatalf("%s: tagged provider unexpectedly attempted discovery: %v", name, err)
		}
	}
}
