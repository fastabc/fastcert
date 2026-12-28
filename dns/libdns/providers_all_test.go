//go:build all_dns

package libdns_test

import (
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
	got, err := cp.PrepareTarget(fastcert.BuildDNSTarget("fg-dev.apply.run", "tok.thumb", "apply.run", "", 60))
	if err != nil {
		t.Fatalf("PrepareTarget: %v", err)
	}
	if got.TTL != 600 {
		t.Fatalf("tencentcloud PrepareTarget TTL = %d, want 600", got.TTL)
	}
}
