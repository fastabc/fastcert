package googleclouddns_test

import (
	"testing"

	"github.com/fastabc/fastcert/dns/libdns/googleclouddns"
)

func TestGoogleCloudDNSConstruct(t *testing.T) {
	if err := googleclouddns.Register(); err != nil {
		t.Fatal(err)
	}
	if googleclouddns.Descriptor().Name != "googleclouddns" {
		t.Fatal("unexpected descriptor name")
	}
	if _, err := googleclouddns.New(map[string]string{"gcp_project": "demo-proj"}); err != nil {
		t.Fatalf("New: %v", err)
	}
}
