package azure_test

import (
	"testing"

	"github.com/fastabc/fastcert/dns/libdns/azure"
)

func TestAzureConstruct(t *testing.T) {
	if err := azure.Register(); err != nil {
		t.Fatal(err)
	}
	if azure.Descriptor().Name != "azure" {
		t.Fatal("unexpected descriptor name")
	}
	if _, err := azure.New(map[string]string{"subscription_id": "sub", "resource_group_name": "rg"}); err != nil {
		t.Fatalf("New: %v", err)
	}
}
