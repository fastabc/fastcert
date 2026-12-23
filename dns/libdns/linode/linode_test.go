package linode_test

import (
	"testing"

	"github.com/fastabc/fastcert/dns/libdns/linode"
)

func TestLinodeConstruct(t *testing.T) {
	linode.Register()
	if linode.Descriptor().Name != "linode" {
		t.Fatal("unexpected descriptor name")
	}
	if _, err := linode.New(map[string]string{"api_token": "demo-token"}); err != nil {
		t.Fatalf("New: %v", err)
	}
}
