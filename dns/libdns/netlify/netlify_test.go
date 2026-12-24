package netlify_test

import (
	"testing"

	"github.com/fastabc/fastcert/dns/libdns/netlify"
)

func TestNetlifyConstruct(t *testing.T) {
	if err := netlify.Register(); err != nil {
		t.Fatal(err)
	}
	if netlify.Descriptor().Name != "netlify" {
		t.Fatal("unexpected descriptor name")
	}
	if _, err := netlify.New(map[string]string{"personal_access_token": "demo-token"}); err != nil {
		t.Fatalf("New: %v", err)
	}
}
