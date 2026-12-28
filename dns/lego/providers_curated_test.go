//go:build lego_dns_curated && !lego_dnslight

package lego_test

import (
	"errors"
	"testing"

	"github.com/fastabc/fastcert"

	dnslego "github.com/fastabc/fastcert/dns/lego"
)

func TestCuratedFactoriesRegistered(t *testing.T) {
	factories := dnslego.StandardDNSFactories()
	want := []string{
		"alidns", "baiducloud", "cloudflare", "godaddyv3",
		"ibmcloud", "namecheap", "tencentcloud", "vultr",
	}
	if len(factories) != len(want) {
		t.Fatalf("expected %d curated factories, got %d", len(want), len(factories))
	}
	for _, name := range want {
		if factories[name] == nil {
			t.Fatalf("missing curated factory %q", name)
		}
		if p, err := factories[name](map[string]string{"explicit": "fixture"}); p != nil || !errors.Is(err, fastcert.ErrValidation) {
			t.Fatalf("environment factory %q must reject explicit credentials, err=%v", name, err)
		}
	}
}
