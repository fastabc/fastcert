//go:build lego_dnslight

package lego_test

import (
	"errors"
	"testing"

	"github.com/fastabc/fastcert"

	dnslego "github.com/fastabc/fastcert/dns/lego"
	"github.com/go-acme/lego/v5/providers/dns"
)

func TestLightFactoriesRegistered(t *testing.T) {
	factories := dnslego.StandardDNSFactories()
	codes := dns.GetProviderCodes()
	if len(factories) != len(codes) {
		t.Fatalf("expected %d selected factories, got %d", len(codes), len(factories))
	}
	for _, code := range codes {
		if factories[code] == nil {
			t.Fatalf("missing selected factory %q", code)
		}
		if p, err := factories[code](map[string]string{"explicit": "fixture"}); p != nil || !errors.Is(err, fastcert.ErrValidation) {
			t.Fatalf("environment factory %q must reject explicit credentials, err=%v", code, err)
		}
	}
}
