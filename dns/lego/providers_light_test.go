//go:build lego_dnslight

package lego_test

import (
	"testing"

	dnslego "github.com/fastabc/fastcert/dns/lego"
)

func TestLightFactoriesRegistered(t *testing.T) {
	if len(dnslego.StandardDNSFactories()) == 0 {
		t.Fatal("expected at least one provider registered under lego_dnslight")
	}
}
