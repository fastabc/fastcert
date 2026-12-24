//go:build fastcert_acme && !(dns_cloudflare || dns_tencentcloud || all_dns)

package https

import (
	"errors"
	"github.com/fastabc/fastcert"
)

func supportedServingDNS(string) bool       { return false }
func dnsPropagator() fastcert.DNSPropagator { return nil }
func (a ACMEConfig) dnsDriver() (fastcert.DNSProvider, error) {
	return nil, errors.New("https: DNS-01 provider not compiled")
}
