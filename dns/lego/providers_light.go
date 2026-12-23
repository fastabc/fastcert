//go:build lego_dnslight

package lego

import (
	"github.com/fastabc/fastcert"
	"github.com/go-acme/lego/v5/providers/dns"
)

// StandardDNSFactories exposes providers selected via lego_dns_* build tags.
func StandardDNSFactories() map[string]fastcert.DNSProviderFactory {
	codes := dns.GetProviderCodes()
	out := make(map[string]fastcert.DNSProviderFactory, len(codes))
	for _, code := range codes {
		name := code
		out[name] = func(map[string]string) (fastcert.DNSProvider, error) {
			p, err := dns.NewDNSChallengeProviderByName(name)
			if err != nil {
				return nil, err
			}
			return WrapChallengeProvider(name, p), nil
		}
	}
	return out
}
