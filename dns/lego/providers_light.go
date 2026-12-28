//go:build lego_dnslight

package lego

import (
	"github.com/fastabc/fastcert"
	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/providers/dns"
)

// StandardDNSFactories exposes environment-configured providers selected via
// lego_dns_* build tags. Explicit credentials require WrapChallengeProvider.
func StandardDNSFactories() map[string]fastcert.DNSProviderFactory {
	codes := dns.GetProviderCodes()
	out := make(map[string]fastcert.DNSProviderFactory, len(codes))
	for _, code := range codes {
		name := code
		out[name] = wrapFactory(func() (challenge.Provider, error) {
			return dns.NewDNSChallengeProviderByName(name)
		})
	}
	return out
}
