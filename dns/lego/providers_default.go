//go:build !lego_dns_curated && !lego_dnslight

package lego

import "github.com/fastabc/fastcert"

// StandardDNSFactories returns an empty map in default builds so importing
// dns/lego for WrapChallengeProvider pulls no vendor SDKs. Enable the 8 curated
// drivers with -tags lego_dns_curated, or use -tags "lego_dnslight lego_dns_<name>".
func StandardDNSFactories() map[string]fastcert.DNSProviderFactory {
	return map[string]fastcert.DNSProviderFactory{}
}
