//go:build lego_dns_curated && !lego_dnslight

package lego

import (
	"github.com/fastabc/fastcert"
	"github.com/go-acme/lego/v5/providers/dns/alidns"
	"github.com/go-acme/lego/v5/providers/dns/baiducloud"
	"github.com/go-acme/lego/v5/providers/dns/cloudflare"
	"github.com/go-acme/lego/v5/providers/dns/godaddyv3"
	"github.com/go-acme/lego/v5/providers/dns/ibmcloud"
	"github.com/go-acme/lego/v5/providers/dns/namecheap"
	"github.com/go-acme/lego/v5/providers/dns/tencentcloud"
	"github.com/go-acme/lego/v5/providers/dns/vultr"
)

// StandardDNSFactories returns the 8 curated lego DNS-01 provider factories
// when compiled with -tags lego_dns_curated. The factories read process
// environment; explicit credentials require WrapChallengeProvider.
func StandardDNSFactories() map[string]fastcert.DNSProviderFactory {
	return map[string]fastcert.DNSProviderFactory{
		"alidns":       wrapFactory(alidns.NewDNSProvider),
		"baiducloud":   wrapFactory(baiducloud.NewDNSProvider),
		"cloudflare":   wrapFactory(cloudflare.NewDNSProvider),
		"godaddyv3":    wrapFactory(godaddyv3.NewDNSProvider),
		"ibmcloud":     wrapFactory(ibmcloud.NewDNSProvider),
		"namecheap":    wrapFactory(namecheap.NewDNSProvider),
		"tencentcloud": wrapFactory(tencentcloud.NewDNSProvider),
		"vultr":        wrapFactory(vultr.NewDNSProvider),
	}
}
