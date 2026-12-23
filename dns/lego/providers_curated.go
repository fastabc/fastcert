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
// when compiled with -tags lego_dns_curated.
func StandardDNSFactories() map[string]fastcert.DNSProviderFactory {
	return map[string]fastcert.DNSProviderFactory{
		"alidns":       wrapFactory("alidns", alidns.NewDNSProvider),
		"baiducloud":   wrapFactory("baiducloud", baiducloud.NewDNSProvider),
		"cloudflare":   wrapFactory("cloudflare", cloudflare.NewDNSProvider),
		"godaddyv3":    wrapFactory("godaddyv3", godaddyv3.NewDNSProvider),
		"ibmcloud":     wrapFactory("ibmcloud", ibmcloud.NewDNSProvider),
		"namecheap":    wrapFactory("namecheap", namecheap.NewDNSProvider),
		"tencentcloud": wrapFactory("tencentcloud", tencentcloud.NewDNSProvider),
		"vultr":        wrapFactory("vultr", vultr.NewDNSProvider),
	}
}
