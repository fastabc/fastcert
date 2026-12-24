//go:build all_dns || dns_cloudflare

package libdns

import (
	"github.com/fastabc/fastcert"
	"github.com/libdns/cloudflare"
)

func init() {
	mustRegister(fastcert.DNSProviderDescriptor{
		Name:        "cloudflare",
		DisplayName: "Cloudflare",
		Aliases:     []string{"cf"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "api_token", Aliases: []string{"auth_token", "token"}, Label: "API Token", Secret: true, Required: true, EnvFallback: "CLOUDFLARE_DNS_API_TOKEN"},
			{Key: "zone_token", Label: "Zone Token", Secret: true, EnvFallback: "CLOUDFLARE_ZONE_API_TOKEN"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return NewProvider(&cloudflare.Provider{
			APIToken:  credential(creds, "api_token", "auth_token", "token"),
			ZoneToken: credential(creds, "zone_token"),
		})
	})
}
