//go:build all_dns || dns_unifi

package libdns

import (
	"github.com/fastabc/fastcert"
	"github.com/libdns/unifi"
)

func init() {
	mustRegister(fastcert.DNSProviderDescriptor{
		Name:        "unifi",
		DisplayName: "UniFi Network",
		Fields: []fastcert.DNSCredentialField{
			{Key: "api_key", Aliases: []string{"apiKey", "token"}, Label: "API Key", Secret: true, Required: true, EnvFallback: "UNIFI_API_KEY"},
			{Key: "site_id", Aliases: []string{"siteId"}, Label: "Site ID", Required: true, EnvFallback: "UNIFI_SITE_ID"},
			{Key: "base_url", Aliases: []string{"baseUrl", "server_url"}, Label: "Base URL", Required: true, EnvFallback: "UNIFI_BASE_URL"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return NewProvider(&unifi.Provider{
			ApiKey:  credential(creds, "api_key", "apiKey", "token"),
			SiteId:  credential(creds, "site_id", "siteId"),
			BaseUrl: credential(creds, "base_url", "baseUrl", "server_url"),
		})
	})
}
