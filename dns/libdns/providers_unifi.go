//go:build all_dns || dns_unifi

package libdns

import (
	"github.com/fastabc/fastcert"
	"github.com/libdns/unifi"
)

func init() {
	Register(fastcert.DNSProviderDescriptor{
		Name:        "unifi",
		DisplayName: "UniFi Network",
		Fields: []fastcert.DNSCredentialField{
			{Key: "api_key", Label: "API Key", Secret: true, Required: true, EnvFallback: "UNIFI_API_KEY"},
			{Key: "site_id", Label: "Site ID", Required: true, EnvFallback: "UNIFI_SITE_ID"},
			{Key: "base_url", Label: "Base URL", Required: true, EnvFallback: "UNIFI_BASE_URL"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return NewProvider(&unifi.Provider{
			ApiKey:  credential(creds, "api_key", "apiKey", "token"),
			SiteId:  credential(creds, "site_id", "siteId"),
			BaseUrl: credential(creds, "base_url", "baseUrl", "server_url"),
		})
	})
}
