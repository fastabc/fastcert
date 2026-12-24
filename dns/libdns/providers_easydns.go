//go:build all_dns || dns_easydns

package libdns

import (
	"github.com/fastabc/fastcert"
	"github.com/libdns/easydns"
)

func init() {
	mustRegister(fastcert.DNSProviderDescriptor{
		Name:        "easydns",
		DisplayName: "easyDNS",
		Fields: []fastcert.DNSCredentialField{
			{Key: "api_token", Aliases: []string{"token"}, Label: "API Token", Secret: true, Required: true, EnvFallback: "EASYDNS_TOKEN"},
			{Key: "api_key", Label: "API Key", Secret: true, Required: true, EnvFallback: "EASYDNS_KEY"},
			{Key: "api_url", Label: "API URL", EnvFallback: "EASYDNS_ENDPOINT"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return NewProvider(&easydns.Provider{
			APIToken: credential(creds, "api_token", "token"),
			APIKey:   credential(creds, "api_key"),
			APIUrl:   credential(creds, "api_url"),
		})
	})
}
