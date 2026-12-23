//go:build all_dns || dns_easydns

package libdns

import (
	"github.com/fastabc/fastcert"
	"github.com/libdns/easydns"
)

func init() {
	Register(fastcert.DNSProviderDescriptor{
		Name:        "easydns",
		DisplayName: "easyDNS",
		Fields: []fastcert.DNSCredentialField{
			{Key: "api_token", Label: "API Token", Secret: true, Required: true},
			{Key: "api_key", Label: "API Key", Secret: true, Required: true},
			{Key: "api_url", Label: "API URL"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return NewProvider(&easydns.Provider{
			APIToken: credential(creds, "api_token", "token"),
			APIKey:   credential(creds, "api_key"),
			APIUrl:   credential(creds, "api_url"),
		})
	})
}
