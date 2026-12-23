//go:build all_dns || dns_duckdns

package libdns

import (
	"github.com/fastabc/fastcert"
	"github.com/libdns/duckdns"
)

func init() {
	Register(fastcert.DNSProviderDescriptor{
		Name:        "duckdns",
		DisplayName: "DuckDNS",
		Aliases:     []string{"duck_dns"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "api_token", Label: "API Token", Secret: true, Required: true},
			{Key: "override_domain", Label: "Override Domain"},
			{Key: "resolver", Label: "Resolver"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return NewProvider(&duckdns.Provider{
			APIToken:       credential(creds, "api_token", "token"),
			OverrideDomain: credential(creds, "override_domain"),
			Resolver:       credential(creds, "resolver"),
		})
	})
}
