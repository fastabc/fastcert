//go:build all_dns || dns_duckdns

package libdns

import (
	"github.com/fastabc/fastcert"
	"github.com/libdns/duckdns"
)

func init() {
	mustRegister(fastcert.DNSProviderDescriptor{
		Name:        "duckdns",
		DisplayName: "DuckDNS",
		Aliases:     []string{"duck_dns"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "api_token", Aliases: []string{"token"}, Label: "API Token", Secret: true, Required: true, EnvFallback: "DUCKDNS_TOKEN"},
			{Key: "override_domain", Label: "Override Domain", EnvFallback: "DUCKDNS_OVERRIDE_DOMAIN"},
			{Key: "resolver", Label: "Resolver", EnvFallback: "DUCKDNS_RESOLVER"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return NewProvider(&duckdns.Provider{
			APIToken:       Credential(creds, "api_token", "token"),
			OverrideDomain: Credential(creds, "override_domain"),
			Resolver:       Credential(creds, "resolver"),
		}, WithExplicitZone())
	})
}
