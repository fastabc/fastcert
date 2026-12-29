//go:build all_dns || dns_acmedns

package libdns

import (
	"github.com/fastabc/fastcert"
	"github.com/libdns/acmedns"
)

func init() {
	mustRegister(fastcert.DNSProviderDescriptor{
		Name:        "acmedns",
		DisplayName: "acme-dns",
		Aliases:     []string{"acme_dns"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "username", Aliases: []string{"user"}, Label: "Username", Required: true, EnvFallback: "ACME_DNS_USERNAME"},
			{Key: "password", Label: "Password", Secret: true, Required: true, EnvFallback: "ACME_DNS_PASSWORD"},
			{Key: "subdomain", Label: "Subdomain", Required: true, EnvFallback: "ACME_DNS_SUBDOMAIN"},
			{Key: "server_url", Aliases: []string{"endpoint"}, Label: "Server URL", Required: true, EnvFallback: "ACME_DNS_API_BASE"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return NewProvider(&acmedns.Provider{
			Username:  credential(creds, "username", "user"),
			Password:  credential(creds, "password"),
			Subdomain: credential(creds, "subdomain"),
			ServerURL: credential(creds, "server_url", "endpoint"),
		}, WithExplicitZone())
	})
}
