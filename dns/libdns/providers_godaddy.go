//go:build all_dns || dns_godaddy

package libdns

import (
	"github.com/fastabc/fastcert"
	"github.com/libdns/godaddy"
)

func init() {
	mustRegister(fastcert.DNSProviderDescriptor{
		Name:        "godaddy",
		DisplayName: "GoDaddy",
		Aliases:     []string{"go_daddy"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "api_token", Aliases: []string{"token"}, Label: "API Token", Secret: true, Required: true, EnvFallback: "GODADDY_API_TOKEN"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return NewProvider(&godaddy.Provider{
			APIToken: credential(creds, "api_token", "token"),
		})
	})
}
