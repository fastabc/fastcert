//go:build all_dns || dns_dynv6

package libdns

import (
	"github.com/fastabc/fastcert"
	"github.com/libdns/dynv6"
)

func init() {
	mustRegister(fastcert.DNSProviderDescriptor{
		Name:        "dynv6",
		DisplayName: "dynv6",
		Fields: []fastcert.DNSCredentialField{
			{Key: "token", Aliases: []string{"api_token"}, Label: "API Token", Secret: true, Required: true, EnvFallback: "DYNV6_HTTP_TOKEN"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return NewProvider(&dynv6.Provider{
			Token: credential(creds, "token", "api_token"),
		})
	})
}
