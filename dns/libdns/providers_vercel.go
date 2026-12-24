//go:build all_dns || dns_vercel

package libdns

import (
	"github.com/fastabc/fastcert"
	"github.com/libdns/vercel"
)

func init() {
	mustRegister(fastcert.DNSProviderDescriptor{
		Name:        "vercel",
		DisplayName: "Vercel",
		Fields: []fastcert.DNSCredentialField{
			{Key: "auth_api_token", Aliases: []string{"api_token", "token"}, Label: "API Token", Secret: true, Required: true, EnvFallback: "VERCEL_API_TOKEN"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return NewProvider(&vercel.Provider{
			AuthAPIToken: credential(creds, "auth_api_token", "api_token", "token"),
		})
	})
}
