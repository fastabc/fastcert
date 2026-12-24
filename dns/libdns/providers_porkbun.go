//go:build all_dns || dns_porkbun

package libdns

import (
	"github.com/fastabc/fastcert"
	"github.com/libdns/porkbun"
)

func init() {
	mustRegister(fastcert.DNSProviderDescriptor{
		Name:        "porkbun",
		DisplayName: "Porkbun",
		Fields: []fastcert.DNSCredentialField{
			{Key: "api_key", Aliases: []string{"apiKey"}, Label: "API Key", Required: true, EnvFallback: "PORKBUN_API_KEY"},
			{Key: "api_secret_key", Aliases: []string{"apiSecretKey", "secret_key"}, Label: "API Secret Key", Secret: true, Required: true, EnvFallback: "PORKBUN_SECRET_API_KEY"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return NewProvider(&porkbun.Provider{
			APIKey:       credential(creds, "api_key", "apiKey"),
			APISecretKey: credential(creds, "api_secret_key", "apiSecretKey", "secret_key"),
		})
	})
}
