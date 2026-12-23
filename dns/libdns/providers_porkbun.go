//go:build all_dns || dns_porkbun

package libdns

import (
	"github.com/fastabc/fastcert"
	"github.com/libdns/porkbun"
)

func init() {
	Register(fastcert.DNSProviderDescriptor{
		Name:        "porkbun",
		DisplayName: "Porkbun",
		Fields: []fastcert.DNSCredentialField{
			{Key: "api_key", Label: "API Key", Required: true},
			{Key: "api_secret_key", Label: "API Secret Key", Secret: true, Required: true},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return NewProvider(&porkbun.Provider{
			APIKey:       credential(creds, "api_key", "apiKey"),
			APISecretKey: credential(creds, "api_secret_key", "apiSecretKey", "secret_key"),
		})
	})
}
