//go:build all_dns || dns_namesilo

package libdns

import (
	"github.com/fastabc/fastcert"
	"github.com/libdns/namesilo"
)

func init() {
	Register(fastcert.DNSProviderDescriptor{
		Name:        "namesilo",
		DisplayName: "NameSilo",
		Fields: []fastcert.DNSCredentialField{
			{Key: "api_token", Label: "API Token", Secret: true, Required: true, EnvFallback: "NAMESILO_API_KEY"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return NewProvider(&namesilo.Provider{
			APIToken: credential(creds, "api_token", "api_key", "token"),
		})
	})
}
