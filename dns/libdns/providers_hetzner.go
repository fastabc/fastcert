//go:build all_dns || dns_hetzner

package libdns

import (
	"github.com/fastabc/fastcert"
	"github.com/libdns/hetzner"
)

func init() {
	mustRegister(fastcert.DNSProviderDescriptor{
		Name:        "hetzner",
		DisplayName: "Hetzner DNS",
		Fields: []fastcert.DNSCredentialField{
			{Key: "auth_api_token", Aliases: []string{"api_token", "token"}, Label: "Auth API Token", Secret: true, Required: true, EnvFallback: "HETZNER_API_KEY"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return NewProvider(hetzner.New(credential(creds, "auth_api_token", "api_token", "token")))
	})
}
