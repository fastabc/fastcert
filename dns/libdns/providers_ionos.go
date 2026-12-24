//go:build all_dns || dns_ionos

package libdns

import (
	"github.com/fastabc/fastcert"
	"github.com/libdns/ionos"
)

func init() {
	mustRegister(fastcert.DNSProviderDescriptor{
		Name:        "ionos",
		DisplayName: "IONOS",
		Fields: []fastcert.DNSCredentialField{
			{Key: "auth_api_token", Aliases: []string{"api_token", "token"}, Label: "Auth API Token", Secret: true, Required: true, EnvFallback: "IONOS_API_KEY"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return NewProvider(&ionos.Provider{
			AuthAPIToken: credential(creds, "auth_api_token", "api_token", "token"),
		})
	})
}
