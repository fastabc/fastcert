//go:build all_dns || dns_spaceship

package libdns

import (
	"github.com/fastabc/fastcert"
	spaceship "github.com/libdns/spaceship"
)

func init() {
	mustRegister(fastcert.DNSProviderDescriptor{
		Name:        "spaceship",
		DisplayName: "Spaceship",
		Fields: []fastcert.DNSCredentialField{
			{Key: "api_key", Aliases: []string{"apiKey"}, Label: "API Key", Required: true, EnvFallback: "SPACESHIP_API_KEY"},
			{Key: "api_secret", Aliases: []string{"apiSecret", "secret_key"}, Label: "API Secret", Secret: true, Required: true, EnvFallback: "SPACESHIP_API_SECRET"},
			{Key: "base_url", Label: "Base URL", EnvFallback: "SPACESHIP_BASE_URL"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return NewProvider(&spaceship.Provider{
			APIKey:    credential(creds, "api_key", "apiKey"),
			APISecret: credential(creds, "api_secret", "apiSecret", "secret_key"),
			BaseURL:   credential(creds, "base_url"),
		})
	})
}
