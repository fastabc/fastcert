//go:build all_dns || dns_spaceship

package libdns

import (
	"github.com/fastabc/fastcert"
	spaceship "github.com/libdns/spaceship"
)

func init() {
	Register(fastcert.DNSProviderDescriptor{
		Name:        "spaceship",
		DisplayName: "Spaceship",
		Fields: []fastcert.DNSCredentialField{
			{Key: "api_key", Label: "API Key", Required: true},
			{Key: "api_secret", Label: "API Secret", Secret: true, Required: true},
			{Key: "base_url", Label: "Base URL"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return NewProvider(&spaceship.Provider{
			APIKey:    credential(creds, "api_key", "apiKey"),
			APISecret: credential(creds, "api_secret", "apiSecret", "secret_key"),
			BaseURL:   credential(creds, "base_url"),
		})
	})
}
