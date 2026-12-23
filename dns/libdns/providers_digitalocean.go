//go:build all_dns || dns_digitalocean

package libdns

import (
	"github.com/fastabc/fastcert"
	"github.com/libdns/digitalocean"
)

func init() {
	Register(fastcert.DNSProviderDescriptor{
		Name:        "digitalocean",
		DisplayName: "DigitalOcean",
		Aliases:     []string{"digital_ocean", "do"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "api_token", Label: "API Token", Secret: true, Required: true},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return NewProvider(&digitalocean.Provider{
			APIToken: credential(creds, "auth_token", "api_token", "token"),
		})
	})
}
