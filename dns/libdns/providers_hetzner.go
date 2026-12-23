//go:build all_dns || dns_hetzner

package libdns

import (
	"github.com/fastabc/fastcert"
	"github.com/libdns/hetzner"
)

func init() {
	Register(fastcert.DNSProviderDescriptor{
		Name:        "hetzner",
		DisplayName: "Hetzner DNS",
		Fields: []fastcert.DNSCredentialField{
			{Key: "auth_api_token", Label: "Auth API Token", Secret: true, Required: true},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return NewProvider(hetzner.New(credential(creds, "auth_api_token", "api_token", "token")))
	})
}
