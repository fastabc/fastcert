//go:build all_dns || dns_bunny

package libdns

import (
	"github.com/fastabc/fastcert"
	"github.com/libdns/bunny"
)

func init() {
	Register(fastcert.DNSProviderDescriptor{
		Name:        "bunny",
		DisplayName: "Bunny.net",
		Aliases:     []string{"bunnynet", "bunny_net"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "access_key", Label: "Access Key", Secret: true, Required: true},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return NewProvider(&bunny.Provider{
			AccessKey: credential(creds, "access_key", "api_key", "api_token", "token"),
		})
	})
}
