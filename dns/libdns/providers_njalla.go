//go:build all_dns || dns_njalla

package libdns

import (
	"github.com/fastabc/fastcert"
	"github.com/libdns/njalla"
)

func init() {
	Register(fastcert.DNSProviderDescriptor{
		Name:        "njalla",
		DisplayName: "Njalla",
		Fields: []fastcert.DNSCredentialField{
			{Key: "api_token", Label: "API Token", Secret: true, Required: true},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return NewProvider(&njalla.Provider{
			APIToken: credential(creds, "api_token", "token"),
		})
	})
}
