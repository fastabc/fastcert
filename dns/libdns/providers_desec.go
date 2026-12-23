//go:build all_dns || dns_desec

package libdns

import (
	"github.com/fastabc/fastcert"
	"github.com/libdns/desec"
)

func init() {
	Register(fastcert.DNSProviderDescriptor{
		Name:        "desec",
		DisplayName: "deSEC",
		Fields: []fastcert.DNSCredentialField{
			{Key: "token", Label: "API Token", Secret: true, Required: true},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return NewProvider(&desec.Provider{
			Token: credential(creds, "token", "api_token"),
		})
	})
}
