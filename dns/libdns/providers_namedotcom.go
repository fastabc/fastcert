//go:build all_dns || dns_namedotcom

package libdns

import (
	"github.com/fastabc/fastcert"
	"github.com/libdns/namedotcom"
)

func init() {
	Register(fastcert.DNSProviderDescriptor{
		Name:        "namedotcom",
		DisplayName: "Name.com",
		Aliases:     []string{"namecom", "name_com"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "api_token", Label: "API Token", Secret: true, Required: true},
			{Key: "user", Label: "API User", Required: true},
			{Key: "server", Label: "API Server"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return NewProvider(&namedotcom.Provider{
			Token:  credential(creds, "api_token", "token"),
			User:   credential(creds, "user", "username"),
			Server: credential(creds, "server"),
		})
	})
}
