//go:build all_dns || dns_westcn

package libdns

import (
	"github.com/fastabc/fastcert"
	"github.com/libdns/westcn"
)

func init() {
	Register(fastcert.DNSProviderDescriptor{
		Name:        "westcn",
		DisplayName: "West.cn",
		Aliases:     []string{"west_cn", "west"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "username", Label: "Username", Required: true, EnvFallback: "WESTCN_USERNAME"},
			{Key: "api_password", Label: "API Password", Secret: true, Required: true, EnvFallback: "WESTCN_API_PASSWORD"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return NewProvider(&westcn.Provider{
			Username:    credential(creds, "username", "user"),
			APIPassword: credential(creds, "api_password", "password"),
		})
	})
}
