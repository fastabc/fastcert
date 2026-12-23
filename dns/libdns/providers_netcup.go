//go:build all_dns || dns_netcup

package libdns

import (
	"github.com/fastabc/fastcert"
	"github.com/libdns/netcup"
)

func init() {
	Register(fastcert.DNSProviderDescriptor{
		Name:        "netcup",
		DisplayName: "netcup",
		Fields: []fastcert.DNSCredentialField{
			{Key: "customer_number", Label: "Customer Number", Required: true, EnvFallback: "NETCUP_CUSTOMER_NUMBER"},
			{Key: "api_key", Label: "API Key", Required: true, EnvFallback: "NETCUP_API_KEY"},
			{Key: "api_password", Label: "API Password", Secret: true, Required: true, EnvFallback: "NETCUP_API_PASSWORD"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return NewProvider(&netcup.Provider{
			CustomerNumber: credential(creds, "customer_number", "customer_id"),
			APIKey:         credential(creds, "api_key"),
			APIPassword:    credential(creds, "api_password", "password"),
		})
	})
}
