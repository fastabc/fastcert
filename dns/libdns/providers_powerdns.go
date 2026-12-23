//go:build all_dns || dns_powerdns

package libdns

import (
	"github.com/fastabc/fastcert"
	"github.com/libdns/powerdns"
)

func init() {
	Register(fastcert.DNSProviderDescriptor{
		Name:        "powerdns",
		DisplayName: "PowerDNS",
		Aliases:     []string{"pdns"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "server_url", Label: "Server URL", Required: true},
			{Key: "server_id", Label: "Server ID"},
			{Key: "api_token", Label: "API Token", Secret: true, Required: true},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return NewProvider(&powerdns.Provider{
			ServerURL: credential(creds, "server_url", "api_url"),
			ServerID:  credential(creds, "server_id"),
			APIToken:  credential(creds, "api_token", "api_key", "token"),
		})
	})
}
