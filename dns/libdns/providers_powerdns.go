//go:build all_dns || dns_powerdns

package libdns

import (
	"github.com/fastabc/fastcert"
	"github.com/libdns/powerdns"
)

func init() {
	mustRegister(fastcert.DNSProviderDescriptor{
		Name:        "powerdns",
		DisplayName: "PowerDNS",
		Aliases:     []string{"pdns"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "server_url", Aliases: []string{"api_url"}, Label: "Server URL", Required: true, EnvFallback: "PDNS_API_URL"},
			{Key: "server_id", Label: "Server ID", EnvFallback: "PDNS_SERVER_ID"},
			{Key: "api_token", Aliases: []string{"api_key", "token"}, Label: "API Token", Secret: true, Required: true, EnvFallback: "PDNS_API_KEY"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return NewProvider(&powerdns.Provider{
			ServerURL: credential(creds, "server_url", "api_url"),
			ServerID:  credential(creds, "server_id"),
			APIToken:  credential(creds, "api_token", "api_key", "token"),
		})
	})
}
