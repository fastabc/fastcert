//go:build all_dns || dns_he

package libdns

import (
	"github.com/fastabc/fastcert"
	"github.com/libdns/he"
)

func init() {
	Register(fastcert.DNSProviderDescriptor{
		Name:        "he",
		DisplayName: "Hurricane Electric",
		Aliases:     []string{"hurricane", "hurricane_electric"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "api_key", Label: "DDNS API Key", Secret: true, Required: true, EnvFallback: "HURRICANE_API_KEY"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return NewProvider(&he.Provider{
			APIKey: credential(creds, "api_key", "token"),
		})
	})
}
