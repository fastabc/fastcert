//go:build all_dns || dns_namecheap

package libdns

import (
	"github.com/fastabc/fastcert"
	"github.com/libdns/namecheap"
)

func init() {
	mustRegister(fastcert.DNSProviderDescriptor{
		Name:        "namecheap",
		DisplayName: "Namecheap",
		Fields: []fastcert.DNSCredentialField{
			{Key: "api_key", Aliases: []string{"apiKey"}, Label: "API Key", Secret: true, Required: true, EnvFallback: "NAMECHEAP_API_KEY"},
			{Key: "user", Aliases: []string{"username"}, Label: "API User", Required: true, EnvFallback: "NAMECHEAP_API_USER"},
			{Key: "api_endpoint", Aliases: []string{"endpoint"}, Label: "API Endpoint", EnvFallback: "NAMECHEAP_API_ENDPOINT"},
			{Key: "client_ip", Aliases: []string{"clientIP"}, Label: "Client IP", EnvFallback: "NAMECHEAP_CLIENT_IP"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return NewProvider(&namecheap.Provider{
			APIKey:      credential(creds, "api_key", "apiKey"),
			User:        credential(creds, "user", "username"),
			APIEndpoint: credential(creds, "api_endpoint", "endpoint"),
			ClientIP:    credential(creds, "client_ip", "clientIP"),
		})
	})
}
