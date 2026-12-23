//go:build all_dns || dns_namecheap

package libdns

import (
	"github.com/fastabc/fastcert"
	"github.com/libdns/namecheap"
)

func init() {
	Register(fastcert.DNSProviderDescriptor{
		Name:        "namecheap",
		DisplayName: "Namecheap",
		Fields: []fastcert.DNSCredentialField{
			{Key: "api_key", Label: "API Key", Secret: true, Required: true},
			{Key: "user", Label: "API User", Required: true},
			{Key: "api_endpoint", Label: "API Endpoint"},
			{Key: "client_ip", Label: "Client IP"},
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
