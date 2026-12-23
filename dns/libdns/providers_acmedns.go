//go:build all_dns || dns_acmedns

package libdns

import (
	"github.com/fastabc/fastcert"
	"github.com/libdns/acmedns"
)

func init() {
	Register(fastcert.DNSProviderDescriptor{
		Name:        "acmedns",
		DisplayName: "acme-dns",
		Aliases:     []string{"acme_dns"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "username", Label: "Username", Required: true},
			{Key: "password", Label: "Password", Secret: true, Required: true},
			{Key: "subdomain", Label: "Subdomain", Required: true},
			{Key: "server_url", Label: "Server URL", Required: true},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return NewProvider(&acmedns.Provider{
			Username:  credential(creds, "username", "user"),
			Password:  credential(creds, "password"),
			Subdomain: credential(creds, "subdomain"),
			ServerURL: credential(creds, "server_url", "endpoint"),
		})
	})
}
