// Package linode isolates the Linode (linodego/resty) DNS libdns provider
// in its own Go module so lightweight builds stay small.
package linode

import (
	"strings"

	"github.com/fastabc/fastcert"
	clibdns "github.com/fastabc/fastcert/dns/libdns"
	"github.com/libdns/linode"
)

// Descriptor describes the Linode DNS credential schema.
func Descriptor() fastcert.DNSProviderDescriptor {
	return fastcert.DNSProviderDescriptor{
		Name:        "linode",
		DisplayName: "Linode (Akamai Cloud)",
		Aliases:     []string{"akamai_linode"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "api_token", Aliases: []string{"token"}, Label: "API Token", Secret: true, Required: true, EnvFallback: "LINODE_TOKEN"},
			{Key: "api_url", Label: "API URL", EnvFallback: "LINODE_API_URL"},
			{Key: "api_version", Label: "API Version", EnvFallback: "LINODE_API_VERSION"},
		},
	}
}

// New constructs a Linode fastcert.DNSProvider from credential fields.
func New(creds map[string]string) (fastcert.DNSProvider, error) {
	return clibdns.NewProvider(&linode.Provider{
		APIToken:   cred(creds, "api_token", "token"),
		APIURL:     cred(creds, "api_url"),
		APIVersion: cred(creds, "api_version"),
	})
}

// Register adds Linode DNS to the dns/libdns registry.
func Register() error {
	return clibdns.Register(Descriptor(), New)
}

func cred(creds map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(creds[k]); v != "" {
			return v
		}
	}
	return ""
}
