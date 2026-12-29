// Package linode isolates the Linode (linodego/resty) DNS libdns provider
// in its own Go module so lightweight builds stay small.
package linode

import (
	"github.com/fastabc/fastcert"
	clibdns "github.com/fastabc/fastcert/dns/libdns"
	"github.com/libdns/linode"
)

// Descriptor describes the Linode DNS credential schema.
func Descriptor() fastcert.DNSProviderDescriptor {
	return clibdns.Describe(fastcert.DNSProviderDescriptor{
		Name:        "linode",
		DisplayName: "Linode (Akamai Cloud)",
		Aliases:     []string{"akamai_linode"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "api_token", Aliases: []string{"token"}, Label: "API Token", Secret: true, Required: true, EnvFallback: "LINODE_TOKEN"},
			{Key: "api_url", Label: "API URL", EnvFallback: "LINODE_API_URL"},
			{Key: "api_version", Label: "API Version", EnvFallback: "LINODE_API_VERSION"},
		},
	})
}

// New constructs a Linode fastcert.DNSProvider from credential fields.
func New(creds map[string]string) (fastcert.DNSProvider, error) {
	desc := Descriptor()
	creds, err := fastcert.NormalizeDNSCredentials(&desc, creds)
	if err != nil {
		return nil, err
	}
	return clibdns.NewProvider(&linode.Provider{
		APIToken:   clibdns.Credential(creds, "api_token"),
		APIURL:     clibdns.Credential(creds, "api_url"),
		APIVersion: clibdns.Credential(creds, "api_version"),
	})
}

// Register adds Linode DNS to the dns/libdns registry.
func Register() error {
	return clibdns.Register(Descriptor(), New)
}
