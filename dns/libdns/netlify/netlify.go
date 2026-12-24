// Package netlify isolates the Netlify OpenAPI-backed DNS libdns provider
// in its own Go module so lightweight builds avoid its transitive dependency tree.
package netlify

import (
	"strings"

	"github.com/fastabc/fastcert"
	clibdns "github.com/fastabc/fastcert/dns/libdns"
	"github.com/libdns/netlify"
)

// Descriptor describes the Netlify DNS credential schema.
func Descriptor() fastcert.DNSProviderDescriptor {
	return fastcert.DNSProviderDescriptor{
		Name:        "netlify",
		DisplayName: "Netlify DNS",
		Fields: []fastcert.DNSCredentialField{
			{Key: "personal_access_token", Aliases: []string{"api_token", "token"}, Label: "Personal Access Token", Secret: true, Required: true, EnvFallback: "NETLIFY_TOKEN"},
		},
	}
}

// New constructs a Netlify DNS fastcert.DNSProvider from credential fields.
func New(creds map[string]string) (fastcert.DNSProvider, error) {
	return clibdns.NewProvider(&netlify.Provider{
		PersonalAccessToken: cred(creds, "personal_access_token", "api_token", "token"),
	})
}

// Register adds Netlify DNS to the dns/libdns registry.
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
