// Package googleclouddns isolates the Google Cloud DNS libdns provider in its
// own Go module so lightweight builds never pull Google Cloud API dependencies.
package googleclouddns

import (
	"strings"

	"github.com/fastabc/fastcert"
	clibdns "github.com/fastabc/fastcert/dns/libdns"
	"github.com/libdns/googleclouddns"
)

// Descriptor describes the Google Cloud DNS credential schema.
func Descriptor() fastcert.DNSProviderDescriptor {
	return fastcert.DNSProviderDescriptor{
		Name:        "googleclouddns",
		DisplayName: "Google Cloud DNS",
		Aliases:     []string{"google_cloud_dns", "gcloud"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "gcp_project", Aliases: []string{"project"}, Label: "GCP Project ID", Required: true, EnvFallback: "GCE_PROJECT"},
			{Key: "service_account_json", Aliases: []string{"gcp_application_default", "credentials_json"}, Label: "Service Account JSON", Secret: true, EnvFallback: "GCE_SERVICE_ACCOUNT"},
		},
	}
}

// New constructs a Google Cloud DNS fastcert.DNSProvider from credential fields.
func New(creds map[string]string) (fastcert.DNSProvider, error) {
	return clibdns.NewProvider(&googleclouddns.Provider{
		Project:            cred(creds, "gcp_project", "project"),
		ServiceAccountJSON: cred(creds, "gcp_application_default", "service_account_json", "credentials_json"),
	})
}

// Register adds Google Cloud DNS to the dns/libdns registry.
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
