// Package googleclouddns isolates the Google Cloud DNS libdns provider in its
// own Go module so lightweight builds never pull Google Cloud API dependencies.
package googleclouddns

import (
	"github.com/fastabc/fastcert"
	clibdns "github.com/fastabc/fastcert/dns/libdns"
	"github.com/libdns/googleclouddns"
)

// Descriptor describes the Google Cloud DNS credential schema.
func Descriptor() fastcert.DNSProviderDescriptor {
	return clibdns.Describe(fastcert.DNSProviderDescriptor{
		Name:        "googleclouddns",
		DisplayName: "Google Cloud DNS",
		Aliases:     []string{"google_cloud_dns", "gcloud"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "gcp_project", Aliases: []string{"project"}, Label: "GCP Project ID", Required: true, EnvFallback: "GCE_PROJECT"},
			{Key: "service_account_json", Aliases: []string{"gcp_application_default", "credentials_json"}, Label: "Service Account JSON", Description: "Service account JSON content (not a host file path); leave empty for Application Default Credentials.", Secret: true, EnvFallback: "GCE_SERVICE_ACCOUNT"},
		},
	})
}

// New constructs a Google Cloud DNS fastcert.DNSProvider from credential fields.
func New(creds map[string]string) (fastcert.DNSProvider, error) {
	desc := Descriptor()
	creds, err := fastcert.NormalizeDNSCredentials(&desc, creds)
	if err != nil {
		return nil, err
	}
	project := clibdns.Credential(creds, "gcp_project")
	credentials := clibdns.Credential(creds, "service_account_json")
	if credentials == "" {
		return clibdns.NewProvider(&googleclouddns.Provider{Project: project})
	}
	if err := validateServiceAccountJSON(credentials); err != nil {
		return nil, err
	}
	return clibdns.NewProvider(newCredentialFileDriver(credentials, func(path string) recordDriver {
		return &googleclouddns.Provider{Project: project, ServiceAccountJSON: path}
	}))
}

// Register adds Google Cloud DNS to the dns/libdns registry.
func Register() error {
	return clibdns.Register(Descriptor(), New)
}
