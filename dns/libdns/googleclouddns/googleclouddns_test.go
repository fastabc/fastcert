package googleclouddns_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/fastabc/fastcert"
	clibdns "github.com/fastabc/fastcert/dns/libdns"
	"github.com/fastabc/fastcert/dns/libdns/googleclouddns"
)

func TestGoogleCloudDNSConstruct(t *testing.T) {
	if err := googleclouddns.Register(); err != nil {
		t.Fatal(err)
	}
	if googleclouddns.Descriptor().Name != "googleclouddns" {
		t.Fatal("unexpected descriptor name")
	}
	if _, err := googleclouddns.New(map[string]string{"gcp_project": "demo-proj"}); err != nil {
		t.Fatalf("New: %v", err)
	}
}

// Constructors and registered factories enforce one credential schema without
// reading credential files or contacting a cloud service.
func TestCredentialValidation(t *testing.T) {
	if err := googleclouddns.Register(); err != nil {
		t.Fatal(err)
	}
	constructors := []struct {
		name string
		new  fastcert.DNSProviderFactory
	}{
		{"direct", googleclouddns.New},
		{"registry", func(creds map[string]string) (fastcert.DNSProvider, error) {
			return clibdns.New(googleclouddns.Descriptor().Name, creds)
		}},
	}
	tests := []struct {
		name    string
		creds   map[string]string
		invalid bool
	}{
		{"aliases", map[string]string{"project": "demo-proj"}, false},
		{"missing project", map[string]string{}, true},
		{"raw JSON", map[string]string{"gcp_project": "demo", "service_account_json": `{"type":"service_account","client_email":"demo@example.invalid"}`}, false},
		{"raw JSON alias", map[string]string{"project": "demo", "credentials_json": `{"type":"service_account"}`}, false},
		{"not a host path", map[string]string{"gcp_project": "demo", "service_account_json": "/tmp/nonexistent-service-account.json"}, true},
		{"invalid JSON", map[string]string{"gcp_project": "demo", "service_account_json": `{broken`}, true},
		{"duplicate field", map[string]string{"gcp_project": "demo", "service_account_json": `{"type":"service_account","TYPE":"service_account"}`}, true},
		{"standard Google identity", map[string]string{"gcp_project": "demo", "service_account_json": `{"type":"service_account","token_uri":"https://oauth2.googleapis.com/token","universe_domain":"googleapis.com"}`}, false},
		{"nonstandard token URI", map[string]string{"gcp_project": "demo", "service_account_json": `{"type":"service_account","token_uri":"https://example.invalid/token"}`}, true},
		{"nonstandard universe", map[string]string{"gcp_project": "demo", "service_account_json": `{"type":"service_account","universe_domain":"example.invalid"}`}, true},
		{"other credential type", map[string]string{"gcp_project": "demo", "service_account_json": `{"type":"external_account"}`}, true},
		{"too large", map[string]string{"gcp_project": "demo", "service_account_json": `{"type":"service_account","padding":"` + strings.Repeat("x", 1<<20) + `"}`}, true},
		{"conflicting aliases", map[string]string{"gcp_project": "demo-proj", "project": "other-proj"}, true},
		{"unknown field", map[string]string{"gcp_project": "demo-proj", "typo": "unused"}, true},
	}
	for _, ctor := range constructors {
		t.Run(ctor.name, func(t *testing.T) {
			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					p, err := ctor.new(tt.creds)
					if tt.invalid {
						if p != nil || !errors.Is(err, fastcert.ErrValidation) {
							t.Fatalf("expected validation error, got %T, %v", p, err)
						}
						return
					}
					if p == nil || err != nil {
						t.Fatalf("valid credentials rejected: %v", err)
					}
				})
			}
		})
	}
}
