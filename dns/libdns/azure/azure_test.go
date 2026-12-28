package azure_test

import (
	"errors"
	"testing"

	"github.com/fastabc/fastcert"
	clibdns "github.com/fastabc/fastcert/dns/libdns"
	"github.com/fastabc/fastcert/dns/libdns/azure"
)

func TestAzureConstruct(t *testing.T) {
	if err := azure.Register(); err != nil {
		t.Fatal(err)
	}
	if azure.Descriptor().Name != "azure" {
		t.Fatal("unexpected descriptor name")
	}
	if _, err := azure.New(map[string]string{"subscription_id": "sub", "resource_group_name": "rg"}); err != nil {
		t.Fatalf("New: %v", err)
	}
}

// Constructors and registered factories enforce one credential schema without
// reading credential files or contacting a cloud service.
func TestCredentialValidation(t *testing.T) {
	if err := azure.Register(); err != nil {
		t.Fatal(err)
	}
	constructors := []struct {
		name string
		new  fastcert.DNSProviderFactory
	}{
		{"direct", azure.New},
		{"registry", func(creds map[string]string) (fastcert.DNSProvider, error) {
			return clibdns.New(azure.Descriptor().Name, creds)
		}},
	}
	tests := []struct {
		name    string
		creds   map[string]string
		invalid bool
	}{
		{"aliases", map[string]string{"subscriptionId": "sub", "resourceGroupName": "rg"}, false},
		{"missing required", map[string]string{"subscription_id": "sub"}, true},
		{"conflicting aliases", map[string]string{"subscription_id": "one", "subscriptionId": "two", "resource_group_name": "rg"}, true},
		{"unknown field", map[string]string{"subscription_id": "sub", "resource_group_name": "rg", "typo": "unused"}, true},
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
