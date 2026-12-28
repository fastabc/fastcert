package netlify_test

import (
	"errors"
	"testing"

	"github.com/fastabc/fastcert"
	clibdns "github.com/fastabc/fastcert/dns/libdns"
	"github.com/fastabc/fastcert/dns/libdns/netlify"
)

func TestNetlifyConstruct(t *testing.T) {
	if err := netlify.Register(); err != nil {
		t.Fatal(err)
	}
	if netlify.Descriptor().Name != "netlify" {
		t.Fatal("unexpected descriptor name")
	}
	if _, err := netlify.New(map[string]string{"personal_access_token": "demo-token"}); err != nil {
		t.Fatalf("New: %v", err)
	}
}

// Constructors and registered factories enforce one credential schema without
// reading credential files or contacting a cloud service.
func TestCredentialValidation(t *testing.T) {
	if err := netlify.Register(); err != nil {
		t.Fatal(err)
	}
	constructors := []struct {
		name string
		new  fastcert.DNSProviderFactory
	}{
		{"direct", netlify.New},
		{"registry", func(creds map[string]string) (fastcert.DNSProvider, error) {
			return clibdns.New(netlify.Descriptor().Name, creds)
		}},
	}
	tests := []struct {
		name    string
		creds   map[string]string
		invalid bool
	}{
		{"alias", map[string]string{"token": "demo-token"}, false},
		{"missing token", map[string]string{}, true},
		{"conflicting aliases", map[string]string{"personal_access_token": "demo-one", "token": "demo-two"}, true},
		{"unknown field", map[string]string{"personal_access_token": "demo-token", "typo": "unused"}, true},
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
