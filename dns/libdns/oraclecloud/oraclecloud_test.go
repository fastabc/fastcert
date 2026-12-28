package oraclecloud_test

import (
	"errors"
	"testing"

	"github.com/fastabc/fastcert"
	clibdns "github.com/fastabc/fastcert/dns/libdns"
	"github.com/fastabc/fastcert/dns/libdns/oraclecloud"
)

func TestOracleCloudConstruct(t *testing.T) {
	if err := oraclecloud.Register(); err != nil {
		t.Fatal(err)
	}
	if oraclecloud.Descriptor().Name != "oraclecloud" {
		t.Fatal("unexpected descriptor name")
	}
	if _, err := oraclecloud.New(map[string]string{"region": "us-ashburn-1"}); err != nil {
		t.Fatalf("New: %v", err)
	}
}

// Constructors and registered factories enforce one credential schema without
// reading credential files or contacting a cloud service.
func TestCredentialValidation(t *testing.T) {
	if err := oraclecloud.Register(); err != nil {
		t.Fatal(err)
	}
	constructors := []struct {
		name string
		new  fastcert.DNSProviderFactory
	}{
		{"direct", oraclecloud.New},
		{"registry", func(creds map[string]string) (fastcert.DNSProvider, error) {
			return clibdns.New(oraclecloud.Descriptor().Name, creds)
		}},
	}
	tests := []struct {
		name    string
		creds   map[string]string
		invalid bool
	}{
		{"default credentials", map[string]string{}, false},
		{"auth and scope", map[string]string{"auth": "CONFIG_FILE", "scope": "private"}, false},
		{"invalid auth", map[string]string{"auth": "unknown"}, true},
		{"invalid scope", map[string]string{"scope": "unknown"}, true},
		{"unknown field", map[string]string{"region": "us-ashburn-1", "typo": "unused"}, true},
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
