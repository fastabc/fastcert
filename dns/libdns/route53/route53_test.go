package route53_test

import (
	"errors"
	"testing"

	"github.com/fastabc/fastcert"
	clibdns "github.com/fastabc/fastcert/dns/libdns"
	"github.com/fastabc/fastcert/dns/libdns/route53"
)

func TestRoute53Construct(t *testing.T) {
	if err := route53.Register(); err != nil {
		t.Fatal(err)
	}
	if route53.Descriptor().Name != "route53" {
		t.Fatal("unexpected descriptor name")
	}
	if _, err := route53.New(map[string]string{"region": "us-east-1"}); err != nil {
		t.Fatalf("New: %v", err)
	}
}

// Constructors and registered factories enforce one credential schema without
// reading credential files or contacting a cloud service.
func TestCredentialValidation(t *testing.T) {
	if err := route53.Register(); err != nil {
		t.Fatal(err)
	}
	constructors := []struct {
		name string
		new  fastcert.DNSProviderFactory
	}{
		{"direct", route53.New},
		{"registry", func(creds map[string]string) (fastcert.DNSProvider, error) {
			return clibdns.New(route53.Descriptor().Name, creds)
		}},
	}
	tests := []struct {
		name    string
		creds   map[string]string
		invalid bool
	}{
		{"default credentials", map[string]string{}, false},
		{"aliases and options", map[string]string{"accessKeyID": "demo-id", "secretAccessKey": "demo-key", "max_retries": "3", "route53_max_wait": "30s", "wait_for_route53_sync": "true"}, false},
		{"invalid retries", map[string]string{"max_retries": "bad"}, true},
		{"negative retries", map[string]string{"max_retries": "-1"}, true},
		{"overflow retries", map[string]string{"max_retries": "9223372036854775808"}, true},
		{"invalid wait", map[string]string{"route53_max_wait": "bad"}, true},
		{"negative wait", map[string]string{"route53_max_wait": "-30s"}, true},
		{"invalid bool", map[string]string{"wait_for_route53_sync": "typo"}, true},
		{"conflicting aliases", map[string]string{"access_key_id": "demo-one", "accessKeyID": "demo-two"}, true},
		{"unknown field", map[string]string{"typo": "unused"}, true},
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
