package route53_test

import (
	"testing"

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
