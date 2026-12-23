package main

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/fastabc/fastcert/cmd/fastcert/internal/cli"
	clibdns "github.com/fastabc/fastcert/dns/libdns"
	libdnsall "github.com/fastabc/fastcert/dns/libdns/all"
)

func TestRegisteredLibdnsProviders(t *testing.T) {
	libdnsall.Register()
	registerCloudProviders()

	names := clibdns.ProviderNames()
	for _, light := range []string{"cloudflare", "alidns", "tencentcloud", "huaweicloud", "volcengine", "porkbun", "rfc2136"} {
		if !slices.Contains(names, light) {
			t.Fatalf("expected lightweight provider %q registered, got %v", light, names)
		}
	}

	var stdout, stderr bytes.Buffer
	code := cli.Execute(context.Background(), []string{"dns", "list"}, cli.Runtime{
		Version: "test",
		Stdout:  &stdout,
		Stderr:  &stderr,
	})
	if code != 0 {
		t.Fatalf("dns list failed (code %d): %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "CLOUDFLARE_DNS_API_TOKEN") {
		t.Fatalf("expected CLOUDFLARE_DNS_API_TOKEN in dns list output:\n%s", stdout.String())
	}
}
