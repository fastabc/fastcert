package main

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/fastabc/fastcert/cmd/fastcert/internal/cli"
	clibdns "github.com/fastabc/fastcert/dns/libdns"
)

func TestRegisteredLibdnsProviders(t *testing.T) {
	if err := registerProviders(); err != nil {
		t.Fatal(err)
	}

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

	stdout.Reset()
	code = cli.Execute(t.Context(), []string{"help"}, cli.Runtime{Stdout: &stdout, Stderr: &stderr})
	if code != 0 || !strings.Contains(stdout.String(), fmt.Sprintf("(%d libdns providers + manual)", len(names))) {
		t.Fatalf("help must report the compiled provider count (%d)", len(names))
	}
	for _, provider := range []string{"cloudflare", "alidns"} {
		if !strings.Contains(stdout.String(), "--dns "+provider+"\n") {
			t.Errorf("missing automatic zone discovery example for %s", provider)
		}
	}
	if !strings.Contains(stdout.String(), "Authoritative DNS zone; see fastcert dns info <provider> for discovery support") {
		t.Fatal("help must point to provider-specific DNS zone support")
	}
}
