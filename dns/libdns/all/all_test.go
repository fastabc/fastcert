package all_test

import (
	"errors"
	"github.com/fastabc/fastcert"
	"reflect"
	"slices"
	"testing"

	clibdns "github.com/fastabc/fastcert/dns/libdns"
	"github.com/fastabc/fastcert/dns/libdns/all"
)

func TestRegisterAllLightweightProviders(t *testing.T) {
	if err := all.Register(); err != nil {
		t.Fatal(err)
	}

	names := clibdns.ProviderNames()
	wantAll := []string{
		"acmedns", "alidns", "cloudflare", "cloudns", "duckdns", "dynv6",
		"easydns", "edgeone", "gandi", "godaddy", "he", "hetzner",
		"huaweicloud", "ionos", "namecheap", "namesilo", "netcup", "porkbun",
		"powerdns", "rfc2136", "spaceship", "tencentcloud", "unifi", "vercel",
		"volcengine", "westcn",
	}
	// An exact count also proves cloud SDK drivers (route53, azure, ...) never
	// leak into the lightweight registry, with or without -tags all_dns.
	if len(names) != len(wantAll) {
		t.Fatalf("expected %d lightweight providers, got %d: %v", len(wantAll), len(names), names)
	}
	for _, want := range wantAll {
		if !slices.Contains(names, want) {
			t.Fatalf("missing provider %q after all.Register(); got %v", want, names)
		}
		if err := checkProvider(want); err != nil {
			t.Fatal(err)
		}
	}
	for _, desc := range clibdns.Descriptors() {
		if !desc.RequiresZone {
			t.Errorf("provider %q is missing RequiresZone=true", desc.Name)
		}
		for _, f := range desc.Fields {
			if f.EnvFallback == "" {
				t.Errorf("provider %q field %q is missing EnvFallback", desc.Name, f.Key)
			}
		}
	}
}

// checkProvider instantiates drivers with synthetic, never-used credentials,
// and confirms alias/required field behavior without network operations.
func checkProvider(name string) error {
	var desc fastcert.DNSProviderDescriptor
	for _, d := range clibdns.Descriptors() {
		if d.Name == name {
			desc = d
			break
		}
	}
	fields := map[string]string{}
	aliased := map[string]string{}
	for _, f := range desc.Fields {
		if !f.Required {
			continue
		}
		v := "fixture"
		switch f.Type {
		case "integer":
			v = "1"
		case "boolean":
			v = "true"
		case "duration":
			v = "1s"
		}
		fields[f.Key] = v
		key := f.Key
		if len(f.Aliases) > 0 {
			key = f.Aliases[0]
		}
		aliased[key] = v
	}
	p, err := clibdns.New(name, fields)
	if err != nil {
		return err
	}
	if len(fields) > 0 {
		if _, err = clibdns.New(name, nil); !errors.Is(err, fastcert.ErrValidation) {
			return errors.New("missing required credentials did not fail: " + name)
		}
	}
	alias := name
	if len(desc.Aliases) > 0 {
		alias = desc.Aliases[0]
	}
	q, err := clibdns.New(alias, aliased)
	if err != nil {
		return err
	}
	if reflect.TypeOf(p) != reflect.TypeOf(q) {
		return errors.New("factory mismatch: " + name)
	}
	return nil
}
