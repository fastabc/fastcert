package httpapi_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/httpapi"
)

func TestDNSRegistryDrivesNativeCredentialContract(t *testing.T) {
	m, _ := fastcert.New()
	desc := fastcert.DNSProviderDescriptor{Name: "fixture-provider", DisplayName: "Custom Provider", Aliases: []string{"fixture-alias"}, Fields: []fastcert.DNSCredentialField{
		{Key: "api_token", Label: "Access Token", Type: "secret", Required: true, Aliases: []string{"token"}, Description: "A synthetic token"},
		{Key: "ttl", Label: "TTL", Type: "integer", Required: true, Default: "600"},
		{Key: "enabled", Label: "Enabled", Type: "boolean", Default: "true"},
		{Key: "timeout", Label: "Timeout", Type: "duration", Default: "30s"},
	}}
	var factoryInput map[string]string
	if err := m.RegisterDNSProvider(desc, func(fields map[string]string) (fastcert.DNSProvider, error) {
		factoryInput = fields
		return dryDNS{}, nil
	}); err != nil {
		t.Fatal(err)
	}
	h := httpapi.NewHandler(httpapi.Config{Manager: m})
	w := request(h, "GET", "/dns/providers", "", "")
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	var descriptors []fastcert.DNSProviderDescriptor
	if err := json.Unmarshal(w.Body.Bytes(), &descriptors); err != nil || len(descriptors) != 1 {
		t.Fatal("descriptor list", err)
	}
	fs := descriptors[0].Fields
	if !descriptors[0].SchemaKnown || !descriptors[0].Available || len(fs) != 4 || fs[0].Type != "secret" || !fs[0].Secret || !fs[0].Required || fs[0].Default != "" || fs[0].Description == "" || fs[1].Default != "600" {
		t.Fatal("descriptor contract drift")
	}
	for _, body := range []string{`{"id":"custom","provider":"fixture-provider","fields":{"ttl":"600"}}`, `{"id":"custom","provider":"fixture-provider","fields":{"api_token":"write-only","ttl":"six hundred"}}`, `{"id":"custom","provider":"fixture-provider","fields":{"api_token":null}}`, `{"id":"custom","provider":"fixture-provider","fields":{"api_token":"write-only","unknown":"x"}}`} {
		if bad := request(h, "POST", "/dns/credentials", body, ""); bad.Code != 400 {
			t.Fatal("invalid form accepted", bad.Code)
		}
	}
	create := `{"id":"custom","name":"Local","provider":"fixture-alias","fields":{"token":"write-only-fixture"}}`
	w = request(h, "POST", "/dns/credentials", create, "")
	if w.Code != 201 || strings.Contains(w.Body.String(), "write-only-fixture") {
		t.Fatal("native dynamic create", w.Code, w.Body.String())
	}
	tag := w.Header().Get("ETag")
	if tag == "" {
		t.Fatal("credential version missing")
	}
	var saved fastcert.RedactedDNSCredential
	if err := json.Unmarshal(w.Body.Bytes(), &saved); err != nil || saved.Provider != "fixture-provider" || len(saved.FieldNames) != 4 || saved.Version == "" {
		t.Fatal("canonical configured fields", err)
	}
	if dup := request(h, "POST", "/dns/credentials", create, ""); dup.Code != 409 {
		t.Fatal("duplicate credential", dup.Code)
	}
	if bad := request(h, "PUT", "/dns/credentials/custom", `{"fields":{"api_token":""}}`, tag); bad.Code != 400 {
		t.Fatal("cleared required credential", bad.Code)
	}
	if bad := request(h, "PUT", "/dns/credentials/custom", `{"fields":{"ttl":"300"}}`, ""); bad.Code != 428 {
		t.Fatal("missing version", bad.Code)
	}
	w = request(h, "PUT", "/dns/credentials/custom", `{"name":"Edited","fields":{"ttl":"300"}}`, tag)
	if w.Code != 200 || strings.Contains(w.Body.String(), "write-only-fixture") {
		t.Fatal("conditional hidden field preservation", w.Code, w.Body.String())
	}
	currentTag := w.Header().Get("ETag")
	if stale := request(h, "PUT", "/dns/credentials/custom", `{"fields":{"ttl":"900"}}`, tag); stale.Code != 412 {
		t.Fatal("stale credential edit", stale.Code)
	}
	// Real preflight resolves the same descriptor/factory and verifies omitted
	// secret actually remains available to it, without a network call.
	pre := request(h, "POST", "/certificates/preflight", `{"domains":["fixture.test"],"ca":"letsencrypt","challenge_type":"dns-01","dns_provider":"fixture-provider","dns_credential_id":"custom","enabled":true}`, "")
	if pre.Code != 200 || factoryInput["api_token"] != "write-only-fixture" || factoryInput["ttl"] != "300" || factoryInput["enabled"] != "true" || factoryInput["timeout"] != "30s" || strings.Contains(pre.Body.String(), "write-only-fixture") {
		t.Fatal("stored form did not resolve to canonical offline factory", pre.Code)
	}
	// Metadata read never returns values.
	list := request(h, "GET", "/dns/credentials", "", "")
	if list.Code != 200 || strings.Contains(list.Body.String(), "write-only-fixture") || !strings.Contains(list.Body.String(), "api_token") {
		t.Fatal("unsafe credential read")
	}
	if w := request(h, "DELETE", "/dns/credentials/custom", "", ""); w.Code != 428 {
		t.Fatal("unconditional DNS delete", w.Code)
	}
	if w := request(h, "DELETE", "/dns/credentials/custom", "", tag); w.Code != 412 {
		t.Fatal("stale DNS delete", w.Code)
	}
	if w := request(h, "DELETE", "/dns/credentials/custom", "", currentTag); w.Code != 204 {
		t.Fatal("DNS delete", w.Code)
	}
	if w := request(h, "POST", "/dns/credentials", create, ""); w.Code != 201 || w.Header().Get("ETag") == currentTag {
		t.Fatal("DNS recreate", w.Code)
	}
	if w := request(h, "DELETE", "/dns/credentials/custom", "", currentTag); w.Code != 412 {
		t.Fatal("stale delete after DNS recreate", w.Code)
	}
}

// Test-only factory deliberately cannot modify any DNS records.
type dryDNS struct{}

func (dryDNS) Present(context.Context, fastcert.DNSTarget) error { return fastcert.ErrDNSUnavailable }
func (dryDNS) CleanUp(context.Context, fastcert.DNSTarget) error { return fastcert.ErrDNSUnavailable }
