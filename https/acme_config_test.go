//go:build fastcert_acme && unix

package https

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fastabc/fastcert"
)

func TestACMEConfigurationIsolation(t *testing.T) {
	c, _ := localACMEFixture(t)
	for _, tc := range []struct {
		name   string
		modify func(*ACMEConfig)
	}{
		{"terms", func(a *ACMEConfig) { a.AcceptTerms = false }}, {"email", func(a *ACMEConfig) { a.Email = "Test <test@example.test>" }},
		{"plaintext-ca", func(a *ACMEConfig) { a.DirectoryURL = "http://ca.example.test/directory" }}, {"untrusted-loopback-ca", func(a *ACMEConfig) { a.DirectoryURL = "https://127.0.0.1/directory" }},
		{"mixed-http", func(a *ACMEConfig) { a.HTTPListen = "127.0.0.1:8000" }}, {"mixed-dns", func(a *ACMEConfig) { a.DNSCredentialsFile = "/secret" }},
		{"unknown", func(a *ACMEConfig) { a.Challenge = "auto" }}, {"relative", func(a *ACMEConfig) { a.StateDir = "data" }},
		{"arbitrary-provider", func(a *ACMEConfig) {
			a.Challenge = "dns-01"
			a.DNSProvider = "unknown"
			a.DNSCredentialsFile = "/secret"
			a.DNSZone = "example.test"
		}},
		{"unrelated-zone", func(a *ACMEConfig) {
			a.Challenge = "dns-01"
			a.DNSProvider = "cloudflare"
			a.DNSCredentialsFile = "/secret"
			a.DNSZone = "other.test"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := *c.ACME
			tc.modify(&a)
			c := c
			c.ACME = &a
			if e := validateACME(c, testOrigins(t, testDNS)); e == nil {
				t.Fatal("accepted invalid settings")
			}
		})
	}
	for _, host := range []string{"", "*.example.test", "127.0.0.1", "localhost"} {
		origins, e := NewOrigins([]string{"https://" + host})
		if e == nil && validateACME(c, origins) == nil {
			t.Fatalf("accepted %q", host)
		}
	}
	tlsOK(t, validateACME(c, testOrigins(t, testDNS)))
	if doctorACME(c, testOrigins(t, testDNS)) == nil {
		t.Fatal("reported ready without previously adopted certificate")
	}
	files, e := os.ReadDir(c.ACME.StateDir)
	tlsOK(t, e)
	if len(files) != 0 {
		t.Fatalf("validate/doctor mutated empty state: %v", files)
	}
	// Detect insecure permissions, fail without starting an order or an ingress.
	tlsOK(t, os.Chmod(c.ACME.StateDir, 0755))
	if s, e := newACME(c, testOrigins(t, testDNS), true); e == nil {
		s.Close()
		t.Fatal("accepted shared permissions")
	}
}

func TestACMEValidateReadsWithoutCreatingState(t *testing.T) {
	c, _ := localACMEFixture(t)
	missing := filepath.Join(t.TempDir(), "missing")
	for _, change := range []func(*Config){func(v *Config) { v.CAFile = missing }, func(v *Config) { v.ACME.DirectoryCAFile = missing }, func(v *Config) { v.ACME.SealKeyFile = missing }, func(v *Config) { v.ACME.StateDir = missing }, func(v *Config) {
		v.ACME.SealKeyFile = tlsFile(t, filepath.Join(t.TempDir(), "bad"), []byte("too-short"))
	}} {
		v := c
		a := *c.ACME
		v.ACME = &a
		change(&v)
		if e := validateACME(v, testOrigins(t, testDNS)); e == nil {
			t.Fatal("validate accepted unusable local input")
		}
	}
	if _, e := os.Stat(missing); !os.IsNotExist(e) {
		t.Fatal("validate provisioned missing state")
	}
	entries, e := os.ReadDir(c.ACME.StateDir)
	tlsOK(t, e)
	if len(entries) != 0 {
		t.Fatal("validate altered certificate state")
	}
}

func TestACMEDNSCredentialsBySelectedBuild(t *testing.T) {
	c, _ := localACMEFixture(t)
	a := c.ACME
	a.Challenge = "dns-01"
	a.DNSCredentialsFile = filepath.Join(t.TempDir(), "dns")
	for _, tc := range []struct{ name, body string }{{"cloudflare", `{"api_token":"fixture"}`}, {"tencentcloud", `{"secret_id":"fixture-id","secret_key":"fixture-key"}`}} {
		a.DNSProvider = tc.name
		tlsOK(t, os.WriteFile(a.DNSCredentialsFile, []byte(tc.body), 0600))
		built := supportedServingDNS(tc.name)
		if !built {
			if validateACME(c, testOrigins(t, testDNS)) == nil {
				t.Fatal("accepted DNS driver without compiled support")
			}
			continue
		}
		origins := testOrigins(t, testDNS)
		tlsOK(t, validateACME(c, origins))
		if _, e := a.dnsDriver(); e != nil {
			t.Fatal(e)
		}
		// Configuring the serving state preserves the omitted zone and does
		// not perform discovery at startup. The manager prepares the actual
		// target before each issuance; validate remains offline.
		src, err := newACME(c, origins, true)
		tlsOK(t, err)
		rows, err := src.resolveState(t.Context())
		tlsOK(t, err)
		tlsOK(t, src.configureState(t.Context(), *a, rows))
		rec, err := src.m.GetCertificateRecord(t.Context(), acmeCertID(testDNS))
		tlsOK(t, err)
		if rec.DNSZone != "" {
			t.Fatal("HTTPS host prematurely selected a zone")
		}
		src.Close()
		for _, bad := range []string{"{}", tc.body + " {}", `{"secret_key":"x","secret_key":"y"}`, `{"ignored":"must-not-appear"}`} {
			tlsOK(t, os.WriteFile(a.DNSCredentialsFile, []byte(bad), 0600))
			if _, e := a.dnsDriver(); e == nil || strings.Contains(e.Error(), "must-not-appear") {
				t.Fatal("accepted/leaked invalid credential file")
			}
		}
	}
}

func TestACMEDNSZoneCoversAllDomains(t *testing.T) {
	c, _ := localACMEFixture(t)
	c.ACME.Challenge = fastcert.ChallengeDNS01
	c.ACME.DNSProvider = "cloudflare"
	c.ACME.DNSCredentialsFile = "/private/fixture/secret"
	c.ACME.DNSZone = "example.test"
	ok := testOrigins(t, testDNS, "other.example.test", "other.example.test:9443")
	built := supportedServingDNS("cloudflare")
	if err := validateACMESyntax(c, ok); built != (err == nil) {
		t.Fatal("expected compiled DNS driver and a single contained zone")
	}
	// Even when a provider was compiled, one origin outside the explicit
	// zone must prevent a startup that could otherwise send unexpected TXT
	// writes to a different domain.
	bad := testOrigins(t, testDNS, "foreign.test")
	if err := validateACMESyntax(c, bad); err == nil || !strings.Contains(err.Error(), "every ACME domain") {
		t.Fatal("accepted multi-zone certificate request or skipped zone validation")
	}
	c.ACME.DNSZone = ""
	if err := validateACMESyntax(c, bad); built != (err == nil) {
		t.Fatal("automatic discovery should accept multiple explicitly configured origins")
	}
	c.ACME.DNSZone = "*.example.test"
	if err := validateACMESyntax(c, ok); err == nil {
		t.Fatal("accepted wildcard zone override")
	}
}
