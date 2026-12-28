//go:build fastcert_acme && unix

package https

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastkit/objstore"
	"github.com/fastabc/fastkit/objstore/encrypted"
	"github.com/fastabc/fastkit/objstore/file"
)

func localACMEFixture(t *testing.T) (Config, *testTLSCA) {
	t.Helper()
	d := t.TempDir()
	ca := newTestTLSCA(t, d)
	state := filepath.Join(d, "state")
	tlsOK(t, os.Mkdir(state, 0700))
	key := make([]byte, 32)
	_, e := rand.Read(key)
	tlsOK(t, e)
	c := Config{Mode: "acme", CAFile: ca.path, ACME: &ACMEConfig{AcceptTerms: true, Email: "ops@example.test", StateDir: state, SealKeyFile: tlsFile(t, filepath.Join(d, "seal"), key), Challenge: "tls-alpn-01", DirectoryURL: "https://acme.example.test/directory"}}
	return c, ca
}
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
			if e := validateACME(c, acmeTestOrigins(t, testDNS)); e == nil {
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
	tlsOK(t, validateACME(c, acmeTestOrigins(t, testDNS)))
	if doctorACME(c, acmeTestOrigins(t, testDNS)) == nil {
		t.Fatal("reported ready without previously adopted certificate")
	}
	files, e := os.ReadDir(c.ACME.StateDir)
	tlsOK(t, e)
	if len(files) != 0 {
		t.Fatalf("validate/doctor mutated empty state: %v", files)
	}
	// Detect insecure permissions, fail without starting an order or an ingress.
	tlsOK(t, os.Chmod(c.ACME.StateDir, 0755))
	if s, e := newACME(c, acmeTestOrigins(t, testDNS), true); e == nil {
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
		if e := validateACME(v, acmeTestOrigins(t, testDNS)); e == nil {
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
func TestACMEAdoptionSealedPersistenceAndSingleWriter(t *testing.T) {
	c, ca := localACMEFixture(t)
	a, e := newACME(c, acmeTestOrigins(t, testDNS), true)
	tlsOK(t, e)
	defer a.Close()
	if duplicate, e := newACME(c, acmeTestOrigins(t, testDNS), true); e == nil {
		duplicate.Close()
		t.Fatal("second writer acquired state")
	}
	if a.Ready() {
		t.Fatal("cold start served a fallback")
	}
	dir := t.TempDir()
	cert, key := ca.pairForHost(t, dir, 123, testDNS, time.Now().Add(48*time.Hour))
	full, e := os.ReadFile(cert)
	tlsOK(t, e)
	priv, e := os.ReadFile(key)
	tlsOK(t, e)
	info, e := fastcert.InspectPEMBytes(full, time.Now())
	tlsOK(t, e)
	b := fastcert.CertificateBundle{Generation: 1, FullchainPEM: full, KeyPEM: priv, Info: info}
	r := fastcert.DeployRequest{CertID: acmeCertID(testDNS), OperationID: "local-op", Generation: 1, Bundle: b}
	receipt, e := a.deploy(t.Context(), r)
	tlsOK(t, e)
	if receipt.SHA256Fingerprint != info.SHA256Fingerprint || a.Ready() {
		t.Fatal("candidate published before durable adoption")
	}
	for _, change := range []func(*fastcert.DeployRequest){
		func(req *fastcert.DeployRequest) { req.Generation++ },
		func(req *fastcert.DeployRequest) { req.OperationID = "" },
	} {
		mismatched := r
		change(&mismatched)
		if receipt, err := a.deploy(t.Context(), mismatched); err == nil || receipt != (fastcert.DeployReceipt{}) {
			t.Fatal("incomplete or inconsistent candidate received a deployment receipt")
		}
	}
	// Seed a synthetic adopted state through the encrypted objstore backing the manager.
	put := func(src *acmeSource, coll string, v any) {
		t.Helper()
		raw, e := json.Marshal(v)
		tlsOK(t, e)
		_, e = src.store.Put(t.Context(), objstore.Object{
			Key:  objstore.Key{Scope: objstore.DefaultScope, Kind: coll, Name: acmeCertID(testDNS)},
			Data: raw,
		})
		tlsOK(t, e)
	}
	rec := fastcert.CertificateRecord{ID: acmeCertID(testDNS), ConfigVersion: "fixture", IssuanceVersion: "fixture", Domains: []string{testDNS}, CA: fastcert.CACustom, CustomDirectoryURL: c.ACME.DirectoryURL, CurrentGeneration: 1, CurrentInfo: info, Enabled: true}
	put(a, fastcert.CollCerts, rec)
	put(a, fastcert.CollBundles, b)
	tlsOK(t, a.adopt(t.Context(), a.slots[testDNS]))
	if !a.Ready() {
		t.Fatal("valid adopted pair unavailable")
	}
	if _, e = a.GetCertificate(&tls.ClientHelloInfo{ServerName: "other.example.test"}); e == nil {
		t.Fatal("issued certificate outside explicit SNI")
	}
	r.Bundle.Info.SHA256Fingerprint = "bogus"
	if _, e = a.deploy(t.Context(), r); e == nil {
		t.Fatal("invalid fingerprint accepted")
	}
	wrong := b
	wrong.Generation = 2
	put(a, fastcert.CollBundles, wrong)
	rec.CurrentGeneration = 3
	put(a, fastcert.CollCerts, rec)
	if e = a.adopt(t.Context(), a.slots[testDNS]); e == nil || !a.Ready() {
		t.Fatal("torn adoption did not retain last good")
	}
	a.Close()
	if a.Ready() {
		t.Fatal("closed source still ready")
	}
	if e = doctorACME(c, acmeTestOrigins(t, testDNS)); e == nil {
		t.Fatal("doctor accepted inconsistent stored generation")
	}
	again, e := newACME(c, acmeTestOrigins(t, testDNS), true)
	tlsOK(t, e)
	wrong.Generation = 3
	put(again, fastcert.CollBundles, wrong)
	tlsOK(t, again.adopt(t.Context(), again.slots[testDNS]))
	if !again.Ready() {
		t.Fatal("failed to restore persisted adopted certificate")
	}
	again.Close()
	tlsOK(t, doctorACME(c, acmeTestOrigins(t, testDNS)))
	filepath.WalkDir(c.ACME.StateDir, func(p string, d os.DirEntry, e error) error {
		tlsOK(t, e)
		if !d.IsDir() {
			raw, e := os.ReadFile(p)
			tlsOK(t, e)
			if bytes.Contains(raw, []byte("PRIVATE KEY")) || bytes.Contains(raw, []byte(testDNS)) {
				t.Fatalf("unsealed record in %s", p)
			}
		}
		return nil
	})
	bogus := make([]byte, 32)
	_, e = rand.Read(bogus)
	tlsOK(t, e)
	c.ACME.SealKeyFile = tlsFile(t, filepath.Join(t.TempDir(), "other"), bogus)
	if e = doctorACME(c, acmeTestOrigins(t, testDNS)); e == nil {
		t.Fatal("wrong seal key accepted")
	}
}

type captureChallenge struct {
	target fastcert.DNSTarget
	err    error
}

func (d *captureChallenge) Present(_ context.Context, t fastcert.DNSTarget) error {
	d.target = t
	return d.err
}
func (d *captureChallenge) CleanUp(_ context.Context, t fastcert.DNSTarget) error {
	d.target = t
	return d.err
}
func TestACMEDNSAdapter(t *testing.T) {
	driver := &captureChallenge{}
	guard := servingDNSDriver{driver}
	tgt := fastcert.DNSTarget{FQDN: "_acme-challenge.control.example.test.", Value: "fixture-token", Zone: "example.test", TTL: 60}
	tlsOK(t, guard.Present(t.Context(), tgt))
	if driver.target.TTL != 600 || driver.target.Value != tgt.Value || driver.target.Zone != tgt.Zone {
		t.Fatal("invalid publication")
	}
	tlsOK(t, guard.CleanUp(t.Context(), tgt))
	if driver.target.FQDN != tgt.FQDN || driver.target.Value != tgt.Value {
		t.Fatal("cleanup changed TXT identity")
	}
	driver.err = errors.New("upstream credential=must-not-appear")
	for _, e := range []error{guard.Present(t.Context(), tgt), guard.CleanUp(t.Context(), tgt)} {
		if e == nil || strings.Contains(e.Error(), "credential") {
			t.Fatal("provider error leaked")
		}
	}
}
func TestACMEDNSCredentialsBySelectedBuild(t *testing.T) {
	c, _ := localACMEFixture(t)
	a := c.ACME
	a.Challenge = "dns-01"
	a.DNSZone = "example.test"
	a.DNSCredentialsFile = filepath.Join(t.TempDir(), "dns")
	for _, tc := range []struct{ name, body string }{{"cloudflare", `{"api_token":"fixture"}`}, {"tencentcloud", `{"secret_id":"fixture-id","secret_key":"fixture-key"}`}} {
		a.DNSProvider = tc.name
		tlsOK(t, os.WriteFile(a.DNSCredentialsFile, []byte(tc.body), 0600))
		built := supportedServingDNS(tc.name)
		if !built {
			if validateACME(c, acmeTestOrigins(t, testDNS)) == nil {
				t.Fatal("accepted DNS driver without compiled support")
			}
			continue
		}
		tlsOK(t, validateACME(c, acmeTestOrigins(t, testDNS)))
		if _, e := a.dnsDriver(); e != nil {
			t.Fatal(e)
		}
		for _, bad := range []string{"{}", tc.body + " {}", `{"secret_key":"x","secret_key":"y"}`, `{"ignored":"must-not-appear"}`} {
			tlsOK(t, os.WriteFile(a.DNSCredentialsFile, []byte(bad), 0600))
			if _, e := a.dnsDriver(); e == nil || strings.Contains(e.Error(), "must-not-appear") {
				t.Fatal("accepted/leaked invalid credential file")
			}
		}
	}
}

// A different identifier in a dedicated state directory must never be adopted,
// overwritten, or renewed under a different host. This path cannot reach a CA.
func TestACMERejectForeignStateBeforeIssuance(t *testing.T) {
	c, _ := localACMEFixture(t)
	src, err := newACME(c, acmeTestOrigins(t, testDNS), true)
	tlsOK(t, err)
	_, err = src.m.UpsertCertificate(t.Context(), fastcert.CertificateRecord{
		ID: "another-certificate", Domains: []string{"other.example.test"},
		CA: fastcert.CACustom, CustomDirectoryURL: c.ACME.DirectoryURL, Enabled: true,
	})
	tlsOK(t, err)
	src.Close()

	if opened, err := openACME(t.Context(), c, acmeTestOrigins(t, testDNS)); err == nil {
		opened.Close()
		t.Fatal("ACME startup accepted unrelated persisted state")
	}
	// Reopening the storage proves the rejected startup released its ownership
	// and preserved the existing record.
	src, err = newACME(c, acmeTestOrigins(t, testDNS), true)
	tlsOK(t, err)
	defer src.Close()
	rows, err := src.m.ListCertificateRecords(t.Context())
	tlsOK(t, err)
	if len(rows) != 1 || rows[0].ID != "another-certificate" {
		t.Fatal("failed startup changed existing certificate identity")
	}
}

func TestACMEALPNConfigurationIsolated(t *testing.T) {
	c, _ := localACMEFixture(t)
	src, err := newACME(c, acmeTestOrigins(t, testDNS), true)
	tlsOK(t, err)
	defer src.Close()
	base := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"h2", "http/1.1"}, GetCertificate: src.GetCertificate}
	cfg := src.configureTLS(base)
	normal, err := cfg.GetConfigForClient(&tls.ClientHelloInfo{ServerName: testDNS, SupportedProtos: []string{"h2"}})
	tlsOK(t, err)
	if normal != nil {
		t.Fatal("ordinary handshake received challenge TLS config")
	}
	for _, hello := range []*tls.ClientHelloInfo{
		{ServerName: testDNS, SupportedProtos: []string{"h2", acmeALPN}},
		{ServerName: "other.example.test", SupportedProtos: []string{acmeALPN}},
		{SupportedProtos: []string{acmeALPN}},
	} {
		if _, err := cfg.GetConfigForClient(hello); err == nil {
			t.Fatal("unexpected challenge ALPN request permitted")
		}
	}
	challenge, err := cfg.GetConfigForClient(&tls.ClientHelloInfo{ServerName: testDNS, SupportedProtos: []string{acmeALPN}})
	tlsOK(t, err)
	if challenge == nil || !challenge.SessionTicketsDisabled || len(challenge.NextProtos) != 1 || challenge.NextProtos[0] != acmeALPN {
		t.Fatal("challenge TLS not isolated")
	}
}

func putACMEFixture(t *testing.T, src *acmeSource, cfg Config, ca *testTLSCA, host, id string, generation uint64, serial int64, duration time.Duration) fastcert.CertificateBundle {
	t.Helper()
	cert, key := ca.pairForHost(t, t.TempDir(), serial, host, time.Now().Add(duration))
	full, err := os.ReadFile(cert)
	tlsOK(t, err)
	pem, err := os.ReadFile(key)
	tlsOK(t, err)
	info, err := fastcert.InspectPEMBytes(full, time.Now())
	tlsOK(t, err)
	bundle := fastcert.CertificateBundle{Generation: generation, FullchainPEM: full, KeyPEM: pem, Info: info}
	rec := fastcert.CertificateRecord{ID: id, ConfigVersion: "fixture", IssuanceVersion: "fixture", Domains: []string{host}, CA: fastcert.CACustom, CustomDirectoryURL: cfg.ACME.DirectoryURL, CurrentGeneration: generation, CurrentInfo: info, Enabled: true, AutoRenew: true}
	for coll, v := range map[string]any{fastcert.CollCerts: rec, fastcert.CollBundles: bundle} {
		raw, err := json.Marshal(v)
		tlsOK(t, err)
		_, err = src.store.Put(t.Context(), objstore.Object{
			Key:  objstore.Key{Scope: objstore.DefaultScope, Kind: coll, Name: id},
			Data: raw,
		})
		tlsOK(t, err)
	}
	return bundle
}

// Each explicitly allowed DNS name has its own verified generation; cold,
// expired or unsuccessful slots never fall back to a different host.
func TestACMEMultipleDomainsIndependentAdoption(t *testing.T) {
	c, ca := localACMEFixture(t)
	const second = "other.example.test"
	o := acmeTestOrigins(t, testDNS, second)
	src, err := newACME(c, o, true)
	tlsOK(t, err)
	defer src.Close()
	if src.Ready() || src.ReadyFor(testDNS) || src.ReadyFor(second) {
		t.Fatal("cold source ready")
	}
	b1 := putACMEFixture(t, src, c, ca, testDNS, acmeCertID(testDNS), 1, 101, 48*time.Hour)
	tlsOK(t, src.adopt(t.Context(), src.slots[testDNS]))
	if !src.ReadyFor(testDNS) || src.ReadyFor(second) || src.Ready() {
		t.Fatal("readiness not scoped per host")
	}
	if _, err := src.GetCertificate(&tls.ClientHelloInfo{ServerName: second}); err == nil {
		t.Fatal("used alternate SAN as cross-slot fallback")
	}
	b2 := putACMEFixture(t, src, c, ca, second, acmeCertID(second), 1, 102, 48*time.Hour)
	tlsOK(t, src.adopt(t.Context(), src.slots[second]))
	if !src.Ready() {
		t.Fatal("both names must now be ready")
	}
	pair1, err := src.GetCertificate(&tls.ClientHelloInfo{ServerName: testDNS})
	tlsOK(t, err)
	pair2, err := src.GetCertificate(&tls.ClientHelloInfo{ServerName: second})
	tlsOK(t, err)
	if bytes.Equal(pair1.Certificate[0], pair2.Certificate[0]) || b1.Info.SHA256Fingerprint == b2.Info.SHA256Fingerprint {
		t.Fatal("distinct domains share one adopted cert")
	}
	// Neither stale reads nor different data under the same generation can
	// displace a verified generation. Genuine rollback uses a new generation.
	for i, generation := range []uint64{3, 2, 3} {
		putACMEFixture(t, src, c, ca, second, acmeCertID(second), generation, 110+int64(i), 48*time.Hour)
		err := src.adopt(t.Context(), src.slots[second])
		pair, getErr := src.GetCertificate(&tls.ClientHelloInfo{ServerName: second})
		tlsOK(t, getErr)
		if i == 0 {
			tlsOK(t, err)
			pair2 = pair
		} else if err == nil || pair != pair2 {
			t.Fatal("stale or conflicting generation displaced the active certificate")
		}
	}
	// A failed candidate for one slot cannot mutate the other; simulated expiry
	// is evaluated per slot and never reuses the other valid certificate.
	r := fastcert.DeployRequest{CertID: acmeCertID(testDNS), OperationID: "local-op", Generation: b2.Generation, Bundle: b2}
	if _, err := src.deploy(t.Context(), r); err == nil {
		t.Fatal("accepted another domain's valid certificate")
	}
	r.Bundle = b1
	r.Bundle.Info.SHA256Fingerprint = "bad"
	if _, err := src.deploy(t.Context(), r); err == nil {
		t.Fatal("accepted invalid candidate")
	}
	old := src.slots[testDNS].current.Load()
	expired := *old
	expired.end = time.Now().Add(-time.Second)
	src.slots[testDNS].current.Store(&expired)
	if src.ReadyFor(testDNS) || src.Ready() || !src.ReadyFor(second) {
		t.Fatal("expiry propagation crossed slot boundary")
	}
	if _, err := src.GetCertificate(&tls.ClientHelloInfo{ServerName: testDNS}); err == nil {
		t.Fatal("expired certificate fallback")
	}
	still, err := src.GetCertificate(&tls.ClientHelloInfo{ServerName: second})
	tlsOK(t, err)
	if still != pair2 {
		t.Fatal("unrelated ready certificate changed on failure")
	}
}

type rejectTestIssuer struct{ calls int }

func (f *rejectTestIssuer) Open(context.Context, fastcert.AccountInput, *http.Client) (fastcert.Session, error) {
	f.calls++
	return nil, errors.New("local test issuer rejected issuance")
}

// Disable removed names without destroying adopted data, and re-add them
// on the same deterministic IDs.
func TestACMEAllowlistEvolutionPreservesAndDisables(t *testing.T) {
	c, ca := localACMEFixture(t)
	const second = "other.example.test"
	both := acmeTestOrigins(t, testDNS, second)
	src, err := newACME(c, both, true)
	tlsOK(t, err)
	b1 := putACMEFixture(t, src, c, ca, testDNS, acmeCertID(testDNS), 1, 201, 48*time.Hour)
	b2 := putACMEFixture(t, src, c, ca, second, acmeCertID(second), 2, 202, 24*time.Hour)
	rows, err := src.resolveState(t.Context())
	tlsOK(t, err)
	tlsOK(t, src.configureState(t.Context(), *c.ACME, rows))
	if src.slots[testDNS].id != acmeCertID(testDNS) {
		t.Fatal("deterministic identity changed")
	}
	src.Close()
	only := acmeTestOrigins(t, testDNS)
	src, err = newACME(c, only, true)
	tlsOK(t, err)
	rows, err = src.resolveState(t.Context())
	tlsOK(t, err)
	tlsOK(t, src.configureState(t.Context(), *c.ACME, rows))
	removed, err := src.m.GetCertificateRecord(t.Context(), acmeCertID(second))
	tlsOK(t, err)
	if removed.Enabled || removed.AutoRenew || removed.CurrentGeneration != 2 {
		t.Fatal("removed domain was destroyed or still renewable")
	}
	// Disable is persisted before Manager.Start or any RenewDue call;
	// FastCert's renewal scheduler explicitly skips non-enabled records.
	first, err := src.m.GetCertificateRecord(t.Context(), acmeCertID(testDNS))
	tlsOK(t, err)
	if !first.Enabled || !first.AutoRenew || first.CurrentInfo.SHA256Fingerprint != b1.Info.SHA256Fingerprint {
		t.Fatal("remaining cert was changed")
	}
	if _, err := src.GetCertificate(&tls.ClientHelloInfo{ServerName: second}); err == nil {
		t.Fatal("removed SNI accepted")
	}
	b, err := src.m.GetBundle(t.Context(), removed.ID, false)
	tlsOK(t, err)
	if b.Info.SHA256Fingerprint != b2.Info.SHA256Fingerprint {
		t.Fatal("removed bundle changed")
	}
	// At the advanced fixture clock the removed certificate would be due,
	// while the remaining certificate is healthy. Exercise the real scheduler
	// on this encrypted state with a fake issuer; it must not request an order.
	kr := src.keyRing
	src.keyRing = nil // transfer keyring ownership to the offline scheduler check
	src.Close()
	defer kr.Close()
	rawStore, err := file.Open(c.ACME.StateDir, file.Options{})
	tlsOK(t, err)
	encStore, err := encrypted.Wrap(rawStore, encrypted.Policy{Scope: "fastcert/https", ProtectAll: true, Keys: kr})
	tlsOK(t, err)
	fake := &rejectTestIssuer{}
	now := time.Now().Add(23 * time.Hour)
	mgr, err := fastcert.New(fastcert.WithStore(encStore), fastcert.WithClock(func() time.Time { return now }), fastcert.WithIssuer(fake))
	tlsOK(t, err)
	renewed, err := mgr.RenewDue(t.Context())
	tlsOK(t, err)
	if renewed != 0 || fake.calls != 0 {
		t.Fatal("scheduler attempted renewal for a removed domain")
	}
	tlsOK(t, mgr.Shutdown(t.Context()))
	tlsOK(t, encStore.Close())
	tlsOK(t, rawStore.Close())

	reordered := acmeTestOrigins(t, second, testDNS)
	src, err = newACME(c, reordered, true)
	tlsOK(t, err)
	defer src.Close()
	rows, err = src.resolveState(t.Context())
	tlsOK(t, err)
	tlsOK(t, src.configureState(t.Context(), *c.ACME, rows))
	for _, host := range []string{testDNS, second} {
		tlsOK(t, src.adopt(t.Context(), src.slots[host]))
	}
	if !src.Ready() || src.slots[testDNS].id != acmeCertID(testDNS) || src.slots[second].id != acmeCertID(second) || src.slots[second].current.Load().generation != 2 {
		t.Fatal("reordering/readding changed stored identifiers")
	}
	rows, err = src.m.ListCertificateRecords(t.Context())
	tlsOK(t, err)
	if len(rows) != 2 || !slices.ContainsFunc(rows, func(r fastcert.CertificateRecord) bool { return r.ID == acmeCertID(second) && r.Enabled && r.AutoRenew }) {
		t.Fatal("restoration duplicated or failed to enable domain")
	}
}

// Exercise the exact challenge ingress policy including the HTTP/HTTPS port
// difference. Seed local challenge records directly; no CA or DNS is queried.
func TestACMEWhitelistHTTPAndALPN(t *testing.T) {
	c, _ := localACMEFixture(t)
	const second = "other.example.test"
	c.ACME.Challenge = "http-01"
	o := acmeTestOrigins(t, testDNS+":9443", second)
	src, err := newACME(c, o, true)
	tlsOK(t, err)
	defer src.Close()
	const token = "fixture-0123456789abcdef"
	for _, host := range []string{testDNS, second, "unlisted.example.test"} {
		// Keep token unique so validation cannot accidentally serve another
		// name's challenge. FastCert's own HTTP handler still checks name and token.
		tok := token + host
		// Domain dots are safe IDs for the manager's HTTP challenge.
		ch := map[string]any{"host": host, "key_auth": tok + ".fixture", "owner": "local-test", "expires": time.Now().Add(5 * time.Minute)}
		raw, err := json.Marshal(ch)
		tlsOK(t, err)
		_, err = src.store.Put(t.Context(), objstore.Object{
			Key:  objstore.Key{Scope: objstore.DefaultScope, Kind: fastcert.CollHTTP01, Name: tok},
			Data: raw,
		})
		tlsOK(t, err)
		for _, h := range []string{host, host + ":80", host + ":bad"} {
			req := httptest.NewRequest(http.MethodGet, "http://fixture"+fastcert.HTTP01Prefix+tok, nil)
			req.Host = h
			w := httptest.NewRecorder()
			src.http01Handler().ServeHTTP(w, req)
			want := http.StatusNotFound
			if host != "unlisted.example.test" && !strings.HasSuffix(h, ":bad") {
				want = http.StatusOK
			}
			if w.Code != want {
				t.Fatalf("challenge for host %s: got %d want %d", h, w.Code, want)
			}
		}
	}
	src.challenge = fastcert.ChallengeTLSALPN01
	cfg := src.configureTLS(&tls.Config{MinVersion: tls.VersionTLS12})
	for _, host := range []string{testDNS, second, "unlisted.example.test"} {
		got, err := cfg.GetConfigForClient(&tls.ClientHelloInfo{ServerName: host, SupportedProtos: []string{acmeALPN}})
		if (host == "unlisted.example.test" && err == nil) || (host != "unlisted.example.test" && (err != nil || got == nil)) {
			t.Fatalf("challenge ALPN whitelist for %s failed", host)
		}
	}
}

func TestACMEDNSZoneCoversAllDomains(t *testing.T) {
	c, _ := localACMEFixture(t)
	c.ACME.Challenge = fastcert.ChallengeDNS01
	c.ACME.DNSProvider = "cloudflare"
	c.ACME.DNSCredentialsFile = "/private/fixture/secret"
	c.ACME.DNSZone = "example.test"
	ok := acmeTestOrigins(t, testDNS, "other.example.test", "other.example.test:9443")
	built := supportedServingDNS("cloudflare")
	if err := validateACMESyntax(c, ok); built != (err == nil) {
		t.Fatal("expected compiled DNS driver and a single contained zone")
	}
	// Even when a provider was compiled, one origin outside the explicit
	// zone must prevent a startup that could otherwise send unexpected TXT
	// writes to a different domain.
	bad := acmeTestOrigins(t, testDNS, "foreign.test")
	if err := validateACMESyntax(c, bad); err == nil || !strings.Contains(err.Error(), "every ACME domain") {
		t.Fatal("accepted multi-zone certificate request or skipped zone validation")
	}
}

func TestACMERejectForeignIdentityAndIssuer(t *testing.T) {
	c, _ := localACMEFixture(t)
	for _, tc := range []struct {
		name, id, host, url string
		withCurrent         bool
	}{
		{"former single-host identity", "https-serving", testDNS, c.ACME.DirectoryURL, false},
		{"duplicate identity", "https-serving", testDNS, c.ACME.DirectoryURL, true},
		{"foreign issuer", acmeCertID("other.example.test"), "other.example.test", "https://other-ca.example.test/directory", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := *c.ACME
			cfg.StateDir = t.TempDir()
			// Ensure the fixture has the same strict state ownership/permissions.
			tlsOK(t, os.Chmod(cfg.StateDir, 0700))
			c := c
			c.ACME = &cfg
			o := acmeTestOrigins(t, testDNS, "other.example.test")
			src, err := newACME(c, o, true)
			tlsOK(t, err)
			defer src.Close()
			want := 1
			if tc.withCurrent {
				_, err = src.m.UpsertCertificate(t.Context(), fastcert.CertificateRecord{ID: acmeCertID(testDNS), Domains: []string{testDNS}, CA: fastcert.CACustom, CustomDirectoryURL: cfg.DirectoryURL, Enabled: true})
				tlsOK(t, err)
				want++
			}
			_, err = src.m.UpsertCertificate(t.Context(), fastcert.CertificateRecord{ID: tc.id, Domains: []string{tc.host}, CA: fastcert.CACustom, CustomDirectoryURL: tc.url, Enabled: true})
			tlsOK(t, err)
			if _, err := src.resolveState(t.Context()); err == nil {
				t.Fatal("foreign identity or issuer state accepted")
			}
			rows, err := src.m.ListCertificateRecords(t.Context())
			tlsOK(t, err)
			if len(rows) != want {
				t.Fatal("rejected state changed row count")
			}
			for _, r := range rows {
				if !r.Enabled {
					t.Fatal("rejected state altered record")
				}
			}
			if src.slots[testDNS].id != acmeCertID(testDNS) {
				t.Fatal("foreign identity rebound existing slot")
			}
			src.Close()
			// Doctor is the actual public read-only startup check; no CA call.
			if err := doctorACME(c, o); err == nil || !strings.Contains(err.Error(), "foreign") {
				t.Fatal("doctor did not reject foreign state", err)
			}
		})
	}
}
