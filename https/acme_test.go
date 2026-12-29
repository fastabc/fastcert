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

// acmeFixtureBundle issues a local leaf for host and returns it as a bundle.
func acmeFixtureBundle(t *testing.T, ca *testTLSCA, host string, generation uint64, serial int64, duration time.Duration) fastcert.CertificateBundle {
	t.Helper()
	cert, key := ca.pairForHost(t, t.TempDir(), serial, host, time.Now().Add(duration))
	full, err := os.ReadFile(cert)
	tlsOK(t, err)
	pem, err := os.ReadFile(key)
	tlsOK(t, err)
	info, err := fastcert.InspectPEMBytes(full, time.Now())
	tlsOK(t, err)
	return fastcert.CertificateBundle{Generation: generation, FullchainPEM: full, KeyPEM: pem, Info: info}
}

// putACMEState writes v as a JSON row through the source's encrypted store.
func putACMEState(t *testing.T, src *acmeSource, coll, name string, v any) {
	t.Helper()
	raw, err := json.Marshal(v)
	tlsOK(t, err)
	_, err = src.store.Put(t.Context(), objstore.Object{
		Key:  objstore.Key{Scope: objstore.DefaultScope, Kind: coll, Name: name},
		Data: raw,
	})
	tlsOK(t, err)
}

func putACMEFixture(t *testing.T, src *acmeSource, cfg Config, ca *testTLSCA, host, id string, generation uint64, serial int64, duration time.Duration) fastcert.CertificateBundle {
	t.Helper()
	bundle := acmeFixtureBundle(t, ca, host, generation, serial, duration)
	rec := fastcert.CertificateRecord{ID: id, ConfigVersion: "fixture", IssuanceVersion: "fixture", Domains: []string{host}, CA: fastcert.CACustom, CustomDirectoryURL: cfg.ACME.DirectoryURL, CurrentGeneration: generation, CurrentInfo: bundle.Info, Enabled: true, AutoRenew: true}
	putACMEState(t, src, fastcert.CollCerts, id, rec)
	putACMEState(t, src, fastcert.CollBundles, id, bundle)
	return bundle
}

func TestACMEAdoptionSealedPersistenceAndSingleWriter(t *testing.T) {
	c, ca := localACMEFixture(t)
	a, e := newACME(c, testOrigins(t, testDNS), true)
	tlsOK(t, e)
	defer a.Close()
	if duplicate, e := newACME(c, testOrigins(t, testDNS), true); e == nil {
		duplicate.Close()
		t.Fatal("second writer acquired state")
	}
	if a.Ready() {
		t.Fatal("cold start served a fallback")
	}
	b := acmeFixtureBundle(t, ca, testDNS, 1, 123, 48*time.Hour)
	info := b.Info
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
		putACMEState(t, src, coll, acmeCertID(testDNS), v)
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
	if e = doctorACME(c, testOrigins(t, testDNS)); e == nil {
		t.Fatal("doctor accepted inconsistent stored generation")
	}
	again, e := newACME(c, testOrigins(t, testDNS), true)
	tlsOK(t, e)
	wrong.Generation = 3
	put(again, fastcert.CollBundles, wrong)
	tlsOK(t, again.adopt(t.Context(), again.slots[testDNS]))
	if !again.Ready() {
		t.Fatal("failed to restore persisted adopted certificate")
	}
	again.Close()
	tlsOK(t, doctorACME(c, testOrigins(t, testDNS)))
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
	if e = doctorACME(c, testOrigins(t, testDNS)); e == nil {
		t.Fatal("wrong seal key accepted")
	}
}

// Doctor reads a point-in-time encrypted snapshot. Even with a live writer,
// a renewal becomes observable only to a newly opened diagnostic reader.
func TestACMEDoctorSnapshotAcrossRenewal(t *testing.T) {
	c, ca := localACMEFixture(t)
	origins := testOrigins(t, testDNS)
	open := func(serving bool) *acmeSource {
		t.Helper()
		src, err := newACME(c, origins, serving)
		tlsOK(t, err)
		t.Cleanup(src.Close)
		return src
	}
	assertGeneration := func(src *acmeSource, want fastcert.CertificateBundle) {
		t.Helper()
		slot := src.slots[testDNS]
		tlsOK(t, src.adopt(t.Context(), slot))
		got := slot.current.Load()
		if got == nil || got.generation != want.Generation || got.fingerprint != want.Info.SHA256Fingerprint {
			t.Fatalf("doctor did not observe the certificate for generation %d", want.Generation)
		}
	}
	writer := open(true)
	id := acmeCertID(testDNS)
	first := putACMEFixture(t, writer, c, ca, testDNS, id, 1, 201, 24*time.Hour)
	reader := open(false)
	second := putACMEFixture(t, writer, c, ca, testDNS, id, 2, 202, 48*time.Hour)

	// Reader has not yet loaded a TLS slot: observing generation 1 is a
	// property of the underlying snapshot, not a cached certificate.
	assertGeneration(reader, first)
	assertGeneration(open(false), second)
}

// A different identifier in a dedicated state directory must never be adopted,
// overwritten, or renewed under a different host. This path cannot reach a CA.
func TestACMERejectForeignStateBeforeIssuance(t *testing.T) {
	c, _ := localACMEFixture(t)
	src, err := newACME(c, testOrigins(t, testDNS), true)
	tlsOK(t, err)
	_, err = src.m.UpsertCertificate(t.Context(), fastcert.CertificateRecord{
		ID: "another-certificate", Domains: []string{"other.example.test"},
		CA: fastcert.CACustom, CustomDirectoryURL: c.ACME.DirectoryURL, Enabled: true,
	})
	tlsOK(t, err)
	src.Close()

	if opened, err := openACME(t.Context(), c, testOrigins(t, testDNS)); err == nil {
		opened.Close()
		t.Fatal("ACME startup accepted unrelated persisted state")
	}
	// Reopening the storage proves the rejected startup released its ownership
	// and preserved the existing record.
	src, err = newACME(c, testOrigins(t, testDNS), true)
	tlsOK(t, err)
	defer src.Close()
	rows, err := src.m.ListCertificateRecords(t.Context())
	tlsOK(t, err)
	if len(rows) != 1 || rows[0].ID != "another-certificate" {
		t.Fatal("failed startup changed existing certificate identity")
	}
}

// Each explicitly allowed DNS name has its own verified generation; cold,
// expired or unsuccessful slots never fall back to a different host.
func TestACMEMultipleDomainsIndependentAdoption(t *testing.T) {
	c, ca := localACMEFixture(t)
	const second = "other.example.test"
	o := testOrigins(t, testDNS, second)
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
	both := testOrigins(t, testDNS, second)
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
	only := testOrigins(t, testDNS)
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

	reordered := testOrigins(t, second, testDNS)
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

func TestACMERejectForeignIdentityAndIssuer(t *testing.T) {
	c, _ := localACMEFixture(t)
	for _, tc := range []struct {
		name, id, host, url string
		withCurrent         bool
	}{
		{"non-canonical identity", "https-serving", testDNS, c.ACME.DirectoryURL, false},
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
			o := testOrigins(t, testDNS, "other.example.test")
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
