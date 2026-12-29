//go:build fastcert_acme && unix

package https

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fastabc/fastcert"
)

type captureChallenge struct {
	target  fastcert.DNSTarget
	err     error
	prepare func(context.Context, fastcert.DNSTarget) (fastcert.DNSTarget, error)
}

func (d *captureChallenge) PrepareTarget(ctx context.Context, t fastcert.DNSTarget) (fastcert.DNSTarget, error) {
	return d.prepare(ctx, t)
}

func (d *captureChallenge) ExactCleanup() bool { return false }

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
	// Model a provider that selects the zone from an isolated resolver. The
	// host must forward the original target/context, preserve the selected
	// zone and normalize its TTL before the manager checkpoints the intent.
	driver.prepare = func(ctx context.Context, got fastcert.DNSTarget) (fastcert.DNSTarget, error) {
		if ctx != t.Context() || got.Zone != "" || got.FQDN != tgt.FQDN {
			t.Fatal("host changed the unresolved target or context")
		}
		got.Zone = tgt.Zone
		return got, nil
	}
	unresolved := tgt
	unresolved.Zone = ""
	prepared, err := guard.PrepareTarget(t.Context(), unresolved)
	tlsOK(t, err)
	if prepared.Zone != tgt.Zone || prepared.TTL != 600 || prepared.Value != tgt.Value {
		t.Fatal("host changed the prepared target or lost the discovered zone")
	}
	tlsOK(t, guard.Present(t.Context(), prepared))
	if driver.target.TTL != 600 || driver.target.Value != tgt.Value || driver.target.Zone != tgt.Zone {
		t.Fatal("invalid publication")
	}
	tlsOK(t, guard.CleanUp(t.Context(), tgt))
	if driver.target.FQDN != tgt.FQDN || driver.target.Value != tgt.Value {
		t.Fatal("cleanup changed TXT identity")
	}
	driver.err = errors.New("upstream credential=must-not-appear")
	driver.prepare = func(ctx context.Context, got fastcert.DNSTarget) (fastcert.DNSTarget, error) {
		return fastcert.DNSTarget{}, driver.err
	}
	_, prepareErr := guard.PrepareTarget(t.Context(), unresolved)
	for _, e := range []error{prepareErr, guard.Present(t.Context(), tgt), guard.CleanUp(t.Context(), tgt)} {
		if e == nil || strings.Contains(e.Error(), "credential") {
			t.Fatal("provider error leaked")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := guard.PrepareTarget(ctx, unresolved); !errors.Is(err, context.Canceled) {
		t.Fatal("host lost discovery cancellation")
	}
}

func TestACMEALPNConfigurationIsolated(t *testing.T) {
	c, _ := localACMEFixture(t)
	src, err := newACME(c, testOrigins(t, testDNS), true)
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

// Exercise the exact challenge ingress policy including the HTTP/HTTPS port
// difference. Seed local challenge records directly; no CA or DNS is queried.
func TestACMEWhitelistHTTPAndALPN(t *testing.T) {
	c, _ := localACMEFixture(t)
	const second = "other.example.test"
	c.ACME.Challenge = "http-01"
	o := testOrigins(t, testDNS+":9443", second)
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
		putACMEState(t, src, fastcert.CollHTTP01, tok, ch)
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
