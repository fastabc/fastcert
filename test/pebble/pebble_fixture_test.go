package pebble_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/issuer/acmex"
	"github.com/fastabc/fastkit/cryptox"
	"github.com/fastabc/fastkit/objstore/encrypted"
	"github.com/fastabc/fastkit/objstore/file"
	pebbleca "github.com/letsencrypt/pebble/v2/ca"
	pebbledb "github.com/letsencrypt/pebble/v2/db"
	pebbleva "github.com/letsencrypt/pebble/v2/va"
	pebblewfe "github.com/letsencrypt/pebble/v2/wfe"
	"github.com/libdns/libdns"
	"github.com/miekg/dns"
)

type testLogWriter struct{ t *testing.T }

func (w testLogWriter) Write(p []byte) (int, error) {
	w.t.Logf("%s", strings.TrimSpace(string(p)))
	return len(p), nil
}

type authDNSServer struct {
	mu      sync.Mutex
	txt     map[string][]string
	udpAddr string
}

func startAuthDNS(t *testing.T, zone string) *authDNSServer {
	t.Helper()
	zone = dns.Fqdn(strings.ToLower(zone))
	s := &authDNSServer{txt: make(map[string][]string)}

	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("auth dns udp listen: %v", err)
	}
	s.udpAddr = pc.LocalAddr().String()
	tcpLn, err := net.Listen("tcp4", s.udpAddr)
	if err != nil {
		_ = pc.Close()
		t.Fatalf("auth dns tcp listen: %v", err)
	}

	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		for _, q := range r.Question {
			qname := strings.ToLower(dns.Fqdn(q.Name))
			switch q.Qtype {
			case dns.TypeA:
				if rr, err := dns.NewRR(qname + " 5 IN A 127.0.0.1"); err == nil {
					m.Answer = append(m.Answer, rr)
				}
			case dns.TypeSOA:
				if rr, err := dns.NewRR(zone + " 5 IN SOA ns1." + zone + " hostmaster." + zone + " 1 60 60 60 60"); err == nil {
					m.Answer = append(m.Answer, rr)
				}
			case dns.TypeNS:
				if rr, err := dns.NewRR(zone + " 5 IN NS ns1." + zone); err == nil {
					m.Answer = append(m.Answer, rr)
				}
			case dns.TypeTXT:
				s.mu.Lock()
				vals := slices.Clone(s.txt[qname])
				s.mu.Unlock()
				for _, v := range vals {
					if rr, err := dns.NewRR(qname + ` 5 IN TXT "` + v + `"`); err == nil {
						m.Answer = append(m.Answer, rr)
					}
				}
			}
		}
		_ = w.WriteMsg(m)
	})
	udpSrv := &dns.Server{PacketConn: pc, Handler: mux}
	tcpSrv := &dns.Server{Listener: tcpLn, Handler: mux}
	go func() { _ = udpSrv.ActivateAndServe() }()
	go func() { _ = tcpSrv.ActivateAndServe() }()
	t.Cleanup(func() {
		_ = udpSrv.Shutdown()
		_ = tcpSrv.Shutdown()
	})
	return s
}

func (s *authDNSServer) AppendRecords(_ context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range recs {
		txt, ok := r.(libdns.TXT)
		if !ok {
			continue
		}
		fqdn := strings.ToLower(dns.Fqdn(libdns.AbsoluteName(txt.Name, zone)))
		s.txt[fqdn] = append(s.txt[fqdn], txt.Text)
	}
	return recs, nil
}

func (s *authDNSServer) DeleteRecords(_ context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range recs {
		txt, ok := r.(libdns.TXT)
		if !ok {
			continue
		}
		fqdn := strings.ToLower(dns.Fqdn(libdns.AbsoluteName(txt.Name, zone)))
		s.txt[fqdn] = slices.DeleteFunc(s.txt[fqdn], func(cur string) bool { return cur == txt.Text })
	}
	return recs, nil
}

func (s *authDNSServer) seedTXT(fqdn, value string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := strings.ToLower(dns.Fqdn(fqdn))
	s.txt[k] = append(s.txt[k], value)
}

func (s *authDNSServer) values(fqdn string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.txt[strings.ToLower(dns.Fqdn(fqdn))])
}

// Count successful CA creations, not transport attempts: Pebble can return a
// badNonce and the client can legitimately retry the identical newOrder.
type creationObserver struct {
	http.ResponseWriter
	onCreated func()
}

func (w *creationObserver) WriteHeader(status int) {
	if status == http.StatusCreated && w.onCreated != nil {
		w.onCreated()
		w.onCreated = nil
	}
	w.ResponseWriter.WriteHeader(status)
}

func embedPebble(t *testing.T, httpPort, tlsPort int, dnsAddr string, observe func(*http.Request)) (dirURL string, dirRoots, issuedRoots *x509.CertPool) {
	t.Helper()
	t.Setenv("PEBBLE_VA_NOSLEEP", "1")
	logger := log.New(testLogWriter{t}, "pebble ", 0)
	db := pebbledb.NewMemoryStore()
	ca := pebbleca.New(logger, db, "", "ecdsa", 0, 1, map[string]pebbleca.Profile{
		"default":    {Description: "default", ValidityPeriod: 0},
		"shortlived": {Description: "shortlived", ValidityPeriod: 6 * 24 * 3600},
		"tlsserver":  {Description: "tlsserver", ValidityPeriod: 90 * 24 * 3600},
	})
	va := pebbleva.New(logger, httpPort, tlsPort, false, dnsAddr, db)
	wfe := pebblewfe.New(logger, db, va, ca, []string{"pebble"}, false, false, 0, 0)
	handler := wfe.Handler()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if observe != nil {
			w = &creationObserver{ResponseWriter: w, onCreated: func() { observe(r) }}
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)

	dirRoots = x509.NewCertPool()
	dirRoots.AddCert(srv.Certificate())
	issuedRoots = x509.NewCertPool()
	issuedRoots.AddCert(ca.GetRootCert(0).Cert)
	return srv.URL + pebblewfe.DirectoryPath, dirRoots, issuedRoots
}

func verifyChain(t *testing.T, cert *tls.Certificate, host string, roots *x509.CertPool) {
	t.Helper()
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	inter := x509.NewCertPool()
	for _, raw := range cert.Certificate[1:] {
		if ic, err := x509.ParseCertificate(raw); err == nil {
			inter.AddCert(ic)
		}
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		DNSName:       host,
		Roots:         roots,
		Intermediates: inter,
	}); err != nil {
		t.Fatalf("verify cert for %s: %v", host, err)
	}
}

func reserveFreeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func writeCertPoolPEM(t *testing.T, cert *x509.Certificate) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "pebble-ca.pem")
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatalf("write ca pem: %v", err)
	}
	return p
}

func buildCLIBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "fastcert")
	cmd := exec.Command("go", "build", "-tags", "fastcert_lite", "-o", bin, ".")
	cmd.Dir = filepath.Join("..", "..", "cmd", "fastcert")
	// Inherit the test runner’s module selection: the CLI must use the same
	// candidate SDK as this integration test. Release gates explicitly set GOWORK=off.
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build cmd/fastcert failed: %v\n%s", err, string(out))
	}
	return bin
}

// countNewOrders returns an embedPebble observer counting created ACME orders.
func countNewOrders() (*atomic.Int32, func(*http.Request)) {
	var n atomic.Int32
	return &n, func(r *http.Request) {
		if r.Method == http.MethodPost && strings.Contains(r.URL.Path, "order-plz") {
			n.Add(1)
		}
	}
}

// newPebbleManager builds a Manager that trusts the embedded Pebble directory.
func newPebbleManager(roots *x509.CertPool, opts ...fastcert.Option) (*fastcert.Manager, error) {
	return fastcert.New(append([]fastcert.Option{
		fastcert.WithIssuer(acmex.NewIssuer()),
		fastcert.WithTrustedRoots(roots),
		fastcert.WithAllowLoopbackCA(true),
		fastcert.WithPollInterval(50 * time.Millisecond),
	}, opts...)...)
}

// pebbleRecord is an enabled EC256 certificate ordered from the Pebble directory.
func pebbleRecord(id, dirURL, challenge string, domains ...string) fastcert.CertificateRecord {
	return fastcert.CertificateRecord{
		ID:                 id,
		Domains:            domains,
		CA:                 fastcert.CACustom,
		CustomDirectoryURL: dirURL,
		Email:              "ops@example.test",
		ChallengeType:      challenge,
		KeyType:            fastcert.KeyTypeEC256,
		Enabled:            true,
	}
}

// openPebbleState opens the encrypted file store used by persistence tests.
func openPebbleState(t *testing.T, stateDir string, kr cryptox.KeyRing) (*file.Store, *encrypted.Store) {
	t.Helper()
	rawStore, err := file.Open(stateDir, file.Options{})
	if err != nil {
		t.Fatal(err)
	}
	store, err := encrypted.Wrap(rawStore, encrypted.Policy{Scope: "fastcert/pebble", ProtectAll: true, Keys: kr})
	if err != nil {
		_ = rawStore.Close()
		t.Fatal(err)
	}
	return rawStore, store
}
