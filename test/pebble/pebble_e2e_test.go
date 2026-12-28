package pebble_test

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fastabc/fastcert"
	clibdns "github.com/fastabc/fastcert/dns/libdns"
	"github.com/fastabc/fastcert/dns/prop"
	"github.com/fastabc/fastcert/issuer/acmex"
	"github.com/fastabc/fastcert/ondemand"
	"github.com/fastabc/fastcert/publisher"
	"github.com/fastabc/fastkit/cryptox"
	"github.com/fastabc/fastkit/netx/ssrf"
	"github.com/fastabc/fastkit/objstore/encrypted"
	"github.com/fastabc/fastkit/objstore/file"
	"github.com/fastabc/fastkit/tlsstore"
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

func TestPebbleHTTP01AndPersistenceRenewal(t *testing.T) {
	httpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer httpLn.Close()
	httpPort := httpLn.Addr().(*net.TCPAddr).Port

	dnsSrv := startAuthDNS(t, "example.test")
	var newOrderCount atomic.Int32
	dirURL, dirRoots, issuedRoots := embedPebble(t, httpPort, 0, dnsSrv.udpAddr, func(r *http.Request) {
		if r.Method == http.MethodPost && strings.Contains(r.URL.Path, "order-plz") {
			newOrderCount.Add(1)
		}
	})

	var key [32]byte
	_, _ = rand.Read(key[:])
	kr, err := cryptox.NewStaticKeyRing("k1", map[string][32]byte{"k1": key})
	if err != nil {
		t.Fatal(err)
	}
	defer kr.Close()

	stateDir := filepath.Join(t.TempDir(), "state")
	rawStore, err := file.Open(stateDir, file.Options{})
	if err != nil {
		t.Fatal(err)
	}
	store, err := encrypted.Wrap(rawStore, encrypted.Policy{Scope: "fastcert/pebble", ProtectAll: true, Keys: kr})
	if err != nil {
		_ = rawStore.Close()
		t.Fatal(err)
	}
	mgr, err := fastcert.New(
		fastcert.WithStore(store),
		fastcert.WithIssuer(acmex.NewIssuer()),
		fastcert.WithTrustedRoots(dirRoots),
		fastcert.WithAllowLoopbackCA(true),
		fastcert.WithPollInterval(50*time.Millisecond),
	)
	if err != nil {
		_ = store.Close()
		_ = rawStore.Close()
		t.Fatal(err)
	}

	var activeHandler atomic.Pointer[http.Handler]
	h1 := mgr.HTTP01Handler()
	activeHandler.Store(&h1)
	httpSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		(*activeHandler.Load()).ServeHTTP(w, r)
	})}
	go func() { _ = httpSrv.Serve(httpLn) }()
	t.Cleanup(func() { _ = httpSrv.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, err = mgr.UpsertCertificate(ctx, fastcert.CertificateRecord{
		ID:                 "http-cert",
		Domains:            []string{"edge.example.test"},
		CA:                 fastcert.CACustom,
		CustomDirectoryURL: dirURL,
		Email:              "ops@example.test",
		ChallengeType:      fastcert.ChallengeHTTP01,
		KeyType:            fastcert.KeyTypeEC256,
		Enabled:            true,
	})
	if err != nil {
		t.Fatal(err)
	}
	op, err := mgr.Issue(ctx, "http-cert", fastcert.IssueOptions{})
	if err != nil || op.State != fastcert.StateAdopted || op.Generation != 1 {
		t.Fatalf("initial HTTP-01 issue failed: op=%+v err=%v", op, err)
	}
	cert, err := mgr.GetCertificate(&tls.ClientHelloInfo{ServerName: "edge.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	verifyChain(t, cert, "edge.example.test", issuedRoots)

	// Publish to both VersionedPublisher and FlatPublisher.
	b1, err := mgr.GetBundle(ctx, "http-cert", true)
	if err != nil {
		t.Fatal(err)
	}
	pubBase := t.TempDir()
	vp, err := publisher.NewVersionedPublisher([]string{pubBase}, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vp.Publish(ctx, pubBase, "http-cert", b1); err != nil {
		t.Fatalf("VersionedPublisher v1: %v", err)
	}
	flatBase := t.TempDir()
	fp, err := publisher.NewFlatPublisher(flatBase, nil)
	if err != nil {
		t.Fatal(err)
	}
	rev1, err := fp.ExportCertificate(ctx, "edge.example.test", b1.FullchainPEM, b1.KeyPEM)
	if err != nil {
		t.Fatalf("FlatPublisher v1: %v", err)
	}

	// Recreate fresh Manager over the same encrypted objstore/file and verify zero new CA orders.
	ordersBeforeRestart := newOrderCount.Load()
	if err := mgr.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := rawStore.Close(); err != nil {
		t.Fatal(err)
	}
	rawStore2, err := file.Open(stateDir, file.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer rawStore2.Close()
	store2, err := encrypted.Wrap(rawStore2, encrypted.Policy{Scope: "fastcert/pebble", ProtectAll: true, Keys: kr})
	if err != nil {
		t.Fatal(err)
	}
	defer store2.Close()
	mgr2, err := fastcert.New(
		fastcert.WithStore(store2),
		fastcert.WithIssuer(acmex.NewIssuer()),
		fastcert.WithTrustedRoots(dirRoots),
		fastcert.WithAllowLoopbackCA(true),
		fastcert.WithPollInterval(50*time.Millisecond),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer mgr2.Shutdown(context.Background())
	h2 := mgr2.HTTP01Handler()
	activeHandler.Store(&h2)
	if err := mgr2.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	reloaded, err := mgr2.GetCertificate(&tls.ClientHelloInfo{ServerName: "edge.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	verifyChain(t, reloaded, "edge.example.test", issuedRoots)
	if newOrderCount.Load() != ordersBeforeRestart {
		t.Fatalf("expected 0 new CA orders after restart, got %d -> %d", ordersBeforeRestart, newOrderCount.Load())
	}

	// Renew and verify generation 1 -> 2 and updated publishers.
	op2, err := mgr2.Issue(ctx, "http-cert", fastcert.IssueOptions{Force: true, Purpose: "renew"})
	if err != nil || op2.Generation != 2 {
		t.Fatalf("renewal failed: op=%+v err=%v", op2, err)
	}
	b2, _ := mgr2.GetBundle(ctx, "http-cert", true)
	if _, err := vp.Publish(ctx, pubBase, "http-cert", b2); err != nil {
		t.Fatalf("VersionedPublisher v2: %v", err)
	}
	rev2, err := fp.ExportCertificate(ctx, "edge.example.test", b2.FullchainPEM, b2.KeyPEM)
	if err != nil || rev2 == rev1 {
		t.Fatalf("expected flat revision to update: rev1=%s rev2=%s err=%v", rev1, rev2, err)
	}
	if _, err := os.ReadFile(filepath.Join(pubBase, "http-cert", "current", "fullchain.pem")); err != nil {
		t.Fatalf("expected current/fullchain.pem: %v", err)
	}
}

func TestPebbleTLSALPN01(t *testing.T) {
	tlsLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tlsLn.Close()
	tlsPort := tlsLn.Addr().(*net.TCPAddr).Port

	dnsSrv := startAuthDNS(t, "example.test")
	dirURL, dirRoots, issuedRoots := embedPebble(t, 0, tlsPort, dnsSrv.udpAddr, nil)

	mgr, err := fastcert.New(
		fastcert.WithIssuer(acmex.NewIssuer()),
		fastcert.WithTrustedRoots(dirRoots),
		fastcert.WithAllowLoopbackCA(true),
		fastcert.WithTLSALPNEnabled(true),
		fastcert.WithPollInterval(50*time.Millisecond),
	)
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg := tlsstore.InstallACMEHandshake(&tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: mgr.GetCertificate,
	}, mgr.ACMEChallenge)
	srv := tls.NewListener(tlsLn, tlsCfg)
	go func() {
		for {
			conn, err := srv.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
			}(conn)
		}
	}()
	t.Cleanup(func() { _ = srv.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, err = mgr.UpsertCertificate(ctx, fastcert.CertificateRecord{
		ID:                 "alpn-cert",
		Domains:            []string{"alpn.example.test"},
		CA:                 fastcert.CACustom,
		CustomDirectoryURL: dirURL,
		Email:              "ops@example.test",
		ChallengeType:      fastcert.ChallengeTLSALPN01,
		KeyType:            fastcert.KeyTypeEC256,
		Enabled:            true,
	})
	if err != nil {
		t.Fatal(err)
	}
	op, err := mgr.Issue(ctx, "alpn-cert", fastcert.IssueOptions{})
	if err != nil || op.State != fastcert.StateAdopted {
		t.Fatalf("TLS-ALPN-01 failed: op=%+v err=%v", op, err)
	}
	cert, err := mgr.GetCertificate(&tls.ClientHelloInfo{ServerName: "alpn.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	verifyChain(t, cert, "alpn.example.test", issuedRoots)
}

func TestPebbleDNS01WildcardMultiSANSingleOrder(t *testing.T) {
	dnsSrv := startAuthDNS(t, "example.test")
	// Pre-seed unrelated TXT record sharing the exact same _acme-challenge owner name.
	dnsSrv.seedTXT("_acme-challenge.app.example.test.", "v=spf1 -all")

	var newOrderCount atomic.Int32
	dirURL, dirRoots, issuedRoots := embedPebble(t, 0, 0, dnsSrv.udpAddr, func(r *http.Request) {
		if r.Method == http.MethodPost && strings.Contains(r.URL.Path, "order-plz") {
			newOrderCount.Add(1)
		}
	})

	propagator := prop.New(prop.WithAllowLoopbackResolvers(true), prop.WithQueryTimeout(2*time.Second))
	mgr, err := fastcert.New(
		fastcert.WithIssuer(acmex.NewIssuer()),
		fastcert.WithDNSPropagator(propagator),
		fastcert.WithTrustedRoots(dirRoots),
		fastcert.WithAllowLoopbackCA(true),
		fastcert.WithPollInterval(50*time.Millisecond),
	)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, err = mgr.UpdateSettings(ctx, fastcert.Settings{
		PropagationMode:           fastcert.DNSPropagationAuthoritativeOnly,
		PropagationTimeoutSeconds: 10,
		PollingIntervalSeconds:    1,
		RecursiveNameservers:      []string{dnsSrv.udpAddr},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.RegisterDNSProviderFactory("memdns", func(map[string]string) (fastcert.DNSProvider, error) {
		return clibdns.NewProvider(dnsSrv, clibdns.WithZone("example.test."))
	}); err != nil {
		t.Fatal(err)
	}

	_, err = mgr.UpsertCertificate(ctx, fastcert.CertificateRecord{
		ID:                 "multi-san",
		Domains:            []string{"*.app.example.test", "app.example.test", "api.app.example.test"},
		CA:                 fastcert.CACustom,
		CustomDirectoryURL: dirURL,
		Email:              "ops@example.test",
		ChallengeType:      fastcert.ChallengeDNS01,
		DNSProvider:        "memdns",
		DNSZone:            "example.test",
		KeyType:            fastcert.KeyTypeEC256,
		Enabled:            true,
	})
	if err != nil {
		t.Fatal(err)
	}
	op, err := mgr.Issue(ctx, "multi-san", fastcert.IssueOptions{})
	if err != nil || op.State != fastcert.StateAdopted {
		t.Fatalf("DNS-01 multi-SAN failed: op=%+v err=%v", op, err)
	}
	if got := newOrderCount.Load(); got != 1 {
		t.Fatalf("expected exactly 1 ACME order for multi-SAN cert, got %d", got)
	}
	cert, err := mgr.GetCertificate(&tls.ClientHelloInfo{ServerName: "sub.app.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"app.example.test", "api.app.example.test", "sub.app.example.test"} {
		verifyChain(t, cert, host, issuedRoots)
	}
	remaining := dnsSrv.values("_acme-challenge.app.example.test.")
	if len(remaining) != 1 || remaining[0] != "v=spf1 -all" {
		t.Fatalf("expected seeded TXT preserved and ACME TXTs removed, got %+v", remaining)
	}
}

func TestPebbleOnDemandSingleflightE2E(t *testing.T) {
	httpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer httpLn.Close()
	httpPort := httpLn.Addr().(*net.TCPAddr).Port

	dnsSrv := startAuthDNS(t, "example.test")
	var newOrderCount atomic.Int32
	dirURL, dirRoots, issuedRoots := embedPebble(t, httpPort, 0, dnsSrv.udpAddr, func(r *http.Request) {
		if r.Method == http.MethodPost && strings.Contains(r.URL.Path, "order-plz") {
			newOrderCount.Add(1)
		}
	})

	askSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("domain") == "tenant.example.test" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer askSrv.Close()

	mgr, err := fastcert.New(
		fastcert.WithIssuer(acmex.NewIssuer()),
		fastcert.WithTrustedRoots(dirRoots),
		fastcert.WithAllowLoopbackCA(true),
		fastcert.WithPollInterval(50*time.Millisecond),
	)
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := &http.Server{Handler: mgr.HTTP01Handler()}
	go func() { _ = httpSrv.Serve(httpLn) }()
	t.Cleanup(func() { _ = httpSrv.Close() })

	ctrl, err := ondemand.New(ondemand.Config{
		AskURL:    askSrv.URL,
		AskPolicy: ssrf.Policy{AllowLoopback: true, AllowPlainHTTP: true},
		LookupExisting: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			return mgr.LookupCertificate(h)
		},
		Issue: func(ctx context.Context, host string) (*tls.Certificate, error) {
			id := strings.ReplaceAll(host, ".", "-")
			if _, err := mgr.UpsertCertificate(ctx, fastcert.CertificateRecord{
				ID:                 id,
				Domains:            []string{host},
				CA:                 fastcert.CACustom,
				CustomDirectoryURL: dirURL,
				Email:              "ops@example.test",
				ChallengeType:      fastcert.ChallengeHTTP01,
				AutoRenew:          true,
				Enabled:            true,
			}); err != nil {
				return nil, err
			}
			if _, err := mgr.Issue(ctx, id, fastcert.IssueOptions{Trigger: "ondemand"}); err != nil {
				return nil, err
			}
			return mgr.GetCertificate(&tls.ClientHelloInfo{ServerName: host})
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cert, err := ctrl.GetCertificate(&tls.ClientHelloInfo{ServerName: "tenant.example.test"})
			if err != nil {
				t.Errorf("GetCertificate allowed: %v", err)
				return
			}
			verifyChain(t, cert, "tenant.example.test", issuedRoots)
		}()
	}
	wg.Wait()
	if got := newOrderCount.Load(); got != 1 {
		t.Fatalf("expected exactly 1 on-demand order across 5 concurrent handshakes, got %d", got)
	}

	if _, err := ctrl.GetCertificate(&tls.ClientHelloInfo{ServerName: "denied.example.test"}); !errors.Is(err, ondemand.ErrDenied) {
		t.Fatalf("expected ErrDenied for unapproved host, got %v", err)
	}
}
