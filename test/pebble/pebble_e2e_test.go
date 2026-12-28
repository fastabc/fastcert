package pebble_test

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fastabc/fastcert"
	clibdns "github.com/fastabc/fastcert/dns/libdns"
	"github.com/fastabc/fastcert/dns/prop"
	"github.com/fastabc/fastcert/ondemand"
	"github.com/fastabc/fastcert/publisher"
	"github.com/fastabc/fastkit/cryptox"
	"github.com/fastabc/fastkit/netx/ssrf"
	"github.com/fastabc/fastkit/tlsstore"
)

func TestPebbleHTTP01AndPersistenceRenewal(t *testing.T) {
	httpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer httpLn.Close()
	httpPort := httpLn.Addr().(*net.TCPAddr).Port

	dnsSrv := startAuthDNS(t, "example.test")
	newOrderCount, observeOrders := countNewOrders()
	dirURL, dirRoots, issuedRoots := embedPebble(t, httpPort, 0, dnsSrv.udpAddr, observeOrders)

	var key [32]byte
	_, _ = rand.Read(key[:])
	kr, err := cryptox.NewStaticKeyRing("k1", map[string][32]byte{"k1": key})
	if err != nil {
		t.Fatal(err)
	}
	defer kr.Close()

	stateDir := filepath.Join(t.TempDir(), "state")
	rawStore, store := openPebbleState(t, stateDir, kr)
	mgr, err := newPebbleManager(dirRoots, fastcert.WithStore(store))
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
	_, err = mgr.UpsertCertificate(ctx, pebbleRecord("http-cert", dirURL, fastcert.ChallengeHTTP01, "edge.example.test"))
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
	rawStore2, store2 := openPebbleState(t, stateDir, kr)
	defer rawStore2.Close()
	defer store2.Close()
	mgr2, err := newPebbleManager(dirRoots, fastcert.WithStore(store2))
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

	mgr, err := newPebbleManager(dirRoots, fastcert.WithTLSALPNEnabled(true))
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
	_, err = mgr.UpsertCertificate(ctx, pebbleRecord("alpn-cert", dirURL, fastcert.ChallengeTLSALPN01, "alpn.example.test"))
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

	newOrderCount, observeOrders := countNewOrders()
	dirURL, dirRoots, issuedRoots := embedPebble(t, 0, 0, dnsSrv.udpAddr, observeOrders)

	propagator := prop.New(prop.WithAllowLoopbackResolvers(true), prop.WithQueryTimeout(2*time.Second))
	mgr, err := newPebbleManager(dirRoots, fastcert.WithDNSPropagator(propagator))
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

	rec := pebbleRecord("multi-san", dirURL, fastcert.ChallengeDNS01, "*.app.example.test", "app.example.test", "api.app.example.test")
	rec.DNSProvider = "memdns"
	rec.DNSZone = "example.test"
	_, err = mgr.UpsertCertificate(ctx, rec)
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
	newOrderCount, observeOrders := countNewOrders()
	dirURL, dirRoots, issuedRoots := embedPebble(t, httpPort, 0, dnsSrv.udpAddr, observeOrders)

	askSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("domain") == "tenant.example.test" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer askSrv.Close()

	mgr, err := newPebbleManager(dirRoots)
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
			rec := pebbleRecord(id, dirURL, fastcert.ChallengeHTTP01, host)
			rec.AutoRenew = true
			if _, err := mgr.UpsertCertificate(ctx, rec); err != nil {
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
