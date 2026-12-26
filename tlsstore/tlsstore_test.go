package tlsstore_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/tlsstore"
)

func makeCert(t *testing.T, domains []string, days int) tls.Certificate {
	t.Helper()
	b, err := fastcert.GenerateSelfSigned(domains, nil, fastcert.KeyTypeEC256, days, "tlsstore-test")
	if err != nil {
		t.Fatalf("GenerateSelfSigned: %v", err)
	}
	pair, err := tls.X509KeyPair(b.FullchainPEM, b.KeyPEM)
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}
	return pair
}

func requireLeaf(t *testing.T, got, want *tls.Certificate) {
	t.Helper()
	if got == nil || want == nil || len(got.Certificate) == 0 || len(want.Certificate) == 0 || !bytes.Equal(got.Certificate[0], want.Certificate[0]) {
		t.Fatal("unexpected leaf certificate")
	}
}

func TestStoreExactWildcardAndIP(t *testing.T) {
	exact := makeCert(t, []string{"api.example.com"}, 30)
	wild := makeCert(t, []string{"*.example.com"}, 30)
	ipB, err := fastcert.GenerateSelfSigned(nil, []netip.Addr{netip.MustParseAddr("198.51.100.7")}, fastcert.KeyTypeEC256, 30, "ip")
	if err != nil {
		t.Fatal(err)
	}
	ipPair, err := tls.X509KeyPair(ipB.FullchainPEM, ipB.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}

	sExact, err := tlsstore.NewSlot(&exact, tlsstore.SlotOptions{StrictVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	sWild, err := tlsstore.NewSlot(&wild, tlsstore.SlotOptions{StrictVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	sIP, err := tlsstore.NewSlot(&ipPair, tlsstore.SlotOptions{StrictVerify: true})
	if err != nil {
		t.Fatal(err)
	}

	store := tlsstore.NewStore()
	store.Replace([]tlsstore.Entry{
		{DNSNames: []string{"api.example.com"}, Slot: sExact},
		{DNSNames: []string{"*.example.com"}, Slot: sWild},
		{IPs: []string{"198.51.100.7"}, Slot: sIP},
	}, nil)

	for _, tc := range []struct {
		host string
		want *tls.Certificate
	}{
		{"api.example.com", &exact},
		{"api.example.com:443", &exact},
		{"WEB.EXAMPLE.COM.", &wild},
		{"198.51.100.7", &ipPair},
	} {
		t.Run(tc.host, func(t *testing.T) {
			got, err := store.GetCertificate(&tls.ClientHelloInfo{ServerName: tc.host})
			if err != nil {
				t.Fatal(err)
			}
			requireLeaf(t, got, tc.want)
		})
	}
	if _, err := store.GetCertificate(&tls.ClientHelloInfo{ServerName: "a.b.example.com"}); err == nil {
		t.Fatal("wildcard must not match nested subdomain")
	}
}

func TestSlotSwapRollbackAndMonotonic(t *testing.T) {
	c1 := makeCert(t, []string{"svc.test"}, 30)
	c2 := makeCert(t, []string{"svc.test"}, 60)
	slot, err := tlsstore.NewSlot(&c1, tlsstore.SlotOptions{
		StrictVerify:              true,
		EnforceNotBeforeMonotonic: true,
		ExpectedDNSNames:          []string{"svc.test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	rollback, err := slot.SwapVerified(&c2)
	if err != nil {
		t.Fatalf("SwapVerified: %v", err)
	}
	requireLeaf(t, slot.Load(), &c2)
	rollback()
	requireLeaf(t, slot.Load(), &c1)
}

func TestBytesTicketKeySource(t *testing.T) {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i + 1)
	}
	src, err := tlsstore.NewBytesTicketKeySource(func() ([]byte, error) { return bytes.Clone(raw), nil })
	if err != nil {
		t.Fatalf("NewBytesTicketKeySource: %v", err)
	}
	if got := tlsstore.TicketKeysAsBytes(src.Load()); len(got) != 1 || got[0][0] != 1 {
		t.Fatalf("unexpected ticket keys: %+v", got)
	}
	// All-zero keys must be rejected.
	if _, err := tlsstore.ParseTicketKeys(make([]byte, 32)); err == nil {
		t.Fatal("expected all-zero raw ticket key to be rejected")
	}
	if _, err := tlsstore.ParseTicketKeys([]byte(hex.EncodeToString(make([]byte, 32)) + "\n")); err == nil {
		t.Fatal("expected all-zero hex ticket key to be rejected")
	}

	// Context-aware loader supports rotation and honors cancellation.
	var gen atomic.Int32
	ctxSrc, err := tlsstore.NewContextTicketKeySource(t.Context(), func(ctx context.Context) ([]byte, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		buf := make([]byte, 32)
		buf[0] = byte(gen.Add(1))
		return buf, nil
	})
	if err != nil {
		t.Fatalf("NewContextTicketKeySource: %v", err)
	}
	if got := ctxSrc.Load(); len(got) != 1 || got[0][0] != 1 {
		t.Fatalf("unexpected initial key: %+v", got)
	}
	if err := ctxSrc.Reload(t.Context()); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if got := ctxSrc.Load(); len(got) != 1 || got[0][0] != 2 {
		t.Fatalf("unexpected rotated key: %+v", got)
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := ctxSrc.Reload(canceled); err == nil {
		t.Fatal("expected canceled context to fail Reload")
	}
}

func TestFileTicketKeySourceSecurity(t *testing.T) {
	dir := t.TempDir()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 7)
	}
	hexLine := []byte("# comment\n" + hex.EncodeToString(key) + "\n")
	keyPath := filepath.Join(dir, "ticket.keys")
	if err := os.WriteFile(keyPath, hexLine, 0o600); err != nil {
		t.Fatal(err)
	}
	src, err := tlsstore.NewFileTicketKeySource(keyPath)
	if err != nil {
		t.Fatalf("NewFileTicketKeySource(0600): %v", err)
	}
	if got := src.Load(); len(got) != 1 || got[0][0] != 7 {
		t.Fatalf("unexpected key: %+v", got)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(keyPath, 0o640); err != nil {
			t.Fatal(err)
		}
		if err := src.Reload(t.Context()); err != nil {
			t.Fatalf("expected 0640 group-readable key file to succeed: %v", err)
		}
		if err := os.Chmod(keyPath, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := src.Reload(t.Context()); err == nil {
			t.Fatal("expected world-readable 0644 ticket key file to be rejected")
		}
		if err := os.Chmod(keyPath, 0o600); err != nil {
			t.Fatal(err)
		}
		linkPath := filepath.Join(dir, "link.keys")
		if err := os.Symlink(keyPath, linkPath); err != nil {
			t.Fatal(err)
		}
		if _, err := tlsstore.NewFileTicketKeySource(linkPath); err == nil {
			t.Fatal("expected symlink ticket key file to be rejected")
		}
	}
}

func TestInstallACMEHandshake(t *testing.T) {
	normalCert := makeCert(t, []string{"app.test"}, 30)
	chalCert := makeCert(t, []string{"app.test"}, 1)
	var prevCalled atomic.Bool
	base := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  x509.NewCertPool(),
		NextProtos: []string{"h2"},
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			prevCalled.Store(true)
			return nil, nil
		},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &normalCert, nil },
	}
	wrapped := tlsstore.InstallACMEHandshake(base, func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return &chalCert, nil
	})

	// 1. Mixed ALPN lists containing acme-tls/1 alongside other protocols must fail closed.
	for _, protos := range [][]string{
		{"h2", tlsstore.ACMEALPNProtocol},
		{tlsstore.ACMEALPNProtocol, "http/1.1"},
		{tlsstore.ACMEALPNProtocol, tlsstore.ACMEALPNProtocol},
	} {
		if _, err := wrapped.GetConfigForClient(&tls.ClientHelloInfo{ServerName: "app.test", SupportedProtos: protos}); err == nil {
			t.Fatalf("expected mixed ALPN %v to be rejected", protos)
		}
	}

	// 2. Normal handshake delegates to existing GetConfigForClient and enforces mTLS.
	runHandshake := func(protos []string) (*tls.ConnectionState, error) {
		cConn, sConn := net.Pipe()
		defer cConn.Close()
		defer sConn.Close()
		_ = cConn.SetDeadline(time.Now().Add(3 * time.Second))
		_ = sConn.SetDeadline(time.Now().Add(3 * time.Second))
		srv := tls.Server(sConn, wrapped)
		cli := tls.Client(cConn, &tls.Config{
			ServerName:         "app.test",
			NextProtos:         protos,
			InsecureSkipVerify: true,
		})
		errCh := make(chan error, 1)
		go func() { errCh <- srv.Handshake() }()
		cliErr := cli.Handshake()
		_ = cConn.Close()
		srvErr := <-errCh
		if cliErr != nil {
			return nil, cliErr
		}
		if srvErr != nil {
			return nil, srvErr
		}
		st := cli.ConnectionState()
		return &st, nil
	}
	if _, err := runHandshake([]string{"h2"}); err == nil {
		t.Fatal("expected normal handshake without client cert to fail mTLS")
	}
	if !prevCalled.Load() {
		t.Fatal("expected base GetConfigForClient to be called on normal handshake")
	}

	// 3. Exclusive acme-tls/1 handshake bypasses mTLS ClientAuth and serves challenge cert.
	st, err := runHandshake([]string{tlsstore.ACMEALPNProtocol})
	if err != nil {
		t.Fatalf("expected acme-tls/1 handshake to succeed on mTLS listener: %v", err)
	}
	if st.NegotiatedProtocol != tlsstore.ACMEALPNProtocol {
		t.Fatalf("unexpected ALPN %q", st.NegotiatedProtocol)
	}
	if len(st.PeerCertificates) == 0 || !bytes.Equal(st.PeerCertificates[0].Raw, chalCert.Certificate[0]) {
		t.Fatal("expected challenge certificate for acme-tls/1 handshake")
	}
}

func makeTrustedChain(t *testing.T, now time.Time, dnsNames []string, usage x509.ExtKeyUsage) (tls.Certificate, []byte, []byte, *x509.CertPool, time.Time) {
	t.Helper()
	caPub, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	intPub, intKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafPub, leafKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "root"},
		NotBefore: now.Add(-2 * time.Hour), NotAfter: now.Add(48 * time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caPub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)

	interExpiry := now.Add(time.Hour)
	intTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "inter"},
		NotBefore: now.Add(-time.Hour), NotAfter: interExpiry,
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	intDER, err := x509.CreateCertificate(rand.Reader, intTmpl, caCert, intPub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	intCert, _ := x509.ParseCertificate(intDER)

	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "leaf"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{usage}, DNSNames: dnsNames,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, intCert, leafPub, intKey)
	if err != nil {
		t.Fatal(err)
	}
	chainPEM := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: intDER})...,
	)
	keyDER, _ := x509.MarshalPKCS8PrivateKey(leafKey)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(chainPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	return pair, chainPEM, keyPEM, roots, interExpiry
}

func TestSlotTrustRootsAndAllowAnyServerName(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	cur := now
	pair, chainPEM, keyPEM, roots, interExpiry := makeTrustedChain(t, now, []string{"edge.example.test"}, x509.ExtKeyUsageServerAuth)

	// Slot with TrustRoots rejects untrusted self-signed cert.
	selfSigned := makeCert(t, []string{"edge.example.test"}, 30)
	if _, err := tlsstore.NewSlot(&selfSigned, tlsstore.SlotOptions{TrustRoots: roots, Now: func() time.Time { return cur }}); err == nil {
		t.Fatal("expected untrusted cert to fail SlotOptions.TrustRoots")
	}

	// Slot with TrustRoots and no ExpectedDNSNames uses AllowAnyServerName and enforces intermediate expiry.
	slot, err := tlsstore.NewSlot(&pair, tlsstore.SlotOptions{TrustRoots: roots, Now: func() time.Time { return cur }})
	if err != nil {
		t.Fatalf("NewSlot(TrustRoots): %v", err)
	}
	if slot.Load() == nil {
		t.Fatal("expected valid slot before intermediate expiry")
	}
	cur = interExpiry
	if slot.Load() != nil {
		t.Fatal("expected slot.Load() to return nil once intermediate CA expires")
	}

	// ServingFileOptions.AllowAnyServerName validates trust without fixed SNI and rejects mixed options.
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, chainPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tlsstore.NewServingFileSource(tlsstore.ServingFileOptions{
		CertPath: certPath, KeyPath: keyPath, TrustRoots: roots,
		ServerName: "edge.example.test", AllowAnyServerName: true,
	}); err == nil {
		t.Fatal("expected mutually exclusive ServerName + AllowAnyServerName to fail")
	}
	src, err := tlsstore.NewServingFileSource(tlsstore.ServingFileOptions{
		CertPath: certPath, KeyPath: keyPath, TrustRoots: roots, AllowAnyServerName: true,
	})
	if err != nil {
		t.Fatalf("NewServingFileSource(AllowAnyServerName): %v", err)
	}
	defer src.Stop()
	if !src.Ready() {
		t.Fatal("expected AllowAnyServerName source ready")
	}
	for _, sni := range []string{"", "any-client.test", "edge.example.test"} {
		if got, err := src.GetCertificate(&tls.ClientHelloInfo{ServerName: sni}); err != nil || got == nil {
			t.Fatalf("GetCertificate(%q): got=%v err=%v", sni, got, err)
		}
	}
}

func BenchmarkStoreGetCertificate(b *testing.B) {
	bundle, err := fastcert.GenerateSelfSigned([]string{"bench.example.com"}, nil, fastcert.KeyTypeEC256, 30, "bench")
	if err != nil {
		b.Fatal(err)
	}
	pair, err := tls.X509KeyPair(bundle.FullchainPEM, bundle.KeyPEM)
	if err != nil {
		b.Fatal(err)
	}
	slot, err := tlsstore.NewSlot(&pair, tlsstore.SlotOptions{})
	if err != nil {
		b.Fatal(err)
	}
	store := tlsstore.NewStore()
	store.Replace([]tlsstore.Entry{{DNSNames: []string{"bench.example.com"}, Slot: slot}}, nil)
	hello := &tls.ClientHelloInfo{ServerName: "bench.example.com"}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := store.GetCertificate(hello); err != nil {
			b.Fatal(err)
		}
	}
}
