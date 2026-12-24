package tlsstore_test

import (
	"crypto/tls"
	"net/netip"
	"os"
	"path/filepath"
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

func TestStoreExactWildcardAndIP(t *testing.T) {
	exact := makeCert(t, []string{"api.example.com"}, 30)
	wild := makeCert(t, []string{"*.example.com"}, 30)
	ipB, err := fastcert.GenerateSelfSigned(nil, []netip.Addr{netip.MustParseAddr("198.51.100.7")}, fastcert.KeyTypeEC256, 30, "ip")
	if err != nil {
		t.Fatal(err)
	}
	ipPair, _ := tls.X509KeyPair(ipB.FullchainPEM, ipB.KeyPEM)

	sExact, err := tlsstore.NewSlot(&exact, tlsstore.SlotOptions{StrictVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	sWild, _ := tlsstore.NewSlot(&wild, tlsstore.SlotOptions{StrictVerify: true})
	sIP, _ := tlsstore.NewSlot(&ipPair, tlsstore.SlotOptions{StrictVerify: true})

	store := tlsstore.NewStore()
	store.Replace([]tlsstore.Entry{
		{DNSNames: []string{"api.example.com"}, Slot: sExact},
		{DNSNames: []string{"*.example.com"}, Slot: sWild},
		{IPs: []string{"198.51.100.7"}, Slot: sIP},
	}, nil)

	c1, err := store.GetCertificate(&tls.ClientHelloInfo{ServerName: "api.example.com"})
	if err != nil || c1.Certificate[0][0] != exact.Certificate[0][0] {
		t.Fatalf("expected exact match: err=%v", err)
	}
	c2, err := store.GetCertificate(&tls.ClientHelloInfo{ServerName: "WEB.EXAMPLE.COM."})
	if err != nil || c2.Certificate[0][0] != wild.Certificate[0][0] {
		t.Fatalf("expected wildcard match: err=%v", err)
	}
	if _, err := store.GetCertificate(&tls.ClientHelloInfo{ServerName: "a.b.example.com"}); err == nil {
		t.Fatal("wildcard must not match nested subdomain")
	}
	c3, err := store.GetCertificate(&tls.ClientHelloInfo{ServerName: "198.51.100.7"})
	if err != nil || c3 == nil {
		t.Fatalf("expected IP match: err=%v", err)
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
	if slot.Load().Leaf.SerialNumber.Cmp(c2.Leaf.SerialNumber) != 0 && len(slot.Load().Certificate[0]) == 0 {
		t.Fatal("expected swapped cert")
	}
	rollback()
	if string(slot.Load().Certificate[0]) != string(c1.Certificate[0]) {
		t.Fatal("expected rollback to restore c1")
	}
}

func TestFileWatcherAndTicketKeys(t *testing.T) {
	dir := t.TempDir()
	b, _ := fastcert.GenerateSelfSigned([]string{"watch.test"}, nil, fastcert.KeyTypeEC256, 30, "w")
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	_ = os.WriteFile(certPath, b.FullchainPEM, 0o644)
	_ = os.WriteFile(keyPath, b.KeyPEM, 0o600)

	w, err := tlsstore.NewFileWatcher(tlsstore.FileWatcherOptions{
		CertPath: certPath,
		KeyPath:  keyPath,
		Interval: 20 * time.Millisecond,
		SlotOpts: tlsstore.SlotOptions{StrictVerify: true},
	})
	if err != nil {
		t.Fatalf("NewFileWatcher: %v", err)
	}
	slot := w.TakeManagedSlot()
	if slot.Load() == nil {
		t.Fatal("expected loaded certificate")
	}

	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i + 1)
	}
	src, err := tlsstore.NewBytesTicketKeySource(func() ([]byte, error) { return raw, nil })
	if err != nil {
		t.Fatalf("NewBytesTicketKeySource: %v", err)
	}
	if got := tlsstore.TicketKeysAsBytes(src.Load()); len(got) != 1 || got[0][0] != 1 {
		t.Fatalf("unexpected ticket keys: %+v", got)
	}
}

func TestInstallACMEHandshake(t *testing.T) {
	normalCert := makeCert(t, []string{"app.test"}, 30)
	chalCert := makeCert(t, []string{"chal.test"}, 1)
	base := &tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &normalCert, nil },
		NextProtos:     []string{"h2"},
	}
	wrapped := tlsstore.InstallACMEHandshake(base, func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return &chalCert, nil
	})
	gotNormal, err := wrapped.GetCertificate(&tls.ClientHelloInfo{ServerName: "app.test", SupportedProtos: []string{"h2"}})
	if err != nil || string(gotNormal.Certificate[0]) != string(normalCert.Certificate[0]) {
		t.Fatal("expected normal handshake to delegate to base")
	}
	// A mixed client ALPN list must remain on the normal path, never
	// select a short-lived ACME challenge certificate.
	for _, protos := range [][]string{
		{"h2", tlsstore.ACMEALPNProtocol},
		{tlsstore.ACMEALPNProtocol, tlsstore.ACMEALPNProtocol},
		nil,
	} {
		mixed, err := wrapped.GetCertificate(&tls.ClientHelloInfo{ServerName: "app.test", SupportedProtos: protos})
		if err != nil || mixed != &normalCert {
			t.Fatalf("non-exclusive ALPN received challenge certificate: %v", err)
		}
	}
	gotChal, err := wrapped.GetCertificate(&tls.ClientHelloInfo{ServerName: "app.test", SupportedProtos: []string{tlsstore.ACMEALPNProtocol}})
	if err != nil || string(gotChal.Certificate[0]) != string(chalCert.Certificate[0]) {
		t.Fatal("expected acme-tls/1 handshake to invoke challenge func")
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
