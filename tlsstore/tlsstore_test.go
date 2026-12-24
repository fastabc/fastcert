package tlsstore_test

import (
	"bytes"
	"crypto/tls"
	"net/netip"
	"testing"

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
	}{{"api.example.com", &exact}, {"WEB.EXAMPLE.COM.", &wild}, {"198.51.100.7", &ipPair}} {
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
