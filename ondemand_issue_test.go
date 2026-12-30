package fastcert_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"testing"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/ondemand"
	"github.com/fastabc/fastkit/netx/ssrf"
)

func TestManagerIssueOnDemandBridge(t *testing.T) {
	ctx := t.Context()
	m, err := fastcert.New()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.IssueOnDemand(ctx, "*.wild.example.test", fastcert.OnDemandTemplate{CA: fastcert.CASelfSigned}); !errors.Is(err, fastcert.ErrValidation) {
		t.Fatalf("expected wildcard rejection, got %v", err)
	}
	ctrl, err := ondemand.New(ondemand.Config{
		AllowedDomains: []string{"*.tenant.example.test"},
		LookupExisting: m.LookupCertificate,
		Issue: func(ctx context.Context, host string) (*tls.Certificate, error) {
			return m.IssueOnDemand(ctx, host, fastcert.OnDemandTemplate{
				CA:        fastcert.CASelfSigned,
				AutoRenew: true,
			})
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	m.SetSNIFallback(ctrl.GetCertificate)

	cert, err := m.GetCertificate(&tls.ClientHelloInfo{ServerName: "a.tenant.example.test"})
	if err != nil || cert == nil {
		t.Fatalf("GetCertificate on-demand: cert=%v err=%v", cert, err)
	}
	id, err := fastcert.OnDemandCertID("a.tenant.example.test")
	if err != nil {
		t.Fatal(err)
	}
	rec, err := m.GetCertificateRecord(ctx, id)
	if err != nil || rec.CurrentGeneration != 1 || !rec.AutoRenew {
		t.Fatalf("unexpected on-demand record: %+v err=%v", rec, err)
	}
	// Second lookup serves existing generation without re-issuing.
	cert2, err := m.IssueOnDemand(ctx, "a.tenant.example.test", fastcert.OnDemandTemplate{CA: fastcert.CASelfSigned})
	if err != nil || cert2 == nil {
		t.Fatalf("second IssueOnDemand: %v", err)
	}
	rec2, err := m.GetCertificateRecord(ctx, id)
	if err != nil || rec2.CurrentGeneration != 1 {
		t.Fatalf("expected generation to stay 1, got %d err=%v", rec2.CurrentGeneration, err)
	}
}

func TestOnDemandIdentityMatchesAdmission(t *testing.T) {
	for _, tc := range []struct{ canonical, alternate string }{
		{"tenant.example.test", "TENANT.example.test."},
		{"127.0.0.1", "::ffff:127.0.0.1"},
		{"::1", "0:0:0:0:0:0:0:1"},
		{"localhost", "LOCALHOST"},
	} {
		id, err := fastcert.OnDemandCertID(tc.canonical)
		if err != nil {
			t.Fatal(err)
		}
		other, err := fastcert.OnDemandCertID(tc.alternate)
		if err != nil || other != id {
			t.Fatalf("identity changed for %q: %q, %v", tc.alternate, other, err)
		}
		client, err := ondemand.NewAskClient("", []string{tc.canonical}, ssrf.Policy{}, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := client.Allow(t.Context(), tc.alternate); err != nil {
			t.Fatalf("%s: %v", tc.alternate, err)
		}
	}
	for _, name := range []string{"", "tenant.example.test:443", "[::1]", "*.example.test", "tenant..example.test"} {
		if _, err := fastcert.OnDemandCertID(name); !errors.Is(err, fastcert.ErrValidation) {
			t.Errorf("%q: %v", name, err)
		}
	}
}

type inlineCertSession struct {
	downloadedURL string
	leafPEM       []byte
}

func (s *inlineCertSession) EnsureAccount(context.Context) (string, error) { return "acct-1", nil }

func (s *inlineCertSession) NewOrder(context.Context, fastcert.OrderRequest) (fastcert.Order, error) {
	return fastcert.Order{
		Location:    "https://ca.example.test/order/1",
		Status:      "ready",
		FinalizeURL: "https://ca.example.test/finalize/1",
	}, nil
}

func (s *inlineCertSession) GetOrder(context.Context, string) (fastcert.Order, error) {
	return fastcert.Order{
		Location:       "https://ca.example.test/order/1",
		Status:         "valid",
		FinalizeURL:    "https://ca.example.test/finalize/1",
		CertificateURL: "inline://https://ca.example.test/finalize/1",
	}, nil
}

func (s *inlineCertSession) GetAuthorization(context.Context, string) (fastcert.Authorization, error) {
	return fastcert.Authorization{}, errors.New("unused")
}

func (s *inlineCertSession) AcceptChallenge(context.Context, string) error { return nil }

func (s *inlineCertSession) FinalizeOrder(_ context.Context, _ string, csrDER []byte) (fastcert.Order, error) {
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return fastcert.Order{}, err
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fastcert.Order{}, err
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "inline-test-ca"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		return fastcert.Order{}, err
	}
	caCert, _ := x509.ParseCertificate(caDER)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "inline-leaf"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    csr.DNSNames,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, csr.PublicKey, caKey)
	if err != nil {
		return fastcert.Order{}, err
	}
	s.leafPEM = append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})...,
	)
	return fastcert.Order{
		Location:       "https://ca.example.test/order/1",
		Status:         "valid",
		CertificateURL: "inline://https://ca.example.test/finalize/1",
	}, nil
}

func (s *inlineCertSession) DownloadCertificate(_ context.Context, certURL string) ([]byte, error) {
	s.downloadedURL = certURL
	return s.leafPEM, nil
}

type inlineCertIssuer struct{ sess *inlineCertSession }

func (i inlineCertIssuer) Open(context.Context, fastcert.AccountInput, *http.Client) (fastcert.Session, error) {
	return i.sess, nil
}

func TestIssueOnDemandUsesTemplateEAB(t *testing.T) {
	ctx := t.Context()
	m, err := fastcert.New(fastcert.WithIssuer(inlineCertIssuer{sess: &inlineCertSession{}}), fastcert.WithAllowLoopbackCA(true))
	if err != nil {
		t.Fatal(err)
	}
	const host = "bound.example.test"
	tmpl := fastcert.OnDemandTemplate{
		CA: fastcert.CACustom, CustomDirectoryURL: "https://127.0.0.1:14000/dir",
		EAB: fastcert.EABConfig{KID: "fixture-id", HMACKey: "fixture-key"},
	}
	if _, err := m.IssueOnDemand(ctx, host, tmpl); err != nil {
		t.Fatal(err)
	}
	id, err := fastcert.OnDemandCertID(host)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := m.GetCertificateRecord(ctx, id)
	if err != nil || rec.EAB != tmpl.EAB {
		t.Fatalf("on-demand template account binding was not retained: %v", err)
	}
	tmpl.EAB.KID = ""
	if _, err := m.IssueOnDemand(ctx, "incomplete.example.test", tmpl); !errors.Is(err, fastcert.ErrValidation) {
		t.Fatalf("incomplete account binding: got %v, want validation error", err)
	}
}
