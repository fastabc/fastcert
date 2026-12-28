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
	"github.com/fastabc/fastkit/objstore/memory"
)

func TestManagerWithWatchSyncSubSecondUpdates(t *testing.T) {
	ctx := t.Context()
	st := memory.New()
	writer, err := fastcert.New(fastcert.WithStore(st))
	if err != nil {
		t.Fatal(err)
	}
	reader, err := fastcert.New(
		fastcert.WithStore(st),
		fastcert.WithWatchSync(true),
		fastcert.WithSyncInterval(time.Hour),
		fastcert.WithRenewInterval(time.Hour),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.Start(ctx); err != nil {
		t.Fatalf("reader.Start: %v", err)
	}
	defer func() { _ = reader.Shutdown(context.Background()) }()

	if _, err := writer.UpsertCertificate(ctx, fastcert.CertificateRecord{
		ID:      "watched",
		Domains: []string{"watched.example.test"},
		CA:      fastcert.CASelfSigned,
		Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Issue(ctx, "watched", fastcert.IssueOptions{}); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for {
		if cert, err := reader.LookupCertificate(&tls.ClientHelloInfo{ServerName: "watched.example.test"}); err == nil && cert != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("watch sync did not propagate newly adopted certificate in time")
		}
		time.Sleep(15 * time.Millisecond)
	}

	rec, err := writer.GetCertificateRecord(ctx, "watched")
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.DeleteCertificateIfVersion(ctx, "watched", rec.ConfigVersion); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for {
		if _, err := reader.LookupCertificate(&tls.ClientHelloInfo{ServerName: "watched.example.test"}); err != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("watch sync did not remove deleted certificate in time")
		}
		time.Sleep(15 * time.Millisecond)
	}
}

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

func TestOrderInlineCertURLNotPersisted(t *testing.T) {
	ctx := t.Context()
	sess := &inlineCertSession{}
	m, err := fastcert.New(
		fastcert.WithIssuer(inlineCertIssuer{sess: sess}),
		fastcert.WithAllowLoopbackCA(true),
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.UpsertCertificate(ctx, fastcert.CertificateRecord{
		ID:                 "inline-cert",
		Domains:            []string{"inline.example.test"},
		CA:                 fastcert.CACustom,
		CustomDirectoryURL: "https://127.0.0.1:14000/dir",
		Enabled:            true,
	}); err != nil {
		t.Fatal(err)
	}
	op, err := m.Issue(ctx, "inline-cert", fastcert.IssueOptions{})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if sess.downloadedURL != "inline://https://ca.example.test/finalize/1" {
		t.Fatalf("expected DownloadCertificate to receive inline URL, got %q", sess.downloadedURL)
	}
	if op.Order.CertificateURL != "" {
		t.Fatalf("expected inline:// URL not to be persisted in operation checkpoint, got %q", op.Order.CertificateURL)
	}
	b, err := m.GetBundle(ctx, "inline-cert", false)
	if err != nil {
		t.Fatal(err)
	}
	if b.CertURL != "" {
		t.Fatalf("expected inline:// URL not to be persisted in CertificateBundle, got %q", b.CertURL)
	}
}
