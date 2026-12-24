package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	certHTTPS "github.com/fastabc/fastcert/https"
)

// This test is also copied into the distinct release consumer module. Both
// modes use the actual listener and public API. The private test CA and
// all certificates are ephemeral; no public DNS or CA is contacted.
func TestExampleMultipleOrigins(t *testing.T) {
	names := []string{"console.example.test", "ops.example.test"}
	origins := []string{"https://" + names[0], "https://" + names[1]}
	for _, mode := range []string{"proxy", "files"} {
		t.Run(mode, func(t *testing.T) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			must(t, err)
			t.Cleanup(func() { _ = l.Close() })
			cfg := config{Listen: l.Addr().String(), PublicOrigins: origins, TLS: certHTTPS.Config{Mode: mode}}
			var roots *x509.CertPool
			if mode == "files" {
				// Include an extra DNS SAN deliberately: certificate coverage
				// is never sufficient to extend the configured allowlist.
				cfg.TLS, roots = testPair(t, append(append([]string(nil), names...), "unlisted.example.test"))
			}
			set, err := certHTTPS.NewOrigins(cfg.PublicOrigins)
			must(t, err)
			must(t, certHTTPS.Validate(cfg.TLS, cfg.Listen, set))
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- serve(ctx, cfg, set, l) }()
			t.Cleanup(func() {
				cancel()
				select {
				case err := <-done:
					must(t, err)
				case <-time.After(6 * time.Second):
					t.Error("example did not shut down")
				}
			})

			tr := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					// Never resolve the URL hostname through external DNS.
					return (&net.Dialer{}).DialContext(ctx, "tcp", l.Addr().String())
				}}
			defer tr.CloseIdleConnections()
			client := &http.Client{Transport: tr, Timeout: 3 * time.Second}
			probe := func(target, host string, want int) error {
				scheme := "http"
				if mode == "files" {
					scheme = "https"
				}
				req, err := http.NewRequest(http.MethodGet, scheme+"://"+target+"/readyz", nil)
				if err != nil {
					t.Fatal(err)
				}
				req.Host = host
				resp, err := client.Do(req)
				if err != nil {
					return err
				}
				resp.Body.Close()
				if resp.StatusCode != want {
					t.Fatalf("target=%s host=%s got=%d want=%d", target, host, resp.StatusCode, want)
				}
				return nil
			}

			for _, host := range names {
				must(t, probe(host, host, http.StatusNoContent))
			}
			if mode == "proxy" {
				must(t, probe("unlisted.example.test", "unlisted.example.test", http.StatusMisdirectedRequest))
			} else {
				if err := probe("unlisted.example.test", "unlisted.example.test", http.StatusMisdirectedRequest); err == nil {
					t.Fatal("unlisted SNI completed a TLS handshake")
				}
				must(t, probe(names[0], names[1], http.StatusMisdirectedRequest))
			}
		})
	}
}

func testPair(t *testing.T, names []string) (certHTTPS.Config, *x509.CertPool) {
	t.Helper()
	dir := t.TempDir()
	must(t, os.Chmod(dir, 0700))
	now := time.Now()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	root := &x509.Certificate{SerialNumber: big.NewInt(1),
		Subject: pkix.Name{CommonName: "Loopback example CA"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, &rootKey.PublicKey, rootKey)
	must(t, err)
	root, err = x509.ParseCertificate(rootDER)
	must(t, err)
	certKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: names,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(30 * time.Minute)}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, root, &certKey.PublicKey, rootKey)
	must(t, err)
	keyDER, err := x509.MarshalECPrivateKey(certKey)
	must(t, err)
	writePEM := func(name, kind string, der []byte) string {
		path := filepath.Join(dir, name)
		must(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0600))
		return path
	}
	cfg := certHTTPS.Config{Mode: "files", RootDir: dir,
		CertFile: writePEM("serving.pem", "CERTIFICATE", leafDER),
		KeyFile:  writePEM("serving-key.pem", "EC PRIVATE KEY", keyDER),
		CAFile:   writePEM("ca.pem", "CERTIFICATE", rootDER)}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	return cfg, roots
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
