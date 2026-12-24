//go:build unix

package https

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const testDNS = "control.example.test"

func tlsOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func tlsFile(t *testing.T, path string, data []byte) string {
	t.Helper()
	tlsOK(t, os.WriteFile(path, data, 0600))
	return path
}

type testTLSCA struct {
	key   *ecdsa.PrivateKey
	cert  *x509.Certificate
	roots *x509.CertPool
	path  string
}

func testPEM(kind string, b []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: b})
}
func newTestTLSCA(t *testing.T, dir string) *testTLSCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tlsOK(t, err)
	c := &x509.Certificate{SerialNumber: big.NewInt(1000), Subject: pkix.Name{CommonName: "Isolated Control Fixture CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	tlsOK(t, err)
	c, err = x509.ParseCertificate(der)
	tlsOK(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(c)
	return &testTLSCA{key: key, cert: c, roots: roots, path: tlsFile(t, filepath.Join(dir, "ca.pem"), testPEM("CERTIFICATE", der))}
}
func (c *testTLSCA) pair(t *testing.T, dir string, serial int64, until time.Time) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tlsOK(t, err)
	cert := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: testDNS}, DNSNames: []string{testDNS, "other.example.test"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: until, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, cert, c.cert, &key.PublicKey, c.key)
	tlsOK(t, err)
	k, err := x509.MarshalPKCS8PrivateKey(key)
	tlsOK(t, err)
	return tlsFile(t, filepath.Join(dir, "fullchain.pem"), testPEM("CERTIFICATE", der)), tlsFile(t, filepath.Join(dir, "privkey.pem"), testPEM("PRIVATE KEY", k))
}

func (c *testTLSCA) pairForHost(t *testing.T, dir string, serial int64, host string, until time.Time) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tlsOK(t, err)
	cert := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: until, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, cert, c.cert, &key.PublicKey, c.key)
	tlsOK(t, err)
	k, err := x509.MarshalPKCS8PrivateKey(key)
	tlsOK(t, err)
	return tlsFile(t, filepath.Join(dir, "fullchain.pem"), testPEM("CERTIFICATE", der)), tlsFile(t, filepath.Join(dir, "privkey.pem"), testPEM("PRIVATE KEY", k))
}

func acmeTestOrigins(t *testing.T, hosts ...string) Origins {
	t.Helper()
	v := make([]string, len(hosts))
	for i, h := range hosts {
		v[i] = "https://" + h
	}
	o, e := NewOrigins(v)
	tlsOK(t, e)
	return o
}
