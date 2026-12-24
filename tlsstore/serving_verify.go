package tlsstore

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/netip"
	"strings"
	"time"
)

// VerifyServerCertificate validates the actual DER chain for a single DNS name
// or IP address and server authentication. Nil roots selects the system roots.
// It returns the effective validity window of a trusted path, including CAs;
// callers must refuse new handshakes outside that window. It never modifies
// pair. Pair the key using tls.X509KeyPair before calling this function.
func VerifyServerCertificate(pair *tls.Certificate, hostname string, roots *x509.CertPool, now time.Time) (time.Time, time.Time, error) {
	fail := func(reason string) (time.Time, time.Time, error) {
		return time.Time{}, time.Time{}, errors.New("tlsstore: " + reason)
	}
	if !ValidServerName(hostname) || now.IsZero() {
		return fail("invalid TLS server name or verification time")
	}
	if pair == nil || len(pair.Certificate) == 0 || len(pair.Certificate) > 16 {
		return fail("invalid TLS certificate chain length")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || leaf.IsCA {
		return fail("invalid TLS end-entity certificate")
	}
	inter := x509.NewCertPool()
	for _, der := range pair.Certificate[1:] {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return fail("invalid TLS intermediate certificate")
		}
		inter.AddCert(c)
	}
	chains, err := leaf.Verify(x509.VerifyOptions{DNSName: hostname, Intermediates: inter, Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	if err != nil {
		return fail("server name, validity, usage or certificate chain verification failed")
	}
	var begin, end time.Time
	for _, chain := range chains {
		from, to := leaf.NotBefore, leaf.NotAfter
		for _, crt := range chain {
			if crt.NotBefore.After(from) {
				from = crt.NotBefore
			}
			if crt.NotAfter.Before(to) {
				to = crt.NotAfter
			}
		}
		// x509.Verify accepts exactly NotAfter. Handshake/readiness use a
		// half-open interval, including for a just-expired intermediate.
		if !now.Before(from) && now.Before(to) && to.After(end) {
			begin, end = from, to
		}
	}
	if end.IsZero() {
		return fail("certificate chain is not currently valid")
	}
	return begin, end, nil
}

// ValidServerName reports whether host is one concrete DNS hostname (ASCII
// labels, not a wildcard or a URL) or an IP literal without a zone.
func ValidServerName(host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Zone() == ""
	}
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	for _, part := range strings.Split(host, ".") {
		if len(part) == 0 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return false
		}
		for _, c := range []byte(part) {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}
