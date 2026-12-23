package tlsstore

import (
	"crypto/tls"
	"slices"
)

// ACMEALPNProtocol is the RFC 8737 ALPN token negotiated during TLS-ALPN-01 validation.
const ACMEALPNProtocol = "acme-tls/1"

// InstallACMEHandshake clones base, advertises acme-tls/1 in NextProtos, and
// intercepts GetCertificate only when a ClientHello strictly requests acme-tls/1.
// Normal TLS handshakes delegate unchanged to base.GetCertificate.
func InstallACMEHandshake(base *tls.Config, challenge func(*tls.ClientHelloInfo) (*tls.Certificate, error)) *tls.Config {
	var cfg *tls.Config
	if base != nil {
		cfg = base.Clone()
	} else {
		cfg = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	if !slices.Contains(cfg.NextProtos, ACMEALPNProtocol) {
		cfg.NextProtos = append(slices.Clone(cfg.NextProtos), ACMEALPNProtocol)
	}
	prev := cfg.GetCertificate
	cfg.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if challenge != nil && hello != nil &&
			len(hello.SupportedProtos) == 1 && hello.SupportedProtos[0] == ACMEALPNProtocol {
			return challenge(hello)
		}
		if prev != nil {
			return prev(hello)
		}
		return nil, ErrNoCertificate
	}
	return cfg
}
