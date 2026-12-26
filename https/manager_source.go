package https

import (
	"crypto/tls"
	"errors"
	"strings"
	"sync/atomic"

	"github.com/fastabc/fastkit/tlsstore"
)

// AdoptedCertificates is the narrow serving capability of a FastCert Manager.
// It must return only the currently valid certificate adopted for this ID and
// host, never fall back. It grants no issuance or lifecycle ownership.
type AdoptedCertificates interface {
	LookupCertificateForID(id, host string) (*tls.Certificate, error)
}

type managerSource struct {
	mgr      AdoptedCertificates
	bindings map[string]string
	origins  Origins
	closed   atomic.Bool
}

// NewManagerSource binds every origin host to one trusted certificate record ID.
// Bindings are copied and must come from host policy, never certificate labels
// or request input. Records can be issued after constructing the source.
// Use it with ModeExternal. The host owns Manager startup, renewal and shutdown.
// Close invalidates this view without affecting the manager or other views.
func NewManagerSource(mgr AdoptedCertificates, origins Origins, bindings map[string]string) (CertificateSource, error) {
	if nilSource(mgr) {
		return nil, errors.New("https: fastcert manager required")
	}
	if err := validateConfig(Config{Mode: ModeExternal}, origins); err != nil {
		return nil, err
	}
	if len(bindings) != len(origins.hosts) {
		return nil, errors.New("https: bind every origin host to one certificate ID")
	}
	owned := make(map[string]string, len(bindings))
	for raw, id := range bindings {
		host, valid := canonicalHost(raw)
		const idChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-"
		validID := id != "" && len(id) <= 128 && strings.Trim(id, idChars) == ""
		if _, allowed := origins.hostSet[host]; !valid || !allowed || owned[host] != "" || !validID {
			return nil, errors.New("https: invalid, duplicate, or unknown host/certificate binding")
		}
		owned[host] = id
	}
	return &managerSource{mgr: mgr, origins: origins, bindings: owned}, nil
}

func (s *managerSource) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if hello == nil || s.closed.Load() {
		return nil, tlsstore.ErrNoCertificate
	}
	host, ok := s.origins.hostForSNI(hello.ServerName)
	if !ok {
		return nil, tlsstore.ErrNoCertificate
	}
	// Manager's strict slots check the whole presented validity window on
	// every lookup, including for an expired record with an overlapping SAN.
	return s.mgr.LookupCertificateForID(s.bindings[host], host)
}

func (s *managerSource) ReadyFor(host string) bool {
	if host == "" {
		return false
	}
	cert, err := s.GetCertificate(&tls.ClientHelloInfo{ServerName: host})
	return err == nil && cert != nil
}

func (s *managerSource) Ready() bool {
	for _, host := range s.origins.hosts {
		if !s.ReadyFor(host) {
			return false
		}
	}
	return true
}

func (s *managerSource) Close() { s.closed.Store(true) }
