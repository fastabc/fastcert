// Package tlsstore provides lock-free immutable SNI certificate routing,
// atomic certificate slots with rollback verification, disk polling watchers,
// session ticket key rotation, and ALPN acme-tls/1 handshake wrapping.
package tlsstore

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/fastabc/fastkit/domainmatch"
)

// SlotOptions configures verification and rollback guarantees for a Slot.
type SlotOptions struct {
	StrictVerify              bool
	EnforceNotBeforeMonotonic bool
	ExpectedDNSNames          []string
	ExpectedIPs               []string
	Now                       func() time.Time
}

// Slot holds a single TLS certificate swapped atomically via atomic.Pointer.
type Slot struct {
	opts SlotOptions
	cur  atomic.Pointer[tls.Certificate]
}

// NewSlot creates a Slot initialized with cert (which may be nil).
// When cert is non-nil and StrictVerify is enabled, cert is validated immediately.
func NewSlot(cert *tls.Certificate, opts SlotOptions) (*Slot, error) {
	if opts.Now == nil {
		opts.Now = func() time.Time { return time.Now().UTC() }
	}
	s := &Slot{opts: opts}
	if cert != nil {
		parsed, err := ensureLeaf(cert)
		if err != nil {
			return nil, err
		}
		if err := s.Verify(parsed); err != nil {
			return nil, err
		}
		s.cur.Store(parsed)
	}
	return s, nil
}

// Load returns the current certificate without locking.
func (s *Slot) Load() *tls.Certificate {
	if s == nil {
		return nil
	}
	return s.cur.Load()
}

// Verify checks certificate validity, expiry, and expected SAN constraints.
func (s *Slot) Verify(cert *tls.Certificate) error {
	if cert == nil || len(cert.Certificate) == 0 {
		return errors.New("tlsstore: empty certificate")
	}
	parsed, err := ensureLeaf(cert)
	if err != nil {
		return err
	}
	leaf := parsed.Leaf
	if s.opts.StrictVerify {
		now := s.opts.Now()
		if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
			return fmt.Errorf("tlsstore: certificate is not currently valid (notBefore=%s notAfter=%s)", leaf.NotBefore.UTC(), leaf.NotAfter.UTC())
		}
	}
	if len(s.opts.ExpectedDNSNames) > 0 {
		for _, want := range s.opts.ExpectedDNSNames {
			norm := domainmatch.NormalizeDomain(want)
			if norm == "" {
				continue
			}
			matched := false
			for _, have := range leaf.DNSNames {
				if domainmatch.MatchWildcardNormalized(domainmatch.NormalizeDomain(have), norm) {
					matched = true
					break
				}
			}
			if !matched {
				return fmt.Errorf("tlsstore: certificate missing expected DNS SAN %q", norm)
			}
		}
	}
	if len(s.opts.ExpectedIPs) > 0 {
		for _, want := range s.opts.ExpectedIPs {
			addr, err := netip.ParseAddr(want)
			if err != nil {
				return fmt.Errorf("tlsstore: invalid expected IP SAN %q", want)
			}
			addr = addr.Unmap()
			matched := false
			for _, have := range leaf.IPAddresses {
				if have.Equal(net.IP(addr.AsSlice())) {
					matched = true
					break
				}
			}
			if !matched {
				return fmt.Errorf("tlsstore: certificate missing expected IP SAN %q", addr)
			}
		}
	}
	return nil
}

// SwapVerified verifies cert (including optional NotBefore rollback guard),
// installs it atomically, and returns a rollback closure restoring the prior certificate.
func (s *Slot) SwapVerified(cert *tls.Certificate) (func(), error) {
	if s == nil {
		return nil, errors.New("tlsstore: nil slot")
	}
	parsed, err := ensureLeaf(cert)
	if err != nil {
		return nil, err
	}
	if err := s.Verify(parsed); err != nil {
		return nil, err
	}
	prev := s.cur.Load()
	if s.opts.EnforceNotBeforeMonotonic && prev != nil && prev.Leaf != nil && parsed.Leaf != nil {
		if parsed.Leaf.NotBefore.Before(prev.Leaf.NotBefore) {
			return nil, fmt.Errorf("tlsstore: refusing certificate rollback (new notBefore=%s < current notBefore=%s)",
				parsed.Leaf.NotBefore.UTC(), prev.Leaf.NotBefore.UTC())
		}
	}
	s.cur.Store(parsed)
	return func() {
		s.cur.Store(prev)
	}, nil
}

func ensureLeaf(cert *tls.Certificate) (*tls.Certificate, error) {
	if cert == nil || len(cert.Certificate) == 0 {
		return nil, errors.New("tlsstore: empty certificate")
	}
	if cert.Leaf != nil {
		return cert, nil
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("tlsstore: parse leaf certificate: %w", err)
	}
	cp := *cert
	cp.Leaf = leaf
	return &cp, nil
}
