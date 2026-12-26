package fastcert

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/fastabc/fastcert/tlsstore"
	"github.com/fastabc/fastkit/domainmatch"
)

// ACMEProtocol is the RFC 8737 ALPN token used for TLS-ALPN-01 validation.
const ACMEProtocol = tlsstore.ACMEALPNProtocol

// OIDACMEIdentifier is the RFC 8737 critical extension OID (1.3.6.1.5.5.7.1.31).
var OIDACMEIdentifier = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 31}

var oidSubjectAltName = asn1.ObjectIdentifier{2, 5, 29, 17}

type tlsChallengeEntry struct {
	Host      string    `json:"host"`
	Operation string    `json:"operation"`
	Owner     string    `json:"owner"`
	Dispatch  uint64    `json:"dispatch"`
	Cert      []byte    `json:"cert"`
	Key       []byte    `json:"key"`
	Expires   time.Time `json:"expires"`
}

func tlsChallengeID(identifier string) string {
	norm := normalizeALPNIdentifier(identifier)
	sum := sha256.Sum256([]byte(norm))
	return hex.EncodeToString(sum[:])
}

func normalizeALPNIdentifier(identifier string) string {
	s := domainmatch.StripAuthority(identifier)
	if ip, err := netip.ParseAddr(s); err == nil {
		return ip.Unmap().String()
	}
	return domainmatch.NormalizeDomain(s)
}

// ReverseARPA formats an IPv4 or IPv6 address into its RFC 8738 reverse DNS name.
func ReverseARPA(ip netip.Addr) string {
	ip = ip.Unmap()
	if ip.Is4() {
		b := ip.As4()
		return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", b[3], b[2], b[1], b[0])
	}
	b := ip.As16()
	var sb strings.Builder
	sb.Grow(len(b)*4 + len("ip6.arpa"))
	const hexDigits = "0123456789abcdef"
	for i := len(b) - 1; i >= 0; i-- {
		sb.WriteByte(hexDigits[b[i]&0x0f])
		sb.WriteByte('.')
		sb.WriteByte(hexDigits[b[i]>>4])
		sb.WriteByte('.')
	}
	sb.WriteString("ip6.arpa")
	return sb.String()
}

// ParseReverseARPA parses an RFC 8738 .in-addr.arpa or .ip6.arpa SNI name into an IP.
func ParseReverseARPA(sni string) (netip.Addr, bool) {
	s := domainmatch.NormalizeDomain(sni)
	if base, ok := strings.CutSuffix(s, ".in-addr.arpa"); ok {
		parts := strings.Split(base, ".")
		if len(parts) != 4 {
			return netip.Addr{}, false
		}
		var b [4]byte
		for i := range 4 {
			v, err := strconv.Atoi(parts[3-i])
			if err != nil || v < 0 || v > 255 {
				return netip.Addr{}, false
			}
			b[i] = byte(v)
		}
		return netip.AddrFrom4(b), true
	}
	if base, ok := strings.CutSuffix(s, ".ip6.arpa"); ok {
		parts := strings.Split(base, ".")
		if len(parts) != 32 {
			return netip.Addr{}, false
		}
		var b [16]byte
		for i := range 16 {
			loStr := parts[i*2]
			hiStr := parts[i*2+1]
			if len(loStr) != 1 || len(hiStr) != 1 {
				return netip.Addr{}, false
			}
			lo, err1 := strconv.ParseUint(loStr, 16, 8)
			hi, err2 := strconv.ParseUint(hiStr, 16, 8)
			if err1 != nil || err2 != nil {
				return netip.Addr{}, false
			}
			b[15-i] = byte((hi << 4) | lo)
		}
		return netip.AddrFrom16(b).Unmap(), true
	}
	return netip.Addr{}, false
}

// GenerateTLSALPNCertificate constructs a pure-stdlib RFC 8737/8738 self-signed
// validation certificate for a DNS identifier or IP literal.
func GenerateTLSALPNCertificate(identifier, keyAuth string) (certPEM, keyPEM []byte, err error) {
	return generateTLSALPNCertificateAt(identifier, keyAuth, time.Now().UTC())
}

func generateTLSALPNCertificateAt(identifier, keyAuth string, now time.Time) (certPEM, keyPEM []byte, err error) {
	norm := normalizeALPNIdentifier(identifier)
	if norm == "" || keyAuth == "" {
		return nil, nil, fmt.Errorf("%w: identifier and keyAuth are required", ErrValidation)
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	digest := sha256.Sum256([]byte(keyAuth))
	extVal, err := asn1.Marshal(digest[:])
	if err != nil {
		return nil, nil, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, nil, err
	}
	now = now.UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "ACME TLS-ALPN-01 Challenge"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		ExtraExtensions: []pkix.Extension{
			{
				Id:       OIDACMEIdentifier,
				Critical: true,
				Value:    extVal,
			},
		},
	}
	if ip, parseErr := netip.ParseAddr(norm); parseErr == nil {
		ip = ip.Unmap()
		tmpl.IPAddresses = []net.IP{net.IP(ip.AsSlice())}
	} else {
		tmpl.DNSNames = []string{norm}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}

// ValidateTLSALPNCertificate verifies keypair integrity, exact single SAN match
// (DNS or IP), and the critical RFC 8737 acmeIdentifier digest extension.
func ValidateTLSALPNCertificate(certPEM, keyPEM []byte, identifier, keyAuth string) error {
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return fmt.Errorf("fastcert: invalid TLS-ALPN-01 keypair: %w", err)
	}
	if len(pair.Certificate) != 1 {
		return errors.New("fastcert: TLS-ALPN-01 certificate must contain exactly one cert")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return fmt.Errorf("fastcert: parse TLS-ALPN-01 cert: %w", err)
	}
	norm := normalizeALPNIdentifier(identifier)
	var wantSAN []byte
	if ip, parseErr := netip.ParseAddr(norm); parseErr == nil {
		ip = ip.Unmap()
		if len(leaf.DNSNames) != 0 || len(leaf.IPAddresses) != 1 || !leaf.IPAddresses[0].Equal(net.IP(ip.AsSlice())) {
			return errors.New("fastcert: TLS-ALPN-01 IP SAN mismatch")
		}
		wantSAN, err = asn1.Marshal([]asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 7, Bytes: ip.AsSlice()}})
	} else {
		if len(leaf.IPAddresses) != 0 || len(leaf.DNSNames) != 1 || domainmatch.NormalizeDomain(leaf.DNSNames[0]) != norm {
			return errors.New("fastcert: TLS-ALPN-01 DNS SAN mismatch")
		}
		wantSAN, err = asn1.Marshal([]asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte(norm)}})
	}
	if err != nil {
		return err
	}
	digest := sha256.Sum256([]byte(keyAuth))
	wantOID, err := asn1.Marshal(digest[:])
	if err != nil {
		return err
	}
	var sanOK, oidOK bool
	for _, ext := range leaf.Extensions {
		if ext.Id.Equal(oidSubjectAltName) {
			sanOK = bytes.Equal(ext.Value, wantSAN)
		}
		if ext.Id.Equal(OIDACMEIdentifier) {
			oidOK = ext.Critical && bytes.Equal(ext.Value, wantOID)
		}
	}
	if !sanOK || !oidOK {
		return errors.New("fastcert: TLS-ALPN-01 extension validation failed")
	}
	return nil
}

func (m *Manager) setTLSALPNChallenge(ctx context.Context, entry tlsChallengeEntry) error {
	id := tlsChallengeID(entry.Host)
	return m.withTx(ctx, func(tx *storeTx) error {
		var old tlsChallengeEntry
		err := getJSON(ctx, tx, CollTLSALPN01, id, &old)
		if err == nil && m.now().Before(old.Expires) &&
			(old.Operation != entry.Operation || old.Owner != entry.Owner || old.Dispatch != entry.Dispatch) {
			return ErrConflict
		}
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		return putJSON(ctx, tx, CollTLSALPN01, id, entry)
	})
}

func (m *Manager) clearTLSALPNChallenge(ctx context.Context, id string, expected *tlsChallengeEntry) error {
	return m.withTx(ctx, func(tx *storeTx) error {
		var old tlsChallengeEntry
		err := getJSON(ctx, tx, CollTLSALPN01, id, &old)
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if expected == nil {
			if m.now().Before(old.Expires) {
				return nil
			}
		} else if old.Operation != expected.Operation || old.Dispatch != expected.Dispatch || old.Owner != expected.Owner {
			return ErrConflict
		}
		return tx.Delete(ctx, CollTLSALPN01, id)
	})
}

func (m *Manager) pruneTLSALPNChallenges(ctx context.Context) error {
	rows, err := m.ledgerFor(ctx).List(ctx, CollTLSALPN01)
	if err != nil {
		return err
	}
	now := m.now()
	for _, row := range rows {
		var ch tlsChallengeEntry
		if err := unmarshalJSON(row.Data, &ch); err != nil {
			if now.Sub(row.UpdatedAt) < 5*time.Minute {
				continue
			}
		} else if now.Before(ch.Expires) {
			continue
		}
		if err := m.clearTLSALPNChallenge(ctx, row.Key.Name, nil); err != nil {
			return err
		}
	}
	return nil
}

// ACMEChallenge serves RFC 8737/8738 TLS-ALPN-01 validation certificates strictly
// for handshakes requesting only the acme-tls/1 ALPN protocol.
func (m *Manager) ACMEChallenge(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if !m.tlsALPNEnabled || m.store == nil || h == nil || h.ServerName == "" ||
		len(h.SupportedProtos) != 1 || h.SupportedProtos[0] != ACMEProtocol {
		return nil, ErrNotFound
	}
	select {
	case m.tlsLookups <- struct{}{}:
		defer func() { <-m.tlsLookups }()
	default:
		return nil, ErrConflict
	}
	host := normalizeALPNIdentifier(h.ServerName)
	if ip, ok := ParseReverseARPA(h.ServerName); ok {
		host = ip.String()
	}
	parent := h.Context()
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	var ch tlsChallengeEntry
	if err := getJSON(ctx, m.ledger(), CollTLSALPN01, tlsChallengeID(host), &ch); err != nil {
		return nil, ErrNotFound
	}
	if ch.Host != host || !m.now().Before(ch.Expires) {
		return nil, ErrNotFound
	}
	pair, err := tls.X509KeyPair(ch.Cert, ch.Key)
	if err != nil {
		return nil, ErrNotFound
	}
	return &pair, nil
}
