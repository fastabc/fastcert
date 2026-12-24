package fastcert

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/fastabc/fastcert/tlsstore"
	"github.com/fastabc/fastkit/domainmatch"
)

var (
	safeIDPattern   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	dnsLabelPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// MatchesHost reports whether host (DNS name or IP literal, optionally with port/brackets)
// is covered by the certificate SANs using RFC 6125 single-label wildcard matching.
func (info CertInfo) MatchesHost(host string) bool {
	if !info.Present {
		return false
	}
	h := domainmatch.StripAuthority(host)
	if h == "" {
		return false
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		norm := addr.Unmap().String()
		for _, ip := range info.IPs {
			if ip == norm {
				return true
			}
		}
		return false
	}
	normHost := domainmatch.NormalizeDomain(h)
	for _, pat := range info.DNSNames {
		normPat := domainmatch.NormalizeDomain(pat)
		if normPat != "" && domainmatch.MatchWildcardNormalized(normPat, normHost) {
			return true
		}
	}
	return false
}

// InspectPEMBytes strictly parses the bounded PEM chain and computes actual leaf metadata.
func InspectPEMBytes(pemBytes []byte, now time.Time) (CertInfo, error) {
	certs, err := tlsstore.ParseCertificatePEM(pemBytes)
	if err != nil {
		return CertInfo{}, err
	}
	return certInfoFromLeaf(certs[0], now), nil
}

func certInfoFromLeaf(cert *x509.Certificate, now time.Time) CertInfo {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	dnsNames := make([]string, 0, len(cert.DNSNames))
	for _, d := range cert.DNSNames {
		if s := domainmatch.NormalizeDomain(d); s != "" {
			dnsNames = append(dnsNames, s)
		}
	}
	sort.Strings(dnsNames)

	ips := make([]string, 0, len(cert.IPAddresses))
	for _, ip := range cert.IPAddresses {
		if addr, ok := netip.AddrFromSlice(ip); ok {
			ips = append(ips, addr.Unmap().String())
		}
	}
	sort.Strings(ips)

	sans := make([]string, 0, len(dnsNames)+len(ips))
	sans = append(sans, dnsNames...)
	sans = append(sans, ips...)

	subjectDisplayName := cert.Subject.CommonName
	if subjectDisplayName == "" && len(sans) > 0 {
		subjectDisplayName = strings.Join(sans, ", ")
	}
	issuerDisplayName := cert.Issuer.CommonName
	if issuerDisplayName == "" && len(cert.Issuer.Organization) > 0 {
		issuerDisplayName = strings.Join(cert.Issuer.Organization, ", ")
	}

	sum := sha256.Sum256(cert.Raw)
	rem := int64(cert.NotAfter.Sub(now) / time.Second)
	isSelfSigned := bytes.Equal(cert.RawIssuer, cert.RawSubject) && cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil

	return CertInfo{
		DNSNames:           dnsNames,
		IPs:                ips,
		SANs:               sans,
		IsIPCert:           len(ips) > 0,
		IsSelfSigned:       isSelfSigned,
		IssuerDisplayName:  issuerDisplayName,
		SubjectDisplayName: subjectDisplayName,
		KeyType:            describePublicKey(cert.PublicKey),
		NotBefore:          cert.NotBefore.UTC(),
		NotAfter:           cert.NotAfter.UTC(),
		ExpiresInSeconds:   rem,
		Present:            true,
		Valid:              !now.Before(cert.NotBefore) && now.Before(cert.NotAfter),
		Serial:             cert.SerialNumber.Text(16),
		SHA256Fingerprint:  strings.ToUpper(hex.EncodeToString(sum[:])),
	}
}

// NeedsRenewal determines whether an existing certificate should be renewed due to
// missing cert, expiry, remaining lifetime (<= renewBefore or 1/3 lifetime), or SAN drift.
func NeedsRenewal(info CertInfo, wantDomains []string, wantIPs []netip.Addr, renewBefore time.Duration, now time.Time) (bool, string) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if !info.Present || info.NotAfter.IsZero() {
		return true, "certificate not yet issued"
	}
	if !now.Before(info.NotAfter) {
		return true, "certificate expired"
	}

	haveDNS := make(map[string]struct{}, len(info.DNSNames))
	for _, d := range info.DNSNames {
		haveDNS[domainmatch.NormalizeDomain(d)] = struct{}{}
	}
	wantDNSCount := 0
	for _, want := range wantDomains {
		norm := domainmatch.NormalizeDomain(want)
		if norm == "" {
			continue
		}
		wantDNSCount++
		if _, ok := haveDNS[norm]; !ok {
			return true, fmt.Sprintf("missing domain SAN %q", norm)
		}
	}
	if wantDNSCount != len(info.DNSNames) {
		return true, "DNS SAN set changed"
	}

	haveIPs := make(map[string]struct{}, len(info.IPs))
	for _, ip := range info.IPs {
		haveIPs[ip] = struct{}{}
	}
	for _, wantIP := range wantIPs {
		norm := wantIP.Unmap().String()
		if _, ok := haveIPs[norm]; !ok {
			return true, fmt.Sprintf("missing IP SAN %q", norm)
		}
	}
	if len(wantIPs) != len(info.IPs) {
		return true, "IP SAN set changed"
	}

	threshold := renewalLead(info, renewBefore)
	remaining := info.NotAfter.Sub(now)
	if remaining <= threshold {
		return true, fmt.Sprintf("remaining lifetime %s <= renewal threshold %s", remaining.Round(time.Minute), threshold.Round(time.Minute))
	}
	return false, ""
}

func renewalLead(info CertInfo, renewBefore time.Duration) time.Duration {
	lifetime := info.NotAfter.Sub(info.NotBefore)
	if lifetime <= 0 {
		lifetime = 90 * 24 * time.Hour
	}
	threshold := lifetime / 3
	if threshold < time.Hour && lifetime >= 3*time.Hour {
		threshold = time.Hour
	}
	if renewBefore > 0 && renewBefore < lifetime {
		threshold = renewBefore
	}
	return threshold
}

// GenerateSelfSigned creates a self-signed X.509 certificate covering domains and ips.
func GenerateSelfSigned(domains []string, ips []netip.Addr, keyType string, validityDays int, orgName string) (CertificateBundle, error) {
	return generateSelfSignedAt(domains, ips, keyType, validityDays, orgName, time.Now().UTC())
}

func generateSelfSignedAt(domains []string, ips []netip.Addr, keyType string, validityDays int, orgName string, now time.Time) (CertificateBundle, error) {
	if len(domains) == 0 && len(ips) == 0 {
		return CertificateBundle{}, errors.New("fastcert: at least one domain or IP is required for self-signed certificate")
	}
	if validityDays <= 0 {
		validityDays = 365
	}
	if strings.TrimSpace(orgName) == "" {
		orgName = "FastCert Self-Signed"
	}

	signer, keyPEM, err := GeneratePrivateKey(keyType)
	if err != nil {
		return CertificateBundle{}, err
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return CertificateBundle{}, err
	}

	cn := ""
	if len(domains) > 0 {
		cn = domains[0]
	} else {
		cn = ips[0].String()
	}

	netIPs := make([]net.IP, 0, len(ips))
	for _, addr := range ips {
		netIPs = append(netIPs, net.IP(addr.Unmap().AsSlice()))
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{orgName},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(time.Duration(validityDays) * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		DNSNames:              append([]string(nil), domains...),
		IPAddresses:           netIPs,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, signer.Public(), signer)
	if err != nil {
		return CertificateBundle{}, fmt.Errorf("fastcert: create self-signed cert: %w", err)
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	info, err := InspectPEMBytes(leafPEM, now)
	if err != nil {
		return CertificateBundle{}, err
	}
	return CertificateBundle{
		LeafPEM:      leafPEM,
		FullchainPEM: leafPEM,
		KeyPEM:       keyPEM,
		Info:         info,
	}, nil
}

// SplitPEMChain splits a PEM certificate bundle into its leaf certificate and remaining chain.
func SplitPEMChain(fullchainPEM []byte) (leafPEM, chainPEM []byte) {
	certs, err := tlsstore.ParseCertificatePEM(fullchainPEM)
	if err != nil {
		return nil, nil
	}
	return encodePEMChain(certs)
}

func encodePEMChain(certs []*x509.Certificate) (leafPEM, chainPEM []byte) {
	leafPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certs[0].Raw})
	for _, cert := range certs[1:] {
		chainPEM = append(chainPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})...)
	}
	return leafPEM, chainPEM
}

// parseIssuedBundle uses one strict certificate decode for metadata, key
// identity and canonical leaf/issuer PEM extraction. The flight still checks
// candidate SANs, algorithm, validity and full chain before adoption.
func parseIssuedBundle(fullchainPEM, keyPEM []byte, now time.Time) (CertificateBundle, error) {
	certs, err := tlsstore.ParseCertificatePEM(fullchainPEM)
	if err != nil {
		return CertificateBundle{}, err
	}
	signer, err := ParsePrivateKey(keyPEM)
	if err != nil {
		return CertificateBundle{}, err
	}
	if err := verifyParsedLeafMatchesSigner(certs[0], signer); err != nil {
		return CertificateBundle{}, err
	}
	leafPEM, chainPEM := encodePEMChain(certs)
	return CertificateBundle{
		LeafPEM: leafPEM, ChainPEM: chainPEM, FullchainPEM: fullchainPEM,
		KeyPEM: keyPEM, Info: certInfoFromLeaf(certs[0], now),
	}, nil
}

// GeneratePrivateKey creates a new leaf private key and its PEM encoding.
func GeneratePrivateKey(keyType string) (crypto.Signer, []byte, error) {
	switch strings.ToLower(strings.TrimSpace(keyType)) {
	case "", KeyTypeEC256:
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		der, err := x509.MarshalECPrivateKey(priv)
		if err != nil {
			return nil, nil, err
		}
		return priv, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), nil
	case KeyTypeEC384:
		priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		der, err := x509.MarshalECPrivateKey(priv)
		if err != nil {
			return nil, nil, err
		}
		return priv, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), nil
	case KeyTypeRSA2048:
		priv, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, nil, err
		}
		der := x509.MarshalPKCS1PrivateKey(priv)
		return priv, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: der}), nil
	default:
		return nil, nil, fmt.Errorf("%w: unsupported key_type %q", ErrValidation, keyType)
	}
}

// ParsePrivateKey decodes a PKCS8, EC, or PKCS1 PEM private key.
func ParsePrivateKey(keyPEM []byte) (crypto.Signer, error) {
	rest := keyPEM
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = next
		switch block.Type {
		case "EC PRIVATE KEY":
			return x509.ParseECPrivateKey(block.Bytes)
		case "RSA PRIVATE KEY":
			return x509.ParsePKCS1PrivateKey(block.Bytes)
		case "PRIVATE KEY":
			key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
			if err != nil {
				return nil, err
			}
			signer, ok := key.(crypto.Signer)
			if !ok {
				return nil, errors.New("fastcert: private key does not implement crypto.Signer")
			}
			return signer, nil
		}
	}
	return nil, errors.New("fastcert: no supported private key PEM block found")
}

// CreateCSR creates a DER-encoded X.509 certificate signing request for domains and ips.
func CreateCSR(signer crypto.Signer, domains []string, ips []netip.Addr) ([]byte, error) {
	if signer == nil {
		return nil, errors.New("fastcert: signer is required")
	}
	if len(domains) == 0 && len(ips) == 0 {
		return nil, errors.New("fastcert: at least one domain or IP is required for CSR")
	}
	netIPs := make([]net.IP, 0, len(ips))
	for _, addr := range ips {
		netIPs = append(netIPs, net.IP(addr.Unmap().AsSlice()))
	}
	tmpl := &x509.CertificateRequest{
		DNSNames:    append([]string(nil), domains...),
		IPAddresses: netIPs,
	}
	return x509.CreateCertificateRequest(rand.Reader, tmpl, signer)
}

// VerifyLeafMatchesSigner confirms the parsed leaf certificate public key equals signer.Public().
func VerifyLeafMatchesSigner(leafDER []byte, signer crypto.Signer) error {
	cert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return err
	}
	return verifyParsedLeafMatchesSigner(cert, signer)
}

func verifyParsedLeafMatchesSigner(cert *x509.Certificate, signer crypto.Signer) error {
	type equalPub interface {
		Equal(crypto.PublicKey) bool
	}
	eq, ok := cert.PublicKey.(equalPub)
	if !ok || !eq.Equal(signer.Public()) {
		return errors.New("fastcert: issued certificate public key does not match private key")
	}
	return nil
}

// NormalizeTargets validates, deduplicates, and sorts DNS SANs and IP SANs.
func NormalizeTargets(rawDomains, rawIPs []string) ([]string, []netip.Addr, error) {
	domains := make([]string, 0, len(rawDomains))
	seenDom := make(map[string]struct{}, len(rawDomains))
	for _, raw := range rawDomains {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		d, err := normalizeCertDNSName(raw)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: invalid DNS name %q: %v", ErrValidation, raw, err)
		}
		if _, dup := seenDom[d]; dup {
			continue
		}
		seenDom[d] = struct{}{}
		domains = append(domains, d)
	}
	sort.Strings(domains)

	ips := make([]netip.Addr, 0, len(rawIPs))
	seenIP := make(map[netip.Addr]struct{}, len(rawIPs))
	for _, raw := range rawIPs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		s = strings.TrimPrefix(strings.TrimSuffix(s, "]"), "[")
		addr, err := netip.ParseAddr(s)
		if err != nil || addr.Zone() != "" {
			return nil, nil, fmt.Errorf("%w: invalid IP SAN %q", ErrValidation, raw)
		}
		addr = addr.Unmap()
		if _, dup := seenIP[addr]; dup {
			continue
		}
		seenIP[addr] = struct{}{}
		ips = append(ips, addr)
	}
	sort.Slice(ips, func(i, j int) bool { return ips[i].Less(ips[j]) })
	return domains, ips, nil
}

func normalizeCertDNSName(raw string) (string, error) {
	s := domainmatch.NormalizeDomain(raw)
	if s == "" || len(s) > 253 {
		return "", errors.New("empty or exceeds 253 bytes")
	}
	if strings.Contains(s, "://") || strings.ContainsAny(s, "/:?#@ \t\r\n") {
		return "", errors.New("contains disallowed characters")
	}
	check := s
	if strings.HasPrefix(s, "*.") {
		check = s[2:]
		if strings.Contains(check, "*") || !strings.Contains(check, ".") {
			return "", errors.New("wildcard must be leftmost single label on a multi-label domain")
		}
	} else if strings.Contains(s, "*") {
		return "", errors.New("wildcard allowed only as leftmost label (*.)")
	}
	if _, err := netip.ParseAddr(check); err == nil {
		return "", errors.New("IP literal must be provided in ips, not domains")
	}
	for _, label := range strings.Split(check, ".") {
		if !dnsLabelPattern.MatchString(label) {
			return "", fmt.Errorf("invalid label %q", label)
		}
	}
	return s, nil
}

func describePublicKey(pub any) string {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k.Curve != nil {
			return fmt.Sprintf("ECDSA P-%d", k.Curve.Params().BitSize)
		}
		return "ECDSA"
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen())
	default:
		return "unknown"
	}
}

func isSafeID(id string) bool {
	return safeIDPattern.MatchString(id)
}
