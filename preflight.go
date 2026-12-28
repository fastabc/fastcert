package fastcert

import (
	"context"
	"fmt"
	"math"
	"net/netip"
	"strings"
	"time"

	"github.com/fastabc/fastkit/netx/ssrf"
)

// Preflight check result statuses reported in PreflightItem.Status.
const (
	PreflightStatusOK      = "ok"
	PreflightStatusWarning = "warning"
	PreflightStatusError   = "error"
)

// PreflightItem describes a single pre-issuance readiness check result.
// Check is one of: clock, configuration, targets, directory, domain_proof,
// issuer, eab, dns_credentials, dns_zone, challenge.
type PreflightItem struct {
	Check  string `json:"check"`
	Status string `json:"status"` // ok | warning | error
	Detail string `json:"detail,omitempty"`
}

// supportedCA defines the selectors shared by global defaults and certificate specs.
func supportedCA(ca string) bool {
	switch ca {
	case CALetsEncrypt, CALetsEncryptStaging, CACustom, CASelfSigned:
		return true
	default:
		return false
	}
}

// normalizeCertificateSpec is the common pure configuration grammar used by
// Configure, Preflight and Issue. Host/network readiness is checked separately.
func normalizeCertificateSpec(rec CertificateRecord, defaultCA string) (CertificateRecord, []string, []netip.Addr, error) {
	fail := func(reason string) (CertificateRecord, []string, []netip.Addr, error) {
		return CertificateRecord{}, nil, nil, fmt.Errorf("%w: %s", ErrValidation, reason)
	}
	if !validCertificateLabels(rec.Labels) {
		return fail("invalid certificate labels")
	}
	if rec.RenewBeforeSeconds < 0 || rec.RenewBeforeSeconds > math.MaxInt64/int64(time.Second) {
		return fail("invalid renewal lead")
	}
	domains, ips, err := NormalizeTargets(rec.Domains, rec.IPs)
	if err != nil {
		return CertificateRecord{}, nil, nil, err
	}
	if len(domains) == 0 && len(ips) == 0 {
		return fail("at least one domain or IP is required")
	}
	rec.Domains = domains
	rec.IPs = make([]string, len(ips))
	for i, ip := range ips {
		rec.IPs[i] = ip.String()
	}
	if rec.CA == "" {
		rec.CA = defaultCA
	}
	if rec.CA == "" {
		rec.CA = CALetsEncrypt
	}
	if !supportedCA(rec.CA) {
		return fail("unsupported CA")
	}
	if rec.CA == CACustom {
		rec.CustomDirectoryURL = strings.TrimSpace(rec.CustomDirectoryURL)
		if rec.CustomDirectoryURL == "" {
			return fail("custom_directory_url is required")
		}
	}
	rec.KeyType = strings.ToLower(strings.TrimSpace(rec.KeyType))
	if rec.KeyType == "" {
		rec.KeyType = KeyTypeEC256
	}
	switch rec.KeyType {
	case KeyTypeEC256, KeyTypeEC384, KeyTypeRSA2048:
	default:
		return fail("unsupported key type")
	}
	rec.Profile = strings.TrimSpace(rec.Profile)
	if rec.Profile == "" {
		rec.Profile = ProfileAuto
	}
	if len(rec.Profile) > 128 || strings.ContainsAny(rec.Profile, "\r\n\t ") {
		return fail("invalid issuance profile")
	}
	rec.ChallengeType = strings.ToLower(strings.TrimSpace(rec.ChallengeType))
	if rec.ChallengeType == "" {
		rec.ChallengeType = ChallengeHTTP01
	}
	switch rec.ChallengeType {
	case ChallengeHTTP01, ChallengeTLSALPN01, ChallengeDNS01:
	default:
		return fail("unsupported challenge type")
	}
	rec.DNSProvider = normalizeProviderName(rec.DNSProvider)
	if rec.CA != CASelfSigned {
		if rec.ChallengeType == ChallengeDNS01 && len(ips) > 0 {
			return fail("dns-01 does not support IP SANs")
		}
		if rec.ChallengeType != ChallengeDNS01 && containsWildcard(domains) {
			return fail("wildcard domains require dns-01")
		}
	}
	return rec, domains, ips, nil
}

// checkDirectoryPolicy validates the CA URL without network access, using
// exactly the policy that the real issuer's HTTP client receives.
func (m *Manager) checkDirectoryPolicy(rec CertificateRecord) error {
	if rec.CA == CASelfSigned {
		return nil
	}
	directory, err := m.resolveDirectoryURL(rec)
	if err != nil {
		return err
	}
	p := m.ssrfPolicy
	p.AllowLoopback = p.AllowLoopback || m.allowLoopback
	p.AllowPlainHTTP = p.AllowPlainHTTP || m.allowPlainHTTP
	if err := ssrf.ValidateURL(directory, p); err != nil {
		return &DiagnosticError{Detail: "CA directory URL is invalid or blocked by host network policy", Err: err}
	}
	return nil
}

func validEAB(eab EABConfig) bool { return (eab.KID == "") == (eab.HMACKey == "") }

func (m *Manager) checkDomainProof(ctx context.Context, domains, ips []string) error {
	if m.domainProof == nil {
		return nil
	}
	proofs, err := m.domainProof.Check(ctx, domains, ips)
	if err != nil {
		return err
	}
	want := make(map[string]bool, len(domains)+len(ips))
	for _, d := range domains {
		want[d] = true
	}
	for _, ip := range ips {
		want[ip] = true
	}
	for _, p := range proofs {
		if !p.Verified || !want[p.Identifier] {
			return &DiagnosticError{Detail: "identifier ownership verification failed or returned unexpected identifiers"}
		}
		delete(want, p.Identifier)
	}
	if len(want) != 0 {
		return &DiagnosticError{Detail: "identifier ownership verification did not cover every requested identifier"}
	}
	return nil
}

// Preflight runs non-mutating readiness checks for the same specification
// grammar as Configure and Issue. It performs no order creation or DNS writes.
func (m *Manager) Preflight(ctx context.Context, rec CertificateRecord) ([]PreflightItem, error) {
	items := []PreflightItem{{Check: "clock", Status: PreflightStatusOK}}
	if m.now().Year() < 2024 {
		items[0] = PreflightItem{Check: "clock", Status: PreflightStatusError, Detail: "system clock is before 2024"}
	}
	settings, err := m.GetSettings(ctx)
	if err != nil {
		return nil, err
	}
	rec, domains, _, err := normalizeCertificateSpec(rec, settings.DefaultCA)
	if err != nil {
		return append(items, PreflightItem{Check: "configuration", Status: PreflightStatusError, Detail: SanitizeDiagnosticDetail(err.Error())}), nil
	}
	items = append(items, PreflightItem{Check: "targets", Status: PreflightStatusOK})
	if err := m.checkDirectoryPolicy(rec); err != nil {
		items = append(items, PreflightItem{Check: "directory", Status: PreflightStatusError, Detail: FailureDetail(err)})
		return items, nil
	}
	if m.domainProof != nil {
		err := m.checkDomainProof(ctx, domains, rec.IPs)
		if err != nil {
			detail := FailureDetail(err)
			if detail == "" {
				detail = "identifier ownership verification failed"
			}
			items = append(items, PreflightItem{Check: "domain_proof", Status: PreflightStatusError, Detail: detail})
		} else {
			items = append(items, PreflightItem{Check: "domain_proof", Status: PreflightStatusOK})
		}
	}
	if rec.CA == CASelfSigned {
		return append(items, PreflightItem{Check: "challenge", Status: PreflightStatusOK, Detail: "self-signed certificates do not use ACME challenges"}), nil
	}
	if m.issuer == nil {
		items = append(items, PreflightItem{Check: "issuer", Status: PreflightStatusError, Detail: "no ACME issuer configured"})
	} else {
		items = append(items, PreflightItem{Check: "issuer", Status: PreflightStatusOK})
	}
	eab := rec.EAB
	if eab.KID == "" && eab.HMACKey == "" {
		eab = settings.DefaultEAB
	}
	if !validEAB(eab) {
		items = append(items, PreflightItem{Check: "eab", Status: PreflightStatusError, Detail: "both eab kid and hmac_key are required"})
	} else if eab.KID != "" {
		items = append(items, PreflightItem{Check: "eab", Status: PreflightStatusOK})
	}
	switch rec.ChallengeType {
	case ChallengeDNS01:
		resolved, err := m.resolveDNSProviderDetails(ctx, rec.DNSProvider, rec.DNSCredentialID)
		if err != nil {
			items = append(items, PreflightItem{Check: "dns_credentials", Status: PreflightStatusError, Detail: "DNS-01 provider or credentials unavailable"})
		} else {
			items = append(items, PreflightItem{Check: "dns_credentials", Status: PreflightStatusOK})
			if prep, ok := resolved.provider.(DNSCleanupProvider); ok {
				if err := checkDNSTargets(prep, domains, rec.DNSZone, rec.DNSCNAMETarget); err != nil {
					detail := FailureDetail(err)
					if detail == "" {
						detail = "DNS-01 target zone validation failed"
					}
					items = append(items, PreflightItem{Check: "dns_zone", Status: PreflightStatusError, Detail: detail})
				} else {
					items = append(items, PreflightItem{Check: "dns_zone", Status: PreflightStatusOK})
				}
			}
		}
	case ChallengeTLSALPN01:
		if !m.tlsALPNEnabled {
			items = append(items, PreflightItem{Check: "challenge", Status: PreflightStatusError, Detail: "tls-alpn-01 is not enabled on this manager"})
		} else {
			items = append(items, PreflightItem{Check: "challenge", Status: PreflightStatusOK})
		}
	default:
		items = append(items, PreflightItem{Check: "challenge", Status: PreflightStatusOK})
	}
	return items, nil
}

// SupportedChallenges lists challenge mechanisms wired into this manager.
// It does not claim the public ingress or a particular DNS zone is reachable.
func (m *Manager) SupportedChallenges() []string {
	types := []string{ChallengeHTTP01}
	hasDNS := m.dnsRegistry.HasProviders()
	if hasDNS {
		types = append(types, ChallengeDNS01)
	}
	if m.tlsALPNEnabled {
		types = append(types, ChallengeTLSALPN01)
	}
	return types
}

func checkDNSTargets(prep DNSCleanupProvider, domains []string, zone, cnameTarget string) error {
	for _, domain := range domains {
		target := BuildDNSTarget(domain, "preflight.check", zone, cnameTarget, 60)
		if _, err := prep.PrepareTarget(target); err != nil {
			return err
		}
	}
	return nil
}

func containsWildcard(domains []string) bool {
	for _, d := range domains {
		if strings.HasPrefix(d, "*.") {
			return true
		}
	}
	return false
}
