package fastcert

import (
	"context"
	"fmt"
	"math"
	"net/netip"
	"slices"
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
	Check    string            `json:"check"`
	Code     string            `json:"code,omitempty"`
	Severity string            `json:"severity,omitempty"` // info | warning | error
	Domain   string            `json:"domain,omitempty"`
	Status   string            `json:"status"` // ok | warning | error
	Detail   string            `json:"detail,omitempty"`
	Message  string            `json:"message,omitempty"`
	Params   map[string]string `json:"params,omitempty"`
	Details  map[string]any    `json:"details,omitempty"`
	DNSZones []DNSZoneResult   `json:"dns_zones,omitempty"`
}

func preflightSeverity(status string) string {
	switch status {
	case PreflightStatusError:
		return "error"
	case PreflightStatusWarning:
		return "warning"
	default:
		return "info"
	}
}

func makePreflightItem(check, status, code, detail string) PreflightItem {
	return PreflightItem{
		Check:    check,
		Code:     code,
		Severity: preflightSeverity(status),
		Status:   status,
		Detail:   detail,
		Message:  detail,
	}
}

// DNSZoneResult describes a resolved challenge route, not proof of DNS
// update permissions. It intentionally carries no credential or TXT value.
type DNSZoneResult struct {
	Identifier    string `json:"identifier"`
	Zone          string `json:"zone"`
	EffectiveFQDN string `json:"effective_fqdn"`
}

func normalizeCAName(ca string) string {
	switch strings.ToLower(strings.TrimSpace(ca)) {
	case "letsencrypt-staging":
		return CALetsEncryptStaging
	default:
		return strings.ToLower(strings.TrimSpace(ca))
	}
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
	rec.CA = normalizeCAName(rec.CA)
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
	items := []PreflightItem{makePreflightItem("clock", PreflightStatusOK, "CLOCK_OK", "")}
	if m.now().Year() < 2024 {
		items[0] = makePreflightItem("clock", PreflightStatusError, "CLOCK_INVALID", "system clock is before 2024")
	}
	settings, err := m.GetSettings(ctx)
	if err != nil {
		return nil, err
	}
	rec, domains, _, err := normalizeCertificateSpec(rec, settings.DefaultCA)
	if err != nil {
		detail := SanitizeDiagnosticDetail(err.Error())
		code := classifyConfigPreflightCode(detail)
		return append(items, makePreflightItem("configuration", PreflightStatusError, code, detail)), nil
	}
	targetItem := makePreflightItem("targets", PreflightStatusOK, "TARGETS_OK", "")
	if len(domains) == 1 {
		targetItem.Domain = domains[0]
	}
	items = append(items, targetItem)
	if err := m.checkDirectoryPolicy(rec); err != nil {
		items = append(items, makePreflightItem("directory", PreflightStatusError, "DIRECTORY_BLOCKED", FailureDetail(err)))
		return items, nil
	}
	if m.domainProof != nil {
		err := m.checkDomainProof(ctx, domains, rec.IPs)
		if err != nil {
			detail := FailureDetail(err)
			if detail == "" {
				detail = "identifier ownership verification failed"
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			items = append(items, makePreflightItem("domain_proof", PreflightStatusError, "DOMAIN_PROOF_FAILED", detail))
			// Like issuance, do not consult DNS or a credential-backed
			// zone lister for identifiers the host has not authorized.
			return items, nil
		}
		items = append(items, makePreflightItem("domain_proof", PreflightStatusOK, "DOMAIN_PROOF_OK", ""))
	}
	if rec.CA == CASelfSigned {
		return append(items, makePreflightItem("challenge", PreflightStatusOK, "CHALLENGE_SELFSIGNED_SKIP", "self-signed certificates do not use ACME challenges")), nil
	}
	if m.issuer == nil {
		items = append(items, makePreflightItem("issuer", PreflightStatusError, "ISSUER_UNCONFIGURED", "no ACME issuer configured"))
	} else {
		items = append(items, makePreflightItem("issuer", PreflightStatusOK, "ISSUER_OK", ""))
	}
	eab := rec.EAB
	if eab.KID == "" && eab.HMACKey == "" {
		eab = settings.DefaultEAB
	}
	if !validEAB(eab) {
		items = append(items, makePreflightItem("eab", PreflightStatusError, "EAB_INCOMPLETE", "both eab kid and hmac_key are required"))
	} else if eab.KID != "" {
		items = append(items, makePreflightItem("eab", PreflightStatusOK, "EAB_OK", ""))
	}
	switch rec.ChallengeType {
	case ChallengeDNS01:
		resolved, err := m.resolveDNSProviderDetails(ctx, rec.DNSProvider, rec.DNSCredentialID)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			items = append(items, makePreflightItem("dns_credentials", PreflightStatusError, "DNS_CREDENTIALS_UNAVAILABLE", "DNS-01 provider or credentials unavailable"))
		} else {
			items = append(items, makePreflightItem("dns_credentials", PreflightStatusOK, "DNS_CREDENTIALS_OK", ""))
			zone, err := resolved.configuredZone(normalizeDNSRouteName(rec.DNSZone))
			if err != nil {
				detail := FailureDetail(err)
				items = append(items, makePreflightItem("dns_zone", PreflightStatusError, classifyDNSZoneCode(detail), detail))
			} else if prep, ok := resolved.provider.(DNSCleanupProvider); ok {
				check, err := checkDNSTargets(ctx, prep, domains, zone, rec.DNSCNAMETarget, resolved.requiresZone)
				if err != nil {
					return nil, err
				}
				items = append(items, check)
			} else if resolved.requiresZone {
				items = append(items, checkExplicitDNSZone(domains, zone, rec.DNSCNAMETarget))
			}
		}
	case ChallengeTLSALPN01:
		if !m.tlsALPNEnabled {
			items = append(items, makePreflightItem("challenge", PreflightStatusError, "CHALLENGE_TLS_ALPN_DISABLED", "tls-alpn-01 is not enabled on this manager"))
		} else {
			items = append(items, makePreflightItem("challenge", PreflightStatusOK, "CHALLENGE_OK", ""))
		}
	default:
		items = append(items, makePreflightItem("challenge", PreflightStatusOK, "CHALLENGE_OK", ""))
	}
	return items, nil
}

func classifyConfigPreflightCode(detail string) string {
	lower := strings.ToLower(detail)
	switch {
	case strings.Contains(lower, "wildcard"):
		return "CONFIG_WILDCARD_REQUIRES_DNS01"
	case strings.Contains(lower, "ip san"):
		return "CONFIG_DNS01_NO_IP"
	case strings.Contains(lower, "custom_directory_url"):
		return "CONFIG_CUSTOM_DIRECTORY_REQUIRED"
	case strings.Contains(lower, "label"):
		return "CONFIG_INVALID_LABELS"
	case strings.Contains(lower, "domain or ip"):
		return "CONFIG_TARGETS_REQUIRED"
	default:
		return "CONFIG_INVALID"
	}
}

func classifyDNSZoneCode(detail string) string {
	lower := strings.ToLower(detail)
	switch {
	case strings.Contains(lower, "timed out"):
		return "DNS_ZONE_TIMEOUT"
	case strings.Contains(lower, "explicit dns zone is required"):
		return "DNS_ZONE_REQUIRED"
	case strings.Contains(lower, "outside configured dns zone"):
		return "DNS_ZONE_MISMATCH"
	case strings.Contains(lower, "no managed dns zone") || strings.Contains(lower, "unable to discover"):
		return "DNS_ZONE_NOT_FOUND"
	default:
		return "DNS_ZONE_INVALID"
	}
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

// HasDomainProof reports whether a host domain-ownership verifier is wired.
func (m *Manager) HasDomainProof() bool { return m.domainProof != nil }

// TLSALPNEnabled reports whether TLS-ALPN-01 challenge handling is enabled.
func (m *Manager) TLSALPNEnabled() bool { return m.tlsALPNEnabled }

// SchedulerReady reports whether the manager background lifecycle or external
// periodic scheduler is active.
func (m *Manager) SchedulerReady() bool {
	m.mu.RLock()
	running := m.state == managerRunning
	m.mu.RUnlock()
	return running || m.periodicRegistrar != nil
}

func checkDNSTargets(ctx context.Context, prep DNSCleanupProvider, domains []string, zone, cnameTarget string, requireZone bool) (PreflightItem, error) {
	item := makePreflightItem("dns_zone", PreflightStatusOK, "DNS_ZONE_OK", "")
	lookupCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	for _, domain := range domains {
		target := BuildDNSTarget(domain, "preflight.check", zone, cnameTarget, 60)
		prepared, err := prepareDNSTarget(lookupCtx, prep, target, requireZone || prep.ExactCleanup())
		if err != nil {
			if ctx.Err() != nil {
				return PreflightItem{}, ctx.Err()
			}
			if lookupCtx.Err() != nil {
				item.Status = PreflightStatusError
				item.Severity = "error"
				item.Code = "DNS_ZONE_TIMEOUT"
				item.Domain = domain
				item.Detail = "DNS zone preflight timed out; configure an explicit DNS zone and retry"
				item.Message = item.Detail
				return item, nil
			}
			if item.Status != PreflightStatusError {
				item.Status = PreflightStatusError
				item.Severity = "error"
				item.Domain = domain
				item.Detail = FailureDetail(err)
				if item.Detail == "" {
					item.Detail = "DNS-01 target zone validation failed"
				}
				item.Message = item.Detail
				item.Code = classifyDNSZoneCode(item.Detail)
			}
			// Continue to show successfully resolved SANs as well as the
			// first safe diagnostic; a partial result is still an error.
			continue
		}
		if prepared.Zone != "" {
			item.DNSZones = append(item.DNSZones, DNSZoneResult{
				Identifier: domain, Zone: prepared.Zone, EffectiveFQDN: prepared.EffectiveFQDN,
			})
		}
	}
	if item.Status == PreflightStatusError {
		return item, nil
	}
	if len(item.DNSZones) != len(domains) {
		item.Status = PreflightStatusWarning
		item.Severity = "warning"
		item.Code = "DNS_ZONE_PROVIDER_MANAGED"
		item.Detail = "DNS-01 provider manages its own routing; no concrete zone verified"
		item.Message = item.Detail
	} else if zone != "" {
		item.Code = "DNS_ZONE_OK"
		item.Detail = dnsZoneDetail("Configured DNS zone", item.DNSZones)
		item.Message = item.Detail
	} else {
		item.Code = "DNS_ZONE_OK"
		item.Detail = dnsZoneDetail("Resolved DNS zones", item.DNSZones)
		item.Message = item.Detail
	}
	return item, nil
}

// Keep CLI text useful without unbounded output; the structured projection
// retains the complete per-SAN routing result.
func dnsZoneDetail(prefix string, resolved []DNSZoneResult) string {
	zones := make([]string, 0, len(resolved))
	for _, r := range resolved {
		zones = append(zones, r.Zone)
	}
	slices.Sort(zones)
	zones = slices.Compact(zones)
	var detail strings.Builder
	detail.WriteString(prefix)
	detail.WriteString(": ")
	for i, zone := range zones {
		if i > 0 {
			detail.WriteString(", ")
		}
		if detail.Len()+len(zone) > 380 {
			fmt.Fprintf(&detail, "+%d more", len(zones)-i)
			break
		}
		detail.WriteString(zone)
	}
	detail.WriteString("; DNS write permissions not checked")
	return detail.String()
}

// Zone-requiring drivers without PrepareTarget can validate explicit routes
// without claiming discovery or DNS write readiness.
func checkExplicitDNSZone(domains []string, zone, cnameTarget string) PreflightItem {
	item := makePreflightItem("dns_zone", PreflightStatusOK, "DNS_ZONE_OK", "")
	for _, domain := range domains {
		target := BuildDNSTarget(domain, "preflight.check", zone, cnameTarget, 60)
		if err := validatePreparedDNSTarget(target, target, true); err != nil {
			detail := FailureDetail(err)
			out := makePreflightItem("dns_zone", PreflightStatusError, classifyDNSZoneCode(detail), detail)
			out.Domain = domain
			return out
		}
		item.DNSZones = append(item.DNSZones, DNSZoneResult{Identifier: domain, Zone: target.Zone, EffectiveFQDN: target.EffectiveFQDN})
	}
	item.Detail = dnsZoneDetail("Configured DNS zone", item.DNSZones)
	item.Message = item.Detail
	return item
}

func containsWildcard(domains []string) bool {
	for _, d := range domains {
		if strings.HasPrefix(d, "*.") {
			return true
		}
	}
	return false
}
