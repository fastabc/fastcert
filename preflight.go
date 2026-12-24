package fastcert

import (
	"context"
	"strings"
)

// PreflightItem describes a single pre-issuance readiness check result.
type PreflightItem struct {
	Check  string `json:"check"`  // domain_proof | challenge | dns_credentials | dns_zone | eab | clock
	Status string `json:"status"` // ok | warning | error
	Detail string `json:"detail,omitempty"`
}

// Preflight runs non-mutating readiness checks for a certificate specification.
func (m *Manager) Preflight(ctx context.Context, rec CertificateRecord) ([]PreflightItem, error) {
	var items []PreflightItem
	if m.now().Year() < 2024 {
		items = append(items, PreflightItem{
			Check:  "clock",
			Status: "error",
			Detail: "system clock is before 2024",
		})
	} else {
		items = append(items, PreflightItem{Check: "clock", Status: "ok"})
	}

	domains, ips, err := NormalizeTargets(rec.Domains, rec.IPs)
	if err != nil {
		items = append(items, PreflightItem{
			Check:  "targets",
			Status: "error",
			Detail: err.Error(),
		})
		return items, nil
	}
	ipStrs := make([]string, len(ips))
	for i, ip := range ips {
		ipStrs[i] = ip.String()
	}

	if m.domainProof != nil {
		proofs, err := m.domainProof.Check(ctx, domains, ipStrs)
		if err != nil {
			items = append(items, PreflightItem{
				Check:  "domain_proof",
				Status: "error",
				Detail: FailureDetail(err),
			})
		} else {
			unverified := 0
			for _, p := range proofs {
				if !p.Verified {
					unverified++
				}
			}
			if unverified > 0 {
				items = append(items, PreflightItem{
					Check:  "domain_proof",
					Status: "error",
					Detail: "one or more identifiers failed ownership verification",
				})
			} else {
				items = append(items, PreflightItem{Check: "domain_proof", Status: "ok"})
			}
		}
	}

	if rec.EAB.KID != "" || rec.EAB.HMACKey != "" {
		if rec.EAB.KID == "" || rec.EAB.HMACKey == "" {
			items = append(items, PreflightItem{
				Check:  "eab",
				Status: "error",
				Detail: "both eab kid and hmac_key are required",
			})
		} else {
			items = append(items, PreflightItem{Check: "eab", Status: "ok"})
		}
	}

	ch := rec.ChallengeType
	if ch == "" {
		ch = ChallengeHTTP01
	}
	switch ch {
	case ChallengeDNS01:
		if len(ips) > 0 {
			items = append(items, PreflightItem{
				Check:  "challenge",
				Status: "error",
				Detail: "dns-01 does not support IP SANs",
			})
		} else if _, _, err := m.resolveDNSProvider(ctx, rec.DNSProvider, rec.DNSCredentialID); err != nil {
			items = append(items, PreflightItem{
				Check:  "dns_credentials",
				Status: "error",
				Detail: "DNS-01 provider is not registered or credentials are missing",
			})
		} else {
			items = append(items, PreflightItem{Check: "dns_credentials", Status: "ok"})
		}
	case ChallengeTLSALPN01:
		if !m.tlsALPNEnabled {
			items = append(items, PreflightItem{
				Check:  "challenge",
				Status: "error",
				Detail: "tls-alpn-01 is not enabled on this manager",
			})
		} else if containsWildcard(domains) {
			items = append(items, PreflightItem{
				Check:  "challenge",
				Status: "error",
				Detail: "tls-alpn-01 does not support wildcard domains",
			})
		} else {
			items = append(items, PreflightItem{Check: "challenge", Status: "ok"})
		}
	case ChallengeHTTP01:
		if containsWildcard(domains) {
			items = append(items, PreflightItem{
				Check:  "challenge",
				Status: "error",
				Detail: "http-01 does not support wildcard domains",
			})
		} else {
			items = append(items, PreflightItem{Check: "challenge", Status: "ok"})
		}
	default:
		items = append(items, PreflightItem{
			Check:  "challenge",
			Status: "error",
			Detail: "unsupported challenge type",
		})
	}
	return items, nil
}

// SupportedChallenges lists challenge mechanisms wired into this manager.
// It does not claim the public ingress or a particular DNS zone is reachable.
func (m *Manager) SupportedChallenges() []string {
	types := []string{ChallengeHTTP01}
	m.mu.RLock()
	hasDNS := len(m.dnsFactories) > 0
	m.mu.RUnlock()
	if hasDNS {
		types = append(types, ChallengeDNS01)
	}
	if m.tlsALPNEnabled {
		types = append(types, ChallengeTLSALPN01)
	}
	return types
}

func containsWildcard(domains []string) bool {
	for _, d := range domains {
		if strings.HasPrefix(d, "*.") {
			return true
		}
	}
	return false
}
