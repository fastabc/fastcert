package fastcert

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// DNSTestProvider optionally verifies live DNS provider connectivity without
// mutating TXT records.
type DNSTestProvider interface {
	Test(ctx context.Context) error
}

// DNSTestResult summarizes a non-mutating DNS credential connectivity check.
type DNSTestResult struct {
	OK            bool      `json:"ok"`
	Provider      string    `json:"provider"`
	Message       string    `json:"message"`
	Zone          string    `json:"zone,omitempty"`
	EffectiveFQDN string    `json:"effective_fqdn,omitempty"`
	CheckedAt     time.Time `json:"checked_at"`
}

// TestDNSCredential verifies that credential id exists, instantiates its
// registered DNS provider cleanly, and optionally runs non-mutating connectivity
// or zone-preparation checks when supported. It never returns secret material.
func (m *Manager) TestDNSCredential(ctx context.Context, id, domain string) (DNSTestResult, error) {
	if !isSafeID(id) {
		return DNSTestResult{}, fmt.Errorf("%w: invalid credential id", ErrValidation)
	}
	row, err := m.ledgerFor(ctx).Get(ctx, CollDNSCreds, id)
	if err != nil {
		return DNSTestResult{}, err
	}
	rec, err := decodeDNSCredential(row)
	if err != nil {
		return DNSTestResult{}, err
	}
	resolved, err := m.resolveDNSProviderDetails(ctx, rec.Provider, id)
	if err != nil {
		return DNSTestResult{}, err
	}
	testCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	res := DNSTestResult{
		OK:        true,
		Provider:  resolved.name,
		Message:   "DNS credential initialized successfully",
		CheckedAt: m.now(),
	}
	if tester, ok := resolved.provider.(DNSTestProvider); ok {
		if err := tester.Test(testCtx); err != nil {
			if ctx.Err() != nil {
				return DNSTestResult{}, ctx.Err()
			}
			res.OK = false
			res.Message = FailureDetail(err)
			if res.Message == "" {
				res.Message = "DNS provider connectivity check failed"
			}
			return res, nil
		}
		res.Message = "DNS provider connectivity check passed"
	}
	domain = strings.TrimSpace(domain)
	if domain != "" {
		domains, _, err := NormalizeTargets([]string{domain}, nil)
		if err != nil {
			return DNSTestResult{}, err
		}
		if prep, ok := resolved.provider.(DNSCleanupProvider); ok {
			zone, err := resolved.configuredZone("")
			if err != nil {
				res.OK = false
				res.Message = FailureDetail(err)
				return res, nil
			}
			target := BuildDNSTarget(domains[0], "preflight.check", zone, "", 60)
			prepared, err := prepareDNSTarget(testCtx, prep, target, resolved.requiresZone || prep.ExactCleanup())
			if err != nil {
				if ctx.Err() != nil {
					return DNSTestResult{}, ctx.Err()
				}
				res.OK = false
				res.Message = FailureDetail(err)
				if res.Message == "" {
					res.Message = "DNS zone discovery check failed"
				}
				return res, nil
			}
			res.Zone = prepared.Zone
			res.EffectiveFQDN = prepared.EffectiveFQDN
		}
	}
	return res, nil
}

// DiscoverDNSZone resolves authoritative DNS zones and effective challenge
// FQDNs for the supplied domains using the selected provider or credential,
// without creating or modifying any DNS records.
func (m *Manager) DiscoverDNSZone(ctx context.Context, provider, credentialID string, domains []string, cnameTarget string) ([]DNSZoneResult, error) {
	normDomains, _, err := NormalizeTargets(domains, nil)
	if err != nil {
		return nil, err
	}
	if len(normDomains) == 0 {
		return nil, fmt.Errorf("%w: at least one domain is required", ErrValidation)
	}
	if credentialID != "" {
		if !isSafeID(credentialID) {
			return nil, fmt.Errorf("%w: invalid credential id", ErrValidation)
		}
		if _, err := m.ledgerFor(ctx).Get(ctx, CollDNSCreds, credentialID); err != nil {
			return nil, err
		}
	}
	resolved, err := m.resolveDNSProviderDetails(ctx, provider, credentialID)
	if err != nil {
		return nil, err
	}
	zone, err := resolved.configuredZone("")
	if err != nil {
		return nil, err
	}
	prep, ok := resolved.provider.(DNSCleanupProvider)
	if !ok {
		if zone == "" {
			return nil, &DiagnosticError{
				Detail: "DNS provider does not support automatic zone discovery; configure DNS zone explicitly",
				Err:    ErrValidation,
			}
		}
		out := make([]DNSZoneResult, 0, len(normDomains))
		for _, d := range normDomains {
			t := BuildDNSTarget(d, "preflight.check", zone, cnameTarget, 60)
			if err := validatePreparedDNSTarget(t, t, true); err != nil {
				return nil, err
			}
			out = append(out, DNSZoneResult{Identifier: d, Zone: t.Zone, EffectiveFQDN: t.EffectiveFQDN})
		}
		return out, nil
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	out := make([]DNSZoneResult, 0, len(normDomains))
	for _, d := range normDomains {
		target := BuildDNSTarget(d, "preflight.check", zone, cnameTarget, 60)
		prepared, err := prepareDNSTarget(lookupCtx, prep, target, resolved.requiresZone || prep.ExactCleanup())
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if errors.Is(err, context.DeadlineExceeded) {
				return nil, &DiagnosticError{Detail: "DNS zone discovery timed out", Err: ErrValidation}
			}
			return nil, err
		}
		out = append(out, DNSZoneResult{
			Identifier:    d,
			Zone:          prepared.Zone,
			EffectiveFQDN: prepared.EffectiveFQDN,
		})
	}
	return out, nil
}
