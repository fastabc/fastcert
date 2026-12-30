package fastcert

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/fastabc/fastkit/cryptox"
	"github.com/fastabc/fastkit/domainmatch"
	"github.com/fastabc/fastkit/errx"
)

const (
	dnsCleanupExact    = "exact"
	dnsCleanupManual   = "manual"
	dnsCleanupProcess  = "process"
	dnsCleanupClaimTTL = time.Minute
	dnsCleanupTimeout  = 15 * time.Second
)

func prepareDNSRecord(ctx context.Context, r resolvedDNSProvider, credentialID string, target DNSTarget) (PendingDNSRecord, DNSTarget, error) {
	zone, err := r.configuredZone(target.Zone)
	if err != nil {
		return PendingDNSRecord{}, DNSTarget{}, err
	}
	target.Zone = zone
	mode := dnsCleanupManual
	if r.stateful {
		mode = dnsCleanupProcess
	}
	if p, ok := r.provider.(DNSCleanupProvider); ok {
		var err error
		target, err = prepareDNSTarget(ctx, p, target, r.requiresZone || p.ExactCleanup())
		if err != nil {
			return PendingDNSRecord{}, DNSTarget{}, err
		}
		if !r.stateful && p.ExactCleanup() && (credentialID == "" || r.credentialVersion != "") {
			mode = dnsCleanupExact
		}
	} else if r.requiresZone {
		if err := validatePreparedDNSTarget(target, target, true); err != nil {
			return PendingDNSRecord{}, DNSTarget{}, err
		}
	}
	rec := PendingDNSRecord{
		Provider: r.name, CredentialID: credentialID, CredentialVersion: r.credentialVersion,
		Identifier: target.Identifier, Domain: target.Domain, FQDN: target.FQDN, EffectiveFQDN: target.EffectiveFQDN,
		Value: target.Value, Zone: target.Zone, StatefulOnly: r.stateful, CleanupStatus: "pending", CleanupMode: mode,
	}
	if mode == dnsCleanupExact {
		if _, ok := rec.exactTarget(); !ok {
			return PendingDNSRecord{}, DNSTarget{}, fmt.Errorf("%w: exact DNS cleanup requires canonical record and explicit zone", ErrValidation)
		}
	}
	return rec, target, nil
}

// configuredZone binds an explicitly configured routing decision before
// asking any provider to prepare a target. Recovery already has the recorded
// explicit zone and therefore never needs the current host default.
func (r resolvedDNSProvider) configuredZone(zone string) (string, error) {
	if zone == "" {
		if p, ok := r.provider.(DNSDefaultZoneProvider); ok {
			zone = p.DefaultZone()
		}
	}
	if zone != "" && !validDNSRouteZone(zone) {
		return "", &DiagnosticError{Detail: "DNS-01 configured zone is invalid", Err: ErrValidation}
	}
	if zone == "" && r.requiresZone && !r.autoZone {
		return "", explicitDNSZoneRequired()
	}
	return zone, nil
}

func validDNSRouteZone(zone string) bool {
	// A DNS authority is a record owner, not a certificate SAN. It may,
	// for example, be delegated at _acme-challenge.example.test itself.
	if _, err := netip.ParseAddr(zone); err == nil {
		return false
	}
	return validDNSCleanupOwner(zone + ".")
}

func explicitDNSZoneRequired() error {
	return &DiagnosticError{Detail: "DNS-01 provider: explicit DNS zone is required", Err: ErrValidation}
}

// prepareDNSTarget is shared by preflight, issuance and recovery. Never
// accept a preparer that silently replaces an explicit zone, TXT identity or
// effective owner. Only a previously empty zone and TTL may be supplied.
func prepareDNSTarget(ctx context.Context, p DNSCleanupProvider, target DNSTarget, requireZone bool) (DNSTarget, error) {
	if err := ctx.Err(); err != nil {
		return DNSTarget{}, err
	}
	if err := validatePreparedDNSTarget(target, target, false); err != nil {
		return DNSTarget{}, err
	}
	prepared, err := p.PrepareTarget(ctx, target)
	if err != nil {
		detail := FailureDetail(err)
		if detail == "" {
			detail = "DNS provider target preparation failed"
		}
		return DNSTarget{}, errx.SafeError(detail, err)
	}
	if err := ctx.Err(); err != nil {
		return DNSTarget{}, err
	}
	if err := validatePreparedDNSTarget(target, prepared, requireZone); err != nil {
		return DNSTarget{}, err
	}
	return prepared, nil
}

func validatePreparedDNSTarget(original, prepared DNSTarget, requireZone bool) error {
	identity := prepared
	identity.Zone, identity.TTL = original.Zone, original.TTL
	if identity != original || (original.Zone != "" && prepared.Zone != original.Zone) {
		return &DiagnosticError{Detail: "DNS-01 provider changed the requested challenge target", Err: ErrValidation}
	}
	if !validDNSCleanupOwner(prepared.EffectiveFQDN) {
		return &DiagnosticError{Detail: "DNS-01 effective challenge owner is invalid", Err: ErrValidation}
	}
	if prepared.Zone == "" {
		if requireZone {
			return &DiagnosticError{Detail: "DNS-01 provider did not resolve a zone; configure an explicit DNS zone", Err: ErrValidation}
		}
		return nil
	}
	zone := prepared.Zone
	if !validDNSRouteZone(zone) {
		return &DiagnosticError{Detail: "DNS-01 provider zone is invalid", Err: ErrValidation}
	}
	if prepared.EffectiveFQDN != zone+"." && !strings.HasSuffix(prepared.EffectiveFQDN, "."+zone+".") {
		return &DiagnosticError{Detail: "DNS-01 challenge owner is outside configured DNS zone", Err: ErrValidation}
	}
	return nil
}

// exactTarget rebuilds only the non-secret identity needed by an exact TXT
// deleter. Records without exact cleanup mode, malformed or unrelated owner/zone pairs,
// and providers requiring token/key authorization are never replayed.
func (r PendingDNSRecord) exactTarget() (DNSTarget, bool) {
	if r.CleanupMode != dnsCleanupExact || r.StatefulOnly || r.Provider == "" || (r.CredentialID != "" && r.CredentialVersion == "") {
		return DNSTarget{}, false
	}
	if r.Domain == "" || r.Domain != strings.TrimPrefix(domainmatch.NormalizeDomain(r.Identifier), "*.") ||
		r.FQDN != "_acme-challenge."+r.Domain+"." || r.Zone == "" ||
		r.Zone != domainmatch.NormalizeDomain(r.Zone) ||
		r.EffectiveFQDN != strings.TrimSuffix(domainmatch.NormalizeDomain(r.EffectiveFQDN), ".")+"." {
		return DNSTarget{}, false
	}
	if name, err := normalizeCertDNSName(r.Identifier); err != nil || name != r.Identifier {
		return DNSTarget{}, false
	}
	if !validDNSRouteZone(r.Zone) {
		return DNSTarget{}, false
	}
	if !validDNSCleanupOwner(r.EffectiveFQDN) || !validDNSCleanupOwner(r.FQDN) {
		return DNSTarget{}, false
	}
	if r.EffectiveFQDN != r.Zone+"." && !strings.HasSuffix(r.EffectiveFQDN, "."+r.Zone+".") {
		return DNSTarget{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(r.Value)
	if err != nil || len(raw) != 32 || base64.RawURLEncoding.EncodeToString(raw) != r.Value {
		return DNSTarget{}, false
	}
	return DNSTarget{Identifier: r.Identifier, Domain: r.Domain, FQDN: r.FQDN, EffectiveFQDN: r.EffectiveFQDN, Value: r.Value, Zone: r.Zone}, true
}

func validDNSCleanupOwner(fqdn string) bool {
	if !strings.HasSuffix(fqdn, ".") || len(fqdn) > 254 {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(fqdn, "."), ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

func dnsCleanupFailed(r *PendingDNSRecord, now time.Time) {
	r.CleanupStatus = "cleanup_pending"
	r.CleanupError = "DNS cleanup failed"
	if r.CleanupMode != dnsCleanupExact {
		r.CleanupMode = dnsCleanupManual
		r.CleanupError = "manual DNS cleanup required"
		r.CleanupNextAt = time.Time{}
		return
	}
	// Retry with a bounded exponential delay; a failed record remains visible.
	delay := time.Minute * time.Duration(1<<min(max(r.CleanupAttempts-1, 0), 6))
	r.CleanupNextAt = now.Add(min(delay, time.Hour))
}
func dnsCleanupSucceeded(r *PendingDNSRecord) {
	r.CleanupStatus = "cleaned"
	r.CleanupError = ""
	r.CleanupNextAt = time.Time{}
}

// recoverDNSRecords claims each eligible exact cleanup under the operation's
// cert fence. The provider call remains outside the transaction; replay after
// an interrupted worker is allowed only for exact, idempotent deletions.
func (m *Manager) recoverDNSRecords(ctx context.Context, op Operation) error {
	if isActiveOperationState(op.State) || op.State == StatePending {
		return nil
	}
	for i := range op.DNSRecords {
		claim, err := cryptox.RandomID("dns_cleanup_")
		if err != nil {
			return err
		}
		var claimed PendingDNSRecord
		err = m.withTx(ctx, func(tx *storeTx) error {
			// Only a claim from the committed attempt permits a provider call.
			claimed = PendingDNSRecord{}
			if err := tx.Fence(ctx, "cert:"+op.CertID); err != nil {
				return err
			}
			var latest Operation
			err := readStoredOperation(ctx, tx, op.OperationID, &latest)
			if errors.Is(err, ErrNotFound) {
				return nil
			}
			if err != nil {
				return err
			}
			if latest.CertID != op.CertID || latest.Dispatch != op.Dispatch || isActiveOperationState(latest.State) || latest.State == StatePending || i >= len(latest.DNSRecords) {
				return nil
			}
			r := &latest.DNSRecords[i]
			now := m.now()
			if (r.CleanupStatus != "pending" && r.CleanupStatus != "cleanup_pending") ||
				now.Before(r.CleanupNextAt) || now.Before(r.CleanupClaimUntil) {
				return nil
			}
			if _, ok := r.exactTarget(); !ok {
				if r.CleanupMode == dnsCleanupManual && r.CleanupStatus == "cleanup_pending" {
					return nil
				}
				r.CleanupMode = dnsCleanupManual
				r.CleanupStatus = "cleanup_pending"
				r.CleanupError = "manual DNS cleanup required; exact record identity or provider capability unavailable"
				r.CleanupClaim, r.CleanupClaimUntil = "", time.Time{}
			} else {
				r.CleanupClaim, r.CleanupClaimUntil = claim, now.Add(dnsCleanupClaimTTL)
				if r.CleanupAttempts < 1000000 {
					r.CleanupAttempts++
				}
				claimed = *r
			}
			latest.UpdatedAt = now
			return putJSON(ctx, tx, CollOperations, latest.OperationID, latest)
		})
		if err != nil {
			return err
		}
		if claimed.CleanupClaim != claim {
			continue
		}
		target, _ := claimed.exactTarget()
		cleanCtx, cancel := context.WithTimeout(ctx, dnsCleanupTimeout)
		r, providerErr := m.resolveDNSProviderDetails(cleanCtx, claimed.Provider, claimed.CredentialID)
		var cleanupErr error
		var manualReason string
		switch {
		case providerErr != nil:
			if errors.Is(providerErr, ErrDNSUnavailable) || errors.Is(providerErr, ErrValidation) {
				manualReason = "manual DNS cleanup required; provider or credentials unavailable"
			} else {
				cleanupErr = providerErr
			}
		case r.name != claimed.Provider || r.credentialVersion != claimed.CredentialVersion || r.stateful:
			manualReason = "manual DNS cleanup required; provider or credential identity changed"
		default:
			if p, ok := r.provider.(DNSCleanupProvider); !ok || !p.ExactCleanup() {
				manualReason = "manual DNS cleanup required; exact deletion not supported"
			} else if _, err := prepareDNSTarget(cleanCtx, p, target, true); err != nil {
				if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
					cleanupErr = err
				} else {
					manualReason = "manual DNS cleanup required; target no longer matches provider routing"
				}
			} else {
				cleanupErr = r.provider.CleanUp(cleanCtx, target)
			}
		}
		cancel()
		// Persist outcome even if maintenance's caller was canceled.
		finishCtx, finishCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		err = m.withTx(finishCtx, func(tx *storeTx) error {
			if err := tx.Fence(finishCtx, "cert:"+op.CertID); err != nil {
				return err
			}
			var latest Operation
			err := readStoredOperation(finishCtx, tx, op.OperationID, &latest)
			if errors.Is(err, ErrNotFound) {
				return nil
			}
			if err != nil {
				return err
			}
			if latest.CertID != op.CertID || latest.Dispatch != op.Dispatch || isActiveOperationState(latest.State) || latest.State == StatePending || i >= len(latest.DNSRecords) {
				return nil
			}
			r := &latest.DNSRecords[i]
			if r.CleanupClaim != claim {
				return nil
			}
			r.CleanupClaim, r.CleanupClaimUntil = "", time.Time{}
			if manualReason != "" {
				r.CleanupStatus, r.CleanupMode, r.CleanupError = "cleanup_pending", dnsCleanupManual, manualReason
				r.CleanupNextAt = time.Time{}
			} else if cleanupErr != nil {
				dnsCleanupFailed(r, m.now())
			} else {
				dnsCleanupSucceeded(r)
			}
			latest.UpdatedAt = m.now()
			return putJSON(finishCtx, tx, CollOperations, latest.OperationID, latest)
		})
		finishCancel()
		if err != nil {
			return err
		}
	}
	return nil
}
