package fastcert

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/fastabc/fastkit/cryptox"
	"github.com/fastabc/fastkit/domainmatch"
)

const (
	dnsCleanupExact    = "exact"
	dnsCleanupManual   = "manual"
	dnsCleanupProcess  = "process"
	dnsCleanupClaimTTL = time.Minute
	dnsCleanupTimeout  = 15 * time.Second
)

func prepareDNSRecord(r resolvedDNSProvider, credentialID string, target DNSTarget) (PendingDNSRecord, DNSTarget, error) {
	mode := dnsCleanupManual
	if r.stateful {
		mode = dnsCleanupProcess
	}
	if p, ok := r.provider.(DNSCleanupProvider); ok {
		var err error
		target, err = p.PrepareTarget(target)
		if err != nil {
			return PendingDNSRecord{}, DNSTarget{}, err
		}
		if !r.stateful && p.ExactCleanup() && (credentialID == "" || r.credentialVersion != "") {
			mode = dnsCleanupExact
		}
	}
	rec := PendingDNSRecord{
		Provider: r.name, CredentialID: credentialID, CredentialRevision: r.credentialRevision, CredentialVersion: r.credentialVersion,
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

// exactTarget rebuilds only the non-secret identity needed by an exact TXT
// deleter. Incomplete legacy records, malformed or unrelated owner/zone pairs,
// and providers requiring token/key authorization are never replayed.
func (r PendingDNSRecord) exactTarget() (DNSTarget, bool) {
	if r.CleanupMode != dnsCleanupExact || r.StatefulOnly || r.Provider == "" || (r.CredentialID != "" && (r.CredentialRevision == 0 || r.CredentialVersion == "")) {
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
	if zone, err := normalizeCertDNSName(r.Zone); err != nil || zone != r.Zone || strings.Contains(zone, "*") {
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
		err = m.store.WithTx(ctx, func(tx Tx) error {
			if err := tx.Fence(ctx, "cert:"+op.CertID); err != nil {
				return err
			}
			var latest Operation
			err := getJSON(ctx, tx, CollOperations, op.OperationID, &latest)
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
		case r.name != claimed.Provider || r.credentialRevision != claimed.CredentialRevision || r.credentialVersion != claimed.CredentialVersion || r.stateful:
			manualReason = "manual DNS cleanup required; provider or credential identity changed"
		default:
			if p, ok := r.provider.(DNSCleanupProvider); !ok || !p.ExactCleanup() {
				manualReason = "manual DNS cleanup required; exact deletion not supported"
			} else if prepared, err := p.PrepareTarget(target); err != nil || prepared.Zone != target.Zone || prepared.EffectiveFQDN != target.EffectiveFQDN || prepared.Value != target.Value {
				manualReason = "manual DNS cleanup required; target no longer matches provider routing"
			} else {
				cleanupErr = r.provider.CleanUp(cleanCtx, target)
			}
		}
		cancel()
		// Persist outcome even if maintenance's caller was canceled.
		finishCtx, finishCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		err = m.store.WithTx(finishCtx, func(tx Tx) error {
			if err := tx.Fence(finishCtx, "cert:"+op.CertID); err != nil {
				return err
			}
			var latest Operation
			err := getJSON(finishCtx, tx, CollOperations, op.OperationID, &latest)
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
