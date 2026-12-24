//go:build fastcert_acme

package https

import (
	"context"
	"errors"

	"github.com/fastabc/fastcert"
)

// resolveState validates every record before any configuration changes.
// Known deterministic IDs and the former single-host ID are reusable only
// for the same canonical hostname and CA. Foreign IDs and duplicate records
// fail closed, rather than silently taking over another issuer's state.
func (a *acmeSource) resolveState(ctx context.Context) ([]fastcert.CertificateRecord, error) {
	rows, e := a.m.List(ctx)
	if e != nil {
		return nil, errors.New("https: cannot read ACME state with configured seal key")
	}
	seen := make(map[string]bool, len(rows))
	for _, r := range rows {
		if len(r.Domains) != 1 || !validACMEHost(r.Domains[0]) || len(r.IPs) != 0 || !a.matchesIssuer(r) {
			return nil, errors.New("https: ACME state_dir contains a foreign certificate or issuer")
		}
		host := r.Domains[0]
		if seen[host] || (r.ID != acmeCertID(host) && r.ID != servingCertID) {
			return nil, errors.New("https: ACME state_dir contains a foreign or duplicate certificate identity")
		}
		seen[host] = true
		if slot := a.slots[host]; slot != nil {
			slot.id = r.ID
		}
	}
	a.byID = make(map[string]*acmeSlot, len(a.hosts))
	for _, host := range a.hosts {
		slot := a.slots[host]
		a.byID[slot.id] = slot
	}
	return rows, nil
}

func (a *acmeSource) configureState(ctx context.Context, cfg ACMEConfig, rows []fastcert.CertificateRecord) error {
	// Removed managed names remain encrypted and disabled; no keys are deleted
	// and the same ID is reused if the name is explicitly added back.
	for _, r := range rows {
		if a.slots[r.Domains[0]] == nil && (r.Enabled || r.AutoRenew) {
			r.Enabled, r.AutoRenew = false, false
			if _, e := a.m.Configure(ctx, r); e != nil {
				return errors.New("https: cannot disable removed ACME domain")
			}
		}
	}
	for _, host := range a.hosts {
		slot := a.slots[host]
		rec := fastcert.CertificateRecord{ID: slot.id, Domains: []string{host}, Email: cfg.Email, ChallengeType: cfg.challenge(), DNSProvider: cfg.DNSProvider, DNSZone: cfg.DNSZone, CA: fastcert.CALetsEncrypt, Enabled: true, AutoRenew: true}
		if cfg.DirectoryURL != "" {
			rec.CA = fastcert.CACustom
			rec.CustomDirectoryURL = cfg.DirectoryURL
		}
		if _, e := a.m.Configure(ctx, rec); e != nil {
			return errors.New("https: invalid ACME certificate settings")
		}
	}
	return nil
}
