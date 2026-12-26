package fastcert

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

const maxInlineVersionPrunes = 32

// BundleVersion summarizes one archived adopted certificate bundle generation.
// It never exposes raw private key bytes.
type BundleVersion struct {
	CertID      string    `json:"cert_id"`
	Generation  uint64    `json:"generation"`
	AdoptedAt   time.Time `json:"adopted_at"`
	AdoptedSpec string    `json:"adopted_spec,omitempty"`
	Info        CertInfo  `json:"info"`
	Current     bool      `json:"current,omitempty"`
}

type archivedBundleRecord struct {
	CertID      string            `json:"cert_id"`
	Generation  uint64            `json:"generation"`
	AdoptedAt   time.Time         `json:"adopted_at"`
	AdoptedSpec string            `json:"adopted_spec,omitempty"`
	Bundle      CertificateBundle `json:"bundle"`
}

func bundleVersionPrefix(certID string) string {
	return certID + "/"
}

func bundleVersionKey(certID string, generation uint64) string {
	return fmt.Sprintf("%s/%020d", certID, generation)
}

func parseBundleVersionKey(name string) (certID string, generation uint64, ok bool) {
	id, rawGen, found := strings.Cut(name, "/")
	if !found || !isSafeID(id) || len(rawGen) == 0 {
		return "", 0, false
	}
	gen, err := strconv.ParseUint(rawGen, 10, 64)
	if err != nil || gen == 0 {
		return "", 0, false
	}
	return id, gen, true
}

func (m *Manager) effectiveMaxBundleVersions(settings Settings) int {
	if m.maxBundleVersionsSet {
		return m.maxBundleVersions
	}
	if settings.History.MaxBundleVersions > 0 {
		return settings.History.MaxBundleVersions
	}
	return m.maxBundleVersions
}

// archiveBundleVersionTx stores one adopted generation and prunes excess oldest
// generations for certID inside the caller's fenced transaction.
func (m *Manager) archiveBundleVersionTx(ctx context.Context, tx *storeTx, certID, adoptedSpec string, bundle CertificateBundle, adoptedAt time.Time, maxVersions int) error {
	if maxVersions <= 0 || bundle.Generation == 0 {
		return nil
	}
	rec := archivedBundleRecord{
		CertID:      certID,
		Generation:  bundle.Generation,
		AdoptedAt:   adoptedAt,
		AdoptedSpec: adoptedSpec,
		Bundle:      bundle,
	}
	currentKey := bundleVersionKey(certID, bundle.Generation)
	if err := putJSON(ctx, tx, CollBundleVersions, currentKey, rec); err != nil {
		return err
	}
	rows, err := tx.ListPrefix(ctx, CollBundleVersions, bundleVersionPrefix(certID))
	if err != nil {
		return err
	}
	if len(rows) <= maxVersions {
		return nil
	}
	excess := len(rows) - maxVersions
	deleted := 0
	for _, row := range rows {
		if deleted >= excess || deleted >= maxInlineVersionPrunes {
			break
		}
		if row.Key.Name == currentKey {
			continue
		}
		if err := tx.Delete(ctx, CollBundleVersions, row.Key.Name); err != nil {
			return err
		}
		deleted++
	}
	return nil
}

// ListBundleVersions returns archived bundle generations for certID sorted
// newest-first without private keys.
func (m *Manager) ListBundleVersions(ctx context.Context, certID string) ([]BundleVersion, error) {
	if !isSafeID(certID) {
		return nil, fmt.Errorf("%w: invalid certificate id", ErrValidation)
	}
	var currentGen uint64
	if rec, err := m.Get(ctx, certID); err == nil {
		currentGen = rec.CurrentGeneration
	} else if !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	rows, err := m.ledger().ListPrefix(ctx, CollBundleVersions, bundleVersionPrefix(certID))
	if err != nil {
		return nil, err
	}
	out := make([]BundleVersion, 0, len(rows))
	for _, row := range rows {
		var saved archivedBundleRecord
		if err := unmarshalJSON(row.Data, &saved); err != nil {
			return nil, err
		}
		if saved.CertID != certID || saved.Generation == 0 {
			return nil, ErrConflict
		}
		out = append(out, BundleVersion{
			CertID:      saved.CertID,
			Generation:  saved.Generation,
			AdoptedAt:   saved.AdoptedAt,
			AdoptedSpec: saved.AdoptedSpec,
			Info:        saved.Bundle.Info,
			Current:     currentGen > 0 && saved.Generation == currentGen,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Generation > out[j].Generation })
	return out, nil
}

// GetBundleVersion returns a specific archived certificate bundle generation.
// When includeKey is false, KeyPEM is cleared.
func (m *Manager) GetBundleVersion(ctx context.Context, certID string, generation uint64, includeKey bool) (CertificateBundle, error) {
	if !isSafeID(certID) || generation == 0 {
		return CertificateBundle{}, fmt.Errorf("%w: invalid certificate id or generation", ErrValidation)
	}
	var saved archivedBundleRecord
	if err := getJSON(ctx, m.ledger(), CollBundleVersions, bundleVersionKey(certID, generation), &saved); err != nil {
		return CertificateBundle{}, err
	}
	if saved.CertID != certID || saved.Generation != generation {
		return CertificateBundle{}, ErrConflict
	}
	b := saved.Bundle
	if !includeKey {
		b.KeyPEM = nil
	}
	return b, nil
}

// RollbackBundleVersion restores an archived bundle generation as a new
// monotonic CurrentGeneration, preserving forward-only generation ordering,
// refreshing SNI serving, and emitting an audit event.
func (m *Manager) RollbackBundleVersion(ctx context.Context, certID string, generation uint64) (CertificateRecord, error) {
	if !isSafeID(certID) || generation == 0 {
		return CertificateRecord{}, fmt.Errorf("%w: invalid certificate id or generation", ErrValidation)
	}
	settings, err := m.GetSettings(ctx)
	if err != nil {
		return CertificateRecord{}, err
	}
	maxVersions := m.effectiveMaxBundleVersions(settings)
	var updated CertificateRecord
	err = m.withTx(ctx, func(tx *storeTx) error {
		if err := tx.Fence(ctx, "cert:"+certID); err != nil {
			return err
		}
		var rec CertificateRecord
		if err := readStoredCertificate(ctx, tx, certID, &rec); err != nil {
			return err
		}
		if _, err := requireInactive(ctx, tx, rec); err != nil {
			return err
		}
		var archived archivedBundleRecord
		if err := getJSON(ctx, tx, CollBundleVersions, bundleVersionKey(certID, generation), &archived); err != nil {
			return err
		}
		if archived.CertID != certID || archived.Generation != generation {
			return ErrConflict
		}
		if rec.CurrentGeneration == ^uint64(0) {
			return fmt.Errorf("%w: operation generation exhausted", ErrConflict)
		}
		now := m.now()
		bundle := archived.Bundle
		bundle.Generation = rec.CurrentGeneration + 1
		checkRec := rec
		checkRec.CurrentGeneration = bundle.Generation
		checkRec.CurrentInfo = bundle.Info
		if _, info, _, err := validateAdoptedBundle(checkRec, bundle, now); err != nil {
			return err
		} else {
			bundle.Info = info
		}
		rec.CurrentGeneration = bundle.Generation
		rec.CurrentInfo = bundle.Info
		if archived.AdoptedSpec != "" {
			rec.AdoptedSpec = archived.AdoptedSpec
		}
		rec.Status = StateAdopted
		rec.LastError = ""
		rec.UpdatedAt = now
		if err := putJSON(ctx, tx, CollBundles, certID, bundle); err != nil {
			return err
		}
		if err := putJSON(ctx, tx, CollCerts, certID, rec); err != nil {
			return err
		}
		if err := m.archiveBundleVersionTx(ctx, tx, certID, rec.AdoptedSpec, bundle, now, maxVersions); err != nil {
			return err
		}
		updated = rec
		return nil
	})
	if err != nil {
		return CertificateRecord{}, err
	}
	m.refreshAfterCommit(ctx)
	_ = m.emitAudit(ctx, AuditEvent{
		Action:  "certificate.rollback",
		CertID:  certID,
		Outcome: "ok",
		Metadata: map[string]string{
			"source_generation": strconv.FormatUint(generation, 10),
			"new_generation":    strconv.FormatUint(updated.CurrentGeneration, 10),
		},
	})
	return updated, nil
}

func (m *Manager) pruneBundleVersions(ctx context.Context) error {
	settings, err := m.GetSettings(ctx)
	if err != nil {
		return err
	}
	maxVersions := m.effectiveMaxBundleVersions(settings)
	if maxVersions <= 0 {
		return nil
	}
	metas, err := m.ledger().ListMeta(ctx, CollBundleVersions)
	if err != nil {
		return err
	}
	byCert := make(map[string][]string)
	for _, meta := range metas {
		certID, _, ok := parseBundleVersionKey(meta.Key.Name)
		if !ok {
			continue
		}
		byCert[certID] = append(byCert[certID], meta.Key.Name)
	}
	for certID, names := range byCert {
		if len(names) <= maxVersions {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		sort.Strings(names)
		excess := names[:len(names)-maxVersions]
		for lo := 0; lo < len(excess); lo += maxInlineVersionPrunes {
			chunk := excess[lo:min(lo+maxInlineVersionPrunes, len(excess))]
			if err := m.withTx(ctx, func(tx *storeTx) error {
				if err := tx.Fence(ctx, "cert:"+certID); err != nil {
					return err
				}
				var currentKey string
				var rec CertificateRecord
				if err := readStoredCertificate(ctx, tx, certID, &rec); err == nil && rec.CurrentGeneration > 0 {
					currentKey = bundleVersionKey(certID, rec.CurrentGeneration)
				}
				for _, name := range chunk {
					if name == currentKey {
						continue
					}
					if err := tx.Delete(ctx, CollBundleVersions, name); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				return err
			}
		}
	}
	return nil
}
