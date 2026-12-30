package fastcert

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fastabc/fastkit/objstore"
)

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

// The object key, envelope and material must identify the same immutable
// source. Rollback changes the outgoing generation only after this check.
func (a archivedBundleRecord) matches(certID, key string) bool {
	return a.CertID == certID && a.Generation != 0 && a.Bundle.Generation == a.Generation && key == bundleVersionKey(certID, a.Generation)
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
	rows, err := tx.listKeysByPrefix(ctx, CollBundleVersions, bundleVersionPrefix(certID))
	if err != nil {
		return err
	}
	if len(rows) <= maxVersions {
		return nil
	}
	excess := len(rows) - maxVersions
	limit := m.maxBatchDeletes(8)
	deleted := 0
	for _, row := range rows {
		if deleted >= excess || deleted >= limit {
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
	if rec, err := m.GetCertificateRecord(ctx, certID); err == nil {
		currentGen = rec.CurrentGeneration
	} else if !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	rows, err := m.ledgerFor(ctx).ListPrefix(ctx, CollBundleVersions, bundleVersionPrefix(certID))
	if err != nil {
		return nil, err
	}
	out := make([]BundleVersion, 0, len(rows))
	for _, row := range rows {
		var saved archivedBundleRecord
		if err := unmarshalJSON(row.Data, &saved); err != nil {
			return nil, err
		}
		if !saved.matches(certID, row.Key.Name) {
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

// GetBundleVersion returns the public certificate chain for a specific archived
// bundle generation. Private keys are always stripped; use ExportBundleVersionKey
// for audited private-key retrieval.
func (m *Manager) GetBundleVersion(ctx context.Context, certID string, generation uint64) (CertificateBundle, error) {
	if !isSafeID(certID) || generation == 0 {
		return CertificateBundle{}, fmt.Errorf("%w: invalid certificate id or generation", ErrValidation)
	}
	key := bundleVersionKey(certID, generation)
	var saved archivedBundleRecord
	if err := getJSON(ctx, m.ledgerFor(ctx), CollBundleVersions, key, &saved); err != nil {
		return CertificateBundle{}, err
	}
	if !saved.matches(certID, key) {
		return CertificateBundle{}, ErrConflict
	}
	b := saved.Bundle
	b.KeyPEM = nil
	return b, nil
}

// ExportBundleVersionKey audits the request (fail-closed) and returns the
// private key PEM for a specific archived bundle generation.
func (m *Manager) ExportBundleVersionKey(ctx context.Context, certID string, generation uint64, actor string) ([]byte, error) {
	if !isSafeID(certID) || generation == 0 {
		return nil, fmt.Errorf("%w: invalid certificate id or generation", ErrValidation)
	}
	if err := m.emitAudit(ctx, AuditEvent{
		Action:  "certificate.export_key",
		CertID:  certID,
		Actor:   actor,
		Outcome: "requested",
		Metadata: map[string]string{
			"generation": strconv.FormatUint(generation, 10),
		},
	}); err != nil {
		return nil, err
	}
	key := bundleVersionKey(certID, generation)
	var saved archivedBundleRecord
	if err := getJSON(ctx, m.ledgerFor(ctx), CollBundleVersions, key, &saved); err != nil {
		return nil, err
	}
	if !saved.matches(certID, key) {
		return nil, ErrConflict
	}
	return append([]byte(nil), saved.Bundle.KeyPEM...), nil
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
	metas, err := m.ledgerFor(ctx).ListMeta(ctx, CollBundleVersions)
	if err != nil {
		return err
	}
	byCert := make(map[string][]objstore.ObjectMeta)
	for _, meta := range metas {
		certID, _, ok := parseBundleVersionKey(meta.Key.Name)
		if !ok {
			continue
		}
		byCert[certID] = append(byCert[certID], meta)
	}
	chunkSize := m.maxBatchDeletes(4)
	for certID, versions := range byCert {
		if len(versions) <= maxVersions {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		objstore.SortObjectMeta(versions)
		excess := versions[:len(versions)-maxVersions]
		for lo := 0; lo < len(excess); lo += chunkSize {
			chunk := excess[lo:min(lo+chunkSize, len(excess))]
			if err := m.withTx(ctx, func(tx *storeTx) error {
				if err := tx.Fence(ctx, "cert:"+certID); err != nil {
					return err
				}
				var currentKey string
				var rec CertificateRecord
				if err := readStoredCertificate(ctx, tx, certID, &rec); err != nil {
					if errors.Is(err, ErrNotFound) {
						return nil
					}
					return err
				}
				if rec.CurrentGeneration > 0 {
					currentKey = bundleVersionKey(certID, rec.CurrentGeneration)
				}
				for _, meta := range chunk {
					name := meta.Key.Name
					if name == currentKey {
						continue
					}
					// Recreating an ID reuses its generation keys. Bind the
					// delete to the exact row selected before taking the fence,
					// including on a transaction retry.
					row, err := tx.Get(ctx, CollBundleVersions, name)
					if errors.Is(err, ErrNotFound) {
						continue
					}
					if err != nil {
						return err
					}
					if row.Revision != meta.Revision {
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
