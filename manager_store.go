package fastcert

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/fastabc/fastkit/cryptox"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/fastabc/fastcert/tlsstore"
)

// Configure validates and creates or updates a managed certificate specification.
func (m *Manager) Configure(ctx context.Context, in CertificateRecord) (CertificateRecord, error) {
	return m.ConfigureWithEAB(ctx, in, &in.EAB)
}

// ConfigureWithEAB is the explicit SDK upsert. Nil retains existing credentials.
func (m *Manager) ConfigureWithEAB(ctx context.Context, in CertificateRecord, eab *EABConfig) (CertificateRecord, error) {
	return m.configure(ctx, in, eab, false, nil)
}

// CreateCertificate creates only an absent certificate ID.
func (m *Manager) CreateCertificate(ctx context.Context, in CertificateRecord, eab *EABConfig) (CertificateRecord, error) {
	return m.configure(ctx, in, eab, true, nil)
}

// UpdateCertificate updates only an existing certificate at the expected configuration version.
func (m *Manager) UpdateCertificate(ctx context.Context, in CertificateRecord, eab *EABConfig, expectedVersion string) (CertificateRecord, error) {
	return m.configure(ctx, in, eab, false, &expectedVersion)
}

// Stored records must carry the opaque configuration and issuance tokens minted
// on creation. Never derive missing identity/version data while reading.
func decodeStoredCertificate(data []byte, id string, rec *CertificateRecord) error {
	if err := unmarshalJSON(data, rec); err != nil {
		return err
	}
	if !isSafeID(id) || rec.ID != id || strings.TrimSpace(rec.ConfigVersion) == "" || strings.TrimSpace(rec.IssuanceVersion) == "" {
		return errors.New("fastcert: invalid persisted certificate identity or version")
	}
	return nil
}

func readStoredCertificate(ctx context.Context, store Store, id string, rec *CertificateRecord) error {
	row, err := store.Get(ctx, CollCerts, id)
	if err != nil {
		return err
	}
	return decodeStoredCertificate(row.Data, id, rec)
}

func sameIssuanceSpec(a, b CertificateRecord) bool {
	return slices.Equal(a.Domains, b.Domains) && slices.Equal(a.IPs, b.IPs) &&
		a.CA == b.CA && a.CustomDirectoryURL == b.CustomDirectoryURL && a.Email == b.Email &&
		a.ChallengeType == b.ChallengeType && a.KeyType == b.KeyType && a.Profile == b.Profile &&
		a.DNSProvider == b.DNSProvider && a.DNSCredentialID == b.DNSCredentialID &&
		a.DNSZone == b.DNSZone && a.DNSCNAMETarget == b.DNSCNAMETarget && a.EAB == b.EAB
}

func sameOperationalSpec(a, b CertificateRecord) bool {
	return sameIssuanceSpec(a, b) && a.Deploy == b.Deploy && a.Enabled == b.Enabled
}

func (m *Manager) configure(ctx context.Context, in CertificateRecord, eab *EABConfig, createOnly bool, expected *string) (CertificateRecord, error) {
	if !isSafeID(in.ID) {
		return CertificateRecord{}, fmt.Errorf("%w: invalid certificate id", ErrValidation)
	}
	settings, err := m.GetSettings(ctx)
	if err != nil {
		return CertificateRecord{}, err
	}
	in, _, _, err = normalizeCertificateSpec(in, settings.DefaultCA)
	if err != nil {
		return CertificateRecord{}, err
	}
	if err := m.checkDirectoryPolicy(in); err != nil {
		return CertificateRecord{}, err
	}
	version, err := cryptox.RandomID("cfg_")
	if err != nil {
		return CertificateRecord{}, err
	}
	now := m.now()
	var saved CertificateRecord
	var refresh bool
	err = m.store.WithTx(ctx, func(tx Tx) error {
		if err := tx.Fence(ctx, "cert:"+in.ID); err != nil {
			return err
		}
		var previous CertificateRecord
		err := readStoredCertificate(ctx, tx, in.ID, &previous)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		exists := err == nil
		if createOnly && exists {
			return ErrConflict
		}
		if expected != nil {
			if !exists {
				return ErrNotFound
			}
			if *expected == "" || previous.ConfigVersion != *expected {
				return ErrPreconditionFailed
			}
		}
		in.EAB = previous.EAB
		if eab != nil {
			in.EAB = *eab
		}
		if !validEAB(in.EAB) {
			return fmt.Errorf("%w: incomplete EAB credentials", ErrValidation)
		}
		// All lifecycle fields are server-owned, including on create.
		in.ConfigVersion = version
		in.IssuanceVersion = version
		in.AdoptedSpec = ""
		in.CurrentGeneration = 0
		in.CurrentInfo = CertInfo{}
		in.Status = StatePending
		in.LastError = ""
		in.LastRunID = ""
		in.CreatedAt = now
		if exists {
			if !sameOperationalSpec(previous, in) {
				if err := requireInactive(ctx, tx, previous); err != nil {
					return err
				}
			}
			if sameIssuanceSpec(previous, in) {
				in.IssuanceVersion = previous.IssuanceVersion
			}
			in.CurrentGeneration = previous.CurrentGeneration
			in.CurrentInfo = previous.CurrentInfo
			in.Status = previous.Status
			in.LastError = previous.LastError
			in.LastRunID = previous.LastRunID
			in.CreatedAt = previous.CreatedAt
			in.AdoptedSpec = previous.AdoptedSpec
			refresh = previous.Enabled != in.Enabled
		}
		in.UpdatedAt = now
		saved = in
		return putJSON(ctx, tx, CollCerts, in.ID, saved)
	})
	if err != nil {
		return CertificateRecord{}, err
	}
	if refresh {
		if !saved.Enabled {
			m.removeServingID(saved.ID)
		}
		m.refreshAfterCommit(ctx)
	}
	_ = m.emitAudit(ctx, AuditEvent{Action: "certificate.configure", CertID: saved.ID, Outcome: "ok"})
	return saved, nil
}

func requireInactive(ctx context.Context, tx Tx, rec CertificateRecord) error {
	if rec.LastRunID == "" {
		return nil
	}
	var op Operation
	if err := getJSON(ctx, tx, CollOperations, rec.LastRunID, &op); err != nil {
		// A missing last operation cannot prove the certificate has no active
		// writer (adopted status can coexist with a renewal). Fail closed.
		if errors.Is(err, ErrNotFound) {
			return fmt.Errorf("%w: latest operation unavailable; reconcile ledger", ErrConflict)
		}
		return err
	}
	if op.CertID != rec.ID || isActiveOperationState(op.State) {
		return ErrConflict
	}
	return nil
}

// Get returns the metadata record for certID.
func (m *Manager) Get(ctx context.Context, certID string) (CertificateRecord, error) {
	var rec CertificateRecord
	if err := readStoredCertificate(ctx, m.store, certID, &rec); err != nil {
		return CertificateRecord{}, err
	}
	return rec, nil
}

// List returns all managed certificate records sorted by ID.
func (m *Manager) List(ctx context.Context) ([]CertificateRecord, error) {
	return listCertificateRecords(ctx, m.store)
}

func listCertificateRecords(ctx context.Context, store Store) ([]CertificateRecord, error) {
	rows, err := store.List(ctx, CollCerts)
	if err != nil {
		return nil, err
	}
	out := make([]CertificateRecord, 0, len(rows))
	for _, r := range rows {
		var rec CertificateRecord
		if err := decodeStoredCertificate(r.Data, r.ID, &rec); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// Delete removes a certificate and its adopted bundle. Active runs conflict.
func (m *Manager) Delete(ctx context.Context, certID string) error {
	return m.deleteCertificate(ctx, certID, nil)
}

// DeleteCertificate atomically deletes only the expected certificate version.
func (m *Manager) DeleteCertificate(ctx context.Context, certID, expectedVersion string) error {
	return m.deleteCertificate(ctx, certID, &expectedVersion)
}
func (m *Manager) deleteCertificate(ctx context.Context, certID string, expected *string) error {
	if !isSafeID(certID) {
		return fmt.Errorf("%w: invalid certificate id", ErrValidation)
	}
	err := m.store.WithTx(ctx, func(tx Tx) error {
		if err := tx.Fence(ctx, "cert:"+certID); err != nil {
			return err
		}
		var rec CertificateRecord
		if err := readStoredCertificate(ctx, tx, certID, &rec); err != nil {
			return err
		}
		if expected != nil && (*expected == "" || rec.ConfigVersion != *expected) {
			return ErrPreconditionFailed
		}
		if err := requireInactive(ctx, tx, rec); err != nil {
			return err
		}
		// A removed certificate cannot reuse historical candidate key material.
		// Pending DNS cleanup and ambiguous orders remain independently protected.
		rows, err := tx.List(ctx, CollOperations)
		if err != nil {
			return err
		}
		for _, row := range rows {
			var op Operation
			if err := unmarshalJSON(row.Data, &op); err != nil {
				return err
			}
			if op.CertID != certID {
				continue
			}
			if isActiveOperationState(op.State) {
				return ErrConflict
			}
			if op.Candidate == nil && len(op.Order.KeyPEM) == 0 && len(op.Order.CSRDERR) == 0 {
				continue
			}
			op.releaseMaterial("delete")
			if err := putJSON(ctx, tx, CollOperations, op.OperationID, op); err != nil {
				return err
			}
		}
		if err := tx.Delete(ctx, CollCerts, certID); err != nil {
			return err
		}
		return tx.Delete(ctx, CollBundles, certID)
	})
	if err != nil {
		return err
	}
	m.removeServingID(certID)
	m.refreshAfterCommit(ctx)
	_ = m.emitAudit(ctx, AuditEvent{Action: "certificate.delete", CertID: certID, Outcome: "ok"})
	return nil
}

// Reset explicitly abandons the latest failed/unconfirmed operation (SDK/CLI).
func (m *Manager) Reset(ctx context.Context, certID string) error {
	return m.resetRun(ctx, certID, "", false)
}

// ResetRun abandons only the exact latest failed/unconfirmed operation.
func (m *Manager) ResetRun(ctx context.Context, certID, operationID string) error {
	return m.resetRun(ctx, certID, operationID, true)
}
func (m *Manager) resetRun(ctx context.Context, certID, operationID string, conditional bool) error {
	var abandoned string
	err := m.store.WithTx(ctx, func(tx Tx) error {
		if err := tx.Fence(ctx, "cert:"+certID); err != nil {
			return err
		}
		var rec CertificateRecord
		if err := readStoredCertificate(ctx, tx, certID, &rec); err != nil {
			return err
		}
		if rec.LastRunID == "" || (conditional && (operationID == "" || operationID != rec.LastRunID)) {
			return ErrConflict
		}
		var op Operation
		if err := getJSON(ctx, tx, CollOperations, rec.LastRunID, &op); err != nil {
			return err
		}
		if op.CertID != rec.ID {
			return ErrConflict
		}
		switch op.State {
		case StateUnknown, StateIssueFailed, StateDeployFailed:
		default:
			return ErrConflict
		}
		now := m.now()
		op.State = StateSuperseded
		op.releaseMaterial("reset")
		op.UpdatedAt = now
		if op.FinishedAt.IsZero() {
			op.FinishedAt = now
		}
		if err := putJSON(ctx, tx, CollOperations, op.OperationID, op); err != nil {
			return err
		}
		rec.Status = StatePending
		if rec.CurrentGeneration > 0 {
			rec.Status = StateAdopted
		}
		rec.LastError = ""
		rec.UpdatedAt = now
		if err := putJSON(ctx, tx, CollCerts, certID, rec); err != nil {
			return err
		}
		abandoned = op.OperationID
		return nil
	})
	if err == nil {
		_ = m.emitAudit(ctx, AuditEvent{Action: "certificate.reset", CertID: certID, Outcome: "ok", Metadata: map[string]string{"operation_id": abandoned}})
	}
	return err
}

// GetBundle returns the adopted certificate bundle for certID.
// When includeKey is false, KeyPEM is cleared.
func (m *Manager) GetBundle(ctx context.Context, certID string, includeKey bool) (CertificateBundle, error) {
	var b CertificateBundle
	if err := getJSON(ctx, m.store, CollBundles, certID, &b); err != nil {
		return CertificateBundle{}, err
	}
	if !includeKey {
		b.KeyPEM = nil
	}
	return b, nil
}

// ExportKey audits the request (fail-closed) and returns the private key PEM.
func (m *Manager) ExportKey(ctx context.Context, certID, actor string) ([]byte, error) {
	if err := m.emitAudit(ctx, AuditEvent{
		Action:  "certificate.export_key",
		CertID:  certID,
		Actor:   actor,
		Outcome: "requested",
	}); err != nil {
		return nil, err
	}
	b, err := m.GetBundle(ctx, certID, true)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), b.KeyPEM...), nil
}

// WithPublishedBundle fences an explicit local publication against concurrent
// adoption, deletion and reset. The callback must not reenter Manager/Store.
// Its own external file writes must be idempotent and independently atomic.
func (m *Manager) WithPublishedBundle(ctx context.Context, id string, expectedGeneration uint64, expectedFingerprint string, includeKey bool, actor string, fn func(context.Context, CertificateBundle) error) error {
	if expectedGeneration == 0 || expectedFingerprint == "" || fn == nil {
		return ErrValidation
	}
	if includeKey {
		if err := m.emitAudit(ctx, AuditEvent{Action: "certificate.export_key", CertID: id, Actor: actor, Outcome: "requested", Metadata: map[string]string{"fingerprint": expectedFingerprint}}); err != nil {
			return err
		}
	}
	return m.store.WithTx(ctx, func(tx Tx) error {
		if err := tx.Fence(ctx, "cert:"+id); err != nil {
			return err
		}
		var rec CertificateRecord
		if err := readStoredCertificate(ctx, tx, id, &rec); err != nil {
			return err
		}
		if rec.CurrentGeneration != expectedGeneration || !strings.EqualFold(rec.CurrentInfo.SHA256Fingerprint, expectedFingerprint) {
			return ErrPreconditionFailed
		}
		var bundle CertificateBundle
		if err := getJSON(ctx, tx, CollBundles, id, &bundle); err != nil {
			return err
		}
		if _, info, _, err := validateAdoptedBundle(rec, bundle, m.now()); err != nil {
			return err
		} else {
			bundle.Info = info
		}
		if !includeKey {
			bundle.KeyPEM = nil
		}
		return fn(ctx, bundle)
	})
}

type servingRecord struct {
	generation  uint64
	fingerprint string
	entry       tlsstore.Entry
}

// servingWindow is derived from a structurally verified bundle, not its
// persisted dates. Identity ties it to that exact adopted generation.
type servingWindow struct {
	generation  uint64
	fingerprint string
	begin, end  time.Time
}

func validateAdoptedBundle(rec CertificateRecord, b CertificateBundle, now time.Time) (*tls.Certificate, CertInfo, servingWindow, error) {
	if rec.CurrentGeneration == 0 || b.Generation != rec.CurrentGeneration {
		return nil, CertInfo{}, servingWindow{}, fmt.Errorf("%w: adopted bundle generation mismatch", ErrConflict)
	}
	pair, err := tlsstore.ParseKeyPairStrict(b.FullchainPEM, b.KeyPEM)
	if err != nil {
		return nil, CertInfo{}, servingWindow{}, errors.New("fastcert: invalid adopted certificate pair")
	}
	begin, end, chainErr := tlsstore.PresentedValidity(&pair, now)
	if chainErr != nil && !errors.Is(chainErr, tlsstore.ErrPresentedValidityWindow) {
		return nil, CertInfo{}, servingWindow{}, errors.New("fastcert: invalid adopted certificate chain")
	}
	info, err := InspectPEMBytes(b.FullchainPEM, now)
	if err != nil || !info.Present || info.SHA256Fingerprint == "" ||
		!strings.EqualFold(info.SHA256Fingerprint, b.Info.SHA256Fingerprint) ||
		!strings.EqualFold(info.SHA256Fingerprint, rec.CurrentInfo.SHA256Fingerprint) {
		return nil, CertInfo{}, servingWindow{}, errors.New("fastcert: adopted certificate fingerprint mismatch")
	}
	w := servingWindow{generation: rec.CurrentGeneration, fingerprint: info.SHA256Fingerprint, begin: begin, end: end}
	if chainErr != nil {
		return nil, info, w, chainErr
	}
	return &pair, info, w, nil
}

// Refresh reads one consistent metadata/bundle view and atomically publishes
// validated SNI entries. Known deletes/disabled records are always omitted;
// only a still-valid last-good slot for the same adopted generation is retained
// if its persisted bundle is unreadable. An incomplete refresh returns error
// and leaves the watermark dirty so a later sync retries it.
func (m *Manager) Refresh(ctx context.Context) error {
	m.refreshMu.Lock()
	defer m.refreshMu.Unlock()
	next := make(map[string]servingRecord)
	windows := make(map[string]servingWindow)
	var nextValidityChange time.Time
	now := m.now()
	var digest string
	var invalid error
	err := m.store.WithTx(ctx, func(tx Tx) error {
		before, err := computeMetaDigestFrom(ctx, tx)
		if err != nil {
			return err
		}
		certs, err := listCertificateRecords(ctx, tx)
		if err != nil {
			return err
		}
		for _, rec := range certs {
			if !rec.Enabled || rec.CurrentGeneration == 0 {
				continue
			}
			var b CertificateBundle
			err := getJSON(ctx, tx, CollBundles, rec.ID, &b)
			var info CertInfo
			var slot *tlsstore.Slot
			if err == nil {
				var pair *tls.Certificate
				var w servingWindow
				pair, info, w, err = validateAdoptedBundle(rec, b, now)
				if !w.end.IsZero() {
					windows[rec.ID] = w
					if errors.Is(err, tlsstore.ErrPresentedValidityWindow) {
						// Correctly persisted but currently unusable. Do not publish or
						// retain this slot; keep healthy siblings and renewal operational.
						if now.Before(w.begin) && (nextValidityChange.IsZero() || w.begin.Before(nextValidityChange)) {
							nextValidityChange = w.begin
						}
						continue
					}
				}
				if err == nil {
					slot, err = tlsstore.NewSlot(pair, tlsstore.SlotOptions{StrictVerify: true, Now: m.now})
				}
			}
			if err != nil {
				invalid = errors.Join(invalid, fmt.Errorf("fastcert: refresh certificate %q: adopted bundle unavailable or invalid", rec.ID))
				if old, ok := m.serving[rec.ID]; ok && old.generation == rec.CurrentGeneration &&
					strings.EqualFold(old.fingerprint, rec.CurrentInfo.SHA256Fingerprint) && old.entry.Slot.Load() != nil {
					next[rec.ID] = old
				}
				continue
			}
			next[rec.ID] = servingRecord{generation: rec.CurrentGeneration, fingerprint: info.SHA256Fingerprint,
				entry: tlsstore.Entry{DNSNames: info.DNSNames, IPs: info.IPs, Slot: slot}}
		}
		digest, err = computeMetaDigestFrom(ctx, tx)
		if err != nil {
			return err
		}
		if before != digest {
			return fmt.Errorf("%w: certificate snapshot changed during refresh", ErrConflict)
		}
		return nil
	})
	if err != nil {
		return err
	}
	m.serving = next
	m.publishServingLocked()
	m.mu.Lock()
	m.servingWindows, m.nextValidityChange = windows, nextValidityChange
	if invalid == nil {
		m.metaDigest = digest
	} else {
		m.metaDigest = ""
	}
	m.mu.Unlock()
	return invalid
}

func (m *Manager) publishServingLocked() {
	ids := make([]string, 0, len(m.serving))
	for id := range m.serving {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	entries := make([]tlsstore.Entry, 0, len(ids))
	var defaultSlot *tlsstore.Slot
	for _, id := range ids {
		entry := m.serving[id].entry
		if defaultSlot == nil {
			defaultSlot = entry.Slot
		}
		entries = append(entries, entry)
	}
	m.sniStore.Replace(entries, defaultSlot)
}
func (m *Manager) removeServingID(id string) {
	m.refreshMu.Lock()
	defer m.refreshMu.Unlock()
	delete(m.serving, id)
	m.publishServingLocked()
	m.mu.Lock()
	m.metaDigest = ""
	m.mu.Unlock()
}
func (m *Manager) refreshAfterCommit(ctx context.Context) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	if err := m.Refresh(ctx); err != nil {
		m.logger.Warn("fastcert: committed state refresh failed", "err", FailureDetail(err))
	}
}

// SyncIfChanged checks lightweight ListMeta digests and returns without reading
// or decrypting any bundles when the store watermark has not changed.
func (m *Manager) SyncIfChanged(ctx context.Context) error {
	digest, err := m.computeMetaDigest(ctx)
	if err != nil {
		return err
	}
	m.mu.RLock()
	prev, nextChange := m.metaDigest, m.nextValidityChange
	m.mu.RUnlock()
	if prev != "" && digest == prev && (nextChange.IsZero() || m.now().Before(nextChange)) {
		return nil
	}
	return m.Refresh(ctx)
}

func (m *Manager) computeMetaDigest(ctx context.Context) (string, error) {
	return computeMetaDigestFrom(ctx, m.store)
}

func computeMetaDigestFrom(ctx context.Context, store Store) (string, error) {
	var all []RecordMeta
	for _, col := range []string{CollCerts, CollBundles} {
		metas, err := store.ListMeta(ctx, col)
		if err != nil {
			return "", err
		}
		all = append(all, metas...)
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].Collection != all[j].Collection {
			return all[i].Collection < all[j].Collection
		}
		return all[i].ID < all[j].ID
	})
	h := sha256.New()
	var buf [16]byte
	for _, meta := range all {
		_, _ = h.Write([]byte(meta.Collection))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(meta.ID))
		_, _ = h.Write([]byte{0})
		binary.BigEndian.PutUint64(buf[:8], uint64(meta.UpdatedAt.UnixMilli()))
		binary.BigEndian.PutUint64(buf[8:], meta.Revision)
		_, _ = h.Write(buf[:])
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
