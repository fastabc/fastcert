package fastcert

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/fastabc/fastcert/tlsstore"
)

// Configure validates and creates or updates a managed certificate specification.
func (m *Manager) Configure(ctx context.Context, in CertificateRecord) (CertificateRecord, error) {
	return m.ConfigureWithEAB(ctx, in, &in.EAB)
}

// ConfigureWithEAB stores the spec, preserving the existing EAB credentials when eab is nil.
// A non-nil empty value explicitly removes them.
func (m *Manager) ConfigureWithEAB(ctx context.Context, in CertificateRecord, eab *EABConfig) (CertificateRecord, error) {
	if !isSafeID(in.ID) {
		return CertificateRecord{}, fmt.Errorf("%w: invalid certificate id %q", ErrValidation, in.ID)
	}
	if in.Deploy.ReloadCmd != "" {
		return CertificateRecord{}, fmt.Errorf("%w: reload_cmd is forbidden; use DeployHook instead", ErrValidation)
	}
	domains, ips, err := NormalizeTargets(in.Domains, in.IPs)
	if err != nil {
		return CertificateRecord{}, err
	}
	if len(domains) == 0 && len(ips) == 0 {
		return CertificateRecord{}, fmt.Errorf("%w: at least one domain or IP is required", ErrValidation)
	}
	in.Domains = domains
	ipStrs := make([]string, len(ips))
	for i, ip := range ips {
		ipStrs[i] = ip.String()
	}
	in.IPs = ipStrs

	if in.CA == "" {
		settings, _ := m.GetSettings(ctx)
		if settings.DefaultCA != "" {
			in.CA = settings.DefaultCA
		} else {
			in.CA = CALetsEncrypt
		}
	}
	if in.CA == CACustom && strings.TrimSpace(in.CustomDirectoryURL) == "" {
		return CertificateRecord{}, fmt.Errorf("%w: custom_directory_url is required for custom CA", ErrValidation)
	}
	if in.ChallengeType == "" {
		in.ChallengeType = ChallengeHTTP01
	}
	if in.KeyType == "" {
		in.KeyType = KeyTypeEC256
	}
	if in.Profile == "" {
		in.Profile = ProfileAuto
	}
	in.DNSProvider = normalizeProviderName(in.DNSProvider)

	now := m.now()
	var saved CertificateRecord
	err = m.store.WithTx(ctx, func(tx Tx) error {
		if err := tx.Fence(ctx, "cert:"+in.ID); err != nil {
			return err
		}
		var prev CertificateRecord
		existsErr := getJSON(ctx, tx, CollCerts, in.ID, &prev)
		if existsErr != nil && !errors.Is(existsErr, ErrNotFound) {
			return existsErr
		}
		in.EAB = prev.EAB
		if eab != nil {
			in.EAB = *eab
		}
		if existsErr == nil {
			in.CurrentGeneration = prev.CurrentGeneration
			in.CurrentInfo = prev.CurrentInfo
			in.Status = prev.Status
			in.LastError = prev.LastError
			in.LastRunID = prev.LastRunID
			in.CreatedAt = prev.CreatedAt
		} else {
			in.CreatedAt = now
			if in.Status == "" {
				in.Status = StatePending
			}
		}
		in.UpdatedAt = now
		saved = in
		return putJSON(ctx, tx, CollCerts, in.ID, saved)
	})
	if err != nil {
		return CertificateRecord{}, err
	}
	_ = m.emitAudit(ctx, AuditEvent{
		Action:  "certificate.configure",
		CertID:  saved.ID,
		Outcome: "ok",
	})
	return saved, nil
}

// Get returns the metadata record for certID.
func (m *Manager) Get(ctx context.Context, certID string) (CertificateRecord, error) {
	var rec CertificateRecord
	if err := getJSON(ctx, m.store, CollCerts, certID, &rec); err != nil {
		return CertificateRecord{}, err
	}
	return rec, nil
}

// List returns all managed certificate records sorted by ID.
func (m *Manager) List(ctx context.Context) ([]CertificateRecord, error) {
	rows, err := m.store.List(ctx, CollCerts)
	if err != nil {
		return nil, err
	}
	out := make([]CertificateRecord, 0, len(rows))
	for _, r := range rows {
		var rec CertificateRecord
		if err := unmarshalJSON(r.Data, &rec); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// Delete removes a certificate record and its active bundle, then refreshes the SNI store.
func (m *Manager) Delete(ctx context.Context, certID string) error {
	if !isSafeID(certID) {
		return fmt.Errorf("%w: invalid certificate id %q", ErrValidation, certID)
	}
	err := m.store.WithTx(ctx, func(tx Tx) error {
		if err := tx.Fence(ctx, "cert:"+certID); err != nil {
			return err
		}
		if err := tx.Delete(ctx, CollCerts, certID); err != nil {
			return err
		}
		return tx.Delete(ctx, CollBundles, certID)
	})
	if err != nil {
		return err
	}
	_ = m.Refresh(ctx)
	_ = m.emitAudit(ctx, AuditEvent{
		Action:  "certificate.delete",
		CertID:  certID,
		Outcome: "ok",
	})
	return nil
}

// Reset clears an unconfirmed or failed last-run marker so a fresh order may be attempted.
func (m *Manager) Reset(ctx context.Context, certID string) error {
	return m.store.WithTx(ctx, func(tx Tx) error {
		if err := tx.Fence(ctx, "cert:"+certID); err != nil {
			return err
		}
		var rec CertificateRecord
		if err := getJSON(ctx, tx, CollCerts, certID, &rec); err != nil {
			return err
		}
		if rec.LastRunID != "" {
			var op Operation
			if err := getJSON(ctx, tx, CollOperations, rec.LastRunID, &op); err == nil {
				if op.State == StateUnknown || op.State == StateIssueFailed || op.State == StateDeployFailed {
					op.State = StateSuperseded
					op.Order = OrderCheckpoint{}
					op.FinishedAt = m.now()
					op.UpdatedAt = op.FinishedAt
					if err := putJSON(ctx, tx, CollOperations, op.OperationID, op); err != nil {
						return err
					}
				}
			}
		}
		rec.Status = StatePending
		if rec.CurrentGeneration > 0 {
			rec.Status = StateAdopted
		}
		rec.LastError = ""
		rec.UpdatedAt = m.now()
		return putJSON(ctx, tx, CollCerts, certID, rec)
	})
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

// Refresh reloads all adopted bundles from Store and atomically swaps the lock-free SNI snapshot.
func (m *Manager) Refresh(ctx context.Context) error {
	digest, err := m.computeMetaDigest(ctx)
	if err != nil {
		return err
	}
	certs, err := m.List(ctx)
	if err != nil {
		return err
	}
	entries := make([]tlsstore.Entry, 0, len(certs))
	var defaultSlot *tlsstore.Slot
	for _, rec := range certs {
		if !rec.Enabled || rec.CurrentGeneration == 0 {
			continue
		}
		var b CertificateBundle
		if err := getJSON(ctx, m.store, CollBundles, rec.ID, &b); err != nil {
			if errors.Is(err, ErrNotFound) {
				continue
			}
			return err
		}
		pair, err := tls.X509KeyPair(b.FullchainPEM, b.KeyPEM)
		if err != nil {
			continue
		}
		slot, err := tlsstore.NewSlot(&pair, tlsstore.SlotOptions{Now: m.now})
		if err != nil {
			continue
		}
		if defaultSlot == nil {
			defaultSlot = slot
		}
		entries = append(entries, tlsstore.Entry{
			DNSNames: b.Info.DNSNames,
			IPs:      b.Info.IPs,
			Slot:     slot,
		})
	}
	m.sniStore.Replace(entries, defaultSlot)
	m.mu.Lock()
	m.metaDigest = digest
	m.mu.Unlock()
	return nil
}

// SyncIfChanged checks lightweight ListMeta digests and returns without reading
// or decrypting any bundles when the store watermark has not changed.
func (m *Manager) SyncIfChanged(ctx context.Context) error {
	digest, err := m.computeMetaDigest(ctx)
	if err != nil {
		return err
	}
	m.mu.RLock()
	prev := m.metaDigest
	m.mu.RUnlock()
	if prev != "" && digest == prev {
		return nil
	}
	return m.Refresh(ctx)
}

func (m *Manager) computeMetaDigest(ctx context.Context) (string, error) {
	var all []RecordMeta
	for _, col := range []string{CollCerts, CollBundles} {
		metas, err := m.store.ListMeta(ctx, col)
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
