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
	"time"

	"github.com/fastabc/fastcert/tlsstore"
	"github.com/fastabc/fastkit/objstore"
)

type servingRecord struct {
	generation  uint64
	fingerprint string
	entry       tlsstore.Entry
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
	m.mu.RLock()
	previousWindows := m.servingWindows
	m.mu.RUnlock()
	var nextValidityChange time.Time
	now := m.now()
	var digest string
	var invalid error
	err := m.withTx(ctx, func(tx *storeTx) error {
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
				// Keep the known validity interval of this exact adopted identity.
				// Even after its slot expires, the shorter chain lifetime must
				// continue to drive renewal while the bundle remains unreadable.
				if old, ok := previousWindows[rec.ID]; ok && old.generation == rec.CurrentGeneration &&
					strings.EqualFold(old.fingerprint, rec.CurrentInfo.SHA256Fingerprint) {
					windows[rec.ID] = old
				}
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
	return computeMetaDigestFrom(ctx, m.ledger())
}

func computeMetaDigestFrom(ctx context.Context, store ledgerReader) (string, error) {
	var all []objstore.ObjectMeta
	for _, col := range []string{CollCerts, CollBundles} {
		metas, err := store.ListMeta(ctx, col)
		if err != nil {
			return "", err
		}
		all = append(all, metas...)
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].Key.Kind != all[j].Key.Kind {
			return all[i].Key.Kind < all[j].Key.Kind
		}
		return all[i].Key.Name < all[j].Key.Name
	})
	h := sha256.New()
	var buf [16]byte
	for _, meta := range all {
		_, _ = h.Write([]byte(meta.Key.Kind))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(meta.Key.Name))
		_, _ = h.Write([]byte{0})
		binary.BigEndian.PutUint64(buf[:8], uint64(meta.UpdatedAt.UnixMilli()))
		binary.BigEndian.PutUint64(buf[8:], uint64(meta.Revision))
		_, _ = h.Write(buf[:])
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
