package fastcert

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"sort"
	"strings"
	"time"

	"github.com/fastabc/fastkit/objstore"
	"github.com/fastabc/fastkit/tlsstore"
)

type servingRecord struct {
	generation  uint64
	fingerprint string
	entry       tlsstore.Entry
}

// servingSnapshot is immutable after publication. Both refresh and removal
// construct a replacement; TLS never waits for a store read or certificate parse.
type servingSnapshot map[string]servingRecord

func (m *Manager) currentServing() servingSnapshot {
	if snap := m.serving.Load(); snap != nil {
		return *snap
	}
	return nil
}

// LookupCertificateForID returns only the currently adopted, valid certificate
// for the trusted record ID, and only if its real leaf covers the exact TLS
// host. It never consults another record, a default slot or a fallback. The
// returned certificate is shared and must not be modified.
func (m *Manager) LookupCertificateForID(id, host string) (*tls.Certificate, error) {
	if !tlsstore.ValidServerName(host) {
		return nil, tlsstore.ErrNoCertificate
	}
	pair := m.currentServing()[id].entry.Slot.Load()
	if pair == nil || pair.Leaf == nil || pair.Leaf.VerifyHostname(host) != nil {
		return nil, tlsstore.ErrNoCertificate
	}
	return pair, nil
}

// Refresh reads one consistent metadata/bundle view and atomically publishes
// validated SNI entries. Known deletes/disabled records are always omitted;
// only a still-valid last-good slot for the same adopted generation is retained
// if its persisted bundle is unreadable. An incomplete refresh returns error
// and leaves the watermark dirty so a later sync retries it.
func (m *Manager) Refresh(ctx context.Context) error {
	certsRng := objstore.Range{Scope: m.storeScope, Kind: CollCerts}
	bundlesRng := objstore.Range{Scope: m.storeScope, Kind: CollBundles}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		m.refreshMu.Lock()
		epoch := m.removalEpoch
		m.refreshMu.Unlock()
		// Never hold refreshMu across storage I/O: a stalled replica read
		// must not delay immediate withdrawal on this node.
		view, err := m.storeFor(ctx).View(ctx, []objstore.Range{certsRng, bundlesRng})
		if err != nil {
			return translateStoreErr(err)
		}
		m.refreshMu.Lock()
		if epoch == m.removalEpoch {
			if view.Revision < m.servingRevision && m.requireFreshView {
				m.refreshMu.Unlock()
				return errors.New("fastcert: store returned an older serving snapshot")
			}
			m.requireFreshView = false
			err = m.applyServingViewLocked(view, certsRng, bundlesRng)
			m.refreshMu.Unlock()
			return err
		}
		m.refreshMu.Unlock()
	}
}

func (m *Manager) applyWatchServingView(ctx context.Context, view objstore.View, certsRng, bundlesRng objstore.Range) error {
	m.refreshMu.Lock()
	// Watch reset views have no local epoch. Until a read started after
	// withdrawal completes, use a fresh view instead of guessing its order.
	if m.requireFreshView {
		m.refreshMu.Unlock()
		return m.Refresh(ctx)
	}
	defer m.refreshMu.Unlock()
	return m.applyServingViewLocked(view, certsRng, bundlesRng)
}

func (m *Manager) applyServingViewLocked(view objstore.View, certsRng, bundlesRng objstore.Range) error {
	if view.Revision < m.servingRevision {
		return nil // a newer refresh already won; equal revisions can retry validity changes
	}
	certObjs := view.Objects[certsRng]
	bundleObjs := view.Objects[bundlesRng]
	certs := make([]CertificateRecord, 0, len(certObjs))
	metas := make([]objstore.ObjectMeta, 0, len(certObjs)+len(bundleObjs))
	var invalid error
	for _, row := range certObjs {
		var rec CertificateRecord
		if err := decodeStoredCertificate(row.Data, row.Key.Name, &rec); err != nil {
			// No trustworthy identity to retain. Omit it without hiding
			// disables/deletes or healthy updates from the same snapshot.
			invalid = errors.Join(invalid, fmt.Errorf("fastcert: refresh certificate %q: invalid metadata", row.Key.Name))
			continue
		}
		certs = append(certs, rec)
		metas = append(metas, row.Meta())
	}
	sort.Slice(certs, func(i, j int) bool { return certs[i].ID < certs[j].ID })

	bundlesByID := make(map[string]objstore.Object, len(bundleObjs))
	for _, row := range bundleObjs {
		bundlesByID[row.Key.Name] = row
		metas = append(metas, row.Meta())
	}
	digest := hashObjectMetas(metas)

	previous := m.currentServing()
	next := make(servingSnapshot)
	windows := make(map[string]servingWindow)
	m.mu.RLock()
	previousWindows := m.servingWindows
	m.mu.RUnlock()
	var nextValidityChange time.Time
	now := m.now()

	for _, rec := range certs {
		if !rec.Enabled || rec.CurrentGeneration == 0 {
			continue
		}
		var b CertificateBundle
		row, ok := bundlesByID[rec.ID]
		var err error
		if !ok {
			err = ErrNotFound
		} else {
			err = unmarshalJSON(row.Data, &b)
		}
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
			if old, ok := previous[rec.ID]; ok && old.generation == rec.CurrentGeneration &&
				strings.EqualFold(old.fingerprint, rec.CurrentInfo.SHA256Fingerprint) && old.entry.Slot.Load() != nil {
				next[rec.ID] = old
			}
			continue
		}
		next[rec.ID] = servingRecord{generation: rec.CurrentGeneration, fingerprint: info.SHA256Fingerprint,
			entry: tlsstore.Entry{DNSNames: info.DNSNames, IPs: info.IPs, Slot: slot}}
	}

	m.servingRevision = view.Revision
	m.publishServingLocked(next)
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

func (m *Manager) publishServingLocked(next servingSnapshot) {
	ids := make([]string, 0, len(next))
	for id := range next {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	entries := make([]tlsstore.Entry, 0, len(ids))
	var defaultSlot *tlsstore.Slot
	for _, id := range ids {
		entry := next[id].entry
		if defaultSlot == nil {
			defaultSlot = entry.Slot
		}
		entries = append(entries, entry)
	}
	m.sniStore.Replace(entries, defaultSlot)
	m.serving.Store(&next)
}
func (m *Manager) removeServingID(id string) {
	m.refreshMu.Lock()
	defer m.refreshMu.Unlock()
	m.removalEpoch++
	m.requireFreshView = true
	next := maps.Clone(m.currentServing())
	delete(next, id)
	m.publishServingLocked(next)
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
	return computeMetaDigestFrom(ctx, m.ledgerFor(ctx))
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
	return hashObjectMetas(all), nil
}

func hashObjectMetas(all []objstore.ObjectMeta) string {
	objstore.SortObjectMeta(all)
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
	return hex.EncodeToString(h.Sum(nil))
}
