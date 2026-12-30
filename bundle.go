package fastcert

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/fastabc/fastkit/objstore"
	"github.com/fastabc/fastkit/tlsstore"
)

// GetBundle returns the adopted certificate bundle for certID.
// When includeKey is false, KeyPEM is cleared.
func (m *Manager) GetBundle(ctx context.Context, certID string, includeKey bool) (CertificateBundle, error) {
	var b CertificateBundle
	if err := getJSON(ctx, m.ledgerFor(ctx), CollBundles, certID, &b); err != nil {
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

// WithPublishedBundle validates an adopted certificate bundle from one coherent
// objstore.View, invokes fn, and atomically verifies that neither the record nor
// bundle revision changed during publication (compatible with read-only stores).
// Because verification is optimistic, concurrent writers targeting non-versioned
// directories should serialize with a destination lock or use VersionedPublisher.
// The callback must not reenter Manager/Store and its file writes must be atomic.
func (m *Manager) WithPublishedBundle(ctx context.Context, id string, expectedGeneration uint64, expectedFingerprint string, includeKey bool, actor string, fn func(context.Context, CertificateBundle) error) error {
	if !isSafeID(id) || expectedGeneration == 0 || expectedFingerprint == "" || fn == nil {
		return ErrValidation
	}
	if includeKey {
		if err := m.emitAudit(ctx, AuditEvent{Action: "certificate.export_key", CertID: id, Actor: actor, Outcome: "requested", Metadata: map[string]string{"fingerprint": expectedFingerprint}}); err != nil {
			return err
		}
	}
	st := m.storeFor(ctx)
	// The exact ID sorts before every longer name sharing its prefix.
	certRng := objstore.Range{Scope: m.storeScope, Kind: CollCerts, NamePrefix: id, Limit: 1}
	bundleRng := objstore.Range{Scope: m.storeScope, Kind: CollBundles, NamePrefix: id, Limit: 1}
	view, err := st.View(ctx, []objstore.Range{certRng, bundleRng})
	if err != nil {
		return translateStoreErr(err)
	}
	certObj, ok := exactViewObject(view.Objects[certRng], id)
	if !ok {
		return ErrNotFound
	}
	var rec CertificateRecord
	if err := decodeStoredCertificate(certObj.Data, id, &rec); err != nil {
		return err
	}
	if rec.CurrentGeneration != expectedGeneration || !strings.EqualFold(rec.CurrentInfo.SHA256Fingerprint, expectedFingerprint) {
		return ErrPreconditionFailed
	}
	bundleObj, ok := exactViewObject(view.Objects[bundleRng], id)
	if !ok {
		return ErrNotFound
	}
	var bundle CertificateBundle
	if err := unmarshalJSON(bundleObj.Data, &bundle); err != nil {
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
	if err := fn(ctx, bundle); err != nil {
		return err
	}
	checks := []objstore.Change{
		{CheckOnly: true, Object: objstore.Object{Key: certObj.Key, Revision: certObj.Revision}},
		{CheckOnly: true, Object: objstore.Object{Key: bundleObj.Key, Revision: bundleObj.Revision}},
	}
	sortChanges(checks)
	_, err = st.Apply(ctx, checks)
	return translateStoreErr(err)
}

func exactViewObject(objs []objstore.Object, name string) (objstore.Object, bool) {
	if len(objs) != 0 && objs[0].Key.Name == name {
		return objs[0], true
	}
	return objstore.Object{}, false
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
