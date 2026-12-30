package fastcert

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/fastabc/fastkit/cryptox"
	"github.com/fastabc/fastkit/domainmatch"
	"github.com/fastabc/fastkit/errx"
	"github.com/fastabc/fastkit/objstore"
)

// DNSCredentialRecord stores one encrypted DNS-01 provider credential profile.
type DNSCredentialRecord struct {
	ID        string            `json:"id"`
	Name      string            `json:"name,omitempty"`
	Provider  string            `json:"provider"`
	Fields    map[string]string `json:"fields,omitempty"`
	Version   string            `json:"version,omitempty"`
	CreatedAt time.Time         `json:"created_at,omitempty"`
	UpdatedAt time.Time         `json:"updated_at,omitempty"`
}

// CredentialInUseError reports that a DNS credential cannot be deleted while
// one or more managed certificates still reference it.
type CredentialInUseError struct {
	CredentialID string
	CertIDs      []string
}

func (e *CredentialInUseError) Error() string {
	return fmt.Sprintf("fastcert: DNS credential %q is referenced by %d certificate(s)", e.CredentialID, len(e.CertIDs))
}

func (e *CredentialInUseError) Unwrap() error { return ErrConflict }

// RedactedDNSCredential strips secret field values for API listing responses.
type RedactedDNSCredential struct {
	ID                   string    `json:"id"`
	Name                 string    `json:"name,omitempty"`
	Provider             string    `json:"provider"`
	FieldNames           []string  `json:"field_names,omitempty"`
	Version              string    `json:"version"`
	ReferencingCertCount int       `json:"referencing_cert_count"`
	ReferencingCertIDs   []string  `json:"referencing_cert_ids,omitempty"`
	CreatedAt            time.Time `json:"created_at,omitempty"`
	UpdatedAt            time.Time `json:"updated_at,omitempty"`
}

// DNS01Value computes the RFC 8555 DNS-01 TXT digest (base64url(sha256(keyAuth))).
func DNS01Value(keyAuth string) string {
	sum := sha256.Sum256([]byte(keyAuth))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// normalizeDNSRouteName canonicalizes presentation, not domain matching:
// retain malformed labels (including the DNS root) so they are rejected,
// never silently interpreted as a request for automatic discovery.
func normalizeDNSRouteName(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "." {
		return s
	}
	return strings.TrimSuffix(s, ".")
}

// BuildDNSTarget computes the canonical DNS-01 target FQDN, optional CNAME target,
// and TXT value for a domain identifier.
func BuildDNSTarget(identifier, keyAuth, zone, cnameTarget string, ttl int) DNSTarget {
	identifier = domainmatch.NormalizeDomain(identifier)
	clean := strings.TrimPrefix(identifier, "*.")
	fqdn := "_acme-challenge." + clean + "."
	effective := fqdn
	if c := normalizeDNSRouteName(cnameTarget); c != "" {
		effective = c + "."
	}
	if ttl <= 0 {
		ttl = 60
	}
	token, _, _ := strings.Cut(keyAuth, ".")
	return DNSTarget{
		Identifier:    identifier,
		Domain:        clean,
		FQDN:          fqdn,
		EffectiveFQDN: effective,
		Token:         token,
		KeyAuth:       keyAuth,
		Value:         DNS01Value(keyAuth),
		Zone:          normalizeDNSRouteName(zone),
		TTL:           ttl,
	}
}

func normalizeProviderName(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

// RegisterDNSProviderFactory registers a DNS-01 provider factory on m.
func (m *Manager) RegisterDNSProviderFactory(name string, factory DNSProviderFactory) error {
	return m.dnsRegistry.RegisterProvider(name, factory)
}

// RegisterDNSProviderDescriptor registers metadata describing a DNS-01 provider.
func (m *Manager) RegisterDNSProviderDescriptor(desc DNSProviderDescriptor) error {
	return m.dnsRegistry.RegisterDescriptor(desc)
}

// RegisterDNSProvider atomically registers provider metadata and factory.
func (m *Manager) RegisterDNSProvider(desc DNSProviderDescriptor, factory DNSProviderFactory) error {
	return m.dnsRegistry.Register(desc, factory)
}

// DNSProviderDescriptors returns all registered provider descriptors sorted by name.
func (m *Manager) DNSProviderDescriptors() []DNSProviderDescriptor {
	return m.dnsRegistry.Descriptors()
}

type resolvedDNSProvider struct {
	provider          DNSProvider
	name              string
	credentialVersion string
	stateful          bool
	requiresZone      bool
	autoZone          bool
}

func (m *Manager) resolveDNSProviderDetails(ctx context.Context, providerName, credentialID string) (resolvedDNSProvider, error) {
	return m.lookupDNSProvider(ctx, providerName, credentialID, ErrDNSUnavailable)
}

// Diagnostic tools distinguish an unknown credential from an unavailable driver;
// issuance treats a missing credential as an unavailable challenge.
func (m *Manager) lookupDNSProvider(ctx context.Context, providerName, credentialID string, missingCredential error) (resolvedDNSProvider, error) {
	if err := ctx.Err(); err != nil {
		return resolvedDNSProvider{}, err
	}
	key, factory, desc := m.dnsRegistry.Resolve(providerName)
	creds := map[string]string{}
	var version string
	if credentialID != "" {
		row, err := m.ledgerFor(ctx).Get(ctx, CollDNSCreds, credentialID)
		if errors.Is(err, ErrNotFound) {
			return resolvedDNSProvider{}, missingCredential
		}
		if err != nil {
			return resolvedDNSProvider{}, err
		}
		rec, err := decodeDNSCredential(row)
		if err != nil {
			return resolvedDNSProvider{}, err
		}
		canonical, cf, cd := m.dnsRegistry.Resolve(rec.Provider)
		if key == "" {
			key, factory, desc = canonical, cf, cd
		}
		if key != canonical {
			return resolvedDNSProvider{}, fmt.Errorf("%w: DNS credential belongs to a different provider", ErrValidation)
		}
		creds, err = NormalizeDNSCredentials(desc, rec.Fields)
		if err != nil {
			return resolvedDNSProvider{}, err
		}
		version = rec.Version
	}
	if key == "" || factory == nil {
		return resolvedDNSProvider{}, ErrDNSUnavailable
	}
	prov, err := factory(creds)
	if err != nil {
		return resolvedDNSProvider{}, errx.SafeError("DNS provider initialization failed", err)
	}
	if nilDNSProvider(prov) {
		return resolvedDNSProvider{}, ErrDNSUnavailable
	}
	stateful := false
	if sp, ok := prov.(DNSStatefulProvider); ok {
		stateful = sp.StatefulOnly()
	}
	return resolvedDNSProvider{provider: prov, name: key, credentialVersion: version, stateful: stateful,
		requiresZone: desc != nil && desc.RequiresZone, autoZone: desc != nil && desc.AutoZone}, nil
}

// A typed nil returned through the provider interface is not a usable driver.
func nilDNSProvider(provider DNSProvider) bool {
	if provider == nil {
		return true
	}
	v := reflect.ValueOf(provider)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	default:
		return false
	}
}

// UpsertDNSCredential creates or fully replaces fields in an existing profile.
// Provider identity is immutable. The server owns timestamps and version.
func (m *Manager) UpsertDNSCredential(ctx context.Context, rec DNSCredentialRecord) (RedactedDNSCredential, error) {
	return m.writeDNSCredential(ctx, rec, "", false, false)
}

// CreateDNSCredential rejects existing profile IDs.
func (m *Manager) CreateDNSCredential(ctx context.Context, rec DNSCredentialRecord) (RedactedDNSCredential, error) {
	return m.writeDNSCredential(ctx, rec, "", true, false)
}

// UpdateDNSCredentialIfVersion merges only submitted fields into the existing profile,
// atomically checks its version and rejects provider changes. Omitted fields
// retain their prior values; an explicit empty value clears a nonrequired field.
func (m *Manager) UpdateDNSCredentialIfVersion(ctx context.Context, rec DNSCredentialRecord, expectedVersion string) (RedactedDNSCredential, error) {
	if expectedVersion == "" {
		return RedactedDNSCredential{}, ErrPreconditionFailed
	}
	return m.writeDNSCredential(ctx, rec, expectedVersion, false, true)
}

func (m *Manager) writeDNSCredential(ctx context.Context, rec DNSCredentialRecord, expected string, createOnly, patch bool) (RedactedDNSCredential, error) {
	if !isSafeID(rec.ID) {
		return RedactedDNSCredential{}, fmt.Errorf("%w: invalid credential id", ErrValidation)
	}
	key, factory, desc := m.dnsRegistry.Resolve(rec.Provider)
	if (!patch || rec.Provider != "") && (key == "" || (factory == nil && desc == nil)) {
		return RedactedDNSCredential{}, ErrDNSUnavailable
	}
	version, err := cryptox.RandomID("dnsc_")
	if err != nil {
		return RedactedDNSCredential{}, err
	}
	var refs []string
	err = m.withTx(ctx, func(tx *storeTx) error {
		refs = nil
		var previous DNSCredentialRecord
		row, err := tx.Get(ctx, CollDNSCreds, rec.ID)
		exists := err == nil
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		if exists {
			if createOnly {
				return ErrConflict
			}
			previous, err = decodeDNSCredential(row)
			if err != nil {
				return err
			}
			old, oldFactory, oldDesc := m.dnsRegistry.Resolve(previous.Provider)
			if patch && rec.Provider == "" {
				key, factory, desc = old, oldFactory, oldDesc
			}
			if key == "" || (factory == nil && desc == nil) {
				return ErrDNSUnavailable
			}
			if patch && rec.Name == "" {
				rec.Name = previous.Name
			}
			if old != key {
				return fmt.Errorf("%w: credential provider cannot be changed", ErrConflict)
			}
			if patch && expected != previous.Version {
				return ErrPreconditionFailed
			}
			byCred, err := referencingCertsByCredential(ctx, tx)
			if err != nil {
				return err
			}
			refs = byCred[rec.ID]
		} else if patch {
			return ErrNotFound
		}
		layers := []map[string]string{rec.Fields}
		if patch {
			layers = []map[string]string{previous.Fields, rec.Fields}
		}
		fields, err := NormalizeDNSCredentialLayers(desc, layers...)
		if err != nil {
			return err
		}
		now := m.now()
		rec.Provider, rec.Fields, rec.Version = key, fields, version
		rec.CreatedAt = now
		if exists && !previous.CreatedAt.IsZero() {
			rec.CreatedAt = previous.CreatedAt
		}
		rec.UpdatedAt = now
		return putJSON(ctx, tx, CollDNSCreds, rec.ID, rec)
	})
	if err != nil {
		return RedactedDNSCredential{}, err
	}
	m.broker.PublishEvent(ControlEvent{Kind: "cert.dns.updated", Resource: "cert", Timestamp: m.now()})
	out := redactDNSCredential(rec)
	out.ReferencingCertCount = len(refs)
	if len(refs) > 0 {
		out.ReferencingCertIDs = refs
	}
	return out, nil
}

// decodeDNSCredential never fabricates an optimistic concurrency token from
// a row's storage revision. Every persisted profile owns an explicit version.
func decodeDNSCredential(row objstore.Object) (DNSCredentialRecord, error) {
	var rec DNSCredentialRecord
	if err := unmarshalJSON(row.Data, &rec); err != nil {
		return DNSCredentialRecord{}, err
	}
	if strings.TrimSpace(rec.Version) == "" {
		return DNSCredentialRecord{}, fmt.Errorf("%w: DNS credential record is missing its version", ErrValidation)
	}
	if !isSafeID(rec.ID) || rec.ID != row.Key.Name {
		return DNSCredentialRecord{}, fmt.Errorf("%w: DNS credential record has invalid identity", ErrValidation)
	}
	return rec, nil
}

func referencingCertsByCredential(ctx context.Context, store ledgerLister) (map[string][]string, error) {
	certs, err := listCertificateRecords(ctx, store)
	if err != nil {
		return nil, err
	}
	byCred := make(map[string][]string)
	for _, c := range certs {
		if c.DNSCredentialID != "" {
			byCred[c.DNSCredentialID] = append(byCred[c.DNSCredentialID], c.ID)
		}
	}
	return byCred, nil
}

// ListDNSCredentials returns all DNS credentials with secret values stripped.
func (m *Manager) ListDNSCredentials(ctx context.Context) ([]RedactedDNSCredential, error) {
	store := m.ledgerFor(ctx)
	rows, err := store.List(ctx, CollDNSCreds)
	if err != nil {
		return nil, err
	}
	byCred, err := referencingCertsByCredential(ctx, store)
	if err != nil {
		return nil, err
	}
	out := make([]RedactedDNSCredential, 0, len(rows))
	for _, r := range rows {
		rec, err := decodeDNSCredential(r)
		if err != nil {
			return nil, err
		}
		item := redactDNSCredential(rec)
		refs := byCred[rec.ID]
		item.ReferencingCertCount = len(refs)
		if len(refs) > 0 {
			item.ReferencingCertIDs = refs
		}
		out = append(out, item)
	}
	return out, nil
}

// DeleteDNSCredential unconditionally deletes a stored profile.
func (m *Manager) DeleteDNSCredential(ctx context.Context, id string) error {
	return m.deleteDNSCredential(ctx, id, "", false)
}

// DeleteDNSCredentialIfVersion rejects stale deletes, including IDs recreated
// with new profile versions.
func (m *Manager) DeleteDNSCredentialIfVersion(ctx context.Context, id, expectedVersion string) error {
	if expectedVersion == "" {
		return ErrPreconditionFailed
	}
	return m.deleteDNSCredential(ctx, id, expectedVersion, true)
}
func (m *Manager) deleteDNSCredential(ctx context.Context, id, expected string, conditional bool) error {
	if !isSafeID(id) {
		return fmt.Errorf("%w: invalid credential id", ErrValidation)
	}
	err := m.withTx(ctx, func(tx *storeTx) error {
		if conditional {
			row, err := tx.Get(ctx, CollDNSCreds, id)
			if err != nil {
				return err
			}
			rec, err := decodeDNSCredential(row)
			if err != nil {
				return err
			}
			if rec.Version != expected {
				return ErrPreconditionFailed
			}
		}
		byCred, err := referencingCertsByCredential(ctx, tx)
		if err != nil {
			return err
		}
		if refs := byCred[id]; len(refs) > 0 {
			return &CredentialInUseError{CredentialID: id, CertIDs: refs}
		}
		return tx.Delete(ctx, CollDNSCreds, id)
	})
	if err == nil {
		m.broker.PublishEvent(ControlEvent{Kind: "cert.dns.updated", Resource: "cert", Timestamp: m.now()})
	}
	return err
}

func redactDNSCredential(rec DNSCredentialRecord) RedactedDNSCredential {
	names := make([]string, 0, len(rec.Fields))
	for k := range rec.Fields {
		if strings.TrimSpace(rec.Fields[k]) != "" {
			names = append(names, k)
		}
	}
	slices.Sort(names)
	return RedactedDNSCredential{
		ID:         rec.ID,
		Name:       rec.Name,
		Provider:   rec.Provider,
		FieldNames: names,
		Version:    rec.Version,
		CreatedAt:  rec.CreatedAt,
		UpdatedAt:  rec.UpdatedAt,
	}
}
