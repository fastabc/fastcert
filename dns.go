package fastcert

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/fastabc/fastkit/domainmatch"
)

// DNSCredentialRecord stores one encrypted DNS-01 provider credential profile.
type DNSCredentialRecord struct {
	ID        string            `json:"id"`
	Name      string            `json:"name,omitempty"`
	Provider  string            `json:"provider"`
	Fields    map[string]string `json:"fields,omitempty"`
	CreatedAt time.Time         `json:"created_at,omitempty"`
	UpdatedAt time.Time         `json:"updated_at,omitempty"`
}

// RedactedDNSCredential strips secret field values for API listing responses.
type RedactedDNSCredential struct {
	ID         string    `json:"id"`
	Name       string    `json:"name,omitempty"`
	Provider   string    `json:"provider"`
	FieldNames []string  `json:"field_names,omitempty"`
	CreatedAt  time.Time `json:"created_at,omitempty"`
	UpdatedAt  time.Time `json:"updated_at,omitempty"`
}

// DNS01Value computes the RFC 8555 DNS-01 TXT digest (base64url(sha256(keyAuth))).
func DNS01Value(keyAuth string) string {
	sum := sha256.Sum256([]byte(keyAuth))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// BuildDNSTarget computes the canonical DNS-01 target FQDN, optional CNAME target,
// and TXT value for a domain identifier.
func BuildDNSTarget(identifier, keyAuth, zone, cnameTarget string, ttl int) DNSTarget {
	clean := strings.TrimPrefix(domainmatch.NormalizeDomain(identifier), "*.")
	fqdn := "_acme-challenge." + clean + "."
	effective := fqdn
	if c := domainmatch.NormalizeDomain(cnameTarget); c != "" {
		effective = c + "."
	}
	if ttl <= 0 {
		ttl = 60
	}
	token, _, _ := strings.Cut(keyAuth, ".")
	return DNSTarget{
		Identifier:    domainmatch.NormalizeDomain(identifier),
		Domain:        clean,
		FQDN:          fqdn,
		EffectiveFQDN: effective,
		Token:         token,
		KeyAuth:       keyAuth,
		Value:         DNS01Value(keyAuth),
		Zone:          domainmatch.NormalizeDomain(zone),
		TTL:           ttl,
	}
}

func normalizeProviderName(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

// RegisterDNSProvider registers a DNS-01 provider factory on m.
func (m *Manager) RegisterDNSProvider(name string, factory DNSProviderFactory) error {
	key := normalizeProviderName(name)
	if key == "" || factory == nil {
		return fmt.Errorf("%w: provider name and factory are required", ErrValidation)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dnsFactories[key] = factory
	return nil
}

// RegisterDNSDescriptor registers metadata describing a DNS-01 provider.
func (m *Manager) RegisterDNSDescriptor(desc DNSProviderDescriptor) error {
	key := normalizeProviderName(desc.Name)
	if key == "" {
		return fmt.Errorf("%w: descriptor name is required", ErrValidation)
	}
	desc.Name = key
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dnsDescriptors[key] = desc
	for _, alias := range desc.Aliases {
		if ak := normalizeProviderName(alias); ak != "" {
			if _, exists := m.dnsFactories[ak]; !exists {
				if f, ok := m.dnsFactories[key]; ok {
					m.dnsFactories[ak] = f
				}
			}
		}
	}
	return nil
}

// DNSProviders returns all registered provider descriptors sorted by name.
func (m *Manager) DNSProviders() []DNSProviderDescriptor {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]DNSProviderDescriptor, 0, len(m.dnsDescriptors))
	for _, d := range m.dnsDescriptors {
		out = append(out, d)
	}
	slices.SortFunc(out, func(a, b DNSProviderDescriptor) int {
		return strings.Compare(a.Name, b.Name)
	})
	return out
}

func (m *Manager) resolveDNSProvider(ctx context.Context, providerName, credentialID string) (DNSProvider, bool, error) {
	key := normalizeProviderName(providerName)
	creds := map[string]string{}
	if credentialID != "" {
		var rec DNSCredentialRecord
		if err := getJSON(ctx, m.store, CollDNSCreds, credentialID, &rec); err != nil {
			if errors.Is(err, ErrNotFound) {
				return nil, false, ErrDNSUnavailable
			}
			return nil, false, err
		}
		if key == "" {
			key = normalizeProviderName(rec.Provider)
		}
		for k, v := range rec.Fields {
			creds[k] = v
		}
	}
	if key == "" {
		return nil, false, ErrDNSUnavailable
	}
	m.mu.RLock()
	factory := m.dnsFactories[key]
	m.mu.RUnlock()
	if factory == nil {
		return nil, false, fmt.Errorf("%w: %s", ErrDNSUnavailable, key)
	}
	prov, err := factory(creds)
	if err != nil {
		return nil, false, err
	}
	stateful := false
	if sp, ok := prov.(DNSStatefulProvider); ok {
		stateful = sp.StatefulOnly()
	}
	return prov, stateful, nil
}

// SaveDNSCredential creates or updates a DNS provider credential record in the store.
func (m *Manager) SaveDNSCredential(ctx context.Context, rec DNSCredentialRecord) (RedactedDNSCredential, error) {
	if !isSafeID(rec.ID) {
		return RedactedDNSCredential{}, fmt.Errorf("%w: invalid credential id %q", ErrValidation, rec.ID)
	}
	rec.Provider = normalizeProviderName(rec.Provider)
	if rec.Provider == "" {
		return RedactedDNSCredential{}, fmt.Errorf("%w: credential provider is required", ErrValidation)
	}
	now := m.now()
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = now
	}
	rec.UpdatedAt = now
	if err := putJSON(ctx, m.store, CollDNSCreds, rec.ID, rec); err != nil {
		return RedactedDNSCredential{}, err
	}
	return redactDNSCredential(rec), nil
}

// ListDNSCredentials returns all DNS credentials with secret values stripped.
func (m *Manager) ListDNSCredentials(ctx context.Context) ([]RedactedDNSCredential, error) {
	rows, err := m.store.List(ctx, CollDNSCreds)
	if err != nil {
		return nil, err
	}
	out := make([]RedactedDNSCredential, 0, len(rows))
	for _, r := range rows {
		var rec DNSCredentialRecord
		if err := unmarshalJSON(r.Data, &rec); err != nil {
			return nil, err
		}
		out = append(out, redactDNSCredential(rec))
	}
	return out, nil
}

// DeleteDNSCredential deletes a stored DNS provider credential record.
func (m *Manager) DeleteDNSCredential(ctx context.Context, id string) error {
	if !isSafeID(id) {
		return fmt.Errorf("%w: invalid credential id %q", ErrValidation, id)
	}
	return m.store.Delete(ctx, CollDNSCreds, id)
}

func redactDNSCredential(rec DNSCredentialRecord) RedactedDNSCredential {
	names := make([]string, 0, len(rec.Fields))
	for k := range rec.Fields {
		names = append(names, k)
	}
	slices.Sort(names)
	return RedactedDNSCredential{
		ID:         rec.ID,
		Name:       rec.Name,
		Provider:   rec.Provider,
		FieldNames: names,
		CreatedAt:  rec.CreatedAt,
		UpdatedAt:  rec.UpdatedAt,
	}
}
