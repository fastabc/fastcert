package fastcert

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DNSRegistry holds canonical provider factories and descriptors. The zero
// value is ready to use. Aliases always resolve the current canonical factory.
type DNSRegistry struct {
	mu          sync.RWMutex
	factories   map[string]DNSProviderFactory
	descriptors map[string]DNSProviderDescriptor
}

// RegisterProvider adds or replaces the canonical factory.
func (r *DNSRegistry) RegisterProvider(name string, factory DNSProviderFactory) error {
	key := normalizeProviderName(name)
	if key == "" || factory == nil {
		return fmt.Errorf("%w: provider name and factory are required", ErrValidation)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if other := r.canonicalLocked(key); other != key {
		return fmt.Errorf("%w: provider name conflicts with an alias", ErrConflict)
	}
	if r.factories == nil {
		r.factories = make(map[string]DNSProviderFactory)
	}
	r.factories[key] = factory
	return nil
}

// RegisterDescriptor registers or replaces metadata for a canonical provider.
func (r *DNSRegistry) RegisterDescriptor(desc DNSProviderDescriptor) error {
	return r.register(desc, nil)
}

// Register associates metadata and factory atomically.
func (r *DNSRegistry) Register(desc DNSProviderDescriptor, factory DNSProviderFactory) error {
	if factory == nil {
		return fmt.Errorf("%w: provider factory is required", ErrValidation)
	}
	return r.register(desc, factory)
}

func (r *DNSRegistry) register(desc DNSProviderDescriptor, factory DNSProviderFactory) error {
	desc = cloneDNSDescriptor(desc)
	desc.Name = normalizeProviderName(desc.Name)
	if desc.DisplayName == "" {
		desc.DisplayName = desc.Name
	}
	if desc.Name == "" {
		return fmt.Errorf("%w: descriptor name is required", ErrValidation)
	}
	if desc.AutoZone && !desc.RequiresZone {
		return fmt.Errorf("%w: auto zone requires a zone-based DNS provider", ErrValidation)
	}
	names := map[string]bool{desc.Name: true}
	for i, alias := range desc.Aliases {
		alias = normalizeProviderName(alias)
		if alias == "" || names[alias] {
			return fmt.Errorf("%w: duplicate or empty provider alias", ErrValidation)
		}
		desc.Aliases[i] = alias
		names[alias] = true
	}
	fields := make(map[string]bool)
	for i := range desc.Fields {
		f := &desc.Fields[i]
		if f.Label == "" {
			f.Label = f.Key
		}
		if f.Type == "" {
			if f.Secret {
				f.Type = "secret"
			} else {
				f.Type = "string"
			}
		}
		if f.Type == "secret" {
			f.Secret = true
		}
		if f.Secret && (f.Type != "secret" || f.Default != "") {
			return fmt.Errorf("%w: invalid secret credential descriptor", ErrValidation)
		}
		switch f.Type {
		case "string", "secret", "integer", "boolean", "duration":
		default:
			return fmt.Errorf("%w: unsupported credential field type", ErrValidation)
		}
		if f.Default != "" && !validDNSFieldValue(f.Type, f.Default) {
			return fmt.Errorf("%w: invalid DNS credential default", ErrValidation)
		}
		for _, key := range append([]string{f.Key}, f.Aliases...) {
			if key == "" || strings.TrimSpace(key) != key || fields[key] {
				return fmt.Errorf("%w: duplicate or invalid DNS credential field", ErrValidation)
			}
			fields[key] = true
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for name := range names {
		canonical := r.canonicalLocked(name)
		if canonical != name && canonical != desc.Name {
			return fmt.Errorf("%w: provider alias conflicts with another provider", ErrConflict)
		}
		if name != desc.Name {
			if _, ok := r.factories[name]; ok {
				return fmt.Errorf("%w: provider alias conflicts with a factory", ErrConflict)
			}
			if _, ok := r.descriptors[name]; ok {
				return fmt.Errorf("%w: provider alias conflicts with a descriptor", ErrConflict)
			}
		}
	}
	if r.descriptors == nil {
		r.descriptors = make(map[string]DNSProviderDescriptor)
	}
	r.descriptors[desc.Name] = desc
	if factory != nil {
		if r.factories == nil {
			r.factories = make(map[string]DNSProviderFactory)
		}
		r.factories[desc.Name] = factory
	}
	return nil
}

// Resolve returns a canonical name, current factory and isolated descriptor.
// A descriptor-only provider may have a nil factory; nil metadata means a
// custom provider with host-defined credential validation.
func (r *DNSRegistry) Resolve(name string) (string, DNSProviderFactory, *DNSProviderDescriptor) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	key := r.canonicalLocked(normalizeProviderName(name))
	if d, ok := r.descriptors[key]; ok {
		desc := cloneDNSDescriptor(d)
		return key, r.factories[key], &desc
	}
	return key, r.factories[key], nil
}

func (r *DNSRegistry) canonicalLocked(name string) string {
	for key, d := range r.descriptors {
		if slices.Contains(d.Aliases, name) {
			return key
		}
	}
	return name
}

// HasProviders reports whether any provider factory is registered.
func (r *DNSRegistry) HasProviders() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.factories) > 0
}

// Descriptors returns independent copies in canonical name order.
func (r *DNSRegistry) Descriptors() []DNSProviderDescriptor {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]DNSProviderDescriptor, 0, len(r.descriptors))
	for name, d := range r.descriptors {
		d.SchemaKnown = true
		d.Available = r.factories[name] != nil
		out = append(out, cloneDNSDescriptor(d))
	}
	for name := range r.factories {
		if _, ok := r.descriptors[name]; !ok {
			out = append(out, DNSProviderDescriptor{Name: name, DisplayName: name, Available: true})
		}
	}
	slices.SortFunc(out, func(a, b DNSProviderDescriptor) int { return strings.Compare(a.Name, b.Name) })
	return out
}

func cloneDNSDescriptor(d DNSProviderDescriptor) DNSProviderDescriptor {
	d.Aliases = slices.Clone(d.Aliases)
	d.Fields = slices.Clone(d.Fields)
	for i := range d.Fields {
		d.Fields[i].Aliases = slices.Clone(d.Fields[i].Aliases)
	}
	return d
}

// NormalizeDNSCredentials validates allowed fields and canonicalizes declared
// aliases without using process environment, network services, or secret files.
// A nil descriptor leaves validation to the explicitly registered custom factory.
func NormalizeDNSCredentials(desc *DNSProviderDescriptor, fields map[string]string) (map[string]string, error) {
	return normalizeDNSFields(desc, fields, true)
}

// NormalizeDNSCredentialLayers composes explicit credential sources from lowest to
// highest precedence. A layer may omit required fields. Aliases in one layer
// must agree; later layers override earlier values by canonical key, including
// explicit empty values. Defaults and required fields are checked after merging.
// Like NormalizeDNSCredentials, this function never consults the environment.
func NormalizeDNSCredentialLayers(desc *DNSProviderDescriptor, layers ...map[string]string) (map[string]string, error) {
	if len(layers) == 1 {
		return NormalizeDNSCredentials(desc, layers[0])
	}
	merged := make(map[string]string)
	for _, layer := range layers {
		fields, err := normalizeDNSFields(desc, layer, false)
		if err != nil {
			return nil, err
		}
		maps.Copy(merged, fields)
	}
	return NormalizeDNSCredentials(desc, merged)
}

func normalizeDNSFields(desc *DNSProviderDescriptor, fields map[string]string, complete bool) (map[string]string, error) {
	out := make(map[string]string, len(fields))
	if desc == nil {
		for k, v := range fields {
			if k == "" || strings.TrimSpace(k) != k {
				return nil, fmt.Errorf("%w: invalid DNS credential field", ErrValidation)
			}
			out[k] = v
		}
		return out, nil
	}
	keys := make(map[string]string)
	for _, f := range desc.Fields {
		keys[f.Key] = f.Key
		for _, a := range f.Aliases {
			keys[a] = f.Key
		}
	}
	for k, v := range fields {
		key, ok := keys[k]
		if !ok {
			return nil, fmt.Errorf("%w: unknown DNS credential field", ErrValidation)
		}
		if previous, ok := out[key]; ok && previous != v {
			return nil, fmt.Errorf("%w: conflicting DNS credential aliases", ErrValidation)
		}
		out[key] = v
	}
	for _, f := range desc.Fields {
		value, ok := out[f.Key]
		if complete && !ok && f.Default != "" {
			value = f.Default
			out[f.Key] = value
		}
		if complete && f.Required && strings.TrimSpace(value) == "" {
			return nil, fmt.Errorf("%w: required DNS credential field %s is absent", ErrValidation, f.Key)
		}
		if value != "" && !validDNSFieldValue(f.Type, value) {
			return nil, fmt.Errorf("%w: invalid value for DNS credential field %s", ErrValidation, f.Key)
		}
	}
	return out, nil
}
func validDNSFieldValue(kind, value string) bool {
	switch kind {
	case "integer":
		n, err := strconv.ParseInt(value, 10, 64)
		return err == nil && n >= 0
	case "boolean":
		return value == "true" || value == "false"
	case "duration":
		d, err := time.ParseDuration(value)
		return err == nil && d >= 0
	default:
		return true
	}
}
