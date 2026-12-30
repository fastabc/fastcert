package libdns

import (
	"strconv"
	"strings"

	"github.com/fastabc/fastcert"
)

var registry fastcert.DNSRegistry

// Describe applies the common libdns adapter capabilities to a descriptor.
// Direct host registration and the built-in registry use this same metadata.
func Describe(desc fastcert.DNSProviderDescriptor) fastcert.DNSProviderDescriptor {
	desc.RequiresZone = true
	switch strings.ToLower(strings.TrimSpace(desc.Name)) {
	case "acmedns", "duckdns":
		// These vendors can route writes by a credential account or a
		// vendor-specific main domain independently of the DNS SOA zone.
		desc.AutoZone = false
	default:
		desc.AutoZone = true
	}
	return desc
}

// Register adds a zone-based descriptor and factory, rejecting alias conflicts.
// An external factory opts into discovery through AutoZone; enabling discovery
// by provider name alone would misrepresent a WithExplicitZone factory.
func Register(desc fastcert.DNSProviderDescriptor, factory fastcert.DNSProviderFactory) error {
	desc.RequiresZone = true
	return registry.Register(desc, factory)
}

// mustRegister reports invalid built-in declarations immediately; unlike
// user-supplied registration, these indicate programmer errors.
func mustRegister(desc fastcert.DNSProviderDescriptor, factory fastcert.DNSProviderFactory) {
	if err := Register(Describe(desc), factory); err != nil {
		panic(err)
	}
}

// New instantiates a registered provider by canonical name or alias and checks
// the same credential schema used by Manager and management forms.
func New(name string, creds map[string]string) (fastcert.DNSProvider, error) {
	_, f, d := registry.Resolve(name)
	if f == nil {
		return nil, fastcert.ErrDNSUnavailable
	}
	fields, err := fastcert.NormalizeDNSCredentials(d, creds)
	if err != nil {
		return nil, err
	}
	provider, err := f(fields)
	if err != nil {
		return nil, &fastcert.DiagnosticError{Detail: "DNS provider initialization failed", Err: err}
	}
	if nilDriver(provider) {
		return nil, fastcert.ErrDNSUnavailable
	}
	return provider, nil
}

// Descriptors returns all registered descriptors in canonical name order.
func Descriptors() []fastcert.DNSProviderDescriptor { return registry.Descriptors() }

// ProviderNames returns canonical registered provider names.
func ProviderNames() []string {
	descs := Descriptors()
	names := make([]string, len(descs))
	for i, d := range descs {
		names[i] = d.Name
	}
	return names
}

// RegisterAll attaches all currently registered providers onto mgr.
func RegisterAll(mgr *fastcert.Manager) error {
	for _, d := range Descriptors() {
		_, f, _ := registry.Resolve(d.Name)
		if err := mgr.RegisterDNSProvider(d, f); err != nil {
			return err
		}
	}
	return nil
}

// Credential returns the first non-empty trimmed value for keys in creds.
func Credential(creds map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(creds[k]); v != "" {
			return v
		}
	}
	return ""
}

// ParseBool parses a trimmed boolean credential field, defaulting to false.
func ParseBool(v string) bool {
	b, _ := strconv.ParseBool(strings.TrimSpace(v))
	return b
}
