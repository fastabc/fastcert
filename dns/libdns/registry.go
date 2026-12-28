package libdns

import (
	"strconv"
	"strings"

	"github.com/fastabc/fastcert"
)

var registry fastcert.DNSRegistry

// Register adds a descriptor and factory atomically, rejecting alias conflicts.
// Built-in libdns adapters require an explicit authoritative DNS zone unless
// constructed with WithZone, so RequiresZone is advertised automatically.
func Register(desc fastcert.DNSProviderDescriptor, factory fastcert.DNSProviderFactory) error {
	desc.RequiresZone = true
	return registry.Register(desc, factory)
}

// mustRegister reports invalid built-in declarations immediately; unlike
// user-supplied registration, these indicate programmer errors.
func mustRegister(desc fastcert.DNSProviderDescriptor, factory fastcert.DNSProviderFactory) {
	if err := Register(desc, factory); err != nil {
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
	return f(fields)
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

func credential(creds map[string]string, keys ...string) string {
	return Credential(creds, keys...)
}
