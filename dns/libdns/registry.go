package libdns

import (
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/fastabc/fastcert"
)

var (
	regMu       sync.RWMutex
	factories   = make(map[string]fastcert.DNSProviderFactory)
	descriptors = make(map[string]fastcert.DNSProviderDescriptor)
)

// Register adds a DNS-01 provider descriptor and factory (plus aliases) to the registry.
func Register(desc fastcert.DNSProviderDescriptor, factory fastcert.DNSProviderFactory) {
	name := strings.ToLower(strings.TrimSpace(desc.Name))
	if name == "" || factory == nil {
		return
	}
	desc.Name = name
	regMu.Lock()
	defer regMu.Unlock()
	descriptors[name] = desc
	factories[name] = factory
	for _, alias := range desc.Aliases {
		if ak := strings.ToLower(strings.TrimSpace(alias)); ak != "" {
			factories[ak] = factory
		}
	}
}

// New instantiates a registered provider by canonical name or alias.
func New(name string, creds map[string]string) (fastcert.DNSProvider, error) {
	key := strings.ToLower(strings.TrimSpace(name))
	regMu.RLock()
	f := factories[key]
	regMu.RUnlock()
	if f == nil {
		return nil, fmt.Errorf("%w: %s", fastcert.ErrDNSUnavailable, key)
	}
	return f(creds)
}

// Descriptors returns registered provider descriptors sorted by name.
func Descriptors() []fastcert.DNSProviderDescriptor {
	regMu.RLock()
	defer regMu.RUnlock()
	out := make([]fastcert.DNSProviderDescriptor, 0, len(descriptors))
	for _, d := range descriptors {
		out = append(out, d)
	}
	slices.SortFunc(out, func(a, b fastcert.DNSProviderDescriptor) int {
		return strings.Compare(a.Name, b.Name)
	})
	return out
}

// ProviderNames returns canonical registered provider names sorted alphabetically.
func ProviderNames() []string {
	descs := Descriptors()
	names := make([]string, len(descs))
	for i, d := range descs {
		names[i] = d.Name
	}
	return names
}

// RegisterAll attaches all registered libdns providers and descriptors onto mgr.
func RegisterAll(mgr *fastcert.Manager) {
	regMu.RLock()
	defer regMu.RUnlock()
	for name, f := range factories {
		_ = mgr.RegisterDNSProvider(name, f)
	}
	for _, d := range descriptors {
		_ = mgr.RegisterDNSDescriptor(d)
	}
}

func credential(creds map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(creds[k]); v != "" {
			return v
		}
	}
	return ""
}
