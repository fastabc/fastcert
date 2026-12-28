package cli

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastconf/confmap"
	"github.com/fastabc/fastconf/contracts"
	"github.com/fastabc/fastconf/providers/env"
	"github.com/fastabc/fastkit/fsx"
)

// extraDNSEnvAliases maps widely used lego/cloud environment variable names to
// canonical (provider, field_key) targets in addition to each field's EnvFallback
// and FASTCERT_<PROVIDER>_<FIELD_KEY>.
var extraDNSEnvAliases = map[string][2]string{
	// Cloudflare
	"CF_DNS_API_TOKEN":     {"cloudflare", "api_token"},
	"CF_API_TOKEN":         {"cloudflare", "api_token"},
	"CLOUDFLARE_API_TOKEN": {"cloudflare", "api_token"},
	"CF_ZONE_API_TOKEN":    {"cloudflare", "zone_token"},

	// Aliyun DNS
	"ALICLOUD_ACCESS_KEY_ID":     {"alidns", "access_key_id"},
	"ALICLOUD_ACCESS_KEY_SECRET": {"alidns", "access_key_secret"},
	"ALIYUN_ACCESS_KEY_ID":       {"alidns", "access_key_id"},
	"ALIYUN_ACCESS_KEY_SECRET":   {"alidns", "access_key_secret"},
	"ALIDNS_ACCESS_KEY_ID":       {"alidns", "access_key_id"},
	"ALIDNS_ACCESS_KEY_SECRET":   {"alidns", "access_key_secret"},

	// Tencent Cloud / DNSPod
	"DNSPOD_SECRET_ID":  {"tencentcloud", "secret_id"},
	"DNSPOD_SECRET_KEY": {"tencentcloud", "secret_key"},

	// Huawei Cloud
	"HUAWEICLOUD_REGION_ID": {"huaweicloud", "region_id"},

	// Volcengine
	"VOLCENGINE_ACCESS_KEY_ID":     {"volcengine", "access_key_id"},
	"VOLCENGINE_ACCESS_KEY_SECRET": {"volcengine", "access_key_secret"},
	"VOLCENGINE_REGION":            {"volcengine", "region_id"},

	// Google Cloud DNS
	"GOOGLE_CLOUD_PROJECT":           {"googleclouddns", "gcp_project"},
	"GCP_PROJECT":                    {"googleclouddns", "gcp_project"},
	"GCE_SERVICE_ACCOUNT_FILE":       {"googleclouddns", "service_account_json"},
	"GOOGLE_APPLICATION_CREDENTIALS": {"googleclouddns", "service_account_json"},

	// AWS Route53
	"AWS_DEFAULT_REGION": {"route53", "region"},

	// Azure DNS
	"AZURE_RESOURCE_GROUP_NAME": {"azure", "resource_group_name"},

	// Linode / Netlify / Others
	"LINODE_API_TOKEN":    {"linode", "api_token"},
	"NETLIFY_PAT":         {"netlify", "personal_access_token"},
	"GODADDY_API_KEY":     {"godaddy", "api_token"},
	"HETZNER_API_TOKEN":   {"hetzner", "auth_api_token"},
	"GANDI_API_KEY":       {"gandi", "bearer_token"},
	"POWERDNS_API_KEY":    {"powerdns", "api_token"},
	"POWERDNS_SERVER_URL": {"powerdns", "server_url"},
	"DUCKDNS_API_TOKEN":   {"duckdns", "api_token"},
	"DYNV6_TOKEN":         {"dynv6", "token"},
	"IONOS_API_TOKEN":     {"ionos", "auth_api_token"},
	"VERCEL_TOKEN":        {"vercel", "auth_api_token"},
}

type dnsEnvIndex struct {
	envToPath     map[string]string
	secretPaths   []string
	fieldAliases  map[string][]string // "provider.key" -> sorted env aliases
	providerDescs map[string]fastcert.DNSProviderDescriptor
}

func buildDNSEnvIndex(descs []fastcert.DNSProviderDescriptor) *dnsEnvIndex {
	idx := &dnsEnvIndex{
		envToPath:     make(map[string]string),
		fieldAliases:  make(map[string][]string),
		providerDescs: make(map[string]fastcert.DNSProviderDescriptor, len(descs)),
	}
	aliasSet := make(map[string]map[string]struct{})
	addMapping := func(envName, provider, key string) {
		envName = strings.TrimSpace(strings.ToUpper(envName))
		if envName == "" {
			return
		}
		path := provider + "." + key
		if _, exists := idx.envToPath[envName]; !exists {
			idx.envToPath[envName] = path
		}
		if aliasSet[path] == nil {
			aliasSet[path] = make(map[string]struct{})
		}
		aliasSet[path][envName] = struct{}{}
	}

	for _, d := range descs {
		pname := strings.ToLower(strings.TrimSpace(d.Name))
		idx.providerDescs[pname] = d
		for _, alias := range d.Aliases {
			idx.providerDescs[strings.ToLower(alias)] = d
		}
		pUpper := strings.ToUpper(strings.ReplaceAll(pname, "-", "_"))
		for _, f := range d.Fields {
			if f.Secret {
				idx.secretPaths = append(idx.secretPaths, "dns_creds."+pname+"."+f.Key)
			}
			// Canonical FASTCERT_<PROVIDER>_<KEY>
			canonical := "FASTCERT_" + pUpper + "_" + strings.ToUpper(f.Key)
			addMapping(canonical, pname, f.Key)
			if f.EnvFallback != "" {
				addMapping(f.EnvFallback, pname, f.Key)
			}
		}
	}
	for envName, target := range extraDNSEnvAliases {
		if _, ok := idx.providerDescs[target[0]]; ok {
			addMapping(envName, target[0], target[1])
		}
	}
	for path, set := range aliasSet {
		list := make([]string, 0, len(set))
		for k := range set {
			list = append(list, k)
		}
		sort.Strings(list)
		idx.fieldAliases[path] = list
	}
	sort.Strings(idx.secretPaths)
	return idx
}

// KeyReplacer returns a fastconf/providers/env KeyReplacer that maps known
// DNS provider env vars to "<provider>.<field_key>" and ignores unrelated vars.
func (idx *dnsEnvIndex) KeyReplacer() env.KeyReplacer {
	return env.KeyReplacerFunc(func(raw string) string {
		name := strings.ToUpper(strings.TrimSpace(raw))
		path, ok := idx.envToPath[name]
		if !ok {
			return ""
		}
		// Keep the original name until this source is normalized: two names
		// mapping to the same credential must not silently depend on env order.
		provider, _, _ := strings.Cut(path, ".")
		return provider + "." + name
	})
}

// Normalize provider and field names in each source before FastConf merges
// it. Values (including unresolved interpolation) and source priorities survive.
type dnsCredentialSource struct {
	contracts.Provider
	idx *dnsEnvIndex
}

func (p dnsCredentialSource) Describe() contracts.ProviderInfo { return contracts.Describe(p.Provider) }
func (p dnsCredentialSource) Load(ctx context.Context) (contracts.Snapshot, error) {
	s, err := p.Provider.Load(ctx)
	if err != nil {
		return s, err
	}
	tree, ok := s.Map["dns_creds"].(map[string]any)
	if !ok {
		return s, nil
	}
	normalized := make(map[string]any, len(tree))
	for name, value := range tree {
		fields, ok := value.(map[string]any)
		if !ok {
			return contracts.Snapshot{}, errors.New("invalid DNS credential configuration")
		}
		desc, known := p.idx.providerDescs[strings.ToLower(name)]
		if known {
			name = desc.Name
		}
		merged, _ := normalized[name].(map[string]any)
		if merged == nil {
			merged = make(map[string]any)
			normalized[name] = merged
		}
		for key, v := range fields {
			if path, ok := p.idx.envToPath[key]; ok && strings.HasPrefix(path, name+".") {
				key = strings.TrimPrefix(path, name+".")
			} else {
				for _, f := range desc.Fields {
					if slices.Contains(f.Aliases, key) {
						key = f.Key
						break
					}
				}
			}
			if previous, ok := merged[key]; ok && !reflect.DeepEqual(previous, v) {
				return contracts.Snapshot{}, errors.New("conflicting DNS credential aliases in one configuration source")
			}
			merged[key] = v
		}
	}
	if !s.Owned {
		s.Map = confmap.DeepClone(s.Map)
		s.Owned = true
	}
	s.Map["dns_creds"] = normalized
	return s, nil
}

func (idx *dnsEnvIndex) AliasesFor(provider, fieldKey string) []string {
	return idx.fieldAliases[strings.ToLower(provider)+"."+fieldKey]
}

// resolveCanonicalProvider resolves a provider name or alias to its canonical descriptor name.
func resolveCanonicalProvider(descs []fastcert.DNSProviderDescriptor, name string) (string, fastcert.DNSProviderDescriptor, bool) {
	want := strings.ToLower(strings.TrimSpace(name))
	if want == "" {
		return "", fastcert.DNSProviderDescriptor{}, false
	}
	for _, d := range descs {
		if strings.ToLower(d.Name) == want {
			return d.Name, d, true
		}
		for _, alias := range d.Aliases {
			if strings.ToLower(alias) == want {
				return d.Name, d, true
			}
		}
	}
	return "", fastcert.DNSProviderDescriptor{}, false
}

// wrapDNSFactory overlays fastconf-loaded env/file credentials and explicit CLI
// --dns.cred pairs around the underlying libdns factory without writing secrets
// to local state store.
func wrapDNSFactory(
	desc fastcert.DNSProviderDescriptor,
	base fastcert.DNSProviderFactory,
	envCreds map[string]string,
	cliCreds map[string]string,
) fastcert.DNSProviderFactory {
	return func(storeCreds map[string]string) (fastcert.DNSProvider, error) {
		// Normalize aliases within each source before applying precedence.
		merged, err := fastcert.NormalizeDNSCredentialLayers(&desc, envCreds, storeCreds, cliCreds)
		if err != nil {
			return nil, err
		}
		// Only operator-supplied configuration may resolve a local file.
		// An effective field from the state store is already canonical JSON.
		localFile := hasDNSCredentialField(desc, cliCreds, "service_account_json") ||
			!hasDNSCredentialField(desc, storeCreds, "service_account_json")
		if err := normalizeProviderCreds(desc.Name, merged, localFile); err != nil {
			return nil, err
		}
		return base(merged)
	}
}

func hasDNSCredentialField(desc fastcert.DNSProviderDescriptor, creds map[string]string, canonical string) bool {
	if _, ok := creds[canonical]; ok {
		return true
	}
	for _, field := range desc.Fields {
		if field.Key == canonical {
			for _, alias := range field.Aliases {
				if _, ok := creds[alias]; ok {
					return true
				}
			}
			break
		}
	}
	return false
}

func normalizeProviderCreds(provider string, creds map[string]string, allowLocalFile bool) error {
	if provider != "googleclouddns" {
		return nil
	}
	// If GOOGLE_APPLICATION_CREDENTIALS or service_account_json points to a file
	// (loaded from .env without os.Setenv), transparently read the JSON file
	// with strict protected-file boundaries (owner-only, non-symlink, <= 1 MiB).
	v := strings.TrimSpace(creds["service_account_json"])
	if v == "" {
		return nil
	}
	if strings.HasPrefix(v, "{") {
		if !json.Valid([]byte(v)) {
			return errors.New("Google Cloud DNS service-account credentials must be valid JSON")
		}
		return nil
	}
	if !allowLocalFile {
		return errors.New("stored Google Cloud DNS service-account credentials must contain JSON; save the credential again from trusted configuration")
	}
	abs, err := filepath.Abs(v)
	if err != nil {
		return errors.New("cannot read Google Cloud DNS service-account file; check credentials and file permissions")
	}
	data, err := fsx.ReadProtectedFile(abs, fsx.ReadPolicy{
		MaxBytes:        1 << 20,
		Permissions:     fsx.OwnerOnly,
		Owner:           fsx.OwnerCurrentUser,
		RequireNonEmpty: true,
	})
	if err != nil {
		return errors.New("cannot read Google Cloud DNS service-account file; check credentials and file permissions")
	}
	defer clear(data)
	// Persist the JSON object, not a path that a later host would have to resolve.
	if raw := strings.TrimSpace(string(data)); !strings.HasPrefix(raw, "{") || !json.Valid(data) {
		return errors.New("Google Cloud DNS service-account file must contain a valid JSON object")
	}
	creds["service_account_json"] = string(data)
	return nil
}
