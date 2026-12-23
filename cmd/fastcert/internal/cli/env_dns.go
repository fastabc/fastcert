package cli

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastconf/providers/env"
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
		return idx.envToPath[strings.ToUpper(strings.TrimSpace(raw))]
	})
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
// to FileStore.
func wrapDNSFactory(
	desc fastcert.DNSProviderDescriptor,
	base fastcert.DNSProviderFactory,
	envCreds map[string]string,
	cliCreds map[string]string,
) fastcert.DNSProviderFactory {
	return func(storeCreds map[string]string) (fastcert.DNSProvider, error) {
		merged := make(map[string]string, len(envCreds)+len(storeCreds)+len(cliCreds))
		for k, v := range envCreds {
			if strings.TrimSpace(v) != "" {
				merged[k] = v
			}
		}
		// Stored credential record (selected explicitly via --dns.cred-id) overrides env defaults.
		for k, v := range storeCreds {
			if strings.TrimSpace(v) != "" {
				merged[k] = v
			}
		}
		// Explicit CLI --dns.cred k=v has highest priority.
		for k, v := range cliCreds {
			if strings.TrimSpace(v) != "" {
				merged[k] = v
			}
		}
		if err := normalizeProviderCreds(desc.Name, merged); err != nil {
			return nil, err
		}
		if err := validateRequiredCreds(desc, merged); err != nil {
			return nil, err
		}
		return base(merged)
	}
}

func normalizeProviderCreds(provider string, creds map[string]string) error {
	if provider != "googleclouddns" {
		return nil
	}
	// If GOOGLE_APPLICATION_CREDENTIALS or service_account_json points to a file
	// (loaded from .env without os.Setenv), transparently read the JSON file.
	v := strings.TrimSpace(creds["service_account_json"])
	if v == "" || strings.HasPrefix(v, "{") {
		return nil
	}
	data, err := os.ReadFile(v)
	if err != nil {
		return fmt.Errorf("read googleclouddns service account file %q: %w", v, err)
	}
	creds["service_account_json"] = string(data)
	return nil
}

func validateRequiredCreds(desc fastcert.DNSProviderDescriptor, creds map[string]string) error {
	var missing []string
	for _, f := range desc.Fields {
		if !f.Required {
			continue
		}
		if strings.TrimSpace(creds[f.Key]) != "" {
			continue
		}
		hint := "--dns.cred " + f.Key + "=..."
		if f.EnvFallback != "" {
			hint = f.EnvFallback + " or " + hint
		}
		missing = append(missing, fmt.Sprintf("%s (%s)", f.Key, hint))
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing required DNS credentials for %q: %s", desc.Name, strings.Join(missing, ", "))
	}
	return nil
}
