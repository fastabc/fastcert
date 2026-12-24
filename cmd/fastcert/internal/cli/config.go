package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastconf"
	"github.com/fastabc/fastconf/contracts"
	"github.com/fastabc/fastconf/providers/cliflag"
	"github.com/fastabc/fastconf/providers/dotenv"
	"github.com/fastabc/fastconf/providers/env"
	"github.com/fastabc/fastconf/providers/source"
	"github.com/fastabc/fastconf/transform"
)

// CLIConfig is the unified strongly-typed configuration assembled by fastconf
// from optional config files, .env files (including `export KEY=VALUE`),
// process environment variables, and explicit CLI flags.
type CLIConfig struct {
	Path             string                       `json:"path" default:".fastcert" desc:"State and certificate root directory"`
	Out              string                       `json:"out" desc:"Certificate output directory (defaults to path)"`
	Layout           string                       `json:"layout" default:"lego" fc:"oneof=lego|flat|versioned" desc:"Certificate export layout (lego, flat, versioned)"`
	CA               string                       `json:"ca" default:"letsencrypt" desc:"ACME CA preset (letsencrypt, staging, zerossl, google, buypass, selfsigned, custom)"`
	Server           string                       `json:"server" desc:"Custom ACME directory URL (overrides ca)"`
	Email            string                       `json:"email" desc:"ACME account contact email"`
	ID               string                       `json:"id" desc:"Certificate record ID (auto-derived from primary domain/IP when empty)"`
	Domains          []string                     `json:"domains" desc:"Certificate DNS SANs (repeat -d or comma-separated)"`
	IPs              []string                     `json:"ips" desc:"Certificate public IP SANs"`
	KeyType          string                       `json:"key_type" default:"ec256" desc:"Leaf private key type (ec256, ec384, rsa2048)"`
	Profile          string                       `json:"profile" default:"auto" desc:"ACME issuance profile (auto, shortlived, tlsserver)"`
	Days             int                          `json:"days" default:"30" fc:"min=1,max=365" desc:"Renewal lead window in days"`
	Challenge        string                       `json:"challenge" desc:"Explicit challenge type (dns-01, http-01, tls-alpn-01)"`
	HTTP             bool                         `json:"http" desc:"Enable standalone HTTP-01 challenge server"`
	HTTPPort         string                       `json:"http_port" default:":80" desc:"Standalone HTTP-01 listen address"`
	TLS              bool                         `json:"tls" desc:"Enable standalone TLS-ALPN-01 challenge server"`
	TLSPort          string                       `json:"tls_port" default:":443" desc:"Standalone TLS-ALPN-01 listen address"`
	DNS              DNSCLIConfig                 `json:"dns"`
	EAB              EABCLIConfig                 `json:"eab"`
	NetworkStack     string                       `json:"network_stack" default:"auto" fc:"oneof=auto|ipv4_prefer|ipv4_only|ipv6_only" desc:"Outbound IP stack preference"`
	CARoot           string                       `json:"ca_root" desc:"Custom CA root certificate PEM file for ACME HTTPS connections"`
	AllowLoopbackCA  bool                         `json:"allow_loopback_ca" desc:"Permit loopback ACME directory endpoints (local testing)"`
	AllowPlainHTTPCA bool                         `json:"allow_plain_http_ca" desc:"Permit plain HTTP ACME endpoints (local testing)"`
	AllowLoopbackDNS bool                         `json:"allow_loopback_dns" desc:"Permit loopback DNS resolvers/NS checks (local testing)"`
	SealerKeyEnv     string                       `json:"sealer_key_env" desc:"Environment variable containing 32-byte hex/base64 FileStore encryption key"`
	SealerKeyFile    string                       `json:"sealer_key_file" desc:"Path to file containing 32-byte hex/base64 FileStore encryption key"`
	DNSCreds         map[string]map[string]string `json:"dns_creds" desc:"Per-provider DNS-01 credentials populated from env/.env/config"`
	Force            bool                         `json:"force" desc:"Force issuance or renewal even when not due"`
	ExportEnv        bool                         `json:"export_env" desc:"Print shell export FASTCERT_* variables after issuance/renewal"`
	JSON             bool                         `json:"json" desc:"Emit machine-readable JSON output"`
	Quiet            bool                         `json:"quiet" desc:"Suppress live progress logs on stderr"`
}

// DNSCLIConfig holds DNS-01 challenge options.
type DNSCLIConfig struct {
	Provider        string        `json:"provider" desc:"DNS-01 provider name or alias (e.g. cloudflare, alidns, route53, manual)"`
	CredentialID    string        `json:"credential_id" desc:"Stored DNS credential record ID in FileStore"`
	Zone            string        `json:"zone" desc:"Explicit DNS zone override"`
	CNAMETarget     string        `json:"cname_target" desc:"Delegated _acme-challenge CNAME target"`
	PropagationMode string        `json:"propagation_mode" default:"authoritative_only" fc:"oneof=authoritative_only|authoritative_and_recursive|delay_only" desc:"DNS-01 TXT propagation check mode"`
	Resolvers       []string      `json:"resolvers" desc:"Custom recursive DNS resolvers (host or host:port)"`
	Timeout         time.Duration `json:"timeout" default:"120s" desc:"DNS-01 propagation timeout"`
	Interval        time.Duration `json:"interval" default:"2s" desc:"DNS-01 propagation polling interval"`
	Delay           time.Duration `json:"delay" default:"15s" desc:"Static wait duration for delay_only mode"`
}

// EABCLIConfig holds ACME External Account Binding inputs.
type EABCLIConfig struct {
	KID     string `json:"kid" desc:"ACME External Account Binding key identifier"`
	HMACKey string `json:"hmac_key" fc:"secret" desc:"ACME External Account Binding base64url HMAC key"`
}

// emptyFS prevents fastconf.Load from scanning ./conf.d in the user's working directory.
type emptyFS struct{}

func (emptyFS) Open(name string) (fs.File, error) {
	return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
}

type stringListFlag struct {
	values []string
	set    bool
}

func (f *stringListFlag) String() string { return strings.Join(f.values, ",") }
func (f *stringListFlag) Set(v string) error {
	f.set = true
	for _, part := range strings.Split(v, ",") {
		if s := strings.TrimSpace(part); s != "" {
			f.values = append(f.values, s)
		}
	}
	return nil
}

type kvMapFlag struct {
	values map[string]string
	set    bool
}

func (f *kvMapFlag) String() string { return "" }
func (f *kvMapFlag) Set(v string) error {
	k, val, ok := strings.Cut(v, "=")
	k = strings.TrimSpace(k)
	if !ok || k == "" {
		return errors.New("expected key=value")
	}
	if f.values == nil {
		f.values = make(map[string]string)
	}
	f.set = true
	f.values[k] = val
	return nil
}

type flagSpec struct {
	fs         *flag.FlagSet
	configFile string
	envFiles   stringListFlag
	noDotEnv   bool
	domains    stringListFlag
	ips        stringListFlag
	resolvers  stringListFlag
	dnsCreds   kvMapFlag
	unredacted bool
	format     string
	// Registered flag targets (values are collected via cliflag only if visited).
	path             string
	out              string
	layout           string
	ca               string
	server           string
	email            string
	id               string
	keyType          string
	profile          string
	days             int
	challenge        string
	httpEnable       bool
	httpPort         string
	tlsEnable        bool
	tlsPort          string
	dnsProvider      string
	dnsCredID        string
	dnsZone          string
	dnsCNAMETarget   string
	dnsPropMode      string
	dnsTimeout       time.Duration
	dnsInterval      time.Duration
	dnsDelay         time.Duration
	eabKID           string
	eabHMAC          string
	networkStack     string
	caRoot           string
	allowLoopbackCA  bool
	allowPlainHTTPCA bool
	allowLoopbackDNS bool
	sealerKeyEnv     string
	sealerKeyFile    string
	force            bool
	exportEnv        bool
	jsonOut          bool
	quiet            bool
}

func newFlagSpec(name string) *flagSpec {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	s := &flagSpec{fs: fs}

	fs.StringVar(&s.configFile, "config", "", "Path to YAML/TOML/JSON/INI config file")
	fs.StringVar(&s.configFile, "c", "", "Shorthand for --config")
	fs.Var(&s.envFiles, "env-file", "Additional .env file(s) to load (supports 'export KEY=VALUE', repeatable)")
	fs.BoolVar(&s.noDotEnv, "no-dotenv", false, "Disable automatic .env discovery")

	fs.StringVar(&s.path, "path", "", "State & data directory (default .fastcert)")
	fs.StringVar(&s.out, "out", "", "Certificate output directory (default same as --path)")
	fs.StringVar(&s.layout, "layout", "", "Output layout: lego (default), flat, versioned")
	fs.StringVar(&s.ca, "ca", "", "CA preset: letsencrypt, staging, zerossl, google, buypass, selfsigned, custom")
	fs.StringVar(&s.server, "server", "", "Custom ACME directory URL")
	fs.StringVar(&s.email, "email", "", "ACME account email")
	fs.StringVar(&s.email, "m", "", "Shorthand for --email")
	fs.StringVar(&s.id, "id", "", "Explicit certificate ID")
	fs.Var(&s.domains, "domains", "Domain name(s) for certificate (repeatable or comma-separated)")
	fs.Var(&s.domains, "d", "Shorthand for --domains")
	fs.Var(&s.ips, "ip", "Public IP SAN(s) for certificate (repeatable or comma-separated)")
	fs.StringVar(&s.keyType, "key-type", "", "Key algorithm: ec256, ec384, rsa2048")
	fs.StringVar(&s.keyType, "k", "", "Shorthand for --key-type")
	fs.StringVar(&s.profile, "profile", "", "ACME profile: auto, shortlived, tlsserver")
	fs.IntVar(&s.days, "days", 30, "Renewal window in days")
	fs.StringVar(&s.challenge, "challenge", "", "Explicit challenge: dns-01, http-01, tls-alpn-01")

	fs.BoolVar(&s.httpEnable, "http", false, "Use standalone HTTP-01 challenge server")
	fs.StringVar(&s.httpPort, "http.port", ":80", "Standalone HTTP-01 listen address")
	fs.BoolVar(&s.tlsEnable, "tls", false, "Use standalone TLS-ALPN-01 challenge server")
	fs.StringVar(&s.tlsPort, "tls.port", ":443", "Standalone TLS-ALPN-01 listen address")

	fs.StringVar(&s.dnsProvider, "dns", "", "DNS-01 provider name or alias (e.g. cloudflare, alidns, route53, manual)")
	fs.StringVar(&s.dnsCredID, "dns.cred-id", "", "Stored DNS credential profile ID")
	fs.Var(&s.dnsCreds, "dns.cred", "Inline DNS credential key=value (repeatable, overrides env/.env)")
	fs.StringVar(&s.dnsZone, "dns.zone", "", "Explicit DNS zone override")
	fs.StringVar(&s.dnsCNAMETarget, "dns.cname-target", "", "Delegated _acme-challenge CNAME target")
	fs.StringVar(&s.dnsPropMode, "dns.propagation-mode", "", "DNS propagation mode: authoritative_only, authoritative_and_recursive, delay_only")
	fs.Var(&s.resolvers, "dns.resolvers", "Custom recursive DNS resolvers (repeatable or comma-separated)")
	fs.DurationVar(&s.dnsTimeout, "dns.timeout", 0, "DNS propagation timeout (e.g. 120s)")
	fs.DurationVar(&s.dnsInterval, "dns.interval", 0, "DNS propagation poll interval (e.g. 2s)")
	fs.DurationVar(&s.dnsDelay, "dns.delay", 0, "Static delay for delay_only mode (e.g. 15s)")

	fs.StringVar(&s.eabKID, "eab.kid", "", "ACME External Account Binding KID")
	fs.StringVar(&s.eabHMAC, "eab.hmac", "", "ACME External Account Binding HMAC key")
	fs.StringVar(&s.networkStack, "network-stack", "", "Outbound IP stack: auto, ipv4_prefer, ipv4_only, ipv6_only")
	fs.StringVar(&s.caRoot, "ca-root", "", "Custom CA root PEM file for ACME HTTPS")
	fs.BoolVar(&s.allowLoopbackCA, "allow-loopback-ca", false, "Allow loopback ACME endpoints")
	fs.BoolVar(&s.allowPlainHTTPCA, "allow-plain-http-ca", false, "Allow plain HTTP ACME endpoints")
	fs.BoolVar(&s.allowLoopbackDNS, "allow-loopback-dns", false, "Allow loopback DNS resolvers")

	fs.StringVar(&s.sealerKeyEnv, "sealer-key-env", "", "Env var holding 32-byte hex/base64 FileStore encryption key")
	fs.StringVar(&s.sealerKeyFile, "sealer-key-file", "", "File holding 32-byte hex/base64 FileStore encryption key")

	fs.BoolVar(&s.force, "force", false, "Force issuance or renewal")
	fs.BoolVar(&s.exportEnv, "export-env", false, "Print shell export FASTCERT_* variables on stdout")
	fs.BoolVar(&s.jsonOut, "json", false, "Output JSON")
	fs.BoolVar(&s.quiet, "quiet", false, "Suppress progress logs on stderr")
	fs.BoolVar(&s.quiet, "q", false, "Shorthand for --quiet")

	// Command-specific convenience flags.
	fs.BoolVar(&s.unredacted, "unredacted", false, "Show unredacted secret values in config dump")
	fs.StringVar(&s.format, "format", "", "Output format (yaml, json, toml, env, jsonschema)")
	return s
}

// canonicalFlagPath maps CLI flag names (including shorthands) onto CLIConfig dotted paths.
var canonicalFlagPath = map[string]string{
	"path":                 "path",
	"out":                  "out",
	"layout":               "layout",
	"ca":                   "ca",
	"server":               "server",
	"email":                "email",
	"m":                    "email",
	"id":                   "id",
	"domains":              "domains",
	"d":                    "domains",
	"ip":                   "ips",
	"key-type":             "key_type",
	"k":                    "key_type",
	"profile":              "profile",
	"days":                 "days",
	"challenge":            "challenge",
	"http":                 "http",
	"http.port":            "http_port",
	"tls":                  "tls",
	"tls.port":             "tls_port",
	"dns":                  "dns.provider",
	"dns.cred-id":          "dns.credential_id",
	"dns.zone":             "dns.zone",
	"dns.cname-target":     "dns.cname_target",
	"dns.propagation-mode": "dns.propagation_mode",
	"dns.resolvers":        "dns.resolvers",
	"dns.timeout":          "dns.timeout",
	"dns.interval":         "dns.interval",
	"dns.delay":            "dns.delay",
	"eab.kid":              "eab.kid",
	"eab.hmac":             "eab.hmac_key",
	"network-stack":        "network_stack",
	"ca-root":              "ca_root",
	"allow-loopback-ca":    "allow_loopback_ca",
	"allow-plain-http-ca":  "allow_plain_http_ca",
	"allow-loopback-dns":   "allow_loopback_dns",
	"sealer-key-env":       "sealer_key_env",
	"sealer-key-file":      "sealer_key_file",
	"force":                "force",
	"export-env":           "export_env",
	"json":                 "json",
	"quiet":                "quiet",
	"q":                    "quiet",
}

func (s *flagSpec) cliLayerMap() map[string]any {
	return cliflag.From(func(yield func(name, value string)) {
		s.fs.Visit(func(f *flag.Flag) {
			if path, ok := canonicalFlagPath[f.Name]; ok {
				yield(path, f.Value.String())
			}
		})
	})
}

type loadedConfig struct {
	Cfg      CLIConfig
	State    *fastconf.State[CLIConfig]
	EnvIndex *dnsEnvIndex
	EnvFiles []string
	CfgFile  string
	CLICreds map[string]string
}

// supplied distinguishes a value originating in any operator-supplied layer
// from a tagged default. Schema defaults are for fresh CLI config, not a
// request to overwrite persisted Manager settings or renewal policy.
func (lc *loadedConfig) supplied(path string) bool {
	origins := lc.State.Explain(path)
	return len(origins) > 0 && origins[len(origins)-1].Source.Kind != fastconf.LayerDefault
}

func loadCLIConfig(ctx context.Context, spec *flagSpec, descs []fastcert.DNSProviderDescriptor, getenv func(string) (string, bool)) (*loadedConfig, error) {
	if getenv == nil {
		getenv = os.LookupEnv
	}
	idx := buildDNSEnvIndex(descs)

	// Determine state path hint for auto-discovering <path>/.env and <path>/fastcert.yaml.
	stateHint := strings.TrimSpace(spec.path)
	if stateHint == "" {
		if v, ok := getenv("FASTCERT_PATH"); ok && strings.TrimSpace(v) != "" {
			stateHint = strings.TrimSpace(v)
		} else {
			stateHint = ".fastcert"
		}
	}

	cfgFile := strings.TrimSpace(spec.configFile)
	if cfgFile == "" {
		if v, ok := getenv("FASTCERT_CONFIG"); ok && strings.TrimSpace(v) != "" {
			cfgFile = strings.TrimSpace(v)
		} else {
			cfgFile = discoverConfigFile(stateHint)
		}
	}

	var envFiles []string
	if !spec.noDotEnv {
		envFiles = append(envFiles, dotenv.AutoPaths(stateHint)...)
	}
	if v, ok := getenv("FASTCERT_ENV_FILE"); ok && strings.TrimSpace(v) != "" {
		for _, part := range strings.Split(v, ",") {
			if p := strings.TrimSpace(part); p != "" {
				envFiles = appendUniquePath(envFiles, p)
			}
		}
	}
	for _, p := range spec.envFiles.values {
		envFiles = appendUniquePath(envFiles, p)
	}

	// Verify explicit --config or --env-file exists so typos fail fast.
	if strings.TrimSpace(spec.configFile) != "" {
		if _, err := os.Stat(spec.configFile); err != nil {
			return nil, fmt.Errorf("config file %q: %w", spec.configFile, err)
		}
	}
	for _, p := range spec.envFiles.values {
		if _, err := os.Stat(p); err != nil {
			return nil, fmt.Errorf("env file %q: %w", p, err)
		}
	}

	// Build a lookup that checks process env first and falls back to .env files
	// so ${VAR} interpolation inside fastcert.yaml can reference variables from .env.
	interpLookup := buildInterpolateLookup(ctx, envFiles, getenv)

	fastcertReplacer := env.KeyReplacerFunc(func(raw string) string {
		upper := strings.ToUpper(strings.TrimSpace(raw))
		if upper == "CONFIG" || upper == "ENV_FILE" {
			return ""
		}
		if _, isDNSCred := idx.envToPath["FASTCERT_"+upper]; isDNSCred {
			return ""
		}
		return env.DoubleUnderscoreReplacer.Replace(raw)
	})

	var providers []contracts.Provider
	if cfgFile != "" {
		providers = append(providers, source.NewFile(cfgFile))
	}
	if len(envFiles) > 0 {
		providers = append(providers,
			dotenv.New("FASTCERT_", envFiles...).WithReplacer(fastcertReplacer).WithLookup(getenv),
			dotenv.New("", envFiles...).WithReplacer(idx.KeyReplacer()).At("dns_creds").WithLookup(getenv),
		)
	}
	providers = append(providers,
		env.New("FASTCERT_").WithReplacer(fastcertReplacer),
		env.New("").WithReplacer(idx.KeyReplacer()).At("dns_creds"),
	)
	if cliMap := spec.cliLayerMap(); len(cliMap) > 0 {
		providers = append(providers, cliflag.New(cliMap))
	}

	for i, provider := range providers {
		providers[i] = dnsCredentialSource{Provider: provider, idx: idx}
	}

	secretPaths := append([]string{"eab.hmac_key", "server", "dns_creds.*.*"}, idx.secretPaths...)
	opts := []fastconf.Option{
		fastconf.WithFS(emptyFS{}),
		fastconf.WithProvenance(fastconf.ProvenanceFull),
		fastconf.WithUnknownFields(fastconf.UnknownIgnore),
		fastconf.WithSecretPaths(secretPaths...),
		fastconf.WithTransform(transform.Interpolate(transform.InterpolateOptions{
			Refs:   true,
			Lookup: interpLookup,
		})),
		fastconf.WithProvider(providers...),
	}

	state, err := fastconf.Load[CLIConfig](ctx, opts...)
	if err != nil {
		// Decoder errors can quote a raw configuration value, including credentials.
		return nil, errors.New("invalid configuration: check file syntax, value types and interpolation references")
	}
	cfg := *state.Value()
	// Persisted DNS settings are whole seconds stored in an int. Do not
	// silently truncate fractional flags or overflow int on 32-bit hosts.
	for _, field := range []struct {
		name string
		d    time.Duration
	}{
		{"dns.timeout", cfg.DNS.Timeout},
		{"dns.interval", cfg.DNS.Interval},
		{"dns.delay", cfg.DNS.Delay},
	} {
		if field.d < 0 || field.d%time.Second != 0 || int64(field.d/time.Second) > int64(math.MaxInt) {
			return nil, fmt.Errorf("%s must be a non-negative, representable whole number of seconds", field.name)
		}
	}
	if strings.TrimSpace(cfg.Out) == "" {
		cfg.Out = cfg.Path
	}
	if cfg.Days <= 0 {
		cfg.Days = 30
	}
	return &loadedConfig{
		Cfg:      cfg,
		State:    state,
		EnvIndex: idx,
		EnvFiles: envFiles,
		CfgFile:  cfgFile,
		CLICreds: spec.dnsCreds.values,
	}, nil
}

func discoverConfigFile(stateDir string) string {
	candidates := []string{
		filepath.Join(stateDir, "fastcert.yaml"),
		filepath.Join(stateDir, "fastcert.yml"),
		filepath.Join(stateDir, "fastcert.toml"),
		filepath.Join(stateDir, "fastcert.json"),
		"fastcert.yaml",
		"fastcert.yml",
		"fastcert.toml",
		"fastcert.json",
	}
	for _, p := range candidates {
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			return p
		}
	}
	return ""
}

func appendUniquePath(list []string, raw string) []string {
	abs, err := filepath.Abs(raw)
	if err != nil {
		abs = filepath.Clean(raw)
	}
	for _, existing := range list {
		if existing == abs {
			return list
		}
	}
	return append(list, abs)
}

func buildInterpolateLookup(ctx context.Context, envFiles []string, getenv func(string) (string, bool)) func(string) (string, bool) {
	if len(envFiles) == 0 {
		return getenv
	}
	dotMap := map[string]string{}
	identity := env.KeyReplacerFunc(func(s string) string {
		if strings.Contains(s, ".") {
			return ""
		}
		return s
	})
	snap, err := dotenv.New("", envFiles...).WithReplacer(identity).WithLookup(getenv).Load(ctx)
	if err == nil {
		for k, v := range snap.Map {
			if s, ok := v.(string); ok {
				dotMap[k] = s
			}
		}
	}
	return func(key string) (string, bool) {
		if v, ok := getenv(key); ok {
			return v, true
		}
		v, ok := dotMap[key]
		return v, ok
	}
}

// resolveCA maps user-friendly CA presets and --server to fastcert's CA & CustomDirectoryURL.
func resolveCA(caPreset, serverURL string) (string, string, error) {
	if s := strings.TrimSpace(serverURL); s != "" {
		return fastcert.CACustom, s, nil
	}
	switch strings.ToLower(strings.TrimSpace(caPreset)) {
	case "", "letsencrypt", "le", "prod", "production":
		return fastcert.CALetsEncrypt, "", nil
	case "letsencrypt_staging", "letsencrypt-staging", "staging", "le-staging":
		return fastcert.CALetsEncryptStaging, "", nil
	case "zerossl":
		return fastcert.CACustom, "https://acme.zerossl.com/v2/DV90", nil
	case "google", "gts":
		return fastcert.CACustom, "https://dv.acme-v02.api.pki.goog/directory", nil
	case "google-staging", "gts-staging":
		return fastcert.CACustom, "https://dv.acme-v02.test-api.pki.goog/directory", nil
	case "buypass":
		return fastcert.CACustom, "https://api.buypass.com/acme/directory", nil
	case "buypass-staging":
		return fastcert.CACustom, "https://api.test4.buypass.no/acme/directory", nil
	case "selfsigned", "self-signed":
		return fastcert.CASelfSigned, "", nil
	case "custom":
		return "", "", errors.New("--server is required when --ca=custom")
	default:
		if strings.HasPrefix(caPreset, "http://") || strings.HasPrefix(caPreset, "https://") {
			return fastcert.CACustom, caPreset, nil
		}
		return "", "", fmt.Errorf("unsupported --ca %q (use letsencrypt, staging, zerossl, google, buypass, selfsigned, or --server URL)", caPreset)
	}
}

func normalizeKeyType(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "ec256", "p256", "ecdsa256":
		return fastcert.KeyTypeEC256, nil
	case "ec384", "p384", "ecdsa384":
		return fastcert.KeyTypeEC384, nil
	case "rsa2048", "rsa":
		return fastcert.KeyTypeRSA2048, nil
	default:
		return "", fmt.Errorf("unsupported --key-type %q (supported: ec256, ec384, rsa2048)", raw)
	}
}
