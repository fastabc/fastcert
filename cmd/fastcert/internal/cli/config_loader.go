package cli

import (
	"context"
	"errors"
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

// emptyFS prevents fastconf.Load from scanning ./conf.d in the user's working directory.
type emptyFS struct{}

func (emptyFS) Open(name string) (fs.File, error) {
	return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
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
