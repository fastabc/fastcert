package cli

import (
	"errors"
	"flag"
	"strings"
	"time"

	"github.com/fastabc/fastconf/providers/cliflag"
)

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
	stateKeyEnv      string
	stateKeyFile     string
	stateKeyRingDir  string
	stateKeyScope    string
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
	fs.StringVar(&s.dnsZone, "dns.zone", "", "Authoritative DNS zone; omit only when the provider supports discovery or has a fixed zone")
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

	fs.StringVar(&s.stateKeyEnv, "state-key-env", "", "Env var holding 32-byte hex/base64 state store encryption key")
	fs.StringVar(&s.stateKeyFile, "state-key-file", "", "0600 file holding 32-byte raw/hex/base64 state store encryption key")
	fs.StringVar(&s.stateKeyRingDir, "state-keyring-dir", "", "Private FileKeyRing directory for rotatable state store encryption")
	fs.StringVar(&s.stateKeyScope, "state-key-scope", "", "AEAD encryption scope for encrypted state store (default fastcert/cli)")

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
	"state-key-env":        "state_key_env",
	"state-key-file":       "state_key_file",
	"state-keyring-dir":    "state_keyring_dir",
	"state-key-scope":      "state_key_scope",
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
