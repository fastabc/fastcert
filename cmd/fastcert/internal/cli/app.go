package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/fastabc/fastcert"
	clibdns "github.com/fastabc/fastcert/dns/libdns"
	"github.com/fastabc/fastcert/internal/presentation"
)

// Runtime injects I/O, environment, and test extension hooks into the CLI.
type Runtime struct {
	Version        string
	Stdin          io.Reader
	Stdout         io.Writer
	Stderr         io.Writer
	Getenv         func(string) (string, bool)
	ExtraOptions   []fastcert.Option
	ExtraRegistrar func(mgr *fastcert.Manager, cfg CLIConfig, cliCreds map[string]string) error
}

// Execute parses args and runs the selected fastcert CLI subcommand, returning a process exit code.
func Execute(ctx context.Context, args []string, rt Runtime) int {
	if rt.Stdout == nil {
		rt.Stdout = os.Stdout
	}
	if rt.Stderr == nil {
		rt.Stderr = os.Stderr
	}
	if rt.Stdin == nil {
		rt.Stdin = os.Stdin
	}
	if rt.Getenv == nil {
		rt.Getenv = os.LookupEnv
	}
	if rt.Version == "" {
		rt.Version = "dev"
	}

	if err := runCommand(ctx, args, rt); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(rt.Stderr, "error: %s\n", presentation.Diagnostic(err.Error()))
		return 1
	}
	return 0
}

var knownCommands = map[string]string{
	"run":       "run",
	"obtain":    "run",
	"issue":     "run",
	"renew":     "renew",
	"list":      "list",
	"ls":        "list",
	"inspect":   "inspect",
	"show":      "inspect",
	"preflight": "preflight",
	"check":     "preflight",
	"doctor":    "preflight",
	"dns":       "dns",
	"config":    "config",
	"env":       "env",
	"export":    "export",
	"versions":  "versions",
	"rollback":  "rollback",
	"reset":     "reset",
	"version":   "version",
	"help":      "help",
}

func runCommand(ctx context.Context, rawArgs []string, rt Runtime) error {
	args := preprocessArgs(rawArgs)
	if len(args) == 0 {
		printRootHelp(rt.Stdout)
		return nil
	}
	if args[0] == "-h" || args[0] == "--help" || args[0] == "-help" {
		printRootHelp(rt.Stdout)
		return nil
	}
	if args[0] == "--version" || args[0] == "-v" {
		fmt.Fprintf(rt.Stdout, "fastcert %s (%d built-in libdns providers)\n", rt.Version, len(clibdns.Descriptors()))
		return nil
	}

	spec := newFlagSpec("fastcert")
	// flag.FlagSet writes parse diagnostics before returning, including raw values.
	// Print our help explicitly and never relay those diagnostics to the terminal.
	spec.fs.SetOutput(io.Discard)

	cmd, flagArgs, posArgs := extractCommandAndArgs(args, spec.fs)
	if cmd == "help" {
		printRootHelp(rt.Stdout)
		return nil
	}
	if cmd == "version" {
		fmt.Fprintf(rt.Stdout, "fastcert %s (%d built-in libdns providers)\n", rt.Version, len(clibdns.Descriptors()))
		return nil
	}

	if err := spec.fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printRootHelp(rt.Stdout)
			return flag.ErrHelp
		}
		return errors.New("invalid command-line flags or values (run 'fastcert help' for usage)")
	}
	if cmd == "" {
		return fmt.Errorf("missing command (run 'fastcert help' for usage)")
	}
	if _, ok := knownCommands[cmd]; !ok {
		return errors.New("unknown command (run 'fastcert help' for usage)")
	}
	rest := append(posArgs, spec.fs.Args()...)
	if err := validateCommandOperands(cmd, rest, spec); err != nil {
		return err
	}

	// Collect all descriptors (compiled libdns + built-in manual) for env mapping.
	descs := allDescriptors()
	lc, err := loadCLIConfig(ctx, spec, descs, rt.Getenv)
	if err != nil {
		return err
	}

	switch cmd {
	case "run":
		return cmdRun(ctx, lc, rt)
	case "renew":
		return cmdRenew(ctx, lc, rest, rt)
	case "list":
		return cmdList(ctx, lc, rt)
	case "inspect":
		return cmdInspect(ctx, lc, rest, rt)
	case "preflight":
		return cmdPreflight(ctx, lc, rest, rt)
	case "dns":
		return cmdDNS(ctx, lc, rest, rt)
	case "config":
		return cmdConfig(ctx, lc, spec, rest, rt)
	case "env":
		return cmdEnv(ctx, lc, rest, rt)
	case "export":
		return cmdExport(ctx, lc, rest, rt)
	case "versions":
		return cmdVersions(ctx, lc, rest, rt)
	case "rollback":
		return cmdRollback(ctx, lc, rest, rt)
	case "reset":
		return cmdReset(ctx, lc, rest, rt)
	default:
		return fmt.Errorf("unknown command %q (run 'fastcert help' for usage)", cmd)
	}
}

// Validate positional syntax before opening local state or performing issuance.
func validateCommandOperands(cmd string, args []string, spec *flagSpec) error {
	minArgs, maxArgs := 0, -1
	switch cmd {
	case "run", "list":
		maxArgs = 0
	case "inspect", "preflight", "env", "export", "versions", "reset":
		maxArgs = 1
	case "rollback":
		minArgs, maxArgs = 1, 2
	case "renew":
		if len(args) != 0 && strings.TrimSpace(spec.id) != "" {
			return errors.New("renew accepts either --id or positional certificate IDs, not both")
		}
		seen := make(map[string]struct{}, len(args))
		for _, id := range args {
			if strings.TrimSpace(id) == "" {
				return errors.New("renew certificate IDs must not be empty")
			}
			if _, duplicate := seen[id]; duplicate {
				return errors.New("renew certificate IDs must be distinct")
			}
			seen[id] = struct{}{}
		}
	case "config":
		if len(args) > 0 && strings.EqualFold(args[0], "explain") {
			minArgs, maxArgs = 2, 2
		} else {
			maxArgs = 1
		}
	case "dns":
		if len(args) > 0 {
			switch strings.ToLower(args[0]) {
			case "list", "ls":
				maxArgs = 1
			case "info", "show", "env", "export":
				minArgs, maxArgs = 2, 2
			case "cred", "creds":
				minArgs, maxArgs = 2, 2
				if len(args) > 1 {
					switch strings.ToLower(args[1]) {
					case "set", "save", "rm", "delete", "del":
						minArgs, maxArgs = 3, 3
					case "list", "ls":
					default:
						return errors.New("unknown DNS credential action (run 'fastcert help' for usage)")
					}
				}
			}
		}
	}
	if len(args) < minArgs || maxArgs >= 0 && len(args) > maxArgs {
		return errors.New("invalid number of command arguments (run 'fastcert help' for usage)")
	}
	return nil
}

// preprocessArgs normalizes convenience shorthands such as `--http=:8080`
// into `--http --http.port=:8080` and `--tls=:4433` into `--tls --tls.port=:4433`.
func preprocessArgs(raw []string) []string {
	out := make([]string, 0, len(raw))
	for i, a := range raw {
		if a == "--" {
			out = append(out, raw[i:]...)
			break
		}
		if v, ok := cutFlagValue(a, "http"); ok && !isBoolLiteral(v) {
			out = append(out, "--http", "--http.port="+v)
			continue
		}
		if v, ok := cutFlagValue(a, "tls"); ok && !isBoolLiteral(v) {
			out = append(out, "--tls", "--tls.port="+v)
			continue
		}
		out = append(out, a)
	}
	return out
}

func cutFlagValue(arg, name string) (string, bool) {
	if v, ok := strings.CutPrefix(arg, "--"+name+"="); ok {
		return v, true
	}
	if v, ok := strings.CutPrefix(arg, "-"+name+"="); ok {
		return v, true
	}
	return "", false
}

func isBoolLiteral(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "false", "1", "0", "t", "f":
		return true
	default:
		return false
	}
}

// extractCommandAndArgs accepts both modern (`fastcert run --dns cf -d a.com`)
// and lego-style (`fastcert --dns cf -d a.com run`) flag placement, as well as
// flags placed after subcommand positional arguments (`fastcert dns cred set id --dns cf`).
func extractCommandAndArgs(args []string, fs *flag.FlagSet) (cmd string, flagArgs []string, posArgs []string) {
	isBoolFlag := func(name string) bool {
		if name == "h" || name == "help" {
			return true
		}
		f := fs.Lookup(name)
		if f == nil {
			return false
		}
		type boolFlagger interface{ IsBoolFlag() bool }
		bf, ok := f.Value.(boolFlagger)
		return ok && bf.IsBoolFlag()
	}

	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			posArgs = append(posArgs, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flagArgs = append(flagArgs, a)
			name := strings.TrimLeft(a, "-")
			if strings.Contains(name, "=") {
				continue
			}
			if !isBoolFlag(name) && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		if cmd == "" {
			cmd = strings.ToLower(a)
			if canonical, ok := knownCommands[cmd]; ok {
				cmd = canonical
			}
			continue
		}
		posArgs = append(posArgs, a)
	}
	return cmd, flagArgs, posArgs
}

func allDescriptors() []fastcert.DNSProviderDescriptor {
	descs := clibdns.Descriptors()
	descs = append(descs, manualDNSDescriptor())
	return descs
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func printRootHelp(w io.Writer) {
	fmt.Fprintf(w, `fastcert - modular ACME & TLS certificate CLI powered by FastCert & FastConf

Usage:
  fastcert <command> [flags] [args]
  fastcert [flags] <command> [args]    (lego-compatible flag order)

Commands:
  run (obtain, issue)   Obtain a certificate and export it to disk
  renew                 Renew one or all certificates due for renewal
  list (ls)             List managed certificates and expiration status
  inspect (show)        Inspect a certificate and recent operation history
  preflight (doctor)    Run non-mutating readiness checks before issuance
  dns                   Inspect libdns providers, export .env templates, manage creds
    dns list              List all built-in libdns providers and required env vars
    dns info <provider>   Show fields, aliases, and env vars for a provider
    dns env <provider>    Print shell 'export' .env template for a provider
    dns cred <set|list|rm> Manage stored DNS credentials in local state store
  config                Inspect merged FastConf configuration (files + .env + env + flags)
    config dump           Print effective config (secrets redacted by default)
    config explain <path> Trace which layer provided a field value
    config template       Generate sample config (--format env|yaml|jsonschema)
  env [id]              Print shell 'export FASTCERT_*' variables for eval
  export [id]           Export an adopted certificate from state to disk (read-only)
  versions [id]         List archived bundle generations for a certificate
  rollback <id> <gen>   Roll back a certificate to an archived generation
  reset <id>            Clear an unconfirmed/failed operation state
  version               Show CLI version and built-in provider count

Quick Examples:
  # 1. DNS-01 wildcard with automatic zone discovery (env var or .env with 'export ...')
  fastcert run -m ops@example.com -d example.com -d '*.example.com' --dns cloudflare

  # 2. Generate a template and fill in the required credentials before running
  fastcert dns env alidns >> .env
  fastcert run -m ops@example.com -d example.com -d '*.example.com' --dns alidns
  # Use --dns.zone example.com to override automatic discovery.

  # 3. Standalone HTTP-01 or TLS-ALPN-01
  fastcert run -m ops@example.com -d example.com --http
  fastcert run -m ops@example.com -d example.com --tls

  # 4. Public IP certificate (RFC 8738 shortlived profile)
  fastcert run -m ops@example.com --ip 203.0.113.10 --http --profile shortlived

  # 5. Offline self-signed dev certificate
  fastcert run --ca selfsigned -d localhost --ip 127.0.0.1

  # 6. Renew all due certs & export paths to shell
  fastcert renew --days 30
  eval "$(fastcert env example.com)"

Key Flags:
  --path <dir>              State & data directory (default: .fastcert)
  --out <dir>               Output directory (default: same as --path)
  --layout <name>           Output layout: lego (default), flat, versioned
  --config, -c <file>       YAML/TOML/JSON/INI config file (supports ${VAR} interpolation)
  --env-file <file>         Extra .env file(s) supporting 'export KEY=VALUE' (repeatable)
  --no-dotenv               Disable automatic .env discovery
  --ca <preset>             letsencrypt (default), staging, zerossl, google, buypass, selfsigned
  --server <url>            Custom ACME directory URL
  --email, -m <addr>        ACME account email
  --domains, -d <name>      Domain SAN (repeatable or comma-separated)
  --ip <addr>               Public IP SAN (repeatable or comma-separated)
  --dns <provider>          DNS-01 provider (%d libdns providers + manual)
  --dns.zone <zone>         Authoritative DNS zone; see fastcert dns info <provider> for discovery support
  --dns.cred <k=v>          Inline DNS credential override (repeatable)
  --http [--http.port :80]  Standalone HTTP-01 challenge listener
  --tls  [--tls.port :443]  Standalone TLS-ALPN-01 challenge listener
  --key-type, -k <type>     ec256 (default), ec384, rsa2048
  --profile <name>          auto (default), shortlived, tlsserver
  --days <n>                Renewal window in days (default: 30)
  --state-key-env <var>     Env var with 32-byte hex/base64 state encryption key
  --state-key-file <path>   0600 file with 32-byte raw/hex/base64 state encryption key
  --state-keyring-dir <dir> Private FileKeyRing directory for rotatable state encryption
  --state-key-scope <scope> AEAD encryption scope (default: fastcert/cli)
  --force                   Force issuance / renewal
  --export-env              Print 'export FASTCERT_*' variables after run/renew/export
  --json                    JSON output
  --quiet, -q               Suppress live progress output
`, len(clibdns.Descriptors()))
}
