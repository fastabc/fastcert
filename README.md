# FastCert

English · [中文](README.zh.md)

[![Go Version](https://img.shields.io/badge/Go-1.25%2B-00ADD8?logo=go)](go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

FastCert is a modular ACME and TLS certificate lifecycle library for Go. Its root module has **zero third-party dependencies**—relying only on the Go standard library and `github.com/fastabc/fastkit`—while protocol issuers, DNS propagation checkers, DNS-01 providers, database drivers, and integration tests are isolated in opt-in submodules.

The management HTTP API returns **202** and a durable `operation_id` from `POST /certificates/{id}/issue`. Read the outcome at `GET /certificates/{id}/runs/{runId}` or subscribe to its `/events` stream; disconnecting is not success. `Manager.Issue` remains synchronous. Settings (`default_eab`) and certificates (`eab`) expose only `kid` and `configured`. Omit the field to retain it, send `{"action":"replace","kid":"…","hmac_key":"…"}` to rotate, or `{"action":"clear"}` to remove it. Replacing or clearing additionally requires `settings.eab.write` or `certificates.eab.write`; a configured audit hook must accept the change request.

## Features

- **Crash-safe transactional state machine**: persists `Order.Ordering` checkpoints before calling the CA, prevents blind re-ordering (`order_unconfirmed`), keeps candidate certificates for deploy retries, and requires exact `DeployReceipt` verification before adoption.
- **First-class multi-SAN & RFC 8738 IP certificates**: supports combined wildcard/apex DNS SANs, public IP SANs, and ACME issuance profiles (`auto`, `shortlived`, `tlsserver`) in a single order.
- **Pure-stdlib TLS-ALPN-01 & shared-store HTTP-01**: RFC 8737/8738 certificate generation (including IP reverse `.in-addr.arpa` / `.ip6.arpa` SNI) and strict HTTP-01 challenge serving with zero external ACME library dependency.
- **Lock-free runtime SNI serving (`tlsstore`)**: immutable `exact`/`wildcard`/`ip` snapshots backed by `atomic.Pointer`, `Slot` rollback verification, file-watching reloaders, and TLS session ticket key rotation.
- **Guarded On-Demand TLS (`ondemand`)**: fail-closed allowlist/ask-URL admission with SSRF-safe outbound requests, singleflight deduplication, negative caching, and token-bucket rate limiting.
- **Atomic publishers (`publisher`)**: immutable versioned symlink publishing (`versions/<gen>-<sha>/` + `current`) and flat staged publishing (`fullchain.pem`/`privkey.pem`/`revision`) with rollback and fail-closed audit hooks.
- **Zero-driver SQL ledger (`store/sql`)**: `database/sql` transactional encrypted storage with SHA-256 `ListMeta` watermark sync (zero decryption when unchanged), 256-bucket write fencing, and optional SQL leader leasing.
- **Embeddable HTTP API (`webapi`)**: pure `net/http` CRUD, lifecycle triggers, preflight checks, step-up/audited private-key export, and SSE run log streaming.
- **Sanitized diagnostics & SSRF protection**: redacts credentials, tokens, PEM blocks, and query strings from diagnostic details and routes outbound CA/ask requests through SSRF-safe transports.

Use `tlsstore.NewServingFileSource` to consume an existing certificate for one DNS name or IP; no issuer or private CA account is required. Point `CertPath` and `KeyPath` at absolute, regular files in the same directory. For atomic rotations, set `RootDir` to a stable directory and use relative `current -> versions/<id>` links inside it. Keep the publisher tree operator-owned; use Unix key mode 0600 (0640 for a trusted group), or restrictive native ACLs. The initial pair must pass chain, serverAuth and SAN verification with system roots or a supplied trust pool. Call `Start(ctx)` to reload, use `GetCertificate` and `Ready`, and call `Stop()` at shutdown. A rejected replacement leaves the last valid chain in memory; new full handshakes fail when any member of its verified path expires. Hosts requiring the same check on resumed handshakes must disable session tickets or enforce their own resumption policy.

## Module Layout

### Root Module (`github.com/fastabc/fastcert`, `go 1.25.0`, zero third-party deps)

| Package | Responsibility |
| --- | --- |
| `fastcert` | Core `Manager`, transactional state machine, `Issuer`/`Session`/`Store`/`Sealer`/`Leaser`/`DNSProvider` SPIs, `MemoryStore`, `FileStore`, `SecretBoxSealer`, HTTP-01 & TLS-ALPN-01 |
| `tlsstore` | Lock-free SNI `Store`, atomic `Slot`, `FileWatcher`, strict `ServingFileSource`, `TicketKeySource`, `InstallACMEHandshake` |
| `ondemand` | Fail-closed On-Demand TLS `Controller` and SSRF-safe `AskClient` |
| `publisher` | `VersionedPublisher` and `FlatPublisher` with atomic writes and no shell execution |
| `store/sql` | Driver-agnostic encrypted `database/sql` store, migrations, and SQL `Leaser` |
| `webapi` | Embeddable `net/http` management API and SSE stream handler |

### Optional Submodules

| Submodule | Purpose |
| --- | --- |
| [`https`](https/README.md) | Optional explicit-origin-allowlist HTTPS runtime: trusted proxy, files with verified atomic reload, or opt-in ACME issuance/renewal |
| `issuer/xacme` | Default ACME issuer backed by `golang.org/x/crypto/acme` (multi-SAN, IP SAN, Profiles, EAB) |
| `issuer/lego` | Compatibility ACME issuer backed by `github.com/go-acme/lego/v5/acme/api` |
| `dns/prop` | Engine-agnostic DNS-01 propagation checker (`miekg/dns`, authoritative/recursive/delay modes) |
| `dns/libdns` | Lightweight `libdns` DNS-01 adapter and 26 built-in providers (`cloudflare`, `alidns`, `tencentcloud`, `huaweicloud`, `volcengine`, `edgeone`, `westcn`, `porkbun`, `gandi`, `namecheap`, `namesilo`, `spaceship`, `vercel`, `netcup`, `ionos`, `cloudns`, `he`, `easydns`, `hetzner`, `duckdns`, `dynv6`, `acmedns`, `rfc2136`, `powerdns`, `unifi`, `godaddy`) |
| `dns/libdns/route53` | Isolated AWS Route 53 `libdns` provider submodule |
| `dns/libdns/googleclouddns` | Isolated Google Cloud DNS `libdns` provider submodule |
| `dns/libdns/azure` | Isolated Azure DNS `libdns` provider submodule (`go 1.26.0`) |
| `dns/libdns/oraclecloud` | Isolated Oracle Cloud Infrastructure DNS `libdns` provider submodule |
| `dns/libdns/linode` | Isolated Linode (Akamai Cloud) DNS `libdns` provider submodule |
| `dns/libdns/netlify` | Isolated Netlify DNS `libdns` provider submodule |
| `dns/lego` | Compatibility DNS-01 provider layer backed by `lego/v5` |
| `cmd/fastcert` | Standalone `lego`-style CLI powered by `fastconf v1.9.0` (`.env` / `export` / YAML / flags layering, secret redaction, 32 built-in `libdns` providers + `manual`, default `lego` layout + `flat`/`versioned`) |
| `store/sql/integration` | Real SQLite integration tests for `store/sql` |
| `test/pebble` | Embedded Pebble v2 + in-memory authoritative DNS end-to-end conformance suite |

For ordinary HTTPS services, use the [HTTPS runtime guide](https/README.md) instead of assembling transport, file polling, ACME and shutdown individually. The root module remains independent of this optional module.

## Build Tags

- `https`: proxy/files by default; `-tags fastcert_acme` adds native issuance and renewal. Add `dns_cloudflare` and/or `dns_tencentcloud` explicitly for the supported DNS-01 drivers.

- `dns/libdns`: enable any of the 26 lightweight providers selectively with `-tags dns_<name>` (e.g. `dns_cloudflare`, `dns_alidns`, `dns_huaweicloud`, `dns_volcengine`, `dns_porkbun`, `dns_rfc2136`), all 26 with `-tags all_dns`, or import `dns/libdns/all` to register all 26 unconditionally (`go 1.25.5`).
- `cmd/fastcert`: bundles all 32 `libdns` providers (26 lightweight + 6 cloud submodules) by default; pass `-tags fastcert_lite` to build the 26-provider lightweight binary without heavy cloud SDKs.
- `dns/lego`: adapter-only by default (zero vendor SDKs); enable the 8 curated providers with `-tags lego_dns_curated`, or any of the 252 providers on demand with `-tags "lego_dnslight lego_dns_<name>"`.

For the full provider matrix and measured binary size deltas across `fastcert`, `dns/libdns`, and `dns/lego`, see [dns/README.md](dns/README.md).

## Installation

```sh
go get github.com/fastabc/fastcert
```

Add optional submodules only where needed:

```sh
go get github.com/fastabc/fastcert/https
go get github.com/fastabc/fastcert/issuer/xacme
go get github.com/fastabc/fastcert/dns/prop
go get github.com/fastabc/fastcert/dns/libdns
```

## CLI (`cmd/fastcert`)

FastCert ships an optional `lego`-like CLI submodule ([`cmd/fastcert`](cmd/fastcert/README.md)) powered by [`fastconf`](https://github.com/fastabc/fastconf) (`v1.9.0`). It bundles all **32 stateless `libdns` providers** (26 lightweight + 6 cloud submodules) plus interactive `manual` DNS, uses the **`lego` output layout by default** (`<path>/certificates/<domain>.{crt,key,issuer.crt,json}`), and supports `--layout flat` and `--layout versioned`.

**Highlights:**
- **4-layer config via `fastconf`**: `fastcert.yaml/.toml/.json` → `.env` (native `export KEY=VALUE` syntax) → process env (never calls `os.Setenv`) → explicit CLI flags, with `${VAR}` interpolation and automatic secret redaction in `config dump` / `config explain`.
- **`lego`-friendly ergonomics**: supports flags both before and after the subcommand (`fastcert --dns cf -d example.com run` or `fastcert run --dns cf -d example.com`), `--http`, `--tls`, `--ip`, `--ca selfsigned`, and shell export helpers (`fastcert dns env <provider>`, `eval "$(fastcert env <id>)"`).
- **Crash-safe lifecycle**: `preflight` readiness checks, candidate-cert deployment receipts, `reset` recovery, and optional encrypted `FileStore` (`--sealer-key-env` / `--sealer-key-file`).

```sh
# Zero-compile install from GitHub Releases (all 32 libdns providers; add `-- --lite` for 26 lightweight providers)
curl -fsSL https://raw.githubusercontent.com/fastabc/fastcert/master/get.sh | sh

# Or build from source (all 32 libdns providers; pass -tags fastcert_lite for 26 lightweight providers)
make build-cli

# 1. Generate an export-ready .env template for any libdns provider
fastcert dns env cloudflare >> .env

# 2. Issue a wildcard certificate via DNS-01 (reads .env `export KEY=VALUE` & process env)
fastcert run -m ops@example.com -d example.com -d '*.example.com' --dns cloudflare

# 3. Standalone HTTP-01 / TLS-ALPN-01 (lego-style or subcommand-first flag order), IP certs, or self-signed
fastcert -m ops@example.com -d example.com --http run
fastcert run -m ops@example.com -d example.com --tls
fastcert run -m ops@example.com --ip 203.0.113.10 --http --profile shortlived
fastcert run --ca selfsigned -d localhost --ip 127.0.0.1

# 4. Pre-flight check, renew due certificates, inspect redacted config provenance, and export shell vars
fastcert preflight -d example.com -d '*.example.com' --dns cloudflare
fastcert renew --days 30
fastcert config explain dns_creds.cloudflare.api_token
eval "$(fastcert env example.com)"
```

See the full CLI reference in [cmd/fastcert/README.md](cmd/fastcert/README.md) ([中文文档](cmd/fastcert/README.zh.md)).

## Quick Start

```go
package main

import (
	"context"
	"crypto/tls"
	"log"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/issuer/xacme"
)

func main() {
	store, err := fastcert.NewFileStore("./cert-state", nil)
	if err != nil {
		log.Fatal(err)
	}

	mgr, err := fastcert.New(
		fastcert.WithStore(store),
		fastcert.WithIssuer(xacme.NewIssuer()),
	)
	if err != nil {
		log.Fatal(err)
	}

	ctx := context.Background()
	_, err = mgr.Configure(ctx, fastcert.CertificateRecord{
		ID:            "edge-main",
		Name:          "Primary TLS",
		Domains:       []string{"example.com"},
		CA:            fastcert.CALetsEncrypt,
		Email:         "ops@example.com",
		ChallengeType: fastcert.ChallengeHTTP01,
		KeyType:       fastcert.KeyTypeEC256,
		AutoRenew:     true,
		Enabled:       true,
	})
	if err != nil {
		log.Fatal(err)
	}

	if err := mgr.Start(ctx); err != nil {
		log.Fatal(err)
	}
	defer mgr.Shutdown(context.Background())

	_ = &tls.Config{
		GetCertificate: mgr.GetCertificate,
	}
}
```

### Renewal and recovery

- The scheduler, `Manager.RenewDue`, and `POST /certificates/renew-due` only process due records with both `enabled` and `auto_renew` set to true. Omitting `auto_renew` on HTTP create or replacement defaults to false. Check existing records when upgrading. Manual `Issue` remains available.
- `IssueAsync` returns a new run ID after acceptance is persisted and reports admission errors directly. Concurrent issuance for the same certificate and requests after `Shutdown` return `ErrConflict` (HTTP 409). Shutdown cancels active runs before waiting for them.
- `Recover` skips active local runs and remote operations before their deadline (15 minutes from acceptance). It marks unconfirmed orders `unknown` and other interrupted operations with the error code `interrupted`. Candidates remain available for deployment retries. An already-valid order without a matching local key returns `order_invalid`.
- `RunBroker` replays up to 64 events per run. Above 256 runs it evicts the oldest inactive runs first. Use `ListRuns` for persisted history.
- `Issue` results and run history omit private keys. `POST /certificates/{id}/export-key` requires approval by the host's `webapi.Config.StepUpHook` and returns HTTP 403 when the hook is absent. Configure audit hooks separately.

## Adding Custom / Unbundled DNS-01 Providers

Providers not built into `dns/libdns` (or `dns/lego`) can be registered at startup without modifying FastCert.

### Option 1: Wrap Any `libdns v1.x` Provider

Install the driver in your application module (for example `github.com/libdns/ovh`), wrap it with `clibdns.NewProvider`, and register its factory and optional UI descriptor on `Manager`:

```go
package main

import (
	"github.com/fastabc/fastcert"
	clibdns "github.com/fastabc/fastcert/dns/libdns"
	"github.com/libdns/ovh"
)

func registerOVH(mgr *fastcert.Manager) error {
	desc := fastcert.DNSProviderDescriptor{
		Name:        "ovh",
		DisplayName: "OVH",
		Fields: []fastcert.DNSCredentialField{
			{Key: "endpoint", Label: "Endpoint", Required: true},
			{Key: "application_key", Label: "Application Key", Required: true},
			{Key: "application_secret", Label: "Application Secret", Secret: true, Required: true},
			{Key: "consumer_key", Label: "Consumer Key", Secret: true, Required: true},
		},
	}
	factory := func(creds map[string]string) (fastcert.DNSProvider, error) {
		return clibdns.NewProvider(&ovh.Provider{
			Endpoint:          creds["endpoint"],
			ApplicationKey:    creds["application_key"],
			ApplicationSecret: creds["application_secret"],
			ConsumerKey:       creds["consumer_key"],
		})
	}
	if err := mgr.RegisterDNSProvider(desc.Name, factory); err != nil {
		return err
	}
	return mgr.RegisterDNSDescriptor(desc)
}
```

For FastCert's isolated cloud submodules (such as `dns/libdns/route53` or `dns/libdns/azure`), call their `Register()` helper and attach all registered providers to `Manager` with `clibdns.RegisterAll(mgr)`:

```go
route53.Register()
azure.Register()
clibdns.RegisterAll(mgr)
```

### Option 2: Wrap Any `lego/v5` Provider

Import any provider under `github.com/go-acme/lego/v5/providers/dns/<name>`, construct it with `NewDNSProviderConfig` (avoiding process-wide environment variables), and adapt it with `dnslego.WrapChallengeProvider`:

```go
package main

import (
	"github.com/fastabc/fastcert"
	dnslego "github.com/fastabc/fastcert/dns/lego"
	"github.com/go-acme/lego/v5/providers/dns/dnsmadeeasy"
)

func registerDNSMadeEasy(mgr *fastcert.Manager) error {
	desc := fastcert.DNSProviderDescriptor{
		Name:        "dnsmadeeasy",
		DisplayName: "DNS Made Easy",
		Fields: []fastcert.DNSCredentialField{
			{Key: "api_key", Label: "API Key", Required: true},
			{Key: "api_secret", Label: "API Secret", Secret: true, Required: true},
		},
	}
	factory := func(creds map[string]string) (fastcert.DNSProvider, error) {
		cfg := dnsmadeeasy.NewDefaultConfig()
		cfg.APIKey = creds["api_key"]
		cfg.APISecret = creds["api_secret"]
		p, err := dnsmadeeasy.NewDNSProviderConfig(cfg)
		if err != nil {
			return nil, err
		}
		return dnslego.WrapChallengeProvider("dnsmadeeasy", p), nil
	}
	if err := mgr.RegisterDNSProvider(desc.Name, factory); err != nil {
		return err
	}
	return mgr.RegisterDNSDescriptor(desc)
}
```

> **Note:** If a `lego` provider keeps created TXT record IDs only in process memory (for example `cloudflare`), implement `StatefulOnly() bool { return true }` on your wrapper so crash recovery conservatively marks interrupted cleanups as `cleanup_pending`.

### Option 3: Implement `fastcert.DNSProvider` Directly

For zero external DNS dependencies, implement `Present(ctx context.Context, target fastcert.DNSTarget) error` and `CleanUp(ctx context.Context, target fastcert.DNSTarget) error` directly and register the factory with `mgr.RegisterDNSProvider`.

## Development

```sh
make check-zero-deps   # Verify root module has zero third-party dependencies
make test-root         # Vet and race-test root module packages
make test-submodules   # Vet and race-test all submodules (incl. dns/libdns -tags all_dns)
make test-pebble       # Run embedded Pebble v2 end-to-end suite
make test-all          # Run root + all submodule checks
make bench             # Run benchmarks with allocation stats
```

## License

MIT — see [LICENSE](LICENSE).
