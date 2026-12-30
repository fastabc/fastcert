# FastCert

English · [中文](README.zh.md)

[![Go Version](https://img.shields.io/badge/Go-1.26.0%2B-00ADD8?logo=go)](go.mod)
[![Go Reference](https://pkg.go.dev/badge/github.com/fastabc/fastcert.svg)](https://pkg.go.dev/github.com/fastabc/fastcert)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

FastCert is an **embedded-first ACME and TLS certificate lifecycle library for Go**. It manages certificates from issuance and renewal through verified adoption, publishing and hot reload. The core depends only on the standard library and [FastKit](https://github.com/fastabc/fastkit); add protocol issuers, DNS drivers and higher-level runtimes only when needed.

FastCert is not a CA server, a reverse proxy, an identity platform or a background job service. Your application controls its HTTP server, authorization, domain policy, credential sources and deployment targets.

## Choose your integration

| Your situation | Use | Certificate responsibility |
| --- | --- | --- |
| An existing gateway or reverse proxy terminates TLS | [`https` proxy mode](https/README.md) | The gateway owns TLS; the app listens on loopback HTTP. |
| Your Go service consumes centrally issued PEM files | [`https` files mode](https/README.md) | The issuer/publisher runs elsewhere; FastCert validates and reloads the files. |
| Your host already owns a shared `Manager` | [`https` external mode](https/README.md#shared-manager) | Bind each host to a trusted record ID and serve its adopted certificate. |
| Your Go service needs its own public HTTPS certificate | [`https` acme mode](https/README.md) | FastCert issues and renews exact, configured DNS names in-process. |
| Your host needs a certificate management platform, wildcard/IP SANs, custom providers, signing policies or shared storage | [Core `Manager`](docs/cookbook/host-integration.md) | You assemble the issuer, store, challenge handling and serving/publishing. |
| You need certificates from a terminal or scheduled job | [Standalone CLI](cmd/fastcert/README.md) | Issue, inspect, renew and export files; a one-shot command is not a scheduler. |

Start with the [Cookbook](docs/cookbook/README.md) for working host integration, renewal, TLS reload and storage patterns. For ordinary HTTP servers prefer the optional `https` runtime: it assembles transport, verification and shutdown for an explicit finite HTTPS origin allowlist, rather than requiring every host to build its own TLS integration.

## Quick Start

### 1. Embed HTTPS in an existing Go service

Run the included [public-API example](https/examples/server/main.go) from the repository root with Python 3.11+, Git and Go 1.27.5+. This only checks a local proxy-mode configuration, without opening a port or contacting a CA or DNS provider:

```sh
python3 tools/fastcert.py candidate run v0.4.0 -- go -C https run ./examples/server -config examples/server/proxy.json -check
# valid TLS mode: proxy; origins=2
```

Omit `-check` to start the example on loopback `127.0.0.1:8089`. It is a diagnostic HTTP service, not an authenticated console. For native TLS, follow the [files or ACME configuration examples](https/README.md#configuration).

### 2. Use the certificate lifecycle directly

This checkout uses the published FastKit v0.4.0. FastCert's **v0.4.0 candidate** is under qualification; the latest published SDK remains **v0.3.7**. For supported libdns providers, DNS-01 automatically discovers the authoritative zone when the field is empty; specify a zone explicitly to override discovery and inspect per-domain resolution in preflight. When upgrading from v0.3.0, update the `webapi` and `issuer/xacme` imports to `httpapi` and `issuer/acmex`, and migrate history and SSE clients. See the [upgrade notes](CHANGELOG.md).

Run the Go example below from this checkout. For a separate application, run these commands in its module **after the corresponding v0.4.0 tags are published**. Only the first command is needed for the core.

```sh
go get github.com/fastabc/fastcert@v0.4.0
go get github.com/fastabc/fastcert/https@v0.4.0
```

For installation today see the [v0.3.7 SDK](https://github.com/fastabc/fastcert/releases/tag/v0.3.7) and [v0.3.7 CLI](https://github.com/fastabc/fastcert/releases/tag/cmd/fastcert/v0.3.7).

The following example issues a temporary **self-signed development certificate** entirely offline, using the in-memory ledger and no issuer or DNS driver. It does not establish public trust or start a network listener.

```go
package main

import (
	"context"
	"fmt"
	"log"

	"github.com/fastabc/fastcert"
)

func main() {
	ctx := context.Background()
	mgr, err := fastcert.New()
	if err != nil {
		log.Fatal(err)
	}
	_, err = mgr.UpsertCertificate(ctx, fastcert.CertificateRecord{
		ID:      "local",
		Domains: []string{"localhost"},
		IPs:     []string{"127.0.0.1"},
		CA:      fastcert.CASelfSigned,
		Enabled: true,
	})
	if err != nil {
		log.Fatal(err)
	}
	if err := mgr.Start(ctx); err != nil {
		log.Fatal(err)
	}
	defer mgr.Shutdown(ctx)

	op, err := mgr.Issue(ctx, "local", fastcert.IssueOptions{})
	if err != nil {
		log.Fatal(err)
	}
	bundle, err := mgr.GetBundle(ctx, "local", false)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s: generation %d, %v\n", op.State, bundle.Generation, bundle.Info.DNSNames)
}
```

It prints `adopted: generation 1, [localhost]`. For production, replace the ephemeral store with protected, encrypted state, configure the actual ACME issuer and challenge routing, and attach the Manager or verified file source to the host's TLS configuration. The [host integration guide](docs/cookbook/host-integration.md) covers this wiring, readiness, and shutdown.

### 3. Use the CLI

From the repository root, use Go 1.27.5+ and Python 3.11+ to build the candidate CLI and issue a local self-signed certificate. The candidate tool assembles the matching modules from this checkout before tags are available.

```sh
work="$(mktemp -d)"
python3 tools/fastcert.py candidate run v0.4.0 -- go -C cmd/fastcert build -o "$work/fastcert" .
"$work/fastcert" run --path "$work" --no-dotenv --ca selfsigned -d localhost --ip 127.0.0.1
```

The default `lego` layout writes PEM files under `<path>/certificates/`; `flat` and `versioned` layouts are also supported. The CLI uses FastConf v1.11.0 with configuration file → `.env` → environment → explicit flags (later layers win); it masks secrets in diagnostics. See the [CLI guide](cmd/fastcert/README.md) for prebuilt archives, lite builds, public ACME challenges, renewal commands, configuration and output paths. A local self-signed certificate is for development only.

## Automatic renewal and hot reload

- **Renewal:** `Manager.Start(ctx)` starts in-process recovery and renewal. No external worker, Redis, cron or FastWorkQ is required. The renewal scan defaults to **1 hour** (`WithRenewInterval`); only due, enabled, auto-renewable records are processed. An explicitly injected `WithPeriodicRegistrar` delegates scheduling to the host. ACME challenges must remain available. The `https` acme runtime owns this lifecycle; a one-shot CLI process does not.
- **Reload:** files mode (or `fastkit/tlsstore.OpenServingFileSource` directly) validates an initial trusted server certificate, then checks for changes every **10 minutes** by default. The host may override the interval or disable reload. A bad replacement retains the last verified chain only while valid; successful rotation affects new full TLS handshakes, not existing connections. An external PEM consumer still needs its own reload mechanism. Native HTTPS disables TLS session tickets; a direct TLS host must choose its own session-resumption policy.

The [host integration guide](docs/cookbook/host-integration.md) explains single-writer vs replicated deployments, challenge routing and the ACME lifecycle; [renewal and reload](docs/cookbook/renewal.md) explains the difference between issuance, publication and serving. See [Storage and certificate publishing](docs/cookbook/storage.md) for durable state, encryption, atomic versioned PEM publication and recovery.

## Features

- [Certificate labels](docs/cookbook/management.md#certificate-labels) for grouping and filtering. Hooks receive a label snapshot and an explicit issue, renewal or rollback signal. Any certificate writer can change labels, so choose deployment targets from trusted host policy keyed by certificate ID.
- [Shared Manager HTTPS](https/README.md#shared-manager) serves adopted certificates for explicit origins without another renewal loop.

- Crash-safe issuance ledger: fenced transactions keep a single recovery-material owner; uncertain CA ordering/finalization cannot be blindly repeated; a validated candidate is reused for deployment retries; adoption requires a matching deploy receipt when a deploy hook is configured.
- Multi-SAN DNS and RFC 8738 public IP certificates, ACME profiles and EAB; standard-library HTTP-01 and TLS-ALPN-01 challenge handling; optional DNS-01 adapters.
- Lock-free SNI snapshots, strict certificate slots (`SlotOptions.TrustRoots`, `VerifyPolicy.AllowAnyServerName`), mTLS-safe `InstallACMEHandshake`, and verified PEM rotation via [`fastkit/tlsstore`](https://github.com/fastabc/fastkit); guarded on-demand TLS with fail-closed admission, SSRF-safe ask requests, singleflight, rate limits, and `Manager.IssueOnDemand`.
- Atomic versioned/flat publishers without shell execution (preserving non-root directory ownership when run as `root`); unified [`fastkit/objstore`](https://github.com/fastabc/fastkit) storage (`memory`, durable Snapshot+WAL `file`, distributed `etcd`, transparent AES-256-GCM `encrypted` envelope, zero-decryption `ListMeta`, `file.OpenReadOnly` / `objstore.NewReadOnly` diagnostics, `WithWatchSync` real-time push sync via `objstore.Follow`, and `objstore.LeaseStore`), plus automatic archived certificate bundle versioning (default 20 generations per certificate with monotonic rollback).
- Embeddable management API (`httpapi.AllActions()`), bundle version listing and monotonic rollback endpoints, durable run outcomes, SSE progress, redacted diagnostics, and unified host authorization/step-up/audit hooks (`WithAuditHook` / `Manager.EmitAudit`).

## Module Layout

The core module is `github.com/fastabc/fastcert` (Go **1.26.0+**), with no external dependency other than FastKit v0.4.0 (which also provides `fastkit/objstore` and `fastkit/tlsstore`).

| Core package | Responsibility |
| --- | --- |
| `fastcert` | `Manager`, lifecycle, bundle version archiving/rollback, challenge handlers, issuer/DNS SPIs, and optimistic `objstore` transactions |
| [`publisher`](publisher) | Versioned and flat atomic file publishing |
| [`ondemand`](ondemand) | Guarded, on-demand TLS admission |
| [`httpapi`](httpapi) | `net/http` management API and SSE |

Use only the optional modules you need:

| Module | Minimum Go | Purpose / build options |
| --- | --- | --- |
| [`https`](https/README.md) | 1.26.0 | Proxy, files and external sources by default. `fastcert_acme` adds ACME, plus `dns_cloudflare` and/or `dns_tencentcloud` for DNS-01. |
| [`issuer/acmex`](issuer/acmex), [`issuer/lego`](issuer/lego) | 1.26.0 | Recommended x/crypto issuer and alternate lego issuer, respectively |
| [`dns/prop`](dns/prop) | 1.26.0 | Authoritative, recursive or delay-based DNS propagation checking |
| [`dns/libdns`](dns/README.md) | 1.26.0 | 26 lightweight providers; `dns_<name>`, `all_dns` or `dns/libdns/all` |
| `dns/libdns/{route53,googleclouddns,azure,oraclecloud,linode,netlify}` | 1.26.0 | Six isolated cloud SDK adapters |
| [`dns/lego`](dns/README.md) | 1.26.0 | Adapter-only by default; `lego_dns_curated` (8 providers) or `lego_dnslight lego_dns_<name>` (252 providers) |
| [`cmd/fastcert`](cmd/fastcert/README.md) | 1.27.5 | Standalone CLI; full (32 libdns providers + manual DNS) or `fastcert_lite` (26 + manual) |

The Go minimum of the final application is determined by its selected module closure. Go build tags isolate imports and the actual binary, not necessarily every transitive entry in the module graph. The [module-role policy](tools/release-policy.json) includes one integration-only module (`test/pebble`). The [DNS guide](dns/README.md) lists all providers and measured binary size differences.

### Adding Custom / Unbundled DNS-01 Providers

Prefer the lightweight libdns adapter for supported providers. Long-tail vendors can use the opt-in lego adapter; a proprietary driver can implement the core `DNSProvider` directly. Register factories together with their descriptor using `Manager.RegisterDNSProvider` so server validation and management UI share the same schema. See [custom driver registration examples](dns/README.md#adding-custom--unbundled-dns-01-providers), explicit zone configuration, and restart-cleanup requirements.

## Management API and UI

Mount [`httpapi`](httpapi) in your authorized HTTP router and use FastUI's `@fastabc/plugin-cert` for management pages. Issuance returns a durable operation ID, configuration uses conditional writes, DNS forms come from registered backend descriptors, and publication uses named host-authorized targets. Private-key export and key publication require separate step-up authorization.

See [management API and FastUI](docs/cookbook/management.md) for API contracts, authorization, run activity and client errors.

## Documentation

| Guide | Start here for |
| --- | --- |
| [Cookbook](docs/cookbook/README.md) | Common use cases and runnable integration patterns |
| [Host integration](docs/cookbook/host-integration.md) | Manager, HTTPS modes, renewal, reload and lifecycle |
| [Renewal & reload](docs/cookbook/renewal.md) | Background renewal, deployment and recovery |
| [Management API & FastUI](docs/cookbook/management.md) | API contracts, authorization, DNS forms and publication targets |
| [HTTPS runtime](https/README.md) | Structs, JSON configuration, multi-origin behavior and examples |
| [Storage & publishing](docs/cookbook/storage.md) | Internal `objstore` state, encryption, bundle versioning, PEM output and recovery |
| [DNS providers](dns/README.md) | Driver choices, build tags, size measurements and custom registration |
| [CLI](cmd/fastcert/README.md) | Installation, configuration, commands and output layouts |
| [Changelog](CHANGELOG.md) | Version changes, independent source tags and release qualification |
| [Developer and release tools](tools/README.md) | Module matrix, candidate verification, build and publication workflow |

## Development

```sh
make fastrelease-check fastrelease-plan
make test-candidate VERSION=v0.4.0  # isolated modules, features and consumers
make test-tools         # tooling regression tests
make bench
```

Install FastRelease v0.1.5 for the generic release gates and use the declared Go minimum for each module. FastCert is in active development; historical API compatibility is not a release gate. Changes to the current API, consumer integrations, and FastUI are checked together. The [tooling guide](tools/README.md) distinguishes local, candidate and published-source checks; see [release qualification](CHANGELOG.md#release-qualification) for the publication boundary. These validation commands do not create tags, publish releases or request certificates from a public CA or real DNS provider.

## License

MIT — see [LICENSE](LICENSE).
