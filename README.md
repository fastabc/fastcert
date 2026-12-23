# FastCert

[![Go Version](https://img.shields.io/badge/Go-1.25%2B-00ADD8?logo=go)](go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

FastCert is a modular ACME and TLS certificate lifecycle library for Go. Its root module has **zero third-party dependencies**—relying only on the Go standard library and `github.com/fastabc/fastkit`—while protocol issuers, DNS propagation checkers, DNS-01 providers, database drivers, and integration tests are isolated in opt-in submodules.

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

## Module Layout

### Root Module (`github.com/fastabc/fastcert`, `go 1.25.0`, zero third-party deps)

| Package | Responsibility |
| --- | --- |
| `fastcert` | Core `Manager`, transactional state machine, `Issuer`/`Session`/`Store`/`Sealer`/`Leaser`/`DNSProvider` SPIs, `MemoryStore`, `FileStore`, `SecretBoxSealer`, HTTP-01 & TLS-ALPN-01 |
| `tlsstore` | Lock-free SNI `Store`, atomic `Slot`, `FileWatcher`, `TicketKeySource`, `InstallACMEHandshake` |
| `ondemand` | Fail-closed On-Demand TLS `Controller` and SSRF-safe `AskClient` |
| `publisher` | `VersionedPublisher` and `FlatPublisher` with atomic writes and no shell execution |
| `store/sql` | Driver-agnostic encrypted `database/sql` store, migrations, and SQL `Leaser` |
| `webapi` | Embeddable `net/http` management API and SSE stream handler |

### Optional Submodules

| Submodule | Purpose |
| --- | --- |
| `issuer/xacme` | Default ACME issuer backed by `golang.org/x/crypto/acme` (multi-SAN, IP SAN, Profiles, EAB) |
| `issuer/lego` | Compatibility ACME issuer backed by `github.com/go-acme/lego/v5/acme/api` |
| `dns/prop` | Engine-agnostic DNS-01 propagation checker (`miekg/dns`, authoritative/recursive/delay modes) |
| `dns/libdns` | Lightweight `libdns` DNS-01 adapter and 31 built-in providers (`cloudflare`, `alidns`, `tencentcloud`, `huaweicloud`, `volcengine`, `edgeone`, `westcn`, `porkbun`, `gandi`, `namecheap`, `namesilo`, `namedotcom`, `spaceship`, `vercel`, `bunny`, `desec`, `netcup`, `ionos`, `cloudns`, `he`, `easydns`, `digitalocean`, `hetzner`, `duckdns`, `dynv6`, `njalla`, `acmedns`, `rfc2136`, `powerdns`, `unifi`, `godaddy`) |
| `dns/libdns/route53` | Isolated AWS Route 53 `libdns` provider submodule |
| `dns/libdns/googleclouddns` | Isolated Google Cloud DNS `libdns` provider submodule |
| `dns/libdns/azure` | Isolated Azure DNS `libdns` provider submodule (`go 1.26.0`) |
| `dns/libdns/oraclecloud` | Isolated Oracle Cloud Infrastructure DNS `libdns` provider submodule |
| `dns/libdns/linode` | Isolated Linode (Akamai Cloud) DNS `libdns` provider submodule |
| `dns/libdns/netlify` | Isolated Netlify DNS `libdns` provider submodule |
| `dns/lego` | Compatibility DNS-01 provider layer backed by `lego/v5` |
| `store/sql/integration` | Real SQLite integration tests for `store/sql` |
| `test/pebble` | Embedded Pebble v2 + in-memory authoritative DNS end-to-end conformance suite |

## Build Tags

- `dns/libdns`: enable any of the 31 lightweight providers selectively with `-tags dns_<name>` (e.g. `dns_cloudflare`, `dns_alidns`, `dns_huaweicloud`, `dns_volcengine`, `dns_porkbun`, `dns_rfc2136`) or all 31 lightweight providers with `-tags all_dns` (`go 1.25.5`).
- `dns/lego`: adapter-only by default (zero vendor SDKs); enable the 8 curated providers with `-tags lego_dns_curated`, or any of the 252 providers on demand with `-tags "lego_dnslight lego_dns_<name>"`.

For the full provider matrix and measured binary size deltas across `fastcert`, `dns/libdns`, and `dns/lego`, see [dns/README.md](dns/README.md).

## Installation

```sh
go get github.com/fastabc/fastcert
```

Add optional submodules only where needed:

```sh
go get github.com/fastabc/fastcert/issuer/xacme
go get github.com/fastabc/fastcert/dns/prop
go get github.com/fastabc/fastcert/dns/libdns
```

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
