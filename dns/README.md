# FastCert DNS-01 Providers & Binary Size Guide

This document lists the DNS-01 providers and propagation helpers supported across `fastcert` core, `dns/prop`, `dns/libdns` (including isolated submodules), and `dns/lego`, along with empirically measured stripped binary size deltas.

Certificate [labels](../docs/cookbook/management.md#certificate-labels) are public, writer-editable metadata. Keep DNS credentials in the provider credential store and reference them via `dns_credential_id`. The shared HTTPS Manager source needs no DNS build tags.

> **Measurement Methodology:** Go 1.27.5 on `darwin/arm64`, `go build -ldflags="-s -w"`, dead-code elimination prevented by invoking `Present`/`CleanUp` or `AppendRecords`/`DeleteRecords`. All deltas are measured over a realistic `6.04 MiB` baseline that already links `net/http`, `crypto/tls`, `encoding/json`, and `libdns v1.1.1`. Combined bundles reuse shared stdlib and `miekg/dns` packages, so their total delta is smaller than the sum of individual rows.

## Layer Overview

| Layer / Submodule | Go Directive | Built-in Scope | Typical Size Delta | Dependency Footprint |
| --- | :--- | :--- | :--- | :--- |
| `fastcert` (root SPI) | `go 1.26.0` | `DNSProvider`, `DNSPropagator`, `DNSProviderDescriptor`, `BuildDNSTarget`, `DNS01Value` | **`+0 KB`** | Zero third-party DNS deps |
| `dns/prop` | `go 1.26.0` | Engine-agnostic TXT propagation checker (`authoritative_only`, `authoritative_and_recursive`, `delay_only`) | **`+845.5 KB`** (`+0.83 MiB`) | 13 modules ([`miekg/dns`](https://github.com/miekg/dns)) |
| `dns/libdns` | `go 1.26.0` | **26 lightweight providers** (`-tags all_dns` or `-tags dns_<name>`) | Single: **`+0.5 KB ~ +711.2 KB`**<br>All 26: **`+1.82 MiB`** | 20/26 have **0** third-party runtime pkgs (51 mods total, [`libdns`](https://github.com/libdns)) |
| `dns/libdns/<cloud>` | `go 1.26.0` | **6 isolated heavy submodules** (`oraclecloud`, `linode`, `netlify`, `azure`, `route53`, `googleclouddns`) | **`+1.46 MiB ~ +8.46 MiB`** each | Physically isolated per `go.mod` |
| `dns/lego` | `go 1.26.0` | Adapter-only by default (zero vendor SDKs); **8 curated** (`-tags lego_dns_curated`) + **252 extended** (`-tags "lego_dnslight lego_dns_<name>"`) | Single isolated: **`+0.84 MiB ~ +2.70 MiB`**<br>All 8 curated: **`+5.04 MiB`** | 539 modules in [`lego/v5`](https://github.com/go-acme/lego) graph |

The binary-size and import-count tables below are historical isolated-provider measurements; actual sizes depend on the selected modules and build flags. v0.3.5 uses miekg/dns v1.1.74 and OracleCloud v1.2.0. Version and size measurements below retain their historical provenance; current Go floors follow go.mod.

In v0.3.7, provider descriptors expose `RequiresZone` (JSON `requires_zone`) and `AutoZone` (JSON `auto_zone`) separately: libdns needs a real authoritative zone but supports discovery when no explicit value is configured. The six isolated cloud drivers and registry use the same adapter capabilities. The acme-dns and DuckDNS adapters remain explicit-zone-only because their provider-specific routing cannot be inferred safely from SOA. Non-mutating preflight reports each resolved challenge owner and authoritative zone; discovery errors prompt the operator to specify the actual zone. If an explicit zone or configured CNAME delegation is supplied it takes precedence. Discovery does not guess the last two labels, and identifying a zone does not prove permission to write a record.

For Tencent Cloud DNSPod (`tencentcloud`, aliases `tencent_cloud` and `dnspod`), the built-in adapter applies a minimum TXT TTL of 600 seconds during target preparation and record creation. Higher TTLs are preserved. The propagation timeout is configured separately.

Google Cloud DNS requires **service-account JSON content**, not an arbitrary host path, or an empty credential for Application Default Credentials (ADC). The isolated adapter bridges the upstream file-only interface with an owner-only temporary file during each synchronous operation and removes it on return. Abrupt process termination can leave a temporary file; use a protected runtime temp location and normal host credential hygiene. The upstream driver still cannot guarantee cancellation of its background zone discovery.

## Head-to-Head: `dns/libdns` vs `dns/lego` (Overlapping Providers)

| Provider | `dns/libdns` Delta | `dns/lego` Single-Driver Delta | Savings with `libdns` |
| :--- | ---: | ---: | :--- |
| `godaddy` / `godaddyv3` | **`+16.6 KB`** | `+1.04 MiB` (`+1,060.6 KB`) | **~64× smaller** |
| `tencentcloud` | **`+33.0 KB`** | `+1.21 MiB` (`+1,237.8 KB`) | **~37× smaller** |
| `alidns` | **`+82.1 KB`** | `+2.70 MiB` (`+2,762.5 KB`) | **~34× smaller** |
| `cloudflare` | **`+83.2 KB`** (stateless) | `+1.05 MiB` (`+1,077.7 KB`, `StatefulOnly`) | **~13× smaller** |
| `namecheap` | **`+168.6 KB`** | `+1.40 MiB` (`+1,437.4 KB`) | **~8.5× smaller** |
| All built-in bundle | 26 providers: **`+1.82 MiB`** | 8 curated: **`+5.04 MiB`** | Over 3× providers at ~36% the size |

---

## 1. `fastcert` Core SPI (Zero-Dependency Custom Providers)

The root module (`github.com/fastabc/fastcert`) ships **no** built-in DNS vendor SDKs (`+0 KB`). It defines the provider interfaces and helpers:

- `fastcert.DNSProvider` (`Present`, `CleanUp`)
- Optional extensions: `DNSCleanupProvider`, `DNSStatefulProvider`, `DNSPropagationProvider`, `DNSPropagator`
- Registry & helpers: `Manager.RegisterDNSProvider` (atomic factory + descriptor), `Manager.RegisterDNSProviderFactory`, `Manager.RegisterDNSProviderDescriptor`, `BuildDNSTarget`, `DNS01Value`

Use this directly when you already maintain a custom DNS HTTP client and want zero external DNS dependencies.

`Manager.Recover` skips unexpired operations on every node. Expired local operations also lose ownership before cleanup. If cleanup transactions conflict, only the worker that committed its claim may call the driver. The ledger writes pending before Present and records `cleanup_pending` or `cleaned` afterward. Only an explicitly verified exact, idempotent deleter can retry across restarts, with an unchanged provider/credential revision and identity, the saved effective FQDN/zone/value, a conditional claim and bounded retry backoff. Process-bound, legacy, incomplete or replaced credential records remain visible for manual cleanup. Challenge token/key authorization is not persisted merely to reconstruct provider calls. No built-in vendor earns restart-cleanup authorization solely by implementing a standard RecordDeleter.

---

## 2. `dns/libdns` — 26 Built-in Lightweight Providers

Import module: `github.com/fastabc/fastcert/dns/libdns` (`go 1.26.0`).
Build tags: `-tags dns_<name>` for a single provider, or `-tags all_dns` for all 26 (`+1.82 MiB` combined).  
Adapters use `RecordAppender` / `RecordDeleter` to target one exact TXT value, not the sibling record set. Leave the certificate zone empty for automatic discovery, or use an explicit authoritative zone (`dns_zone` / CLI `--dns.zone`, or adapter `WithZone`). The manager prepares and checkpoints the exact resolved target before any write. Direct hosts must retain the result of `PrepareTarget(ctx, target)` for both Present and CleanUp; deletion never re-discovers a target. Only the RFC 2136 constructor currently opts into verified restart cleanup: its pinned implementation deletes the exact TXT value, confirmed against a private, TSIG-authenticated authoritative fixture. Do not assume that Cloudflare, TencentCloud or other drivers have that capability. A host may use `WithExactCleanup()` only when it has verified the driver's exact, idempotent deletion and error reporting.

| # | Provider | Build Tag | Version | Size Delta | 3p Pkgs | Aliases |
| ---: | :--- | :--- | :--- | ---: | ---: | :--- |
| 1 | [`acmedns`](https://github.com/libdns/acmedns) | `dns_acmedns` | `v0.5.0` | `+0.5 KB` | 0 | `acme_dns` |
| 2 | [`dynv6`](https://github.com/libdns/dynv6) | `dns_dynv6` | `v1.1.1` | `+16.6 KB` | 0 | — |
| 3 | [`godaddy`](https://github.com/libdns/godaddy) | `dns_godaddy` | `v1.1.0` | `+16.6 KB` | 0 | `go_daddy` |
| 4 | [`porkbun`](https://github.com/libdns/porkbun) | `dns_porkbun` | `v1.1.0` | `+16.7 KB` | 0 | — |
| 5 | [`gandi`](https://github.com/libdns/gandi) | `dns_gandi` | `v1.2.1` | `+33.0 KB` | 0 | — |
| 6 | [`tencentcloud`](https://github.com/libdns/tencentcloud) | `dns_tencentcloud` | `v1.4.3` | `+33.0 KB` | 0 | `tencent_cloud`, `dnspod` |
| 7 | [`easydns`](https://github.com/libdns/easydns) | `dns_easydns` | `v1.1.1` | `+33.1 KB` | 0 | — |
| 8 | [`unifi`](https://github.com/libdns/unifi) | `dns_unifi` | `v1.1.0` | `+49.4 KB` | 0 | — |
| 9 | [`vercel`](https://github.com/libdns/vercel) | `dns_vercel` | `v0.1.0` | `+65.6 KB` | 0 | — |
| 10 | [`hetzner`](https://github.com/libdns/hetzner) | `dns_hetzner` | `v1.0.0` | `+65.8 KB` | 0 | — |
| 11 | [`spaceship`](https://github.com/libdns/spaceship) | `dns_spaceship` | `v1.0.0` | `+66.0 KB` | 0 | — |
| 12 | [`netcup`](https://github.com/libdns/netcup) | `dns_netcup` | `v1.0.0` | `+66.1 KB` | 0 | — |
| 13 | [`volcengine`](https://github.com/libdns/volcengine) | `dns_volcengine` | `v0.0.1` | `+66.2 KB` | 0 | `volc`, `volc_engine`, `bytedance` |
| 14 | [`alidns`](https://github.com/libdns/alidns) | `dns_alidns` | `v1.0.7` | `+82.1 KB` | 0 | `alicloud`, `aliyun` |
| 15 | [`ionos`](https://github.com/libdns/ionos) | `dns_ionos` | `v1.3.0` | `+82.1 KB` | 0 | — |
| 16 | [`namesilo`](https://github.com/libdns/namesilo) | `dns_namesilo` | `v1.1.1` | `+82.1 KB` | 0 | — |
| 17 | [`cloudflare`](https://github.com/libdns/cloudflare) | `dns_cloudflare` | `v0.2.2` | `+83.2 KB` | 0 | `cf` |
| 18 | [`he`](https://github.com/libdns/he) | `dns_he` | `v1.2.2` | `+98.3 KB` | 1 | `hurricane`, `hurricane_electric` |
| 19 | [`huaweicloud`](https://github.com/libdns/huaweicloud) | `dns_huaweicloud` | `v1.0.1` | `+98.4 KB` | 0 | `huawei`, `huawei_cloud` |
| 20 | [`cloudns`](https://github.com/libdns/cloudns) | `dns_cloudns` | `v1.2.0` | `+98.6 KB` | 0 | — |
| 21 | [`edgeone`](https://github.com/libdns/edgeone) | `dns_edgeone` | `v1.0.3` | `+130.8 KB` | 6 | `tencent_edgeone`, `edge_one` |
| 22 | [`powerdns`](https://github.com/libdns/powerdns) | `dns_powerdns` | `v0.1.4` | `+149.9 KB` | 7 | `pdns` |
| 23 | [`namecheap`](https://github.com/libdns/namecheap) | `dns_namecheap` | `v1.0.0` | `+168.6 KB` | 0 | — |
| 24 | [`westcn`](https://github.com/libdns/westcn) | `dns_westcn` | `v1.0.2` | `+212.5 KB` | 5 | `west_cn`, `west` |
| 25 | [`duckdns`](https://github.com/libdns/duckdns) | `dns_duckdns` | `v0.3.0` | `+236.7 KB` | 8 | `duck_dns` |
| 26 | [`rfc2136`](https://github.com/libdns/rfc2136) | `dns_rfc2136` | `v1.0.1` | `+711.2 KB`* | 7 | `bind`, `tsig` |

*\* `rfc2136` adds only `~40 KB` when `miekg/dns` is already linked via `dns/prop` or `duckdns`.*

> **Not bundled by default (can be wrapped manually via `clibdns.NewProvider`):** [`desec`](https://github.com/libdns/desec) (`+98.5 KB`), [`njalla`](https://github.com/libdns/njalla) (`+115.8 KB`), [`bunny`](https://github.com/libdns/bunny) (`+162.9 KB`), [`namedotcom`](https://github.com/libdns/namedotcom) (`+314.2 KB`), and [`digitalocean`](https://github.com/libdns/digitalocean) (`+814.8 KB`).

---

## 3. `dns/libdns/*` — 6 Isolated Heavy Submodules

Each submodule has its own `go.mod` so heavy cloud SDKs or OpenAPI trees never enter `dns/libdns` or lightweight builds. Register each selected cloud definition with its helper, then call `clibdns.RegisterAll(mgr)` and propagate errors. For the aggregate light registry, `dns/libdns/all.Register()` returns an error; its definitions are generated from the same tagged definitions and checked by `go -C dns/libdns run ./internal/genall -check`.

| Submodule | Upstream Version | Go Directive | Size Delta | 3p Pkgs | Aliases | Primary Dependency |
| :--- | :--- | :--- | ---: | ---: | :--- | :--- |
| [`dns/libdns/oraclecloud`](libdns/oraclecloud) | [`libdns/oraclecloud`](https://github.com/libdns/oraclecloud) `v1.1.2` | `go 1.26.0` | **`+1.46 MiB`** (`+1,492.3 KB`) | 9 | `oci`, `oci_dns`, `oracle_cloud` | `oci-go-sdk/v65` |
| [`dns/libdns/linode`](libdns/linode) | [`libdns/linode`](https://github.com/libdns/linode) `v0.5.0` | `go 1.26.0` | **`+1.49 MiB`** (`+1,524.0 KB`) | 23 | `akamai_linode` | `linodego` + `resty/v2` |
| [`dns/libdns/netlify`](libdns/netlify) | [`libdns/netlify`](https://github.com/libdns/netlify) `v1.2.0` | `go 1.26.0` | **`+1.52 MiB`** (`+1,561.4 KB`) | 35 | — | `netlify/open-api/v2` (237 mods) |
| [`dns/libdns/azure`](libdns/azure) | [`libdns/azure`](https://github.com/libdns/azure) `v0.6.0` | `go 1.26.0` | **`+1.71 MiB`** (`+1,748.6 KB`) | 74 | `azure_dns`, `azuredns` | `azure-sdk-for-go` (`armdns`/`azidentity`) |
| [`dns/libdns/route53`](libdns/route53) | [`libdns/route53`](https://github.com/libdns/route53) `v1.6.3` | `go 1.26.0` | **`+3.41 MiB`** (`+3,488.5 KB`) | 103 | `aws_route53` | `aws-sdk-go-v2` |
| [`dns/libdns/googleclouddns`](libdns/googleclouddns) | [`libdns/googleclouddns`](https://github.com/libdns/googleclouddns) `v1.2.0` | `go 1.26.0` | **`+8.46 MiB`** (`+8,662.3 KB`) | 210 | `google_cloud_dns`, `gcloud` | `google.golang.org/api` + gRPC/OAuth2 |

---

## 4. `dns/lego` — Compatibility Layer (`lego/v5 v5.10.3`)

Import module: `github.com/fastabc/fastcert/dns/lego` (`go 1.26.0`).
[`lego/v5`](https://github.com/go-acme/lego) ships [**252 DNS provider packages**](https://github.com/go-acme/lego/tree/master/providers/dns) under `github.com/go-acme/lego/v5/providers/dns/*`. Note that `lego/v5` uses a single root `go.mod` (539 modules in the graph) even when compiling only one driver.

FastCert exposes three build modes:

1. **Default (no tags):** adapter-only (`WrapChallengeProvider`), pulling **zero** vendor SDKs; `StandardDNSFactories()` returns an empty map.

`StandardDNSFactories` is environment-backed: factories reject a non-empty explicit credential map instead of silently ignoring it. For host-managed or tenant credentials construct the provider with its `NewDNSProviderConfig` and then use `WrapChallengeProvider` (see the explicit-config example below).
2. **8 curated factories** via `-tags lego_dns_curated` (single-driver deltas measured in isolation, without the other 7 drivers):

| Provider | Single-Driver Delta | Process-bound cleanup | Notes |
| :--- | ---: | :---: | :--- |
| [`baiducloud`](https://github.com/go-acme/lego/tree/master/providers/dns/baiducloud) | `+0.84 MiB` (`+862.4 KB`) | Yes | Baidu Cloud DNS (not yet in `libdns`) |
| [`godaddyv3`](https://github.com/go-acme/lego/tree/master/providers/dns/godaddyv3) | `+1.04 MiB` (`+1,060.6 KB`) | Yes | Prefer `dns/libdns` (`+16.6 KB`) for new builds |
| [`cloudflare`](https://github.com/go-acme/lego/tree/master/providers/dns/cloudflare) | `+1.05 MiB` (`+1,077.7 KB`) | Yes | Prefer `dns/libdns` (`+83.2 KB`, stateless) |
| [`tencentcloud`](https://github.com/go-acme/lego/tree/master/providers/dns/tencentcloud) | `+1.21 MiB` (`+1,237.8 KB`) | Yes | Prefer `dns/libdns` (`+33.0 KB`) |
| [`vultr`](https://github.com/go-acme/lego/tree/master/providers/dns/vultr) | `+1.39 MiB` (`+1,423.2 KB`) | Yes | Vultr DNS (`libdns/vultr` lacks a `v1.x` tag) |
| [`namecheap`](https://github.com/go-acme/lego/tree/master/providers/dns/namecheap) | `+1.40 MiB` (`+1,437.4 KB`) | Yes | Prefer `dns/libdns` (`+168.6 KB`) |
| [`ibmcloud`](https://github.com/go-acme/lego/tree/master/providers/dns/ibmcloud) | `+2.31 MiB` (`+2,361.9 KB`) | Yes | IBM Cloud Internet Services DNS |
| [`alidns`](https://github.com/go-acme/lego/tree/master/providers/dns/alidns) | `+2.70 MiB` (`+2,762.5 KB`) | Yes | Prefer `dns/libdns` (`+82.1 KB`) |
| **All 8 curated (`-tags lego_dns_curated`)** | **`+5.04 MiB`** (`+5,163.2 KB`) | — | 539 modules in `go.mod` graph |

3. **Extended 252 providers** via `-tags "lego_dnslight lego_dns_<provider>"` (or wrap any single `github.com/go-acme/lego/v5/providers/dns/<name>` driver directly with `dnslego.WrapChallengeProvider`).

---

## Selection Guide

- **Default choice (smallest binary, exact-value multi-SAN operations):** use **`dns/libdns`** with `-tags dns_<name>` (or `-tags all_dns` for all 26 providers at `+1.82 MiB`).
- **AWS / GCP / Azure / OCI / Linode / Netlify:** import only the specific isolated **`dns/libdns/<cloud>`** submodule you need.
- **Long-tail providers not yet in `libdns v1.x` (e.g. `baiducloud`, `ibmcloud`, `vultr`, or any of the 252 `lego/v5` drivers):** use **`dns/lego`** (`WrapChallengeProvider` or `-tags "lego_dnslight lego_dns_<name>"`).
- **Ultra-constrained or proprietary environments:** implement **`fastcert.DNSProvider`** directly on the root module (`+0 KB`).

See the custom driver examples below.

Native management `GET /dns/providers` returns only registered descriptors, their availability/schema-known flags and safe field metadata. Custom definitions become selectable without front-end code changes; no actual secrets appear in descriptors. `RegisterDNSProvider` publishes metadata and factory together, and credential validation uses that same schema. Factory-only integrations explicitly expose generic key/value inputs. Lego wrappers are process-bound for crash recovery, even if an upstream SDK calls itself stateless.

---

## Adding Custom / Unbundled DNS-01 Providers

Providers not built into `dns/libdns` (or `dns/lego`) can be registered at startup without modifying FastCert.

**Custom adapter upgrade:** Implementations of the former context-free `DNSCleanupProvider.PrepareTarget(target)` must now accept `context.Context`. Add a compile-time interface assertion and use `WithExplicitZone()` with a raw descriptor (`RequiresZone: true, AutoZone: false`) if the custom adapter cannot discover its routing.

For an embedded host with split DNS, `clibdns.WithZoneResolver` allows a trusted context-aware resolver to supply a verified authoritative zone. The default uses configured system recursive resolvers (not a public fallback); on a platform with unavailable or unsuitable resolver configuration, use an explicit zone. Existing delegated CNAME owners must be configured explicitly: discovery does not follow an unconfigured alias and never changes the effective record owner. Where the driver offers `ZoneLister`, discovery confirms that the resolved zone appears in its read-only listing; this is not a proof that updates are permitted. If the driver cannot list zones (for example a restricted credential or incomplete vendor pagination), explicitly specify the zone. A host-configured fixed `WithZone` default also takes precedence over discovery; a certificate's explicit zone wins over that default.

### Option 1: Wrap Any `libdns v1.x` Provider

Install the driver in your application module (for example `github.com/libdns/ovh`), wrap it with `clibdns.NewProvider`, and register its factory and descriptor together on `Manager`. Descriptors drive native UI and server validation. The adapter discovers a zone when not specified, or uses a certificate zone or `WithZone` override; it does not guess the last two labels:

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
	return mgr.RegisterDNSProvider(clibdns.Describe(desc), factory)
}
```

For FastCert's isolated cloud submodules (such as `dns/libdns/route53` or `dns/libdns/azure`), call their `Register()` helper and attach all registered providers to `Manager` with `clibdns.RegisterAll(mgr)`:

```go
if err := route53.Register(); err != nil {
	return err
}
if err := azure.Register(); err != nil {
	return err
}
if err := clibdns.RegisterAll(mgr); err != nil {
	return err
}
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
		return dnslego.WrapChallengeProvider(p)
	}
	return mgr.RegisterDNSProvider(desc, factory)
}
```

> **Note:** The lego adapter is treated as process-bound for cleanup: token/key authorization and provider-specific state are not reconstructed from the ledger after a crash. Exact, idempotent restart cleanup requires an explicit verified driver capability, unchanged credential identity and saved effective record/zone. Otherwise interrupted records remain visible as manual cleanup required. Never delete a whole TXT record set.

### Option 3: Implement `fastcert.DNSProvider` Directly

For zero external DNS dependencies, implement `Present(ctx context.Context, target fastcert.DNSTarget) error` and `CleanUp(ctx context.Context, target fastcert.DNSTarget) error` directly and register the factory with `mgr.RegisterDNSProviderFactory`.
