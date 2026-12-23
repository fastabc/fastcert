# FastCert DNS-01 Providers & Binary Size Guide

This document lists the DNS-01 providers and propagation helpers supported across `fastcert` core, `dns/prop`, `dns/libdns` (including isolated submodules), and `dns/lego`, along with empirically measured stripped binary size deltas.

> **Measurement Methodology:** Go 1.27.5 on `darwin/arm64`, `go build -ldflags="-s -w"`, dead-code elimination prevented by invoking `Present`/`CleanUp` or `AppendRecords`/`DeleteRecords`. All deltas are measured over a realistic `6.04 MiB` baseline that already links `net/http`, `crypto/tls`, `encoding/json`, and `libdns v1.1.1`. Combined bundles reuse shared stdlib and `miekg/dns` packages, so their total delta is smaller than the sum of individual rows.

## Layer Overview

| Layer / Submodule | Go Directive | Built-in Scope | Typical Size Delta | Dependency Footprint |
| --- | :--- | :--- | :--- | :--- |
| `fastcert` (root SPI) | `go 1.25.0` | `DNSProvider`, `DNSPropagator`, `DNSProviderDescriptor`, `BuildDNSTarget`, `DNS01Value` | **`+0 KB`** | Zero third-party DNS deps |
| `dns/prop` | `go 1.25.0` | Engine-agnostic TXT propagation checker (`authoritative_only`, `authoritative_and_recursive`, `delay_only`) | **`+845.5 KB`** (`+0.83 MiB`) | 13 modules (`miekg/dns`) |
| `dns/libdns` | `go 1.25.5` | **31 lightweight providers** (`-tags all_dns` or `-tags dns_<name>`) | Single: **`+0.5 KB ~ +814.8 KB`**<br>All 31: **`+2.76 MiB`** | 22/31 have **0** third-party runtime pkgs (68 mods total) |
| `dns/libdns/<cloud>` | `go 1.25.5` / `1.26.0` | **6 isolated heavy submodules** (`oraclecloud`, `linode`, `netlify`, `azure`, `route53`, `googleclouddns`) | **`+1.46 MiB ~ +8.46 MiB`** each | Physically isolated per `go.mod` |
| `dns/lego` | `go 1.26.0` | **8 curated default providers** + **252 extended providers** (`-tags "lego_dnslight lego_dns_<name>"`) | Single: **`+2.01 MiB ~ +3.14 MiB`**<br>All 8 curated: **`+5.04 MiB`** | 539 modules in `lego/v5` graph |

## Head-to-Head: `dns/libdns` vs `dns/lego` (Overlapping Providers)

| Provider | `dns/libdns` Delta | `dns/lego` Delta | Savings with `libdns` |
| :--- | ---: | ---: | :--- |
| `godaddy` / `godaddyv3` | **`+16.6 KB`** | `+2.01 MiB` (`+2,056.5 KB`) | **~124× smaller** |
| `tencentcloud` | **`+33.0 KB`** | `+2.34 MiB` (`+2,400.0 KB`) | **~73× smaller** |
| `alidns` | **`+82.1 KB`** | `+3.14 MiB` (`+3,220.2 KB`) | **~39× smaller** |
| `cloudflare` | **`+83.2 KB`** (stateless) | `+2.04 MiB` (`+2,089.8 KB`, `StatefulOnly`) | **~25× smaller** |
| `namecheap` | **`+168.6 KB`** | `+2.34 MiB` (`+2,398.2 KB`) | **~14× smaller** |
| All built-in bundle | 31 providers: **`+2.76 MiB`** | 8 curated: **`+5.04 MiB`** | Nearly 4× providers at ~55% the size |

---

## 1. `fastcert` Core SPI (Zero-Dependency Custom Providers)

The root module (`github.com/fastabc/fastcert`) ships **no** built-in DNS vendor SDKs (`+0 KB`). It defines the provider interfaces and helpers:

- `fastcert.DNSProvider` (`Present`, `CleanUp`)
- Optional extensions: `DNSStatefulProvider`, `DNSPropagationProvider`, `DNSConnectivityTester`, `DNSPropagator`
- Registry & helpers: `Manager.RegisterDNSProvider`, `Manager.RegisterDNSDescriptor`, `BuildDNSTarget`, `DNS01Value`

Use this directly when you already maintain a custom DNS HTTP client and want zero external DNS dependencies.

---

## 2. `dns/libdns` — 31 Built-in Lightweight Providers

Import module: `github.com/fastabc/fastcert/dns/libdns` (`go 1.25.5`).  
Build tags: `-tags dns_<name>` for a single provider, or `-tags all_dns` for all 31 (`+2.76 MiB` combined).  
All adapters are **stateless** (`RecordAppender` / `RecordDeleter`), preserving sibling TXT records under the same `_acme-challenge` owner name.

| # | Provider | Build Tag | Version | Size Delta | 3p Pkgs | Aliases |
| ---: | :--- | :--- | :--- | ---: | ---: | :--- |
| 1 | `acmedns` | `dns_acmedns` | `v0.5.0` | `+0.5 KB` | 0 | `acme_dns` |
| 2 | `dynv6` | `dns_dynv6` | `v1.1.1` | `+16.6 KB` | 0 | — |
| 3 | `godaddy` | `dns_godaddy` | `v1.1.0` | `+16.6 KB` | 0 | `go_daddy` |
| 4 | `porkbun` | `dns_porkbun` | `v1.1.0` | `+16.7 KB` | 0 | — |
| 5 | `gandi` | `dns_gandi` | `v1.2.1` | `+33.0 KB` | 0 | — |
| 6 | `tencentcloud` | `dns_tencentcloud` | `v1.4.3` | `+33.0 KB` | 0 | `tencent_cloud`, `dnspod` |
| 7 | `easydns` | `dns_easydns` | `v1.1.1` | `+33.1 KB` | 0 | — |
| 8 | `unifi` | `dns_unifi` | `v1.1.0` | `+49.4 KB` | 0 | — |
| 9 | `vercel` | `dns_vercel` | `v0.1.0` | `+65.6 KB` | 0 | — |
| 10 | `hetzner` | `dns_hetzner` | `v1.0.0` | `+65.8 KB` | 0 | — |
| 11 | `spaceship` | `dns_spaceship` | `v1.0.0` | `+66.0 KB` | 0 | — |
| 12 | `netcup` | `dns_netcup` | `v1.0.0` | `+66.1 KB` | 0 | — |
| 13 | `volcengine` | `dns_volcengine` | `v0.0.1` | `+66.2 KB` | 0 | `volc`, `volc_engine`, `bytedance` |
| 14 | `alidns` | `dns_alidns` | `v1.0.7` | `+82.1 KB` | 0 | `alicloud`, `aliyun` |
| 15 | `ionos` | `dns_ionos` | `v1.3.0` | `+82.1 KB` | 0 | — |
| 16 | `namesilo` | `dns_namesilo` | `v1.1.1` | `+82.1 KB` | 0 | — |
| 17 | `cloudflare` | `dns_cloudflare` | `v0.2.2` | `+83.2 KB` | 0 | `cf` |
| 18 | `he` | `dns_he` | `v1.2.2` | `+98.3 KB` | 1 | `hurricane`, `hurricane_electric` |
| 19 | `huaweicloud` | `dns_huaweicloud` | `v1.0.1` | `+98.4 KB` | 0 | `huawei`, `huawei_cloud` |
| 20 | `desec` | `dns_desec` | `v1.1.1` | `+98.5 KB` | 0 | — |
| 21 | `cloudns` | `dns_cloudns` | `v1.2.0` | `+98.6 KB` | 0 | — |
| 22 | `njalla` | `dns_njalla` | `v1.0.0` | `+115.8 KB` | 0 | — |
| 23 | `edgeone` | `dns_edgeone` | `v1.0.3` | `+130.8 KB` | 6 | `tencent_edgeone`, `edge_one` |
| 24 | `powerdns` | `dns_powerdns` | `v0.1.4` | `+149.9 KB` | 7 | `pdns` |
| 25 | `bunny` | `dns_bunny` | `v1.6.1` | `+162.9 KB` | 1 | `bunnynet`, `bunny_net` |
| 26 | `namecheap` | `dns_namecheap` | `v1.0.0` | `+168.6 KB` | 0 | — |
| 27 | `westcn` | `dns_westcn` | `v1.0.2` | `+212.5 KB` | 5 | `west_cn`, `west` |
| 28 | `duckdns` | `dns_duckdns` | `v0.3.0` | `+236.7 KB` | 8 | `duck_dns` |
| 29 | `namedotcom` | `dns_namedotcom` | `v0.9.0` | `+314.2 KB` | 0 | `namecom`, `name_com` |
| 30 | `rfc2136` | `dns_rfc2136` | `v1.0.1` | `+711.2 KB`* | 7 | `bind`, `tsig` |
| 31 | `digitalocean` | `dns_digitalocean` | `v0.0.0-20250606071607-dfa7af5c2e31` | `+814.8 KB` | 8 | `digital_ocean`, `do` |

*\* `rfc2136` adds only `~40 KB` when `miekg/dns` is already linked via `dns/prop` or `duckdns`.*

---

## 3. `dns/libdns/*` — 6 Isolated Heavy Submodules

Each submodule has its own `go.mod` so heavy cloud SDKs or OpenAPI trees never enter `dns/libdns` or lightweight builds. Call `<pkg>.Register()` followed by `clibdns.RegisterAll(mgr)`.

| Submodule | Upstream Version | Go Directive | Size Delta | 3p Pkgs | Aliases | Primary Dependency |
| :--- | :--- | :--- | ---: | ---: | :--- | :--- |
| `dns/libdns/oraclecloud` | `v1.1.2` | `go 1.25.5` | **`+1.46 MiB`** (`+1,492.3 KB`) | 9 | `oci`, `oci_dns`, `oracle_cloud` | `oci-go-sdk/v65` |
| `dns/libdns/linode` | `v0.5.0` | `go 1.25.5` | **`+1.49 MiB`** (`+1,524.0 KB`) | 23 | `akamai_linode` | `linodego` + `resty/v2` |
| `dns/libdns/netlify` | `v1.2.0` | `go 1.25.5` | **`+1.52 MiB`** (`+1,561.4 KB`) | 35 | — | `netlify/open-api/v2` (237 mods) |
| `dns/libdns/azure` | `v0.6.0` | `go 1.26.0` | **`+1.71 MiB`** (`+1,748.6 KB`) | 74 | `azure_dns`, `azuredns` | `azure-sdk-for-go` (`armdns`/`azidentity`) |
| `dns/libdns/route53` | `v1.6.3` | `go 1.25.5` | **`+3.41 MiB`** (`+3,488.5 KB`) | 103 | `aws_route53` | `aws-sdk-go-v2` |
| `dns/libdns/googleclouddns` | `v1.2.0` | `go 1.25.5` | **`+8.46 MiB`** (`+8,662.3 KB`) | 210 | `google_cloud_dns`, `gcloud` | `google.golang.org/api` + gRPC/OAuth2 |

---

## 4. `dns/lego` — Compatibility Layer (`lego/v5 v5.10.3`)

Import module: `github.com/fastabc/fastcert/dns/lego` (`go 1.26.0`).  
`lego/v5` ships **252 DNS provider packages** under `github.com/go-acme/lego/v5/providers/dns/*`. FastCert exposes:

1. **8 curated default factories** via `StandardDNSFactories()` (default build, without `lego_dnslight`):

| Provider | Size Delta | StatefulOnly | Notes |
| :--- | ---: | :---: | :--- |
| `godaddyv3` | `+2.01 MiB` (`+2,056.5 KB`) | No | Prefer `dns/libdns` (`+16.6 KB`) for new builds |
| `baiducloud` | `+2.02 MiB` (`+2,073.2 KB`) | No | Baidu Cloud DNS (not yet in `libdns`) |
| `cloudflare` | `+2.04 MiB` (`+2,089.8 KB`) | **Yes** | Prefer `dns/libdns` (`+83.2 KB`, stateless) |
| `namecheap` | `+2.34 MiB` (`+2,398.2 KB`) | No | Prefer `dns/libdns` (`+168.6 KB`) |
| `tencentcloud` | `+2.34 MiB` (`+2,400.0 KB`) | No | Prefer `dns/libdns` (`+33.0 KB`) |
| `vultr` | `+2.36 MiB` (`+2,418.5 KB`) | No | Vultr DNS (`libdns/vultr` lacks a `v1.x` tag) |
| `ibmcloud` | `+2.80 MiB` (`+2,863.3 KB`) | No | IBM Cloud Internet Services DNS |
| `alidns` | `+3.14 MiB` (`+3,220.2 KB`) | No | Prefer `dns/libdns` (`+82.1 KB`) |
| **All 8 combined** | **`+5.04 MiB`** (`+5,163.2 KB`) | — | 539 modules in `go.mod` graph |

2. **Extended 252 providers** via `-tags "lego_dnslight lego_dns_<provider>"` (or wrap any single `github.com/go-acme/lego/v5/providers/dns/<name>` driver directly with `dnslego.WrapChallengeProvider`).

---

## Selection Guide

- **Default choice (smallest binary, stateless multi-SAN safety):** use **`dns/libdns`** with `-tags dns_<name>` (or `-tags all_dns` for all 31 providers at `+2.76 MiB`).
- **AWS / GCP / Azure / OCI / Linode / Netlify:** import only the specific isolated **`dns/libdns/<cloud>`** submodule you need.
- **Long-tail providers not yet in `libdns v1.x` (e.g. `baiducloud`, `ibmcloud`, `vultr`, or any of the 252 `lego/v5` drivers):** use **`dns/lego`** (`WrapChallengeProvider` or `-tags "lego_dnslight lego_dns_<name>"`).
- **Ultra-constrained or proprietary environments:** implement **`fastcert.DNSProvider`** directly on the root module (`+0 KB`).

See the root [README.md](../README.md#adding-custom--unbundled-dns-01-providers) for copy-paste registration examples for both `libdns` and `lego`.
