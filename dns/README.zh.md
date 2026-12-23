# FastCert DNS-01 提供商支持矩阵与体积指南

本文档汇总 `fastcert` 根模块、`dns/prop`、`dns/libdns`（含物理隔离重型子模块）及 `dns/lego` 各自支持的 DNS-01 提供商与传播探测组件，并附实测剥离后二进制体积增量。

> **测量口径：** Go 1.27.5、`darwin/arm64`、`go build -ldflags="-s -w"`，在调用链中实际引用 `Present`/`CleanUp` 或 `AppendRecords`/`DeleteRecords` 以防止死代码消除。全部增量均基于已链接 `net/http`、`crypto/tls`、`encoding/json` 与 `libdns v1.1.1` 的真实基线（`6.04 MiB`）计算。多厂商合并打包会复用标准库与 `miekg/dns`，实际总增量小于单项相加。

## 分层总览

| 模块 / 层级 | Go 版本 | 支持范围 | 实测净增量 | 依赖规模 |
| --- | :--- | :--- | :--- | :--- |
| `fastcert`（根 SPI） | `go 1.25.0` | `DNSProvider`、`DNSPropagator`、`DNSProviderDescriptor`、`BuildDNSTarget`、`DNS01Value` | **`+0 KB`** | 零第三方 DNS 依赖 |
| `dns/prop` | `go 1.25.0` | 引擎无关 TXT 传播探测（`authoritative_only`、`authoritative_and_recursive`、`delay_only`） | **`+845.5 KB`**（`+0.83 MiB`） | 13 个模块（[`miekg/dns`](https://github.com/miekg/dns)） |
| `dns/libdns` | `go 1.25.5` | **31 家轻量提供商**（`-tags all_dns` 或 `-tags dns_<name>`） | 单家：**`+0.5 KB ~ +814.8 KB`**<br>全部 31 家：**`+2.76 MiB`** | 22/31 为**零**三方运行包（合计 68 模块，[`libdns`](https://github.com/libdns)） |
| `dns/libdns/<cloud>` | `go 1.25.5` / `1.26.0` | **6 个独立重型子模块**（`oraclecloud`、`linode`、`netlify`、`azure`、`route53`、`googleclouddns`） | 单家：**`+1.46 MiB ~ +8.46 MiB`** | 独立 `go.mod` 物理隔离 |
| `dns/lego` | `go 1.26.0` | 默认仅适配器（零厂商 SDK）；**8 家精选**（`-tags lego_dns_curated`）+ **252 家扩展**（`-tags "lego_dnslight lego_dns_<name>"`） | 单驱动隔离：**`+0.84 MiB ~ +2.70 MiB`**<br>精选 8 家合计：**`+5.04 MiB`** | [`lego/v5`](https://github.com/go-acme/lego) 依赖图共 539 模块 |

## 同名提供商体积直比（`dns/libdns` vs `dns/lego`）

| 提供商 | `dns/libdns` 净增量 | `dns/lego` 单驱动净增量 | 使用 `libdns` 节省倍数 |
| :--- | ---: | ---: | :--- |
| `godaddy` / `godaddyv3` | **`+16.6 KB`** | `+1.04 MiB`（`+1,060.6 KB`） | 约 **64×** 更小 |
| `tencentcloud` | **`+33.0 KB`** | `+1.21 MiB`（`+1,237.8 KB`） | 约 **37×** 更小 |
| `alidns` | **`+82.1 KB`** | `+2.70 MiB`（`+2,762.5 KB`） | 约 **34×** 更小 |
| `cloudflare` | **`+83.2 KB`**（无状态） | `+1.05 MiB`（`+1,077.7 KB`，`StatefulOnly`） | 约 **13×** 更小 |
| `namecheap` | **`+168.6 KB`** | `+1.40 MiB`（`+1,437.4 KB`） | 约 **8.5×** 更小 |
| 默认合集 | 31 家合计 **`+2.76 MiB`** | 精选 8 家合计 **`+5.04 MiB`** | 近 4 倍厂商数，体积仅约 55% |

---

## 1. `fastcert` 根模块 SPI（零依赖自定义提供商）

根模块（`github.com/fastabc/fastcert`）不内置任何 DNS 厂商 SDK（`+0 KB`），仅提供抽象接口与辅助函数：

- `fastcert.DNSProvider`（`Present`、`CleanUp`）
- 可选扩展接口：`DNSStatefulProvider`、`DNSPropagationProvider`、`DNSConnectivityTester`、`DNSPropagator`
- 注册与工具：`Manager.RegisterDNSProvider`、`Manager.RegisterDNSDescriptor`、`BuildDNSTarget`、`DNS01Value`

适合已有自研 HTTP DNS 客户端、追求极致二进制体积与零外部依赖的场景。

---

## 2. `dns/libdns` — 31 家内置轻量提供商

模块路径：`github.com/fastabc/fastcert/dns/libdns`（`go 1.25.5`）。  
构建标签：`-tags dns_<name>` 按需编译单家，或 `-tags all_dns` 启用全部 31 家（合并净增 **`+2.76 MiB`**）。  
全部基于无状态 `RecordAppender` / `RecordDeleter`，可在同一 `_acme-challenge` 名称下保留其他无关 TXT 记录。

| # | 提供商 | 构建标签 | 版本 | 净增量 | 3p 运行包 | 别名 |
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
| 20 | [`desec`](https://github.com/libdns/desec) | `dns_desec` | `v1.1.1` | `+98.5 KB` | 0 | — |
| 21 | [`cloudns`](https://github.com/libdns/cloudns) | `dns_cloudns` | `v1.2.0` | `+98.6 KB` | 0 | — |
| 22 | [`njalla`](https://github.com/libdns/njalla) | `dns_njalla` | `v1.0.0` | `+115.8 KB` | 0 | — |
| 23 | [`edgeone`](https://github.com/libdns/edgeone) | `dns_edgeone` | `v1.0.3` | `+130.8 KB` | 6 | `tencent_edgeone`, `edge_one` |
| 24 | [`powerdns`](https://github.com/libdns/powerdns) | `dns_powerdns` | `v0.1.4` | `+149.9 KB` | 7 | `pdns` |
| 25 | [`bunny`](https://github.com/libdns/bunny) | `dns_bunny` | `v1.6.1` | `+162.9 KB` | 1 | `bunnynet`, `bunny_net` |
| 26 | [`namecheap`](https://github.com/libdns/namecheap) | `dns_namecheap` | `v1.0.0` | `+168.6 KB` | 0 | — |
| 27 | [`westcn`](https://github.com/libdns/westcn) | `dns_westcn` | `v1.0.2` | `+212.5 KB` | 5 | `west_cn`, `west` |
| 28 | [`duckdns`](https://github.com/libdns/duckdns) | `dns_duckdns` | `v0.3.0` | `+236.7 KB` | 8 | `duck_dns` |
| 29 | [`namedotcom`](https://github.com/libdns/namedotcom) | `dns_namedotcom` | `v0.9.0` | `+314.2 KB` | 0 | `namecom`, `name_com` |
| 30 | [`rfc2136`](https://github.com/libdns/rfc2136) | `dns_rfc2136` | `v1.0.1` | `+711.2 KB`* | 7 | `bind`, `tsig` |
| 31 | [`digitalocean`](https://github.com/libdns/digitalocean) | `dns_digitalocean` | `v0.0.0-20250606071607-dfa7af5c2e31` | `+814.8 KB` | 8 | `digital_ocean`, `do` |

*\* 若已通过 `dns/prop` 或 `duckdns` 链接了 `miekg/dns`，启用 `rfc2136` 的边际增量仅约 `+40 KB`。*

---

## 3. `dns/libdns/*` — 6 个独立重型子模块

每个重型云厂商均拥有独立 `go.mod`，不会污染主 `dns/libdns` 模块或轻量构建。接入时调用对应包的 `Register()`，再执行 `clibdns.RegisterAll(mgr)` 即可。

| 子模块 | 上游版本 | Go 版本 | 净增量 | 3p 运行包 | 别名 | 主要重依赖 |
| :--- | :--- | :--- | ---: | ---: | :--- | :--- |
| [`dns/libdns/oraclecloud`](libdns/oraclecloud) | [`libdns/oraclecloud`](https://github.com/libdns/oraclecloud) `v1.1.2` | `go 1.25.5` | **`+1.46 MiB`**（`+1,492.3 KB`） | 9 | `oci`, `oci_dns`, `oracle_cloud` | `oci-go-sdk/v65` |
| [`dns/libdns/linode`](libdns/linode) | [`libdns/linode`](https://github.com/libdns/linode) `v0.5.0` | `go 1.25.5` | **`+1.49 MiB`**（`+1,524.0 KB`） | 23 | `akamai_linode` | `linodego` + `resty/v2` |
| [`dns/libdns/netlify`](libdns/netlify) | [`libdns/netlify`](https://github.com/libdns/netlify) `v1.2.0` | `go 1.25.5` | **`+1.52 MiB`**（`+1,561.4 KB`） | 35 | — | `netlify/open-api/v2`（237 模块） |
| [`dns/libdns/azure`](libdns/azure) | [`libdns/azure`](https://github.com/libdns/azure) `v0.6.0` | `go 1.26.0` | **`+1.71 MiB`**（`+1,748.6 KB`） | 74 | `azure_dns`, `azuredns` | `azure-sdk-for-go`（`armdns`/`azidentity`） |
| [`dns/libdns/route53`](libdns/route53) | [`libdns/route53`](https://github.com/libdns/route53) `v1.6.3` | `go 1.25.5` | **`+3.41 MiB`**（`+3,488.5 KB`） | 103 | `aws_route53` | `aws-sdk-go-v2` |
| [`dns/libdns/googleclouddns`](libdns/googleclouddns) | [`libdns/googleclouddns`](https://github.com/libdns/googleclouddns) `v1.2.0` | `go 1.25.5` | **`+8.46 MiB`**（`+8,662.3 KB`） | 210 | `google_cloud_dns`, `gcloud` | `google.golang.org/api` + gRPC/OAuth2 |

---

## 4. `dns/lego` — 兼容层（`lego/v5 v5.10.3`）

模块路径：`github.com/fastabc/fastcert/dns/lego`（`go 1.26.0`）。  
上游 [`lego/v5`](https://github.com/go-acme/lego) `github.com/go-acme/lego/v5/providers/dns/*` 共包含 [**252 个 DNS 驱动包**](https://github.com/go-acme/lego/tree/master/providers/dns)。注意 `lego/v5` 全仓共用单一根 `go.mod`（依赖图共 539 个模块），即使只编译单个驱动仍会拉取该模块清单。

FastCert 提供三种构建模式：

1. **默认（无标签）：** 仅编译极简适配器（`WrapChallengeProvider`），零厂商 SDK 导入，`StandardDNSFactories()` 返回空 map。
2. **8 家精选工厂**（通过 `-tags lego_dns_curated` 开启；下表为独立单驱动实测净增量，不含其余 7 家）：

| 提供商 | 单驱动净增量 | StatefulOnly | 说明 |
| :--- | ---: | :---: | :--- |
| [`baiducloud`](https://github.com/go-acme/lego/tree/master/providers/dns/baiducloud) | `+0.84 MiB`（`+862.4 KB`） | 否 | 百度云 DNS（`libdns` 暂无对应包） |
| [`godaddyv3`](https://github.com/go-acme/lego/tree/master/providers/dns/godaddyv3) | `+1.04 MiB`（`+1,060.6 KB`） | 否 | 新项目建议优先用 `dns/libdns`（`+16.6 KB`） |
| [`cloudflare`](https://github.com/go-acme/lego/tree/master/providers/dns/cloudflare) | `+1.05 MiB`（`+1,077.7 KB`） | **是** | 建议优先用无状态的 `dns/libdns`（`+83.2 KB`） |
| [`tencentcloud`](https://github.com/go-acme/lego/tree/master/providers/dns/tencentcloud) | `+1.21 MiB`（`+1,237.8 KB`） | 否 | 新项目建议优先用 `dns/libdns`（`+33.0 KB`） |
| [`vultr`](https://github.com/go-acme/lego/tree/master/providers/dns/vultr) | `+1.39 MiB`（`+1,423.2 KB`） | 否 | Vultr DNS（`libdns/vultr` 尚未发布 `v1.x` tag） |
| [`namecheap`](https://github.com/go-acme/lego/tree/master/providers/dns/namecheap) | `+1.40 MiB`（`+1,437.4 KB`） | 否 | 新项目建议优先用 `dns/libdns`（`+168.6 KB`） |
| [`ibmcloud`](https://github.com/go-acme/lego/tree/master/providers/dns/ibmcloud) | `+2.31 MiB`（`+2,361.9 KB`） | 否 | IBM Cloud Internet Services DNS |
| [`alidns`](https://github.com/go-acme/lego/tree/master/providers/dns/alidns) | `+2.70 MiB`（`+2,762.5 KB`） | 否 | 新项目建议优先用 `dns/libdns`（`+82.1 KB`） |
| **8 家合计（`-tags lego_dns_curated`）** | **`+5.04 MiB`**（`+5,163.2 KB`） | — | `go.mod` 依赖图共 539 个模块 |

3. **扩展 252 家驱动**：使用 `-tags "lego_dnslight lego_dns_<name>"` 按需编译，或直接引入 `github.com/go-acme/lego/v5/providers/dns/<name>` 并用 `dnslego.WrapChallengeProvider` 适配。

---

## 选型建议

- **默认首选（体积最小、无状态多 SAN 安全）：** 使用 **`dns/libdns`**，按需开启 `-tags dns_<name>`（或 `-tags all_dns` 启用全部 31 家，净增仅 `+2.76 MiB`）。
- **AWS / GCP / Azure / OCI / Linode / Netlify：** 仅按需引入对应的隔离 **`dns/libdns/<cloud>`** 子模块。
- **`libdns v1.x` 尚未覆盖的长尾厂商（如 `baiducloud`、`ibmcloud`、`vultr` 等 252 家 `lego` 驱动）：** 使用 **`dns/lego`**（`WrapChallengeProvider` 或 `-tags "lego_dnslight lego_dns_<name>"`）。
- **极致受限或私有 DNS 协议：** 直接在根模块实现 **`fastcert.DNSProvider`**（`+0 KB`）。

未内置提供商的自定义注册代码示例详见根目录 [README.zh.md](../README.zh.md#添加自定义--未内置的-dns-01-提供商)。
