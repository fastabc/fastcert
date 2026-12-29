# FastCert DNS-01 提供商支持矩阵与体积指南

本文档汇总 `fastcert` 根模块、`dns/prop`、`dns/libdns`（含物理隔离重型子模块）及 `dns/lego` 各自支持的 DNS-01 提供商与传播探测组件，并附实测剥离后二进制体积增量。

证书[标签](../docs/cookbook/management.zh.md#证书标签)是公开元数据，证书写入者可修改。DNS 凭据须单独存储，通过 `dns_credential_id` 引用。共享 Manager 的 HTTPS 证书源无需 DNS 构建标签。

> **测量口径：** Go 1.27.5、`darwin/arm64`、`go build -ldflags="-s -w"`，在调用链中实际引用 `Present`/`CleanUp` 或 `AppendRecords`/`DeleteRecords` 以防止死代码消除。全部增量均基于已链接 `net/http`、`crypto/tls`、`encoding/json` 与 `libdns v1.1.1` 的真实基线（`6.04 MiB`）计算。多厂商合并打包会复用标准库与 `miekg/dns`，实际总增量小于单项相加。

## 分层总览

| 模块 / 层级 | Go 版本 | 支持范围 | 实测净增量 | 依赖规模 |
| --- | :--- | :--- | :--- | :--- |
| `fastcert`（根 SPI） | `go 1.25.5` | `DNSProvider`、`DNSPropagator`、`DNSProviderDescriptor`、`BuildDNSTarget`、`DNS01Value` | **`+0 KB`** | 零第三方 DNS 依赖 |
| `dns/prop` | `go 1.26.0` | 引擎无关 TXT 传播探测（`authoritative_only`、`authoritative_and_recursive`、`delay_only`） | **`+845.5 KB`**（`+0.83 MiB`） | 13 个模块（[`miekg/dns`](https://github.com/miekg/dns)） |
| `dns/libdns` | `go 1.26.0` | **26 家轻量提供商**（`-tags all_dns` 或 `-tags dns_<name>`） | 单家：**`+0.5 KB ~ +711.2 KB`**<br>全部 26 家：**`+1.82 MiB`** | 20/26 为**零**三方运行包（合计 51 模块，[`libdns`](https://github.com/libdns)） |
| `dns/libdns/<cloud>` | `go 1.26.0` | **6 个独立重型子模块**（`oraclecloud`、`linode`、`netlify`、`azure`、`route53`、`googleclouddns`） | 单家：**`+1.46 MiB ~ +8.46 MiB`** | 独立 `go.mod` 物理隔离 |
| `dns/lego` | `go 1.26.0` | 默认仅适配器（零厂商 SDK）；**8 家精选**（`-tags lego_dns_curated`）+ **252 家扩展**（`-tags "lego_dnslight lego_dns_<name>"`） | 单驱动隔离：**`+0.84 MiB ~ +2.70 MiB`**<br>精选 8 家合计：**`+5.04 MiB`** | [`lego/v5`](https://github.com/go-acme/lego) 依赖图共 539 模块 |

## 同名提供商体积直比（`dns/libdns` vs `dns/lego`）

| 提供商 | `dns/libdns` 净增量 | `dns/lego` 单驱动净增量 | 使用 `libdns` 节省倍数 |
| :--- | ---: | ---: | :--- |
| `godaddy` / `godaddyv3` | **`+16.6 KB`** | `+1.04 MiB`（`+1,060.6 KB`） | 约 **64×** 更小 |
| `tencentcloud` | **`+33.0 KB`** | `+1.21 MiB`（`+1,237.8 KB`） | 约 **37×** 更小 |
| `alidns` | **`+82.1 KB`** | `+2.70 MiB`（`+2,762.5 KB`） | 约 **34×** 更小 |
| `cloudflare` | **`+83.2 KB`**（无状态） | `+1.05 MiB`（`+1,077.7 KB`，`StatefulOnly`） | 约 **13×** 更小 |
| `namecheap` | **`+168.6 KB`** | `+1.40 MiB`（`+1,437.4 KB`） | 约 **8.5×** 更小 |
| 默认合集 | 26 家合计 **`+1.82 MiB`** | 精选 8 家合计 **`+5.04 MiB`** | 超 3 倍厂商数，体积仅约 36% |

以下体积、导入数量为历史单驱动隔离测量，用于选型对比，实际体积取决于所选模块和编译参数。v0.3.5 依赖更新至 miekg/dns v1.1.74、OracleCloud v1.2.0；版本/体积列保留原始测量值，当前 Go floor 以 go.mod 为准。

---

使用腾讯云 DNSPod（`tencentcloud`，别名 `tencent_cloud`、`dnspod`）时，内置适配器在准备目标和写入 TXT 时将 TTL 下限设为 600 秒。更大的 TTL 保持不变。TTL 与传播探测的超时时间相互独立。

Google Cloud DNS 只接受**服务账号 JSON 内容**（不接受任意宿主文件路径），或空凭据以使用 Application Default Credentials（ADC）。隔离驱动在每次同步操作期间用仅所有者可读写的短期文件桥接上游接口，返回时清理。进程被强制终止仍可能留下临时文件，应使用受保护的运行时临时目录。上游的后台 zone discovery 暂不能保证取消。

v0.3.7 将描述符的 `RequiresZone`（JSON `requires_zone`）和 `AutoZone`（JSON `auto_zone`）分开表达：libdns 实际写入必须有权威区，但未显式配置时可自动发现。六个独立云驱动的描述符与注册表统一。acme-dns 与 DuckDNS 因厂商自身的路由语义不能由 SOA 安全推断，保留显式 Zone 模式。无写入的预检逐域名展示挑战记录和解析出的权威区；发现错误时提示手工指定。显式 Zone/CNAME 委托优先，不靠截取最后两段猜测，发现权威区也不等同于已验证写权限。

## 1. `fastcert` 根模块 SPI（零依赖自定义提供商）

根模块（`github.com/fastabc/fastcert`）不内置任何 DNS 厂商 SDK（`+0 KB`），仅提供抽象接口与辅助函数：

- `fastcert.DNSProvider`（`Present`、`CleanUp`）
- 可选扩展接口：`DNSCleanupProvider`、`DNSStatefulProvider`、`DNSPropagationProvider`、`DNSPropagator`
- 注册与工具：`Manager.RegisterDNSProvider`（原子注册工厂与描述）、`Manager.RegisterDNSProviderFactory`、`Manager.RegisterDNSProviderDescriptor`、`BuildDNSTarget`、`DNS01Value`

适合已有自研 HTTP DNS 客户端、追求极致二进制体积与零外部依赖的场景。

`Manager.Recover` 跳过所有节点上尚未到期的活动操作。本机操作到期后也会失去执行权。若多个清理事务发生冲突，只有成功提交认领记录的一方可以调用驱动。Present 前持久化 pending，随后成功为 cleaned、失败为 cleanup_pending。仅经明确验证的精确且幂等删除器可跨进程按退避重试，必须匹配原厂商、凭据 revision/身份与保存的实际 FQDN/zone/value，并持有条件认领。原进程依赖、历史不完整、凭据删除或替换均显式保留为人工清理；不会为此持久化 token/keyAuth，也不会整组删除 TXT。实现 RecordDeleter 不自动等于允许恢复重试。

---

## 2. `dns/libdns` — 26 家内置轻量提供商

模块路径：`github.com/fastabc/fastcert/dns/libdns`（`go 1.26.0`）。
构建标签：`-tags dns_<name>` 按需编译单家，或 `-tags all_dns` 启用全部 26 家（合并净增 **`+1.82 MiB`**）。  
适配器使用 `RecordAppender` / `RecordDeleter`，操作单个确切 TXT 值而非整个记录组。证书 Zone 留空即自动发现，也可用 `dns_zone` / CLI `--dns.zone` 或 adapter `WithZone` 显式指定实际权威区。Manager 在写入前保存解析得到的确切记录。直接使用适配器的宿主须保留 `PrepareTarget(ctx, target)` 返回值用于 Present 和 CleanUp；清理绝不重新发现目标。目前仅 RFC 2136 构造器显式启用跨进程精确清理：固定版本驱动在本地 TSIG 权威 DNS 夹具中验证了按 TXT 值删除且保留同名其他值。Cloudflare、腾讯云等不能因实现相同接口而获得这项资格；宿主核实驱动真正精确、幂等删除和正确报错后方可显式 `WithExactCleanup()`。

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
| 20 | [`cloudns`](https://github.com/libdns/cloudns) | `dns_cloudns` | `v1.2.0` | `+98.6 KB` | 0 | — |
| 21 | [`edgeone`](https://github.com/libdns/edgeone) | `dns_edgeone` | `v1.0.3` | `+130.8 KB` | 6 | `tencent_edgeone`, `edge_one` |
| 22 | [`powerdns`](https://github.com/libdns/powerdns) | `dns_powerdns` | `v0.1.4` | `+149.9 KB` | 7 | `pdns` |
| 23 | [`namecheap`](https://github.com/libdns/namecheap) | `dns_namecheap` | `v1.0.0` | `+168.6 KB` | 0 | — |
| 24 | [`westcn`](https://github.com/libdns/westcn) | `dns_westcn` | `v1.0.2` | `+212.5 KB` | 5 | `west_cn`, `west` |
| 25 | [`duckdns`](https://github.com/libdns/duckdns) | `dns_duckdns` | `v0.3.0` | `+236.7 KB` | 8 | `duck_dns` |
| 26 | [`rfc2136`](https://github.com/libdns/rfc2136) | `dns_rfc2136` | `v1.0.1` | `+711.2 KB`* | 7 | `bind`, `tsig` |

*\* 若已通过 `dns/prop` 或 `duckdns` 链接了 `miekg/dns`，启用 `rfc2136` 的边际增量仅约 `+40 KB`。*

> **默认未内置（可按根目录示例用 `clibdns.NewProvider` 按需接入）：** [`desec`](https://github.com/libdns/desec)（`+98.5 KB`）、[`njalla`](https://github.com/libdns/njalla)（`+115.8 KB`）、[`bunny`](https://github.com/libdns/bunny)（`+162.9 KB`）、[`namedotcom`](https://github.com/libdns/namedotcom)（`+314.2 KB`）、[`digitalocean`](https://github.com/libdns/digitalocean)（`+814.8 KB`）。

---

## 3. `dns/libdns/*` — 6 个独立重型子模块

每个重型云厂商均拥有独立 `go.mod`，不会污染主 `dns/libdns` 模块或轻量构建。接入时调用对应包的 `Register()`，再执行 `clibdns.RegisterAll(mgr)` 即可。

| 子模块 | 上游版本 | Go 版本 | 净增量 | 3p 运行包 | 别名 | 主要重依赖 |
| :--- | :--- | :--- | ---: | ---: | :--- | :--- |
| [`dns/libdns/oraclecloud`](libdns/oraclecloud) | [`libdns/oraclecloud`](https://github.com/libdns/oraclecloud) `v1.1.2` | `go 1.26.0` | **`+1.46 MiB`**（`+1,492.3 KB`） | 9 | `oci`, `oci_dns`, `oracle_cloud` | `oci-go-sdk/v65` |
| [`dns/libdns/linode`](libdns/linode) | [`libdns/linode`](https://github.com/libdns/linode) `v0.5.0` | `go 1.26.0` | **`+1.49 MiB`**（`+1,524.0 KB`） | 23 | `akamai_linode` | `linodego` + `resty/v2` |
| [`dns/libdns/netlify`](libdns/netlify) | [`libdns/netlify`](https://github.com/libdns/netlify) `v1.2.0` | `go 1.26.0` | **`+1.52 MiB`**（`+1,561.4 KB`） | 35 | — | `netlify/open-api/v2`（237 模块） |
| [`dns/libdns/azure`](libdns/azure) | [`libdns/azure`](https://github.com/libdns/azure) `v0.6.0` | `go 1.26.0` | **`+1.71 MiB`**（`+1,748.6 KB`） | 74 | `azure_dns`, `azuredns` | `azure-sdk-for-go`（`armdns`/`azidentity`） |
| [`dns/libdns/route53`](libdns/route53) | [`libdns/route53`](https://github.com/libdns/route53) `v1.6.3` | `go 1.26.0` | **`+3.41 MiB`**（`+3,488.5 KB`） | 103 | `aws_route53` | `aws-sdk-go-v2` |
| [`dns/libdns/googleclouddns`](libdns/googleclouddns) | [`libdns/googleclouddns`](https://github.com/libdns/googleclouddns) `v1.2.0` | `go 1.26.0` | **`+8.46 MiB`**（`+8,662.3 KB`） | 210 | `google_cloud_dns`, `gcloud` | `google.golang.org/api` + gRPC/OAuth2 |

---

## 4. `dns/lego` — 兼容层（`lego/v5 v5.10.3`）

模块路径：`github.com/fastabc/fastcert/dns/lego`（`go 1.26.0`）。
上游 [`lego/v5`](https://github.com/go-acme/lego) `github.com/go-acme/lego/v5/providers/dns/*` 共包含 [**252 个 DNS 驱动包**](https://github.com/go-acme/lego/tree/master/providers/dns)。注意 `lego/v5` 全仓共用单一根 `go.mod`（依赖图共 539 个模块），即使只编译单个驱动仍会拉取该模块清单。

FastCert 提供三种构建模式：

1. **默认（无标签）：** 仅编译极简适配器（`WrapChallengeProvider`），零厂商 SDK 导入，`StandardDNSFactories()` 返回空 map。

`StandardDNSFactories` 属于环境变量型工厂，收到非空显式凭据 map 时明确拒绝，而不是静默忽略。宿主管理或租户独立凭据应使用对应驱动的 `NewDNSProviderConfig` 构造后交给 `WrapChallengeProvider`（见下方显式配置示例）。
2. **8 家精选工厂**（通过 `-tags lego_dns_curated` 开启；下表为独立单驱动实测净增量，不含其余 7 家）：

| 提供商 | 单驱动净增量 | 原进程绑定清理 | 说明 |
| :--- | ---: | :---: | :--- |
| [`baiducloud`](https://github.com/go-acme/lego/tree/master/providers/dns/baiducloud) | `+0.84 MiB`（`+862.4 KB`） | 是 | 百度云 DNS（`libdns` 暂无对应包） |
| [`godaddyv3`](https://github.com/go-acme/lego/tree/master/providers/dns/godaddyv3) | `+1.04 MiB`（`+1,060.6 KB`） | 是 | 新项目建议优先用 `dns/libdns`（`+16.6 KB`） |
| [`cloudflare`](https://github.com/go-acme/lego/tree/master/providers/dns/cloudflare) | `+1.05 MiB`（`+1,077.7 KB`） | 是 | 建议优先用无状态的 `dns/libdns`（`+83.2 KB`） |
| [`tencentcloud`](https://github.com/go-acme/lego/tree/master/providers/dns/tencentcloud) | `+1.21 MiB`（`+1,237.8 KB`） | 是 | 新项目建议优先用 `dns/libdns`（`+33.0 KB`） |
| [`vultr`](https://github.com/go-acme/lego/tree/master/providers/dns/vultr) | `+1.39 MiB`（`+1,423.2 KB`） | 是 | Vultr DNS（`libdns/vultr` 尚未发布 `v1.x` tag） |
| [`namecheap`](https://github.com/go-acme/lego/tree/master/providers/dns/namecheap) | `+1.40 MiB`（`+1,437.4 KB`） | 是 | 新项目建议优先用 `dns/libdns`（`+168.6 KB`） |
| [`ibmcloud`](https://github.com/go-acme/lego/tree/master/providers/dns/ibmcloud) | `+2.31 MiB`（`+2,361.9 KB`） | 是 | IBM Cloud Internet Services DNS |
| [`alidns`](https://github.com/go-acme/lego/tree/master/providers/dns/alidns) | `+2.70 MiB`（`+2,762.5 KB`） | 是 | 新项目建议优先用 `dns/libdns`（`+82.1 KB`） |
| **8 家合计（`-tags lego_dns_curated`）** | **`+5.04 MiB`**（`+5,163.2 KB`） | — | `go.mod` 依赖图共 539 个模块 |

3. **扩展 252 家驱动**：使用 `-tags "lego_dnslight lego_dns_<name>"` 按需编译，或直接引入 `github.com/go-acme/lego/v5/providers/dns/<name>` 并用 `dnslego.WrapChallengeProvider` 适配。

---

## 选型建议

- **默认首选（体积最小、精确值多 SAN 操作）：** 使用 **`dns/libdns`**，按需开启 `-tags dns_<name>`（或 `-tags all_dns` 启用全部 26 家，净增仅 `+1.82 MiB`）。
- **AWS / GCP / Azure / OCI / Linode / Netlify：** 仅按需引入对应的隔离 **`dns/libdns/<cloud>`** 子模块。
- **`libdns v1.x` 尚未覆盖的长尾厂商（如 `baiducloud`、`ibmcloud`、`vultr` 等 252 家 `lego` 驱动）：** 使用 **`dns/lego`**（`WrapChallengeProvider` 或 `-tags "lego_dnslight lego_dns_<name>"`）。
- **极致受限或私有 DNS 协议：** 直接在根模块实现 **`fastcert.DNSProvider`**（`+0 KB`）。

未内置提供商的自定义注册示例见下文。

原生管理 `GET /dns/providers` 返回已注册定义、available/schema_known 及安全表单元数据；新增自定义定义无需前端改硬编码厂商列表。 `RegisterDNSProvider` 同时注册工厂及描述，凭据服务端验证使用同一 schema。仅注册工厂时显式使用通用键值输入，无真实凭据出现在描述中。轻量聚合定义与带标签定义单一来源，`go -C dns/libdns run ./internal/genall -check` 校验生成一致性；`dns/libdns/all.Register()`、`RegisterAll(mgr)` 的错误须处理。lego wrapper 一律按原进程绑定恢复清理，不因上游声称无状态就假定安全。

---

## 添加自定义 / 未内置的 DNS-01 提供商

对于 `dns/libdns` 或 `dns/lego` 未内置的厂商，可在应用启动时直接注册，无需修改 FastCert 源码。

**自定义适配器升级：** 原不带 Context 的 `DNSCleanupProvider.PrepareTarget(target)` 现在须接受 `context.Context`，建议保留编译期接口断言。若自定义驱动不能安全自动发现，则使用 `WithExplicitZone()` 与原始描述符（`RequiresZone: true, AutoZone: false`）。

宿主使用 split DNS 时，可通过 `clibdns.WithZoneResolver` 注入可信、支持 context 的解析器，返回已验证的权威区。默认只使用系统配置的递归 DNS，不回退到公共 DNS；平台无法获得适用递归解析器时请显式指定。已有 CNAME 委托须配置目标：自动发现不会跟随未配置的 CNAME，也不会改变实际记录名。对于支持 `ZoneLister` 的驱动，自动发现会确认该 Zone 出现在只读列表中，但这并不证明写权限。凭据无列举权限或厂商列表分页不完整时，显式指定 Zone 即可避免依赖列表。宿主固定 `WithZone` 默认值优先于自动发现，证书显式 Zone 优先于宿主默认值。

### 方式一：接入任意 `libdns v1.x` 提供商

在业务模块中引入对应驱动（例如 `github.com/libdns/ovh`），使用 `clibdns.NewProvider` 包装后向 `Manager` 同时注册工厂和表单描述。描述供原生 UI/服务端验证共用；适配器默认自动发现权威 Zone，也允许证书配置或 `WithZone` 显式覆盖，不猜测最后两段：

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

若使用 FastCert 物理隔离的云厂商子模块（如 `dns/libdns/route53`、`dns/libdns/azure`），直接调用其 `Register()` 后再执行 `clibdns.RegisterAll(mgr)` 即可：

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

### 方式二：接入任意 `lego/v5` 提供商

引入 `github.com/go-acme/lego/v5/providers/dns/<name>` 下的任意驱动，优先使用 `NewDNSProviderConfig` 显式注入凭据（避免依赖进程级环境变量），再用 `dnslego.WrapChallengeProvider` 适配：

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

> **提示：** lego adapter 的恢复清理按原进程绑定处理，账本不会重构 token/key authorization 或厂商内存状态。重启后的精确幂等删除必须由已验证驱动显式声明，并匹配原凭据身份和持久化的实际记录与 zone；否则中断记录可见且需人工清理，禁止按整组 TXT 删除。

### 方式三：零依赖直接实现 `fastcert.DNSProvider`

若不想引入任何外部 DNS 依赖，直接实现 `Present(ctx context.Context, target fastcert.DNSTarget) error` 与 `CleanUp(ctx context.Context, target fastcert.DNSTarget) error`，并通过 `mgr.RegisterDNSProviderFactory` 注册工厂即可。
