# FastCert

[English](README.md) · 中文

[![Go Version](https://img.shields.io/badge/Go-1.25%2B-00ADD8?logo=go)](go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

FastCert 是一个模块化的 Go ACME 与 TLS 证书生命周期管理库。根模块**零第三方依赖**（仅依赖 Go 标准库与 `github.com/fastabc/fastkit`），协议签发器、DNS 传播探测、DNS-01 提供商、数据库驱动及端到端测试均以独立子模块隔离，按需引入。

管理 API 的 `POST /certificates/{id}/issue` 返回 **202** 与持久化的 `operation_id`；通过 `GET /certificates/{id}/runs/{runId}` 或其 `/events` 流确认结果，断流不表示成功。`Manager.Issue` 仍为同步接口。设置的 `default_eab` 与证书的 `eab` 在读取时只暴露 `kid`、`configured`。写入时省略即保留，传 `{"action":"replace","kid":"…","hmac_key":"…"}` 替换，传 `{"action":"clear"}` 清空。 替换与清空分别还需 `settings.eab.write` 或 `certificates.eab.write`；若注入审计钩子，则审计受理成功才写入。

## 核心特性

- **崩溃安全的事务状态机**：向 CA 下单前持久化 `Order.Ordering` 检查点，避免崩溃后盲目重复下单（`order_unconfirmed`）；部署失败保留候选证书以便原地重试；仅在收到严格匹配的 `DeployReceipt` 后原子采纳。
- **原生多 SAN 与 RFC 8738 公网 IP 证书**：单笔订单原生支持根域 + 通配符组合 DNS SAN、公网 IP SAN 以及 ACME Issuance Profile（`auto`、`shortlived`、`tlsserver`）。
- **纯标准库 TLS-ALPN-01 与共享存储 HTTP-01**：内置 RFC 8737/8738 验证证书构造（支持 IP 反向 `.in-addr.arpa` / `.ip6.arpa` SNI）与严格 HTTP-01 处理器，不依赖任何外部 ACME 库。
- **无锁运行期 SNI 路由（`tlsstore`）**：基于 `atomic.Pointer` 的不可变 `exact`/`wildcard`/`ip` 快照、`Slot` 校验与回滚闭包、文件轮询热加载及 TLS Session Ticket 密钥轮换。
- **安全可控的 On-Demand TLS（`ondemand`）**：默认 fail-closed 准入守卫（白名单域名 / SSRF 安全 `ask_url`）、Singleflight 并发去重、有界负缓存与令牌桶限流。
- **原子发布器（`publisher`）**：支持不可变版本化软链切换（`versions/<gen>-<sha>/` + `current`）与扁平暂存回滚（`fullchain.pem`/`privkey.pem`/`revision`），内置 fail-closed 审计钩子且禁止执行 shell。
- **零驱动 SQL 账本（`store/sql`）**：纯 `database/sql` 事务型加密存储，支持无变更零解密的 SHA-256 `ListMeta` 水位同步、256 桶写事务互斥栅栏及可选 SQL 分布式选主。
- **可嵌入 HTTP API（`webapi`）**：纯 `net/http` 提供证书 CRUD、签发/取消/发布触发、预检、Step-Up/审计门禁私钥导出及 SSE 运行日志流。
- **脱敏诊断与 SSRF 防护**：自动剥离诊断详情中的凭据、令牌、PEM 块与查询参数，出站 CA/准入请求统一走 SSRF 安全传输层。

单个域名或 IP 可用 `tlsstore.NewServingFileSource` 加载已有证书，无需签发器或 CA 账号。用 `CertPath`、`KeyPath` 指向同目录的两个绝对路径常规文件；原子轮换时将 `RootDir` 指向稳定目录，用其内部的相对软链 `current -> versions/<id>` 发布。发布目录仅由可信运维维护；Unix 私钥权限用 0600（可信服务组可用 0640），其他平台配置等效 ACL。初始证书必须通过系统根或指定根池的链、服务端用途与 SAN 校验。调用 `Start(ctx)` 开启热加载，挂接 `GetCertificate` 和 `Ready`，退出时调用 `Stop()`。新版本异常会保留最后可用证书；其验证链中的任一证书过期后，新完整握手将被拒绝。若恢复会话也须执行相同门禁，宿主应禁用 Session Ticket 或配置单独的会话恢复校验。

## 模块布局

### 根模块（`github.com/fastabc/fastcert`，`go 1.25.0`，零第三方依赖）

| 包路径 | 职责 |
| --- | --- |
| `fastcert` | 核心 `Manager`、事务状态机、`Issuer`/`Session`/`Store`/`Sealer`/`Leaser`/`DNSProvider` SPI、`MemoryStore`、`FileStore`、`SecretBoxSealer`、HTTP-01 与 TLS-ALPN-01 |
| `tlsstore` | 无锁 SNI `Store`、原子 `Slot`、`FileWatcher`、严格校验的 `ServingFileSource`、`TicketKeySource`、`InstallACMEHandshake` |
| `ondemand` | Fail-closed On-Demand TLS `Controller` 与 SSRF 安全 `AskClient` |
| `publisher` | `VersionedPublisher` 与 `FlatPublisher` 原子落盘发布器 |
| `store/sql` | 零驱动加密 `database/sql` 账本、表结构迁移与 SQL `Leaser` |
| `webapi` | 可嵌入 `net/http` 管理 API 与 SSE 流处理器 |

### 可选独立子模块

| 子模块 | 用途 |
| --- | --- |
| [`https`](https/README.zh.md) | 可选显式 Origin 白名单 HTTPS 运行时：受信任反代、证书文件校验热加载、可选内嵌 ACME 签发续签 |
| `issuer/xacme` | 默认 ACME 签发器，基于 `golang.org/x/crypto/acme`（多 SAN、IP SAN、Profiles、EAB） |
| `issuer/lego` | 兼容 ACME 签发器，基于 `github.com/go-acme/lego/v5/acme/api` |
| `dns/prop` | 引擎无关 DNS-01 传播探测（`miekg/dns`，支持权威/递归/仅延迟模式） |
| `dns/libdns` | 轻量 `libdns` DNS-01 适配层及 26 家内置提供商（`cloudflare`、`alidns`、`tencentcloud`、`huaweicloud`、`volcengine`、`edgeone`、`westcn`、`porkbun`、`gandi`、`namecheap`、`namesilo`、`spaceship`、`vercel`、`netcup`、`ionos`、`cloudns`、`he`、`easydns`、`hetzner`、`duckdns`、`dynv6`、`acmedns`、`rfc2136`、`powerdns`、`unifi`、`godaddy`） |
| `dns/libdns/route53` | 物理隔离的 AWS Route 53 `libdns` 提供商子模块 |
| `dns/libdns/googleclouddns` | 物理隔离的 Google Cloud DNS `libdns` 提供商子模块 |
| `dns/libdns/azure` | 物理隔离的 Azure DNS `libdns` 提供商子模块（`go 1.26.0`） |
| `dns/libdns/oraclecloud` | 物理隔离的 Oracle Cloud Infrastructure DNS `libdns` 提供商子模块 |
| `dns/libdns/linode` | 物理隔离的 Linode（Akamai Cloud）DNS `libdns` 提供商子模块 |
| `dns/libdns/netlify` | 物理隔离的 Netlify DNS `libdns` 提供商子模块 |
| `dns/lego` | 基于 `lego/v5` 的兼容 DNS-01 提供商适配层 |
| `cmd/fastcert` | 类 `lego` 独立命令行工具，基于 `fastconf v1.9.0`（支持配置文件 / `.env` `export` / 进程 env / 参数分层、密钥脱敏、内置全部 32 家 `libdns` 提供商 + `manual`，默认 `lego` 落盘布局并支持 `flat`/`versioned`） |
| `store/sql/integration` | `store/sql` 的真实 SQLite 集成测试 |
| `test/pebble` | 嵌入式 Pebble v2 + 内存权威 DNS 端到端一致性测试套件 |

普通 HTTPS 服务建议使用[HTTPS 运行时指南](https/README.zh.md)，避免应用自行拼接 TLS、证书轮换、ACME 与关闭流程；根模块不依赖该可选模块。

## 构建标签

- `https`：默认反代/文件；`-tags fastcert_acme` 加入签发及续签。DNS-01 按需加入 `dns_cloudflare` 和/或 `dns_tencentcloud`。

- `dns/libdns`：通过 `-tags dns_<name>` 按需启用 26 家轻量厂商中的任意一家（如 `dns_cloudflare`、`dns_alidns`、`dns_huaweicloud`、`dns_volcengine`、`dns_porkbun`、`dns_rfc2136`），使用 `-tags all_dns` 启用全部 26 家，或导入 `dns/libdns/all` 无标签直接注册全部 26 家（`go 1.25.5`）。
- `cmd/fastcert`：默认内置全部 32 家 `libdns` 厂商（26 轻量 + 6 云子模块）；传入 `-tags fastcert_lite` 可构建仅含 26 家轻量厂商的极简二进制。
- `dns/lego`：默认仅编译适配器（零厂商 SDK）；通过 `-tags lego_dns_curated` 开启 8 家精选提供商，或通过 `-tags "lego_dnslight lego_dns_<name>"` 按需启用 252 家扩展提供商。

完整的 `fastcert`、`dns/libdns` 与 `dns/lego` 支持列表及实测二进制体积对比详见 [dns/README.zh.md](dns/README.zh.md)。

## 安装

```sh
go get github.com/fastabc/fastcert
```

按需引入可选子模块：

```sh
go get github.com/fastabc/fastcert/https
go get github.com/fastabc/fastcert/issuer/xacme
go get github.com/fastabc/fastcert/dns/prop
go get github.com/fastabc/fastcert/dns/libdns
```

## 命令行工具（`cmd/fastcert`）

FastCert 提供独立的类 `lego` 命令行子模块（[`cmd/fastcert`](cmd/fastcert/README.zh.md)），基于 [`fastconf`](https://github.com/fastabc/fastconf)（`v1.9.0`）构建。一期内置全部 **32 家无状态 `libdns` 提供商**（26 家轻量 + 6 家云子模块）与交互式 `manual` 模式，**默认采用 `lego` 输出布局**（`<path>/certificates/<domain>.{crt,key,issuer.crt,json}`），并支持 `--layout flat` 与 `--layout versioned`。

**核心亮点：**
- **基于 `fastconf` 的四层配置合并**：`fastcert.yaml/.toml/.json` → `.env`（原生支持 `export KEY=VALUE` 语法）→ 进程环境变量（不调用 `os.Setenv`）→ 显式 CLI 参数；支持 `${VAR}` 插值，并在 `config dump` / `config explain` 中自动脱敏密钥。
- **贴近 `lego` 的命令体验**：兼容前置/后置参数顺序（`fastcert --dns cf -d example.com run` 与 `fastcert run --dns cf -d example.com` 均可），内置 `--http`、`--tls`、`--ip`、`--ca selfsigned`，以及 `.env` 模板与 shell 变量导出（`fastcert dns env <provider>`、`eval "$(fastcert env <id>)"`）。
- **崩溃安全生命周期**：内置 `preflight` 签发前预检、原子落盘与 `DeployReceipt` 校验、`reset` 状态恢复及可选静态加密账本（`--sealer-key-env` / `--sealer-key-file`）。

```sh
# 免编译一键安装（从 GitHub Releases 下载并校验 SHA-256；加 `-- --lite` 安装 26 家轻量版）
curl -fsSL https://raw.githubusercontent.com/fastabc/fastcert/master/get.sh | sh

# 或从源码构建（默认内置全部 32 家 libdns；加 -tags fastcert_lite 仅编入 26 家轻量厂商）
make build-cli

# 1. 为任意 libdns 厂商导出可直接编辑的 .env 模板
fastcert dns env cloudflare >> .env

# 2. 通过 DNS-01 申请泛域名证书（自动加载 .env 与环境变量）
fastcert run -m ops@example.com -d example.com -d '*.example.com' --dns cloudflare

# 3. 兼容 lego 参数顺序、独立 HTTP-01 / TLS-ALPN-01、公网 IP 证书与离线自签名
fastcert -m ops@example.com -d example.com --http run
fastcert run -m ops@example.com -d example.com --tls
fastcert run -m ops@example.com --ip 203.0.113.10 --http --profile shortlived
fastcert run --ca selfsigned -d localhost --ip 127.0.0.1

# 4. 签发前预检、自动续期、查看脱敏配置溯源、导出路径变量供脚本 eval
fastcert preflight -d example.com -d '*.example.com' --dns cloudflare
fastcert renew --days 30
fastcert config explain dns_creds.cloudflare.api_token
eval "$(fastcert env example.com)"
```

完整命令、环境变量与 32 家提供商说明详见 [cmd/fastcert/README.zh.md](cmd/fastcert/README.zh.md)（[English](cmd/fastcert/README.md)）。

## 快速开始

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

### 续期与签发恢复

- 后台调度器、`Manager.RenewDue` 和 `POST /certificates/renew-due` 仅处理同时启用 `enabled` 和 `auto_renew` 的到期记录。Web API 创建或替换配置时，省略 `auto_renew` 默认为 `false`。升级时请核对已有记录。仍可用 `Issue` 手动签发。
- `IssueAsync` 在新运行落盘后返回 ID，受理失败直接返回错误。同一证书的并发签发以及 `Shutdown` 后的新请求返回 `ErrConflict`（HTTP 409）。`Shutdown` 先取消活动运行，再等待退出。
- `Recover` 跳过本机活动运行和未到截止时间的远端运行。默认截止时间为启动后 15 分钟。恢复时，未确认的订单进入 `unknown`，其他中断记录标记为 `interrupted`。已生成的候选证书保留用于重试部署。无法取得对应私钥的已生效订单返回 `order_invalid`。
- `RunBroker` 对每次运行最多回放 64 条事件，超过 256 个运行时优先淘汰最早的非活动运行。持久化历史通过 `ListRuns` 查询。
- `Issue` 返回值和运行历史均隐藏私钥。私钥导出接口 `POST /certificates/{id}/export-key` 必须通过宿主配置的 `webapi.Config.StepUpHook`，未配置时返回 HTTP 403。宿主可另行配置审计钩子。

## 添加自定义 / 未内置的 DNS-01 提供商

对于 `dns/libdns` 或 `dns/lego` 未内置的厂商，可在应用启动时直接注册，无需修改 FastCert 源码。

### 方式一：接入任意 `libdns v1.x` 提供商

在业务模块中引入对应驱动（例如 `github.com/libdns/ovh`），使用 `clibdns.NewProvider` 包装后向 `Manager` 注册工厂与可选的表单描述：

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

若使用 FastCert 物理隔离的云厂商子模块（如 `dns/libdns/route53`、`dns/libdns/azure`），直接调用其 `Register()` 后再执行 `clibdns.RegisterAll(mgr)` 即可：

```go
route53.Register()
azure.Register()
clibdns.RegisterAll(mgr)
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
		return dnslego.WrapChallengeProvider("dnsmadeeasy", p), nil
	}
	if err := mgr.RegisterDNSProvider(desc.Name, factory); err != nil {
		return err
	}
	return mgr.RegisterDNSDescriptor(desc)
}
```

> **提示：** 若某个 `lego` 驱动仅在进程内存中保存已创建的 TXT 记录 ID（例如 `cloudflare`），请在自定义包装层实现 `StatefulOnly() bool { return true }`，以便崩溃恢复阶段将其安全标记为 `cleanup_pending`。

### 方式三：零依赖直接实现 `fastcert.DNSProvider`

若不想引入任何外部 DNS 依赖，直接实现 `Present(ctx context.Context, target fastcert.DNSTarget) error` 与 `CleanUp(ctx context.Context, target fastcert.DNSTarget) error`，并通过 `mgr.RegisterDNSProvider` 注册工厂即可。

## 开发与测试

```sh
make check-zero-deps   # 验证根模块零第三方依赖
make test-root         # 对根模块执行 vet 与 -race 测试
make test-submodules   # 对全部子模块执行 vet 与 -race 测试（含 dns/libdns -tags all_dns）
make test-pebble       # 运行嵌入式 Pebble v2 端到端一致性测试
make test-all          # 运行根模块与全部子模块测试
make bench             # 运行基准测试并输出内存分配统计
```

## 许可证

MIT — 详见 [LICENSE](LICENSE)。
