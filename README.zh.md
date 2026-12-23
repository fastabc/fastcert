# FastCert

[![Go Version](https://img.shields.io/badge/Go-1.25%2B-00ADD8?logo=go)](go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

FastCert 是一个模块化的 Go ACME 与 TLS 证书生命周期管理库。根模块**零第三方依赖**（仅依赖 Go 标准库与 `github.com/fastabc/fastkit`），协议签发器、DNS 传播探测、DNS-01 提供商、数据库驱动及端到端测试均以独立子模块隔离，按需引入。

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

## 模块布局

### 根模块（`github.com/fastabc/fastcert`，`go 1.25.0`，零第三方依赖）

| 包路径 | 职责 |
| --- | --- |
| `fastcert` | 核心 `Manager`、事务状态机、`Issuer`/`Session`/`Store`/`Sealer`/`Leaser`/`DNSProvider` SPI、`MemoryStore`、`FileStore`、`SecretBoxSealer`、HTTP-01 与 TLS-ALPN-01 |
| `tlsstore` | 无锁 SNI `Store`、原子 `Slot`、`FileWatcher`、`TicketKeySource`、`InstallACMEHandshake` |
| `ondemand` | Fail-closed On-Demand TLS `Controller` 与 SSRF 安全 `AskClient` |
| `publisher` | `VersionedPublisher` 与 `FlatPublisher` 原子落盘发布器 |
| `store/sql` | 零驱动加密 `database/sql` 账本、表结构迁移与 SQL `Leaser` |
| `webapi` | 可嵌入 `net/http` 管理 API 与 SSE 流处理器 |

### 可选独立子模块

| 子模块 | 用途 |
| --- | --- |
| `issuer/xacme` | 默认 ACME 签发器，基于 `golang.org/x/crypto/acme`（多 SAN、IP SAN、Profiles、EAB） |
| `issuer/lego` | 兼容 ACME 签发器，基于 `github.com/go-acme/lego/v5/acme/api` |
| `dns/prop` | 引擎无关 DNS-01 传播探测（`miekg/dns`，支持权威/递归/仅延迟模式） |
| `dns/libdns` | 轻量 `libdns` DNS-01 适配层及 31 家内置提供商（`cloudflare`、`alidns`、`tencentcloud`、`huaweicloud`、`volcengine`、`edgeone`、`westcn`、`porkbun`、`gandi`、`namecheap`、`namesilo`、`namedotcom`、`spaceship`、`vercel`、`bunny`、`desec`、`netcup`、`ionos`、`cloudns`、`he`、`easydns`、`digitalocean`、`hetzner`、`duckdns`、`dynv6`、`njalla`、`acmedns`、`rfc2136`、`powerdns`、`unifi`、`godaddy`） |
| `dns/libdns/route53` | 物理隔离的 AWS Route 53 `libdns` 提供商子模块 |
| `dns/libdns/googleclouddns` | 物理隔离的 Google Cloud DNS `libdns` 提供商子模块 |
| `dns/libdns/azure` | 物理隔离的 Azure DNS `libdns` 提供商子模块（`go 1.26.0`） |
| `dns/libdns/oraclecloud` | 物理隔离的 Oracle Cloud Infrastructure DNS `libdns` 提供商子模块 |
| `dns/libdns/linode` | 物理隔离的 Linode（Akamai Cloud）DNS `libdns` 提供商子模块 |
| `dns/libdns/netlify` | 物理隔离的 Netlify DNS `libdns` 提供商子模块 |
| `dns/lego` | 基于 `lego/v5` 的兼容 DNS-01 提供商适配层 |
| `store/sql/integration` | `store/sql` 的真实 SQLite 集成测试 |
| `test/pebble` | 嵌入式 Pebble v2 + 内存权威 DNS 端到端一致性测试套件 |

## 构建标签

- `dns/libdns`：通过 `-tags dns_<name>` 按需启用 31 家轻量厂商中的任意一家（如 `dns_cloudflare`、`dns_alidns`、`dns_huaweicloud`、`dns_volcengine`、`dns_porkbun`、`dns_rfc2136`），或使用 `-tags all_dns` 启用全部 31 家轻量厂商（`go 1.25.5`）。
- `dns/lego`：默认仅编译适配器（零厂商 SDK）；通过 `-tags lego_dns_curated` 开启 8 家精选提供商，或通过 `-tags "lego_dnslight lego_dns_<name>"` 按需启用 252 家扩展提供商。

完整的 `fastcert`、`dns/libdns` 与 `dns/lego` 支持列表及实测二进制体积对比详见 [dns/README.zh.md](dns/README.zh.md)。

## 安装

```sh
go get github.com/fastabc/fastcert
```

按需引入可选子模块：

```sh
go get github.com/fastabc/fastcert/issuer/xacme
go get github.com/fastabc/fastcert/dns/prop
go get github.com/fastabc/fastcert/dns/libdns
```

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
