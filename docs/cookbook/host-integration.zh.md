# 宿主接入手册

[English](host-integration.md) · 中文 · [Cookbook](README.zh.md) · [FastCert](../../README.zh.md)

FastCert 是嵌入式证书生命周期库，可以不依赖独立 Worker 或外部调度器，完成初始签发与自动续期。选型时分开考虑三件事：谁终止 TLS、谁负责签发、证书如何到达服务进程。

以下地址和域名均为示例，须替换为宿主有权管理的值并验证路由。不要仅为了验证代码装配或配置语法，就使用公开 CA 或实际 DNS 凭据发起签发。

## 1. 接入方式选择

| 接入方式 | 自动初始签发 | 自动续签 | 新证书如何载入 |
| --- | --- | --- | --- |
| `https` / `proxy` | 否 | 否 | 可信外部网关管理证书，宿主只监听回环 HTTP |
| `https` / `files` 或 `tlsstore.ServingFileSource` | 否 | 否 | 启动读取并验证现有 PEM，默认每 10 min 轮询 |
| `https` / `external` | 宿主 Manager | 宿主 Manager | [共享 Manager](../../https/README.zh.md#共享-manager) 读取当前已采纳快照 |
| `https` / `acme` | 启动立即异步扫描 | 每 5 min 扫描 | 每个域名自动采纳至验证后的内存证书槽位 |
| 根模块 `fastcert.Manager` | 缺失证书判定为到期；默认等待首次 1h 扫描，或主动触发 | 默认每 1h 扫描 | 自动采纳至 Manager 的 SNI 快照，可选发布供外部进程使用 |

普通 Go HTTPS 服务、域名白名单固定时，推荐 `https`；需要通配符、多 SAN、公网 IP 证书、自定义 CA/DNS 驱动、管理 API、发布或分布式 `objstore` 多节点协调时，推荐直接嵌入 `Manager`；集中签发的多副本服务推荐 `files`（网关终止 TLS 则采用 `proxy`）。

根模块最低 Go 1.26.0；所有可选 SDK 子模块最低 Go 1.26.0。可选模块有各自的发布标签。使用发布版时选取真实可解析的模块版本，不能仅靠根标签代替子模块发布。参见[发布验收](../../CHANGELOG.md#release-qualification)。

## 2. 嵌入 HTTPS Runtime

以下示例适用于 `proxy`、`files` 和 `acme`。使用 `external` 时，把 `Open` 替换为 `certHTTPS.NewManagerSource(mgr, origins, hostToCertID)`。宿主将明确的监听地址、公开 HTTPS Origin 白名单与 `https.Config` 分开传入。以下函数接受尚未启动的 `http.Server`，其非 nil Handler 已由宿主完成认证、授权和 CSRF 防护。

```go
package host

import (
	"context"
	"errors"
	"net"
	"net/http"
	"time"

	certHTTPS "github.com/fastabc/fastcert/https"
)

func serveHTTPS(ctx context.Context, server *http.Server, cfg certHTTPS.Config, publicOrigins []string) error {
	if server == nil || server.Handler == nil {
		return errors.New("HTTP server and host handler required")
	}
	origins, err := certHTTPS.NewOrigins(publicOrigins)
	if err != nil {
		return err
	}
	if err := certHTTPS.Validate(cfg, server.Addr, origins); err != nil {
		return err
	}
	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		return err
	}
	defer listener.Close()

	ctx, stop := context.WithCancel(ctx)
	defer stop()
	source, err := certHTTPS.Open(context.WithoutCancel(ctx), cfg, origins)
	if err != nil {
		return err
	}
	if source != nil {
		defer source.Close()
	}

	serve, err := certHTTPS.ConfigureServer(server, cfg, origins, source)
	if err != nil {
		return err
	}
	drained := make(chan error, 1)
	go func() {
		<-ctx.Done()
		drain, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		err := server.Shutdown(drain)
		if err != nil {
			_ = server.Close()
		}
		drained <- err
	}()
	err = serve(listener)
	stop()
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	return errors.Join(err, <-drained)
}
```

为 Server 配置适当的 HTTP 超时，监听地址必须是明确的 IP:port。配置 1–64 个规范化的精确 HTTPS Origin，例如 `https://console.example.com`、`https://ops.example.com`；不含通配符、路径、末尾斜杠、Query 或 Fragment。原生 TLS 不能把 IP 字面值与多个 SNI 域名混合。退出时先排空 HTTP，再关闭证书源。[可运行的诊断示例](../../https/examples/server/main.go)同时包含信号处理和离线 `-check`。

- `Validate` 仅进行本地配置校验，不启动监听或访问 CA/DNS；`Doctor` 检查本地文件或已采纳状态；ACME 冷启动配置合法并不意味着证书已就绪。只有 `Open` 才启动生命周期；反代模式返回 nil source。
- 原生 TLS 使用 TLS 1.2+，支持 HTTP/1.1 和 HTTP/2。HTTPS Runtime 控制 TLS 配置并关闭 Session Ticket，宿主不要覆盖它。拒绝未知 SNI、未知或错配 HTTP Host；证书覆盖多个域名不会扩充白名单。
- 每域就绪条件包含 `source == nil || source.ReadyFor(host)`；`Ready()` 汇总所有域名是否就绪。尚未签发或过期证书不提供服务；独立的有效证书不会因其他域名续签失败而受阻。
- 宿主仍负责权限与业务就绪、写请求 Origin 和实际 Host 解析出的**同一个**规范 Origin 精确匹配、仅信任指定反代来源的转发头。Origin 白名单不等于会话或租户隔离。

### 2.1. Proxy：由可信网关终止 TLS

```json
{"mode":"proxy"}
```

HTTP 宿主监听明确的回环地址，例如 `127.0.0.1:8080`，不对外明文监听。网关负责为声明的公开域名终止 TLS，并保留符合白名单的 Host。本应用不需要 ACME 账户、DNS 驱动或 PEM 证书源，签发与续期完全由网关负责。

### 2.2. Files：消费已发布 PEM 版本

```json
{
  "mode":"files",
  "root_dir":"/var/lib/app/tls",
  "cert_file":"/var/lib/app/tls/current/fullchain.pem",
  "key_file":"/var/lib/app/tls/current/privkey.pem",
  "reload_interval":"10m"
}
```

顶层证书对是覆盖全部允许域名的一张共享 SAN 证书。独立证书则用 `certificates`（每组 `hosts`、`cert_file`、`key_file`、`root_dir`）配置，每个域名恰好映射一次。`root_dir` 为可信、稳定且非软链的目录，`current` 可为指向该目录内完整版本的相对软链。发布方式和权限见[集中签发与只读 PEM 消费](renewal.zh.md#2-集中签发与只读-pem-消费)。

### 2.3. ACME：宿主自行签发、续期

显式启用编译标签；默认 HTTPS 构建不包含 ACME 客户端：

```sh
# HTTP-01 / TLS-ALPN-01
go build -tags fastcert_acme ./...
# DNS-01 with Cloudflare, or use dns_tencentcloud instead
go build -tags fastcert_acme,dns_cloudflare ./...
```

预建绝对路径的 `state_dir`（非软链），须由运行服务的有效 UID 持有，权限 0700。一次性安全生成持久的 seal-key 文件，包含非零 32 字节密钥（支持原始 32 字节、64 位十六进制或 Base64，通过 `cryptox.ReadKey32File` 读取）。密钥文件使用绝对路径、可信父目录、所有者 0400 或 0600 权限。在 Unix 上，**仅首次初始化时**，由服务账号在预先保护好的父目录中执行：

```sh
(umask 077; set -C; head -c 32 /dev/urandom > /etc/app/acme-seal.key)
```

这里使用 noclobber 避免覆盖已存在的常规文件。不要在重启时重建/轮换 seal key；加密状态与对应密钥应安全备份，与公开文件分离。当前 HTTPS ACME 模式的状态目录 UID 检查依赖 Unix 能力，非 Unix 构建对此拒绝启动。

HTTP-01 配置（验证监听端口与公开 HTTPS 端口相互独立）：

```json
{
  "mode":"acme",
  "acme":{
    "email":"ops@example.com",
    "accept_terms":true,
    "state_dir":"/var/lib/app/acme",
    "seal_key_file":"/etc/app/acme-seal.key",
    "challenge":"http-01",
    "http_listen":"127.0.0.1:8081"
  }
}
```

`http_listen` 需匹配实际入口拓扑；示例假定本机网关负责转发公网 HTTP 验证。若直接用 80 端口完成验证，验证监听必须能从公网到达。公网 HTTP 入口只需要提供独立验证路由。

| ACME 验证方式 | 所需入口及附加配置 |
| --- | --- |
| HTTP-01（默认） | 每个域名的公网 TCP 80，将 `/.well-known/acme-challenge/` 与原始 Host 不改写地转发到验证监听；无需 DNS 凭据；不能签发通配符 DNS 证书。 |
| TLS-ALPN-01 | 设 `challenge: "tls-alpn-01"`，省略 `http_listen`；公网 TCP 443 的原始 TLS 握手与 `acme-tls/1` 必须抵达本服务，不能先由 HTTP 反代终止 TLS；无需 DNS 凭据，不支持通配符。 |
| DNS-01 | 设 `challenge: "dns-01"`，省略 `http_listen`；配置 `dns_provider`、`dns_credentials_file`，可选显式 `dns_zone`；无需公开验证监听。默认逐域名自动发现；显式指定时所有域名须属于该权威区，服务商驱动须编入。 |

DNS-01 凭据文件为仅所有者可访问的绝对路径 JSON 字符串键值对象：Cloudflare 使用 `api_token`；TencentCloud 使用 `secret_id`、`secret_key`。分别使用 `dns_cloudflare`、`dns_tencentcloud` 标签。TXT TTL 为 600 秒，凭据仅授权所需域名区域的操作；不要在示例配置或日志填入真实密钥。

默认 CA 为 Let's Encrypt 生产目录。其他受信任 CA 使用 `directory_url`，必要时设置 `directory_ca_file`（ACME 目录的 HTTPS 信任）。顶层 `ca_file` 则为签发后服务证书链的信任根，不是客户端 mTLS。不同 CA 测试使用隔离状态与密钥；设置 `accept_terms` 前确认 CA 条款，集成测试先离线校验并使用隔离测试 CA。

`Open` 为**每个具体 DNS 域名**管理独立签发记录，共享签发器配置、账户及本地单写者状态，而不是签发一张多 SAN 证书。首次扫描异步执行（限时 10 min），后续每 5 min 扫描，采纳监测每 5 s 检查。确保 CA 验证入口可达并尽快启动服务，特别是 TLS-ALPN-01。续签经持久化采纳后自动替换内存证书槽位，不需重启业务。移除白名单域名时停止其签发与续签，但仍保留加密状态。

通配符、IP 或多 SAN ACME 订单、自定义 DNS 驱动、动态按需签发及分布式 `objstore` 协调多副本使用直接 Manager。不要跨机器共享 HTTPS ACME 状态目录。详细字段、模式校验、运行行为及发布门禁参见 [HTTPS Runtime 参考](../../https/README.zh.md)。

## 3. 直接嵌入 Manager：自定义签发与续期

需要底层生命周期时可直接使用 `fastcert.Manager`。默认 `fastkit/objstore/memory` 并不持久化，生产应使用受保护的 `fastkit/objstore/file`（或分布式 `objstore/etcd`）配合 `fastkit/objstore/encrypted` 静态加密。宿主拥有证书记录准入、运行装配与挑战路由。

下方仅准备一条由宿主管理、使用 HTTP-01 的证书记录，**不启动 Manager，也不发起签发**；`domain` 和 `email` 必须经宿主授权。同一规格使用稳定证书 ID，切勿在重启时无条件覆盖由管理 API 维护的记录。

```go
package host

import (
	"context"
	"crypto/tls"
	"errors"
	"strings"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/issuer/acmex"
	"github.com/fastabc/fastkit/cryptox"
	"github.com/fastabc/fastkit/objstore/encrypted"
	"github.com/fastabc/fastkit/objstore/file"
)

func prepareManager(ctx context.Context, stateDir, domain, email string, key32 [32]byte) (_ *fastcert.Manager, closeStore func() error, err error) {
	kr, err := cryptox.NewStaticKeyRing("app-v1", map[string][32]byte{"app-v1": key32})
	if err != nil {
		return nil, nil, err
	}
	raw, err := file.Open(stateDir, file.Options{})
	if err != nil {
		_ = kr.Close()
		return nil, nil, err
	}
	enc, err := encrypted.Wrap(raw, encrypted.Policy{
		Scope:      "example.com/certs",
		ProtectAll: true,
		Keys:       kr,
	})
	if err != nil {
		_ = raw.Close()
		_ = kr.Close()
		return nil, nil, err
	}
	cleanup := func() error {
		return errors.Join(enc.Close(), kr.Close(), raw.Close())
	}
	defer func() {
		if err != nil {
			_ = cleanup()
		}
	}()
	mgr, err := fastcert.New(
		fastcert.WithStore(enc),
		fastcert.WithIssuer(acmex.NewIssuer()),
		fastcert.WithRenewInterval(15*time.Minute),
	)
	if err != nil {
		return nil, nil, err
	}
	_, err = mgr.UpsertCertificate(ctx, fastcert.CertificateRecord{
		ID: "app", Domains: []string{domain}, Email: email,
		CA: fastcert.CALetsEncrypt, ChallengeType: fastcert.ChallengeHTTP01,
		KeyType: fastcert.KeyTypeEC256, Enabled: true, AutoRenew: true,
	})
	if err != nil {
		return nil, nil, err
	}
	return mgr, cleanup, nil
}

// A DNS-only, single-host TLS configuration. Enforce the same authority on
// HTTP requests; do not enable default or on-demand fallback on this path.
func tlsForName(mgr *fastcert.Manager, authorizedDNSName string) *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS12,
		SessionTicketsDisabled: true,
		GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if h == nil || !strings.EqualFold(h.ServerName, authorizedDNSName) {
				return nil, errors.New("unrecognized TLS name")
			}
			return mgr.LookupCertificate(h)
		},
	}
}
```

单签发节点的生命周期：

1. 准备安全存储及签发器。重启复用相同密钥环；未包装 `objstore/encrypted.Wrap` 时存储并未加密。将 `mgr.HTTP01Handler()` 仅挂载到独立验证路径 `fastcert.HTTP01Prefix`，确保公网 80 端口在签发前已转发到此。原生 TLS 使用宿主授权的 SNI/Host 策略绑定。
2. 调用 `mgr.Start(ctx)`，检查错误。加载已持久化证书、恢复已过期的运行并启动原生同步/续签循环。默认续签扫描周期为 1 h，示例配置 15 min。`Start` **不会立即执行 `RenewDue`**。`Start` 的 ctx 限制初始化过程，运行生命周期由显式 `Shutdown` 管理。
3. 若要立即冷启动签发，待挑战路由就绪后，在宿主管理的有限时 context 内主动调用一次 `mgr.RenewDue(firstCtx)` 并检查返回计数与错误。它只扫描启用自动续期且到期的记录。不阻塞业务启动时，可使用受跟踪的 goroutine 执行，监控结果，退出时取消并等待。否则首次正常扫描会处理从未签发的记录。手动 `mgr.Issue(ctx, id, fastcert.IssueOptions{})` 是独立的同步操作。
4. `Manager` 自动发布已采纳证书至 SNI 快照。严格 SNI 使用 `LookupCertificate` 加宿主域名策略，而非带默认/回退行为的 `GetCertificate`。就绪探针实际检查匹配证书；由宿主检查域名、相应的签发证书链信任和业务请求授权（HTTPS Runtime 提供更严格的服务链信任检查）。`WithTrustedRoots` 是 ACME 目录网络连接的信任根，不是宿主 TLS 的信任策略。
5. 先排空 HTTP/TLS，取消宿主主动的首次扫描，调用 `mgr.Shutdown(drainCtx)` 并等待完成，再依次关闭加密包装层、密钥环与底层存储资源。关闭的 Manager 不能重启，须新建实例；签发清理过程中不能提前关闭/擦除密钥。

其他验证方式：

- DNS-01：配置 `ChallengeDNS01` 后，`Domains: []string{"example.com", "*.example.com"}` 代表一笔多 SAN 订单。注册选定 DNS 适配器及驱动定义（如编入对应驱动后调用 `libdns.RegisterAll(mgr)`），接入 `WithDNSPropagator(prop.New())`，明确 `DNSProvider`、`DNSZone` 与正确的凭据 ID/配置。不要猜测权威 DNS 区或使用权限过大的密钥。见 [DNS 服务商](../../dns/README.zh.md)。
- TLS-ALPN-01：额外启用 `WithTLSALPNEnabled(true)`；宿主必须仅将独占 `fastcert.ACMEProtocol` 的握手引入独立验证 TLS 配置，使用 `mgr.ACMEChallenge`。普通应用 TLS 与授权 SNI 路由应分离。仅开关或将 ALPN 加到普通业务 TLS 配置并不足够。[HTTPS Runtime](../../https/README.zh.md)已封装这种隔离。
- 公网 IP 证书须选择支持目标 IP SAN、HTTP-01/TLS-ALPN-01 的签发器及 CA profile；通配符必须 DNS-01。IP 客户端可能不传 SNI，需明确监听策略。对于动态 SNI，`ondemand.New(ondemand.Config{...})` 要求提供签发回调和至少一个有效准入守卫（白名单、可信 ask 服务或 decider）。对已有与新增证书均须按宿主所有权/租户授权限制范围，签发准入不等于 HTTP 授权。不能为客户端任意声明的域名签发。

若开放 `httpapi.NewHandler` 或使用 FastUI 证书插件，须由宿主提供已认证、按资源授权及审计的入口，不能公开未认证的管理 API。按需配置 `AuthHook`、actor/audit 与私钥导出 `StepUpHook`；发布白名单及凭据边界仍由宿主控制。

下一步：[自动续签、PEM 发布、多副本及故障处理](renewal.zh.md)。

### 宿主初始化、回滚来源与 HTTP API 授权

- 启动时调用 `Manager.InitializeSettings(ctx, seed)`，不要用 `GetSettings` 返回的默认 CA 判断是否为空库。多个副本可同时初始化，只有一个会创建设置记录。后续调用只返回已生效的设置，不覆盖管理员修改；返回值可能包含 EAB 凭据，不能写入日志或直接展示。
- `DeployRequest.Generation` 是本次候选代际；仅回滚时，`RollbackSource` 给出已核验的历史证书 ID 与源代际。宿主仍须验证该来源绑定的目标与保留清单，不得用指纹、标签或回滚标记代替授权。分发回执不代表监听器已经使用该证书。
- `httpapi.Routes()` 来自 `NewHandler` 的实际注册表。宿主可按明确批准的 operation ID 配置权限和转发；路由声明的动作只是最低要求，不取代证书对象、发布目标、EAB 凭据变更与私钥再次验证等处理器内检查。未知操作不自动授权或转发。
