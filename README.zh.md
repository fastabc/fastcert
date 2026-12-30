# FastCert

[English](README.md) · 中文

[![Go Version](https://img.shields.io/badge/Go-1.26.0%2B-00ADD8?logo=go)](go.mod)
[![Go Reference](https://pkg.go.dev/badge/github.com/fastabc/fastcert.svg)](https://pkg.go.dev/github.com/fastabc/fastcert)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

FastCert 是一个**嵌入式优先的 Go ACME 与 TLS 证书生命周期库**，从证书签发、续签，到校验采纳、发布与热加载，一体化管理。核心只依赖 Go 标准库和 [FastKit](https://github.com/fastabc/fastkit)，签发器、DNS 驱动及高层运行时均按需引入。

FastCert 不是 CA 服务、反向代理、身份管理平台或后台任务服务。宿主应用负责 HTTP 服务、授权、域名策略、凭据来源与部署目标。

## 如何选择接入方式

| 使用场景 | 接入方式 | 证书由谁管理 |
| --- | --- | --- |
| 已有网关或反向代理终止 TLS | [`https` proxy 模式](https/README.zh.md) | 网关负责 TLS，应用仅监听本机 HTTP。 |
| Go 服务消费统一签发的 PEM 文件 | [`https` files 模式](https/README.zh.md) | 外部签发和发布，FastCert 校验并自动加载文件。 |
| 宿主已有共享的 `Manager` | [`https` external 模式](https/README.zh.md) | 由宿主将每个主机名绑定到可信证书 ID，运行时读取已采纳证书。 |
| Go 服务需要自主管理公网 HTTPS 证书 | [`https` acme 模式](https/README.zh.md) | FastCert 在进程内签发和续签明确配置的 DNS 域名。 |
| 宿主需要证书管理平台、通配符/IP SAN、自定义厂商、签发策略或共享存储 | [核心 `Manager`](docs/cookbook/host-integration.zh.md) | 自行装配签发器、存储、验证方式和服务/发布流程。 |
| 使用终端或定时任务管理证书 | [独立 CLI](cmd/fastcert/README.zh.md) | 签发、查看、续签、导出文件；单次命令不是调度器。 |

建议先看 [Cookbook 实践指南](docs/cookbook/README.zh.md)，了解宿主集成、自动续签、证书热加载及存储范例。普通 HTTP 服务优先使用可选的 `https` 运行时：基于明确且有限的 HTTPS Origin 白名单统一处理传输层、证书校验和生命周期，减少宿主重复装配 TLS 的成本。

## 快速开始

### 1. 为现有 Go 服务接入 HTTPS

在仓库根目录用 Python 3.11+、Git 和 Go 1.27.5+ 运行自带的[公共 API 示例](https/examples/server/main.go)。以下命令仅检查本地 proxy 模式配置，不监听端口、不访问外部 CA 或 DNS：

```sh
python3 tools/fastcert.py candidate run v0.4.0 -- go -C https run ./examples/server -config examples/server/proxy.json -check
# valid TLS mode: proxy; origins=2
```

去掉 `-check` 即可在本机 `127.0.0.1:8089` 启动示例。这是诊断用 HTTP 服务，不是带认证的管理后台。需要应用自身终止 TLS 时，参考 [files 或 ACME 配置示例](https/README.zh.md#配置)。

### 2. 直接使用证书生命周期内核

当前源码使用已正式发布的 FastKit v0.4.0，FastCert **v0.4.0 候选版**正在验收，最新正式发布的 SDK 仍为 **v0.3.7**。支持自动发现的 libdns 服务商在未填写 DNS Zone 时识别权威区；高级配置可显式覆盖，预检展示每个域名的解析结果。从 v0.3.0 升级时，将 `webapi`、`issuer/xacme` 的导入路径改为 `httpapi`、`issuer/acmex`，并同步更新操作历史和 SSE 客户端。详见[升级说明](CHANGELOG.md)。

在本仓库根目录可直接运行下方 Go 示例。独立应用请等所需模块的标签都已发布后，再在应用模块里执行以下命令。仅使用内核时只需第一条。

```sh
go get github.com/fastabc/fastcert@v0.4.0
go get github.com/fastabc/fastcert/https@v0.4.0
```

已发布版本可查阅 [v0.3.7 SDK](https://github.com/fastabc/fastcert/releases/tag/v0.3.7) 与 [v0.3.7 CLI](https://github.com/fastabc/fastcert/releases/tag/cmd/fastcert/v0.3.7)。

以下示例直接使用内存账本，在本地离线签发一张**开发用自签名证书**，不需要外部签发器、DNS 驱动或网络监听，也不会建立公网受信任的证书。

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

输出 `adopted: generation 1, [localhost]`。生产环境应使用受保护的加密持久化状态，配置实际 ACME 签发器与挑战路由，并把 Manager 或已校验的文件来源接入宿主 TLS 配置。[宿主集成指南](docs/cookbook/host-integration.zh.md)提供完整装配、就绪检查与关闭流程。

### 3. 使用独立 CLI

从仓库根目录使用 Go 1.27.5+ 和 Python 3.11+ 构建候选 CLI，并在临时目录离线自签。候选工具从本地源码装配同版本模块，无需等待 v0.4.0 标签。

```sh
work="$(mktemp -d)"
python3 tools/fastcert.py candidate run v0.4.0 -- go -C cmd/fastcert build -o "$work/fastcert" .
"$work/fastcert" run --path "$work" --no-dotenv --ca selfsigned -d localhost --ip 127.0.0.1
```

默认 `lego` 布局将 PEM 文件写入 `<path>/certificates/`；也支持 `flat` 和 `versioned`。CLI 使用 FastConf v1.11.0，配置优先级为配置文件 → `.env` → 环境变量 → 显式参数（后者优先），诊断输出自动脱敏。预编译制品、lite 版、公开 ACME 验证、续签命令、配置及输出路径详见 [CLI 指南](cmd/fastcert/README.zh.md)。自签名证书仅适用于开发场景。

## 自动续签和热加载

- **自动续签：** `Manager.Start(ctx)` 启动进程内恢复和续签，无需额外 worker、Redis、cron 或 FastWorkQ。默认每 **1 小时**扫描（`WithRenewInterval`），仅处理已到续签时间、已启用且允许自动续签的证书；显式注入 `WithPeriodicRegistrar` 时才由宿主调度。须保证 ACME 验证方式一直可用。`https` acme 运行时自行管理这一生命周期，单次 CLI 命令退出后则不会持续调度。
- **热加载：** files 模式（或直接使用 `fastkit/tlsstore.OpenServingFileSource`）先验证可信的初始服务端证书，默认**每 10 分钟**检查文件变化。宿主可调整间隔或关闭热加载。替换失败保留最后校验成功且仍有效的证书链；校验成功后新完整 TLS 握手自动使用新证书，不打断已有连接。外部只在启动时读取 PEM 的程序仍须自己的重载机制。原生 HTTPS 禁用 TLS Session Ticket；直接使用 TLS 的宿主需自行选择会话恢复策略。

[宿主集成指南](docs/cookbook/host-integration.zh.md)说明单写者与多副本部署、挑战路由及 ACME 生命周期；[续签与热加载](docs/cookbook/renewal.zh.md)说明签发、发布、服役的区别。[存储与证书发布](docs/cookbook/storage.zh.md)说明持久化状态、加密、版本化 PEM 原子发布和故障恢复。

## 核心特性

- [证书标签](docs/cookbook/management.zh.md#证书标签)支持分组和筛选。部署钩子收到标签快照及明确的签发、续期或回滚标记。持有证书写权限即可修改标签，部署目标应由宿主按证书 ID 的可信策略决定。
- [共享 Manager 的 HTTPS](https/README.zh.md#共享-manager) 仅向白名单内的主机提供已采纳证书，复用宿主的续签循环。

- 崩溃安全的签发账本：通过事务围栏保证恢复材料单一归属，CA 下单/提交 CSR 结果不明确时阻止盲目重复；部署失败复用已验证的候选证书，配置部署钩子时必须收到匹配的部署回执才能采纳。
- 多 DNS SAN、RFC 8738 公网 IP 证书、ACME Profile 与 EAB；标准库实现 HTTP-01 和 TLS-ALPN-01 验证处理，可选 DNS-01 适配器。
- 基于 [`fastkit/tlsstore`](https://github.com/fastabc/fastkit) 的无锁 SNI 快照、严格证书 Slot（支持 `SlotOptions.TrustRoots`、`VerifyPolicy.AllowAnyServerName`）、mTLS 安全的 `InstallACMEHandshake` 与 PEM 热加载；On-Demand TLS 默认拒绝准入，支持 SSRF 安全 Ask 请求、并发去重、限流与 `Manager.IssueOnDemand`。
- 无 shell 的原子版本化/扁平发布器（`root` 运行时保持非 root 服务目录的属主/属组）；统一接入 [`fastkit/objstore`](https://github.com/fastabc/fastkit) 存储（`memory`、单机 Snapshot+WAL `file`、分布式 `etcd`、透明 AES-256-GCM `encrypted` 加密、零解密 `ListMeta`、`file.OpenReadOnly` / `objstore.NewReadOnly` 只读诊断、`WithWatchSync` 基于 `objstore.Follow` 的亚秒级推送同步与 `objstore.LeaseStore`），并内置证书历史版本归档（每证书默认保留最近 20 代，支持单调代次回滚）。
- 可嵌入管理 API（`httpapi.AllActions()`）、历史版本查询与单调回滚接口、持久化运行结果、SSE 进度、脱敏诊断，以及统一的宿主授权/二次认证/审计钩子（`WithAuditHook` / `Manager.EmitAudit`）。

## 模块布局

根模块 `github.com/fastabc/fastcert`（Go **1.26.0+**）除 FastKit v0.4.0（同时提供 `fastkit/objstore` 与 `fastkit/tlsstore`）外不引入第三方依赖。

| 核心包 | 职责 |
| --- | --- |
| `fastcert` | `Manager`、生命周期、证书历史版本归档/回滚、挑战处理器、Issuer/DNS 接口及 `objstore` 乐观事务引擎 |
| [`publisher`](publisher) | 版本化与扁平原子文件发布 |
| [`ondemand`](ondemand) | 安全准入的 On-Demand TLS |
| [`httpapi`](httpapi) | `net/http` 管理 API 和 SSE |

可选子模块按需引入：

| 模块 | 最低 Go 版本 | 用途 / 构建方式 |
| --- | --- | --- |
| [`https`](https/README.zh.md) | 1.26.0 | 默认支持反代、文件和外部证书源，`fastcert_acme` 增加自动签发，DNS-01 按需加入 `dns_cloudflare` 和/或 `dns_tencentcloud`。 |
| [`issuer/acmex`](issuer/acmex)、[`issuer/lego`](issuer/lego) | 1.26.0 | 推荐 x/crypto 签发器及可选 lego 签发器 |
| [`dns/prop`](dns/prop) | 1.26.0 | 权威、递归或固定等待的 DNS 传播检查 |
| [`dns/libdns`](dns/README.zh.md) | 1.26.0 | 26 家轻量驱动；`dns_<name>`、`all_dns` 或 `dns/libdns/all` |
| `dns/libdns/{route53,googleclouddns,azure,oraclecloud,linode,netlify}` | 1.26.0 | 六个独立隔离的云 SDK 适配器 |
| [`dns/lego`](dns/README.zh.md) | 1.26.0 | 默认仅适配器；`lego_dns_curated`（8 家）或 `lego_dnslight lego_dns_<name>`（252 家） |
| [`cmd/fastcert`](cmd/fastcert/README.zh.md) | 1.27.5 | 独立 CLI；完整版 32 家 libdns + manual DNS，`fastcert_lite` 为 26 家 + manual |

最终应用的最低 Go 版本取决于所选模块依赖闭包。构建标签隔离的是实际导入和二进制内容，模块图仍可能含可选传递依赖。[模块角色策略](tools/release-policy.json)还包含独立集成测试模块；[DNS 指南](dns/README.zh.md)列有完整厂商列表及实测体积差异。

### 添加自定义 / 未内置的 DNS-01 提供商

有相应驱动时优先选轻量 libdns 适配器；长尾厂商可选 lego，私有协议可直接实现核心 `DNSProvider`。使用 `Manager.RegisterDNSProvider` 同时注册工厂和描述，让服务端校验与管理 UI 使用同一 Schema。[自定义驱动注册示例](dns/README.zh.md#添加自定义--未内置的-dns-01-提供商)同时说明显式 zone 配置与重启清理条件。

## 管理 API 和 UI

将 [`httpapi`](httpapi) 挂载到宿主已完成认证与授权的 HTTP 路由，并使用 FastUI 的 `@fastabc/plugin-cert` 提供管理界面。签发返回持久化操作 ID，配置使用条件写入，DNS 表单来自后端注册描述，发布只能选择宿主授权的命名目标。私钥导出和发布到包含私钥的目标需单独二次授权。

具体 API 契约、权限门禁、错误与运行状态见 [管理 API 与 FastUI](docs/cookbook/management.zh.md)。

## 文档索引

| 指南 | 内容 |
| --- | --- |
| [Cookbook 实践指南](docs/cookbook/README.zh.md) | 常用场景与可运行的集成示例 |
| [宿主集成](docs/cookbook/host-integration.zh.md) | Manager、HTTPS 模式、续签、热加载及生命周期 |
| [自动续签与热加载](docs/cookbook/renewal.zh.md) | 后台续签、部署与故障恢复 |
| [管理 API 与 FastUI](docs/cookbook/management.zh.md) | API 契约、权限、DNS 表单和发布目标 |
| [HTTPS 运行时](https/README.zh.md) | 类型、JSON 配置、多域名行为与示例 |
| [存储与证书发布](docs/cookbook/storage.zh.md) | 内部 `objstore` 状态、加密、历史版本归档、PEM 输出和恢复 |
| [DNS 提供商](dns/README.zh.md) | 驱动选型、构建标签、体积实测及自定义注册 |
| [CLI](cmd/fastcert/README.zh.md) | 安装、配置、命令及输出布局 |
| [CHANGELOG](CHANGELOG.md) | 版本变化、独立源码标签及发布验收 |
| [开发与发布工具](tools/README.md) | 模块矩阵、候选验证、构建及发布流程 |

## 开发与测试

```sh
make fastrelease-check fastrelease-plan
make test-candidate VERSION=v0.4.0  # 隔离验证同版本模块、特性组合及消费者
make test-tools         # 工具回归测试
make bench
```

通用发版门禁使用 FastRelease v0.1.5，并按各模块声明的最低 Go 版本验证。FastCert 仍处于开发阶段，不将历史 API 兼容性作为发版门禁；当前 API、宿主集成与 FastUI 仍须联动验收。[工具指南](tools/README.md)区分本地、候选与实际发布源码验证，[发布验收](CHANGELOG.md#release-qualification)说明授权发布边界。这些验证命令不会创建标签、发布制品或请求公共 CA、真实 DNS 服务签发。

## 许可证

MIT — 详见 [LICENSE](LICENSE)。
