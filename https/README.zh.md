# 可嵌入 HTTPS 运行时

[English](README.md) · [FastCert 内核](../README.zh.md) · [Cookbook](../docs/cookbook/README.zh.md)

`github.com/fastabc/fastcert/https` 是可选 Go 1.26+ 子模块，为**显式、有限的规范 HTTPS Origin 白名单**提供传输装配、证书验证与生命周期。应用仍负责 HTTP Server、公网 Origin 策略、请求 Origin/CSRF 校验、鉴权、可信转发头、业务就绪与 HTTP 排空关闭。该模块不是反向代理、证书管理 API 或多租户动态证书服务。

| 模式 | TLS 终止点 | 证书来源 |
| --- | --- | --- |
| `proxy`（默认） | 受信任的外部反代 | 应用不持有证书，仅回环明文 HTTP |
| `files` | 应用自身 | 共享 SAN 一组证书或显式配置独立证书组，验证并热加载 |
| `external` | 应用自身 | 由宿主提供证书源，可共享 FastCert Manager |
| `acme` | 应用自身 | 可选内嵌签发/续签，每个 DNS 名称独立持久化证书记录，共用 CA 账号 |

默认构建使用 FastKit 的 `github.com/fastabc/fastkit/tlsstore`，不链接 CA 客户端、DNS 适配器或服务商驱动。仅 ACME、未选支持的 DNS 标签时，也不链接 DNS adapter 和传播探测。加入 `-tags fastcert_acme` 才支持签发；需要两种 DNS 驱动时选 `-tags fastcert_acme,dns_cloudflare,dns_tencentcloud`，也可只选一个。受构建标签控制的依赖仍可出现在 Go Module 图中；实际导入和二进制链接才是此处的隔离边界。FastCert 根模块不依赖本运行时。

## 独立嵌入

参考[采用公开 API 的独立示例](examples/server/main.go)。验证 v0.4.0 候选版时，在仓库根目录使用 Python 3.11+、Git 和 Go 1.27.5+ 执行下列命令，工具会从本地源码解析尚未发布的模块。HTTPS 子模块自身的最低版本为 Go 1.26.0。

```sh
python3 tools/fastcert.py candidate run v0.4.0 -- go -C https run ./examples/server -config examples/server/proxy.json -check
python3 tools/fastcert.py candidate run v0.4.0 -- go -C https run ./examples/server -config examples/server/proxy.json
# 仅 127.0.0.1:8089 的双域诊断 HTTP 后端
```

生产中应用使用自身的配置与 Handler。先通过 `origins, err := https.NewOrigins([]string{"https://console.example.com", "https://ops.example.com"})` 构建不可变白名单。按配置顺序提供 1–64 个明确 HTTPS Origin（统一规范化，规范化后重复拒绝），不含通配符、路径、末尾斜杠、Query 或 Fragment。证书 SAN 不自动扩充列表。`Values()` 和 `Hosts()` 返回副本；`MatchAuthority(rawHost)` 可解析选中的公开 Origin 和 host，`MatchOrigin(value)` 检查明确列出的 Origin。应用的写请求须要求请求 Origin 精确匹配实际 Host 解析出的**同一个规范** Origin，而非仅判断列表成员。随后：

1. `Validate(cfg, listen, origins)` 离线校验；监听须显式 IP:port，国际化域名用 A-label。原生 TLS 需要无歧义的 SNI 身份，IP 字面值仅能作为唯一原生 TLS 名称（普通 IP 客户端无 SNI）。
2. `external` 按下文提供证书源。其他模式调用 `Open(ctx, cfg, origins)` 开启证书生命周期；返回 nil source 代表反代。首次 ACME 可能未就绪，只有 Open 会开始签发/续签。
3. 启动前调用 `ConfigureServer(server, cfg, origins, source)`，其中 `server.Addr` 为已校验监听地址。使用返回的 listener 服务函数，不再覆盖 TLS 配置。原生模式要求 TLS 1.2+、支持 HTTP/1.1 和 HTTP/2、关闭 Session Ticket，并校验 SNI（IP 客户端可无 SNI）。
4. 应用逐域就绪条件应包含 `source == nil || source.ReadyFor(host)`，全部域名摘要使用 `Ready()`；`Doctor(cfg, origins)` 不接触 CA/DNS 就能检查本地文件或已采纳证书；ACME 冷启动配置合法不等于已经签发。
5. 宿主排空/关闭 HTTP 并 Close 非 nil source，终止后台工作。

HTTP Host 不在允许范围时拒绝（421）；原生 TLS 还拒绝未知 SNI 以及复用连接上选择另一域名的 HTTP Host（421）。不回退默认证书。某个名称的最后验证链无效时拒绝该名的新握手及复用连接上的新业务请求，不影响其他独立且有效的证书。`WithLivenessProbe("/livez")` 可在已有 TLS 连接上、未就绪时仅对该精确路径 GET/HEAD 静态返回 204，不调用业务代码。已经准入的请求/流不会被回溯中断。反代模式实际 listener 也必须处于回环，请求 Origin、CSRF、鉴权与可信代理策略仍由应用处理。白名单并非独立账号/会话或租户隔离。

## 共享 Manager

已有 `*fastcert.Manager` 的宿主使用 `ModeExternal`，跳过 `Open`，两次调用传入同一组 Origin。

```go
cfg := https.Config{Mode: https.ModeExternal}
bindings := map[string]string{"console.example.com": "control-cert", "ops.example.com": "ops-cert"}
src, err := https.NewManagerSource(mgr, origins, bindings)
if err != nil {
    return err
}
defer src.Close()
serve, err := https.ConfigureServer(server, cfg, origins, src)
if err != nil {
    return err
}
return serve(listener)
```

证书源应保持可用直至 HTTP 排空。Manager、挑战处理器、签发、续签和关闭均由宿主负责。`Close` 仅使当前视图失效。`Validate` 和 `Doctor` 离线校验配置，外部模式拒绝 PEM、CA、重载与 ACME 配置。实时可用性通过 `ReadyFor(host)` 或 `Ready()` 查询。

`Origins.AllowsHost` 精确匹配不带端口的主机名。由宿主的可信配置为每个主机名指定证书记录 ID。证书源先校验 SNI，再通过 `Manager.LookupCertificateForID` 仅查询绑定记录的已采纳快照。如果记录缺失、停用、过期或 SAN 不匹配，即使另一个记录有匹配的域名或通配符，该主机也不就绪。白名单内的 DNS 名可匹配精确或单层通配 SAN。Manager 校验证书链有效窗口，宿主控制哪些证书可覆盖该域名以及信任策略。标签不参与 TLS 选证。查询不触发回退回调，也不使用默认证书。续签或回滚被采纳后，下一次握手即可使用新快照。

## 配置

下面是 `https.Config` 的 JSON 对象。监听和不可变公开 Origin 集合由宿主另行传入。不同模式字段混用、未编入 ACME 时配置签发都会拒绝，不会静默降级。

**文件模式**

```json
{
  "mode": "files",
  "cert_file": "/var/lib/app/tls/current/fullchain.pem",
  "key_file": "/var/lib/app/tls/current/privkey.pem",
  "root_dir": "/var/lib/app/tls",
  "reload_interval": "10m"
}
```

顶层证书对是共享 SAN 证书，须覆盖所有配置的 host，并作为一个完整共享快照验证、切换。证书、私钥须为同目录下不同的绝对路径常规文件。原子轮换使用可信、稳定且非软链的 `root_dir`（不得为根目录 /），路径可经过该目录内部的 `current` 软链。发布完整新目录后再切换软链，目录树仅由可信运维维护。Unix 私钥权限为 0400/0600 或可信服务组 0440/0640；不放开其他用户读取权限。首次启动立即读取证书，随后默认**每 10 分钟**轮询；宿主可用 `reload_interval` 调整（100ms–1h），或只设 `disable_reload: true` 禁用轮询，不能同时指定间隔。验证通过的新证书用于后续握手，不中断已有 TLS 连接。

校验 SAN、服务端用途和整条证书链；默认系统根，也可提供绝对路径 `ca_file` 替换信任根，而非客户端 mTLS。显式 CA 文件为非软链常规文件，文件和直接父目录不能组写或全员可写。客户端自身仍需信任 CA。初始文件无效则拒绝服务；轮换失败保留最后验证链直到其失效。适合集中签发、多副本分发。

若使用独立证书，将顶层的 `cert_file`、`key_file`、`root_dir` 替换为显式 hostname 分组列表：

```json
{
  "mode": "files",
  "reload_interval": "10m",
  "certificates": [
    {"hosts":["console.example.com"],"cert_file":"/var/lib/app/console/current/fullchain.pem","key_file":"/var/lib/app/console/current/privkey.pem","root_dir":"/var/lib/app/console"},
    {"hosts":["ops.example.com"],"cert_file":"/var/lib/app/ops/current/fullchain.pem","key_file":"/var/lib/app/ops/current/privkey.pem","root_dir":"/var/lib/app/ops"}
  ]
}
```

每个已配置 host 刚好属于一个分组，不接受未知、重复或缺少映射。组内也可共享一份覆盖所有组内名称的 SAN 证书。信任 `ca_file` 和 `reload_interval` 全局生效；启动时所有组必须验证通过，否则拒绝启动。运行中单组轮换失败/证书失效不替换其他组的已验证证书。

**ACME 模式**

```json
{
  "mode": "acme",
  "acme": {
    "email": "ops@example.com",
    "accept_terms": true,
    "state_dir": "/var/lib/app/acme",
    "seal_key_file": "/etc/app/acme-seal.key",
    "challenge": "http-01",
    "http_listen": "0.0.0.0:8080"
  }
}
```

默认 Let's Encrypt 生产目录。`directory_url` 与可选 `directory_ca_file` 定义 ACME 服务端和它的 HTTPS 信任，与最终签发证书链的 `ca_file` 分离。普通构建不支持回环 CA 目录，本地测试另有专用标签。不要为检查语法启动真实签发。Unix 上预建由服务有效 UID 持有的 0700 状态目录，并提供仅所有者可读（0400/0600）的绝对路径常规密钥文件，内容为非零 32 字节原始随机字节、64 位十六进制或 Base64 编码密钥（通过 `cryptox.ReadKey32File` 读取）。状态和 key 一起安全备份，禁止跨机器共享单写者文件状态；多副本推荐集中签发/网关终止或 files 分发。

| 挑战 | 条件 |
| --- | --- |
| `http-01`（默认） | 每个配置名称的公网 TCP80 的 `/.well-known/acme-challenge/` 抵达独立验证监听（默认 `0.0.0.0:80`；可用高端口配合正确转发），无需 DNS API 凭据。 |
| `tls-alpn-01` | 每个配置名称的公网 TCP443 原始 TLS 握手和 `acme-tls/1` 抵达本监听；不能先由 HTTP 反代终止 TLS，无需 DNS 凭据。 |
| `dns-01` | 编入需要的驱动，删除 `http_listen`，填 `dns_provider`、仅所有者可访问的绝对路径 `dns_credentials_file`；可选指定覆盖所有配置域名的真实权威区 `dns_zone`。留空时在准备 DNS 挑战时逐域名发现，静态配置校验不访问 DNS。 |

DNS 凭据文件是严格的 JSON 字符串字段对象。服务商仅支持规范名 `cloudflare`（`api_token`）及 `tencentcloud`（`secret_id`、`secret_key`）并加相应的 `dns_*` 标签。TXT TTL 为 600 秒。采用最小区域权限，不把凭据值写入应用配置，不在日志输出凭据、挑战或 PEM 私钥。本运行时为白名单中的具体规范域名分别维护采纳证书与续签记录，共享签发配置和单写者状态锁；沿用 Manager 串行签发/续签，并非并行下单。原单域、相同名称与签发器的有效记录原位保留。移除域名时停止该记录的管理与续签、保留加密状态及私钥，重新加入同一域名可复用记录。异属/重复名称或签发器不符拒绝采纳状态。HTTP-01 按白名单内挑战 Host 匹配，ALPN 按对应 SNI 和挑战协议匹配，不支持通配符、IP ACME、按需签发、跨机共享签发状态或自动降级明文。 已采纳的证书不会被较旧代次或同一代次不同指纹的数据覆盖；正常回滚使用新的代次。

## 验证与发布验收

从 FastCert 根目录参阅[开发与发布工具](../tools/README.md)，其中涵盖默认、ACME-only、Cloudflare-only、TencentCloud-only 和双 DNS 五种组合的验证，以及独立应用模块、临时私有 CA、loopback TLS 实测。本地 checkout 验证使用显式兄弟源码关联；候选验证使用拟发布版本的临时源码归档、全新消费缓存且无消费者 replace。两者都不证明公开模块已可下载，也不请求公共 CA 或真实 DNS 签发。

独立 HTTPS 源码模块使用带目录前缀的 Go tag（`https/vX.Y.Z`），根标签不可代替。未来版本以同一个获批源码提交准备所有 SDK 模块，不提交本地 replace 或临时候选校验和。SDK 标签发布后，使用全新缓存和正常 Go 校验策略，在五种特性组合下验证真实 HTTPS 版本及其依赖闭包。具体步骤、命令、实际发布源码验证及单独的 CLI 触发标签见[开发与发布工具](../tools/README.md)及[发布验收](../CHANGELOG.md#release-qualification)。已发布的 v0.2.0 标签保持不变。
