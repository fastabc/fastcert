# 自动续签与运维手册

[English](renewal.md) · 中文 · [Cookbook](README.zh.md) · [宿主接入](host-integration.zh.md)

本篇说明自动续签策略、外部调度、集中签发后的文件分发及多节点部署。接入模式选择和 Go 装配见[宿主接入](host-integration.zh.md)。

## 1. 续签策略和可选外部调度

无需额外 Worker。只有 `Enabled` 和 `AutoRenew` 均为 true 的记录才会参与 `RenewDue` 和后台维护。无证书、已过期、SAN 变化及相关签发配置漂移都可能触发续签；默认提前量约为有效期最后三分之一，并加入确定性自动续签抖动。正数且短于有效期的 `RenewBeforeSeconds` 可覆盖提前量，以实际服务有效期为准。`WithRenewInterval` 设置的是定期判断频率，并非证书有效期；`Manager.Renewal` 可查看当前决策及下次续签时间而不发起签发。

宿主若已有调度系统，可选 `WithPeriodicRegistrar`：它会**替代两条**原生循环，注册 `fastcert.sync`、`fastcert.renew` 两个 `PeriodicSpec` 回调。按其声明的 `Interval` 调度（默认同步 15 s、续签 1 h），传递取消并记录异常。应执行注册的续签回调而非每个副本各自盲目安排 `Issue`/`RenewDue`；回调负责维护任务串行化和选主。Manager 关闭时会使旧回调失效并等待活动任务。

## 2. 集中签发与只读 PEM 消费

不使用共享 SQL 的集群可指定一个单签发进程。使用根模块 Manager，或由宿主 timer 定期运行 CLI 续签。通过 `publisher.VersionedPublisher` 导出到固定的、经运维授权的目标，使用 `baseDir/<id>/current/{fullchain.pem,privkey.pem}` 布局。仅向确实需要私钥的 TLS 服务进程分发；内部账本和 seal key 保留于签发节点。采纳后发布新版本、安装到远端是不同操作；采用经过认证的传输，在远端完整发布新版本后才切换 `current`。Publisher 自身不负责跨机分发。

若 Manager 需要部署验收，使用 `WithDeployHook` 和已授权目标，确认实际安装了对应候选版本且持久发布成功，才返回 operation ID、generation、SHA-256 fingerprint 严格匹配的 `DeployReceipt`；不能在任务刚入队时确认。部署失败保留候选证书供恢复重试，而不是浪费另一次 CA 订单。`Stage`/`Promote`/`Prune`、单调版本发布、权限及提交不确定的处理详见[存储与发布](storage.zh.md)。 未确认的部署在变更发布目标前需显式对账或重置，历史责任证据仍被保留。

只需读 PEM、不需要 HTTP Runtime 的宿主可以直接使用：

```go
package host

import (
	"context"
	"crypto/tls"

	"github.com/fastabc/fastcert/tlsstore"
)

func openPEM(ctx context.Context) (*tlsstore.ServingFileSource, *tls.Config, error) {
	src, err := tlsstore.OpenServingFileSource(ctx, tlsstore.ServingFileOptions{
		RootDir:     "/var/lib/app/tls",
		CertPath:    "/var/lib/app/tls/current/fullchain.pem",
		KeyPath:     "/var/lib/app/tls/current/privkey.pem",
		ServerNames: []string{"console.example.com", "ops.example.com"},
	})
	if err != nil {
		return nil, nil, err
	}
	return src, &tls.Config{
		MinVersion: tls.VersionTLS12, SessionTicketsDisabled: true,
		GetCertificate: src.GetCertificate,
	}, nil
}
```

HTTP/TLS 排空前保留证书源，使用 `Ready()` / `ReadyFor(host)` 检查就绪，退出调用 `Stop()`。启动时同步读取验证证书对，默认每 10 min 轮询文件内容。`ServingFileOptions.Interval` 可覆盖间隔，`DisableReload` 可固定为初始证书对。`https/files` 的 `reload_interval` 支持 100 ms–1 h；`disable_reload` 与指定间隔不能同时使用。消费者自身不签发、不续期。

证书与私钥必须是同目录下不同的绝对路径常规文件，位于可信且稳定的 root 内。Unix 私钥权限为 0400/0600，或可信服务组 0440/0640；禁止不可信用户写目录，同时保证合法读者能访问所需路径。完整 SAN、服务端证书用途及证书链使用系统根或显式信任根验证。新版本验证失败保留最后可用版本，直到其服务证书路径过期；新完整握手使用已采纳的新版本，不中断已有连接。对于只在启动时读取 PEM 的第三方进程，仍需要该应用自己的重载机制。

## 3. 共享 SQL：协调多个 Manager

需要跨副本原生证书管理时，使用共享的 PostgreSQL 或 MySQL 数据库（SQLite 适用于本地存储），宿主提供 `database/sql` 驱动。以 PostgreSQL 为例，调用 `sqlstore.New(db, sealer, sqlstore.WithDialect(sqlstore.DialectPostgres))` 和 `sqlstore.NewLeaser(db, sqlstore.WithLeaseDialect(sqlstore.DialectPostgres))`，检查两者返回错误。启动副本前在授权的 schema 初始化流程中执行两个对象各自的 `Migrate(ctx)`。各副本使用相同账本/租约表名、方言、Sealer 密钥环与签发器配置，并注入 `WithStore(store)` / `WithLeaser(leaser)`。同步时钟并使用相互兼容的软件版本。

定期续签维护回调会获取并续期带围栏的维护租约，失租时取消维护；逐证书事务围栏保护运行。各副本同步存储变更（默认 15 s），刷新已采纳的内存快照，元数据没有变化时无需解密证书 Bundle。共享数据库和租约**不等于**自动完成 ACME 挑战路由，也不代表所有节点证书瞬间更新。适合时优先用 DNS-01 与统一授权的 DNS 驱动配置；HTTP-01/TLS-ALPN-01 需要正确安排路由，让可处理对应挑战并共享状态的服务接收请求。手动直接调用 `Issue`/`RenewDue` 并不执行维护选主。首次主动扫描只能由指定协调者触发，或直接等待注册的带围栏维护回调；不要在每个副本分别直接启动一次扫描。 数据库等待耗尽租约有效期时视为失租，而非续期成功。

## 4. 运维检查及故障处理

- 启用签发前核实域名解析、公开挑战入口或 DNS 服务商区域与凭据、系统时间、CA 信任、状态目录安全。先离线验证；首次采纳前冷启动的就绪状态可能为 false。
- 观察当前持久化操作，而非只看现有服务证书状态。`IssueAsync` 返回受理而不代表成功；使用 run ID 与终态读回（或管理 API 事件流后读回）。只有已采纳证书用于服务，续签失败不应覆盖既有有效版本。
- 订单、CSR 提交、下载或轮询结果不确定时为 `unknown`（`order_unconfirmed` / `order_poll_timeout`）。先核实精确操作和 CA 结果，再按需显式使用 `ResetRun(ctx, certID, operationID)` 放弃旧订单。Force 无法绕过未知订单围栏或 CA 退避。CA 明确返回无效的订单才可重试；部署失败可能保留已验证候选证书，应查看候选状态而非自动发起新订单。
- 遇到 `ErrCommitPending` 时，通过正常存储读取/操作核对持久状态，不能视作已回滚。不要降级或删除待恢复账本日志来重试；保留加密备份及最后有效服务版本。
- 监控证书有效期、服务链有效性、逐域就绪、续签异常、持久发布状态；仅记录脱敏诊断。不得在日志暴露私钥文件、凭据、验证 token 或未脱敏的签发草稿。

相关参考：[HTTPS Runtime](../../https/README.zh.md) · [存储与发布](storage.zh.md) · [DNS 驱动](../../dns/README.zh.md) · [CLI](../../cmd/fastcert/README.zh.md)。
