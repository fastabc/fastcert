# FastCert 使用手册（Cookbook）

[English](README.md) · 中文 · [FastCert](../../README.zh.md)

按宿主职责划分的实用接入和运维指南。

| 指南 | 适用场景 |
| --- | --- |
| [宿主接入](host-integration.zh.md) | 选择 proxy/files/ACME、共享或直接嵌入 Manager，配置 HTTPS、挑战、信任及宿主生命周期。 |
| [自动续签与运维](renewal.zh.md) | 冷启动签发、可选外部调度、PEM 自动重载、集中签发、共享 SQL 与故障恢复。 |
| [管理 API](management.zh.md) | 安全接入证书管理、权限门禁、条件写入、运行历史及发布功能。 |
| [存储与发布](storage.zh.md) | 内部账本、加密、版本化/扁平发布、权限及一致性保证。 |

其他参考：[HTTPS Runtime](../../https/README.zh.md) · [DNS 服务商](../../dns/README.zh.md) · [CLI](../../cmd/fastcert/README.zh.md)。

原生自动续签不依赖独立 Worker。对于不负责签发的应用副本，优先使用可信 TLS 网关或只读 PEM 消费。
