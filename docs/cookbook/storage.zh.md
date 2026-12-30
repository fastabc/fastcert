# FastCert 存储与证书文件发布契约

[English](storage.md) · 中文 · [Cookbook 索引](README.zh.md)

FastCert 将证书的**内部状态持久化（`fastkit/objstore.Store`）**与**外部 PEM 文件落盘（`Publisher` / CLI 导出）**清晰解耦：

- **内部状态账本（`objstore.Store`）**：保存证书配置与采纳状态、完整证书链与私钥（`CertificateBundle`）、证书历史版本归档（每证书默认 20 代）、ACME 账号、崩溃恢复检查点（`OrderCheckpoint`）及 DNS 凭据等，是系统唯一的持久化事实源。
- **外部文件发布（`Publisher` / CLI `certExporter`）**：按需将已验证的证书材料写入宿主机目录，供反向代理、独立进程或 `tlsstore.ServingFileSource` 消费。部署钩子可以在采纳前发布已验证的**候选证书**；后续管理导出使用已采纳 bundle。文件落盘不代表进程已加载，也不代表 Manager 已采纳。

---

## 一、内部状态存储（`fastkit/objstore`）

### 逻辑集合（`objstore.Key.Kind`）

所有 `objstore.Store` 后端在 `WithStoreScope`（默认 `objstore.DefaultScope`）下共享 10 个逻辑集合（定义见 [`types.go`](../../types.go)）：

| 集合名 | 常量 | 主键（`Name`） | 用途 |
| --- | --- | --- | --- |
| `certs` | `CollCerts` | `certID` | 证书配置、签发规格、当前代数 `CurrentGeneration` 与解析后的 `CertInfo`（`CertificateRecord`） |
| `bundles` | `CollBundles` | `certID` | 当前已采纳证书的完整材料：`generation`、`cert_url`、`leaf_pem`、`chain_pem`、`fullchain_pem`、`key_pem`、`info`（`CertificateBundle`） |
| `bundle_versions` | `CollBundleVersions` | `<certID>/<20位代数>` | 已采纳证书历史版本归档（默认每证书保留 **20** 代 `DefaultMaxBundleVersions`，可通过 `WithMaxBundleVersions` 或 `Settings.History.MaxBundleVersions` 调整；提供 `ListBundleVersions`、`GetBundleVersion` 与单调代次回滚 `RollbackBundleVersion`） |
| `accounts` | `CollAccounts` | 账号键 | ACME 账号注册信息与账号私钥 |
| `operations` | `CollOperations` | `operationID` | 签发/续期运行记录、候选证书与崩溃恢复检查点（`Order.Ordering`、`Order.Finalizing`） |
| `http01` | `CollHTTP01` | token | HTTP-01 挑战响应键值 |
| `tlsalpn01` | `CollTLSALPN01` | 域名 / IP 键 | TLS-ALPN-01 挑战验证证书 |
| `fences` | `CollFences` | 128 位 SHA-256 十六进制 | 乐观 CAS 事务互斥围栏 |
| `settings` | `CollSettings` | 配置键 | 全局运行、历史保留策略与网络/DNS 默认设置 |
| `dns_credentials` | `CollDNSCreds` | 凭据 ID | 持久化存储的 DNS-01 提供商凭据 |

### 1. 存储后端与静态加密（`fastkit/objstore`）

FastCert 将持久化、WAL 崩溃恢复、静态加密与分布式选主租约统一委托给 [`github.com/fastabc/fastkit/objstore`](https://github.com/fastabc/fastkit) 与 [`store_tx.go`](../../store_tx.go)：

- **`objstore/memory`**（`memory.New()`）：默认内存存储，用于测试或非持久化场景。
- **`objstore/file`**（`file.Open(absDir, file.Options{})`）：单机持久化存储，采用原子快照（`snapshot.fks`）+ CRC32C 二进制增量 WAL（`wal/`），强制校验 `0700` 非软链私有目录并持有排他目录锁。写入落盘确认不确定时（`objstore.ErrCommitUncertain`）转换为 `fastcert.ErrCommitPending`，调用方必须通过存储重读对账，不可盲目重试外部副作用。
- **`objstore/etcd`**：多副本高可用分布式存储与 `objstore.LeaseStore`。`Manager` 会自动通过 `objstore.LeaseStoreOf(store)` 发现底层租约后端（也可显式使用 `WithLeaseStore`），启用 `WithWatchSync(true)` 可基于 `objstore.Follow` 实现亚秒级推送同步。
- **透明 AES-256-GCM 静态加密（`objstore/encrypted.Wrap`）**：通过 `encrypted.Policy{Scope: ..., ProtectAll: true, Keys: keyRing}` 包装任意 `objstore.Store`，配合 `cryptox.StaticKeyRing`、`cryptox.OpenFileKeyRing` 或 `cryptox.CachedKeyRing` 使用。AEAD AAD 绑定 `(policy.Scope, Key.Scope, Key.Kind, Key.Name, KeyID)`，防跨集合/跨部署密文重放，同时保留零解密 `ListMeta` 与在线 `encrypted.Rekey`。
- **只读诊断（`file.OpenReadOnly` / `objstore.NewReadOnly`）**：通过 `file.HasStateWithOptions` 判断本地状态是否存在，使用不占目录锁的 `file.OpenReadOnly` 在存在活动写者时并发只读检查，并通过 `objstore.NewReadOnly` 包装任意 `objstore.Store` 使所有写与租约操作默认 fail-closed 拒绝。

### 2. 证书历史版本归档（默认 20 代）

实现见 [`bundle_versions.go`](../../bundle_versions.go) 与 [`bundle_rollback.go`](../../bundle_rollback.go)。

- 每次证书采纳提交时，会在同一围栏事务内将已采纳的 `CertificateBundle` 归档到 `CollBundleVersions`（键格式 `<certID>/<20位零填充代数>`）。
- 默认每张证书保留最近 **20** 个已采纳版本（`DefaultMaxBundleVersions = 20`），超出上限的旧版本自动清理；可通过 `WithMaxBundleVersions(n)`（传 `0` 关闭）或 `Settings.History.MaxBundleVersions` 调整。
- `ListBundleVersions(ctx, certID)` 按代数倒序返回摘要（不含私钥）；`GetBundleVersion(ctx, certID, gen)` 仅返回公开证书材料（导出历史版本私钥需调用带审计门禁的 `ExportBundleVersionKey(ctx, certID, gen, actor)`）；`RollbackBundleVersion(ctx, certID, gen, opts)` 执行 fail-closed 审计、`ExpectedConfigVersion` 原子前置校验与持锁后的 `DeployHook`/`DeployReceipt` 校验，随后将历史版本以 `CurrentGeneration + 1`（保持代数严格单调递增）恢复为当前激活版本，立即刷新 SNI 快照并记录 `certificate.rollback` 审计事件。
- 配置部署钩子时，Manager 会在调用前及采纳前核对操作归属和有效期。`Shutdown` 会取消回滚并等待钩子退出及账本收尾，钩子应响应上下文取消。若提交回包丢失，Manager 会重读账本确认结果，不会重复调用钩子。外部部署无法确认时，原代次继续服役。先核对目标文件和操作历史，再决定是否用 `ResetOperation` 放弃该操作。
- 删除操作按存储的事务上限分批清理归档，当前归档、证书记录和活动证书在最后一个事务内删除。后台保留策略会核对扫描时的记录修订号，避免删除同一 ID 重建后的新归档。

---

## 二、外部 PEM 文件发布与导出

### 1. `publisher.VersionedPublisher`（推荐生产原子切换）

实现见 [`publisher/versioned.go`](../../publisher/versioned.go)。

```text
<baseDir>/<id>/                                               # 0700，受 allowedRoots 白名单约束
├── current -> versions/00000001-<SHA256FINGERPRINT>-<mode>   # 原子切换的相对符号链接
└── versions/                                                 # 0700
    └── 00000001-<SHA256FINGERPRINT>-key/                     # mode 为 public 或 key
        ├── cert.pem                                          # 0644，叶子证书
        ├── fullchain.pem                                     # 0644，完整证书链
        ├── chain.pem                                         # 0644，中间链（存在时写入）
        └── privkey.pem                                       # 0600，仅 includeKey=true 时写入
```

核心契约与安全边界：
- **根目录白名单与属主保持**：构造时通过 `allowedRoots` 固定允许写入的根目录，并校验路径为规范绝对路径、归属当前运维用户且权限符合 `fsx.OperatorManaged`。在 Unix 上以 `root` 运行时，`VersionedPublisher` 与 `FlatPublisher` 仍可向非 root 服务用户目录写入，并在原子重命名/切换前将新建子目录与暂存文件的属主设置为目标目录的 `(uid, gid)`。版本化发布中，`current` 软链先切换，再设置其属主。
- **禁止执行 Shell**：`Publish` 不接受任何重载命令参数，外部进程重载由发布器之外的编排层处理。
- **两阶段与单调演进**：支持拆分 `Stage` → `Promote` → `Prune` 或单锁 `Publish`；基于实际 DER/证书链重新校验指纹与密钥对，拒绝低于或冲突于当前代数的回退覆盖。
- **崩溃语义与旧版本保留**：若 `current` 已切换，但设置软链属主或同步目录失败，`Promote` 返回 `ErrPublishPending` 且 `Durable=false`。先用 `Current` 核对，再对同一暂存代次重试 `Promote`；不要确认已持久化、清理旧版本或盲目回滚。成功切换后清理保留 **`current` 及其直接上一代**。清理失败可能残留更早代次，应查看 `PromoteResult.PruneError`，持匹配回执调用 `Prune` 重试，不要任意删除。
- **审计门禁**：配置 `AuditHook` 时采用 fail-closed，审计拒绝则不落盘。

### 2. `publisher.FlatPublisher`（扁平目录镜像）

实现见 [`publisher/flat.go`](../../publisher/flat.go)。

```text
<root>/
├── .export-<domain>.lock               # 按域名的导出锁
└── <domain>/                           # 0750，泛域名 * 替换为 _wildcard_
    ├── fullchain.pem                   # 0644
    ├── privkey.pem                     # 0600
    └── revision                        # 0644，SHA-256(certPEM || 0x00 || keyPEM)
```

- 严格、有界解析 PEM 证书与密钥对，验证实际证书链时效与目标域名。目标目录必须为真实、宿主控制的非符号链接目录；在域名级锁内重试时，若内容与文件权限已匹配，就不重写文件，但仍同步目标目录，以补完上次已重命名、目录同步未成功的发布。
- 先暂存并 `fsync` 全部文件，再逐个重命名；检测到中途失败时用备份回滚。多文件重命名不是崩溃原子组，推荐通过 versioned 发布器原子选择完整代次；新代次切换时重新检查证书有效期。

### 3. CLI 导出与默认目录

实现见 [`cmd/fastcert/internal/cli/config_schema.go`](../../cmd/fastcert/internal/cli/config_schema.go)、[`config_flags.go`](../../cmd/fastcert/internal/cli/config_flags.go)、[`config_loader.go`](../../cmd/fastcert/internal/cli/config_loader.go)、[`manager.go`](../../cmd/fastcert/internal/cli/manager.go)、[`output.go`](../../cmd/fastcert/internal/cli/output.go) 与 [`export_lego.go`](../../cmd/fastcert/internal/cli/export_lego.go)。

- 默认工作目录 `--path` 为 `.fastcert`，内部 `objstore/file` 状态库位于 `<path>/state/`（可通过 `--state-key-file`、`--state-key-env` 或 `--state-keyring-dir` + `--state-key-scope` 启用 `objstore/encrypted` AES-256-GCM 静态加密）。
- 导出根目录 `--out` 默认与 `--path` 相同，支持 `--layout lego|flat|versioned`：
  - **`lego`（CLI 默认）**：写入 `<out>/certificates/`（`0700`，泛域名 `*` 替换为 `_`）：
    - `<base>.crt`（`0644`，fullchain PEM）
    - `<base>.key`（`0600`，私钥 PEM）
    - `<base>.issuer.crt`（`0644`，可选签发者证书链；新 bundle 不包含证书链时清除旧文件）
    - `<base>.json`（`0644`，含 `domain`、`cert_id`、`certUrl`、`generation`、`sans`、`ips`、`key_type`、`issuer`、`not_before`、`not_after`、`sha256_fingerprint`）
    - 在私有目录逐文件原子替换，限制备份文件读取大小、拒绝跨证书槽位或陈旧代次覆盖；检测到写入或目录同步失败时尝试回滚。以 `.issuer` 结尾的主域名请选其他布局。
  - **`flat`** / **`versioned`**：分别直接委托给 `publisher.FlatPublisher` 与 `publisher.VersionedPublisher`。
- CLI 的具体参数与导出命令参见 [cmd/fastcert/README.zh.md](../../cmd/fastcert/README.zh.md)。

---

## 三、嵌入式 HTTPS 与运行时消费

- **嵌入式 `https` 模块（ACME 模式）**（[`https/acme.go`](../../https/acme.go)、[`https/acme_settings.go`](../../https/acme_settings.go)）：
  - 强制要求绝对路径的 `StateDir` 和 `SealKeyFile`，并持有状态目录锁。
  - 证书仅以加密形式持久化在 `objstore/file` 中，签发/续期后经内存 `DeployHook` 直接更新运行期 TLS 槽位，**不额外向磁盘导出明文 PEM**。
- **磁盘 PEM 消费端（`tlsstore.OpenServingFileSource`）**（`github.com/fastabc/fastkit/tlsstore`）：
  - 可直接消费同目录常规文件（`CertPath` / `KeyPath`），或通过 `RootDir` 指向 `VersionedPublisher` 的稳定目录消费 `current -> versions/<id>` 原子轮换。
  - 默认每 10 分钟轮询校验并热切换新完整握手证书；新文件校验失败时保留最后有效证书，直到链中成员过期。

---

## 四、运维、备份与恢复建议

1. **明确主备份对象**：
   - 权威数据是 `objstore` 后端（包含 `snapshot.fks` 与 `wal/` 的 `objstore/file` 目录，或 `etcd` 快照）及对应的 **`cryptox.KeyRing` 主密钥**。
   - 外部导出目录（`lego`/`flat`/`versioned`）属于派生视图，可随时从账本重新导出（如 `fastcert export` 或重新调用 `Publisher`）。
2. **`objstore/file` 备份一致性**：
   - 备份前优先停止写入（或调用 `Compact()` / 关闭存储）或在文件系统快照级别采集，确保 `snapshot.fks` 与 `wal/` 来自同一时间点。
3. **加密密钥保管**：
   - 生产环境建议始终通过 `objstore/encrypted.Wrap`（`ProtectAll: true`）启用静态加密，并通过外部 KMS 或受限权限密钥文件（`cryptox.OpenFileKeyRing` / `cryptox.StaticKeyRing`）保管 32 字节密钥；密钥丢失后无法解密历史证书、归档版本、ACME 账号与 DNS 凭据。
4. **权限基线**：
   - `objstore/file` 根目录、`versions/` 及发布目录应仅由服务/运维账号拥有（`0700`）；快照、WAL 分段与所有导出私钥文件必须保持 `0600`（服务消费端若跨受信任同组读取，仅限 `tlsstore.ServingFileSource` 支持的 `0640` 场景）。
