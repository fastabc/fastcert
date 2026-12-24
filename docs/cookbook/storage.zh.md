# FastCert 存储与证书文件发布契约

[English](storage.md) · 中文 · [Cookbook 索引](README.zh.md)

FastCert 将证书的**内部状态持久化（`Store`）**与**外部 PEM 文件落盘（`Publisher` / CLI 导出）**清晰解耦：

- **内部状态账本（`Store`）**：保存证书配置与采纳状态、完整证书链与私钥（`CertificateBundle`）、ACME 账号、崩溃恢复检查点（`OrderCheckpoint`）及 DNS 凭据等，是系统唯一的持久化事实源。
- **外部文件发布（`Publisher` / CLI `certExporter`）**：按需将已验证的证书材料写入宿主机目录，供反向代理、独立进程或 `tlsstore.ServingFileSource` 消费。部署钩子可以在采纳前发布已验证的**候选证书**；后续管理导出使用已采纳 bundle。文件落盘不代表进程已加载，也不代表 Manager 已采纳。

---

## 一、内部状态存储（`Store`）

### 逻辑集合

`FileStore`、`store/sql` 与 `MemoryStore` 共享 9 个逻辑集合（定义见 [`types.go`](../../types.go)）：

| 集合名 | 常量 | 主键（`id`） | 用途 |
| --- | --- | --- | --- |
| `certs` | `CollCerts` | `certID` | 证书配置、签发规格、当前代数 `CurrentGeneration` 与解析后的 `CertInfo`（`CertificateRecord`） |
| `bundles` | `CollBundles` | `certID` | 已采纳证书的完整材料：`generation`、`cert_url`、`leaf_pem`、`chain_pem`、`fullchain_pem`、`key_pem`、`info`（`CertificateBundle`） |
| `accounts` | `CollAccounts` | 账号键 | ACME 账号注册信息与账号私钥 |
| `operations` | `CollOperations` | `operationID` | 签发/续期运行记录、候选证书与崩溃恢复检查点（`Order.Ordering`、`Order.Finalizing`） |
| `http01` | `CollHTTP01` | token | HTTP-01 挑战响应键值 |
| `tlsalpn01` | `CollTLSALPN01` | 域名 / IP 键 | TLS-ALPN-01 挑战验证证书 |
| `fences` | `CollFences` | 256 个 SHA-256 桶 | 并发写事务互斥围栏 |
| `settings` | `CollSettings` | 配置键 | 全局运行与网络/DNS 默认设置 |
| `dns_credentials` | `CollDNSCreds` | 凭据 ID | 持久化存储的 DNS-01 提供商凭据 |

### 1. 本地文件存储：`FileStore`

实现见 [`store_file.go`](../../store_file.go) 与 [`store_file_journal.go`](../../store_file_journal.go)。

#### 目录与文件布局

根目录权限为 `0700`（须满足 `fsx.OperatorManaged`），集合目录名与记录文件名均使用 **小写 Hex 编码**，记录文件权限固定为 `0600`（单条信封上限 16 MiB）：

```text
<state_dir>/
├── .fastcert.lock                      # 排他文件锁（OwnerOnly）
├── .fastcert-journal/                  # 多记录事务 redo 日志（0700）
│   └── committed/manifest.json         # 已提交事务清单（0600，上限 64 MiB）
├── 6365727473/                         # hex("certs")
│   └── <hex(certID)>.json              # CertificateRecord 信封（0600）
├── 62756e646c6573/                     # hex("bundles")
│   └── <hex(certID)>.json              # CertificateBundle 信封（0600，含私钥）
└── ...                                 # 其余集合目录
```

#### 记录信封与静态加密

每条 `.json` 记录均封装为 `fileEnvelope`：

```json
{
  "collection": "bundles",
  "id": "example.com",
  "updated_at_ms": 1700000000000,
  "revision": 3,
  "encrypted": true,
  "ciphertext": "..."
}
```

- **配置 `Sealer` 时**（例如 [`SecretBoxSealer`](../../sealer_default.go)，版本化 AES-256-GCM）：载荷加密后写入 `ciphertext`，并将 `fastcert_file/<len(collection)>:<collection>/<id>` 作为 AEAD AAD 绑定记录身份，防止跨集合或跨 ID 替换密文。
- **未配置 `Sealer` 时**：载荷以明文 JSON 字节数组（Base64 编码）写入 `plaintext`，`encrypted` 为 `false`。如果库中已有加密记录但未提供 `Sealer`，读取与写入均会显式报错，不会静默覆写或重置版本号。

#### 原子提交、崩溃恢复与只读诊断

- 多记录事务先将全部变更记录加密、自检可解密后写入 `.fastcert-journal/committed/manifest.json`（通过 `fsx.StageDir` 原子落盘并同步目录），再逐条通过 `.record-<nonce>`（`0600`）+ `fsync` + 原子重命名应用到各集合目录，最后原子重命名并清理日志目录。
- 每次正常操作持锁后会先执行 `recoverJournal`，自动重放未完成的已提交日志。
- 若持久化提交结果不确定或恢复受阻，返回 `ErrCommitPending`：调用方应通过存储重读状态进行对账，不可将其视为回滚或重复发起外部副作用。
- 旧版本不识别 `.fastcert-journal` 的二进制**不得**与存在待恢复日志的新版目录共开或降级打开。
- 诊断场景可使用 `NewReadOnlyFileStore(dir, sealer)`：不创建文件、不重放日志、拒绝所有写入，若存在未恢复日志直接返回 `ErrCommitPending`。

### 2. SQL 数据库存储：`store/sql`

实现见 [`store/sql/schema.go`](../../store/sql/schema.go)、[`store/sql/store.go`](../../store/sql/store.go) 与 [`store/sql/lease.go`](../../store/sql/lease.go)。

- 基于纯标准库 `database/sql`，支持 `DialectSQLite`（默认）、`DialectPostgres` 与 `DialectMySQL`。 新建 MySQL 账本和租约表使用字节级精确匹配的 `VARBINARY` 键，而非大小写不敏感的文本排序规则。`Migrate` 仅创建缺失的表，不转换已有字段类型；使用现有表之前需单独核验其 schema。
- **主账本表**（默认表名 `fastcert_ledger`，可用 `WithTableName` 自定义）：
  - 字段：`collection`、`id`、`ciphertext`、`updated_at_ms`、`revision`，联合主键 `(collection, id)`。
  - 配置 `Sealer` 时使用 AEAD 加密存入 `ciphertext`，默认 AAD 为 `<table>/<len(collection)>:<collection>/<id>`（可通过 `WithAADFunc` 覆盖）；未配置 `Sealer` 时仅作标准 Base64 编码（仅限非敏感测试）。
  - 写事务通过 `Fence` 写入 `CollFences` 的 256 个 SHA-256 桶实现数据库内并发串行化。
- **可选分布式租约表**（默认表名 `fastcert_ledger_leases`，通过 `MigrateLeases` 与 `NewLeaser` 启用）：
  - 字段：`name`（主键）、`owner`、`expires_at_ms`，用于多副本部署的维护任务选主。物理 `owner` 字段保存本次租约获取的独立令牌，租约对象则报告配置的副本身份。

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
- **根目录白名单**：构造时通过 `allowedRoots` 固定允许写入的根目录，并校验路径为规范绝对路径、归属当前运维用户且权限符合 `fsx.OperatorManaged`。
- **禁止执行 Shell**：`Publish` 明确拒绝非空 `reload_cmd`。
- **两阶段与单调演进**：支持拆分 `Stage` → `Promote` → `Prune` 或单锁 `Publish`；基于实际 DER/证书链重新校验指纹与密钥对，拒绝低于或冲突于当前代数的回退覆盖。
- **崩溃语义与旧版本保留**：重命名后目录 `fsync` 失败会返回 `ErrPublishPending`，需对账 `Current`/`Promote` 而非盲目回滚；成功切换后清理保留 **`current` 及其直接上一代**。清理失败可能残留更早代次，应查看 `PromoteResult.PruneError`，持匹配回执调用 `Prune` 重试，不要任意删除。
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

- 严格、有界解析 PEM 证书与密钥对，验证实际证书链时效与目标域名。目标目录必须为真实、宿主控制的非符号链接目录；在域名级锁内确认内容与文件权限完全匹配后才跳过写入。
- 先暂存并 `fsync` 全部文件，再逐个重命名；检测到中途失败时用备份回滚。多文件重命名不是崩溃原子组，推荐通过 versioned 发布器原子选择完整代次；新代次切换时重新检查证书有效期。

### 3. CLI 导出与默认目录

实现见 [`cmd/fastcert/internal/cli/config.go`](../../cmd/fastcert/internal/cli/config.go)、[`manager.go`](../../cmd/fastcert/internal/cli/manager.go) 与 [`output.go`](../../cmd/fastcert/internal/cli/output.go)。

- 默认工作目录 `--path` 为 `.fastcert`，内部 `FileStore` 位于 `<path>/state/`（可通过 `--sealer-key-file` 或 `--sealer-key-env` 启用 AES-256-GCM 静态加密）。
- 导出根目录 `--out` 默认与 `--path` 相同，支持 `--layout lego|flat|versioned`：
  - **`lego`（CLI 默认）**：写入 `<out>/certificates/`（`0700`，泛域名 `*` 替换为 `_`）：
    - `<base>.crt`（`0644`，fullchain PEM）
    - `<base>.key`（`0600`，私钥 PEM）
    - `<base>.issuer.crt`（`0644`，中间链，存在时写入）
    - `<base>.json`（`0644`，含 `domain`、`cert_id`、`certUrl`、`generation`、`sans`、`ips`、`key_type`、`issuer`、`not_before`、`not_after`、`sha256_fingerprint`）
  - **`flat`** / **`versioned`**：分别直接委托给 `publisher.FlatPublisher` 与 `publisher.VersionedPublisher`。
- CLI 的具体参数与导出命令参见 [cmd/fastcert/README.zh.md](../../cmd/fastcert/README.zh.md)。

---

## 三、嵌入式 HTTPS 与运行时消费

- **嵌入式 `https` 模块（ACME 模式）**（[`https/acme.go`](../../https/acme.go)、[`https/acme_settings.go`](../../https/acme_settings.go)）：
  - 强制要求绝对路径的 `StateDir` 和 `SealKeyFile`，并持有状态目录锁。
  - 证书仅以加密形式持久化在 `FileStore` 中，签发/续期后经内存 `DeployHook` 直接更新运行期 TLS 槽位，**不额外向磁盘导出明文 PEM**。
- **磁盘 PEM 消费端（`tlsstore.OpenServingFileSource`）**（[`tlsstore/serving_file.go`](../../tlsstore/serving_file.go)）：
  - 可直接消费同目录常规文件（`CertPath` / `KeyPath`），或通过 `RootDir` 指向 `VersionedPublisher` 的稳定目录消费 `current -> versions/<id>` 原子轮换。
  - 默认每 10 分钟轮询校验并热切换新完整握手证书；新文件校验失败时保留最后有效证书，直到链中成员过期。

---

## 四、运维、备份与恢复建议

1. **明确主备份对象**：
   - 权威数据是 `Store`（`FileStore` 目录或 SQL 账本表）及对应的 **`Sealer` 主密钥**。
   - 外部导出目录（`lego`/`flat`/`versioned`）属于派生视图，可随时从账本重新导出（如 `fastcert export` 或重新调用 `Publisher`）。
2. **`FileStore` 备份一致性**：
   - 备份前优先停止写入或在文件系统快照级别采集，确保 `.fastcert-journal/` 与集合目录来自同一时间点；避免在写入中途逐文件拷贝导致账本撕裂。
3. **`Sealer` 密钥保管**：
   - 生产环境建议始终启用 `SecretBoxSealer` 并通过外部 KMS/受限密钥文件保管 32 字节密钥；密钥丢失后无法解密历史证书、ACME 账号与 DNS 凭据。
4. **权限基线**：
   - `FileStore` 根目录、`versions/` 及发布目录应仅由服务/运维账号拥有（`0700`）；状态记录文件、redo 日志与所有导出私钥文件必须保持 `0600`（服务消费端若跨受信任同组读取，仅限 `tlsstore.ServingFileSource` 支持的 `0640` 场景）。
