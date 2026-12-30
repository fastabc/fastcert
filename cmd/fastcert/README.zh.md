# FastCert 命令行工具（`cmd/fastcert`）

[English](README.md) · 中文

`fastcert` 是一个独立的类 `lego` ACME / TLS 证书命令行工具，基于 [`fastcert`](../../README.zh.md)、[`fastconf`](https://github.com/fastabc/fastconf)（`v1.11.0`）、`issuer/acmex`、`dns/prop` 以及全部 **32 家内置无状态 `libdns` 提供商** 构建。

---

## 安装与构建变体

### 免编译一键安装（`get.sh`）

直接从 [GitHub Releases](https://github.com/fastabc/fastcert/releases) 下载匹配当前系统与架构的预编译二进制，并自动完成 `SHA256SUMS` 校验（纯 POSIX `sh`，兼容 Linux、macOS 及 Git Bash）：

```sh
# 完整版（默认，内置全部 32 家 libdns 提供商）
curl -fsSL https://raw.githubusercontent.com/fastabc/fastcert/master/get.sh | sh

# 轻量版（26 家轻量 libdns 提供商，约 13 MiB）
curl -fsSL https://raw.githubusercontent.com/fastabc/fastcert/master/get.sh | sh -s -- --lite

# 指定版本与安装目录
curl -fsSL https://raw.githubusercontent.com/fastabc/fastcert/master/get.sh | sh -s -- --version cmd/fastcert/v0.3.7 --dir /usr/local/bin
```

[`get.sh`](../../get.sh) 支持的参数与环境变量：`--full` / `--lite`（`FASTCERT_VARIANT`）、`--version`（`FASTCERT_VERSION`）、`--dir`（`FASTCERT_INSTALL_DIR`）、`--base-url`（`FASTCERT_RELEASE_BASE_URL`，便于内网镜像源部署）。

### 下载预构建二进制（GitHub Releases）

新版 CLI GitHub Release 使用真正的 `cmd/fastcert/vX.Y.Z` 标签，标题为 `vX.Y.Z (CLI)`。仅稳定版 CLI Release 设为 Latest，SDK Release 和预发布均不设 Latest。安装脚本仅接受 `cmd/fastcert/vX.Y.Z` 标签。根源码 tag 不触发二进制制品发布。参阅[开发与发布工具](../../tools/README.md)及[发布验收](../../CHANGELOG.md#release-qualification)；本地归档或候选测试不能证明 CLI 已发布。

[GitHub Releases](https://github.com/fastabc/fastcert/releases) 提供 `linux`、`darwin`、`windows`（`amd64` / `arm64`）两种变体的预编译包与 `SHA256SUMS` 校验清单：
- `fastcert_<version>_<os>_<arch>.tar.gz`（Windows 为 `.zip`）— 内置全部 32 家 `libdns` 提供商
- `fastcert-lite_<version>_<os>_<arch>.tar.gz`（Windows 为 `.zip`）— 仅含 26 家轻量 `libdns` 提供商（不含 6 大云 SDK）

### 从源码构建

在仓库根目录运行。候选构建需要 Go 1.27.5+、Python 3.11+ 和 Git。工具使用临时模块代理，输出写到指定的绝对路径，构建时无需公开的 v0.4.0 标签。

```sh
out="$(mktemp -d)"
python3 tools/fastcert.py candidate run v0.4.0 -- go -C cmd/fastcert build -o "$out/fastcert" .
python3 tools/fastcert.py candidate run v0.4.0 -- go -C cmd/fastcert build -tags fastcert_lite -o "$out/fastcert-lite" .
"$out/fastcert" version
"$out/fastcert-lite" version
```

### 安装已发布的源码版本

以下命令安装已发布的 v0.3.7。等 SDK 和 CLI 的 v0.4.0 标签均发布后，才能替换为 `v0.4.0`；现在请用上面的命令构建候选。

```sh
go install github.com/fastabc/fastcert/cmd/fastcert@v0.3.7
# 或改用 Lite
# go install -tags fastcert_lite github.com/fastabc/fastcert/cmd/fastcert@v0.3.7
```

Release 预编译制品带有版本标记；直接通过 Go 源码安装的 CLI 可能显示 `dev`，用 `go version -m $(command -v fastcert)` 可确认真实模块版本。

验证版本与内置厂商数：

```sh
fastcert version
fastcert dns list
```

---

## 快速上手

同时支持子命令前置（`fastcert run ...`）与 `lego` 风格参数前置（`fastcert ... run`）两种写法。

### 1. DNS-01 泛域名证书（配合 `.env` `export` 模板）

```sh
# 一键导出任意厂商的 .env 模板（带 export 前缀与别名提示）
fastcert dns env cloudflare >> .env
# 编辑 .env 填入 CLOUDFLARE_DNS_API_TOKEN

# 申请根域 + 泛域名证书（自动加载 .env 与进程环境变量）
fastcert run -m ops@example.com -d example.com -d '*.example.com' --dns cloudflare
```

也可以像 `lego` 一样直接通过命令行前缀环境变量运行：

```sh
CLOUDFLARE_DNS_API_TOKEN=your_token \
  fastcert --email ops@example.com --dns cloudflare --dns.zone example.com -d example.com -d '*.example.com' run
```

默认留空 `--dns.zone` 自动发现权威区；后一示例提供显式覆盖。先运行 `fastcert preflight`（同一份配置）查看每个域名的挑战记录和解析出的 Zone；如发现失败，请手工填写真实权威区。

### 2. 独立 HTTP-01 与 TLS-ALPN-01 监听

```sh
# 独立 HTTP-01 监听 :80（自定义端口支持 --http=:8080 或 --http --http.port :8080）
fastcert run -m ops@example.com -d example.com --http

# 独立 TLS-ALPN-01 监听 :443（自定义端口支持 --tls=:4433 或 --tls --tls.port :4433）
fastcert run -m ops@example.com -d example.com --tls
```

### 3. 公网 IP 证书（RFC 8738）

```sh
# 通过 --ip 指定公网 IP（直接写在 -d 中也会自动识别归类）
fastcert run -m ops@example.com --ip 203.0.113.10 --http --profile shortlived
```

### 4. 离线自签名开发 / 内网证书

```sh
fastcert run --ca selfsigned -d localhost -d '*.local.test' --ip 127.0.0.1
```

### 5. 交互式手工 DNS-01

```sh
fastcert run -m ops@example.com -d example.com -d '*.example.com' --dns manual
```

### 6. 定时续期与 Shell 集成（`eval`）

```sh
# 按提前 30 天的窗口续期符合自动续期策略的证书（适合 cron / systemd timer）
fastcert renew --days 30

# 续期指定证书或强制立即续期
fastcert renew example.com --force

# 安全导出证书文件路径与元数据为 shell 变量
eval "$(fastcert env example.com)"
echo "$FASTCERT_FULLCHAIN  $FASTCERT_KEY  $FASTCERT_NOT_AFTER"
```

`fastcert run` 保存的记录默认启用自动续期。嵌入式调度器和 Web API 的 `renew-due` 只处理 `enabled` 与 `auto_renew` 均为真的记录。CLI 的 `fastcert renew` 未指定目标时沿用同一自动续期策略。显式指定证书时采用手动策略，即使该证书未启用自动续期；已禁用证书始终不可续期。未提供 `days` 时沿用证书自身的续期窗口；配置文件、`.env`、环境变量或命令行 `--days` 中显式提供的值可覆盖本次续期窗口。同一证书已有未过期的签发运行时，请等待该运行结束再重试。

---

## 分层配置、`.env` / `export` 与密钥脱敏（`fastconf`）

`fastcert` 基于 `fastconf v1.11.0` 按优先级从低到高合并 4 层配置：

1. **可选配置文件**：通过 `--config` / `-c`、`FASTCERT_CONFIG` 指定，或自动发现 `<path>/fastcert.{yaml,yml,toml,json}` 与 `./fastcert.{yaml,yml,toml,json}`。
2. **`.env` 文件**：自动发现 `<path>/.env` 与 `./.env`，并支持重复传入 `--env-file` 或 `FASTCERT_ENV_FILE`（可用 `--no-dotenv` 禁用自动发现）。
   - 原生支持 `export KEY=VALUE` 语法、单双引号转义与 `#` 注释。
   - **绝不调用 `os.Setenv`**，不污染进程环境。
3. **进程环境变量**：`FASTCERT_*`（使用 `__` 表示层级，如 `FASTCERT_DNS__PROVIDER`）以及各 DNS 厂商标准环境变量。
   - 进程环境变量始终覆盖 `.env`（即使显式设为空串 `""`）。
4. **显式命令行参数**（`cliflag`）：只有用户实际传入的参数才覆盖下层配置，未传入的参数默认值不会冲掉 `.env` 或配置文件。

显式指定的配置或环境文件（含 `FASTCERT_CONFIG`、`FASTCERT_ENV_FILE`）必须存在且为普通文件；自动发现的文件可不存在。

对于 `run` 与 `renew`，仅显式提供的 `network_stack`、`dns.propagation_mode`、`dns.timeout`、`dns.interval`、`dns.delay` 和 `dns.resolvers` 会更新 Manager 已保存的设置；省略字段沿用已保存的设置（新状态使用内置默认值）。通过 `0s` 恢复对应时长的默认值，使用 `resolvers: []` 恢复系统解析器选择。`config dump` 展示 CLI 配置架构与合并后的输入层，并非 Manager 已保存的设置。

### 配置文件中的变量插值

可在 `fastcert.yaml` 中使用 `${VAR}` 引用进程环境变量或 `.env` 中的变量，避免将密钥写入 Git 仓库：

```yaml
# fastcert.yaml
path: .fastcert
layout: lego
ca: letsencrypt
email: ops@example.com
dns:
  provider: cloudflare
  zone: "${CERT_DNS_ZONE:example.com}"
dns_creds:
  cloudflare:
    api_token: "${CLOUDFLARE_DNS_API_TOKEN:?missing cloudflare token}"
```

### 生成配置模板与来源溯源

```sh
# 从强类型 CLI 配置结构体自动生成模板
fastcert config template --format env         # KEY=value 格式
fastcert config template --format export      # export KEY=value 格式
fastcert config template --format yaml        # 带注释的 YAML
fastcert config template --format jsonschema  # Draft 2020-12 JSON Schema

# 查看最终生效配置（所有密钥自动脱敏为 ***REDACTED***）
fastcert config dump
fastcert config dump --format json

# 精确排查某个字段到底来自配置文件、.env、进程 env 还是命令行参数（密钥自动脱敏）
fastcert config explain email
fastcert config explain dns_creds.cloudflare.api_token
```

---

## 输出布局与本地状态存储

内部 ACME 账号、崩溃安全检查点、证书历史版本归档（每证书默认 20 代）、运行历史及已保存的 DNS 凭据位于 `<path>/state`（权限 `0700`、带排他目录锁的 `fastkit/objstore/file` Snapshot+WAL 存储）。单个 PEM 文件原子替换；需要同时切换整套证书时请选择 `versioned`。FastCert 在 `DeployHook` 完成后校验 `DeployReceipt`；若落盘失败，候选证书会被保留，下次重试无需重新向 CA 下单。完整的 `objstore` 与发布器磁盘契约见 [docs/cookbook/storage.zh.md](../../docs/cookbook/storage.zh.md)。

自 v0.3.5 起，`inspect --json` 使用 `operations` 返回操作历史。若回滚部署中断，先核对目标文件、操作状态和当前代次。确认外部结果并决定放弃该操作后，才执行 `fastcert reset <id>`。重置不会撤销已经写入的文件。

配合同版 SDK，`list --json` 和 `inspect --json` 会返回非空[证书标签](../../docs/cookbook/management.zh.md#证书标签)。这些公开路由信息通过 SDK 或 Web API 管理。CLI 保留已有标签，不提供标签参数。

### 三种输出布局（`--layout`）

| 布局 | 默认 | `--out` 目录结构（默认与 `--path` 相同） |
| :--- | :---: | :--- |
| **`lego`** | **是** | `<out>/certificates/<domain>.{crt,key,issuer.crt,json}`（泛域名 `*.a.com` → `_.a.com`，Unix 证书目录权限 `0700`，私钥 `0600`；仅在存在证书链时写 issuer 文件；以 `.issuer` 结尾的域名请选择其他布局） |
| **`flat`** | 否 | `<out>/<domain>/{fullchain.pem,privkey.pem,revision}`（复用 `publisher.FlatPublisher`，暂存提交+失败回滚） |
| **`versioned`** | 否 | `<out>/<id>/versions/<gen>-<sha>-key/{cert.pem,chain.pem,fullchain.pem,privkey.pem}` + 原子 `current` 软链（复用 `publisher.VersionedPublisher`） |

Lego 导出使用 JSON 元数据将文件槽位绑定到证书 ID 和已采纳代次。无法确认现有文件归属时，请选择独立输出目录或 versioned 布局；旧代不能覆盖新代。`env` 与 `--export-env` 输出实际已采纳路径，不存在的可选文件会明确输出 `unset`。

随时可将账本中已采纳的证书重新导出为其他布局：

```sh
fastcert export example.com --layout versioned --out /etc/ssl/fastcert
```

### 可选状态库静态加密

提供单个 32 字节非零密钥（支持原始字节、64 位 hex 或 base64，通过 `cryptox.StaticKeyRing` 加载），或使用多密钥目录（`cryptox.OpenFileKeyRing`）支持密钥轮换，即可启用 `fastkit/objstore/encrypted`（AES-256-GCM）对 `<path>/state` 进行静态加密：

```sh
export FASTCERT_MASTER_KEY="$(openssl rand -hex 32)"
fastcert run --state-key-env FASTCERT_MASTER_KEY --ca selfsigned -d internal.local
# 或从仅所有者可读（0400/0600）的常规文件读取密钥：
fastcert list --state-key-file /etc/fastcert/state.key
# 或使用受管多密钥目录（支持轮换及可选 --state-key-scope）：
fastcert list --state-keyring-dir /etc/fastcert/keyring --state-key-scope prod-edge
```

---

## 内置 DNS-01 提供商（32 家 `libdns` + `manual`）

每个提供商的每个字段均自动支持以下凭据来源（优先级从低到高）：
1. 标准环境变量 `EnvFallback`（见下表）与常见 `lego`/厂商别名（如 `CF_DNS_API_TOKEN`、`ALIYUN_ACCESS_KEY_ID`、`DNSPOD_SECRET_ID`、`GOOGLE_APPLICATION_CREDENTIALS`）
2. 规范前缀变量 `FASTCERT_<PROVIDER>_<FIELD_KEY>`（如 `FASTCERT_CLOUDFLARE_API_TOKEN`）
3. 账本中保存的命名凭据档 `--dns.cred-id <id>`（通过 `fastcert dns cred set` 录入）
4. 命令行显式覆盖 `--dns.cred key=value`（最高优先级）

执行 `fastcert dns info <provider>` 可查看某厂商全部字段及识别的环境变量别名，执行 `fastcert dns env <provider>` 可导出 `.env` 模板。

### 26 家内置轻量提供商（`dns/libdns/all`）

| 提供商 | 别名 | 主要必填环境变量 |
| :--- | :--- | :--- |
| `acmedns` | `acme_dns` | `ACME_DNS_USERNAME`、`ACME_DNS_PASSWORD`、`ACME_DNS_SUBDOMAIN`、`ACME_DNS_API_BASE` |
| `alidns` | `alicloud`, `aliyun` | `ALICLOUD_ACCESS_KEY`、`ALICLOUD_SECRET_KEY` |
| `cloudflare` | `cf` | `CLOUDFLARE_DNS_API_TOKEN` |
| `cloudns` | — | `CLOUDNS_AUTH_PASSWORD`（及 `CLOUDNS_AUTH_ID` / `CLOUDNS_SUB_AUTH_ID` / `CLOUDNS_SUB_AUTH_USER`） |
| `duckdns` | `duck_dns` | `DUCKDNS_TOKEN` |
| `dynv6` | — | `DYNV6_HTTP_TOKEN` |
| `easydns` | — | `EASYDNS_TOKEN`、`EASYDNS_KEY` |
| `edgeone` | `tencent_edgeone`, `edge_one` | `EDGEONE_SECRET_ID`、`EDGEONE_SECRET_KEY` |
| `gandi` | — | `GANDI_BEARER_TOKEN` |
| `godaddy` | `go_daddy` | `GODADDY_API_TOKEN` |
| `he` | `hurricane`, `hurricane_electric` | `HURRICANE_API_KEY` |
| `hetzner` | — | `HETZNER_API_KEY` |
| `huaweicloud` | `huawei`, `huawei_cloud` | `HUAWEICLOUD_ACCESS_KEY_ID`、`HUAWEICLOUD_SECRET_ACCESS_KEY` |
| `ionos` | — | `IONOS_API_KEY` |
| `namecheap` | — | `NAMECHEAP_API_KEY`、`NAMECHEAP_API_USER` |
| `namesilo` | — | `NAMESILO_API_KEY` |
| `netcup` | — | `NETCUP_CUSTOMER_NUMBER`、`NETCUP_API_KEY`、`NETCUP_API_PASSWORD` |
| `porkbun` | — | `PORKBUN_API_KEY`、`PORKBUN_SECRET_API_KEY` |
| `powerdns` | `pdns` | `PDNS_API_URL`、`PDNS_API_KEY` |
| `rfc2136` | `bind`, `tsig` | `RFC2136_TSIG_KEY`、`RFC2136_TSIG_SECRET`、`RFC2136_NAMESERVER` |
| `spaceship` | — | `SPACESHIP_API_KEY`、`SPACESHIP_API_SECRET` |
| `tencentcloud` | `tencent_cloud`, `dnspod` | `TENCENTCLOUD_SECRET_ID`、`TENCENTCLOUD_SECRET_KEY` |
| `unifi` | — | `UNIFI_API_KEY`、`UNIFI_SITE_ID`、`UNIFI_BASE_URL` |
| `vercel` | — | `VERCEL_API_TOKEN` |
| `volcengine` | `volc`, `volc_engine`, `bytedance` | `VOLC_ACCESSKEY`、`VOLC_SECRETKEY` |
| `westcn` | `west_cn`, `west` | `WESTCN_USERNAME`、`WESTCN_API_PASSWORD` |

### 6 家内置云厂商提供商（传入 `-tags fastcert_lite` 时裁减）

| 提供商 | 别名 | 主要环境变量 |
| :--- | :--- | :--- |
| `azure` | `azure_dns`, `azuredns` | `AZURE_SUBSCRIPTION_ID`、`AZURE_RESOURCE_GROUP`（及 `AZURE_TENANT_ID`、`AZURE_CLIENT_ID`、`AZURE_CLIENT_SECRET`） |
| `googleclouddns` | `google_cloud_dns`, `gcloud` | `GCE_PROJECT`（`GOOGLE_CLOUD_PROJECT`）、`GCE_SERVICE_ACCOUNT`（`GOOGLE_APPLICATION_CREDENTIALS`，支持 JSON 内容或文件路径） |
| `linode` | `akamai_linode` | `LINODE_TOKEN`（`LINODE_API_TOKEN`） |
| `netlify` | — | `NETLIFY_TOKEN`（`NETLIFY_PAT`） |
| `oraclecloud` | `oci`, `oci_dns`, `oracle_cloud` | `OCI_CONFIG_FILE`、`OCI_COMPARTMENT_OCID`、`OCI_TENANCY_OCID`、`OCI_USER_OCID`、`OCI_PUBKEY_FINGERPRINT`、`OCI_PRIVKEY_FILE`、`OCI_REGION` |
| `route53` | `aws_route53` | `AWS_ACCESS_KEY_ID`、`AWS_SECRET_ACCESS_KEY`、`AWS_REGION`、`AWS_PROFILE`、`AWS_HOSTED_ZONE_ID`（支持 IAM Role / 默认配置） |

Google Cloud DNS 的 CLI 接受受权限保护的本地 JSON 文件。执行 `dns cred set` 时保存的是实际 JSON 内容而非宿主路径；建议对已存储的凭据开启状态库加密。已存储的凭据不会被解释为文件路径。

各提供商二进制体积实测详见 [dns/README.zh.md](../../dns/README.zh.md)。

---

## 命令参考

| 命令 | 别名 | 说明 |
| :--- | :--- | :--- |
| `run` | `obtain`, `issue` | 配置并签发证书，完成后原子导出到磁盘 |
| `renew [id...]` | — | 按手动策略续期指定证书，或按自动策略续期所有已启用自动续期的证书 |
| `list` | `ls` | 列出已管理证书的状态、代次与剩余有效期 |
| `inspect [id]` | `show` | 查看证书详情、导出路径与最近执行历史 |
| `preflight [id]` | `check`, `doctor` | 签发前无副作用预检（时钟、SAN、EAB、DNS 凭据） |
| `dns list` | `dns ls` | 列出所有内置 `libdns` 提供商及必填环境变量 |
| `dns info <name>` | `dns show` | 查看指定提供商字段、别名及全部识别的环境变量 |
| `dns env <name>` | `dns export` | 输出指定提供商的 `export` 风格 `.env` 模板 |
| `dns cred set <id>` | `save` | 将命名 DNS 凭据存入本地状态库（需配合 `--dns`） |
| `dns cred list` | `ls` | 列出已保存的 DNS 凭据档（密钥值自动脱敏） |
| `dns cred rm <id>` | `delete`, `del` | 删除已保存的 DNS 凭据档 |
| `config dump` | `show` | 输出合并后的生效配置（`--format yaml\|json\|toml`，默认脱敏，`--unredacted` 可显示明文） |
| `config explain <path>` | — | 追溯指定配置路径的生效来源层（密钥保持脱敏） |
| `config template` | `init`, `schema` | 生成配置模板（`--format env\|export\|yaml\|jsonschema`） |
| `env [id]` | — | 输出 POSIX 安全转义的 `export FASTCERT_*=...` 供 `eval` 消费 |
| `export [id]` | — | 将已采纳证书按 `--layout` 重新导出到 `--out`（非加锁只读访问，不阻塞活动写者） |
| `versions [id]` | — | 按代次倒序列出证书的归档历史版本（只读） |
| `rollback <id> <gen>` | — | 校验并将指定历史版本单调晋升为 `CurrentGeneration + 1`，同步重新导出 |
| `reset <id>` | — | 清除 `order_unconfirmed` 或失败状态标记 |
| `version` | `-v`, `--version` | 显示 CLI 版本与内置 `libdns` 提供商数量 |

### 常用参数

| 参数 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `--path` | `.fastcert` | 状态账本与默认输出根目录 |
| `--out` | 同 `--path` | 证书导出目录 |
| `--layout` | `lego` | 导出布局：`lego`、`flat`、`versioned` |
| `--config`, `-c` | 自动发现 | YAML / TOML / JSON / INI 配置文件路径 |
| `--env-file` | 自动发现 | 额外加载的 `.env` 文件，支持 `export KEY=VALUE`（可重复） |
| `--no-dotenv` | `false` | 禁用自动发现 `<path>/.env` 与 `./.env` |
| `--ca` | `letsencrypt` | `letsencrypt`（`le`）、`staging`、`zerossl`、`google`（`gts`）、`buypass`、`selfsigned`、`custom` |
| `--server` | — | 自定义 ACME Directory URL（覆盖 `--ca`） |
| `--email`, `-m` | — | ACME 账号联系邮箱 |
| `--id` | 自动推导 | 显式指定证书 ID |
| `--domains`, `-d` | — | 域名 SAN（可重复或逗号分隔；传入 IP 字面量会自动归类到 `--ip`） |
| `--ip` | — | 公网 IP SAN（可重复或逗号分隔） |
| `--key-type`, `-k` | `ec256` | `ec256`（`P256`）、`ec384`（`P384`）、`rsa2048`（`RSA2048`） |
| `--profile` | `auto` | ACME Issuance Profile：`auto`、`shortlived`、`tlsserver` |
| `--days` | 新建记录 `30` | 提前续期窗口（天）；`renew` 时省略则沿用已保存的策略 |
| `--dns` | — | DNS-01 提供商名称、别名或 `manual` |
| `--dns.cred` | — | 内联 `key=value` DNS 凭据覆盖（可重复） |
| `--dns.cred-id` | — | 本地状态库中已保存的 DNS 凭据档 ID |
| `--dns.zone` / `--dns.cname-target` | — | 可选覆盖自动发现的权威 DNS Zone，或显式设置 `_acme-challenge` CNAME 委托目标 |
| `--dns.propagation-mode` | `authoritative_only` | `authoritative_only`、`authoritative_and_recursive`、`delay_only` |
| `--dns.resolvers` | 系统默认 | 自定义递归 DNS 解析器（`host` 或 `host:port`） |
| `--dns.timeout` / `--dns.interval` / `--dns.delay` | `120s` / `2s` / `15s` | DNS-01 传播等待超时、轮询间隔与固定延时；仅非负整秒，`0s` 恢复服务默认值 |
| `--http` / `--http.port` | `false` / `:80` | 独立 HTTP-01 监听（支持简写 `--http=:8080`） |
| `--tls` / `--tls.port` | `false` / `:443` | 独立 TLS-ALPN-01 监听（支持简写 `--tls=:4433`） |
| `--eab.kid` / `--eab.hmac` | — | ACME External Account Binding 凭据（如 ZeroSSL / GTS） |
| `--ca-root` / `--allow-loopback-ca` | — | 自定义 ACME HTTPS 根证书 PEM 及允许回环 CA（Pebble / 内网 CA） |
| `--state-key-env` / `--state-key-file` | — | 非零 32 字节密钥（raw/hex/base64，0400/0600 常规文件），用于 AES-256-GCM 加密本地状态库 |
| `--state-keyring-dir` / `--state-key-scope` | — / `fastcert/cli` | 多密钥 `cryptox.FileKeyRing` 目录（支持轮换）及 AEAD 作用域绑定 |
| `--force` / `--export-env` / `--json` / `--quiet`（`-q`） | `false` | 强制签发续期、输出 shell `export`、输出 JSON、静默进度日志 |
