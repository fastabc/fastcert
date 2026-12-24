# FastCert 源模块与 CLI 制品发布验收

[English](releasing.md)

FastCert 的 Go 模块拥有独立版本边界。根仓标签不会发布任何嵌套模块。带本地 replace 的 checkout 能编译 CLI 归档，并不代表 `go install ...@version` 可用。

## 源模块清单

受控的 [module layout](../scripts/module-layout.json) 列出 16 个独立模块、最低 Go 版本及角色：

- 根 `github.com/fastabc/fastcert`，独立消费，Go 1.25.0，Go 模块依赖仅 FastKit。
- 主源码发布闭包：root、`issuer/xacme`、`dns/prop`、`dns/libdns`，最后 `https`，包含嵌入式运行时及可选 ACME、按需 DNS。
- 可选兼容 issuer/DNS 和 6 个隔离云厂商有独立源码门禁；CLI 在真实完整依赖闭包就绪后才可发布其嵌套模块版本。
- `store/sql/integration`、`test/pebble` 是测试模块，不是发布制品。

同仓开发替换明确存在并由清单检查。当前候选不等于已发布 v0.2.0，测试不把占位版本或本地 replace 伪造成远端真实版本。

## 本地与 CI 验收

```sh
# 可用 GO=/absolute/path/to/go 指定真实 Go 1.25.0 最低工具链
make check-module-layout test-root
make check-root-platforms

# 独立的可选模块全量门禁使用 Go 1.27.5+
make test-submodules test-https-consumer test-source-consumers
make test-pebble
make dist VERSION=v0.0.0-dryrun && make dist-verify
```

- 根模块同时核对精确模块身份、生产和测试包 import 闭包。HTTPS 核对默认、仅 ACME、仅 Cloudflare、仅 TencentCloud、双 DNS 五种构建标签的生产及测试依赖。默认不链接根 Manager、协议签发器和 DNS；仅 HTTP-01/TLS-ALPN-01 的 ACME 不链接 DNS adapter/prop。标签依赖仍可能列入 Module 元数据，这不等于实际编译链接。轻量 libdns 和 CLI lite 排除重云 SDK，full 包含 6 个云模块。CLI 二进制纯度使用生产 main import 图；测试有意构造其它驱动应另行看待。libdns 聚合定义从同一组定义生成，门禁检查产物未漂移。
- 各标签配置分别 vet/race，不重复枚举。普通嵌套模块单测，`make test-all` 只执行一次独立 Pebble 模块。 `check-root-platforms` 编译 Linux/macOS/Windows 的 amd64/arm64 生产和测试包，非本机目标仅做 compile-only，不宣称文件系统和网络运行时实测。
- `test-https-consumer` 使用显式同仓替换验证当前源码。独立的 `test-source-consumers` 从候选工作区受控和非忽略的未跟踪文件生成 5 个临时 Go module ZIP，排除嵌套模块，补齐所需 LICENSE。内容哈希决定的 `v0.2.0-testrelease.g...` 仅写临时 archive manifest，不修改受控 go.mod/go.sum。root/HTTPS 两个独立 Consumer 使用各自新的 module cache、严格本地 file proxy、无 replace、已核对外部依赖校验和与 Go module hash 校验。真实 FastKit 等库保持固定真实版本及校验和，只有模拟 FastCert 版本不能出现在公共 SumDB；缺少真实校验和或缓存依赖即失败。依赖预热与离线彩排分开，不触达外部 CA/DNS 或生产系统。
- 根 Consumer 生成临时自签证书、调用公开 core API、拒绝损坏 PEM；HTTPS Consumer 编译运行五种特性组合、只读校验配置、以临时私有 CA 和真实 loopback 请求验证反代/TLS 接入。这证明候选源码可打包及独立消费，不代表远端真实标签存在。
- GitHub CI 只验证 master/PR；最低 Go job 独立执行根模块及 compile-only 目标。CLI Release workflow 保留手动 dry-run；即便在 tag ref 上手工 dispatch 也不发布。

最低版本验证：将 `GO` 指向精确的 1.25.0、1.25.5、1.26.0 或 1.27.5，执行 `make check-module-minimum`。目标按各 go.mod 声明筛选，并以只读 manifest 执行 vet/race；找不到匹配模块会失败。Pebble 集成在其 1.26.0 构建测试程序，内部拉起的独立 CLI 按自己的 1.27.5 构建，两者不偷换版本。最新工具链的完整标签矩阵另测。PostgreSQL/MySQL 必须在专用临时数据库打开选测；普通 suite 通过并不证明外部方言已验证。

## 获授权后的正式源版本发布

1. FastKit 已有可解析真实版本和核对校验和后，执行根静态清单门禁 `make check-source-release SOURCE_MODULE=.` 与最低 Go 验收，CI 全绿后才推送批准的不可变签名根标签，如 `v0.2.0`。根源码 tag 不触发 CLI 制品发布。
2. 根版本可解析后，依次在 xacme、prop、轻量 libdns 固定真实版本和 go.sum，移除本地替换。各执行 `make check-source-release SOURCE_MODULE=issuer/xacme` 等闭包门禁、实际独立消费，再分别发布带子目录前缀的 tag，如 `issuer/xacme/v0.2.0`。各模块独立不可变。
3. `https` 固定这些实发版本后执行 `make https-release-check`（静态清单闭包；存在开发 replace 时必须拒绝），验证真实可达依赖再发布 `https/v0.2.0`。标签上线后执行 `make https-release-consumer-check HTTPS_RELEASE=v0.2.0`，按正常校验策略用新缓存无替换消费。之后才升级外部宿主。
4. 其余可选 issuer/provider 按自身拓扑发布。CLI 全部依赖必须是真实可达版本，执行 `make check-source-release SOURCE_MODULE=cmd/fastcert`。仅推送批准的 `cmd/fastcert/vX.Y.Z` 标签才触发 CLI 制品发布；workflow 拒绝未清理的源码替换，使用全新缓存及指定实际 tag 的 `go install` 验证 lite CLI，再运行验证套件、构建 full/lite 共 12 份归档并校验后上传。这个 GitHub Release 不等于根源码标签。历史根标签 CLI Release 仍可用；新增显式安装使用真实嵌套 CLI Release tag。

上述门禁不创建或移动实际 tag、不上传、不修改真实 DNS、不自动更新其他仓库。跨模块正式发布和部署须另经明确授权。
