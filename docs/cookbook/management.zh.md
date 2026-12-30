# 管理 API 与 FastUI

[English](management.md) · 中文 · [Cookbook 索引](README.zh.md)

将 [`httpapi`](../../httpapi) 挂载到宿主已授权的 HTTP 路由。管理 UI 由 FastUI 的 `@fastabc/plugin-cert` 提供。身份认证、逐证书授权、二次授权和审计由宿主负责，FastCert 不替代身份平台。

通过 `httpapi.NewHandler(httpapi.Config{...})` 创建 `http.Handler`，由宿主挂载到现有 API。必须提供与管理路由对应的认证与授权；未注入 AuthHook 时，普通管理路径依赖宿主外层路由检查，并不自动启用鉴权。若使用 AuthHook，逐资源判断证书范围（可通过 `httpapi.AllActions()` 枚举全部动作常量）；仅有写权限或二次授权不等于拥有其他证书的管理权限。敏感操作需配置 Manager 审计钩子（`WithAuditHook`，`httpapi` 统一经 `Manager.EmitAudit` 上报审计事件）及所需的 `StepUpHook`（需 TOTP 验证时返回 `httpapi.ErrStepUpTOTPRequired`）。Cookie/CSRF、会话身份和跨租户隔离由宿主实现。

## 客户端契约

管理 API 路径均相对于实际挂载地址。

v0.4.0 仅通过 `features` 表达能力，移除旧的顶层 `supports_*` 重复字段。概览为轻量投影，并非完整证书记录；配置显式 AuthHook 时，近期操作详情与批量动作执行资源级授权。

### 条件写入

POST 只创建（重复 ID 返回 409）；GET/list 返回 `version`，单条 GET/POST/PUT 返回带双引号的强 ETag。证书 PUT/DELETE 与 settings PUT 需要准确的 `If-Match`（缺失 428、非法 400、过期 412、对象不存在 404）。DNS 凭据 POST 只创建，PUT/DELETE 使用准确的 `If-Match`，厂商身份不可改。

### 证书标签

通过 `CertificateRecord.Labels` 或在证书 POST、PUT 中提交 `"labels":{"tenant":"default","mesh_dist":"edge-wildcard"}`。每张证书最多 16 项，区分大小写。键长 1–63，以 ASCII 字母或数字开头，可含字母、数字及 `._-`。值长 0–128，另可含 `:/@+`。`fastcert.ValidCertificateLabel` 不区分大小写地拒绝 `key`、`secret`、`token`、`password`、`eab` 等凭据前缀。标签对读取者可见，禁止填写凭据。

列表和详情返回非空标签。`GET /certificates?label=tenant:default` 精确匹配一个键值对，加号需编码为 `%2B`。空值仅匹配存在且值为空的键。重复或畸形过滤条件返回 400。FastUI 表单每行填写一项 `键=值`，列表搜索也可用该格式精确匹配。调用方可省略过滤参数，持有证书写权限也可修改路由标签。宿主须独立限制租户可读范围，并在写入时校验目标归属及权限。共享库存的通用列表授权覆盖整组记录；仅授予可读取全库的管理员，或由宿主提供按权威归属隔离的列表。

更新时省略标签（Go 中传 nil）会保留原值，传对象则整组替换，`{}` 清空全部。PUT 需携带当前强 ETag 作为 `If-Match`。修改标签会推进配置版本，不改变签发身份，也不会自动重新部署。操作执行中或外部部署结果待核对时禁止改投其他目标。重置失败部署前须先核对原目标。

`DeployRequest.Labels` 是当前标签的独立副本，回滚也使用当前配置。首次采纳前的签发对应 `Trigger=issue`，后续签发对应 `renew`。仅 `RollbackBundleVersion` 会设置 `Trigger=rollback` 和 `IsRollback=true`。调用方提供的运行元数据无法开启回滚。部署完成后仍须返回精确匹配的回执。

管理与边缘证书共用 Manager 时，须按证书 ID 从宿主可信策略确定用途、租户和目标；不得从可编辑标签、查询参数或回滚标记推导授权。需要分发的记录若未配置发布能力，应在启用前拒绝；发布方无法确认本次候选时，回调返回错误，不能编造成功回执。权威发布端已接收与节点已实际对外使用是不同的观测结果。回滚所需的二次验证和审计由宿主明确配置。

### 签发

`POST /certificates/{id}/issue` 返回 202 和持久化的 `operation_id`，不代表证书已签发完成。通过 `GET /certificates/{id}/operations/{operationId}` 或其 `/events` 流确认结果，断流不算成功。涉及已有操作的 409 仅在对应证书获得独立的操作历史读取授权时披露操作 ID 和状态；本次新受理的 202 仍返回自己的操作回执。重置必须指定确切可重置的 `operation_id`，取消必须指定对应的活动 `operation_id`。`Manager.Issue` 是同步接口。`OperationBroker` 每次运行最多回放 64 条事件，超过 256 个运行时优先淘汰最早的非活动运行；持久化历史用 `ListOperations` 查询。

全局台账 `GET /operations` 使用独立的 `purpose`（如 `issue`、`renew`、`rollback`）与 `trigger`（如 `api`、`cli`、`scheduler`）筛选，待清理 DNS 使用 `has_dns_cleanup`；不保留 `kind` 别名。批量变更需 `certificates.write`，批量签发/删除另外要求相应授权（每次最多 100 个 ID）。

### 读模型

粗粒度 `operation_activity`（`idle`、`active`、`attention`、`unavailable`）与服役代次独立；详细 `last_operation_state`、`last_operation_id` 与 `last_error` 需 AuthHook 明确授予对应证书的 `certificates.runs`。独立授权的 `/operations` 用 `is_current_operation` 标识准确的当前操作，适用于外层路由授权的宿主。`CertInfo` 展示名称使用 `issuer_display_name` / `subject_display_name`。

### 凭据与设置

携带证书 ID 的预检必须先取得对应证书的独立 `certificates.read` 权限，才可复用隐藏配置。新规格使用不带 ID 的无状态预检。未配置 AuthHook 时，仍由宿主外层路由负责授权。

`default_eab` / `eab` 仅读出 `kid`、`configured`；更新时省略即保留，替换或清空传 `{"action":"replace","kid":"…","hmac_key":"…"}` 或 `{"action":"clear"}`，需对应 `settings.eab.write` / `certificates.eab.write` 权限和已配置的审计受理。拒绝未知 CA 和非法时长；DNS 超时/轮询/等待零值恢复 120/2/15 秒。继承 `custom` CA 时须提供证书自身的 `custom_directory_url`。HTTP 创建未传 `auto_renew` 默认为 false，编辑保持省略字段。

### 动态 DNS 表单

`GET /dns/providers`（`dns.read`）返回已注册定义、可用性和安全字段元数据。客户端仅允许选择真实可用的定义；表单读取字段 key、label、type、required/secret、aliases、default 与提示，由已知 Schema 校验凭据写入；仅注册工厂的驱动标记 `schema_known=false`，使用通用键值表单。禁止依赖脱敏凭据回填，也不能在描述中暴露真实密钥。

服务商定义分别返回 `requires_zone` 和 `auto_zone`。支持自动发现的 DNS-01 驱动留空或清空 `dns_zone` 即发现权威区，显式填写即覆盖。非写入预检的 `dns_zone` 检查返回结构化 `dns_zones`（`identifier`、`zone`、`effective_fqdn`），每个成功解析的 SAN 都有对应行；错误或部分成功不等于可直接签发。客户端不得将自动发现结果保存为证书配置；正式签发重新校验目标，并在写入前持久化实际权威区和记录名。发现权威区不代表验证了凭据写权限。

### 发布、历史版本与私钥

Issue 与运行历史不返回私钥。`POST /certificates/{id}/export-key` 需要宿主二次授权（未配置钩子返回 403），并经由 `Manager` 统一记录单条 `certificate.export_key` 审计事件。宿主可通过 `GET /certificates/{id}/publish-targets` 提供命名发布目标，`POST /certificates/{id}/publish` 使用 `target_id`、`expected_generation`、`expected_fingerprint` 校验，包含私钥还需 `certificates.publish_key` 权限及独立二次授权。UI 不接受任意服务器路径；宿主未配置目标则不提供发布选项。

归档证书版本通过 `GET /certificates/{id}/versions`（`certificates.read`）、`GET /certificates/{id}/versions/{generation}/bundle`（`certificates.read`，仅返回公开证书 PEM，不含私钥）以及 `POST /certificates/{id}/versions/{generation}/rollback`（`certificates.rollback`，需带当前 `If-Match` 版本并单调晋升为 `CurrentGeneration + 1`）暴露。请求断开仅在部署钩子调用前取消回滚；钩子调用后由 Manager 完成部署与采纳。

发布回执仅确认对应代次和指纹的文件已正确写入，并不表示目标程序已重新加载证书。其他集成参考 [DNS 驱动配置](../../dns/README.zh.md) 与 [存储及发布](storage.zh.md)。
