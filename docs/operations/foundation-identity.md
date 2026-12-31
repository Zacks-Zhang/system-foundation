# Foundation 身份映射内部服务运维

本文适用于 T07/OP308 的 `foundation_core.identity` 内部 Python 服务、真实 PostgreSQL 17.12 事务和真实 Keycloak 26.8.4 OIDC/JWKS 验证。它不是公开 HTTP、BFF/session、Keycloak Admin API 或生产部署手册；实际 client 生命周期与对账由 T08 `foundation_core.identity_saga`/`foundation-saga` 内部 worker 执行，见 [Foundation Identity Saga 运维](foundation-identity-saga.md)。接口细节见 [Foundation Identity 内部 Python API](../api/foundation-identity-internal-api.md)，迁移见 [Foundation Core 迁移与恢复](../migrations/foundation-core.md)。

## 安全前提

- Foundation PostgreSQL 是 tenant、OrgUnit、用户、外部身份映射、membership、caller 与 client mapping 的唯一事实源。Keycloak 只证明认证事实；`groups`、`realm_access.roles`、`resource_access` 等 claim 不进入授权决定，也不能替代 Foundation mapping。
- 运行时服务只接受受信调用上下文显式提供的 tenant scope、actor kind 与可选 membership selector，并且一个 `IdentityService` 实例显式绑定单一 `expected_issuer`；缺省或 issuer 不一致时解析/启用均 fail-closed。不得按 token claim、query、header 或 subject 的全局枚举猜测 tenant、caller、user 或 membership。
- 身份写入与解析只使用 `foundation_core_app`。该角色没有对象所有权、`BYPASSRLS`、`DELETE`、`TRUNCATE`、DDL 或角色切换能力；`foundation.tenant_id` 只控制 PostgreSQL RLS 的行可见性，不是认证或授权。T07 包运行时不调用 Keycloak Admin API；T08 `identity_saga` 是唯一 Admin REST 调用者，使用每 tenant 独立最小权限 service-account client（从不 DELETE），只在 T07 事务边界外管理 client 与单一 audience mapper。
- OIDC discovery/JWKS 地址必须由部署显式配置并与 issuer 同源。非 loopback 地址必须使用 HTTPS；不得使用 userinfo、query、fragment、跨源重定向或 token 自带的 `jku`/`x5u`/`jwk` 来选择密钥地址。
- token、authorization header、cookie、外部 subject、JWKS 原文、数据库口令和私钥不得进入日志、异常、报告或示例输出。示例只从标准输入读取 token。

## 配置 OIDC

`load_oidc_config()` 从显式环境读取并拒绝占位符、控制字符、跨源 URL 与弱算法。最小必需变量为：

```bash
export FOUNDATION_OIDC_ISSUER='https://id.example.test/realms/foundation'
export FOUNDATION_OIDC_ALLOWED_AUDIENCES='foundation-api'
```

可选变量及其默认值由 `OidcConfig` 固定：`FOUNDATION_OIDC_ALLOWED_CLIENT_IDS`（可选、逗号分隔的合法 `azp` 集合，省略时仍由 Foundation client mapping 绑定限制）、`FOUNDATION_OIDC_DISCOVERY_URL`（默认 issuer 后追加 `/.well-known/openid-configuration`）、`FOUNDATION_OIDC_JWKS_URL`、`FOUNDATION_OIDC_TIMEOUT_SECONDS=5.0`、`FOUNDATION_OIDC_CACHE_TTL_SECONDS=300`、`FOUNDATION_OIDC_REFRESH_COOLDOWN_SECONDS=5`、`FOUNDATION_OIDC_MAX_UNKNOWN_KID_REFRESHES=3`、`FOUNDATION_OIDC_REFRESH_WINDOW_SECONDS=60`、`FOUNDATION_OIDC_MAX_CLOCK_SKEW_SECONDS=30`、`FOUNDATION_OIDC_MAX_TOKEN_BYTES=16384`、`FOUNDATION_OIDC_MAX_JWKS_BYTES=1048576`、`FOUNDATION_OIDC_MAX_KEYS=128`。

算法白名单只允许 `RS256`。验证器必须核对 token 的 issuer、至少一个允许的 audience、`azp`/client 绑定、Bearer access token 类型、`exp`、`nbf` 与合理范围内的 `iat`。超大或负超大整数、非有限或非正数的时间 claim 统一 fail-closed 为 `invalid_token_claims`，不会逃逸原始 `OverflowError`；程序化超大整数或超长十进制配置值统一为 `OidcConfigurationError`。未知 `kid` 触发的 JWKS 刷新有冷却时间、窗口计数与总次数上限；网络错误、超限、空集合或解析失败均 fail-closed，不回退旧钥匙或接受未验签身份。缓存、刷新预算与刷新锁按 issuer 隔离，慢或失败的 issuer 获取不会阻塞其他 issuer 的验证，同一 issuer 的并发验证共享单次刷新。

## 数据库启动与健康

部署先以 `foundation_migrator` 执行 forward-only migration，再以 `foundation_core_app` 运行健康检查：

```bash
uv run --project core --frozen foundation-core migrate
uv run --project core --frozen foundation-core db health
```

0003 只新增 `command_receipts`、`identity_record_history`、`identity_outbox`、必要索引和不可变防线；不改 0001/0002，不保存第二套身份状态。三张证据表启用并强制 tenant RLS，app 只有 `SELECT`/`INSERT`。receipt/history/outbox 的 `UPDATE` 与 `DELETE` 被触发器拒绝，历史通过更高 revision 追加。T08 在同一迁移序列追加 `0004_client_mapping_saga.sql`：新增 `work_leases`/`client_sagas`/`client_saga_history`/`reconciliation_runs`/`reconciliation_findings`、fencing/终态/append-only 触发器与 tenant RLS；不修改 0001–0003 或既有身份行，详见 [Foundation Core 迁移与恢复](../migrations/foundation-core.md)。

## 写入、幂等与并发

每次身份命令都必须带 `CommandContext(tenant_id, caller_id, operation_id, idempotency_key, effective_now)` 与目标 `expected_revision`。服务在 READ COMMITTED 事务中设置并核验 tenant RLS scope，以 `identity_heads` 行锁串行化同 tenant 写入，并先查找 receipt：

- 同 tenant/caller/operation/idempotency key 且 request digest 相同：返回原结果并标记重放，不推进 revision、epoch 或 outbox。request digest 包含完整 `CommandContext`（含 `effective_now`），重试必须复用原 `CommandContext`/`effective_now`。
- 同键异 request digest（含更换 `effective_now` 的重试）：`idempotency_conflict`，零写入。
- 对不存在的 client mapping 执行 `activate_client_mapping`/`disable_client_mapping` 返回 `mapping_not_found`，零写入。
- 新命令：按当前实体 revision 检查 CAS；实体、history、receipt、outbox 与 head 必须同事务提交。任一步失败都回滚，不能留下部分状态。
- revision 与 epoch 使用 uint64 范围。OrgUnit 进入 `DISABLED`/`REVOKED`、从 `DISABLED` 恢复 `ACTIVE` 或其它明确状态变化必须原子推进 `identity_revision` 与 `identity_epoch`；`REVOKED` 是终态。只改变普通元数据时不得擅自推进 epoch。
- membership 与各实体窗口均为 `[not_before, valid_until)`，有效期末尾等号处立即失效。每个 membership 至少引用一个同 tenant OrgUnit。既有 membership 的 OrgUnit 绑定集合不可原地替换；状态/窗口更新必须携带 expected revision，改变绑定集合须创建新的 membership ID。

## 解析稳定身份

解析分成两步：

1. `OidcTokenVerifier.verify(...)` 在受信任 tenant scope 下验证 access token，只返回 allowlist 的 issuer、subject、client、audience 与时间事实；结果对象不把原始 subject 写入 `repr`，claims 不进入结果。
2. `IdentityService.resolve_principal(...)` 要求 service 构造时显式绑定 `expected_issuer`，且该值同时等于受信 `TrustedTenantScope.issuer` 与 `VerifiedOidcIdentity.issuer`。缺省绑定或任一 issuer 不一致时 fail-closed，避免另一 issuer 的 token 复用 client mapping；随后以 `expected_actor_kind` 与可选 `membership_id` 查询 Foundation 事实。`CALLER_ONLY` 只解析启用的 caller/client mapping；`END_USER` 还要求启用的外部身份映射、有效用户、membership 与当前 `ACTIVE` 且在窗口内的 OrgUnit。

多个有效 membership 而没有受信选择时必须 fail-closed。跨 tenant、禁用或过期（以及用户/外部映射/成员/caller/组织为 `REVOKED`）、错误 actor kind、错误 client 绑定均拒绝。成功结果是未签名的 `PrincipalContext`、冻结 Contract 计算的 `principal_digest`、当前 revision/epoch 和 OrgUnit 快照；不得返回原始 token 或外部 subject。session/delegation 不改变该 principal digest。

## T08 prepare、evidence 与 activate 衔接

T07 只提供 Foundation 侧状态门禁，不调用 Keycloak Admin API；实际 saga worker/CLI（`foundation_core.identity_saga`、`foundation-saga submit/run/reconcile --once/show`）负责 Keycloak Admin REST 与编排，配置、最小权限 Admin client、lease/fencing、恢复与对账见 [Foundation Identity Saga 运维](foundation-identity-saga.md) 与 [Foundation Saga 内部 Python API 与 CLI](../api/foundation-saga-internal-api.md)：

1. `prepare_client_mapping(...)` 只创建 `DISABLED` mapping；它不能由请求布尔值直接启用。T08 CREATE 在 Keycloak client/audience mapper/secret 交付与真实回读后调用它；ROTATE/DISABLE 先经 `disable_client_mapping(...)` 让 Foundation 立即拒绝，再变更或禁用 Keycloak client。
2. T08 worker 在真实 Keycloak 回读 client 后产生 `ClientVerificationEvidence`，其中 issuer、client、caller、mapping、config digest、observed time 与 observer 均为结构化受信字段；只有读回投影与 saga 期望 `config_digest` 精确相等才调用 activate。
3. 构造启用服务时必须显式提供匹配的 `expected_issuer`、`expected_config_digest` 与非空唯一的 `trusted_evidence_observers` allowlist；未配置 observer allowlist、evidence observer 未命中 allowlist，或 issuer/config/mapping/client/caller 任一错绑均拒绝。`activate_client_mapping(...)` 在同一事务中重新核对 evidence、时间窗和调用身份；缺失、错误、过期 evidence 均拒绝。
4. `disable_client_mapping(...)` 以 expected revision 立即让 Foundation 侧失效。它不恢复 Keycloak，也不触发自动对账；外部状态由 T08 saga/对账处理，任何路径都不自动重新启用 mapping。
5. `prepare_client_mapping`/`activate_client_mapping`/`disable_client_mapping` 接受可选 `TransactionGuard`（`before`/`after`，T07 导出）：`before` 在 `identity_heads` 行锁后、receipt 查询前校验 `work_leases` owner/fencing/expiry；`after` 在 receipt/history/outbox 写入后以 revision CAS 更新 saga 并追加 history；guard 抛错使整个 T07 事务回滚，旧 owner 晚写零效果。guard 为 `None` 时 T07 既有行为逐字不变；replay 仍先校验 guard.before 但不执行 after。

## 故障、恢复与清理

- OIDC discovery/JWKS 不可用、未知 key 刷新超限或签名/claim 校验失败时停止解析，不能返回匿名身份、降级信任或使用 claims 授权。
- 数据库 CAS、幂等、uint64、RLS、约束或触发器失败时整笔回滚；调用方重新读取当前对象后判断是否可重试，不能盲目重放不同 payload。
- 0003 只允许前行修复，不删除历史/outbox/receipt，不降低 head 或 epoch，不通过覆盖 mapping 复活旧状态。旧二进制遇到 0003 head/schema/ACL 必须 fail-closed。
- 真实测试栈只在任务专属 Compose project 中启动固定 digest 的 PostgreSQL 17.12 与 Keycloak 26.8.4；临时 token、admin 口令与数据库口令只存在权限受限的临时目录，结束按 project 精确清理容器、卷、网络和临时目录。不得执行全局 prune。

## 未覆盖边界

公开 HTTP Identity/OrgUnit/mapping 管理 API、登录前 issuer/hostname→tenant 路由、多 membership 自动选择、BFF/session、工作负载 RBAC、TLS、HA/PITR/备份、生产 OTel/指标/UI、完整 bootstrap、T08 生产凭据托管/KMS/HSM、真实 Foundation API/worker 进程装配、生产部署与 GA 均未实现。T08 内部 saga/对账/lease/fencing 已在内部 Python 包与 CLI 中实现并经真实 PostgreSQL/Keycloak 测试；Keycloak 26.8.4 真实测试用于证明协议、签名、Admin REST 最小权限与拒绝边界，不代表上述生产能力已经交付。
