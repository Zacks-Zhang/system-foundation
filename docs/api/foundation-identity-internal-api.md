# Foundation Identity 内部 Python API

`foundation_core.identity` 是 T07/OP308 的内部 Python 服务边界，提供 OIDC access token 验证、稳定 Foundation 身份解析、OrgUnit/membership/mapping 管理写入与启用门禁。本包本身不调用 Keycloak Admin API；T08 `foundation_core.identity_saga` 内部 worker/CLI 是唯一 Admin REST 调用者，负责真实回读 evidence、client 生命周期 saga 与 drift 对账，见 [Foundation Saga 内部 Python API 与 CLI](foundation-saga-internal-api.md)。本包不是公开 HTTP、Wire DTO、OpenAPI、BFF/session、SDK 或 Keycloak Admin API；本切片没有 `/v1/...` 身份管理路由，也没有沉淀网络错误码。

运维步骤见 [Foundation Identity 内部服务运维](../operations/foundation-identity.md)，T08 worker 运维见 [Foundation Identity Saga 运维](../operations/foundation-identity-saga.md)，数据库变化见 [Foundation Core 迁移与恢复](../migrations/foundation-core.md)，可执行示例见 [Identity 示例](../../core/examples/identity/README.md)。

## 冻结语义与安全边界

- `PrincipalContext` 与 `principal_digest` 直接调用冻结 `foundation_contract.identity_context`；外部 subject 摘要调用冻结 `external_subject_digest` 域；OrgUnit selector 在解析事务快照中调用冻结 `foundation_contract.snapshot.match_org_unit`。包内不复制 canonical JSON、digest、JWS 或 selector 规则。
- PostgreSQL 是 tenant、OrgUnit、user、external mapping、membership、caller 与 client mapping 的唯一事实源。服务不建内存身份库，也不从 token subject/group/role claim 推导 tenant、caller、user、membership 或权限。
- token、authorization header、cookie、原始外部 subject、JWKS、口令和私钥不得进入日志、异常、outbox 或证据。`VerifiedOidcIdentity.subject` 不参与 dataclass `repr`；`ResolvedPrincipal` 只在调用方明确需要时返回 `external_subject_digest`。
- `foundation_core_app` 是唯一允许的身份运行角色；其 tenant GUC 只控制 RLS，不能充当调用者认证。

## 值对象

| 类型 | 字段与约束 |
| --- | --- |
| `CommandContext` | `tenant_id`、`caller_id`、`operation_id`、`idempotency_key` 与带时区的 `effective_now`；操作/幂等键长度均不超过 256，拒绝控制字符 |
| `TrustedTenantScope` | 受信入口显式给出的 `tenant_id` 与 `issuer`；不接受 token claim 自选 |
| `VerifiedOidcIdentity` | `issuer`、`subject`（`repr=False`）、`client_id`、`audiences`、`issued_at`、`not_before`、`expires_at`、`token_type`；只允许 `Bearer` access token，`subject_digest` 为冻结外部 subject 摘要 |
| `ClientVerificationEvidence` | `issuer`、`client_id`、`caller_id`、`mapping_id`、`config_digest`、`observed_at`、`observer`；只有受控 T08/真实 fixture 可产生 |
| `TransactionGuard` | 可选同事务 Protocol：`before(connection, context)` 与 `after(connection, context, result)`；仅用于 `prepare_client_mapping`/`activate_client_mapping`/`disable_client_mapping`，缺省 `None` 时零行为变化 |
| `MutationResult` | `entity_kind`、`entity_id`、`revision`、`state`、`identity_revision`、`identity_epoch`、`canonical_digest`、`replayed` |
| `ResolvedPrincipal` | 未签名 `principal`/`principal_context`、冻结 `principal_digest`、当前 `identity_revision`/`identity_epoch`、ACTIVE `org_units` 快照与可选外部 subject 摘要 |

`IdentityState` 只有 `ACTIVE`、`DISABLED`、`REVOKED`；`EntityKind` 覆盖 tenant、OrgUnit、user、external mapping、membership、caller 与 client mapping。revision/epoch 都验证为 uint64。`MutationResult.from_persisted` 将缺失、类型错误或超出 uint64 等损坏的持久化 receipt 统一拒绝为 `IdentityConflictError("receipt_corrupt")`。

## OIDC 配置与验证

`OidcConfig` 与 `load_oidc_config(env=None)` 只接受显式配置：

| 字段 | 环境变量 | 约束/默认 |
| --- | --- | --- |
| `issuer` | `FOUNDATION_OIDC_ISSUER` | 必需，不能以 `/` 结尾 |
| `allowed_audiences` | `FOUNDATION_OIDC_ALLOWED_AUDIENCES` | 必需，逗号分隔、唯一、非空 |
| `allowed_client_ids` | `FOUNDATION_OIDC_ALLOWED_CLIENT_IDS` | 可选，逗号分隔的合法 `azp` 集合；省略时仍由后续 Foundation client mapping 绑定约束 |
| `discovery_url` | `FOUNDATION_OIDC_DISCOVERY_URL` | 默认 issuer + `/.well-known/openid-configuration`，必须与 issuer 同源 |
| `jwks_url` | `FOUNDATION_OIDC_JWKS_URL` | 可选显式固定地址，必须与 issuer 同源 |
| `allowed_algorithms` | 构造参数 | 精确等于 `("RS256",)` |
| `timeout_seconds` | `FOUNDATION_OIDC_TIMEOUT_SECONDS` | `0.5..30.0`，默认 `5.0` |
| `cache_ttl_seconds` | `FOUNDATION_OIDC_CACHE_TTL_SECONDS` | `1..3600`，默认 `300` |
| `refresh_cooldown_seconds` | `FOUNDATION_OIDC_REFRESH_COOLDOWN_SECONDS` | `1..60`，默认 `5` |
| `max_unknown_kid_refreshes` | `FOUNDATION_OIDC_MAX_UNKNOWN_KID_REFRESHES` | `1..5`，默认 `3` |
| `refresh_window_seconds` | `FOUNDATION_OIDC_REFRESH_WINDOW_SECONDS` | `1..3600`，默认 `60` |
| `max_clock_skew_seconds` | `FOUNDATION_OIDC_MAX_CLOCK_SKEW_SECONDS` | `0..120`，默认 `30` |
| `max_token_bytes` | `FOUNDATION_OIDC_MAX_TOKEN_BYTES` | `256..65536`，默认 `16384` |
| `max_jwks_bytes` | `FOUNDATION_OIDC_MAX_JWKS_BYTES` | `1024..4194304`，默认 `1048576` |
| `max_keys` | `FOUNDATION_OIDC_MAX_KEYS` | `1..512`，默认 `128` |

`OidcConfig.redacted()` 不包含 token、密钥或口令；配置拒绝控制字符、占位符、userinfo、query/fragment、非 loopback HTTP、跨源 URL 与弱算法；所有越界、无法表示为有限浮点或超长十进制的配置数值（包括程序化传入的超大整数）统一抛 `OidcConfigurationError`，不逃逸原始 `OverflowError`/`ValueError`。

`OidcTokenVerifier(configs)` 接受一个 `OidcConfig` 或 issuer 唯一的多个配置；`OidcTokenVerifier.from_env()` 读取上面的环境。核心入口为：

```python
verified = verifier.verify(
    tenant_scope=TrustedTenantScope(tenant_id="tenant-a", issuer=config.issuer),
    access_token=access_token,
    expected_audience="foundation-api",
    now=effective_now,
)
```

验证器按 issuer 隔离缓存、刷新计数与刷新锁，拒绝重定向、重复 JSON 键、非规范 base64url、未知 header 成员、非 `RS256`、外部 key 注入、错误 `typ`、ID token 冒用、缺/错/重复 audience、错误 issuer/`azp`/client 及无效 `iat`/`nbf`/`exp`。`iat`/`nbf`/`exp` 为超大或负超大 JSON 整数（超出浮点可表示范围）、非有限或非正数时均 fail-closed 返回 `invalid_token_claims`，不逃逸原始 `OverflowError`。未知 `kid` 只能按冷却时间与窗口上限刷新 JWKS；HTTP/JSON/网络/密钥数量错误均 fail-closed。缓存与刷新锁按 issuer 独立：一个 issuer 受 `timeout_seconds` 约束的 discovery/JWKS 获取不会阻塞其他 issuer 的验证，同一 issuer 的并发验证共享单次刷新并仍受冷却与窗口预算约束。`groups`、`realm_access.roles`、`resource_access` 不进入返回值、日志或授权路径。

配置或传输失败使用 `OidcConfigurationError`/`OidcVerificationError`；验证错误只带稳定内部 `code` 与安全消息，不回显 token、subject、签名或 JWKS。

## IdentityService

`IdentityService(config: CoreConfig, *, expected_issuer=None, expected_config_digest=None, trusted_evidence_observers=None, clock=None)` 使用真实 `foundation_core_app` 连接。每个实例绑定一个显式 `expected_issuer`：`resolve_principal` 与 `activate_client_mapping` 在缺省时 fail-closed，且 tenant scope、VerifiedOidcIdentity/evidence 的 issuer 必须与它相等，不能用同一 client mapping 实例解析另一 issuer 的 token。`expected_config_digest` 是 activate 的完整受控配置绑定，必须为 `sha256:<64hex>` 且与 evidence 精确相等。`trusted_evidence_observers` 是 activate 必需的非空、唯一、非空字符串 allowlist；未配置时拒绝启用，evidence observer 不在列表内时拒绝。`clock` 只供测试/受控调用注入时间。

所有写方法都要求 `CommandContext`，成功返回 `MutationResult`，失败抛 `IdentityError` 子类。创建时 `expected_revision=None`；更新必须给当前 revision。

| 方法 | 主要参数 | 语义 |
| --- | --- | --- |
| `put_tenant(context, *, state=ACTIVE, expected_revision=None)` | tenant 等于 context scope | 创建 tenant/head 首行或受控状态更新 |
| `put_org_unit(context, org_unit_id, *, state, not_before, valid_until, expected_revision=None)` | ACTIVE/DISABLED/REVOKED 与半开窗口 | 状态变化推进 revision；ACTIVE↔DISABLED/REVOKED 等明确状态变化推进 epoch，REVOKED 终态 |
| `put_user_principal(context, user_id, *, state, not_before, valid_until, expected_revision=None)` | 稳定 user | 维护用户状态与窗口 |
| `put_external_identity_mapping(context, mapping_id, *, user_id, issuer, subject, state, not_before, valid_until, expected_revision=None)` | 稳定用户映射 | 查找列保存 0001 既有 issuer/subject；0003 history/outbox 的 canonical payload 只保存冻结 subject 摘要，不接受 token groups/roles |
| `put_membership(context, membership_id, *, user_id, org_unit_ids, state, not_before, valid_until, expected_revision=None)` | 唯一、非空同 tenant OrgUnit 集合 | 创建 membership 与关联行；更新必须保持同一用户/同一 OrgUnit 集合，只允许状态或窗口变化；改变集合须使用新的 membership ID，窗口 `[not_before, valid_until)` |
| `put_caller(context, caller_id, *, state, not_before, valid_until, expected_revision=None)` | caller | 维护 caller 状态/窗口 |
| `prepare_client_mapping(context, mapping_id, *, client_id, caller_id, not_before, valid_until, guard=None)` | 新 mapping | 仅创建 `DISABLED`，不能借布尔参数直接启用；可选 guard 同事务运行 |
| `activate_client_mapping(context, mapping_id, *, evidence, expected_revision, guard=None)` | 结构化 evidence | 只允许 DISABLED→ACTIVE；要求 service 显式配置 expected issuer/config digest/受信 observer allowlist；issuer/client/caller/mapping/config_digest 必须精确匹配，observer 必须命中 allowlist，并核对未来时钟偏差、300 秒 evidence 新鲜度、caller 与窗口；mapping 不存在时返回 `IdentityNotFoundError("mapping_not_found")`，零写入；可选 guard 同事务运行 |
| `disable_client_mapping(context, mapping_id, *, expected_revision, guard=None)` | ACTIVE mapping | 立即转 DISABLED；不调用、回滚或对账 Keycloak；mapping 不存在时返回 `IdentityNotFoundError("mapping_not_found")`，零写入；可选 guard 同事务运行 |
| `resolve_principal(*, tenant_scope, verified_identity, expected_actor_kind, membership_id=None)` | 只读事务 | 要求实例显式 expected issuer，且 tenant scope 与 VerifiedOidcIdentity issuer 均等于它；`CALLER_ONLY` 解析启用的 client/caller，`END_USER` 还要求有效 external mapping、user、唯一有效 membership 与全部 ACTIVE OrgUnit |

写事务使用 READ COMMITTED、同一 tenant 的 advisory xact lock 与 `identity_heads` 行锁，先查 receipt，再按 `expected_revision` 做 CAS。同键同 request digest 返回原结果且 `replayed=True`，不推进 revision/epoch/outbox；同键异 digest 抛 `IdempotencyConflictError`。request digest 包含完整 `CommandContext`（含 `effective_now`）：重试必须复用原 `CommandContext`/`effective_now`，更换 `effective_now` 按不同 request digest 得到 `idempotency_conflict` 且零写入。实体当前行、history、receipt、outbox 与 head 必须同事务提交，任一失败全部回滚。仅 `prepare_client_mapping`/`activate_client_mapping`/`disable_client_mapping` 接受可选 `TransactionGuard`：`before` 在 `lock_head` 之后、receipt 查询之前执行；`after` 在 receipt/history/outbox 写入之后、事务返回之前执行；`guard=None` 时不调用任何额外逻辑，既有行为逐字不变；guard 抛错使整个事务回滚（已存在 receipt 的 replay 仍先执行 `before`，但不执行 `after`）。T08 `SagaCommitGuard` 借此在同一事务内校验 `work_leases` owner/fencing/expiry 并更新 saga/history，旧 lease owner 晚写零效果。

解析使用同一只读一致快照。缺失、跨 tenant、非 ACTIVE/过期、错误 actor kind、未映射、多个有效 membership 且无受信 `membership_id` 均 fail-closed；不会任选第一个。成功 `principal_digest` 仅由冻结 PrincipalContext 决定，OrgUnit 禁用/恢复会推进 revision/epoch，但不会把 session/delegation 写入 principal。

## 内部错误与 T08 边界

`IdentityError` 保留稳定内部 `code`。其子类包括 validation/not-found/conflict/idempotency/state/resolution 等；这些值不是公开 HTTP 错误契约。PostgreSQL 细节不得回显，调用方不得把异常文本当网络响应。

T07 只提供启用/禁用门禁：`prepare_client_mapping` 创建 DISABLED → T08 内部 worker 在真实 Keycloak 回读后形成受信 `ClientVerificationEvidence` → 构造带显式 expected issuer/config digest 与 trusted observer allowlist 的 `IdentityService` → `activate_client_mapping` 验证后启用；`disable_client_mapping` 只保证 Foundation 立即拒绝。`foundation_core.identity_saga` 与 `foundation-saga` 是内部唯一 Admin REST 调用者，按持久 saga 状态机执行 CREATE/ROTATE/DISABLE、补偿、lease/fencing 与 drift 对账，配置与边界见 [Foundation Saga 内部 Python API 与 CLI](foundation-saga-internal-api.md)；T07 包自身不调用 Keycloak Admin API。

## 未覆盖边界

公开 HTTP 管理路由与 OpenAPI、登录前 issuer/hostname→tenant 路由、多 membership 自动选择、BFF/session、RBAC/策略、TLS、HA/PITR、生产 OTel/UI、完整 bootstrap、生产 secret manager/KMS/HSM、真实 Foundation API/worker 进程装配、生产部署与 GA 均不在本 API。`identity_epoch` 的通用外部强制联动亦未在权威 Wire 中冻结；本包只实现 OrgUnit 明确状态变化规则。T08 内部 saga/对账/lease/fencing 见独立内部 API 与运维文档，不改变 T07 的 mapping/revision/epoch/evidence 语义。
