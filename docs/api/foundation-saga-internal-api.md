# Foundation Saga 内部 Python API 与 CLI

`foundation_core.identity_saga` 是 T08/OP309 的内部 Python 包与 `foundation-saga` CLI，提供以真实 Keycloak 26.8.4 Admin REST 驱动的 client mapping `CREATE`/`ROTATE`/`DISABLE` 可恢复 saga、PostgreSQL 17.12 数据库 `work_leases`/fencing、drift 对账与 `0600` 受保护 secret 文件交付。它不是公开 HTTP、Wire DTO、OpenAPI、公共错误码或网络服务；不新增任何监听端口或管理路由。

运维步骤、最小权限 Admin client 与恢复/清理见 [Foundation Identity Saga 运维](../operations/foundation-identity-saga.md)；迁移见 [Foundation Core 迁移与恢复](../migrations/foundation-core.md)；T07 身份写入边界见 [Foundation Identity 内部 Python API](foundation-identity-internal-api.md)；示例见 [Identity saga 示例](../../core/examples/identity_saga/README.md)。

## 冻结边界与安全前提

- 所有 Foundation mapping 状态变化只经 T07 `IdentityService` 的 `prepare_client_mapping` → 真实 Keycloak 回读 `ClientVerificationEvidence` → `activate_client_mapping` 与 `disable_client_mapping` 完成；T08 不直接写 `client_mappings`/`identity_heads`/`identity_record_history`/`identity_outbox`。
- T07 `IdentityService` 仅新增可选 `TransactionGuard`（`before(connection, context)` / `after(connection, context, result)`）参数与同事务调用点；缺省为 `None` 时行为逐字不变。guard 抛错使整个 T07 事务回滚，旧 lease owner 的晚写连 receipt/history/outbox/head 都不留下。
- 数据库是 saga、history、lease 与对账事实的唯一持久源；Keycloak 是 client 与 secret 的外部事实源。两侧没有分布式事务；saga 只把真实回读/读后决定写入 Foundation，不宣称跨库回滚。
- 运行时只使用 `foundation_core_app` 与每 tenant 独立的最小权限 Keycloak Admin service-account client；绝不调用 Keycloak DELETE。secret、admin token、client secret 与管理员凭据不进入日志、异常、repr、CLI/示例输出、数据库、history、outbox、findings 或证据。
- secret 只经 `ClientSecretSink` 端口交付；内置 `ProtectedFileSecretSink` 以 `O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW`、`0600`、独占创建并 fsync 交付到请求的绝对路径。目标已存在时仅接受普通非 symlink、权限 `0600` 且内容与本次 secret 完全相等作为幂等重放，否则 `secret_delivery_conflict`；父目录必须存在且不是 symlink。

## 配置

`load_saga_config(env=None)` 读取显式环境：

| 环境变量 | 约束 |
| --- | --- |
| `FOUNDATION_SAGA_PROFILE` | 必需，`isolated-local` 或 `production`；未知值 fail-closed |
| `FOUNDATION_SAGA_SCOPE_CONFIG_FILE` | 必需，绝对路径、普通非 symlink 文件、≤1 MiB、严格 UTF-8 JSON；不接受参数/占位符 |
| `FOUNDATION_DB_HOST/PORT/NAME/USER/PASSWORD_FILE/SSLMODE/CONNECT_TIMEOUT_SECONDS/STATEMENT_TIMEOUT_MS`、`FOUNDATION_MIGRATIONS_DIR` | 复用 Core 配置；`FOUNDATION_DB_USER` 必须为 `foundation_core_app`；拒绝明文 `FOUNDATION_DB_PASSWORD` |

scope 配置文件 schema 为 `foundation-core.saga-scope-config.v1`，精确键 `{"schema","scopes"}`，1–64 个 tenant scope，未知字段拒绝。每个 scope 的必需字段：

- `tenant_id`、`issuer`、`realm`
- `admin_base_url`（无 userinfo/query/fragment/path；非 loopback 必须 HTTPS；`issuer` 必须精确等于 `{admin_base_url}/realms/{realm}`）
- `admin_realm`、`admin_client_id`、`admin_client_secret_file`（绝对路径、普通非 symlink、权限不得向 group/other 开放、单行非占位符）
- `operator_caller_id`（saga `CommandContext.caller_id`，`CREATE`/`ROTATE` 请求的 `caller_id` 必须与之相等）
- `evidence_observer`（写入 `ClientVerificationEvidence.observer` 并作为 T07 `trusted_evidence_observers` allowlist）

可选数值字段及范围：`lease_ttl_seconds=30`（1..600）、`max_attempts=3`（1..20）、`retry_base_seconds=1`（0..300）、`retry_max_seconds=60`（0..3600 且 ≥ base）、`deadline_seconds=3600`（1..86400）、`admin_timeout_seconds=5.0`（0.5..30）、`admin_max_response_bytes=1048576`（1024..16777216）、`token_cache_ttl_seconds=240`（1..3600）、`max_client_pages=20`（1..100）、`max_clients=500`（1..10000）。重复 tenant、重复 issuer 或跨 scope 共享同一 `(admin_base_url, admin_realm, admin_client_id)` 均拒绝。`SagaConfig.redacted()` 不回显 secret 或 secret 文件路径。

## 内部值对象与错误

`SagaKind`：`CREATE`、`ROTATE`、`DISABLE`。`SagaState`：`PENDING`、`RUNNING`、`COMPENSATING`、`COMPLETED`、`ABORTED`、`FAILED`。`SagaStage`：`REQUESTED`、`CLIENT_APPLIED`、`MAPPING_PREPARED`、`MAPPING_DISABLED`、`ACTIVATED`、`CLIENT_DISABLED`。数据库 CHECK 限定状态/阶段组合：`COMPLETED` 仅 `CREATE`/`ROTATE`+`ACTIVATED` 或 `DISABLE`+`CLIENT_DISABLED`；`ABORTED` 仅 `CREATE`/`ROTATE`+`CLIENT_DISABLED`；终态不可再更新。

- `SagaError` 只暴露稳定内部 `code` 与安全消息，不是公共 HTTP 错误契约。允许码：`configuration_error`、`validation_error`、`not_found`、`idempotency_conflict`、`state_conflict`、`lease_lost`、`keycloak_unavailable`、`keycloak_auth_failed`、`keycloak_conflict`、`keycloak_protocol_error`、`client_state_mismatch`、`client_not_found`、`mapping_state_mismatch`、`evidence_mismatch`、`evidence_expired`、`evidence_not_yet_valid`、`untrusted_observer`、`caller_inactive`、`mapping_outside_window`、`invalid_transition`、`revision_conflict`、`secret_delivery_failed`、`secret_delivery_conflict`、`retry_limit_exceeded`、`saga_deadline_exceeded`、`integrity_error`、`database_error`、`identity_error`。`last_error_code` 落库只允许 `^[a-z][a-z0-9_]{0,63}$`。
- 可重试码：`keycloak_unavailable`、`database_error`、`secret_delivery_failed`；其余错误立即按非重试路径处理。
- `SagaRequest(kind, tenant_id, idempotency_key, mapping_id=None, client_id, caller_id=None, not_before=None, valid_until=None, audience=None, secret_output_path=None)`：`CREATE`/`ROTATE` 必须给出全部非 DISABLE 字段且时间必须是 UTC、毫秒精度、`valid_until > not_before`；`DISABLE` 只接受 `client_id` 与可选 `mapping_id`，携带其它字段即拒绝。未知字段、控制字符、占位符、非法标识符、非绝对 secret 路径拒绝。
- `saga_id = "saga_" + sha256(canonicalize({"schema":"foundation-core.client-saga-id.v1","tenant_id","kind","idempotency_key"}))[:32]`；`request_digest` 由完整请求事实的冻结 canonical digest 计算。同 `(tenant,kind,idempotency_key)` 同摘要返回原 saga（`replayed=true`），异摘要 `idempotency_conflict`。
- `KeycloakClientConfig(issuer, realm, client_id, audience, tenant_id, mapping_id)` 的 `descriptor()` 固定为 `foundation-core.keycloak-client-config.v1`：`enabled=true`、`protocol=openid-connect`、`public_client=false`、`standard_flow_enabled=false`、`implicit_flow_enabled=false`、`direct_access_grants_enabled=false`、`service_accounts_enabled=true`、`full_scope_allowed=false`、`attributes={foundation.managed_by:"foundation-saga", foundation.mapping_id, foundation.tenant_id}`、唯一 `foundation-audience` audience mapper（`oidc-audience-mapper`，`consent_required=false`，config 含 `included.client.audience`、`id.token.claim=false`、`access.token.claim=true`、`introspection.token.claim=true`）。`config_digest = "sha256:" + sha256(canonicalize(descriptor))`，复用冻结 `foundation_contract.jsonio`。`DISABLE` 使用 `foundation-core.keycloak-client-disable.v1` canonical 记录（仅 issuer/realm/client_id/enabled=false）。
- `Readback` 投影只读取受管 client 布尔/协议字段、`foundation.*` attributes 与 client protocol mappers：必须恰好一个 `foundation-audience` mapper、无额外 `foundation-*` mapper、受管 `foundation.mapping_id` 合法；`managed` 要求 `foundation.managed_by=foundation-saga` 且 `foundation.tenant_id` 等于 scope tenant。真实 Keycloak 26.8.4 自动补充的 mapper 默认 `userinfo.token.claim=false` 在 `keycloak_admin.py` 内归一化移除；其它额外 mapper config 键、重复/缺失 mapper 或受管字段偏差使投影无效或 digest 不匹配。
- `SagaRecord`/`RunReport`/`ReconciliationReport` 只序列化 allowlist 标识、状态、阶段、revision、digest、fencing、attempts、计数与错误码；不包含 secret、token、原始 Keycloak JSON、路径内容或异常正文。
- `FindingFact.kind` 为 `MAPPING_ACTIVE_CLIENT_MISSING`、`MAPPING_ACTIVE_CLIENT_DISABLED`、`MAPPING_ACTIVE_CONFIG_DRIFT`、`MAPPING_INACTIVE_CLIENT_ENABLED`；`finding_id = "find_" + sha256(canonicalize(finding fact))`（不含 run_id）。

## Keycloak Admin 客户端

`KeycloakAdminClient(clock=None)` 方法：`lookup_client(scope, client_id)`、`readback_client(scope, client_id)`、`readback_uuid(scope, client_uuid, client_id)`、`create_client(scope, config)`、`update_client(scope, client_uuid, config)`、`get_client_secret(scope, client_uuid)`、`regenerate_client_secret(scope, client_uuid)`、`disable_client(scope, client_uuid)`、`list_client_page(scope, first, max_results)`。只发送 GET/POST/PUT；从不发送 DELETE 或 `DELETE` 方法。

- Token 通过 `POST {admin_base_url}/realms/{admin_realm}/protocol/openid-connect/token`（`client_credentials`）获取，仅在进程内按 `(admin_base_url, admin_realm, admin_client_id)` 有界缓存（最多 32 项，TTL 取 `token_cache_ttl_seconds` 与 `expires_in-5s` 的较小值）；收到 401 时使缓存失效并只做一次刷新重试；403 直接 `keycloak_auth_failed`。
- 传输只允许配置的 `admin_base_url` 同源；禁止重定向（含最终 URL 变化）、代理环境（`ProxyHandler({})`）、userinfo、query/fragment 注入、超时与响应上限；严格 JSON 解析（重复键/非有限数/畸形/错误 Content-Type/超限一律 `keycloak_protocol_error`），网络/超时/429/5xx 为 `keycloak_unavailable`，404 为 `client_not_found`（readback/disable 语义吸收为 `None` 或已完成），409 为 `keycloak_conflict`。
- 写后回读幂等：创建前按精确 `clientId` 查回；已存在且完整匹配本 saga 受管配置时视为已应用并复用，不匹配则 `client_state_mismatch`；POST 冲突/不可用后重新查回；更新、secret 重生成、禁用均在写后回读确认。mapper 更新只修改已有 `foundation-audience`，额外受管 mapper 或重复同名拒绝且不删除。从不修改 `foundation.*` 之外的 Keycloak 默认 attributes 或未知 mapper。
- Keycloak 26.8.4 实测最小权限配置：每 tenant 独立 confidential service-account client，授予 `realm-management` 的 `view-clients`、`query-clients`、`manage-clients` **与 `manage-realm`**（映射器 POST/PUT 在 26.8.4 上由 `manage-realm` 门禁；缺任一角色返回 403 并映射为 `keycloak_auth_failed`，零状态修改），并为该客户端分配默认 client scope `kc-admin-api`（26.8.4 Admin REST 要求 token 具备 `kc-admin-api` 作用域/管理端 audience；缺失时管理请求 401）。`audience` 必须是目标 realm 中已存在的 client ID，`oidc-audience-mapper` 的 `included.client.audience` 才会把该值写入 `aud`；不存在时 Keycloak 忽略该值。

## 服务 API 与状态机

`ClientMappingSagaService(config, *, admin=None, clock=None, hooks=None, secret_sink_factory=None)`（`hooks`/`secret_sink_factory` 仅测试注入）：

- `submit(request) -> SagaRecord`：校验 tenant scope 与 `caller_id==operator_caller_id`，创建 `PENDING/REQUESTED` saga 与首条 history；同一 `(tenant,mapping_id)` 或 `(tenant,client_id)` 同时至多一个非终态 saga（部分唯一索引，冲突 `state_conflict`）。
- `show(*, tenant_id, saga_id) -> SagaRecord | None`。
- `run_once(*, worker_id, max_sagas=100) -> RunReport`：按配置顺序 claim 到期 saga；同 tenant 同 saga 同时只有一个未过期 lease owner。
- `reconcile_once(*, worker_id, tenant_id=None) -> ReconciliationReport`：单 scope 时 `tenant_id` 可省略；多 scope 必须显式指定或由 CLI 逐 scope 调用。只读扫描 + append-only findings + 幂等 DISABLE remediation；不自动启用/恢复。

### Claim、lease 与 fencing

- `work_leases(tenant_id, work_kind IN ('CLIENT_SAGA','RECONCILIATION'), work_id)` 主键；`fencing` 为 `1..uint64max` 单调值；触发器拒绝改 PK 身份、拒绝 fencing 回退、要求 owner 或 fencing 变化时严格 +1（同 owner 续租只更新 `expires_at`/`updated_at`），禁止 DELETE（55000）。
- Claim 事务以 `clock_timestamp()` 过滤 `next_attempt_at <= now` 且 lease 缺失或已过期的 saga；`INSERT ... ON CONFLICT DO UPDATE ... WHERE expires_at <= clock_timestamp()` 原子竞争，赢家获得 `fencing=旧值+1`（首次为 1），并在同一短事务提交前返回；事务提交后才调用 Keycloak。到期接管总是严格更高 fencing。
- 每次 attempt 结束（成功、重试调度、终态或 lease_lost）都将自有 lease 的 `expires_at` 置为当前时间以释放；旧 owner 对其丢失的 lease 的释放不匹配任何行。
- 所有非 Identity 状态迁移在事务内先 `SELECT ... FROM work_leases ... FOR UPDATE` 校验 `owner`、`fencing` 与 `expires_at > clock_timestamp()`，再以 `revision` CAS 更新 `client_sagas` 并追加 append-only `client_saga_history`；任一不满足回滚并返回 `lease_lost`/`state_conflict`。
- Mapping 步骤通过 `SagaCommitGuard` 注入 T07 `_execute_impl` 同一事务：`before` 在 `lock_head` 后、receipt 查询前锁定 lease 行并校验；`after` 在 T07 写入 receipt/history/outbox 后以 `WHERE revision = old_revision` 更新 saga（新 state/stage、`mapping_revision=result.revision`）并追加 history，行数不为 1 抛 `state_conflict` 使整笔回滚。已存在 receipt 的重放仍先通过 `before`，但不执行 `after`。

### CREATE

1. `RUNNING/CLIENT_APPLIED`：按精确 `clientId` 查回；不存在则创建 client + 唯一 audience mapper；存在且完整匹配本 saga 配置则幂等复用，否则 `client_state_mismatch`。读取 client secret 并经 sink 交付，读回投影必须与期望 `config_digest` 全等。失败按可重试策略处理；非重试 `secret_delivery_conflict` 进入补偿。
2. `RUNNING/MAPPING_PREPARED`：`prepare_client_mapping(CommandContext(operation_id="CLIENT_MAPPING_PREPARE", idempotency_key=f"{saga_id}:prepare", effective_now=now), mapping_id, client_id, caller_id, not_before, valid_until, guard=...)`；只创建 DISABLED mapping。
3. `COMPLETED/ACTIVATED`：新鲜 `readback_client` 必须匹配期望 `config_digest`，构造 `ClientVerificationEvidence(observer=scope.evidence_observer, observed_at=now)`，以 `IdentityService(expected_issuer=scope.issuer, expected_config_digest=saga.config_digest, trusted_evidence_observers=(scope.evidence_observer,))` 调 `activate_client_mapping(operation_id="CLIENT_MAPPING_ACTIVATE", idempotency_key=f"{saga_id}:activate", effective_now=readback_now, guard=...)`。

### ROTATE

1. `RUNNING/MAPPING_DISABLED`：要求 mapping 存在且 `client_id`/`caller_id` 匹配；`ACTIVE` 时先 `disable_client_mapping(operation_id="CLIENT_MAPPING_DISABLE", idempotency_key=f"{saga_id}:disable", guard=...)`；已 `DISABLED` 时只做 fenced 状态迁移并记录当前 `mapping_revision`；`REVOKED`/缺失 `mapping_state_mismatch` 且不调用 Keycloak。
2. `RUNNING/CLIENT_APPLIED`：要求 client 仍存在且 managed；更新 client 配置与唯一 mapper；`regenerate_client_secret` 后交付新 secret 文件并读回精确匹配。若上次已更新配置但未完成（client 已匹配期望配置）：目标 secret 文件已存在时只幂等确认当前 secret，文件不存在时重新生成并交付。
3. `COMPLETED/ACTIVATED`：与 CREATE 步骤 3 相同，以新 `config_digest` 启用；旧 secret 被 Keycloak 拒绝，mapping revision 单调增加。

### DISABLE

1. `RUNNING/MAPPING_DISABLED`：按 `client_id` 读取 mapping（若请求给出 `mapping_id` 必须一致）；`ACTIVE` 时先 `disable_client_mapping(..., guard=...)`；`DISABLED`/`REVOKED`/不存在则仅 fenced 状态迁移。撤销映射后 Foundation 立即拒绝 token。
2. `COMPLETED/CLIENT_DISABLED`：Keycloak `enabled=false` 写后回读确认；404/不存在视为已禁用；拒绝修改既无 mapping 又非本 tenant managed 的 client（`client_state_mismatch`）。

### 重试、补偿与终态

- 可重试错误增加 `attempts`，以 `min(retry_max_seconds, retry_base_seconds * 2^(attempts-1))` 退避写入 `next_attempt_at`；`attempts >= max_attempts` 或数据库 `clock_timestamp()` 超过 `deadline_at` 时：`CREATE`/`ROTATE` 进入 `COMPENSATING`，`DISABLE` 进入 `FAILED`（mapping 已禁用）。
- `CREATE`/`ROTATE` 非重试失败在已做外部/映射步骤后进入 `COMPENSATING`：只禁用 client（已 managed 或存在同 client 的 Foundation mapping 时才允许；404/不存在即安全），成功后 `ABORTED/CLIENT_DISABLED`，补偿也失败则 `FAILED`；外部对象不匹配且无 mapping 时拒绝修改并 `FAILED`。`ABORTED` 只表示回到安全状态，不代表消费者可用；重新开通必须提交新 saga。
- 非重试错误在 `ROTATE` 步骤 1（映射前）或无法安全补偿的冲突下直接 `FAILED`，不覆盖外部对象；终态 `COMPLETED`/`ABORTED`/`FAILED` 不可再修改。

## 对账（reconcile）

- 每个 scope 使用 `work_leases(work_kind='RECONCILIATION', work_id=f"scope:{tenant_id}:{realm}")` 单飞；已持有未过期 lease 时返回 `skipped=true` 且零写入；lease 到期后新 owner fencing+1 接管，旧 owner 提交时 `lease_lost` 且零写入。
- 只读扫描该 tenant 全部 `client_mappings`、每个 mapping 最新 `COMPLETED` `CREATE`/`ROTATE` saga 的 `desired_config_digest`（按全局完成顺序 `updated_at DESC, created_at DESC, saga_id DESC` 选取；同一 mapping 同时至多一个非终态 saga，终态行不可变，因此后提交的 saga 完成后即最新；不使用 per-saga `revision`，因为 CREATE 与 ROTATE 成功终态均为 4）、全部非终态 saga，以及 Keycloak realm 全部 client 页（有界分页与 `max_clients`，超限 fail-closed 为 `integrity_error`）。扫描先完成，之后才写 Foundation。
- 跳过规则（计入 `skipped_unmanaged`）：无完成 saga 配置的 T07 直接 mapping；存在非终态 saga 的 mapping/client；不带 `foundation.managed_by=foundation-saga` 且非已映射 client 的 Keycloak client（已映射 client 仍按 `client_id` 比对受管投影）。
- Finding 与 remediation（只创建 DISABLE saga，不直接写 Keycloak，永不开启/恢复 mapping）：
  - `MAPPING_ACTIVE_CLIENT_MISSING`：mapping `ACTIVE` 但 Keycloak 无该 client；
  - `MAPPING_ACTIVE_CLIENT_DISABLED`：mapping `ACTIVE` 但 client `enabled=false`；
  - `MAPPING_ACTIVE_CONFIG_DRIFT`：mapping `ACTIVE`、client enabled 但受管投影/digest 不匹配；
  - `MAPPING_INACTIVE_CLIENT_ENABLED`：mapping `DISABLED`/`REVOKED`/不存在但受管 client enabled 且无活跃 saga（含无 mapping 的受管 orphan）。
- 成功扫描在一个受 lease fencing 的事务中追加 `reconciliation_runs(COMPLETED)`、`reconciliation_findings`（`ON CONFLICT DO NOTHING`）与 remediation saga：`idempotency_key = "reconcile:{finding_id}:{generation}"`，`generation = 1 + 已有同 finding_id 前缀 DISABLE saga 数`；存在活跃 remediation saga 时跳过；终态 `FAILED`/`ABORTED` 且 drift 仍存在时 generation 追加。重复对账得到相同 `finding_id`，不重复建 finding 或消耗旧键。
- Keycloak 读失败/超时/畸形/401/403/超预算：不产生 finding、不创建 remediation；仍持有 lease 时追加 `FAILED` run（finding 计数 0），CLI 退出 1；lease 丢失则零写入。传输失败永不解释为 client 缺失。

## CLI

`foundation-saga` 入口（`foundation_core.identity_saga.cli:main`）：

```bash
foundation-saga submit --request-file request.json
foundation-saga run --worker-id worker-a --max-sagas 100
foundation-saga reconcile --once --worker-id reconciler-a [--tenant-id TENANT]
foundation-saga show --tenant-id TENANT --saga-id SAGA_ID
```

- `submit` 请求文件为严格 UTF-8 JSON 对象，只接受 `kind`、`tenant_id`、`idempotency_key`、`mapping_id`、`client_id`、`caller_id`、`not_before`、`valid_until`、`audience`、`secret_output_path`；时间必须为 `YYYY-MM-DDTHH:mm:ss.sssZ`。
- 成功输出单行 allowlist JSON 到 stdout；错误输出 `{"status":"error","error":<稳定内部码>,"message":...}` 到 stderr。`configuration_error`/`validation_error` 退出 2（参数错误由 argparse 以 2 退出）；`idempotency_conflict`、其他运行失败、`run` 出现 `failed`/`lease_lost`、`reconcile` 的 `FAILED` run 或 `lease_lost` 退出 1；成功为 0。`show` 未找到时输出 `saga: null` 并退出 0。只读仓储路径（`get_saga`/`get_saga_row`/`get_saga_deadline`/`database_now`/`get_mapping_*`/`reconciliation_snapshot`）与 `show`/`run`/`reconcile` 的读取遇到数据库不可达或连接中断时，统一收敛为稳定 `database_error` 并输出 allowlist JSON（退出 1），不输出 psycopg 异常正文或 traceback。输出永不包含 secret、token、admin 口令或异常正文。

## 未覆盖边界（UNCOVERED）

- 公开 HTTP client/identity 管理 API、OpenAPI、调用者认证授权与公共网络错误契约未冻结；本包只提供内部 Python API 与 CLI，不得网络暴露。
- 生产 KMS/HSM、生产 secret manager/密钥托管/销毁、管理员凭据托管：仅 isolated-local/本地 `0600` 受保护文件；不宣称生产凭据分发。
- 生产 TLS（非 loopback）、HA/多实例编排、数据库 HA/备份/PITR/灾备、Rolling upgrade 工具、生产部署制品、真实 `foundation-api`/`foundation-worker` 进程与 readiness、生产 OTel/指标/审计 UI 未实现；lease/fencing 只在单 PostgreSQL 实例测试栈证明。
- 完整 realm/user/group/role/tenant provisioning、Keycloak 会话/JWKS 轮换、登录流程与 Portal/BFF（T10）不在本切片；只管理 OIDC client 与单一 audience mapper。
- T07 直接调用 `prepare/activate` 创建且无 T08 完成 saga 配置的 mapping 视为 unmanaged 并跳过对账；不推断期望配置、不自动接管。
- 受管字段之外的 Keycloak 默认字段与手工添加的非受管字段不进入 `config_digest`；这些外部变更可能不被视为 drift。
- Keycloak Admin REST 行为只对固定 26.8.4 实测；升级版本需重新验证角色/`kc-admin-api`/mapper 归一化行为；Keycloak 审计事件不反向驱动 Foundation。
- 多主机时钟偏差、网络分区与 HA 故障转移未演练；过期判断只用数据库 `clock_timestamp()`；`ProtectedFileSecretSink` 不提供进程内存转储/零化保证。
- worker 进程内存中的 admin token/client secret 在主机被攻破时的暴露未证明。
