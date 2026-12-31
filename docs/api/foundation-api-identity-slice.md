# Foundation API 身份切片接口与数据模型

本文描述 T15/OP316 交付的 `api/` 包（`foundation-api` 与 `foundation-worker`）在身份切片中的唯一公开 Wire 端点、非 Wire 运维端点、管理认证与部署 allowlist、幂等记录与数据模型。实现严格复用冻结 Contract helper（`problem_details`、`validate_idempotency_key`、`http_request_digest`、`create_idempotency_record`、`evaluate_idempotency`、`replay_headers`）以及 T07/T08/T09/T10 既有服务与 0001–0005 表；**不修改** `contract/**`、OpenAPI、Wire schema、`core/**`、`portal/**`、`sdks/**`、`conformance/**` 或冻结设计，也不新增 migration、角色或 Compose 服务。

## 1. 范围（D1）

`foundation-api` 只暴露以下三个路由；其余任何路径或方法（包括 `GET /v1/foundation/capabilities` 与任何其它冻结 `/v1/foundation/**` 端点）统一返回 RFC 9457 `404 not_found`，不形成路由存在性或方法 oracle，也不返回 `405`：

| 方法与路径 | 认证 | 请求 | 成功响应 | 主要错误 |
| --- | --- | --- | --- | --- |
| `POST /v1/foundation/sessions/{session_id}:revoke` | 单一 `Authorization: Bearer <OIDC access token>`（真实 Keycloak client_credentials）+ 部署 allowlist | `Idempotency-Key` 必填；`Content-Type: application/json`（可带 `charset=utf-8`）；可选 `X-Request-Id`；体严格闭合 `{"request":{}}`（≤16384 字节） | `200 application/json` 体严格 `{"status":"ok"}`；头 `X-Contract-Version: 1.0`、`X-Request-Id`、`X-Revision`、`Cache-Control: no-store`；幂等重放另加 `Idempotency-Replayed: true` | `400 invalid_request`、`401 unauthenticated`、`403 forbidden`、`404 not_found`、`409 idempotency_conflict`、`503 unavailable`、`500 internal` |
| `GET /healthz` | 无（非 Wire 运维端点） | — | `200 application/json` `{"status":"ok"}`；`Cache-Control: no-store`、`X-Contract-Version: 1.0`、`X-Request-Id` | — |
| `GET /readyz` | 无（非 Wire 运维端点） | — | `200 application/json` `{"status":"ready"}`（配置/DB/GLOBAL TrustBundle/六字段 pin 校验通过） | `503 unavailable`（Problem，不泄露 pin/bundle/DB 细节） |

`/capabilities` 在冻结 OpenAPI 中的 200 响应是闭合 `{status}` 占位形状，与 Wire §10.1 要求的 Contract major/minor、feature、算法、上限与错误 schema 版本存在未决契约张力；修改 OpenAPI/Wire 属禁止项，因此本切片不提供该端点，保持 UNCOVERED（D1）。

## 2. 通用约定

- 所有响应设置 `Cache-Control: no-store` 与 `X-Contract-Version: 1.0`；`X-Request-Id` 若客户端提供必须为规范值（32 位小写 hex 或 `^[a-z][a-z0-9_-]{0,127}$`）且恰好一个，否则 `400 invalid_request` 且不回显非法值；缺省由 CSPRNG 生成 32 位 hex。`/healthz` 与 `/readyz` 对非法 `X-Request-Id` 宽松生成，不因运维探针头报错。
- 错误一律 `application/problem+json`，由冻结 `foundation_contract.semantics.problem_details` 构造并校验（`type`、`title`、`status`、`detail`、`instance`、`contract_version`、`error_code`、`request_id`、`retryable`、`revision`、`retry_after_ms`、`outcome_unknown`）。`404` 统一为对象级 `not_found`（`detail="not_found"`、`instance="urn:omni:request:not_found"`、`revision=null`、`retryable=false`）。
- 成功响应体严格为字节 `{"status":"ok"}`；`X-Revision` 为提交后的 `sessions.revision` canonical uint64 字符串。
- 请求体读取有界（最多读取 16385 字节判定超限）；拒绝 `Transfer-Encoding`（不支持的传输编码返回 `400`/`404` 规则内的 Problem 并关闭连接）。
- 日志仅安全 JSON：`event`、`request_id`、`method`、路由模板 `path`、`status`、`duration_ms`、`caller_id`、`error_code`；禁止 token、Authorization、cookie、口令、私钥、原始 subject 与内部 SQL。

## 3. 管理认证与部署 allowlist（D2）

每个请求按顺序执行，无跨请求 token 缓存（JWKS 缓存由 T07 `OidcTokenVerifier` 按 issuer 隔离管理）：

1. 解析恰好一个 `Authorization: Bearer <token>`；缺失、多个、畸形、含空白或超 `max_token_bytes` → `401 unauthenticated`。
2. T07 `OidcTokenVerifier.verify(tenant_scope=TrustedTenantScope(tenant, issuer), access_token, expected_audience=FOUNDATION_API_API_AUDIENCE, now)`：真实 Keycloak JWKS、固定 RS256、issuer/aud/azp/client/`typ=Bearer`/iat/nbf/exp 严格校验，未知 kid 有界刷新，网络/取键失败 fail-closed。token 验证失败（含签名、iss、aud、时间、ID token 冒用、未映射/禁用 client 等）统一 `401 unauthenticated`；JWKS 网络或取键不可用映射 `503 unavailable`（不降级放行）。
3. 校验 `verified.client_id ∈ FOUNDATION_API_ADMIN_CLIENT_IDS`，否则 `403 forbidden`（先完成 401 校验再判 allowlist，避免对未认证方泄露 allowlist）。
4. T07 `IdentityService(config.db, expected_issuer=issuer).resolve_principal(tenant_scope, verified_identity=verified, expected_actor_kind="CALLER_ONLY")`：要求 tenant/client mapping/caller 处于活动窗口；解析拒绝统一 `401 unauthenticated`；数据库不可用 `503 unavailable`。结果中的 `caller_id` 作为幂等作用域，principal 摘要与 `identity_revision`/`identity_epoch` 只用于安全日志上下文，不写入响应。
5. API 不读取浏览器 cookie/BFF session；不调用 Keycloak Admin REST 或 RFC 7009；部署 allowlist 是本地最小准入，不冒充 Policy/RBAC 权限决定（授权保持 UNCOVERED）。

## 4. `POST /v1/foundation/sessions/{session_id}:revoke`

### 4.1 输入校验

- 路径：必须匹配冻结 Wire 路径形状 `^/v1/foundation/sessions/([^/]+):revoke$`；`session_id` 必须匹配 canonical id `^[a-z][a-z0-9_-]{0,127}$`（与 0005 `sessions` CHECK 一致），否则 `400 invalid_request`。查询字符串一律拒绝（`400 invalid_request`）。
- `Content-Type` 必须恰好一个且为 `application/json`，可带唯一 `charset=utf-8`（大小写不敏感）；规范化值 `application/json` 或 `application/json; charset=utf-8` 参与请求摘要。
- `Idempotency-Key` 必须恰好一个且通过冻结 `validate_idempotency_key`（16..128 字符 `[A-Za-z0-9._~-]`）；缺失或非法 → `400 invalid_request`，因无合法幂等作用域不写记录。
- 请求体必须为严格 UTF-8 JSON（拒绝 BOM、重复键、非有限数、非法 UTF-8、超 16384 字节、空体、非对象、额外字段、`request` 非空对象），且恰好为 `{"request":{}}`；任何违反 → `400 invalid_request`。

### 4.2 事务语义（D3）

在单一 `foundation_core_app` 租户事务（`BEGIN; SELECT set_config('foundation.tenant_id', $1, true); ... COMMIT`）中执行：

1. `SELECT state, session_epoch, revision FROM foundation_identity.sessions WHERE tenant_id=$1 AND session_id=$2 FOR UPDATE`。
   - 不存在（含跨 tenant：RLS 与 `tenant_id` 过滤使其不可见）→ 构造统一 `404 not_found` Problem 终态，并按 4.3 记录后提交。
   - `state='REVOKED'`（终态）→ 不更新，构造 `200 {"status":"ok"}` 且 `X-Revision=当前 revision` 的终态（目标态幂等，不二次推进 epoch/revision）。
   - `state IN ('ACTIVE','DISABLED')` → 执行下方更新。
2. `UPDATE foundation_identity.sessions SET state='REVOKED', session_epoch=session_epoch+1, revision=revision+1, revoked_at=$now, updated_at=$now WHERE tenant_id=$1 AND session_id=$2 AND state IN ('ACTIVE','DISABLED') RETURNING revision`（满足 0005 触发器：进入非 ACTIVE 必须 `session_epoch=old+1` 且 `revision>old`；`REVOKED` 终态不可再变）。
3. 若存在 `portal_sessions` 行且 `state='ACTIVE'`：`UPDATE foundation_identity.portal_sessions SET state='REVOKED', revoked_at=$now, revocation_reason='SESSION_REVOKE', updated_at=$now WHERE tenant_id=$1 AND session_id=$2 AND state='ACTIVE'`（不清空 token 列）；并 `INSERT INTO foundation_identity.portal_session_revocations (tenant_id, revocation_id, session_id, reason_code, state, attempts, next_attempt_at, created_at, updated_at) VALUES ($tenant, 'rev_'+32hex, $session, 'SESSION_LOGOUT', 'PENDING', 0, $now, $now, $now) ON CONFLICT (tenant_id, session_id, reason_code) DO NOTHING`。
   - `reason_code` 受 0005 冻结 CHECK 限制只有 `SESSION_LOGOUT`，作为 API 发起撤销的兼容值；来源通过 `portal_sessions.revocation_reason='SESSION_REVOKE'` 区分。既有 T10 `portal-bff maintenance revoke-pending --once` 读取该 `PENDING` 行完成 Keycloak RFC 7009 撤销并清空 token 列（D5，闭环 O-01 的 API 发起路径）。
4. 无 `portal_sessions` 行时只撤销 `sessions`，不写撤销记录。API 不写其它表，不调用 Keycloak Admin REST，也不直接调用 RFC 7009。
5. `fence` 推进与签名 `Revocation` 日志（`subject_type=SESSION`）无 0001–0005 表与 Wire 实现，保持 UNCOVERED（FP-03）。

### 4.3 幂等记录（D4）

- 幂等作用域为 `(tenant_id, caller_id, operation_id, Idempotency-Key)`，对应 `foundation_identity.command_receipts` 主键。冻结 `IdempotencyRecord` schema 要求 `operation_id` 匹配 `^[a-z][a-z0-9_-]{0,127}$`，因此实际使用 canonical id `operation_id='session_revoke'`（恢复规划原文的 `SESSION_REVOKE` 为不合法大写值；不改冻结 schema，action 仍固定为 `urn:omni:action:foundation.session:revoke`，作用域与重放语义不变）。
- `request_digest` 由冻结 `http_request_digest` 计算：`method="POST"`、`path` 为实际请求路径（含 `session_id`，不含 query）、`query={}`、`semantic_headers` 仅含规范化 `content-type`、`body_digest=sha256(raw_body)`、`action="urn:omni:action:foundation.session:revoke"`。
- `result_body` 存储经冻结 `create_idempotency_record`/schema 校验的 `IdempotencyRecord`（`schema="omni.foundation.idempotency-record.v1"`、`state="COMPLETED"`、`response_status`、`response_headers` 原响应头（含 `X-Request-Id`、`X-Revision` 等）、`response_body_base64`、`created_at`、`expires_at=created_at+72h`），`request_digest` 列与记录内一致。
- 已认证且带合法 `Idempotency-Key` 的确定性终态（`200`/`400`/`404`）均在业务事务内尝试 `INSERT ... ON CONFLICT DO NOTHING RETURNING` 写入记录并随事务提交；`401`/`403`/`503` 不写记录。
- 当插入 0 行（并发同键已提交或跨 API 实例先前已提交）→ 回滚本事务（撤销与推进一并丢弃，零效果）→ 新只读事务按主键读取 `result_body` → 冻结 `evaluate_idempotency`：
  - 同摘要 → 原状态/原响应体/原响应头重放并加 `Idempotency-Replayed: true`；原 `X-Request-Id`（及 Problem body 中 `request_id`）保留以维持一致性；
  - 异摘要 → `409 idempotency_conflict`（Problem，当前请求的 `X-Request-Id`），不覆盖执行。
- 并发同键请求因此严格串行且最多推进一次；失败尝试有界重试 3 次。

## 5. `/healthz` 与 `/readyz`

- `GET /healthz`：仅表示进程存活，恒 `200 {"status":"ok"}`。
- `GET /readyz`：每次请求执行数据库 `SELECT 1`，并以 `foundation_core_app` 只读读取 GLOBAL TrustBundle（`foundation_trust.trust_heads` 关联 `trust_bundles.canonical_bytes`），要求 `trust_revision >= FOUNDATION_API_MIN_TRUST_REVISION`，并调用 T09 `validate_trust_bundle_value` 与 `validate_pin_value` 校验 0600 六字段 pin、窗口、签名、anchor/tombstone 闭包与 bundle revision 一致；任一失败（含 bundle 过期/stale、pin 失配、DB 不可达）→ `503 unavailable`，不缓存旧材料继续 ready，不输出 pin/bundle/DB 内容。
- 启动时配置校验（profile、allowlist、pin 文件 0600/六字段、DB 角色、OIDC URL profile 约束）失败退出 2（安全 JSON `configuration_error`）；trust/DB 运行期不可用在 `/readyz` 返回 `503`。

## 6. 数据模型（复用 0001–0005，无新表）

| 表 | API 访问 | 说明 |
| --- | --- | --- |
| `foundation_identity.sessions` | `SELECT ... FOR UPDATE`、`UPDATE` | 状态→`REVOKED`、`session_epoch+1`、`revision+1`、`revoked_at`/`updated_at`；0005 触发器强制终态与推进规则 |
| `foundation_identity.portal_sessions` | `SELECT`（经 UPDATE 条件）、`UPDATE` | `state='REVOKED'`、`revocation_reason='SESSION_REVOKE'`，保留 token 列由 maintenance 清空 |
| `foundation_identity.portal_session_revocations` | `INSERT ... ON CONFLICT DO NOTHING` | `revocation_id='rev_'+32hex`、`reason_code='SESSION_LOGOUT'`、`state='PENDING'`、`attempts=0` |
| `foundation_identity.command_receipts` | `SELECT`/`INSERT` | 幂等 `IdempotencyRecord`（append-only，app 仅 SELECT/INSERT） |
| `foundation_identity.tenant/user/org/membership/caller/client_mappings` | T07 只读解析 | 由 `IdentityService.resolve_principal(CALLER_ONLY)` 使用，API 不直接写 |
| `foundation_trust.trust_heads`/`trust_bundles` | `SELECT` | `/readyz` 读取 GLOBAL TrustBundle |

## 7. 配置摘要与运维

完整环境变量、启动顺序、故障处置、worker 运行方式、联合 CI 与清理见 [Foundation 集成运维](../operations/foundation-integration.md)。关键变量：`FOUNDATION_API_PROFILE`、`FOUNDATION_API_TENANT_ID`、`FOUNDATION_API_API_AUDIENCE`、`FOUNDATION_API_ADMIN_CLIENT_IDS`、`FOUNDATION_API_TRUST_DOMAIN`、`FOUNDATION_API_ROOT_PIN_FILE`、`FOUNDATION_API_MIN_TRUST_REVISION`、`FOUNDATION_OIDC_*`（T07）与 `FOUNDATION_DB_*`（`foundation_core_app`）。

## 8. UNCOVERED

授权/PEP/Policy/DataScope/Decision、PolicyBundle/`EffectiveActionDescriptor` 编译签名、PolicyAttestation/FenceAttestation、IdentitySnapshot/RegistrationSnapshot/RegistrationFacts 真实服务、Grant/ExecutionPermit/Approval/OA、Async worker；其余冻结 `/v1/foundation/**` 端点（含 `/capabilities`、`/bootstrap`、`/sync/*`、`/fence:get-current`、`/manifests/**`、`/workload-registrations/**`、审批/回调、审计/Usage、delegation）；session revoke 的 fence 推进与签名 `Revocation` 日志；直接 out-of-band SQL 撤销不触发 RFC 7009 的 T10 O-01 残余边界；生产 KMS/HSM、TLS 终止、反向代理、HA、备份/PITR、生产 secret manager、生产部署、完整 bootstrap/readiness、Collector/OTel 与 GA。
