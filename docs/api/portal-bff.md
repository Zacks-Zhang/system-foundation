# Portal BFF 与 Portal View API 接口与数据模型

本文描述 T10/OP311 交付的 Portal 内部接口：Portal BFF 同源浏览器 HTTP API、Portal View API 内部接收端、session 数据模型、OIDC 登录校验、签名 Context 调用/验签协议、`operation_digest`/`request_payload_digest` 本地预映像与 Portal view material/Manifest 形状。**这些接口不是冻结 Wire Contract 或公开 `/v1/foundation/**` OpenAPI/公共错误码枚举**（D1）；公开 Foundation API 装配由 T15 承担。Portal BFF/View API 的 HTTP 接口与错误码可在本切片内演进，但冻结的 Identity/Context/RequestBinding/Manifest/EffectiveAction 原语仍严格复用 `@foundation/sdk-core` 与 `@foundation/sdk-node`，不复制 JCS/digest/JWS 算法。

## 1. 通用响应与安全约定

- 所有响应设置 `Cache-Control: no-store`；回显或生成 `X-Request-Id`（`req_<32hex>` 或 canonical id，非法/重复请求头返回 `400 invalid_request`）；JSON 响应 `Content-Type: application/json`；不输出 `Server` 版本、`Access-Control-Allow-Origin`、`Access-Control-Allow-Credentials` 或上游 `Set-Cookie`/重定向头。
- 请求体上限 16 KiB（超出 `413 payload_too_large`）；状态变更 POST 路由仅接受 `Content-Type: application/json`（表单/`text/plain` 等简单请求返回 `400 invalid_request`），请求体必须为闭合 JSON object（严格 JSON 解析，拒绝重复键/非法 UTF-8/非 object）。
- BFF 错误体闭合为 `{error_code, request_id}`（可选 `message` 被省略以避免泄漏）；BFF 自有错误码：`invalid_request`(400)、`unauthenticated`(401)、`forbidden`(403)、`csrf_failed`(403)、`origin_rejected`(403)、`not_found`(404)、`method_not_allowed`(405)、`payload_too_large`(413)、`upstream_failed`(502)、`unavailable`(503)、`internal`(500)。`unauthenticated` 响应清除 `__Host-portal_session` cookie；回调 `unauthenticated` 同时清除 `__Host-portal_login`。错误体不包含 token、原始 subject、SQL、配置值或上游响应正文。
- cookie：`__Host-portal_session`（43 字符 base64url 32 字节 CSPRNG）与 `__Host-portal_login`（同格式）均固定 `Path=/; Secure; HttpOnly; SameSite=Lax`，无 `Domain`；清除时 `Max-Age=0`。同名重复/非法长度/非法字符直接 `400 invalid_request`。
- 结构化日志仅输出安全 JSON 字段（`event`、`request_id`、`method`、`path`、`status`、`duration_ms`、`error_code`、撤销事件中的 `session_id`/`revocation_id`/`attempts`/`error_code`）；禁止 token、cookie 值、client secret、password、Authorization 或请求/响应体。

## 2. Portal BFF 同源浏览器 HTTP API

| 方法与路径 | 认证/CSRF | 请求 | 成功响应 | 主要错误 |
| --- | --- | --- | --- | --- |
| `GET /bff/healthz` | 无 | — | `200 {status:"ok"}` | — |
| `GET /bff/readyz` | 无 | — | `200 {status:"ready"}`（配置/密钥/DB/TrustBundle+pin/material 校验通过） | `503 unavailable` |
| `GET /bff/login` | 无（顶层导航）；`return_to` 必须为同源相对路径（`/` 起、非 `//`、无控制字符/反斜杠，默认 `/`） | `return_to?` | `302` 到配置的 Keycloak authorize endpoint（固定 `response_type=code`、`client_id`、`redirect_uri`、`scope=openid`、`state`、`nonce`、`code_challenge`、`code_challenge_method=S256`）；`Set-Cookie: __Host-portal_login=<opaque>`（`Max-Age=<login TTL>`） | `400 invalid_request`、`503 unavailable` |
| `GET /bff/callback` | `__Host-portal_login` cookie + 未消费/未过期登录事务；`state`/`code` 各恰好一次 | `code`、`state` | `302` 到事务保存的 `return_to`（Location 不含 token/code）；`Set-Cookie: __Host-portal_session=<opaque>`（`Max-Age=<session TTL>`）并清除 login cookie | `400 invalid_request`、`401 unauthenticated`、`503 unavailable` |
| `GET /bff/session` | session cookie（每请求实时 DB session+identity_epoch 校验） | — | `200` 会话视图（见 §2.1，含 `csrf_token`） | `401 unauthenticated`（清 cookie）、`400 invalid_request`、`503 unavailable` |
| `POST /bff/session/refresh` | session cookie + `X-Portal-CSRF` + Origin（缺失时同源 Referer）+ JSON | `{}` | `200` 会话视图（保持同一 `csrf_token`；更新服务端 token 与 `identity_revision`） | `403 csrf_failed`、`403 origin_rejected`、`401 unauthenticated`（Keycloak `invalid_grant`/主体或 epoch 变化/会话失效时同时撤销 Foundation session 并清 cookie）、`400 invalid_request`、`503 unavailable` |
| `POST /bff/logout` | session cookie + `X-Portal-CSRF` + Origin/Referer + JSON | `{}` | `204`；清除 session cookie；重复/无效/无 cookie 仍 `204` 且清 cookie（幂等、不重复推进 epoch/revision） | `403 csrf_failed`、`403 origin_rejected`、`400 invalid_request` |
| `GET /bff/api/views/identity` | session cookie（只读） | — | `200 {session:<不含 csrf_token 的会话投影>, view:<identity view>}` | `401 unauthenticated`、`502 upstream_failed`、`503 unavailable` |
| `GET /bff/api/views/organization` | session cookie（只读） | — | `200 {view:<organization view>}` | 同上 |
| `GET /bff/api/views/overview` | session cookie（只读） | — | `200 {identity:<view>, organization:<view>}`（两次独立签名调用聚合，各自独立 `jti`/Replay 消费） | 同上 |
| 其他路径 / 非白名单路径 | — | — | — | `404 not_found`；已登记路径错误方法 `405 method_not_allowed` |
| `OPTIONS *` | — | — | 同源或无 `Origin` 时 `204`；跨源/`Origin: null`/畸形/重复 `403 origin_rejected` | 永不返回 ACAO/ACAC |

### 2.1 会话视图

`GET /bff/session` 与 `POST /bff/session/refresh` 返回闭合字段：
`{tenant_id, caller_id, client_id, mapping_id, user_id, membership_id, org_unit_ids, session_id, session_epoch, session_revision, identity_revision, identity_epoch, csrf_token, expires_at}`。id 为字符串；`org_unit_ids` 为字符串数组；epoch/revision 为 canonical uint64 字符串（`identity_revision` 为当前 `identity_heads` 值，允许前进）；`expires_at` 为严格 UTC 毫秒字符串（`YYYY-MM-DDTHH:mm:ss.sssZ`）；`csrf_token` 为 43 字符 base64url 每会话同步令牌，仅在本响应的 JSON 中返回（不设 cookie、不进 URL/日志）。`/bff/api/views/identity` 返回的 `session` 投影省略 `csrf_token`（其余字段相同）并用当前视图字段补充。

### 2.2 CSRF、Origin/Referer 与 CORS

- 所有状态变更 POST 必须同时通过 Origin/Referer 与同步令牌校验，且在任何 DB 变更前拒绝：`Origin` 必须存在且解析 origin 精确等于配置的 Portal origin；`Origin` 缺失时 `Referer` 的 origin 必须精确相等；`Origin: null`、跨源、重复、畸形或两者皆缺 → `403 origin_rejected`。`X-Portal-CSRF` 必须恰好一个并与 `portal_sessions.csrf_token` 常量时间比较；缺失/不匹配 → `403 csrf_failed`。
- `SameSite=Lax` 仅是纵深防御：测试以“有效 session cookie + JSON 但缺 CSRF 与 Origin/Referer”的 SameSite-only 写请求验证被 403 拒绝且数据库零变化。
- CORS 默认拒绝跨源凭证请求：任何响应都不输出 `Access-Control-Allow-Origin`/`Access-Control-Allow-Credentials`；跨源 `OPTIONS` 预检返回 403；POST 强制 `Content-Type: application/json` 以避免简单请求绕过预检；GET 视图/会话接口不返回可被跨源读取的 ACAO 头。
- CSRF 轮换：refresh 保持同一令牌；logout 后会话销毁即失效；新旧会话令牌互不通过（跨会话负例）。

### 2.3 登录 OIDC 验证顺序

1. callback 严格解析 query：拒绝重复/缺失 `code`/`state`（`400`）；存在 `error` 参数直接 `401`。
2. 以 `state_digest = sha256("omni.foundation.portal-login-state.v1" || 0x00 || state)` 原子消费 `portal_login_transactions`（`consumed_at IS NULL AND expires_at > now()`）；失败/重放/过期 `401`。随后常量时间比较 `login_handle_digest = sha256("omni.foundation.portal-login-handle.v1" || 0x00 || handle)` 与事务值；缺失 cookie/不匹配 `401`；校验事务 `issuer`/`redirect_uri` 与配置精确一致。
3. 服务端 POST `token_endpoint`（`grant_type=authorization_code`、`code`、事务保存的 `redirect_uri`、`client_id`、`client_secret`、事务保存的 `code_verifier`）一次性交换；非 200 4xx → `401`，5xx/网络/超时 → `503`，畸形 200/缺 `id_token`/`access_token`/`refresh_token` 或 `token_type != "Bearer"` → `401`。
4. ID token 校验（BFF 本地模块；Node SDK `OidcTokenVerifier` 仅接受 `typ=Bearer` access token）：3 段 compact、严格 base64url/JSON、header 仅 `alg/kid/typ` 且 `alg=RS256`、`typ` 缺省或 `JWT`、`kid` 命中同源固定 JWKS（拒绝重定向/超限/畸形/弱 RSA/重复 kid；未知 kid 有界 singleflight 刷新与预算）；`iss` 精确、`aud` 含 `client_id`（多 `aud` 时 `azp==client_id`）、payload `typ` 缺省或 `ID`、`nonce` 摘要常量时间等于事务 `nonce_digest`（`sha256("omni.foundation.portal-login-nonce.v1" || 0x00 || nonce)`）、`sub` 非空、`iat`/`nbf`/`exp` 有界时钟偏差（默认 30s，0..120；缺失 `nbf` 按 `iat` 处理）且未过期、`nbf < exp`、`exp > iat`。
5. Access token 经 `IdentityVerifier.verify(OidcCredential, OidcIdentityExpectation{issuer, audience=API_AUDIENCE, tenantId, expectedActorKind:"END_USER", effectiveNow, mappingSource})`：SDK 校验 `typ=Bearer`、`iss/aud/azp/client_id`、RS256 签名、时间、未知 kid 有界刷新并调用真实 `IdentityMappingSource`（§4）。BFF 断言 `verified.externalSubjectDigest === externalSubjectDigest({issuer: idToken.iss, subject: idToken.sub})`。
6. 失败一律不建 session 并返回通用 `401`（或依赖不可用的 `503`），不泄露阶段细节。Keycloak 的 `groups`/`realm_access.roles`/`resource_access` 等 claim 从不进入 principal、错误或日志。

### 2.4 logout、Foundation session epoch 与 Keycloak RFC 7009 撤销

1. `POST /bff/logout` 在 CSRF/Origin 通过后，于单一租户 PostgreSQL 事务内：
   - `UPDATE foundation_identity.sessions SET state='REVOKED', session_epoch=session_epoch+1, revision=revision+1, revoked_at=now, updated_at=now WHERE tenant_id=$1 AND session_id=$2 AND state='ACTIVE'`（已非 ACTIVE 不重复推进）；
   - `UPDATE foundation_identity.portal_sessions SET state='REVOKED', revoked_at=now, revocation_reason='SESSION_LOGOUT', updated_at=now WHERE ... AND state='ACTIVE'`；
   - `INSERT INTO foundation_identity.portal_session_revocations (..., reason_code='SESSION_LOGOUT', state='PENDING', attempts=0, next_attempt_at=now) ON CONFLICT (tenant_id, session_id, reason_code) DO NOTHING`。
   提交后 Foundation 拒绝立即生效，所有 BFF 实例后续请求立即 `401`。
2. 同一请求内同步（有界 OIDC 超时）用 `refresh_token`（无则 `access_token`）调用配置的 Keycloak OIDC token revocation 端点（RFC 7009：`token`、`token_type_hint=refresh_token|access_token`、`client_id`/`client_secret` 保密客户端认证；**不调用 Keycloak Admin REST**）：
   - HTTP 200（或无 token 可撤销）→ 撤销记录 `DONE`、`attempts+1`、`completed_at=now`，清空该 `portal_sessions` 行 `id_token/access_token/refresh_token`；
   - 非 200/3xx/网络/超时 → 记录 `last_error_code`（`http_<status>`/`unreachable`/`timeout`/`redirect`，不含响应正文）、`attempts+1`、按有界指数退避写 `next_attempt_at`，保持 `PENDING`，输出结构化告警事件 `portal.session_revocation.pending`；达到 `REVOCATION_RETRY_MAX_ATTEMPTS` → `FAILED` + `portal.session_revocation.failed`。**不回滚 Foundation 已提交的拒绝；响应仍为 `204` + 清 cookie。**
3. 重试：`portal-bff maintenance revoke-pending --once [--limit N]`（默认 100，1..1000）在租户事务内 `SELECT ... FOR UPDATE OF r SKIP LOCKED` 读取到期 `PENDING` 行并重放 RFC 7009；成功后 `DONE` + 清 token，失败按同一退避/最大尝试更新；`DONE`/`FAILED` 为终态，绝不复活已撤销 session。`end_session_endpoint` 仅在配置中校验且保留给未来前端登出；本切片不实现完整浏览器 RP-initiated 前端流程（UNCOVERED）。

### 2.5 视图接口的闭合投影

- `identity` 视图：`{tenant_id, caller_id, user_id, membership_id, org_unit_ids, principal_digest, execution_context_digest, session:{session_id, session_epoch, session_revision, state}, identity_revision, identity_epoch}`。
- `organization` 视图：`{tenant_id, org_units:[{org_unit_id, state, revision}]}`（当前 `membership_org_units` 关联 `org_units` 行，按 `org_unit_id` 排序）。
- BFF 对上游返回执行严格白名单投影（只保留上述字段；丢弃上游注入字段），缺少必填字段或类型不符 → `502 upstream_failed`；非 200/3xx/非 `application/json`/畸形 JSON/超限/超时均返回 `502 upstream_failed`，不回显上游正文。`overview` 对 two views 分别构建独立 ActorAssertion、Envelope、`jti`、`traceparent` 并消费独立 Replay 记录；`execution_context_digest` 因每次签名包含新 assertion reference 而随调用变化，其余视图字段在相同会话/identity 状态下稳定。

## 3. Portal View API 内部接收端

入口：`portal-view-api serve`（默认 `FOUNDATION_VIEW_API_BIND_HOST=127.0.0.1`，`PORT` 配置）。路由仅 `GET /views/identity` 与 `GET /views/organization`；非白名单路径 `404 not_found`，非 GET `405 method_not_allowed`。响应 `200 application/json`、`Cache-Control: no-store`、`X-Request-Id`，体仅 `{view: <identity|organization view>}`；错误体 `{error_code, request_id}`，错误码：`context_missing`(401)、`context_invalid`(401)、`context_mismatch`(401)、`revocation`(401)、`forbidden`(403)、`replay_detected`(409)、`replay_conflict`(409)、`invalid_request`(400)、`not_found`(404)、`method_not_allowed`(405)、`unavailable`(503)、`internal`(500)。

入站验证顺序：

1. `Omni-Foundation-Context` 恰好一个且 `<=16384` 字节（缺失 `context_missing`，重复/超限/畸形 `context_invalid`）；可选 `Omni-Foundation-Context-Id` 若存在必须等于 Envelope `jti`；`traceparent` 必须恰好一个且等于 Envelope 内 `traceparent`；请求若携带 `Authorization`/`Proxy-Authorization`/`Cookie`/`Set-Cookie` 直接拒绝 `context_invalid`。
2. 从 Foundation PostgreSQL 读取 GLOBAL TrustBundle（校验 pin 与 `TrustBundleMaterial`）与当前 material（`trust_revision` 必须匹配），调用 `ContextFactory.verify(envelope, ContextVerifyExpectation{material, expectedIssuer=BFF workload issuer, expectedWorkloadId=portal-bff, expectedAudience=API_AUDIENCE, effectiveNow})`：校验签名、issuer/workload/audience、时间、ActorContext/Execution、scope 与 material 一致、END_USER assertion reference 非 null 并经 TrustBundle 复核 actor issuer/key/用途/actor kind/窗口、`assertion_digest` 与 reference 一致、无派生 `scope_digest`。
3. 由可信 `FOUNDATION_VIEW_API_PUBLIC_ORIGIN` + 原始 request-target 重建绝对 URI（不信任 `Host`/`X-Forwarded-*`），用实际 body 原始字节（`HttpBody.create`）与过滤白名单后的语义头（`accept`、`content-type`、`idempotency-key`、`if-match`、`if-none-match`、`mcp-protocol-version`）和验签 scope 的 `operation_digest` 重建 `RequestBinding`；`verifyRequestBinding` 与 `requestBindingDigest` 必须与签名绑定完全一致，任何 method/URI/query/body/semantic header 篡改拒绝。
4. `ReplayGuard.consume(verified, actualBinding, {effectiveNow, deadline, cancellation})` 经 `PgReplayStore` 原子消费 `(iss,aud,jti)`（namespace `context_envelope_jti`，owner key 由 Node SDK 固定编码；`LOCAL_READ` 必须消费；重复 → `409 replay_detected`，同 jti 不同绑定 → `409 replay_conflict`；共享 PostgreSQL 使第二 API 实例同样拒绝）。
5. 当前性检查（同租户事务）：`sessions` 行 `state='ACTIVE'`、`session_epoch == execution.session.session_epoch`、`valid_until > now >= not_before` 且 `identity_heads.identity_epoch == execution.identity_epoch`；任一不符 → `401 revocation`。通过后才从已验证 ActorContext/当前行生成 identity 视图或读取当前 organization org units。

## 4. BFF Foundation 映射与 trust/material 绑定

- 单租户配置：`tenant_id`、`caller_id`、`foundation_client_id`（= OIDC client_id）、可选 `membership_id`、`issuer`；tenant 绝不来自 token claim/query/header。
- 映射解析（真实 PostgreSQL `foundation_core_app` 租户事务，RLS 生效）：external mapping（issuer+subject，`ACTIVE` 且窗口 `[not_before, valid_until)`）→ user（ACTIVE/窗口）→ 唯一有效 membership（配置 `membership_id` 可收窄；多于一个 fail-closed，不任选）→ 所有关联 org units（ACTIVE/窗口）→ caller（ACTIVE/窗口）→ client mapping（按 `client_id`，ACTIVE/窗口且 caller 匹配）→ `identity_heads`（uint64 `identity_revision`/`identity_epoch`）。按冻结 schema 构造 `PrincipalContext` 并计算 `principalContextDigest`；token 中 `groups`/`roles`/`resource_access` 等 claim 不读取、不进入 principal/错误/日志。
- 每请求 session 当前性：`portal_sessions`（`state='ACTIVE'`、未过绝对 TTL/空闲期）→ `sessions`（`ACTIVE` 且 `session_epoch` 相等）→ `identity_heads.identity_epoch` 相等（`identity_revision` 取当前值，允许前进）→ 重新解析当前映射/成员/OrgUnit/调用方/client mapping；任何不一致立即 `401 unauthenticated` 并清 cookie、不签发 Context、不调用上游。每次受保护请求更新 `portal_sessions.last_seen_at`。
- Portal TrustBundle 来源：`foundation_trust.trust_heads`（`trust_scope='GLOBAL'`）关联 `trust_bundles.canonical_bytes`；校验 `trust_revision >= MIN_TRUST_REVISION`、六字段 pin（`verifyBootstrapPin`）与 `TrustBundleMaterial` 窗口/签名；启动/readyz 与每次 material 解析都校验，过期/撤销/不匹配 fail-closed（`503 unavailable`）。

## 5. 签名 Context API 调用与预映像定义

出站步骤（`context-call.ts`）：

1. 每请求当前性检查通过后进行；读取当前 `identity_revision`/`identity_epoch`、`sessions.revision`、已验证 `PrincipalContext` 与 `principal_digest`；加载当前 TrustBundle 与 Portal view material（`trust_revision` 必需等于 bundle `trust_revision`）。
2. 生成 `traceparent`（`00-<32hex 非全零>-<16hex 非全零>-01`）、`request_id` 与 `assertion_id`。
3. 构造并签名 `BFF_SESSION` `ActorAssertion`（schema `omni.foundation.actor-assertion.v1`、`contract_version:"1.0"`、`issuer=ACTOR_ISSUER`、`audience:[API_AUDIENCE]`、`actor: AssertionActorContext` 含 `principal`/`execution_facts{session:{session_id,session_epoch,session_revision,state:"ACTIVE"}, delegation:null, identity_revision, identity_epoch, extensions:{}}`、时间严格 UTC 毫秒且 `expires_at-issued_at <= 120000ms`（默认 60s）、`verification_evidence{method:"BFF_SESSION", verified_at, issuer:<OIDC issuer>, subject_digest, key_thumbprint, source_request_id, evidence_extensions:{}}`）；由 0600 actor Ed25519 私钥经 sdk-core `signActorAssertion` 签发（`typ: omni-foundation-actor-assertion+jws`、`kid=ACTOR_KID`）。evidence 不参与 principal/execution 摘要，且不含原始 token/cookie/subject。
4. `IdentityVerifier.verify(ActorAssertionCredential, ActorAssertionExpectation{expectedIssuer:ACTOR_ISSUER, expectedAudiences:[API_AUDIENCE], effectiveNow, trustMaterial, sourceRequestId})` 得到 provenance-sealed `VerifiedIdentity`。
5. 构造 `AuthorizationScope`（schema `omni.foundation.authorization-scope.v1`）：`action:"urn:omni:action:foundation.portal:view.read"`、`resource:{resource_type:"urn:omni:resource:foundation.portal:view", selector:{kind:"COLLECTION", resource_instance_digest:null}}`、`data_scope:null`/`data_scope_digest:null`、`field_projection:null`/`field_projection_digest:null`、`effective_freshness_class:"LOCAL_READ"`（等于 material `effective_category`）、`approval_required:false`、`not_after = floor(effectiveNow/1000)+ttl` 的严格 UTC 毫秒（`ttl` 默认 30s，1..120 整数；`scope.not_after == envelope exp`），`parent_scope_digest:null`；三个业务摘要（D10 本地预映像，不写入冻结 Wire）：
   - `resource_attribute_digest = resourceFactsDigest({resource_id:"portal-view-"+view_id, version:"1", attributes:{}}, {resourceDescriptor})`；
   - `operation_digest = sha256(UTF-8("omni.foundation.portal-operation.v1") || 0x00 || JCS({action, resource_type, resource_id, view_id}))`，`resource_id = "portal-view-" + view_id`，`view_id ∈ {"identity","organization"}`；
   - `request_payload_digest = sha256(UTF-8("omni.foundation.portal-payload.v1") || 0x00 || JCS({view_id}))`（GET 无业务 payload，闭合对象定义；不得以 HTTP body digest 代替）。
6. 构造 `RequestBinding`（`buildRequestBinding`）：`method:"GET"`、`uri:<API base>/views/<view_id>`（完整绝对 URI）、`body_digest:httpBodyDigest(空字节)`、`semantic_headers_digest:semanticHeadersDigest({accept:["application/json"]})`（无 body 不设 content-type；不纳入 cookie/authorization/敏感头）、`operation_digest` 与 scope 一致。
7. `ContextFactory.create(identity, identity.actorContext, scope, binding, {audience:API_AUDIENCE, ttl, traceparent, deadline, cancellation})` 生成 compact JWS；`ContextFactory` 校验 `KeyProvider.publicMetadata`/`KeyPurpose.CONTEXT_ENVELOPE`/`TrustBundleMaterial.assertSigningKey`，且 `exp <= identity.expiresAt`。
8. 出站 HTTP GET 仅发送 `Omni-Foundation-Context: <compact JWS>`、`traceparent`、`X-Request-Id`、`Accept: application/json`；不发 Cookie/Authorization/token；拒绝 3xx、超限与超时。`overview` 对两个视图各执行完整流程。

## 6. Portal view material、Manifest 与业务本地语义（D11）

- `FOUNDATION_PORTAL_MATERIAL_FILE`（0600 普通非 symlink）闭合 JSON：`{schema:"portal-bff.material.v1", manifest, effective_action, resource_descriptor, declared_fields, policy_revision, trust_revision}`。
  - `manifest`：View API 模块闭合 Manifest（`module_id/workload_id="portal-view-api"`、`workload.issuer=VIEW_WORKLOAD_ISSUER`、声明 action `urn:omni:action:foundation.portal:view.read`、resource `urn:omni:resource:foundation.portal:view`、至少 1 API operation、1 sdk_requirement、signature 与 `manifest_digest`）；由 `validateManifest` 校验。
  - `effective_action`：`EffectiveActionDescriptor`，`declared_category=effective_category="LOCAL_READ"`，`effective_max_stale_ms <= 300000` 且不超过声明值，审批/OA 字段均为 `null`，`manifest_digest = manifestDigest(manifest)`，`action_descriptor_digest = effectiveActionDigest(...)`；由 `validateEffectiveAction` 校验；更高类别（FRESH_SENSITIVE/CRITICAL_APPROVAL）拒绝。
  - `resource_descriptor`：`resource_type` 与 effective action 相同、`attributes` 为数组（本切片为空，`required=false`）；`declared_fields ⊆` descriptor attribute 名（本切片为空）；`validateResourceFacts`（空 attributes）必须通过。
  - `policy_revision`/`trust_revision` 为 canonical uint64 字符串；`trust_revision` 必须等于当前 Foundation TrustBundle `trust_revision`；加载时构造 `VerifiedContextMaterial`（`expectedResourceInstanceDigest:null`）并在每次调用重新读取校验（篡改任意字段、错 digest、错 trust revision、非 0600 文件 fail-closed）。
- `FOUNDATION_PORTAL_BFF_MANIFEST_FILE` 与 `FOUNDATION_VIEW_API_MANIFEST_FILE`：分别服务 BFF（`module_id/workload_id="portal-bff"`）与 View API（`"portal-view-api"`）的闭合 Manifest；与 `SdkConfig.serviceId/workloadId/manifestSourceVersion` 交叉校验并用于 `SdkConfig` 构造。
- 真实 `EffectiveActionDescriptor`/PolicyBundle/Manifest publisher 签名信任属 FP-02/FS-03/T15；本切片仅做闭合 shape/digest 校验与 `LOCAL_READ` 用例，不实现策略编译/PEP/授权结论。

## 7. PostgreSQL 数据模型（`0005_portal_session.sql`）

全部位于 `foundation_identity`，tenant RLS `ENABLE+FORCE`（`tenant_id = foundation_identity.current_tenant_id()`），`foundation_core_app` 精确 `SELECT/INSERT/UPDATE`（无 DELETE/TRUNCATE；publisher 无任何新权限）。完整表/触发器/ACL 与升级语义见 [Foundation Core 迁移说明](../migrations/foundation-core.md)。

- `sessions`：`(tenant_id, session_id)` PK；`user_id`/`membership_id`/`caller_id`/`client_mapping_id` 指向对应 identity 表；`session_epoch`（>=1）、`revision`（>=1）、`state`（`ACTIVE/DISABLED/REVOKED`）、`not_before`、`valid_until`、`created_at`、`updated_at`、`revoked_at`。触发器仅允许 `ACTIVE→DISABLED|REVOKED` 与 `DISABLED→REVOKED`，进入非 ACTIVE 必须 `session_epoch=old+1 AND revision>old`；禁止回到 ACTIVE、禁止修改绑定列、`REVOKED` 终态且不可删除。
- `portal_sessions`：回指 `sessions`（`UNIQUE(tenant_id,session_id)`）；`session_handle_digest`（`sha256:...`，PK 组成部分）、`csrf_token`、`issuer`、`subject_digest`、`client_id`、`token_key_thumbprint`（登录时验证 ID token 的 JWKS key RFC 7638 thumbprint，用于 ActorAssertion evidence）、`id_token`/`access_token`/`refresh_token`（nullable，服务端保存，DONE 后清空）、`access_token_expires_at`、`refresh_token_expires_at`、`identity_revision`、`identity_epoch`、`session_epoch`、`created_at`、`last_seen_at`、`expires_at`、`state('ACTIVE'/'REVOKED')`、`revoked_at`、`revocation_reason`、`updated_at`。触发器：`ACTIVE→REVOKED` 仅允许并需 `revoked_at`；绑定列不可改；`REVOKED` 后仅允许清空 token 列与更新 `updated_at`；禁止删除。
- `portal_login_transactions`：`(tenant_id, state_digest)` PK；`login_handle_digest`、`nonce_digest`、`code_verifier`、`redirect_uri`、`return_to`、`issuer`、`created_at`、`expires_at`、`consumed_at`。触发器：禁止删除；绑定列不可改；`consumed_at` 只能从 NULL 置一次（单次使用）。
- `portal_session_revocations`：`(tenant_id, revocation_id)` PK、`UNIQUE(tenant_id, session_id, reason_code)`（`reason_code='SESSION_LOGOUT'`）；`state('PENDING'/'DONE'/'FAILED')`、`attempts`、`next_attempt_at`、`last_error_code`、`created_at`、`updated_at`、`completed_at`。触发器：禁止删除；身份列不可改；`PENDING` 之外终态不可改；`DONE/FAILED` 必须 `completed_at`。
- `portal_replay_records`：`(tenant_id, namespace, owner_key)` PK；`binding_digest`、`retain_until`、`created_at`；`owner_key` 1..512 字节；触发器禁止删除，仅允许过期后以更大 `retain_until` 原子替换 `binding_digest`。
