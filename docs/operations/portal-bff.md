# Portal BFF 与 Portal View API 运维

本文适用于 T10/OP311 的 `portal/bff` Portal BFF 与 Portal View API 进程、受保护密钥/材料文件、`0001→0006` 迁移应用（Portal 表由 `0005_portal_session.sql` 创建）、logout 撤销重试与真实隔离测试栈清理。它不构成生产部署、TLS 终止、反向代理、HA、备份/PITR、生产 secret manager 或 GA 手册；Portal BFF/View API 接口是 Portal 内部接口，不是冻结公开 API（见 [Portal BFF API](../api/portal-bff.md)）。

## 1. 受保护文件与目录

全部配置值为显式环境变量或 0600 受保护文件路径（绝对路径）；所有文件由单一加载器读取：拒绝 symlink、非常规文件、`mode & 0o077 != 0`（要求严格 `0600`）、空文件、非严格 UTF-8/JSON、占位符与超限内容；错误不包含文件内容。

- `FOUNDATION_PORTAL_STATE_DIR` / `FOUNDATION_VIEW_API_STATE_DIR`：必须存在且严格 0700 的目录；用于 SDK 快照端口 `FileSnapshotStore` 的原子文件存储（本切片不启动 Runtime，不使用快照内容）。
- Ed25519 私有 JWK 文件（0600）：闭合四字段 `{kty:"OKP", crv:"Ed25519", x, d}`（x/d 为 canonical base64url 32 字节）；`x` 必须等于由 `d` 派生的公钥，加载时计算 RFC 7638 thumbprint。文件用于 BFF workload key（`KeyPurpose.CONTEXT_ENVELOPE`，仅经 `ProtectedFileKeyProvider` 签名）、BFF actor key（`signActorAssertion`）与 View API 自身 workload key（仅满足 `SdkConfig`/`ContextFactory` 构造，不签发 Envelope）。私钥不进入日志、异常、CLI 输出或数据库。
- `FOUNDATION_PORTAL_OIDC_CLIENT_SECRET_FILE` / DB password file：`0600` 单行非空、非占位符。
- `ROOT_PIN_FILE`（0600）：完整六字段 `BootstrapTrustPin`：`trust_domain`、`root_id`、`min_root_revision`、`root_digest`、`public_key_jwk`（闭合 Ed25519 OKP 公钥）、`public_key_thumbprint`；digest-only、缺字段/多字段、自签/测试根或占位符 fail-closed。
- `MATERIAL_FILE`（0600）：闭合 Portal view material（见 API 文档 §6）；`trust_revision` 必须等于 Foundation PostgreSQL 当前 GLOBAL TrustBundle revision；每次使用重新读取并重校验。
- `BFF_MANIFEST_FILE` / `FOUNDATION_VIEW_API_MANIFEST_FILE`（0600）：各自闭合 Manifest；`module_id`/`workload_id`/`workload.issuer`/`manifest_revision` 与进程配置和 `SdkConfig` 精确校验；BFF Manifest `workload.default_audiences` 必须包含 `API_AUDIENCE`。

## 2. 环境变量（BFF，`portal-bff`）

| 变量 | 约束/默认 |
| --- | --- |
| `FOUNDATION_PORTAL_PROFILE` | 必填 `production` 或 `isolated-test`；`isolated-test` 仅允许 loopback HTTP 的 OIDC/View API，`production` 要求 HTTPS 且禁止 loopback HTTP |
| `FOUNDATION_DB_HOST`/`PORT`/`NAME` | PostgreSQL 连接；`PORT` 1..65535 |
| `FOUNDATION_DB_USER` | 必须为 `foundation_core_app`（BFF 不新增/不借用 migrator/publisher 角色） |
| `FOUNDATION_DB_PASSWORD_FILE`、`FOUNDATION_DB_SSLMODE`、`FOUNDATION_DB_CONNECT_TIMEOUT_SECONDS`(10)、`FOUNDATION_DB_STATEMENT_TIMEOUT_MS`(60000) | 0600 口令文件、sslmode allowlist、有界超时 |
| `FOUNDATION_PORTAL_HTTP_HOST`(127.0.0.1)、`FOUNDATION_PORTAL_PORT`(8080) | 监听地址与端口 |
| `FOUNDATION_PORTAL_ORIGIN` | 精确 Portal origin（如 `http://127.0.0.1:<port>`）；Origin/Referer 校验与 cookie 主机边界 |
| `FOUNDATION_PORTAL_REDIRECT_URI` | 必须为 `<ORIGIN>/bff/callback`，且与 Keycloak client redirect URI 精确一致 |
| `FOUNDATION_PORTAL_STATE_DIR` | 0700 目录 |
| `FOUNDATION_PORTAL_OIDC_ISSUER`、`..._AUTHORIZATION_ENDPOINT`、`..._TOKEN_ENDPOINT`、`..._REVOCATION_ENDPOINT`、`..._END_SESSION_ENDPOINT`、`..._JWKS_URL` | 全部必填（END_SESSION 可选）且必须与 issuer 同源、无 query/fragment/userinfo、非占位符；固定 RS256 |
| `FOUNDATION_PORTAL_OIDC_CLIENT_ID`、`..._CLIENT_SECRET_FILE` | canonical id 与 0600 secret 文件 |
| `FOUNDATION_PORTAL_OIDC_ALLOWED_AUDIENCES`、`..._ALLOWED_CLIENT_IDS` | 逗号分隔、唯一；audience 为绝对 URI（必须含 `FOUNDATION_PORTAL_API_AUDIENCE`）；client ids 必须含 `CLIENT_ID` |
| `FOUNDATION_PORTAL_OIDC_CLOCK_SKEW_SECONDS`(30,0..120)、`..._TIMEOUT_MS`(5000,250..30000)、`..._MAX_TOKEN_BYTES`(16384,256..65536)、`..._MAX_JWKS_BYTES`(1048576,1024..4194304)、`..._MAX_KEYS`(128,1..512) | 有界 OIDC/JWKS 限额 |
| `FOUNDATION_PORTAL_TENANT_ID`、`FOUNDATION_PORTAL_CALLER_ID`、`FOUNDATION_PORTAL_FOUNDATION_CLIENT_ID`（= `CLIENT_ID`）、`FOUNDATION_PORTAL_MEMBERSHIP_ID`（可选） | 单租户映射配置；tenant 不来自 token/query/header |
| `FOUNDATION_PORTAL_TRUST_DOMAIN`、`FOUNDATION_PORTAL_ROOT_PIN_FILE`、`FOUNDATION_PORTAL_MIN_TRUST_REVISION`、`FOUNDATION_PORTAL_TRUST_EPOCH` | TrustBundle 读取与 pin/最小 revision 校验 |
| `FOUNDATION_PORTAL_MATERIAL_FILE`、`FOUNDATION_PORTAL_BFF_MANIFEST_FILE` | 0600 material 与 BFF Manifest |
| `FOUNDATION_PORTAL_WORKLOAD_ID`（必须 `portal-bff`）、`..._WORKLOAD_ISSUER`、`..._WORKLOAD_KID`、`..._WORKLOAD_KEY_FILE` | BFF workload 签名身份/密钥（`SdkConfig`/`SigningKeyBinding`） |
| `FOUNDATION_PORTAL_ACTOR_ISSUER`、`..._ACTOR_KID`、`..._ACTOR_KEY_FILE` | `BFF_SESSION` ActorAssertion 签名身份/密钥；必须出现在 TrustBundle actor issuer/key 与 `ACTOR_ASSERTION` 信任中 |
| `FOUNDATION_PORTAL_API_AUDIENCE`、`FOUNDATION_PORTAL_VIEW_API_BASE_URL` | 绝对 URI audience 与 View API exact origin |
| `FOUNDATION_PORTAL_SESSION_TTL_SECONDS`(3600,300..28800)、`..._SESSION_IDLE_SECONDS`(900,60..3600)、`..._LOGIN_TTL_SECONDS`(300,60..300) | 会话绝对/空闲与登录事务 TTL（idle < TTL）；窗口等号失效 |
| `FOUNDATION_PORTAL_CONTEXT_TTL_SECONDS`(30,1..120)、`..._ACTOR_ASSERTION_TTL_SECONDS`(60,1..120) | Envelope 与 ActorAssertion TTL（assertion TTL 必须大于 context TTL） |
| `FOUNDATION_PORTAL_REVOCATION_RETRY_MAX_ATTEMPTS`(5,1..20)、`..._REVOCATION_RETRY_BACKOFF_MS`(1000,10..60000) | logout 撤销重试上限与指数退避基数（上限 1h） |
| `FOUNDATION_PORTAL_UPSTREAM_TIMEOUT_MS`(5000,100..30000)、`..._MAX_RESPONSE_BYTES`(1048576,1024..16777216) | 上游 View API 请求超时与响应大小 |
| `FOUNDATION_CORE_BOOTSTRAP_URI`/`_ATTESTATION_URI`/`_SNAPSHOT_URI` | `SdkConfig` 必填的三个 HTTPS Core endpoint，默认 `https://core.foundation.invalid/...`；本切片不拨号（unused 配置），T15 替换为真实 Foundation API |

请求体上限固定 16 KiB。

## 3. 环境变量（View API，`portal-view-api`）

| 变量 | 约束/默认 |
| --- | --- |
| `FOUNDATION_VIEW_API_PROFILE` | `production|isolated-test` |
| `FOUNDATION_DB_*` | 同 BFF，`foundation_core_app` 与 0600 口令文件 |
| `FOUNDATION_VIEW_API_BIND_HOST`(127.0.0.1)、`FOUNDATION_VIEW_API_PORT`(8090) | 监听地址与端口 |
| `FOUNDATION_VIEW_API_PUBLIC_ORIGIN` | 重建 RequestBinding 的绝对 URI 来源（不信任 Host/X-Forwarded-*） |
| `FOUNDATION_VIEW_API_STATE_DIR` | 0700 目录 |
| `FOUNDATION_VIEW_API_TENANT_ID`、`..._TRUST_DOMAIN`、`..._ROOT_PIN_FILE`、`..._MIN_TRUST_REVISION`、`..._TRUST_EPOCH`、`..._MATERIAL_FILE` | 租户、TrustBundle 与 material 配置 |
| `FOUNDATION_VIEW_API_MANIFEST_FILE`、`..._WORKLOAD_ID`、`..._WORKLOAD_ISSUER`、`..._WORKLOAD_KID`、`..._WORKLOAD_KEY_FILE` | 自身 `SdkConfig`/Manifest/workload 配置（不签发 Context） |
| `FOUNDATION_VIEW_API_EXPECTED_BFF_ISSUER`、`..._EXPECTED_BFF_WORKLOAD_ID`、`..._AUDIENCE` | 期望的 BFF workload issuer/workload id 与 audience（必须与 BFF workload key、TrustBundle 与 `API_AUDIENCE` 一致） |
| `FOUNDATION_CORE_*_URI` | 同 BFF（未拨号） |

## 4. Keycloak 与 Foundation 配置

- **Realm/client**：真实 Keycloak 26.8.4 中为 BFF 配置 confidential client（`standardFlowEnabled=true`、`publicClient=false`、`clientAuthenticatorType=client-secret`、精确 `redirectUris`、`pkce.code.challenge.method=S256`），并注册 custom audience mapper 使 access token `aud` 含 `API_AUDIENCE`（URI）；`groups`/realm roles/client roles claim 可存在但永不参与 Foundation principal。BFF 运行时只调用 OIDC Authorization Code+PKCE、token endpoint、JWKS、RFC 7009 revocation（及可选 `end_session_endpoint`）；**不调用 Keycloak Admin REST**（T08 `foundation_core.identity_saga` 为唯一运行时 Admin REST 调用者）。
- **`nbf` claim**：冻结 `@foundation/sdk-node` `OidcTokenVerifier` 要求 access token 携带数字 `nbf`，而真实 Keycloak 默认不签发 `nbf`。测试 fixture 在隔离 realm 的 BFF/负控 client 上注册 Keycloak `oidc-hardcoded-claim-mapper`（`claim.name=nbf`、`jsonType.label=long`、值为创建时过去 epoch），以真实 Keycloak 签名 token 满足冻结 SDK；BFF 本地 ID token 校验器对缺失 `nbf` 按 `iat` 处理并在存在时严格校验窗口。生产 Keycloak realm 必须配置等效的 `nbf` claim 才能通过本切片 BFF；不会修改 SDK 公共 API。
- **JWKS 与 `rsa-enc-generated`**：真实 Keycloak 26.8.4 realm 默认包含 `use=enc`/`alg=RSA-OAEP` 的加密 KeyProvider；冻结 SDK 与 Wire 的严格 JWKS 解析对整个文档拒绝非 `sig` entries。隔离 fixture 经 Admin REST 删除该 realm 的 `rsa-enc-generated` KeyProvider component，使真实 JWKS 仅暴露 RS256 `sig` key；生产 realm 必须同等禁用未使用的 encryption key provider（或在未来契约允许过滤前先升级设计/SDK），否则 fail-closed。
- **Foundation 身份数据**：fixture 只通过真实 T07 `IdentityService` 写入 tenant、OrgUnit、user、external mapping、membership、caller 与 prepare + 真实 Keycloak client 回读 `ClientVerificationEvidence` + activate client mapping；TrustBundle 由真实 `foundation-trust publish` CLI 经 `foundation_trust_publisher` 发布（含 BFF workload key、actor key 与 Workload/Actor issuer trust）。

## 5. 0001→0006 迁移与健康检查

1. `foundation_migrator` 执行 `foundation-core migrate`（`0001→0006`；首次 `applied_versions=[1,2,3,4,5,6]`，重入 `[]`），随后 `foundation-core db health` 以 app 或 migrator 验证 `head=0006_policy_compiler.sql`、`applied_count=6`、schema 指纹、owner/ACL。`0005_portal_session.sql` 为 additive expand：新增五表/索引/触发器/RLS/最小 ACL，不修改 0001–0004、不新增角色、不授予 publisher、不提供 downgrade/drop；`0006_policy_compiler.sql` 为后续 additive expand（`foundation_policy` 内部表，见 [Core 迁移](../migrations/foundation-core.md)），不修改 0001–0005。
2. 应用 0006 后，只识别 0005 head 的旧 Core 二进制在 `migrate`/`db health` 以 `unknown_head`/`migration_pending` fail-closed；必须同步 Core 二进制（0005 变更另要求同步 Portal BFF/View API 二进制）。0 等号边界：`sessions.valid_until`、`portal_sessions.expires_at`、`portal_sessions.last_seen_at + idle` 均按 `now >= limit` 失效。
3. 迁移失败或漂移在持久写入前拒绝并回滚整笔事务；不提供 down/drop/downgrade；缺陷通过更高序号迁移或新版本代码前向修复。

## 6. 启动、健康与故障模式

- 启动：`portal-bff serve` 与 `portal-view-api serve` 在监听前加载配置/密钥/Manifest/material 并校验当前 TrustBundle/pin；失败时输出安全 JSON 错误（`configuration_error` 退出 2，`startup_failed` 退出 1）且不输出 secret/路径细节。listening 事件输出 `{status:"listening", service, host, port}`。
- `GET /bff/healthz` 恒 `200 {status:"ok"}`（仅进程存活）；`GET /bff/readyz` 重新读取 TrustBundle（校验 pin、最小 revision、窗口）与 material（校验 `trust_revision`）与 DB，通过 `200 {status:"ready"}`，否则 `503 {error_code:"unavailable"}`。View API 启动时执行同等 ready 校验，失败 fail-closed。
- 健康/就绪不包含认证、业务状态或生产 TLS/KMS 证明。

| 现象 | 稳定码/行为 | 处理 |
| --- | --- | --- |
| 配置/文件权限/占位符错误、stateDir 非 0700 | 启动 `configuration_error`（退出 2）/`503 unavailable` | 修正环境变量与 0600/0700 文件；不使用默认凭据 |
| TrustBundle 缺失/窗口外/签名或 pin 不符、material 篡改/类别非 LOCAL_READ/trust_revision 不匹配 | `readyz`/启动/请求 `503 unavailable` 或 `startup_failed` | 修复 trust 发布与 material；不得缓存旧材料继续签发 |
| Keycloak/JWKS/token endpoint 不可用/超时 | `503 unavailable` | 检查 Keycloak 健康与配置；不降级为未验签/假 token |
| ID/access token 校验失败、state/nonce/cookie 不匹配、映射拒绝（未映射/禁用/过期/多 membership）、epoch 变化、会话失效 | `401 unauthenticated`（清 cookie） | 重新登录；检查 Foundation 映射/org unit/caller/client mapping 与 identity_epoch |
| CSRF/Origin/Referer 失败、跨源预检 | `403 csrf_failed`/`origin_rejected`（零状态变更） | 检查 Portal Origin 配置、前端同步令牌与代理是否改写 Origin/Referer |
| 视图上游非 200/3xx/非 JSON/超时/超限/字段缺失 | `502 upstream_failed`（不转发上游正文/Set-Cookie） | 检查 View API 健康、`VIEW_API_PUBLIC_ORIGIN`/`BFF VIEW_API_BASE_URL` 一致性与超时配置 |
| Keycloak RFC 7009 撤销失败 | logout 仍 `204`+清 cookie；Foundation 已拒绝；撤销记录 `PENDING` + 结构化告警 `portal.session_revocation.pending` | 修复 client secret/网络后运行 `portal-bff maintenance revoke-pending --once [--limit N]`；重复失败达到上限后记录 `FAILED` 并告警 `portal.session_revocation.failed` |
| 撤销记录 `FAILED`（终态） | 不再自动重试；Foundation session 保持 `REVOKED`，永不复活 | 人工核对 Keycloak 侧 token/session 并按运维流程处置；修复后不要复活 Portal session，用户须重新登录 |
| 维护命令配置/DB 失败 | stderr 安全 JSON `configuration_error`(退出 2)/`maintenance_failed`(退出 1) | 检查配置与 PostgreSQL；输出含 `processed/done/pending/failed` 计数（成功 `status:"ok"`） |

## 7. 真实隔离测试栈与清理

- `portal/bff/scripts/ci.sh --skip-sync` 在创建临时目录前注册 EXIT/INT/TERM/HUP trap（保留 130/143/129）并 `umask 077`；在 0700 临时目录中生成随机 bootstrap/migrator/app/publisher/Keycloak 口令与 Keycloak 管理员凭据，只写入该临时目录（`.pw` 为 `0600`）。
- 复用 `core/deploy/compose.yaml` `test` profile 与固定 digest 镜像（PostgreSQL 17.12、Keycloak 26.8.4），校验镜像 digest/test profile/loopback 发布/internal 网络/命名卷/健康检查；使用唯一 Compose project `foundation-t10-portal-ci-<hex>`，只 pull/up/down 该 project；不执行全局 prune。
- 脚本执行 `0001→0006` migrate 两次与 `db health`，随后 `node --test portal/bff/test/unit/*.test.mjs portal/bff/test/integration/*.test.mjs` 与 `node portal/bff/examples/portal-session-context.mjs`；测试 fixture 每个测试文件创建唯一 realm（含 primary、secondary、short-lifespan）、唯一 tenant/映射与 0600 密钥/material/manifest 文件，并在结束时删除自建 realm 与临时目录。
- 退出时精确执行 `docker compose -p <project> -f core/deploy/compose.yaml --profile test down --volumes --remove-orphans`，并分别探测该 project 标签下容器/卷/网络零残留；down、任一探针命令或临时目录删除失败都会使 CI 非零并保留已输出资源 ID。清理后无残留容器/卷/网络/临时目录。
- 本地手动调试必须复用同一隔离规则：唯一 `-p <project>`、隔离 `TMPDIR`/uv/npm 缓存，结束后精确清理自建容器/卷/网络/临时 secret 文件。

## 8. UNCOVERED

Policy/PEP/DataScope/Decision、PolicyBundle/`EffectiveActionDescriptor` 策略编译与签名、IdentitySnapshot/RegistrationSnapshot/PolicyAttestation/FenceAttestation、Grant/ExecutionPermit/Approval/OA、Async worker（FP-02/FP-03/FS-03/FS-04/FS-06/T15）；Foundation API 装配（含 `POST /v1/foundation/sessions/{session_id}:revoke`）与真实 Foundation API 上游对接；生产 KMS/HSM、密钥托管/远程签名/零化、token 静态加密、生产 secret manager、TLS 终止/证书/反向代理/多实例负载均衡/HA、备份/PITR/恢复演练、生产部署、完整 bootstrap/readiness、Collector/OTel/指标告警后端与 GA；Portal Web/`@foundation/sdk-web`（FS-09）、微前端/视图签名/版本门禁/CSP/iframe/postMessage、permission hints、管理 UI；多 tenant/多 issuer 路由、登录前 tenant 路由、同 issuer 多 tenant、多有效 membership 受信选择、tenant/caller 切换命令；完整 OIDC discovery/动态 JWKS 轮换/多 IdP/其他算法、Keycloak realm 生产 provisioning、back-channel logout、完整 RP-initiated 前端登出流程；统一 Revocation 日志/游标、`IdentitySnapshot.sessions` 签名投影、系统级 `identity_epoch` 联动、delegation（T10 `delegation:null`）、ContextEnvelope attenuate/多 hop/AsyncContextRecord、官方 HTTP/MCP/WS 传输适配器；真实 Foundation API bootstrap/refresh/readiness 与 `UnconfiguredBootstrapAuthority` 以外的 `BootstrapAuthority` 实现；`PgReplayStore` 高可用/备份/PITR/分区清理与登录事务/撤销记录过期清理策略；原始 FP-01 实施规划正文不可得。
