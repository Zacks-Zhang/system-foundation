# Foundation Portal BFF 与 Portal View API

`portal/bff` 是 T10/OP311 的 Portal 内部 Node 22.22.0 / TypeScript 包（`@foundation/portal-bff`，private）：提供同源浏览器会话 BFF（Authorization Code + PKCE S256、opaque 服务端 session、同步令牌 CSRF + Origin/Referer、logout 先撤销 Foundation session 再经 OIDC RFC 7009 撤销 Keycloak token、签名 Context API 调用、关闭白名单视图代理/聚合）以及同一包内第二入口 `portal-view-api`（真实窄上游接收端：Context Envelope 验签、RequestBinding 重建、持久跨实例 ReplayGuard 与 Foundation session/identity epoch 当前性检查）。它不是公开 Foundation API/OpenAPI/Wire 契约，也不实现 `/v1/foundation/**` 路由（由 T15 装配）；浏览器全程不持有任何 Keycloak token/bearer。

## 布局

- `package.json`、`package-lock.json`、`tsconfig.json`：锁定依赖 `@foundation/sdk-node`（`file:../../sdks/node`）、`@foundation/sdk-core`（`file:../../sdks/typescript`）与 `pg` 8.23.1（MIT；锁文件记录 integrity）；devDependencies 为 `typescript` 5.9.3、`@types/node` 22.20.5 与 `@types/pg` 8.23.1。不修改 `sdks/**`。
- `src/config.ts`：显式环境变量解析、`production|isolated-test` profile、OIDC 同源固定端点、HTTPS/loopback 边界与有界生命周期参数。
- `src/keys.ts`：0600 普通非 symlink 受保护文件加载（Ed25519 JWK、六字段 pin、client secret、Manifest 与 Portal view material）；闭合校验与启动失败即关闭。
- `src/oidc.ts`：PKCE S256、authorize URL、ID token RS256 校验（同源固定 JWKS、有界缓存/未知 kid 刷新/限额/拒绝重定向）、token/refresh 交换、RFC 7009 revocation，以及 SDK `OidcTrustConfig`/`IdentityVerifier` 复用的 `NodeJwksFetcher`。
- `src/security.ts`：`__Host-portal_session`/`__Host-portal_login` cookie、域分离摘要、常量时间 CSRF/摘要比较、Origin/Referer 策略、请求 ID/traceparent、响应/日志安全原语与请求体限额。
- `src/db.ts`：`foundation_core_app` PostgreSQL 连接池与 per-tenant `foundation.tenant_id` 事务（RLS）。
- `src/foundation.ts`：真实 `IdentityMappingSource` 与 session 当前性解析（external mapping → user → 单 membership → org units → caller → client mapping → identity_heads）；TrustBundle 从 `foundation_trust` GLOBAL head 读取并校验六字段 pin 与 `TrustBundleMaterial`。
- `src/store.ts`：`portal_login_transactions` 原子一次性消费、`sessions`/`portal_sessions` 创建与每请求校验、logout 事务与 `portal_session_revocations`、许可更新与 `PgReplayStore`（`portal_replay_records` 原子 UPSERT/过期替换/冲突判定）。
- `src/runtime-ports.ts`：真实 `PortalClock`（`AnchoredClock` + `SystemClock`）、`ProtectedFileKeyProvider`（仅签 `KeyPurpose.CONTEXT_ENVELOPE`）、`FileSnapshotStore`、`NodeHttpTransport`、fail-closed `UnconfiguredBootstrapAuthority` 与 `SdkConfig`/`SigningKeyBinding` 装配；不启动 Runtime bootstrap/refresh。
- `src/context-call.ts`：`BFF_SESSION` ActorAssertion（0600 actor key 经 sdk-core `signActorAssertion`）→ `IdentityVerifier` → `AuthorizationScope`/`RequestBinding` → `ContextFactory.create` → 关闭白名单上游 GET；投影只保留允许字段。
- `src/context-verify.ts`：View API 入站验证：唯一 `Omni-Foundation-Context`、可选 `Context-Id` 匹配 `jti`、`traceparent` 一致、实际请求重建绑定、`ContextFactory.verify`、`ReplayGuard.consume`（`PgReplayStore`，`LOCAL_READ` 必须消费）、session 与 `identity_epoch` 当前性检查。
- `src/bff-server.ts`、`src/view-api-server.ts`、`src/maintenance.ts`、`src/cli.ts`、`src/index.ts`：HTTP 服务、撤销重试维护、CLI（`portal-bff serve`、`portal-bff maintenance revoke-pending --once [--limit N]`、`portal-view-api serve`）与包导出。
- `test/`、`examples/portal-session-context.mjs`、`scripts/ci.sh`：真实 Keycloak/PostgreSQL/View API 正负测试、测试支撑（仅测试用）与可执行示例；缺组件失败不 skip。
- 同 PR 文档：[API 与数据模型](../../docs/api/portal-bff.md)、[运维与配置](../../docs/operations/portal-bff.md)、[Core 迁移](../../docs/migrations/foundation-core.md)。

## 本地验证

使用 Python 3.12.12、Node.js 22.22.0、uv 0.9.8 与可用的 Docker Compose v2。以下命令从仓库根目录执行；依赖必须使用锁文件：

```bash
uv sync --project core --frozen
npm ci --prefix sdks/typescript
npm run build --prefix sdks/typescript
npm ci --prefix sdks/node
npm run build --prefix sdks/node
npm ci --prefix portal/bff
npm run typecheck --prefix portal/bff
bash portal/bff/scripts/ci.sh --skip-sync
```

`portal/bff/scripts/ci.sh --skip-sync` 以唯一 Compose project 启动 `core/deploy/compose.yaml` 的固定 digest 真实 PostgreSQL 17.12 与 Keycloak 26.8.4（只使用 test profile）；校验镜像 digest/test profile/loopback/internal 网络/命名卷；执行 `0001→0005` migrate 两次与 `db health`；运行全部 `node --test portal/bff/test/unit/*.test.mjs portal/bff/test/integration/*.test.mjs` 与 `node portal/bff/examples/portal-session-context.mjs`；退出时精确 `down --volumes --remove-orphans`，探测容器/卷/网络零残留并删除临时目录。缺少真实 PostgreSQL/Keycloak/临时口令或任一断言失败时命令非零，不使用 SQLite、内存库、fake IdP 或宽容 fake API 代替。

独立示例：

```bash
node portal/bff/examples/portal-session-context.mjs
```

示例在真实栈内完成登录→会话→签名 Context 视图调用→logout，仅输出状态与 digest 摘要，不含 token、cookie、secret 或私钥，并列出本切片的 UNCOVERED。

## 关键边界

- **不修改公开契约/SDK**：`contract/**`、`conformance/**`、`sdks/**` 与 `docs/design/foundation/**` 均不变；BFF 仅只读消费 `@foundation/sdk-node`/`@foundation/sdk-core` 既有导出。
- **不修改 Core 身份/信任语义**：0005 迁移只新增 `sessions`/`portal_sessions`/`portal_login_transactions`/`portal_session_revocations`/`portal_replay_records` 五表与索引/触发器/RLS/最小 ACL；BFF/View API 复用 `foundation_core_app`（不新增角色/数据库/Compose 拓扑），只读 `foundation_core_app` 的 identity/trust 表。
- **Keycloak 真实组件边界**：测试 fixture 经真实 Keycloak Admin REST 创建隔离 realm/confidential client（`pkce.code.challenge.method=S256`、精确 redirect URI、custom audience mapper 与 group/role/resource claim mapper）、user 与公开 direct-grant 负控 client；注册数字 `nbf` hardcoded-claim mapper（冻结 Node SDK `OidcTokenVerifier` 要求 access token 含数字 `nbf`，真实 Keycloak 默认不含），并删除该 realm 的 `rsa-enc-generated` KeyProvider 使真实 JWKS 仅含 RS256 `sig` key（冻结 SDK/Wire JWKS 严格解析拒绝含非 `sig` entries 的文档）；BFF 本身不调用 Keycloak Admin REST，logout 仅使用 RFC 7009 token revocation。
- **运行时不变量**：`BFF_SESSION` ActorAssertion 由 0600 Ed25519 actor key 签名，每次出站生成独立 `traceparent`/`jti`/`ActorAssertion`；`overview` 对 identity/organization 各执行一次完整签名调用；浏览器响应/Location/JSON/日志与出站上游请求均无 token/bearer/cookie/secret；`SdkConfig` 中 `UnconfiguredBootstrapAuthority` 无成功路径且不调用 Runtime。
- **UNCOVERED**：Policy/PEP/DataScope/Decision、PolicyBundle/`EffectiveActionDescriptor` 策略编译与签名、IdentitySnapshot/RegistrationSnapshot/PolicyAttestation/FenceAttestation、Grant/ExecutionPermit/Approval/OA、Async worker（FP-02/FP-03/FS-03/FS-04/FS-06/T15）；Foundation API 装配（含 `POST /v1/foundation/sessions/{session_id}:revoke`）；生产 KMS/HSM、密钥托管/零化、token 静态加密、生产 secret manager、TLS/反向代理/多实例负载均衡/HA/备份/PITR/生产部署/完整 bootstrap/Collector/OTel/GA；Portal Web/`@foundation/sdk-web`（FS-09）、微前端/CSP/iframe/postMessage/permission hints；多 tenant/多 issuer 路由、登录前 tenant 路由、多有效 membership 受信选择、tenant/caller 切换命令；完整 OIDC discovery/动态 JWKS 轮换/多 IdP/其他算法、Keycloak realm 生产 provisioning、back-channel logout、完整 RP-initiated 前端登出流程；统一 Revocation 日志/游标、`IdentitySnapshot.sessions` 签名投影、系统级 `identity_epoch` 联动、delegation（T10 `delegation:null`）、ContextEnvelope attenuate/多 hop/AsyncContextRecord、官方 HTTP/MCP/WS 传输适配器；真实 Foundation API bootstrap/refresh/readiness；`PgReplayStore` 高可用/备份/PITR/清理策略与登录事务/撤销记录过期清理；原始 FP-01 实施规划正文缺失。
