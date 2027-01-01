# FP-01 真实身份纵切最终集成文档（T15/OP316）

本文是 T15/OP316 的最终集成文档：记录 `FP-01`（需求 OP299，第一真实身份纵切）在 T06–T14 已合并组件之上的真实身份联合验收范围、组件/镜像/数据库/配置/commit 记录格式、测试矩阵与证据摘要、携带的前序边界以及 UNCOVERED。它**不声明** T15、FS-01、FS-02、`FP-01`、L2/L3、生产部署或 GA 完成，也不关闭总目标 `FOUNDATION-PROD`（OP261）；授权/PEP/Policy、生产部署与 GA 保持 UNCOVERED。

## 1. 结论与边界

- 联合验收在固定基线 main `b9fc065d916d1e98bd944b3990041029c71e8687`（tree `1b4a7b4d57d4d93e9ac1be3c373e7e56eaef0f5e`）之上以单一 PR 交付：新增 `api/`（Foundation API/worker 装配）、`integration/`（真实组件联合测试、双 SDK 消费者、示例与证据记录）、`.github/workflows/integration.yml`（非 required check，45 分钟初始上限）与 T15 文档，并在同一 PR 同步根文档、`scripts/check_workflow.py` 与回归测试。
- 真实身份子集范围：真实 Keycloak 26.8.4（OIDC/JWKS、Authorization Code + PKCE S256、client_credentials）与真实 PostgreSQL 17.12（T06–T10 全部 0001–0005 migration 及 FP-02 S1 additive 0006、RLS、ACL、触发器）、真实 T07/T08/T09 内部服务、真实 T10 Portal BFF/View API、完整六字段 `BootstrapTrustPin` 与 TrustBundle、`principal`/`execution` 摘要与跨实现一致、`Envelope`/`RequestBinding` 生成验签与 HTTP 绑定、mapping/session/session epoch、跨语言/跨实例持久 ReplayGuard、`POST /v1/foundation/sessions/{session_id}:revoke` 的 API 装配与幂等、两个 API + 两个 worker + 两个 BFF + 真实 View API 实例的并发与故障注入，以及清理零残留。
- 明确不在本切片：授权/PEP/Policy/DataScope/Decision、PolicyBundle/`EffectiveActionDescriptor` 编译签名、PolicyAttestation/FenceAttestation、真实 IdentitySnapshot/RegistrationSnapshot、Grant/ExecutionPermit/Approval/OA、其余冻结 `/v1/foundation/**` 端点（含 `/capabilities`，D1）、完整 L2/L3、生产 KMS/HSM/TLS/HA/PITR/secret manager/部署、Portal Web/`@foundation/sdk-web`、多 tenant/issuer 路由、完整 OIDC discovery/动态 JWKS/前端登出、delegation/多 hop、真实 SDK Runtime bootstrap/readiness 与 GA（见第 8 节）。

## 2. 组件矩阵与复用关系

| 组件 | 来源 | T15 使用方式 | T15 改动 |
| --- | --- | --- | --- |
| Foundation Core 基座（`foundation-core`、0001–0006、`core/deploy/compose.yaml`） | T06/T07/T08/T09/T10/FP-02 S1 | 真实固定 digest Compose `test` profile；`foundation-core migrate`/`db health`；复用 `foundation_identity`/`foundation_trust`/`foundation_meta`/`foundation_policy` 表与最小角色 | 无（`core/**` 零修改，除 FP-02 S1 切片外） |
| T07 身份（`foundation_core.identity`） | T07/OP308 | `OidcTokenVerifier` 验证真实 Keycloak access token；`IdentityService.resolve_principal(CALLER_ONLY)`（API）与 `resolve_principal(END_USER)`（Python SDK mapping source / 三方 parity）；`prepare_client_mapping`/`activate_client_mapping`/`disable_client_mapping` 建 mapping 事实 | 无 |
| T08 Saga（`foundation_core.identity_saga`） | T08/OP309 | `foundation-worker` 包装 `load_saga_config`/`ClientMappingSagaService.run_once`/`reconcile_once`；fixture 与测试以真实 Admin REST 走 CREATE/ROTATE/DISABLE、双 worker lease/fencing、接管与 drift 对账 | 无 |
| T09 Trust（`foundation_core.trust*`、`foundation-trust`） | T09/OP310 | 真实 `foundation-trust publish` 发布 GLOBAL TrustBundle；API `/readyz` 与双 SDK 使用 `validate_trust_bundle_value`/`validate_pin_value`/`BootstrapTrustPin`/`verifyBootstrapPin`/`TrustBundleMaterial` 做正负校验 | 无 |
| T10 Portal BFF 与 Portal View API（`portal/bff`） | T10/OP311 | 两个真实 BFF 实例（PKCE 登录、session、CSRF/Origin、logout）与真实 View API（`ContextFactory.verify`、请求绑定重建、`PgReplayStore`）；`portal-bff maintenance revoke-pending --once` 完成 API 撤销记录的 RFC 7009 | 无（`portal/**` 零修改） |
| T13/T14 双 SDK（`foundation_sdk`、`@foundation/sdk-node`、`@foundation/sdk-core`） | T13/T14 | 双消费者只读消费既有公共 API（`IdentityVerifier`、`TrustBundleMaterial`、`ContextFactory`、`ReplayGuard`、`SdkConfig` 生产构造、`sign_actor_assertion` 等）；Node 消费者相对导入已构建 `portal/bff/dist` | 无（`sdks/**` 零修改） |
| T15 Foundation API/worker 装配（`api/`） | T15 | 单一冻结 `POST /v1/foundation/sessions/{session_id}:revoke` + `/healthz`/`/readyz`；`foundation-worker run/reconcile`；复用 `foundation_core_app`、`command_receipts` 与 0005 表 | 新增 19 个路径 |
| T15 联合集成包（`integration/`） | T15 | 真实 fixture、进程驱动、双 SDK 消费者、8 个测试模块、示例、`ci.sh`、组件记录 | 新增 21 个路径 |
| T15 CI 与文档 | T15 | `.github/workflows/integration.yml`、`scripts/check_workflow.py`/`tests/scripts/test_check_workflow.py`、README/CONTRIBUTING/CHANGELOG/docs/governance 与 5 份 T15 文档 | 1 add + 6 modify |

T15 不修改前序组件（T06–T10/T13/T14）代码、测试与组件文档；T15 接口、运行手册与最终集成文档全部写入新增 T15 文档，不补写/不改写既有 `core/README.md`、`docs/api/foundation-*-internal-api.md`、`docs/api/portal-bff.md`、`docs/operations/{portal-bff,foundation-core,foundation-identity,foundation-identity-saga,trust-bundles}.md`、`docs/migrations/**` 或 `sdks/*/README.md`。

## 3. 组件、镜像、数据库、配置与 commit 记录

`integration/scripts/ci.sh` 在真实栈运行后写出 `$RUN_TMP/evidence/components.json`（schema `foundation-integration.components.v1`，封闭、无 secret；可由 `FOUNDATION_INTEGRATION_EVIDENCE_DIR` 复制到本地证据目录）并打印摘要。字段：

- `commit` / `tree`：`git rev-parse HEAD` / `HEAD^{tree}`；`workflow_run`：CI 的 `GITHUB_RUN_ID`/`GITHUB_SHA`/`GITHUB_REF`（本地为 `null`）。
- `toolchain`：Python `3.12.12`、Node `22.22.0`、uv `0.9.8`。
- `images`：PostgreSQL `docker.io/library/postgres:17.12@sha256:00bac32e99d4924150fa2a55aa5ae7ef0cea493b04f9484af55219ca20152a57`；Keycloak `quay.io/keycloak/keycloak:26.8.4@sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165`（从 `docker compose config --format json` 读取并断言）。
- `database`：`applied_versions_first=[1,2,3,4,5,6]`、`applied_versions_second=[]`、`head=0006_policy_compiler.sql`、`schema_fingerprint`、`health`（`status=ok`、`user=foundation_core_app`、`applied_count=6`、`server_version` 17.12）、`provisioned_roles`（`foundation_core_app`/`foundation_keycloak`/`foundation_migrator`/`foundation_trust_publisher`；数据库另有 bootstrap 角色）、`trust_revision`、`trust_bundle_content_digest`、`trust_root_digest`。
- `config`：API/worker/BFF/View API 的配置键与安全值（profile、tenant、audience、allowlist、trust domain、min trust revision、issuer、DB 角色、文件路径、pin 字段名集合）；口令/secret/私钥一律 `[REDACTED]`。
- `fixtures`：隔离 realm 名、客户端 id（bff/consumer/admin/other/unmapped/no_audience/saga）、client mapping id、trust domain/revision/root id、saga id、`session_id_digest`（sha256 摘要，不写原始 session id）与 `raw_subject_digest`。
- `results`：双 SDK 报告摘要（SDK 名称/版本、parity 比较计数与 0 mismatch、三方 T07 parity、claims 切换、错误码 parity、跨语言验证/replay/owner-key parity、报告文件摘要）、故障注入用例列表、组件/信任负例记录。
- `cleanup`：`containers=0`、`volumes=0`、`networks=0`（精确 Compose project 探针）。
- `uncovered`：封闭未覆盖清单。

测试断言记录不含真实口令、客户端 secret、私钥 `d`、PEM 私钥标记、token/cookie 字段、原始 subject 或 session id 原文。

## 4. 身份子集测试矩阵摘要

| 层 | 测试文件 | 关键正例 | 关键负例/边界 |
| --- | --- | --- | --- |
| 组件/健康/信任 | `integration/tests/test_components_trust.py` | migrate×2 + `db health` + 4 provisioned 角色；API-A/B `/healthz` 200 与 `/readyz` 200；真实 `foundation-trust publish`；Python/Node SDK pin+TrustBundle 正例一致；组件记录字段与无 secret 扫描 | digest-only/缺 JWK/错 thumbprint/自签外部根/REVOKED anchor（真实内容密钥重签）/pin 失配/过期 trust 全部拒绝（Python + Node SDK）；pin 失配实例 `/readyz` 503（`/healthz` 200）；缺 allowlist/0644 pin/production HTTP 启动退出 2；DB 不可达 readyz 503；缺真实环境 fail-closed 不 skip |
| API session revoke（双 API 实例） | `integration/tests/test_api_session_revoke.py` | 真实 admin client_credentials token → 200 `{"status":"ok"}`、`X-Revision` 推进、`Cache-Control: no-store`、`X-Contract-Version: 1.0`；API-A 撤销后 API-B 同键重放 `Idempotency-Replayed: true` 与原 revision；新键不二次推进；DISABLED→REVOKED 与无 portal 行会话；`command_receipts` 的 `IdempotencyRecord` | 缺/多/畸形 Authorization、篡改签名、错 aud、错 iss（secondary realm）、过期（short realm）、ID token 冒用、未映射 client、allowlisted-unmapped client → 401；已认证但不在 allowlist → 403；401/403 不写 receipt；缺/非法 `Idempotency-Key`、非法/重复 `X-Request-Id`（生成新 32hex）、错误 Content-Type、空/额外/重复键/BOM/非法 UTF-8/非 JSON/超 16384 字节/非空 request/非法 session_id/query → 400（同键重放 400，异摘要 409）；缺会话与跨 tenant 会话统一 404；同键异 path/body 409 且回滚零副作用；双实例并发同键仅推进一次；未知路径/方法、`/capabilities`/`/bootstrap`/`/sync/head` → 404；日志无 token/secret |
| BFF session 与 O-01 闭环 | `integration/tests/test_bff_session_revoke.py` | 真实 PKCE 登录建 `sessions`/`portal_sessions`；BFF-A View API identity 调用 200；API revoke 后 BFF-A/B 下一请求 401 且零新增上游调用；撤销记录 `PENDING/SESSION_LOGOUT`；T10 maintenance 后 `DONE`、token 列清空、Keycloak refresh token `invalid_grant`；重复 maintenance 0 处理；重复 revoke 不推进 | 跨会话 CSRF 403 `csrf_failed`、缺/错 Origin 403 `origin_rejected` 且 DB 零变化；O-01 残余：直接 SQL 撤销 `sessions` → BFF 401、logout 204 但不写撤销记录且 refresh token 仍有效；M-02：state 正确但缺/错 login cookie → 401、不建 session、登录事务被消费；日志/响应无 token/cookie/secret |
| 双 SDK 身份与 parity | `integration/tests/test_dual_sdk_parity.py`、`consumers/{python_consumer.py,node_consumer.mjs}` | 真实 Keycloak user token：Python SDK（T07 mapping source）与 Node SDK（T10 `FoundationMappingSource`）验签成功；与 T07 直接解析三方相等（`principal_digest`/`external_subject_digest`/`identity_revision`/`identity_epoch`）；带 claims（`groups`/`realm_access`）与无 claims token 主体相同；同一 ActorAssertion 的 `assertion_digest`/`execution_context_digest` 一致；`scope_digest`/`request_binding_digest`/`not_after` 一致；双 SDK 各自真实 View API 200 + replay 409；`LOCAL_READ` 消费与 ReplayReceipt；跨语言互验（Node 验 Python envelope、Python 验 Node envelope）、跨语言 replay 拒绝、重启后仍拒绝、owner key 编码一致；trust 校验一致；`SdkConfig` 生产构造 + fail-closed bootstrap `unavailable` | 篡改签名/错 audience/未映射用户 → `unauthenticated`（双端一致）；ActorAssertion 篡改/错 issuer → `integrity_error`、未知 kid → `unauthenticated`（双端一致）；报告与工件无 secret/token/原始 subject/私钥 |
| Envelope/RequestBinding 真实 HTTP 与 replay | `integration/tests/test_sdk_http_envelope_replay.py` | 真实 View API 200 闭合视图；fresh envelope 首次 200 并持久化 `portal_replay_records`（namespace `context_envelope_jti`），重放 409 `replay_detected`；真实 `PgReplayStore` NEW/REPLAY/CONFLICT 与过期替换跨实例一致 | 缺 context 401 `context_missing`；重复 context、错 `Context-Id`、缺/错 traceparent、携带 Authorization/Cookie、篡改签名/载荷 401 `context_invalid`；query/body/路径（identity→organization）篡改 401 `context_mismatch`；POST 405；未知视图 404；会话撤销或 OrgUnit 禁用推进 `identity_epoch` 后 401 `revocation` |
| Worker 双实例与 saga/对账 | `integration/tests/test_worker_saga.py` | fixture 真实 T08 CREATE COMPLETED 且 reconcile 零 finding；真实 ROTATE（新 secret 0600、Keycloak secret 一致、mapping ACTIVE）与 DISABLE（client disabled、mapping DISABLED）；双 worker 并发竞争 4 个 CREATE，每个 saga 仅一个 owner outcome 且 fencing 单调；lease 过期接管（owner worker-b，fencing 2） | 旧 owner `renew_lease` false 且 `transition_saga` 抛 `lease_lost`，saga 终态保持 COMPLETED、mapping 保持 ACTIVE；删除受管 Keycloak client 触发 drift finding 与幂等 DISABLE remediation（不自动启用），第二次 reconcile 零新 finding，执行 remediation 后 mapping DISABLED；worker 日志无 secret |
| 故障注入 | `integration/tests/test_fault_injection.py` | PostgreSQL 停止→API 503 `unavailable`、`PgReplayStore` fail-closed `unavailable`；重启后状态完整、同 key 重试成功并幂等重放。Keycloak 停止→新 API 实例 `/readyz` 200 但 revoke 503、未知 kid 刷新 401/503 fail-closed、worker 记 `keycloak_unavailable` 重试且不激活、reconcile `FAILED` 零 finding；重启恢复后 saga 完成、API 正常。API-A 被杀→API-B 重放一致且继续服务，重启实例仍幂等 | 任一故障不被解释为成功/跳过/降级放行（断言 503/401/retried/FAILED 与零部分状态）；trust pin 失配实例 `/readyz` 503 见组件/信任层 |
| 示例与清理 | `integration/examples/joint-identity-slice.py`、`integration/scripts/ci.sh` | 登录→会话→双 SDK Context 校验→API revoke→BFF 401→maintenance RFC 7009→cleanup；输出仅安全摘要；`down --volumes --remove-orphans` + 零容器/卷/网络探针 + 临时目录删除 | 缺真实组件、测试失败或清理残留使命令非零且不 skip；示例/日志/报告无 token/cookie/secret/私钥/原始 subject |

## 5. 双 SDK 报告与 parity 摘要

两消费者报告 schema 为 `foundation-integration.sdk-report.v1`，`sdk` 为 `foundation-sdk`（Python）与 `@foundation/sdk-node`（Node，version `0.1.0`）；`cases` 闭合列出 OIDC（claims/no-claims/篡改/错 audience/未映射）、ActorAssertion（正例/篡改/错 issuer/未知 kid）、Envelope（create/verify 与 scope/binding 摘要）、真实 HTTP View API 200 与重放 409、共享 `portal_replay_records` 的 `view_api_replay_shared` replay 拒绝、`ReplayGuard`（NEW、重复拒绝、`owner_key`、namespace）、trust 与 `SdkConfig` 生产构造。parity 测试逐项比较（93 项检查，0 mismatch）：`principal_digest`、`external_subject_digest`、`identity_revision`、`identity_epoch`、`method`、`actor_kind`、`verified_kid`、`key_thumbprint`、claims 存在性切换、稳定错误码、ActorAssertion 三摘要、Envelope `scope_digest`/`request_binding_digest`/`not_after`、View API 视图字段、ReplayReceipt 绑定/有效期关系（`retain_until - expires_at = 120s`）与 trust/bundle 摘要；跨语言验证与重放拒绝覆盖两个方向与重启后拒绝，`owner_key` 跨语言相等。Android/浏览器、其它语言、生产 Runtime bootstrap 不在本报告内。

## 6. 携带的前序验收边界（D12 口径）

- **T10 M-01**（`view-aggregation-no-bearer.test.mjs` node:test TAP 报告 54 vs 55 声明）：T15 **不改** T10 测试/组件；联合 CI 之外仍要求固定 head 上 `portal` 工作流成功；登记为非阻断报告计数边界，本切片不声称该 TAP 计数精确。
- **T10 M-02**（登录事务原子消费谓词仅 `state_digest`）：T15 **不改** T10 `store.ts`；`test_bff_session_revoke.py` 以“state 正确但 login cookie 缺失/不匹配 → 401、不建 session、登录事务被消费”的负例记录为已接受边界（安全失败方向正确，DoS-only）。
- **T10 O-01**（直接 out-of-band SQL 撤销 `sessions` 时 logout 不触发 RFC 7009）：T15 通过 API revoke 在同一事务撤销 `sessions`/`portal_sessions` 并写 `portal_session_revocations(PENDING, 'SESSION_LOGOUT')`，由 T10 `portal-bff maintenance revoke-pending --once` 完成 RFC 7009 并清空 token（断言 Keycloak refresh token `invalid_grant`），覆盖 API 发起路径；直接 SQL 撤销仍保留为残余边界并由测试显式断言与文档化。
- **T10 D8**（`UnconfiguredBootstrapAuthority`）：两消费者沿用 fail-closed 无成功路径端口构造生产 `SdkConfig`，不启动 Runtime、不伪造 bootstrap；真实 bootstrap/attestation/snapshot 仍 UNCOVERED。
- **FS-01/FS-02 联合边界**：联合证据覆盖六字段 pin、TrustBundle、`AnchoredClock`/`SystemClock`、真实密钥签名、真实 PG ReplayStore、`HttpTransport`/`SnapshotStore` 语义与 `SdkConfig` 生产构造；FS-02 覆盖真实 Keycloak token OIDC+mapping、ActorAssertion、`ContextFactory` create/verify、跨语言 verify 与跨实例 `ReplayGuard`；真实 `IdentitySnapshot`/生产 mapping 快照源与 Runtime bootstrap 仍 UNCOVERED。

## 7. 决策记录要点（D1–D13）

- D1：API 只提供冻结 `POST /v1/foundation/sessions/{session_id}:revoke` 与运维 `/healthz`/`/readyz`；`/capabilities` 因冻结 OpenAPI 闭合占位与 Wire §10.1 字段语义存在未决张力而不实现，记录 UNCOVERED。
- D2：单一 `Authorization: Bearer` OIDC access token（真实 Keycloak client_credentials）经 T07 `OidcTokenVerifier` + 部署 allowlist（401 先于 403）+ T07 `resolve_principal(CALLER_ONLY)`；部署 allowlist 不冒充 Policy/RBAC。
- D3：单租户事务 `SELECT ... FOR UPDATE`，ACTIVE/DISABLED→REVOKED 且 `session_epoch+1`/`revision+1`；`portal_sessions` REVOKED（`revocation_reason='SESSION_REVOKE'`，保留 token）；已 REVOKED 返回 200 不二次推进；缺失/跨 tenant 统一 404；fence 与签名 Revocation 日志 UNCOVERED。
- D4：幂等复用 `foundation_identity.command_receipts` 存冻结 `IdempotencyRecord`（`operation_id='session_revoke'`，见第 9 节实现偏差说明；`request_digest` 用冻结 `http_request_digest`，`expires_at=+72h`）；确定性 200/400/404 记录并重放（保留原 `request_id`）；401/403/503 不记录；并发同键 `ON CONFLICT DO NOTHING` + 回滚重读串行。
- D5：API 写入 `portal_session_revocations(PENDING, 'SESSION_LOGOUT')`（0005 冻结 CHECK 兼容值），由既有 T10 maintenance 完成 RFC 7009；不改 T10/0005。
- D6：`foundation-worker` 仅包装 T08 run/reconcile，无 HTTP、无新状态机/lease/对账语义。
- D7：双 SDK 消费者复用真实组件与本地真实端口，Node 仅相对导入已构建模块；无新增 npm 依赖。
- D8：fail-closed `BootstrapAuthority`（无成功路径），不启动 Runtime。
- D9：API `/readyz` 校验 0600 六字段 pin + GLOBAL TrustBundle（T09 闭包）+ 最小 revision，失败 503；请求路径身份校验不因 trust 失效跳过。
- D10：`VerifiedContextMaterial`/Manifest 为部署显式供给的 identity-slice 材料（`LOCAL_READ`），不是 PolicyBundle/策略编译器输出。
- D11：新增非 required `integration` 工作流（45 分钟初始上限）与 `ci.sh`；`check_workflow.py` 注册与 `MAX_TIMEOUT_MINUTES` 35→45；五项 required checks 不变。
- D12：携带 T10 M-01/M-02/O-01（第 6 节）。
- D13：零 Core/SDK/Contract/Portal/Conformance 改动。

## 8. UNCOVERED（不声明完成）

1. 授权/PEP/Policy/DataScope/Decision、PolicyBundle/`EffectiveActionDescriptor` 编译与签名、`PolicyAttestation`/`FenceAttestation`、`IdentitySnapshot`/`RegistrationSnapshot`/`RegistrationFacts` 真实服务、Grant/ExecutionPermit/Approval/OA、Async worker（FP-02/FP-03/FS-03/FS-04/FS-06）；`VerifiedContextMaterial`/Manifest 为部署供给材料，不提供 allow/deny。
2. 冻结 `/v1/foundation/**` 其余端点：`/capabilities`（D1）、`/bootstrap`、`/sync/head`、`/sync/snapshots/{snapshot_id}`、`/sync/attestations`、`/sync/revocations`、`/fence:get-current`、`/manifests/**`、`/workload-registrations/**`、审批/回调/Grant/Permit、审计/Usage、delegation；真实 SDK Runtime bootstrap/attestation/snapshot/readiness 与真实 `BootstrapAuthority`。
3. session revoke 的 fence 推进与签名 `Revocation` 日志（`subject_type=SESSION`）；直接 out-of-band SQL 撤销不触发 Keycloak RFC 7009 的 O-01 残余边界。
4. 生产 KMS/HSM、远程签名/密钥托管/零化、token 静态加密、生产 secret manager、Keycloak realm 生产 provisioning、TLS 终止/证书、反向代理/负载均衡、多实例编排、HA、备份/PITR/恢复演练、生产部署、完整 bootstrap/readiness、Collector/OTel/指标告警后端与 GA。
5. Portal Web/`@foundation/sdk-web`（FS-09）、微前端/视图签名/版本门禁/CSP/iframe/postMessage、permission hints、管理 UI；多 tenant/多 issuer 路由、登录前 tenant 路由、同 issuer 多 tenant、多有效 membership 受信选择、tenant/caller 切换命令。
6. 完整 OIDC discovery/动态 JWKS 轮换/多 IdP/其他算法（固定 RS256）、Keycloak back-channel logout、完整 RP-initiated 前端登出流程；delegation、ContextEnvelope attenuate/多 hop/AsyncContextRecord、官方 HTTP/MCP/WS 传输适配器（FS-06）。
7. 生产 `IdentityMappingSource`/签名 `IdentitySnapshot` 读取、统一 Revocation 日志、系统级 `identity_epoch` 联动、worker 通用 outbox/审计/Usage/审批投影；`command_receipts` 与撤销记录过期清理/审计留存策略。
8. 原始 FP-01 实施规划正文不可得（仅 SHA-256 `f81ea6e5…f568f`）；T15 不关闭 FP-01、FS-01、FS-02 或总目标 `FOUNDATION-PROD`（OP261）。

## 9. 实现偏差与解释说明

- **幂等 `operation_id`**：恢复规划 D4 文本将 `operation_id` 写为 `SESSION_REVOKE`，但冻结 `IdempotencyRecord` schema 要求 `operation_id` 匹配 `^[a-z][a-z0-9_-]{0,127}$`，大写值无法通过冻结校验。T15 不修改冻结 schema，采用冻结 schema 允许的 canonical id `operation_id='session_revoke'`，并保持 `action='urn:omni:action:foundation.session:revoke'`、幂等作用域 `(tenant_id, caller_id, operation_id, Idempotency-Key)`、`request_digest` 与重放语义不变；在 `docs/api/foundation-api-identity-slice.md` 与本文件留痕。
- **认证顺序**：按 D2 先完成 OIDC 验证（401）再判部署 allowlist（403），最后解析 Foundation mapping（解析失败 401）；因此“未在 allowlist 且未映射”的 Keycloak client 返回 403；为验证“已认证但 mapping 缺失 → 401”，fixture 提供一个加入 allowlist 但无 Foundation mapping 的客户端。
- **T10 M-01**：TAP 计数边界保持不改 T10 测试的处置。
