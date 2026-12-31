# 联合集成包（T15 真实身份联合验收）

`integration/` 是 T15/OP316 新增的测试/证据包（`foundation-integration`，`[tool.uv] package = false`），在唯一的任务隔离 Compose 栈（`core/deploy/compose.yaml` `test` profile，固定 digest PostgreSQL 17.12 与 Keycloak 26.8.4）上启动两个 Foundation API、两个 Foundation worker、两个 Portal BFF、一个真实 Portal View API 与双 SDK 消费者，执行真实身份子集、跨语言/跨实例 replay、故障注入与零残留清理。

组件、镜像、数据库、配置、commit 记录与最终验收边界见 [最终集成文档](../docs/integration/foundation-identity-slice.md)；运行手册见 [Foundation 集成运维](../docs/operations/foundation-integration.md)；API 接口见 [Foundation API 身份切片接口](../docs/api/foundation-api-identity-slice.md)。

## 布局

- `support/foundation_fixture.py`：test-only 真实 fixture——经真实 Keycloak Admin REST 建隔离 realm/客户端（BFF 登录 client PKCE S256、consumer client password grant + 可选 claims scope、admin workload service-account client 含 `realm-management` 最小角色与 `kc-admin-api` scope、非 allowlist/未映射/无 audience/secondary/short-lifespan 客户端）并删除 `rsa-enc-generated` KeyProvider；经真实 T07 `IdentityService` 写身份事实并 prepare/真实回读 evidence/activate client mapping；经真实 T08 `ClientMappingSagaService.submit/run_once` 完成 CREATE saga；经真实 `foundation-trust publish` 发布包含 BFF workload、BFF actor、View API workload 与 admin workload 密钥的 GLOBAL TrustBundle；写出 0600 pin、密钥、Manifest 与 Portal material。
- `support/portal_flow.py`：真实进程与 HTTP 驱动——PKCE 登录表单流、两个 API/worker/BFF/View API 子进程监管与安全日志、T10 `portal-bff maintenance revoke-pending`、录制型 View API 代理与 Compose 服务停止/恢复（故障注入）。
- `support/python_ports.py`：Python SDK 消费者的真实本地端口实现——`ProtectedFileKeyProvider`（0600 Ed25519 JWK，仅 `CONTEXT_ENVELOPE`）、`FileSnapshotStore`（0700 原子文件）、`PgReplayStore`（真实 PostgreSQL `portal_replay_records`，与 T10 `PgReplayStore` 同 namespace/owner key 编码）、`UrllibHttpTransport`、`UrllibJwksFetcher`（真实 loopback HTTP JWKS）、`FailClosedBootstrapAuthority`（无成功路径，D8）、`CoreMappingSource`（真实 T07 `OidcTokenVerifier` + `IdentityService.resolve_principal`）、`AnchoredSystemClock`（`AnchoredClock`/`SystemClock`）。
- `support/component_record.py`：`foundation-integration.components.v1` 闭合脱敏记录（commit/tree、工具链、镜像 digest、数据库 head/roles/trust、配置键与脱敏值、fixtures、结果与清理探针）。
- `consumers/python_consumer.py`、`consumers/node_consumer.mjs`：双 SDK 消费者（Python `foundation_sdk` 与经相对导入消费已构建 `@foundation/sdk-node`/`@foundation/sdk-core`/`portal/bff/dist` 的 Node 消费者）；输出闭合安全 JSON 报告（`foundation-integration.sdk-report.v1`）与 0600 envelope 工件，支持 `--skip-http` 与 `--trust-only`。
- `tests/`：8 个真实组件测试模块（组件/信任、双 API session revoke、BFF session 与 O-01/M-02、双 SDK parity、HTTP Envelope/RequestBinding/replay、worker saga、故障注入）。
- `examples/joint-identity-slice.py`：可执行真实栈示例（登录→会话→双 SDK Context 校验→API revoke→BFF 401→maintenance→cleanup）。
- `scripts/ci.sh`：唯一 Compose project、固定 digest 校验、迁移/健康、测试/示例、组件记录与精确零残留清理。

## 依赖与锁

`integration/pyproject.toml` 只依赖 `foundation-sdk`（`../sdks/python`）、`foundation-core`（`../core`）、`cryptography==46.0.3` 与 dev `pytest==8.4.2`；`integration/uv.lock` 未引入新的第三方包。Node 消费者只相对导入已构建目录与 `node:*` 内置模块，不新增 npm 依赖或锁文件。

## 本地运行

```bash
uv sync --project core --frozen
uv sync --project api --frozen
uv sync --project integration --frozen
npm ci --prefix sdks/typescript && npm run build --prefix sdks/typescript
npm ci --prefix sdks/node && npm run build --prefix sdks/node
npm ci --prefix portal/bff && npm run typecheck --prefix portal/bff
bash integration/scripts/ci.sh --skip-sync
```

`ci.sh --skip-sync` 在 0700 临时目录内生成随机凭据并设置隔离 `TMPDIR`/uv/npm 缓存，启动唯一 `foundation-t15-integration-ci-<hex>` Compose project，执行 `0001→0005` migrate 两次与 `db health`、`pytest integration/tests -p no:cacheprovider` 与示例，写出脱敏 `components.json` 并精确 `down --volumes --remove-orphans` 及容器/卷/网络零残留探针；缺真实组件、测试失败或清理残留均使命令非零且不 skip。

## 报告字段（双 SDK）

两消费者报告 schema 为 `foundation-integration.sdk-report.v1`，`cases` 闭合包含：`oidc_claims`/`oidc_no_claims`（真实 Keycloak user token，带/不带 `groups`/`realm_access` claims；`principal_digest`/`external_subject_digest`/`identity_revision`/`identity_epoch`）、`oidc_tampered`、`oidc_wrong_audience`、`oidc_unmapped_user`、`actor_assertion`（`BFF_SESSION`，`principal_digest`/`execution_context_digest`/`assertion_digest`）、`actor_assertion_tampered`、`actor_assertion_wrong_issuer`、`actor_assertion_unknown_kid`、`envelope`（`scope_digest`/`request_binding_digest`/`not_after`/`jti`）、`http_view`（真实 View API 200 视图）、`http_replay`（同一 envelope 409 `replay_detected`）、`view_api_replay_shared`（T10 `PgReplayStore` 已消费 jti 后本地 ReplayGuard 拒绝）、`replay_guard`（`LOCAL_READ` 消费、receipt、重放拒绝、`owner_key`/namespace）、`trust`（pin/bundle 校验）、`sdk_config`（生产 `SdkConfig` 构造、`production_ports=true`、bootstrap fail-closed `unavailable`）与 `uncovered`。报告与日志不含 token、cookie、secret、私钥与原始 subject。

## UNCOVERED

授权/PEP/Policy/DataScope/Decision、PolicyBundle/`EffectiveActionDescriptor` 编译签名、PolicyAttestation/FenceAttestation、真实 IdentitySnapshot/RegistrationSnapshot、Grant/ExecutionPermit/Approval/OA、其余冻结 `/v1/foundation/**` 端点（含 `/capabilities`）、session revoke fence 与签名 Revocation 日志、生产 KMS/HSM/TLS/HA/PITR/secret manager/部署、Portal Web/`@foundation/sdk-web`、多 tenant/issuer 路由、完整 OIDC discovery/动态 JWKS/前端登出、delegation/多 hop、真实 SDK Runtime bootstrap/readiness 与 GA。
