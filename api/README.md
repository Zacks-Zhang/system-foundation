# Foundation API 与 Foundation worker（T15 身份切片装配）

`api/` 是 T15/OP316 新增的私有 Python 3.12.12 包（`foundation-api`，模块 `foundation_api`），只做最小真实进程装配：`foundation-api` 提供冻结 Wire 路径 `POST /v1/foundation/sessions/{session_id}:revoke`（严格采用 OpenAPI 闭合形状 `{"request":{}}` / `{"status":"ok"}`）与非 Wire 运维端点 `GET /healthz`、`GET /readyz`；`foundation-worker` 包装 T08 `foundation_core.identity_saga` 的 `run` / `reconcile --once`。它复用冻结 Contract helper、T07 身份验证/解析服务、T08 saga 服务与 T09 Trust 校验，不新增 migration、角色、数据库、Compose 服务、Policy 引擎或公开 `/v1/foundation/**` 端点。

接口与数据模型见 [Foundation API 身份切片接口](../docs/api/foundation-api-identity-slice.md)，环境变量、运行顺序、故障处置与清理见 [Foundation 集成运维](../docs/operations/foundation-integration.md)，真实组件联合验收范围见 [最终集成文档](../docs/integration/foundation-identity-slice.md)。

## 布局

- `src/foundation_api/config.py`：严格环境配置（profile、tenant、audience、部署 allowlist `FOUNDATION_API_ADMIN_CLIENT_IDS`、0600 六字段 pin 文件、最小 trust revision、数据库 `foundation_core_app`、T07 `FOUNDATION_OIDC_*`）；生产 profile 要求 HTTPS 且拒绝 loopback OIDC URL；配置非法启动失败退出 2。
- `src/foundation_api/db.py`：`foundation_core.db.connect` 与单租户事务（`foundation.tenant_id` 本地设置）。
- `src/foundation_api/trust.py`：GLOBAL TrustBundle 读取与 `validate_trust_bundle_value`/`validate_pin_value` 就绪校验（失败 503，不泄露 pin/bundle/DB 细节）。
- `src/foundation_api/auth.py`：单一 `Authorization: Bearer` OIDC access token（真实 Keycloak client_credentials）经 T07 `OidcTokenVerifier` 验证、部署 allowlist 校验（401 先于 403）后由 T07 `IdentityService.resolve_principal(CALLER_ONLY)` 解析 `caller_id`。
- `src/foundation_api/problems.py`：冻结 `problem_details` 渲染的 RFC 9457 Problem、`X-Request-Id` 校验/生成、`X-Contract-Version: 1.0`、`Cache-Control: no-store`。
- `src/foundation_api/sessions.py`：`POST /v1/foundation/sessions/{session_id}:revoke` 的校验、单租户事务、幂等记录与目标态幂等语义。
- `src/foundation_api/server.py`、`cli.py`：HTTP 服务（其余路径/方法统一 `404 not_found`；不实现 `/capabilities`）、安全 JSON 日志与 `foundation-api serve` 入口。
- `src/foundation_api/worker.py`：`foundation-worker` CLI 包装 T08 `load_saga_config`/`ClientMappingSagaService.run_once`/`reconcile_once`，无 HTTP 监听，不修改 T08 状态机/lease/fencing/对账语义。
- `tests/`：纯单元测试（配置、Problem、认证映射、请求解析/幂等记录、worker 参数与退出码），不替代真实组件联合验收。

## 依赖与锁

`api/pyproject.toml` 只依赖本地路径包 `foundation-contract`（`../contract`）、`foundation-core`（`../core`）与 `psycopg[binary]==3.2.12`；dev 依赖 `pytest==8.4.2`；`api/uv.lock` 由 `uv lock` 生成，未引入任何新的第三方包。

## 本地验证

```bash
uv sync --project api --frozen
uv run --project api --frozen pytest api/tests
uv run --project api --frozen foundation-api --help
uv run --project api --frozen foundation-worker --help
```

真实 Keycloak/PostgreSQL 联合验收由 `integration/scripts/ci.sh` 与 `integration` 测试套件完成（见 [联合集成包](../integration/README.md)）。

## 安全边界

- 不记录 token、Authorization、cookie、口令、私钥、原始 subject 或内部 SQL；日志仅安全 JSON 字段。
- 不是公开全量 Foundation API：只实现上述单一冻结路径与两个运维端点；`/capabilities` 因冻结 OpenAPI 闭合占位与 Wire §10.1 字段语义存在未决张力而不实现（D1）。
- 部署 allowlist 不是 Policy/RBAC 权限决定；授权/PEP/Policy/DataScope/Decision 属 FS-03/FP-02，保持 UNCOVERED。
- 不实现 session revoke 的 fence 推进与签名 `Revocation` 日志（无 0001–0005 表/Wire 实现，属 FP-03）。
- 复用 `foundation_identity.command_receipts` 存储冻结 `IdempotencyRecord`；`operation_id` 使用冻结 schema 允许的 canonical id `session_revoke`（原规划文本写作 `SESSION_REVOKE`，与冻结 `IdempotencyRecord` 的 `^[a-z][a-z0-9_-]{0,127}$` 约束冲突；不改冻结 schema，采用 `session_revoke` 并保持 `action` 为 `urn:omni:action:foundation.session:revoke`、幂等作用域 `(tenant_id, caller_id, operation_id, Idempotency-Key)` 不变）。
- 生产 KMS/HSM、TLS 终止、反向代理、HA、备份/PITR、生产部署、完整 bootstrap/readiness 与 GA 为 UNCOVERED。
