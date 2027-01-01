# Foundation API、worker 与联合集成栈运维

本文是 T15/OP316 的 `foundation-api`、`foundation-worker` 与真实组件联合集成栈的运行手册：环境变量、受保护文件、启动顺序、健康/就绪、故障模式与处置、联合 CI 脚本与本地复现、清理与零残留。它不构成生产部署、TLS 终止、反向代理、HA、备份/PITR、生产 secret manager 或 GA 手册。接口细节见 [Foundation API 身份切片接口](../api/foundation-api-identity-slice.md)；联合验收范围与最终集成结论见 [最终集成文档](../integration/foundation-identity-slice.md)；复用组件（T06–T10）的既有运行手册保持原样。

## 1. 受保护文件与目录

全部保护文件由对应加载器读取：拒绝 symlink、非常规文件、`mode & 0o077 != 0`（要求 `0600`）、空文件/超限、非严格 UTF-8/JSON 与占位符；错误不包含文件内容。

- `FOUNDATION_API_ROOT_PIN_FILE`（0600）：完整六字段 `BootstrapTrustPin`（`trust_domain`、`root_id`、`min_root_revision`、`root_digest`、`public_key_jwk`、`public_key_thumbprint`）；digest-only、缺字段、错 thumbprint、自签/测试根、REVOKED anchor 或与 TrustBundle 失配均在 `/readyz` fail-closed。
- `FOUNDATION_DB_PASSWORD_FILE`（0600，单行）与 T08 scope 文件中的 `admin_client_secret_file`（0600）、各 `*_secret_file`（0600，由 T08 `load_saga_config` 校验绝对路径/0600/非 symlink）。
- BFF/View API 既有受保护文件：`ROOT_PIN_FILE`、Ed25519 私钥 JWK（BFF workload、BFF actor、View API workload 与 admin workload 各 0600 闭合 `{kty,crv,x,d}`）、`MATERIAL_FILE`、`BFF_MANIFEST_FILE`、`FOUNDATION_VIEW_API_MANIFEST_FILE` 与 OIDC client secret（见 [Portal BFF 运维](portal-bff.md)）。
- `FOUNDATION_API_PROFILE=isolated-test` 只允许 loopback HTTP OIDC URL；`production` 要求 OIDC URL 为 HTTPS 且拒绝 loopback 主机；API 自身 HTTP 监听与 TLS 终止分离（TLS 终止/证书 UNCOVERED）。

## 2. Foundation API 环境变量（`foundation-api serve`）

| 变量 | 约束/默认 |
| --- | --- |
| `FOUNDATION_API_PROFILE` | 必填 `isolated-test` 或 `production`；`isolated-test` 的 bind host 必须 loopback 且 OIDC URL 只允许 loopback HTTP/HTTPS；`production` 拒绝 loopback OIDC URL 且要求 HTTPS |
| `FOUNDATION_API_BIND_HOST`（默认 `127.0.0.1`）、`FOUNDATION_API_PORT`（默认 8080，1..65535） | 监听地址与端口 |
| `FOUNDATION_API_TENANT_ID` | canonical tenant id（`^[a-z][a-z0-9-]{0,55}$`），绝不来自 token/query/header |
| `FOUNDATION_API_API_AUDIENCE` | 必填，必须属于 `FOUNDATION_OIDC_ALLOWED_AUDIENCES` |
| `FOUNDATION_API_ADMIN_CLIENT_IDS` | 必填、非空、唯一 canonical id 集合（逗号分隔，最多 256）；缺失/空/重复/非法启动失败退出 2 |
| `FOUNDATION_API_TRUST_DOMAIN`、`FOUNDATION_API_ROOT_PIN_FILE`、`FOUNDATION_API_MIN_TRUST_REVISION` | 信任域、0600 六字段 pin 文件（`trust_domain` 必须一致）与 canonical uint64 最小 revision |
| `FOUNDATION_API_REQUEST_TIMEOUT_MS`（默认 5000，100..30000） | 有界请求超时；应用到客户端连接 socket 超时，OIDC/JWKS 与 PostgreSQL 另有各自超时 |
| `FOUNDATION_OIDC_*` | 复用 T07 `load_oidc_config`：`FOUNDATION_OIDC_ISSUER`、`FOUNDATION_OIDC_ALLOWED_AUDIENCES`、可选 `FOUNDATION_OIDC_ALLOWED_CLIENT_IDS`、`FOUNDATION_OIDC_DISCOVERY_URL`、`FOUNDATION_OIDC_JWKS_URL`、`FOUNDATION_OIDC_TIMEOUT_SECONDS`、`FOUNDATION_OIDC_CACHE_TTL_SECONDS`、`FOUNDATION_OIDC_REFRESH_COOLDOWN_SECONDS`、`FOUNDATION_OIDC_MAX_UNKNOWN_KID_REFRESHES`、`FOUNDATION_OIDC_REFRESH_WINDOW_SECONDS`、`FOUNDATION_OIDC_MAX_CLOCK_SKEW_SECONDS`、`FOUNDATION_OIDC_MAX_TOKEN_BYTES`、`FOUNDATION_OIDC_MAX_JWKS_BYTES`、`FOUNDATION_OIDC_MAX_KEYS` |
| `FOUNDATION_DB_HOST`/`PORT`/`NAME`/`USER`/`PASSWORD_FILE`/`SSLMODE`/`CONNECT_TIMEOUT_SECONDS`/`STATEMENT_TIMEOUT_MS` | 复用 `foundation_core.config` 校验；`USER` 必须为 `foundation_core_app`（拒绝 migrator/publisher）；明文 `FOUNDATION_DB_PASSWORD` 禁止；`FOUNDATION_MIGRATIONS_DIR` 可选（仅复用校验，默认 `<cwd>/core/migrations`） |

启动：`foundation-api serve`。成功时向 stdout 输出安全 JSON `{"status":"listening","service":"foundation-api","host":...,"port":...}`；配置非法退出 2（stderr `{"status":"error","error":"configuration_error"}`），其它启动失败退出 1（`startup_failed`）；`SIGINT`/`SIGTERM` 优雅关闭退出 0。

进程端点：`GET /healthz`（存活）、`GET /readyz`（DB + GLOBAL TrustBundle + 六字段 pin 校验）、`POST /v1/foundation/sessions/{session_id}:revoke`；其余路径/方法统一 `404 not_found`（不实现 `/capabilities`）。

## 3. Foundation worker 环境变量与 CLI（`foundation-worker`）

`foundation-worker` 复用 T08 配置与 `foundation_core.identity_saga` 服务，不新增环境变量：

- `FOUNDATION_SAGA_PROFILE`（`isolated-local` 或 `production`）、`FOUNDATION_SAGA_SCOPE_CONFIG_FILE`（0600 绝对路径 scope JSON）、`FOUNDATION_MIGRATIONS_DIR` 与 `FOUNDATION_DB_*`（`foundation_core_app` + 0600 口令文件）。
- scope JSON（`foundation-core.saga-scope-config.v1`）字段：`tenant_id`、`issuer`、`realm`、`admin_base_url`、`admin_realm`、`admin_client_id`、`admin_client_secret_file`、`operator_caller_id`、`evidence_observer`，以及可选的 `lease_ttl_seconds`（默认 30）、`max_attempts`、`retry_base_seconds`、`retry_max_seconds`、`deadline_seconds`、`admin_timeout_seconds`、`admin_max_response_bytes`、`token_cache_ttl_seconds`、`max_client_pages`、`max_clients`。Keycloak admin service-account client 需要 `realm-management` 的 `view-clients`/`query-clients`/`manage-clients`/`manage-realm` 角色与 `kc-admin-api` 默认 client scope（仅 T08 使用 Admin REST）。

```bash
foundation-worker run --worker-id worker-a [--max-sagas 100] [--poll-interval-ms 1000] [--once]
foundation-worker reconcile --once --worker-id worker-a [--tenant-id TENANT]
```

- `run`：循环调用 T08 `ClientMappingSagaService.run_once(worker_id, max_sagas)`，每次迭代向 stdout 输出一行安全 JSON（`status`、`operation`、`iteration`、`worker_id`、`claimed`/`completed`/`aborted`/`failed`/`retried`/`lease_lost` 与 allowlist `outcomes`）；`SIGTERM`/`SIGINT` 在当前迭代结束后退出 0；`--once` 存在 `failed` 或 `lease_lost` 时退出 1（错误 JSON 输出到 stderr）。
- `reconcile --once`：调用 T08 `reconcile_once` 并输出 allowlist JSON（`state`、`run_id`、扫描计数、`finding_count`、`new_finding_count`、`remediation_saga_ids`、`last_error_code`）；`FAILED` run 或 `lease_lost` 退出 1。
- 配置/参数错误退出 2（`configuration_error`/`validation_error`）；worker 不监听任何端口、不修改 T08 状态机/lease/fencing/secret sink/对账语义；两个实例使用不同 `--worker-id`、同一 scope 与 PostgreSQL 通过 T08 `work_leases` 原子竞争。

## 4. 启动顺序（隔离联合栈）

1. 启动固定 digest 的 PostgreSQL 17.12 与 Keycloak 26.8.4（`core/deploy/compose.yaml` `test` profile，唯一 Compose project；loopback 端口；`core/scripts/ci.sh` 或 `integration/scripts/ci.sh` 负责校验镜像 digest/内部网络/命名卷）。
2. `foundation-core migrate`（`0001→0006`；可重入，第二次 `applied_versions=[]`）与 `foundation-core db health`（`foundation_core_app`，`head=0006_policy_compiler.sql`，`applied_count=6`）。
3. `foundation-trust publish`（`foundation_trust_publisher` 角色 + 0600 Ed25519 PEM 与六字段 pin 文件）发布 GLOBAL TrustBundle，含 BFF workload key、BFF actor key、View API workload 与 admin workload 密钥。
4. 经 T07 `IdentityService` 写入 tenant/OrgUnit/user/external mapping/membership/caller 与 client mapping（prepare + 真实回读 evidence + activate）；经 T08 saga 创建受管 client；生成 0600 BFF/View API Manifest 与 Portal view material。
5. 启动两个 `foundation-api serve`、两个 `foundation-worker run`、两个 Portal BFF（`portal-bff serve`）与一个 Portal View API（`portal-view-api serve`）；等待 API `/readyz`、BFF `/bff/readyz` 与端口就绪。
6. 执行身份子集/故障注入测试与示例；需要时运行 `portal-bff maintenance revoke-pending --once [--limit N]` 完成 API 撤销记录的 RFC 7009 撤销。
7. 精确清理该 Compose project（`down --volumes --remove-orphans`）并探测容器/卷/网络零残留；删除 0700 临时目录与受保护文件。

## 5. 故障模式与处置

| 现象 | 稳定码/行为 | 处理 |
| --- | --- | --- |
| 配置/allowlist/pin 权限/占位符/OIDC URL profile 错误 | 启动退出 2（`configuration_error`，安全 JSON） | 修正环境变量与 0600 文件；不使用默认凭据 |
| PostgreSQL 不可达 | `/readyz` 503 `unavailable`；请求 503 `unavailable`（零状态变更）；SDK `PgReplayStore` fail-closed `unavailable`；恢复后同 `Idempotency-Key` 重试成功并保持幂等 | 恢复 PostgreSQL；核对 `sessions`/`command_receipts` 未部分提交 |
| Keycloak 不可达 | 已缓存 JWKS 的实例在 TTL 内可继续验证既有合法 token；新实例或未知 kid 刷新失败 → 503 `unavailable`（401 同样 fail-closed，不跳过验签）；worker saga 记为可重试 `keycloak_unavailable` 且不激活；reconcile `FAILED` 且零 finding | 恢复 Keycloak；等待重试窗口后运行 worker 完成 saga；不绕过 JWKS |
| TrustBundle 过期/stale、pin 失配、REVOKED anchor 或 DB 信任读取失败 | `/readyz` 503 `unavailable`（不输出 pin/bundle/DB 内容）；启动 pin 文件结构性错误退出 2 | 修复 trust 发布/pin；不得缓存旧材料继续 ready |
| revoke 同键异摘要 | 409 `idempotency_conflict`（零副作用） | 使用新 `Idempotency-Key` 或修正请求 |
| 会话已 REVOKED 再次撤销 | 200 `{"status":"ok"}` 且 `X-Revision` 不推进；新键/旧键一致 | 无需处理 |
| DB 写失败/并发冲突 | 事务回滚零部分状态；并发同键经 `ON CONFLICT DO NOTHING` + 回滚重读串行，仅一个请求推进 | 以新键重试；检查数据库可用性 |
| `portal_session_revocations` 保持 `PENDING` | API 已提交 Foundation 拒绝；撤销记录待 T10 maintenance 处理 | 修复 Keycloak client secret/网络后运行 `portal-bff maintenance revoke-pending --once`；失败按 T10 退避至终态 `FAILED` |
| API 实例故障 | 另一 API 实例继续服务；幂等记录与重放跨实例一致；被撤销会话在 BFF 下一请求 401 | 重启实例并核对 `/readyz` |
| worker lease 到期/被杀 | 第二 worker 接管（fencing 递增）；旧 owner 晚写得到 `lease_lost` 且零效果 | 无需人工干预；检查 worker 日志与 `work_leases` |
| 直接 out-of-band SQL 把 `sessions` 置 REVOKED（O-01 残余） | BFF 下一请求 401；`POST /bff/logout` 204 但不写撤销记录、不触发 RFC 7009 | 使用 API revoke 或 BFF 正常 logout 以触发 RFC 7009；外部 SQL 撤销仅作残余边界 |

## 6. 联合 CI 脚本（`integration/scripts/ci.sh`）

`bash integration/scripts/ci.sh [--skip-sync]` 在创建临时目录前注册 `EXIT`/`INT`/`TERM`/`HUP` trap（保留 130/143/129）并 `umask 077`；在 0700 `RUN_TMP` 内生成随机 bootstrap/migrator/app/trust publisher/Keycloak 口令与端口，并隔离 `TMPDIR`/`UV_CACHE_DIR`/`UV_PYTHON_INSTALL_DIR`/`NPM_CONFIG_CACHE`；校验 `sdks/typescript/dist`、`sdks/node/dist`、`portal/bff/node_modules` 与 `api/.venv/bin/foundation-api`、`foundation-worker` 存在（缺失退出 1）；校验 `core/deploy/compose.yaml` 固定 digest 镜像、`test` profile、健康检查、loopback 端口、internal 网络、桥接选项与命名卷；使用唯一 Compose project `foundation-t15-integration-ci-<hex>`，只 `pull`/`up --wait`/`down` 该 project。

脚本随后执行 `0001→0006` migrate 两次（`applied_versions=[1,2,3,4,5,6]`、重入 `[]`、head `0006_policy_compiler.sql`）与 `db health`（app，`applied_count=6`）、`npm run build --prefix portal/bff`、`uv run --project integration --frozen pytest integration/tests -p no:cacheprovider` 与 `uv run --project integration --frozen python integration/examples/joint-identity-slice.py`；写出脱敏 `$RUN_TMP/evidence/components.json`（`foundation-integration.components.v1`）并打印摘要；精确 `down --volumes --remove-orphans` 与容器/卷/网络零残留探针；删除临时目录。任一测试失败、组件缺失、清理或探针失败均使命令非零；不执行全局 prune，不 skip。

本地等价序列：

```bash
export UV_CACHE_DIR=<isolated>/uv-cache UV_PYTHON_INSTALL_DIR=<isolated>/uv-python TMPDIR=<isolated>/tmp NPM_CONFIG_CACHE=<isolated>/npm-cache
uv sync --project core --frozen
uv sync --project api --frozen
uv sync --project integration --frozen
npm ci --prefix sdks/typescript && npm run build --prefix sdks/typescript
npm ci --prefix sdks/node && npm run build --prefix sdks/node
npm ci --prefix portal/bff && npm run typecheck --prefix portal/bff
uv run --project api --frozen pytest api/tests
bash integration/scripts/ci.sh --skip-sync
```

如需把脱敏组件记录复制到本地证据目录，可设置 `FOUNDATION_INTEGRATION_EVIDENCE_DIR=<dir>`；脚本会在删除 `RUN_TMP` 前复制 `components.json`、摘要、`results.json` 与脱敏 `record-base.json`。

## 7. 清理与零残留

- 每个测试/示例创建独立 0700 fixture 工作目录与唯一 realm，结束删除 realm 与工作目录；最终以准确 Compose project 名 `down --volumes --remove-orphans`，并按 `com.docker.compose.project=<project>` 过滤探测容器、卷与网络均为空。
- 不删除共享固定 digest 镜像；不触碰其它任务容器/卷/网络；不执行全局 prune。
- 任务专属临时目录（clone、tmp、隔离缓存）在交付前删除并读回 `ABSENT`。

## 8. UNCOVERED

授权/PEP/Policy/DataScope/Decision、PolicyBundle/`EffectiveActionDescriptor` 编译签名、PolicyAttestation/FenceAttestation、真实 IdentitySnapshot/RegistrationSnapshot/RegistrationFacts、Grant/ExecutionPermit/Approval/OA、Async worker；其余冻结 `/v1/foundation/**` 端点（含 `/capabilities`、`/bootstrap`、`/sync/*`、`/fence:get-current`、`/manifests/**`、`/workload-registrations/**`、审批/回调、审计/Usage、delegation）；session revoke fence 推进与签名 `Revocation` 日志；直接 out-of-band SQL 撤销不触发 RFC 7009 的 O-01 残余边界；生产 KMS/HSM、远程签名、TLS 终止/证书、反向代理/负载均衡、多实例编排/HA、备份/PITR/恢复演练、生产 secret manager、Keycloak realm 生产 provisioning、生产部署、完整 bootstrap/readiness、Collector/OTel/指标告警后端、Portal Web/`@foundation/sdk-web`、多 tenant/issuer 路由、完整 OIDC discovery/动态 JWKS/前端登出、delegation/多 hop、真实 SDK Runtime bootstrap/readiness 与 GA。
