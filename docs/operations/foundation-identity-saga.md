# Foundation Identity Saga 运维

本文适用于 T08/OP309 的 `foundation_core.identity_saga` 内部 worker、`foundation-saga` CLI、真实 PostgreSQL 17.12 lease/fencing、真实 Keycloak 26.8.4 Admin REST 与 drift 对账。它不是公开 HTTP 管理面、生产部署、KMS/HSM、TLS/HA 或生产凭据托管手册。接口细节见 [Foundation Saga 内部 Python API](../api/foundation-saga-internal-api.md)，迁移见 [Foundation Core 迁移与恢复](../migrations/foundation-core.md)，T07 状态门禁见 [Foundation Identity 运维](foundation-identity.md)。

## 安全前提

- Foundation PostgreSQL 是 tenant、caller 与 client mapping 状态的唯一事实源；Keycloak 是 client 定义、启停与 secret 的外部事实源。两侧没有跨库事务，saga 通过持久 stage、真实回读、lease/fencing 与补偿前向收敛；数据库回滚不会撤销 Keycloak 动作，反之亦然。
- 所有 mapping 状态变化只经 T07 `IdentityService`；T08 提供真实回读 evidence，不绕过 revision/epoch/window/evidence 校验。半完成 mapping 保持 `DISABLED`，只有真实回读 digest 精确匹配 desired config 且 `activate_client_mapping` 同事务提交后才变为 `ACTIVE`。
- 运行时只使用 `foundation_core_app` 与每 tenant 独立的最小权限 Admin service-account client；从不调用 Keycloak DELETE（禁用而非删除 client 以保留审计事实）。从不修改 Keycloak realm/user/group/role/session 或未受管 client/mapper。
- client secret、admin token、admin 口令与 DB 口令不进入日志、异常、repr、CLI/示例输出、数据库、history、outbox、findings 或证据。secret 只经 `ProtectedFileSecretSink` 写入请求指定的 `0600` 独占文件；已有文件仅接受完全相同内容的幂等重放。

## Keycloak 最小权限 Admin client

每个 tenant scope 使用独立 confidential service-account client（不跨 tenant 共享）：

1. 在目标 realm 创建 client（`publicClient=false`、`serviceAccountsEnabled=true`、`clientAuthenticatorType=client-secret`、`fullScopeAllowed=true`）。
2. 为其 service account 授予 `realm-management` 的 client roles：`view-clients`、`query-clients`、`manage-clients` 与 **`manage-realm`**。
   - Keycloak 26.8.4 实测：`view-clients`/`query-clients` 支撑 client/mapper 读取与列表；`manage-clients` 支撑 client 创建/更新/secret/禁用；protocol mapper 的创建与更新由 **`manage-realm`** 门禁（仅前三者时 POST mapper 返回 403）。缺任一角色或 token 无权限均返回 403，客户端 fail-closed 为 `keycloak_auth_failed` 且零状态修改。
3. 为该 client 分配默认 client scope **`kc-admin-api`**（Keycloak 26.8.4 Admin REST 要求 token 包含该 scope 与管理端 audience；缺失时管理请求返回 401 并 fail-closed）。
4. 不要把该 service-account secret 写入仓库、环境变量明文或日志；将 secret 放入仅运行用户可读的 `0600` 文件，通过 scope 配置的 `admin_client_secret_file` 引用。`foundation-core`/`foundation-trust`/`foundation-saga` 都拒绝 group/other 可读、symlink 或占位符文件。

`audience` 必须是目标 realm 中已存在的 client ID：Keycloak 26.8.4 的 `oidc-audience-mapper` 只在 `included.client.audience` 指向已存在 client 时把该值写入 token `aud`；指向不存在的 client 时该值被忽略，Foundation OIDC 验签会以 `invalid_audience` 拒绝真实 token。如 API audience client 尚未创建，先创建它。

## 配置

必需环境变量：

```bash
export FOUNDATION_SAGA_PROFILE=isolated-local
export FOUNDATION_SAGA_SCOPE_CONFIG_FILE=/absolute/private/scopes.json
export FOUNDATION_DB_HOST=127.0.0.1
export FOUNDATION_DB_PORT=5432
export FOUNDATION_DB_NAME=foundation_core
export FOUNDATION_DB_USER=foundation_core_app
export FOUNDATION_DB_PASSWORD_FILE=/absolute/private/app.pw
export FOUNDATION_DB_SSLMODE=disable
export FOUNDATION_DB_CONNECT_TIMEOUT_SECONDS=10
export FOUNDATION_DB_STATEMENT_TIMEOUT_MS=60000
export FOUNDATION_MIGRATIONS_DIR=/absolute/core/migrations
```

`FOUNDATION_SAGA_PROFILE` 必须显式为 `isolated-local` 或 `production`；`production` 不提供生产 secret manager/KMS/HA，仅作为配置分类，不改变凭据交付边界。`FOUNDATION_DB_USER` 必须为 `foundation_core_app`；`foundation_migrator`/`foundation_trust_publisher` 与明文 `FOUNDATION_DB_PASSWORD` 被拒绝。

scope 配置文件为权限受限的普通非 symlink JSON（≤1 MiB，严格无重复键）：

```json
{
  "schema": "foundation-core.saga-scope-config.v1",
  "scopes": [
    {
      "tenant_id": "acme",
      "issuer": "https://id.example.test/realms/foundation",
      "realm": "foundation",
      "admin_base_url": "https://id.example.test",
      "admin_realm": "foundation",
      "admin_client_id": "foundation-saga-admin",
      "admin_client_secret_file": "/absolute/private/admin.secret",
      "operator_caller_id": "operator",
      "evidence_observer": "foundation-saga",
      "lease_ttl_seconds": 30,
      "max_attempts": 3,
      "retry_base_seconds": 1,
      "retry_max_seconds": 60,
      "deadline_seconds": 3600,
      "admin_timeout_seconds": 5.0,
      "admin_max_response_bytes": 1048576,
      "token_cache_ttl_seconds": 240,
      "max_client_pages": 20,
      "max_clients": 500
    }
  ]
}
```

可选数值省略时使用上例默认值；范围与校验规则见内部 API 文档。`issuer` 必须精确等于 `{admin_base_url}/realms/{realm}`；非 loopback 的 `admin_base_url` 与 issuer 必须 HTTPS；`admin_base_url` 不得含路径、userinfo、query 或 fragment。重复 tenant/issuer 或跨 scope 共享同一 Admin client 会被拒绝。`FOUNDATION_DB_*` 与 scope 文件都不进入 CLI 输出；`SagaConfig.redacted()` 以 `[REDACTED]` 隐藏 secret 与 secret 文件路径。

## 启动顺序

1. `foundation_migrator` 执行 `foundation-core migrate`（0001→0004），随后 `foundation-core db health` 以 app 或 migrator 验证 head/schema 指纹/owner/ACL。
2. 创建 tenant、caller、OrgUnit/membership/user（如适用）并准备 Keycloak realm、audience client 与每 tenant 最小权限 Admin client。
3. 以 `foundation_core_app` 运行 `foundation-saga submit --request-file ...` 提交持久 saga。
4. 运行 `foundation-saga run --worker-id <worker-id> --max-sagas N`（可多 worker 并发；同 tenant 同 saga 同时只有一个 lease owner）或 `foundation-saga reconcile --once --worker-id <id> [--tenant-id TENANT]`。
5. `foundation-saga show --tenant-id TENANT --saga-id SAGA_ID` 读取 allowlist 状态；交付的 secret 只从请求指定的 `0600` 文件读取并交给调用方，不进入日志或状态输出。

`0004` 应用后，只识别 0003 head/表集/ACL 的旧 Core 二进制会在 `migrate`/`db health` 以 `unknown_head`/漂移 fail-closed；升级必须同步 Core 二进制与 0004，不把旧二进制指向已迁移数据库。数据库不提供 downgrade/drop；缺陷通过更高序号迁移或新版本代码前向修复。

## Lease、并发与恢复

- `work_leases` 记录 `(tenant_id, work_kind, work_id)` 的 owner、fencing、expires_at。首次 claim 为 `fencing=1`；lease 过期后新 owner 接管 `fencing=旧值+1`；触发器拒绝 fencing 回退或一次跳多级、拒绝改身份列、拒绝 DELETE。
- lease 过期与 claim 使用数据库 `clock_timestamp()`，不信任 worker 本地时钟；多主机时钟偏差未演练。旧 owner 恢复后的任何 saga 状态迁移与 T07 mapping 写事务都在同一事务内校验 owner+fencing+未过期，失败返回 `lease_lost` 且零写入（连 receipt/history/outbox/head 也不留）。
- 除终态 saga 外，每个 attempt 结束后自有 lease 被置为过期以允许后续调度；过期接管与重试退避由数据库时间判定。可通过运维/测试 SQL 将 `expires_at` 设为过去以确定性触发接管；不要手工伪造 fencing 回退或删除 lease 行（触发器拒绝）。
- 可重试错误（`keycloak_unavailable`、`database_error`、`secret_delivery_failed`）按指数退避重试；达到 `max_attempts` 或超过 `deadline_at` 后：`CREATE`/`ROTATE` 进入 `COMPENSATING`，`DISABLE` 进入 `FAILED`（mapping 已禁用，需由对账或新 DISABLE saga 再次修复）。
- `CREATE`/`ROTATE` 补偿只禁用 client 且仅在 client 为 managed 或存在同 client 的 Foundation mapping 时执行；补偿完成后 `ABORTED/CLIENT_DISABLED`，补偿继续失败则 `FAILED`。`ABORTED` 不代表可重新使用映射，恢复服务必须提交新 saga。
- 重启恢复：worker 崩溃后 lease 到期，新 worker claim 同一 saga 并按持久 stage 幂等继续；Keycloak 写操作与 secret 交付都可基于真实回读重入。不要通过清空数据库行、禁用 append-only 触发器或直接改 `client_mappings` 来“回滚”。

## Drift 对账

- 显式运行 `foundation-saga reconcile --once --worker-id <id>`；不在 `run` 中隐式执行。每个 scope 单飞，已持有未过期 lease 时返回 `skipped=true`；lease 丢失的旧 owner 提交零写入。
- 对账只读扫描 Foundation mapping、每个 mapping 最新完成配置与 Keycloak client 页，随后在受 lease fencing 的事务中追加 run/findings 与幂等 DISABLE remediation saga。“最新完成配置”按全局完成顺序（终态不可变行的 `updated_at DESC`，并以 `created_at DESC`、`saga_id DESC` 决出并列）选取 `COMPLETED` `CREATE`/`ROTATE` 的 `desired_config_digest`，不按 per-saga `revision`（CREATE 与 ROTATE 成功终态均为 `revision=4`，按 `revision` 会选中旧 CREATE 配置并误报 `MAPPING_ACTIVE_CONFIG_DRIFT`）。四类 finding 与 remediation 语义见内部 API 文档。
- 对账永不自动启用或恢复 mapping/keycloak client；修复只通过 DISABLE saga。Keycloak 不可用、401/403、超时、畸形响应、分页或 client 数量超预算均追加 FAILED run 且零 finding、零 remediation，CLI 退出 1，绝不把传输失败当作 client 缺失。
- 重复对账观察同一 drift 状态得到相同 `finding_id`，`ON CONFLICT DO NOTHING` 不重复写 finding；存在活跃 remediation saga 时跳过，终态失败后 drift 仍在则以 `generation+1` 追加新的幂等 DISABLE saga。
- T07 直接调用 `prepare/activate` 创建且没有 T08 完成 saga 配置的 mapping 视为 unmanaged 并跳过；不带 `foundation.managed_by=foundation-saga` 且非已映射的 Keycloak client 也跳过；不推断期望配置、不自动接管。

## 失败与排查

| 现象 | 稳定码/状态 | 处理 |
| --- | --- | --- |
| Admin client 缺角色或 scope | `keycloak_auth_failed`；saga 按重试/失败策略处理 | 核对 `view-clients`/`query-clients`/`manage-clients`/`manage-realm` 角色与 `kc-admin-api` 默认 client scope；确认 secret 文件正确且未轮换 |
| Keycloak 不可用/超时/5xx/429 | `keycloak_unavailable`（可重试） | 检查 Keycloak 健康与网络；修复后 worker 重试或 lease 到期接管 |
| Keycloak 响应重定向/畸形/超限/未知类型 | `keycloak_protocol_error` | 不重试；检查代理/网关与 Keycloak 版本行为 |
| 既有 client 配置不匹配 | `client_state_mismatch`；saga `FAILED` 且不覆盖外部对象 | 人工核对 Keycloak client；不要手工改 Foundation mapping；必要时通过新 saga/对账处理 |
| 交付 secret 文件冲突 | `secret_delivery_conflict`；`CREATE`/`ROTATE` 进入补偿 | 使用新的独占输出路径重新提交；旧路径不得覆盖 |
| 不安全的参数/配置 | `configuration_error`/`validation_error`，CLI 退出 2 | 修正环境、scope 文件或请求 JSON；不输出任何 secret 值 |
| 对账传输失败 | `FAILED` run，`finding_count=0`，CLI 退出 1 | 检查 Keycloak/Admin 配置后重新运行 `reconcile --once` |
| Foundation 数据库不可达/连接中断 | `database_error`（可重试）；读取路径（`show` 及 `run`/`reconcile` 的仓储读取）同样收敛为稳定码 | 检查 Foundation PostgreSQL 与 `FOUNDATION_DB_*` 配置；CLI 输出 allowlist JSON 并以 1 退出，不输出 psycopg 异常正文或 traceback |
| 旧 owner 晚到 | `lease_lost`，outcome 记录 `lease_lost`，零写入 | 无需人工修复；新 owner 已完成或将继续 |

## 清理与测试栈

- 真实组件测试由 `core/scripts/ci.sh --skip-sync` 启动固定 digest PostgreSQL 17.12 与 Keycloak 26.8.4，使用唯一 Compose project 前缀；脚本在 EXIT/INT/TERM/HUP 时对该 project 精确执行 `down --volumes --remove-orphans` 并逐类探测容器/卷/网络残留，任何清理失败或临时目录残留使 CI 非零。禁止全局 prune。
- 每个真实测试模块使用 uid 唯一 realm、tenant、client 与 mapping 名；fixture 结束删除自建 realm 与临时目录。测试用 bootstrap admin 仅用于 fixture 创建/清理 realm 与最小权限 Admin client，以及模拟外部 drift（删除测试 client、篡改受管属性/启用状态）；`foundation_core.identity_saga` 运行时代码永不调用 DELETE。
- 本地手动调试必须复用同一隔离规则：唯一 `-p <project>`、隔离 `TMPDIR`/uv cache、结束后精确清理自建容器/卷/网络/临时 secret 文件，保留固定 digest 共享镜像即可。

## 未覆盖边界（UNCOVERED）

公开 HTTP client/identity 管理 API 与调用者认证授权、生产 KMS/HSM/secret manager/密钥销毁、生产 TLS/HA/数据库备份/PITR/灾备/rolling upgrade、完整 bootstrap 与 realm/user/group/role/tenant provisioning、真实 Foundation API/worker 进程与 readiness、生产 OTel/指标/审计 UI、Portal/BFF、Keycloak 26.8.4 之外的 Admin REST 行为、多主机时钟偏差与网络分区演练、worker 主机被攻破后的内存凭据暴露均未实现或未证明。`ProtectedFileSecretSink` 只是显式本地部署文件边界，不提供生产凭据托管或内存零化保证。
