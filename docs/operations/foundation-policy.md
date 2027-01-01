# Foundation Policy 运维与恢复验证

本文是 FP-02 S1（Policy RBAC 编译、完整合成、签名与 compiler provenance）的内部运行手册，适用于 `foundation-policy` CLI 与 `foundation_core.policy.PolicyService`。它不是公开在线服务说明，不提供 HTTP 端点，也不替代冻结 Wire Contract。API 细节见 [Foundation Policy 内部 API 与 CLI](../api/foundation-policy-internal-api.md)，数据库迁移见 [Foundation Policy 迁移与恢复](../migrations/foundation-policy.md)。

## 安全前提

- 当前只有 `FOUNDATION_POLICY_PROFILE=isolated-local` 可以使用真实 Ed25519 文件 signer。`production` 没有 KMS/HSM/远程 signer adapter，compile/publish 直接 fail-closed；不能把本地文件 signer 宣称为生产托管。
- CONTENT 与 ATTESTATION 必须使用不同私钥与不同 `kid`，且 TrustBundle 中对应 key 必须分别为 `ACTIVE` 的 `CONTENT` key 与专用 `["ATTESTATION"]` key（root `usages` 覆盖二者）。私钥文件必须是普通、非 symlink、无口令 PKCS#8 PEM，权限严格 `0600`；不得放入环境变量、命令参数、数据库、日志或异常。
- 写入使用 `foundation_core_app`（0006 不新增 DB 角色），口令只经 `FOUNDATION_DB_PASSWORD_FILE` 读取；migrator 不运行 policy CLI，publisher 与 keycloak 对 `foundation_policy` 无任何权限。
- `foundation.tenant_id` 只是 PostgreSQL RLS 的租户范围设置，用于 TENANT/CALLER scope 行；它不是调用者认证、用户身份、OIDC 授权或管理权限。GLOBAL scope 行对所有合法上下文可见，tenant 行只对匹配上下文可见。
- 发布前必须停止同一 scope 的旧脚本并明确当前 head；数据库以 READ COMMITTED、scope advisory lock、expected-head CAS、append-only revision/checkpoint、受触发器保护的单调 head 与精确 ACL 做最后防线。任何失败都不留下部分 RBAC 输入、fragment、revision、head 或 checkpoint。
- 审批提升（`REQUIRE_APPROVAL` Hook、`CRITICAL_APPROVAL` action 或 `APPROVAL_REQUIRED` 规则）在当前 Core 1.0 无 OA 运行时下必须原子拒绝，不得通过配置绕过。

## 环境与配置

```bash
export FOUNDATION_POLICY_PROFILE=isolated-local
export FOUNDATION_POLICY_TRUST_DOMAIN=foundation-policy
export FOUNDATION_POLICY_COMPILER_OWNER=foundation
export FOUNDATION_POLICY_COMPILER_VERSION=rbac-to-policy.v1
export FOUNDATION_POLICY_COMPILER_REVISION=1
export FOUNDATION_POLICY_CONTENT_SIGNER_KEY_FILE=/run/secrets/policy-content.pem
export FOUNDATION_POLICY_CONTENT_SIGNER_KID=policy-content-1
export FOUNDATION_POLICY_ATTESTATION_SIGNER_KEY_FILE=/run/secrets/policy-attestation.pem
export FOUNDATION_POLICY_ATTESTATION_SIGNER_KID=policy-attestation-1
export FOUNDATION_DB_HOST=127.0.0.1
export FOUNDATION_DB_PORT=5432
export FOUNDATION_DB_NAME=foundation_core
export FOUNDATION_DB_USER=foundation_core_app
export FOUNDATION_DB_PASSWORD_FILE=/run/secrets/core-app.pw
export FOUNDATION_DB_SSLMODE=require
export FOUNDATION_DB_CONNECT_TIMEOUT_SECONDS=10
export FOUNDATION_DB_STATEMENT_TIMEOUT_MS=60000
export FOUNDATION_MIGRATIONS_DIR=/usr/share/foundation/core/migrations
```

可选上限：`FOUNDATION_POLICY_MAX_BUNDLE_BYTES`（默认 16777216）、`FOUNDATION_POLICY_MAX_WINDOW_MS`（默认 30 天）、`FOUNDATION_POLICY_MAX_STALE_MS`（默认 300000）、`FOUNDATION_POLICY_MAX_RULES` 与 `FOUNDATION_POLICY_MAX_EFFECTIVE_ACTIONS`（默认 4096）。`FOUNDATION_POLICY_COMPILER_REVISION` 变更会改变 bundle 内容、签名材料、head 与 checkpoint 中的 compiler provenance；同一输入不同 revision 必须产生新 `policy_revision`，并在 `rbac_compiler_revisions` 中追加新的不可变定义行。

## 典型流程

1. 以 `foundation-migrator` 应用 0006 并运行 `foundation-core db health`；确认 TrustBundle 当前 head 中存在 ACTIVE 且用途匹配的 CONTENT key 与专用 ATTESTATION key（可按 policy scope 使用 GLOBAL 或 tenant TrustBundle）。
2. 写入一个 scope 的 RBAC 输入（`role_definitions`/`role_bindings` 完整数组）：

   ```bash
   uv run --project core --frozen foundation-policy rbac put \
     --input /run/secrets/rbac-global.json \
     --expected-input-revision 0
   ```

   成功返回 `input_revision`、`rbac_input_digest` 与 `replayed`。相同规范化内容重放不新增 revision；内容变化追加 `input_revision + 1`；预期 revision 不匹配返回 `revision_conflict`。`rbac_input_revision` 可在后续 compile/publish 中输入中按引用使用，也可直接内联 `rbac_input`。

3. 用 `compile` 干跑（不写表）确认 bundle、digest 与 provenance proof：

   ```bash
   uv run --project core --frozen foundation-policy compile --input /run/secrets/compile-spec.json
   ```

   输入包含 `target_scope`、`bundle`（`bundle_id`、`policy_revision`、`created_at`）、`inputs`（按 GLOBAL→TENANT→CALLER 精确对齐的依赖层，各自 `policy_revision`、`input_window`、RBAC 输入、`effective_actions` 与可选 `direct_rules`）、`manifests`、`resource_attribute_types`、`resource_attribute_type_map` 与 `effective_now`。`effective_now` 必须位于全部输入窗口交集内，窗口交集决定 bundle `not_before/valid_until` 与默认 `max_stale_ms`。

4. 读回目标 scope 当前 head，确认后发布。首次发布 `expected_head_revision` 可省略或用 `0`；已有 head 时必须显式给出刚读到的 `head_revision`：

   ```bash
   uv run --project core --frozen foundation-policy head \
     --scope-type CALLER --tenant-id acme --caller-id portal \
     --now 2026-12-30T12:00:00.000Z
   uv run --project core --frozen foundation-policy publish \
     --input /run/secrets/compile-spec.json \
     --expected-head-revision 1
   ```

   成功返回 `status=ok`、`head_revision`、`policy_revision`、`content_digest`、`head_digest`、`verified_content_kid`、`verified_head_kid`、`checkpoint_revision`、`head_changed` 与 `replayed`。相同 `policy_revision`/`content_digest`/canonical bytes 的重放（即使 expected head 已过期）返回 `replayed=true`；同 revision 异内容、回退、跳级、旧 expected head 均返回 `revision_conflict` 且无副作用。禁止自动加 revision 重试冲突；先重新读 head 并判断候选是否仍应发布。

5. 以 `head` 回读并验证签名；`checkpoint verify` 执行完整恢复重建（重新执行冻结 `policy_bundle_compile` 与 `policy_bundle_provenance_validate`，核对 head、checkpoint、revision、fragments 与 RBAC inputs 一致）：

   ```bash
   uv run --project core --frozen foundation-policy checkpoint verify \
     --scope-type CALLER --tenant-id acme --caller-id portal \
     --now 2026-12-30T12:00:00.000Z
   ```

6. 离线校验任意 `PolicyBundleValidationContext` 与签名材料（不连接数据库，只要求显式 profile）：

   ```bash
   uv run --project core --frozen foundation-policy provenance validate \
     --input /run/secrets/policy-context.json \
     --trust-bundle /run/secrets/trust-bundle.json \
     --now 2026-12-30T12:00:00.000Z
   ```

成功输出单行稳定 JSON 到 stdout 并退出 0；`configuration_error` 输出安全 JSON 到 stderr 并退出 2，其余内部策略拒绝退出 1。CLI 不是网络服务，也从不从命令行接收私钥或密码值。

## 隔离栈验证

真实 Core CI（`bash core/scripts/ci.sh --skip-sync`）在任务专属 Compose project 内启动固定 digest PostgreSQL 17.12 与 Keycloak 26.8.4，执行 `0001→0006` migrate 两次与 `db health`，并运行 `core/tests/test_policy_*.py`：配置 fail-closed、冻结 operation 编排与确定性、GLOBAL DENY 优先（`policy_decision` 对拍）、跨 tenant 零泄漏、审批提升原子拒绝、空组合与畸形输入 fail-closed、PolicyBundle CONTENT/PolicyHead ATTESTATION 签名用途隔离与篡改负例、compiler provenance/head 单调校验、乐观并发单赢家与重放、checkpoint/head/revision/fragment/RBAC input 篡改拒绝，以及 0006 迁移的 RLS/ACL/触发器回归。测试使用固定种子 test-only Ed25519 key 与真实 TrustBundle 发布，不修改 `sdks/**`、`contract/**`、`conformance/**` 或冻结设计。

## 故障处置

- 配置、签名 key 权限、TrustBundle 缺失或 key 用途不匹配时直接 fail-closed；不得通过放宽权限、替换生产 key 到本地文件或关闭 RLS/触发器恢复。
- `revision_conflict`、`idempotency` 类失败先读回 head/checkpoint 并确认是否重放；不得删除 revision/fragment/checkpoint、降低 head 或手工改 canonical bytes。
- `integrity_error`/`unauthenticated` 的恢复校验失败表示持久化材料互不一致或被篡改：停止发布，保全现场并按 [Foundation Policy 迁移与恢复](../migrations/foundation-policy.md) 前向修复；不得只凭 `policy_revision` 或 compiler 版本重建 head。
- 需要轮换签名 key 时先按 T09 流程发布含新 CONTENT/ATTESTATION key 的 TrustBundle 并确认 key 窗口覆盖 `effective_now`；重签同一 `policy_revision` 会改变 canonical bytes 而触发 `revision_conflict`，必须作为新的 `policy_revision` 发布。
- 临时口令/私钥/输入文件只放权限受限目录，使用完按部署 secret 流程销毁；本包不会持久化或打印它们。真实 CI 将随机口令写入 `RUN_TMP/secrets/*.pw`（`0600`），把 `TMPDIR`、uv cache 与 Python 安装目录定向到本次私有临时树，并在 EXIT/信号时精确清理本次 Compose project 的容器、卷、网络和临时目录。

## 未覆盖边界

本切片不实现生产 KMS/HSM、密钥托管/销毁、远程 signer 审计、公开 HTTP 管理面、调用者认证授权、TLS、HA、PITR/灾备、SLO/配额、生产部署与 GA。Registration/Manifest 持久化与生命周期、撤销日志/`RevocationPage`、`SnapshotContent`/`PolicyAttestation`/`NonceStore`/bootstrap、SDK 集成与生产 `PolicySnapshotSource` HTTP 适配器（FS-06）归后续切片或工作包；空 bundle/tombstone 撤销路径因冻结 `policy_bundle_compile` 拒绝空组合而保持 fail-closed 并留待 S2/契约裁决。SDK 侧完整 `PolicyBundleValidationContext` proof 消费保持 UNCOVERED（D-FS03-04）；审批运行时/OA 与 `LocalPep` 在线求值不在本切片。
