# Foundation Policy 迁移与恢复

本文描述 `core/migrations/0006_policy_compiler.sql` 对 `foundation_policy` 的 expand 语义、最小权限角色、数据库不变式与前向恢复边界。它属于内部 Python/CLI 切片；不新增公开 HTTP API、Wire schema 或错误码，也不实现生产 KMS/HSM。通用迁移账本与 schema 指纹规则见 [Foundation Core 迁移与恢复](foundation-core.md)。

## 应用前提与顺序

1. 固定基线已包含 `0001_identity_trust_foundation.sql` 至 `0005_portal_session.sql`，`foundation_meta.schema_migrations` 的已应用前缀与 SHA-256 完整一致。
2. 部署 bootstrap 已创建 `foundation_migrator`、`foundation_core_app` 与 `foundation_trust_publisher`；0006 不创建 DB 角色、不读取或保存口令、不新增 Compose 服务或镜像，也不授予 publisher 新权限。
3. 只有 `foundation_migrator` 运行 `foundation-core migrate`。单事务迁移先取得迁移 advisory lock，验证前缀与 schema 指纹后执行 0006；任何失败都回滚且不在账本留行。
4. 0006 为 additive expand：不修改 0001–0005 的表、数据、约束、函数、触发器、策略或授权，不提供 downgrade/drop 或数据回填。

## 角色与 ACL

0006 只授予既有 `foundation_core_app`：

- `foundation_policy` schema `USAGE`；PUBLIC 无任何 schema 权限。
- `rbac_compiler_revisions`、`policy_rbac_inputs`、`policy_fragments`、`policy_revisions`、`policy_recovery_checkpoints` 的 `SELECT, INSERT`。
- `policy_heads` 的 `SELECT, INSERT, UPDATE`（无 DELETE/TRUNCATE）。
- `foundation_policy` 内七个函数的精确 `EXECUTE`：`policy_scope_lock_key(text)`、`is_compact_jws(text)`、`is_jws_array(jsonb)`、`enforce_rbac_compiler_revision()`、`forbid_policy_fact_mutation()`、`guard_policy_head_update()`、`enforce_policy_checkpoint_chain()`；PUBLIC 无函数 EXECUTE。

它不授予 DELETE、TRUNCATE、schema CREATE、列级权限、default ACL 或 grant option；`foundation_trust_publisher` 与 `foundation_keycloak` 对 `foundation_policy` 没有任何权限。`foundation_core_app` 与 `foundation_trust_publisher` 无对象所有权、无角色成员关系、无 `BYPASSRLS`；`foundation_migrator` 保有对象所有权，但策略服务与 `foundation-policy` CLI 拒绝 migrator 角色。`migrations.py` 的 `MANAGED_SCHEMAS` 加入 `foundation_policy`，并对 schema/表/函数 ACL、对象所有权、角色属性与 database ACL 做精确只读核验；任何额外或缺失权限 fail-closed。

## 表与不变量

`foundation_policy` 新增六张表（详细字段见 [Foundation Policy 内部 API](../api/foundation-policy-internal-api.md)）：

- `rbac_compiler_revisions`：全局表（无 tenant 列、无 RLS），append-only；`compiler_version` 只允许 `rbac-to-policy.v1`，同 owner/version 的 `compiler_revision` 必须严格递增（BEFORE INSERT 触发器在 advisory lock 下检查最大 revision）。相同 identity 重复插入被拒绝，不复用旧 revision 改写定义。
- `policy_rbac_inputs`：tenant-owned，主键 `(scope_key, input_revision)`，唯一 `(scope_key, input_revision, rbac_input_digest)`，append-only。
- `policy_fragments`：tenant-owned，主键 `(scope_key, policy_revision)`，复合外键 `(scope_key, rbac_input_revision, rbac_input_digest)` 绑定到 `policy_rbac_inputs`，append-only。
- `policy_revisions`：tenant-owned，主键 `(scope_key, policy_revision)`，唯一 `(scope_key, policy_revision, content_digest)`，外键绑定 compiler revision；保存不可变 `PolicyBundle` canonical bytes 与完整 provenance 重算上下文（`input_windows`、`manifest_actions`、`resource_attribute_types`、`resource_attribute_type_map`、`available_features`、`provenance_proof`、`effective_now` 等），append-only。
- `policy_heads`：tenant-owned，每 scope 一行；外键 `(scope_key, policy_revision, content_digest)` 指向 `policy_revisions`；`head_signatures` 由 `is_jws_array` 检查为 1..16 个唯一 compact JWS；`revocation_cursor` 必须以 `rev:<scope_key>:` 开头。BEFORE UPDATE 触发器强制：scope/`recorded_at` 不可变；`head_revision` 精确 +1；`policy_revision` 只能精确 +1 或保持；同 `policy_revision` 时 `content_digest`、compiler 四元组、`composition_digest`、`policy_dependencies` 必须保持不变（tombstone 规则）；`rbac_compiler_revision`、`revocation_cursor` 序号与 `updated_at` 不可回退。DELETE 由触发器拒绝（55000）。
- `policy_recovery_checkpoints`：tenant-owned，主键 `(scope_key, checkpoint_revision)`、唯一 `(scope_key, policy_head_revision)`，append-only；BEFORE INSERT 触发器在 scope advisory lock 下强制首行 `checkpoint_revision=1`/`policy_head_revision=1`，后续 `checkpoint_revision` 与 `policy_head_revision` 连续 +1、`policy_revision` 精确 +1 或 tombstone 保持、compiler revision 不回退、`created_at` 不回退、scope 身份不变。

所有五张 tenant-owned 表启用并强制 RLS（`ENABLE` + `FORCE ROW LEVEL SECURITY`），统一策略 `tenant_scope_visibility`：`(scope_type = 'GLOBAL' AND tenant_id IS NULL) OR tenant_id = foundation_identity.current_tenant_id()`，`USING` 与 `WITH CHECK` 同式。无 tenant 上下文时只能看到/写 GLOBAL scope 行；设置合法 `foundation.tenant_id` 时只能看到/写 GLOBAL 与该 tenant 的 TENANT/CALLER 行；跨 tenant 写入被 `WITH CHECK` 以 SQLSTATE 42501 拒绝。所有 scope-keyed 表通过 CHECK 约束要求 `scope_type`、`tenant_id`、`caller_id` 与 `scope_key` 自洽（`global`、`tenant:<tenant_id>`、`caller:<tenant_id>:<caller_id>`），并以 FK 引用 `foundation_identity.tenants`。

这些触发器与约束是数据库层最后防线，不替代服务层对冻结 `foundation_contract` 的 canonical bytes、digest、Ed25519 签名用途隔离、审批提升拒绝、scope 层对齐、expected-head CAS 与恢复重建校验。数据库也不自动生成 provenance proof、bundle 或签名。

## 升级、前向恢复与回滚边界

0006 是 expand-only migration，没有 down、drop 或回填。应用后不得：

- 删除 0006 账本行、降低 schema head、修改 0001–0006 原始 SQL 或手工撤销关键约束/授权来让旧二进制继续运行；
- 删除或改写 compiler revision、RBAC input、fragment、policy revision 或 recovery checkpoint；不得删除 head 或把 head/revision/cursor 回退到旧位置；
- 通过禁用触发器、降权或复制旧 canonical bytes 伪造 provenance/checkpoint 通过。

0005 数据库可直接升级到 0006 并保留既有 identity/trust 行，新表初始为空。应用 0006 后，只识别 0005 head/表集/ACL 的旧 Core 二进制会在 `migrate`/`db health` 以 `unknown_head`、`migration_pending` 或 schema/ACL 漂移 fail-closed；必须同步升级 Core 二进制、部署配置（`FOUNDATION_POLICY_*` 与 0600 签名 key 文件）以及 TrustBundle（含 CONTENT 与专用 ATTESTATION 用途 key，见 [Foundation Policy 运维](../operations/foundation-policy.md)）。

数据库恢复后不能仅因行存在就宣告可用：必须运行 `foundation-policy checkpoint verify`（或 `PolicyService.verify_recovery`），从持久化 revision/fragments/RBAC inputs/context 重新执行冻结 `policy_bundle_compile` 与 `policy_bundle_provenance_validate`，核对 head 与最新 checkpoint 的 digest、签名、compiler provenance、依赖与水位一致。任一不一致都以 `integrity_error`/`unauthenticated` 拒绝，不得只凭 `policy_revision` 或 `rbac_compiler_version` 重建。PITR、跨区恢复、RPO/RTO、quarantine 与 epoch 提升属 FP-05/FP-09 UNCOVERED。

## 清理与未覆盖

0006 在真实隔离 Core CI 中随唯一 Compose project 迁移与清理；数据库行、签名材料与检查点不得作为临时资源删除。生产 KMS/HSM、TLS、HA、PITR/灾备、生产部署、完整 bootstrap 与 GA 均未由本迁移覆盖。
