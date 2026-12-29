# Foundation Core 迁移与恢复

本文描述 `core/migrations/0001_identity_trust_foundation.sql` 与 `foundation_meta.schema_migrations` 的 forward-only 语义。实现入口见 [core/README.md](../../core/README.md)，测试栈见 [Foundation Core 隔离测试栈运维](../operations/foundation-core.md)。

## 账本与事务

迁移器只发现 `NNNN_name.sql`：四位序号从 `0001` 起连续、名称只含小写字母/数字/下划线、每个条目是 UTF-8 普通文件，禁止符号链接、空目录、空 SQL、非法文件名、重复序号和缺失序号。

每次 migrate 是一个 PostgreSQL 事务：

1. 取得固定键 `(0x46434F52, 1)` 的 `pg_advisory_xact_lock`，并发实例按事务串行化。
2. 必要时创建 `foundation_meta.schema_migrations`；其列为 `version`、`filename`、`sha256`、`schema_fingerprint`、`applied_at`。
3. 按序号读取账本，先比较每个已应用文件的原始字节 SHA-256、文件名与序号，再重新计算受管 schema 的指纹。
4. 只有摘要和指纹都一致才执行待应用 SQL；每个迁移文件仍处于同一事务，任一 DDL/DML 失败会使本次事务中的全部变更和账本行回滚。
5. 执行每个文件后写入其 SHA-256 与完整 schema 指纹；第二次 migrate 不重复执行 SQL，账本行与时间保持不变。

事务开始前 SQL 校验会拒绝 DROP、TRUNCATE、DELETE、匿名 `DO`、动态 `EXECUTE`、显式事务控制、数据库/表空间级 DDL、`ALTER/SET SYSTEM`、VACUUM、COPY PROGRAM、并发索引/REINDEX/物化视图刷新、角色切换与 `SECURITY DEFINER`。迁移器没有 downgrade、target 0、down 或 drop 命令，未知目标参数由 CLI 以退出码 2 拒绝。

## schema 指纹与匿名 DDL

`schema_fingerprint` 对 `foundation_meta`、`foundation_identity`、`foundation_trust` 的表、列、约束、索引、RLS 开关与策略、函数和触发器定义计算规范化 SHA-256。它不包含迁移账本行数据。

如果有人在账本之外直接增删改上述对象，migrate 和 `db health` 会在继续执行前报告 `anonymous_ddl`；已应用文件内容变化报告 `checksum_drift`。两种失败都不修改 schema 与账本，不能以“再跑一次迁移”或自动删除冲突来掩盖。

## 0001 identity/trust 结构

`foundation_identity` 创建：

- `tenants`、`identity_heads`；
- `org_units`、`user_principals`、`external_identity_mappings`、`memberships`、`membership_org_units`；
- `callers`、`client_mappings`、`workloads`。

`foundation_trust` 创建：

- `trust_roots`、`signing_keys`、`issuer_trusts`、`root_rotation_proofs`；
- `trust_bundles`、`trust_heads`。

所有 revision/epoch 使用 `numeric(20,0)` 并检查在 `0..18446744073709551615`；写入最大值加一会触发数据库约束。tenant-owned 表的主键、唯一键与外键包含 tenant，跨 tenant 的 membership、org unit、caller、client、user 引用在复合外键处失败。

每条 identity/trust wire 记录同时保存可查询列和规范记录字节 `BYTEA`。`trust_bundles` 保存完整规范签名字节与 `content_digest`；同一 scope/revision 只允许一个摘要，更新现有 bundle 被触发器拒绝，发布变化必须使用更高 `trust_revision`。`trust_heads` 用复合外键指向当前 bundle。

Ed25519 公钥必须精确为 `{kty:"OKP",crv:"Ed25519",x:<32-byte base64url>}` 三成员；数据库函数拒绝私钥 `d`、`jku`、`x5u` 或其它额外成员。root/key 状态只允许 `ACTIVE/RETIRING/REVOKED`，issuer trust 只允许 `ACTIVE/DISABLED/REVOKED`。`signing_keys` 的用途必须是对应 root 用途的子集。

本迁移不创建 sessions、delegations、policy、registration、approval 或业务表，不保存 `BootstrapTrustPin` 的数据库权威副本，不实现 T07–T15 行为。

## RLS 与角色

所有 identity 表启用并强制 RLS。`foundation_identity.current_tenant_id()` 只接受 `foundation.tenant_id` 事务级设置中的合法 tenant；缺失、空值和未知 tenant 返回无可见行，跨 tenant 写入被 `WITH CHECK` 拒绝。`foundation_migrator` 在 `foundation.tenant_id` 事务上下文下同样受策略约束。

`trust_bundles` 与 `trust_heads` 强制 scope 可见性：GLOBAL 对所有上下文可读，TENANT 只对匹配上下文可读。其余 trust 表为全局只读事实。

`foundation_core_app` 无表所有权、无 `BYPASSRLS`、无角色继承；只获得 identity 表的 SELECT/INSERT/UPDATE 与 trust 表、迁移账本的 SELECT。无 DELETE、TRUNCATE、schema CREATE 或 `SET ROLE` 权限。`foundation_migrator` 是完成 DDL 的最小非 superuser/非 BYPASSRLS 所有者。

## 失败与恢复

迁移必须使用 expand-migrate-contract：先以更高 revision 添加兼容结构或新事实，再迁移数据，最后在兼容窗口结束后另行 contract。修复历史只能追加更高 revision；不得删除或撤销 revision、epoch、head、信任根、撤销事实、迁移账本或旧 key 状态。

回滚代码只能回到仍兼容且未撤销的版本；数据库结构不得通过 downgrade 回到旧形状，恢复也不得复活旧 allow、旧 session/delegation、旧 epoch、旧信任根或已撤销材料。跨 Core/Keycloak 操作失败时保留真实已提交侧并交由后续 saga/对账，不宣称跨库原子回滚。

`db health` 在只读事务中验证账本、head、schema 指纹和角色权限；`foundation_core_app` 与 `foundation_migrator` 都可运行，但只有配置用户与实际数据库角色一致且符合各自最小基线时才通过。
