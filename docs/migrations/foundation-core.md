# Foundation Core 迁移与恢复

本文描述 `core/migrations/0001_identity_trust_foundation.sql`、`core/migrations/0002_trust_bundle_publisher.sql`、`core/migrations/0003_identity_mapping_api.sql`、`core/migrations/0004_client_mapping_saga.sql`、`core/migrations/0005_portal_session.sql`、`core/migrations/0006_policy_compiler.sql` 与 `foundation_meta.schema_migrations` 的 forward-only 语义。实现入口见 [core/README.md](../../core/README.md)，测试栈见 [Foundation Core 隔离测试栈运维](../operations/foundation-core.md)，TrustBundle 发布与恢复见 [Foundation Trust 迁移说明](foundation-trust.md)，身份服务运行边界见 [Foundation Identity 运维](../operations/foundation-identity.md)，saga/lease/对账运维见 [Foundation Identity Saga 运维](../operations/foundation-identity-saga.md)，Portal BFF/View API 接口与运维见 [Portal BFF API](../api/portal-bff.md) 与 [Portal BFF 运维](../operations/portal-bff.md)，FP-02 S1 Policy 编译/签名/恢复迁移见 [Foundation Policy 迁移](foundation-policy.md)。

## 账本与事务

迁移器只发现 `NNNN_name.sql`：四位序号从 `0001` 起连续、名称只含小写字母/数字/下划线、每个条目是 UTF-8 普通文件，禁止符号链接、空目录、空 SQL、非法文件名、重复序号和缺失序号。

每次 migrate 是一个 PostgreSQL 事务；在取得业务 advisory lock、创建账本或执行任何 migration DDL 前，先用 migrator 连接核验双方角色基线：`foundation_migrator` 与已创建的 `foundation_trust_publisher` 都必须满足无 `SUPERUSER`/`CREATEDB`/`CREATEROLE`/`INHERIT`/`REPLICATION`/`BYPASSRLS` 且可登录、无异常成员关系。publisher 缺失或超权时稳定返回 `MigrationError`，不留下 managed schema 或账本：

1. 取得固定键 `(0x46434F52, 1)` 的 `pg_advisory_xact_lock`，并发实例按事务串行化。
2. 必要时创建 `foundation_meta.schema_migrations`；其列为 `version`、`filename`、`sha256`、`schema_fingerprint`、`applied_at`。
3. 按序号读取账本，先比较每个已应用文件的原始字节 SHA-256、文件名与序号，再重新计算受管 schema 的指纹。
4. 只有摘要和指纹都一致才执行待应用 SQL；每个迁移文件仍处于同一事务，任一 DDL/DML 失败会使本次事务中的全部变更和账本行回滚。
5. 执行每个文件后写入其 SHA-256 与完整 schema 指纹；第二次 migrate 不重复执行 SQL，账本行与时间保持不变。

SQL 校验会拒绝 DROP、TRUNCATE、DELETE、匿名 `DO`、数据库/表空间级 DDL、`ALTER/SET SYSTEM`、VACUUM、COPY PROGRAM、并发索引/REINDEX/物化视图刷新、角色切换与 `SECURITY DEFINER`，并拒绝 PostgreSQL 顶层事务控制及其别名：`BEGIN`、`START TRANSACTION`、`COMMIT`、`END`、`ROLLBACK`、`ABORT`、`SAVEPOINT`、`RELEASE [SAVEPOINT]`、`PREPARE TRANSACTION`。以字符串字面量承载的 FUNCTION/PROCEDURE 过程体必须使用美元引号（支持 `$é$...$é$` 等 Unicode dollar tag，并继续检查其内容）；单引号、`E''`、`U&''` 等非美元引号过程体被显式拒绝。美元引号体通过迭代工作队列逐层检查任意嵌套内容：每层仍检查破坏性 SQL、事务控制与角色切换，并无条件拒绝动态 `EXECUTE`；注释、单引号与双引号字符串中的 dollar 文本保持惰性，不会被当作嵌套过程体；顶层 `EXECUTE` 只允许 `CREATE TRIGGER` 的 `EXECUTE FUNCTION/PROCEDURE` 与 `GRANT`/`REVOKE EXECUTE ON FUNCTION(S)`。校验同时按 `standard_conforming_strings` 开/关两种字符串解释执行，防止 GUC 切换绕过。词法器先按 PostgreSQL 规则消费完整未引号标识符（标识符可含 `$`），因此 `foo$tag$` 不会被误判为 dollar quote，后续顶层 `END`/`BEGIN` 等仍会被拦截；真正的 dollar quote、Unicode tag 与相邻引号继续检查。migrate 在取得 advisory lock 或创建账本前只接受通过角色属性/成员检查的 `foundation_migrator`；`foundation_bootstrap` 在任何 DDL 前失败，不创建 managed schema。迁移器没有 downgrade、target 0、down 或 drop 命令，未知目标参数由 CLI 以退出码 2 拒绝。

## schema 指纹与匿名 DDL

`schema_fingerprint` 对 `foundation_meta`、`foundation_identity`、`foundation_trust` 的关系种类、列、约束、索引、RLS 启用/强制状态、策略、函数与非内部触发器计算规范化 SHA-256。策略同时覆盖 permissive/restrictive、命令、`USING`/`WITH CHECK` 表达式和 `pg_policy.polroles`：OID 0 的 `PUBLIC` 伪角色编码为带类型标签的 `P:PUBLIC`，非零 OID 的真实角色编码为 `R:<角色名>`；互斥前缀确保名为 `PUBLIC` 的真实角色不会与伪角色碰撞。编码后的身份去重并按稳定顺序排序，因此调换角色顺序不会改变摘要，角色 OID 不进入摘要。

函数输入包含标识、返回类型、语言、过程体、volatility、`SECURITY DEFINER` 和 `pg_proc.proconfig`；配置条目按规范字符串稳定排序，同时保留 `NULL`（未设置）与显式设置值之间的区别。非内部触发器除完整定义外还包含 `pg_trigger.tgenabled`，因此 `DISABLE TRIGGER`、`ENABLE TRIGGER` 及 `ENABLE REPLICA/ALWAYS` 均形成可检测的状态变化。

如果有人在账本之外直接增删改上述对象或执行态属性，migrate 和 `db health` 会在继续执行前报告 `anonymous_ddl`；已应用文件内容变化报告 `checksum_drift`。两种失败都不修改 schema 与账本，不能以“再跑一次迁移”或自动删除冲突来掩盖。该指纹只覆盖这里显式枚举的受管 catalog 状态，不是 PostgreSQL 全部 catalog 的完整性证明：迁移账本行与业务数据行、未受管 schema、扩展共享对象，以及未枚举的 planner/optimizer 属性不在指纹范围内；角色属性、成员关系、owner 与 ACL 由 `db health` 的独立只读检查验证。

## 0001 identity/trust 结构

`foundation_identity` 创建：

- `tenants`、`identity_heads`；
- `org_units`、`user_principals`、`external_identity_mappings`、`memberships`、`membership_org_units`；
- `callers`、`client_mappings`、`workloads`。

`foundation_trust` 创建：

- `trust_roots`、`signing_keys`、`issuer_trusts`、`root_rotation_proofs`；
- `trust_bundles`、`trust_heads`。

所有 revision/epoch 使用 `numeric(20,0)` 并检查在 `0..18446744073709551615`；写入最大值加一会触发数据库约束。tenant-owned 表的主键、唯一键与外键包含 tenant，跨 tenant 的 membership、org unit、caller、client、user 引用在复合外键处失败。

每条 identity/trust wire 记录同时保存可查询列和规范记录字节 `BYTEA`。`trust_bundles` 保存完整规范签名字节与 `content_digest`；同一 scope/revision 只允许一个摘要，更新现有 bundle 被触发器拒绝。每个 scope 的 bundle 插入在事务级 advisory lock 下必须高于既有最大 `trust_revision`（同 revision 仍由主键拒绝）；`trust_heads` 的 INSERT/UPDATE 都必须指向当前 scope 的最大 bundle revision，UPDATE 还必须严格大于旧 head，落后或中间旧 revision、删除、改绑 domain/scope/tenant 均拒绝。`trust_bundles` 只要求 `not_before < valid_until`，允许冻结 Contract 定义的有效预签发时间组合，`issued_at` 新鲜度与 effective_now 窗口由 Contract 校验。

Ed25519 公钥必须精确为 `{kty:"OKP",crv:"Ed25519",x:<32-byte base64url>}` 三成员；数据库函数拒绝私钥 `d`、`jku`、`x5u`、其它额外成员及 JSON null 的 `kty`/`crv`。root/key 状态只允许 `ACTIVE/RETIRING/REVOKED`，issuer trust 只允许 `ACTIVE/DISABLED/REVOKED`。`signing_keys` 的用途必须是对应 root 用途的子集，root usages 缩窄时也会在共享锁下校验并拒绝留下越界 key。`issuer_trusts.audiences` 必须是一维、非空、唯一、无 NULL 且不含 ASCII 控制字符（如 `\x01`、DEL）的 URI 字符串数组，元素长度不超过 2048，二维数组也会被拒绝。

`trust_bundles`/`trust_heads` 的 revision 校验与 root usages/signing key 的用途校验属于跨行写路径，必须在 READ COMMITTED 事务中运行；REPEATABLE READ 或 SERIALIZABLE 的固定快照无法在等待 advisory lock 后刷新，因此这些写入以 SQLSTATE 40001 fail-closed 拒绝（Core 默认及合法写路径为 READ COMMITTED）。`trust_heads` DELETE 仍按不可变规则返回 55000。

0001 不创建 sessions、delegations、policy、registration、approval 或业务表，不保存 `BootstrapTrustPin` 的数据库权威副本，不实现 T07–T15 行为；`sessions` 由 0005 首次为 Portal BFF 按冻结 Wire `SessionRecord` 存储投影与 platform-design §3.2 创建（见“0005 Portal session 与 BFF 证据”）；内部 `foundation_policy` 编译/签名/provenance 表由 0006 首次创建（见“0006 Policy compiler 与恢复检查点”），不新增公开策略资源模型。

## 0002 Trust publisher 与数据库防线

`0002_trust_bundle_publisher.sql` 只做 expand，不修改 0001，也不创建登录角色或保存口令。部署 bootstrap 必须先创建无继承、无 `BYPASSRLS`、无建库/建角色权限的 `foundation_trust_publisher` 登录角色，并只授予 `foundation_core` 的 `CONNECT`；迁移随后授予 `foundation_identity`/`foundation_trust` 的 schema `USAGE`，以及以下精确表权限：

- `trust_roots`、`signing_keys`、`issuer_trusts`：`SELECT`、`INSERT`、`UPDATE`；
- `root_rotation_proofs`、`trust_bundles`：`SELECT`、`INSERT`；
- `trust_heads`：`SELECT`、`INSERT`、`UPDATE`。

迁移不授予 publisher `DELETE`、`TRUNCATE`、schema `CREATE`、列级权限、default ACL、identity 表权限或 grant option。它只可执行 0001 的纯校验/锁函数（`text_array_unique`、`is_uri_array`、`root_usage_lock_key`、`trust_scope_lock_key`、`is_ed25519_public_jwk`、`is_compact_jws`）以及 tenant RLS 所需的 `foundation_identity.current_tenant_id()`；0002 新建的 guard trigger 函数以及在受管 schema 中新建函数的默认 `PUBLIC EXECUTE` 均被撤销，不额外授予。publisher 的数据库 ACL 只增加 `foundation_core` 的 `CONNECT`，仍不能连接 `foundation_keycloak`。

数据库触发器和约束进一步加强信任事实的单调性：

- root 的 `(trust_domain, root_id)`、公钥，以及 signing key 的 `(trust_domain, kid, root_id, issuer)`、公钥不可原地替换；`trust_domain` 是复合主键的一部分，一个 domain 的 upsert 不能覆盖另一个 domain 的同名 root/key。
- `root_revision`/`key_revision` 只能保持或严格增加；同一 revision 下修改摘要、用途、状态、时间窗或 canonical bytes 会被拒绝，受控元数据变化必须使用更高 revision。
- root、signing key 与 issuer trust 进入 `REVOKED` 后成为不可修改的终态：既不能转回其它状态，也不能以更高 revision/新 canonical bytes 原地改写；issuer trust 的 `(trust_domain, issuer)` 不可改绑。
- root、signing key、issuer trust 不允许删除；`root_rotation_proofs` 追加后禁止 `UPDATE`/`DELETE`。0001 已有的 `trust_bundles` 不可变、`trust_heads` 只允许指向当前最高 revision 的单调前进、禁止删除规则继续生效。

发布器必须在同一 READ COMMITTED 事务里以显式预期 head 使用 scope advisory lock，先验证完整 pin/轮换链与候选 bundle，再更新 root/key/issuer、追加 proof/bundle 并推进 head。任何约束失败都回滚整个事务；数据库不替代冻结 Contract 的 canonical digest、签名、时间窗和 pin 验证。

## 0003 Identity command evidence

`0003_identity_mapping_api.sql` 只做 additive expand，不修改 0001/0002 或既有身份行，不创建第二身份库，不保存 token、cookie、authorization header、secret 或 group/role claim。它新增：

- `foundation_identity.command_receipts`：主键 `(tenant_id, caller_id, operation_id, idempotency_key)`，保存 `request_digest`、JSON object `result_body` 与创建时间；同一命令的相同 request digest 可重放原结果，异 digest 必须由服务拒绝，重放不推进 revision/epoch。
- `foundation_identity.identity_record_history`：按 `(tenant_id, entity_kind, entity_id, revision)` 追加当前 canonical bytes 与 receipt 关联；首版只为新命令写入历史，不回填、伪造 0003 前历史。
- `foundation_identity.identity_outbox`：同事务记录 aggregate/revision、event type、payload digest 与 canonical payload；它只表示已持久化的待消费事件，不宣称已投递；T08 saga 事件写入 0004 的 append-only `client_saga_history`，不修改 0003 outbox 的 aggregate 枚举或索引。
- `memberships_user_resolve_idx`（及必要的 receipt/outbox 查询索引）用于 tenant 内 membership 解析与证据查询；不改变既有主键/唯一/FK 或表族。

三张证据表启用并强制 tenant RLS，app 仅获 `SELECT`/`INSERT`。UPDATE/DELETE 被 append-only 触发器以 SQLSTATE 55000 拒绝；不提供 UPDATE、DELETE、TRUNCATE 或历史回填入口。0003 不给 app 新增任何 DELETE 权限；既有 `membership_org_units` 绑定集合因此不可原地替换，状态/窗口更新保持同一持有人与同一 OrgUnit 集合，变更集合须创建新的 membership ID。服务不能删除 membership 本体、任何身份当前行、receipt/history/outbox 或 trust 事实。所有实体当前表、history、receipt、outbox 与 `identity_heads` 必须同事务提交；失败全回滚。

迁移后的 schema 指纹、expected table 清单与 health ACL 必须精确认识 0003 新表、策略、触发器和 `forbid_command_evidence_mutation` 函数，同时保留 T09 publisher 白名单与 0001/0002 不可变防线。服务使用 READ COMMITTED、tenant RLS scope、同 tenant 串行化与实体 expected revision CAS；revision/epoch 仍为 uint64。OrgUnit 的明确状态变化原子推进 revision 与 epoch，REVOKED 终态；membership 窗口保持 `[not_before, valid_until)`。

## 0004 client mapping saga 与对账证据

`0004_client_mapping_saga.sql` 只做 additive expand：不修改 0001–0003 表结构/数据/约束，不回填、不创建角色、不授予 publisher、不保存 secret/token/admin 口令，也不改变既有 `identity_outbox` 的 aggregate 枚举。它新增：

- `foundation_identity.work_leases`：主键 `(tenant_id, work_kind IN ('CLIENT_SAGA','RECONCILIATION'), work_id)`；`owner`（合法 worker id）、`fencing numeric(20,0)` 1..uint64max、`expires_at`、`updated_at` 与 expiry 索引。BEFORE UPDATE 触发器拒绝改 PK 身份（55000）、拒绝 fencing 回退（23514）、要求 owner 或 fencing 变化时 fencing 必须严格 +1（同 owner 续租只允许更新 `expires_at`/`updated_at`）；BEFORE DELETE 触发器以 55000 拒绝。归档的 lease 行不删除，过期或释放只推进 `expires_at`。
- `foundation_identity.client_sagas`：主键 `(tenant_id, saga_id)`，`UNIQUE (tenant_id, saga_kind, idempotency_key)`；记录 `idempotency_key`、`request_digest`、`mapping_id`（`DISABLE` 可 NULL）、`client_id`、`caller_id`（`DISABLE` 为 NULL）、`issuer`、`realm`、无 secret 的 `desired_config_bytes`/`desired_config_digest`、`not_before`/`valid_until`（`DISABLE` 为 NULL）、`secret_output_path`（`DISABLE` 为 NULL）、`state`、`stage`、`mapping_revision`、`attempts`、`next_attempt_at`、`deadline_at`、`last_error_code`、`lease_fencing`、`revision` 与时间戳。CHECK 约束合法的 kind/窗口/路径组合与 state/stage 组合（`COMPLETED` 仅 `CREATE`/`ROTATE`+`ACTIVATED` 或 `DISABLE`+`CLIENT_DISABLED`；`ABORTED` 仅 `CREATE`/`ROTATE`+`CLIENT_DISABLED`；`FAILED` 允许非终态阶段；终态不可再更新）。部分唯一索引保证同 tenant 同 `mapping_id`、同 `client_id` 同时至多一个非终态 saga（`PENDING`/`RUNNING`/`COMPENSATING`）。BEFORE UPDATE 触发器拒绝身份列变更（55000）、拒绝终态更新（55000）、要求 `revision = old.revision + 1`（23514）；BEFORE DELETE 触发器拒绝（55000）。
- `foundation_identity.client_saga_history`：append-only，主键 `(tenant_id, saga_id, revision)`，FK 指向 `client_sagas`；保存 `state`、`stage`、`fencing`、无 secret 的规范状态 `canonical_bytes` 与时间；复用 0003 `forbid_command_evidence_mutation()` 拒绝 UPDATE/DELETE（55000）。
- `foundation_identity.reconciliation_runs`：append-only，主键 `(tenant_id, run_id)`；记录 scope issuer/realm、`COMPLETED|FAILED`、扫描/跳过/finding/new-finding 计数、`last_error_code`、起止时间与 `canonical_bytes`；CHECK 要求 `FAILED` 必有错误码且 finding 计数为 0、`COMPLETED` 无错误码；复用 append-only 触发器拒绝 UPDATE/DELETE。
- `foundation_identity.reconciliation_findings`：append-only，主键 `(tenant_id, finding_id)`，FK 指向 `reconciliation_runs`；`finding_id = "find_" + sha256(canonicalize(finding fact))`（不含 run_id，重复观察同一 drift 状态得到同一 finding_id，写入使用 `ON CONFLICT DO NOTHING`）；记录四类 `kind`、`client_id`、可空 `mapping_id`/`mapping_revision`/`observed_config_digest`、`observed_enabled` 与 `canonical_bytes`；复用 append-only 触发器拒绝 UPDATE/DELETE。
- 新触发器函数 `enforce_work_lease_update`、`forbid_work_lease_delete`、`enforce_client_saga_invariants`、`forbid_client_saga_delete` 位于 `foundation_identity`，使用美元引号过程体、无动态 SQL，`PUBLIC EXECUTE` 被撤销且只授予 `foundation_core_app`。

五张表全部 `ENABLE` 并 `FORCE ROW LEVEL SECURITY`，`tenant_isolation` 策略要求 `tenant_id = foundation_identity.current_tenant_id()` 且 `WITH CHECK` 同值。app 精确 ACL：`work_leases` 与 `client_sagas` 为 `SELECT, INSERT, UPDATE`；`client_saga_history`、`reconciliation_runs`、`reconciliation_findings` 为 `SELECT, INSERT`；无 DELETE/TRUNCATE。publisher 对新表无任何权限；不新增角色、不修改 database/schema ACL 或其它表权限。`migrations.py` 的 `IDENTITY_TABLES` 追加五表、`APP_IDENTITY_TABLE_PRIVILEGES` 登记 3 张可变表与 2 张 append-only 表；schema 指纹自动覆盖新表/策略/触发器/函数，`db health` 精确校验其 ACL/owner。

升级与兼容：0003 数据库可直接升级到 0004 并保留既有行；0004 不提供 downgrade/drop/head 回退。应用 0004 后，只识别 0003 head/表集/ACL 的旧 Core 二进制会在 `migrate`/`db health` 以 `unknown_head` 或 schema/ACL 漂移 fail-closed；必须同步升级 Core 二进制。跨库恢复只通过同一 saga 的重试/补偿或对账 remediation 前向收敛：先保证 Foundation `DISABLED`，再禁用 Keycloak client；绝不通过回滚数据库或自动 activate 复活旧 mapping。`ProtectedFileSecretSink` 交付的 `0600` 文件不进入数据库；数据库不保存 secret、token 或 admin 口令。

## 0005 Portal session 与 BFF 证据

`0005_portal_session.sql` 只做 additive expand：不修改 0001–0004 的表/数据/约束/函数，不回填、不创建角色、不授予 publisher、不改变 database/schema ACL、数据库角色集合或既有表权限，也不提供 downgrade/drop。它新增：

- `foundation_identity.sessions`：主键 `(tenant_id, session_id)`，`user_id`/`membership_id`/`caller_id`/`client_mapping_id` 以复合外键指向对应 identity 表；`session_epoch`（>=1）、`revision`（>=1）、`state`（`ACTIVE`/`DISABLED`/`REVOKED`）、`not_before`、`valid_until`、`created_at`、`updated_at`、`revoked_at`；CHECK `valid_until > not_before`。BEFORE UPDATE 触发器 `enforce_session_invariants`：绑定列不可改（55000）；`REVOKED` 终态；仅允许 `ACTIVE→DISABLED|REVOKED` 与 `DISABLED→REVOKED`，且进入非 `ACTIVE` 必须 `session_epoch = old.session_epoch + 1 AND revision > old.revision`；同状态更新不得推进 epoch/revision；禁止回到 `ACTIVE`。BEFORE DELETE 触发器拒绝（55000）。
- `foundation_identity.portal_sessions`：主键 `(tenant_id, session_handle_digest)`、`UNIQUE (tenant_id, session_id)` 并回指 `sessions`；保存 `csrf_token`（43 字符 base64url）、`issuer`、`subject_digest`、`client_id`、`token_key_thumbprint`（登录验证 ID token 的 JWKS key RFC 7638 thumbprint）、`id_token`/`access_token`/`refresh_token`（nullable，仅服务端）、token 过期时间、`identity_revision`、`identity_epoch`、`session_epoch`、`created_at`、`last_seen_at`、`expires_at`（`expires_at > created_at`、`last_seen_at >= created_at`）、`state`（`ACTIVE`/`REVOKED`）、`revoked_at`、`revocation_reason`、`updated_at`。BEFORE UPDATE 触发器 `enforce_portal_session_invariants`：绑定列（tenant/session/handle digest/csrf/issuer/subject_digest/client_id/token_key_thumbprint/identity_epoch/session_epoch/created_at/expires_at）不可改（55000）；`ACTIVE→REVOKED` 需要 `revoked_at`；`REVOKED` 终态只允许清空 token 列与更新 `updated_at`。BEFORE DELETE 触发器拒绝（55000）。
- `foundation_identity.portal_login_transactions`：主键 `(tenant_id, state_digest)`；仅保存 `state_digest`/`login_handle_digest`/`nonce_digest`（域分离 `sha256:` 摘要）、`code_verifier`（43..128 unreserved）、`redirect_uri`、`return_to`（`/` 起、非 `//`、无控制字符/反斜杠）、`issuer`、`created_at`、`expires_at`（`expires_at > created_at`）、`consumed_at`。BEFORE UPDATE 触发器禁止修改绑定列并要求 `consumed_at` 只能从 NULL 置一次（单次使用）；BEFORE DELETE 拒绝（55000）。
- `foundation_identity.portal_session_revocations`：主键 `(tenant_id, revocation_id)`、`UNIQUE (tenant_id, session_id, reason_code)`（`reason_code IN ('SESSION_LOGOUT')`）；`state`（`PENDING`/`DONE`/`FAILED`）、`attempts`、`next_attempt_at`、`last_error_code`、`created_at`、`updated_at`、`completed_at`；CHECK `state = 'PENDING' OR completed_at IS NOT NULL`。BEFORE UPDATE 触发器拒绝改身份列、拒绝终态更新、要求 attempts 不倒退与终态带 `completed_at`；BEFORE DELETE 拒绝（55000）。
- `foundation_identity.portal_replay_records`：主键 `(tenant_id, namespace, owner_key)`；`owner_key` 1..512 字节、`binding_digest` 为 `sha256:`、`retain_until`、`created_at`。BEFORE UPDATE 触发器拒绝改身份列并要求替换时 `retain_until` 严格增加；BEFORE DELETE 拒绝（55000）。
- 六个新触发器函数 `enforce_session_invariants`、`enforce_portal_session_invariants`、`enforce_portal_login_transaction_invariants`、`enforce_portal_session_revocation_invariants`、`enforce_portal_replay_record_invariants` 与共用 `forbid_portal_record_delete` 位于 `foundation_identity`，使用美元引号过程体、无动态 SQL，`PUBLIC EXECUTE` 被撤销且只授予 `foundation_core_app`。

五张表全部 `ENABLE` 并 `FORCE ROW LEVEL SECURITY`，`tenant_isolation` 策略要求 `tenant_id = foundation_identity.current_tenant_id()` 且 `WITH CHECK` 同值。app 精确 ACL 为五张表均 `SELECT, INSERT, UPDATE`；无 DELETE/TRUNCATE。`foundation_trust_publisher` 对新表没有任何权限，不新增角色，不修改 database/schema ACL 或其它表权限。`migrations.py` 的 `IDENTITY_TABLES` 追加五表（`APP_IDENTITY_TABLE_PRIVILEGES` 默认授予每表 SELECT/INSERT/UPDATE）；schema 指纹自动覆盖新表/索引/策略/触发器/函数，`db health` 精确校验其 ACL/owner。既有 `FORBIDDEN_TABLES` 断言移除 `sessions` 并注明 T06 基线不创建 session、0005 首次按 Wire `SessionRecord`/设计 §3.2 创建；`delegations`/`policies`/`policy_bundles`/`registrations`/`registration_snapshots`/`approvals`/`approval_cases`/`approval_grants`/`bootstrap_trust_pins` 继续禁止。

升级与兼容：0004 数据库可直接升级到 0005 并保留既有 identity/trust 行，新表初始为空；0005 不提供 downgrade/drop/head 回退。应用 0005 后，只识别 0004 head/表集/ACL 的旧 Core 二进制会在 `migrate`/`db health` 以 `unknown_head` 或 schema/ACL 漂移 fail-closed；必须同步升级 Core 与 Portal BFF/View API 二进制。Portal BFF 的 logout 必须先在同一 Foundation 事务撤销 `sessions`/`portal_sessions` 并写入 `portal_session_revocations`，再经 OIDC RFC 7009 撤销 Keycloak token；撤销失败只更新重试记录与告警，不回滚 Foundation 拒绝、不删除/复活 session 行。

## 0006 Policy compiler 与恢复检查点

`0006_policy_compiler.sql` 只做 additive expand：不修改 0001–0005 的表/数据/约束/函数/触发器/策略，不回填、不创建角色、不授予 `foundation_trust_publisher`，也不提供 downgrade/drop。它新建 `foundation_policy` schema（owner `foundation_migrator`，PUBLIC 无权限）与六张内部表，完整字段、约束与运维语义见 [Foundation Policy 迁移](foundation-policy.md)：

- `rbac_compiler_revisions`：无 tenant 列的全局表，append-only；`compiler_version='rbac-to-policy.v1'`，BEFORE INSERT 触发器在 advisory lock 下要求同 owner/version 的 `compiler_revision` 严格递增。
- `policy_rbac_inputs`、`policy_fragments`、`policy_revisions`、`policy_recovery_checkpoints`：tenant-owned append-only 表；`policy_fragments` 以复合外键绑定 `policy_rbac_inputs`，`policy_revisions` 以外键绑定 `rbac_compiler_revisions`；`policy_heads` 每 scope 一行并以 `(scope_key, policy_revision, content_digest)` 外键绑定 `policy_revisions`。
- `policy_heads` 允许受控 UPDATE：BEFORE UPDATE 触发器强制 `head_revision` 精确 +1、`policy_revision` 精确 +1 或 tombstone 保持（同 `policy_revision` 时 content/compiler/`composition_digest`/`policy_dependencies` 不变）、`rbac_compiler_revision`/`revocation_cursor` 序号/`updated_at` 不回退、scope 与 `recorded_at` 不变；DELETE 拒绝（55000）。`policy_recovery_checkpoints` 的 BEFORE INSERT 触发器在 scope advisory lock 下强制 `checkpoint_revision` 与 `policy_head_revision` 连续、`policy_revision` 连续或 tombstone 保持、scope 不变与 `created_at` 不回退。
- 所有 scope-keyed 表以 CHECK 约束要求 `scope_type`/`tenant_id`/`caller_id`/`scope_key` 自洽并以外键引用 `foundation_identity.tenants`；`head_signatures`/`signatures` 由 `is_jws_array` 检查为 1..16 个唯一 compact JWS。
- 五张 tenant-owned 表启用并强制 RLS，策略 `tenant_scope_visibility` 为 `(scope_type = 'GLOBAL' AND tenant_id IS NULL) OR tenant_id = foundation_identity.current_tenant_id()`；无 tenant 上下文只见/只写 GLOBAL 行，跨 tenant 写入被 `WITH CHECK` 拒绝（42501）。`rbac_compiler_revisions` 为无 tenant 列的全局表，无 RLS。
- app 精确 ACL：`rbac_compiler_revisions`/`policy_rbac_inputs`/`policy_fragments`/`policy_revisions`/`policy_recovery_checkpoints` 为 `SELECT, INSERT`，`policy_heads` 为 `SELECT, INSERT, UPDATE`；`foundation_policy` 内七个函数（`policy_scope_lock_key`/`is_compact_jws`/`is_jws_array`/`enforce_rbac_compiler_revision`/`forbid_policy_fact_mutation`/`guard_policy_head_update`/`enforce_policy_checkpoint_chain`）仅授予 app EXECUTE，PUBLIC 无 EXECUTE；无 DELETE/TRUNCATE、publisher 与 keycloak 无任何权限。`migrations.py` 的 `MANAGED_SCHEMAS` 加入 `foundation_policy`，并登记 `POLICY_TABLES`、`APP_POLICY_TABLE_PRIVILEGES`、`APP_POLICY_EXECUTE_FUNCTIONS` 纳入 health/owner/ACL 精确核验与 schema 指纹。

升级与兼容：0005 数据库可直接升级到 0006 并保留既有 identity/trust 行，新表初始为空；0006 不提供 downgrade/drop/head 回退。应用 0006 后，只识别 0005 head/表集/ACL 的旧 Core 二进制会在 `migrate`/`db health` 以 `unknown_head`、`migration_pending` 或 schema/ACL 漂移 fail-closed；必须同步升级 Core 二进制与 `FOUNDATION_POLICY_*` 配置、0600 签名 key 文件及含 CONTENT/专用 ATTESTATION key 的 TrustBundle。恢复后必须运行 `foundation-policy checkpoint verify` 从持久化 revision/fragments/RBAC inputs 重建冻结 `policy_bundle_compile`/`policy_bundle_provenance_validate` 并核对 head/checkpoint，不得只凭 `policy_revision` 或 compiler 版本重建。

## RLS 与角色

所有 identity 表（含 0003 三张证据表、0004 五张 saga/lease/对账表与 0005 五张 session/portal/replay 表）与 0006 五张 tenant-owned `foundation_policy` 表（`policy_rbac_inputs`/`policy_fragments`/`policy_revisions`/`policy_heads`/`policy_recovery_checkpoints`）启用并强制 RLS；`foundation_policy.rbac_compiler_revisions` 为无 tenant 列的全局 append-only 表，无 RLS。`foundation_identity.current_tenant_id()` 只接受 `foundation.tenant_id` 事务级设置中的合法 tenant；缺失、空值和未知 tenant 返回无可见行，跨 tenant 写入被 `WITH CHECK` 拒绝。`foundation_migrator` 在 `foundation.tenant_id` 事务上下文下同样受策略约束。每个 membership 始终必须引用至少一个 org unit：提交前切换或清空 `foundation.tenant_id` 后，孤立 membership 与删除最后一条 child 仍以 SQLSTATE 23514 失败；并发删除同一 membership 的不同 child 不会留下孤儿行（READ COMMITTED 以 23514、REPEATABLE READ 的序列化冲突以 40001 拒绝）。

`trust_bundles` 与 `trust_heads` 强制 scope 可见性：GLOBAL 对所有上下文可读，TENANT 只对匹配上下文可读。其余 trust 表为全局只读事实。

`foundation_core_app` 无 database/schema/表/函数所有权、无 `BYPASSRLS`、无角色继承或成员关系；获得 identity 当前表的 SELECT/INSERT/UPDATE、0003 三张证据表的 SELECT/INSERT、0004 `work_leases`/`client_sagas` 的 SELECT/INSERT/UPDATE 与 `client_saga_history`/`reconciliation_runs`/`reconciliation_findings` 的 SELECT/INSERT、0005 `sessions`/`portal_sessions`/`portal_login_transactions`/`portal_session_revocations`/`portal_replay_records` 的 SELECT/INSERT/UPDATE、0006 `rbac_compiler_revisions`/`policy_rbac_inputs`/`policy_fragments`/`policy_revisions`/`policy_recovery_checkpoints` 的 SELECT/INSERT 与 `policy_heads` 的 SELECT/INSERT/UPDATE、迁移账本与 trust 表的 SELECT，以及明确授予的 identity/trust/policy 函数 EXECUTE。PUBLIC 的函数 EXECUTE 被显式撤销。它无任何 DELETE、TRUNCATE、schema CREATE 或 `SET ROLE` 权限。`foundation_trust_publisher` 同样无对象所有权、无继承、无 `BYPASSRLS`，只拥有上节列出的 trust 写权限和精确 helper/RLS EXECUTE，不能在 identity 表（含 0004/0005 新表）、`foundation_policy` 各表、迁移账本或 schema 上写/建对象。`foundation_migrator` 是完成 DDL 的最小非 superuser/非 BYPASSRLS 所有者，但发布服务与 `foundation-trust` CLI 拒绝使用它；`foundation_trust_publisher` 也不能运行 `migrate` 或 `db health`。

当前 database 由 `foundation_migrator` 拥有，database ACL 只授予 `foundation_core_app` 与 `foundation_trust_publisher` 的 `CONNECT`（均无 CREATE/TEMP、PUBLIC/其它角色或 grant option）。

## 失败与恢复

迁移必须使用 expand-migrate-contract：先以更高 revision 添加兼容结构或新事实，再迁移数据，最后在兼容窗口结束后另行 contract。修复历史只能追加更高 revision；不得删除或撤销 revision、epoch、head、信任根、撤销事实、迁移账本或旧 key 状态。

回滚代码只能回到仍兼容且未撤销的版本；数据库结构不得通过 downgrade 回到旧形状，恢复也不得复活旧 allow、旧 session/delegation、旧 epoch、旧信任根或已撤销材料。应用 0002、0003、0004、0005 或 0006 后，只识别旧迁移头/旧表集/旧 ACL 的 Core 二进制会被 `migrations.py` 的 head、schema 指纹/table 集与角色 ACL 检查 fail-closed；不得把旧二进制指向已 expand 的库。0003/0004/0005/0006 不回退 head、不删除 receipt/history/outbox、不删除 saga/history/findings/lease 行、不删除 session/portal/login/revocation/replay 行、不删除 compiler revision/RBAC input/fragment/policy revision/head/checkpoint 行、不通过禁用触发器让旧 mapping 或已 REVOKED session 复活；缺陷以前向迁移修复或以旧 head-aware 的停写入口保留只读/health。跨 Core/Keycloak 操作失败时保留真实已提交侧并交由 T08 saga/对账前向收敛，不宣称跨库原子回滚；调度回滚（git revert）只能回到仍兼容 0004 的版本，不能撤销已提交的 mapping 禁用、saga 事实或 Keycloak 禁用。

`db health` 在只读事务中验证账本、head、schema 指纹，以及 `foundation_core_app`、`foundation_migrator`、`foundation_trust_publisher` 三方角色属性/成员关系、当前 database 与四个 managed schema（`foundation_meta`/`foundation_identity`/`foundation_trust`/`foundation_policy`）的所有权、全部表/索引/函数 owner、精确 database/schema/table/function ACL；database ACL 只允许 app 与 publisher 的 `CONNECT`，拒绝 CREATE/TEMP、PUBLIC/其它角色或 grant option，其余额外授权、列级授权和 default ACL 均拒绝。`foundation_core_app` 与 `foundation_migrator` 都可运行 health，但只有配置用户与实际数据库角色一致且三方基线完整时才通过；`foundation_trust_publisher` 不得运行 health，只有 `foundation_migrator` 可运行 migrate。
