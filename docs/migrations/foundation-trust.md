# Foundation Trust 迁移与恢复

本文描述 `core/migrations/0002_trust_bundle_publisher.sql` 对 `foundation_trust` 的 expand 语义、最小权限角色和前向恢复边界。它属于内部 Python/CLI 切片；不新增公开 HTTP API、Wire schema 或错误码，也不实现生产 KMS/HSM。通用迁移账本与 schema 指纹规则见 [Foundation Core 迁移与恢复](foundation-core.md)。

## 应用前提与顺序

1. 固定基线已包含 `0001_identity_trust_foundation.sql`，`foundation_meta.schema_migrations` 的已应用前缀与 SHA-256 完整一致。
2. 部署 bootstrap 已创建 `foundation_trust_publisher` 登录角色：`LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS`；口令只在创建时由受保护的临时输入写入 PostgreSQL，不进入仓库、prompt 历史、环境变量快照或迁移 SQL。
3. `foundation_core` 仍由 `foundation_migrator` 拥有；bootstrap 只授予 app 与 publisher `CONNECT`。`foundation_keycloak` 不向二者授予连接。
4. 只有 `foundation_migrator` 运行 `foundation-core migrate`。取得迁移 advisory lock 与创建迁移账本之前，migrator 连接会先核验 migrator 与 publisher 的安全属性/成员关系；publisher 缺失或具有 `SUPERUSER`、`CREATEDB`、`INHERIT`、`BYPASSRLS` 等超基线属性时直接 `MigrationError`，不产生 schema/ledger 写入。预检通过后，每次 migrate 仍在单一事务中取得迁移 advisory lock，验证前缀、指纹后在事务内执行 0002；任何一步失败都不留下部分 grant、函数或触发器。

## 角色与 ACL

0002 不创建角色、不设置或读取口令、不保存 `BootstrapTrustPin`。它对已存在的 publisher 授予：

- `foundation_identity`、`foundation_trust` schema `USAGE`；
- `trust_roots`、`signing_keys`、`issuer_trusts` 的 `SELECT`、`INSERT`、`UPDATE`；
- `root_rotation_proofs`、`trust_bundles` 的 `SELECT`、`INSERT`；
- `trust_heads` 的 `SELECT`、`INSERT`、`UPDATE`；
- 六个 0001 纯校验/锁函数的精确 `EXECUTE`，以及 tenant RLS 所需的 `foundation_identity.current_tenant_id()`。

它不授予 DELETE、TRUNCATE、schema CREATE、列级权限、default ACL、identity 表 DML 或 grant option。0002 新建的 guard trigger 函数不向调用者开放；迁移末尾明确撤销受管 trust schema 中函数的 `PUBLIC EXECUTE`，只保留既有 app 授权和 publisher 所需精确授权。`foundation_core_app` 继续只能读 trust 表，可继续写 identity 表，不能写 trust 事实。

`foundation_core_app`、`foundation_trust_publisher` 都无对象所有权、无角色成员关系、无 `BYPASSRLS`。`foundation_migrator` 保有对象所有权，但发布服务和 `foundation-trust` CLI 拒绝用 migrator 发布；publisher 也不能运行 `migrate` 或 `db health`。`migrations.py` 对三方角色属性、成员关系、database/schema/table/function/default ACL 与列级授权做精确只读核验，任何额外权限或缺失权限均 fail-closed。

## 数据库不变量

0002 保留 0001 已建立的 bundle 不可变、head 单调、用途/时间/RLS 约束，并追加：

- root 的 `trust_domain`、`root_id` 与 `public_key_jwk` 不可改；signing key 的 `trust_domain`、`kid`、`root_id`、`issuer` 与 `public_key_jwk` 不可改；issuer trust 的 `trust_domain` 与 `issuer` 不可改。域是主键的一部分，跨域同名记录互不覆盖。
- `root_revision`/`key_revision` 不得回退；同一 revision 下任何 root/key 元数据变化会被拒绝，受控变化必须写更高 revision，并由发布事务推进对应 bundle/head revision。
- root、signing key、issuer trust 一旦 `REVOKED` 就进入不可修改的终态：不能恢复为其它状态，也不能以更高 revision/新元数据原地改写。
- root、signing key、issuer trust 行不可删除；`root_rotation_proofs` 是 append-only，禁止 UPDATE 与 DELETE。`trust_bundles` 仍不可 UPDATE/DELETE；`trust_heads` 仍只允许向当前 scope 最高 bundle revision 严格前进，不能删除或改绑 scope。

这些触发器是数据库层最后防线，不替代服务层对冻结 `foundation_contract` 的 canonical bytes、digest、Ed25519 签名、时间窗、完整六字段 pin、rotation 链和 expected-head CAS 校验。数据库也不自动检测旧根是否泄露、不生成 pin、不自动推进 `identity_epoch`。

## 前向恢复与回滚

0002 是 expand-only migration，没有 down、drop 或数据回填。应用后不得：

- 删除 0002 账本行、降低 schema head、修改 0001/0002 原始 SQL 或手工撤销关键约束/授权来让旧二进制继续运行；
- 删除 bundle、proof、root、key、issuer 或已撤销事实，或把 REVOKED 改回 ACTIVE；
- 删除或重建 `BootstrapTrustPin` 的数据库副本，因为该副本从未存在且不应存在。

应用 0002 后，旧 T06 二进制不识别新 migration head、publisher ACL 与新 schema 指纹，会 fail-closed。发生发布缺陷时应停止 CLI/发布器与健康写入入口，保留兼容的只读查询面；通过新的更高序号迁移或新版本代码前向修复。若需停用发布，仅撤销或停用部署侧 publisher 凭据/入口，同时保留 0002 兼容的 migrate、health 与只读访问能力；不要降级 schema。

数据库恢复后不能仅因行存在就宣告 READY：必须用显式保护的完整 pin、最高已知 revision/epoch 与当前时间重验 head、canonical bytes、签名、rotation 链、pin anchor/tombstone 闭包及被撤销状态。旧根泄露但尚未撤销时无法自动识别；只能按运维手册带外更换完整六字段 pin，使用新受信材料发布更高 revision 并撤销旧材料。撤销后旧 pin 不能锚定该 bundle，新 pin 仍可验证保留的合法 `REVOKED` tombstone；T09 不自动更新 pin 或 `identity_epoch`，该联动仍由 T07/T15 联合路径验收。

## 清理与未覆盖

真实隔离 CI 的 publisher 口令只存在权限为 `0600` 的临时文件中，由唯一 Compose project 驱动；退出时删除临时目录，并按标签精确清理该次运行的容器、卷与网络，不执行全局 prune。数据库行、proof 与撤销事实不得作为临时资源清理。

生产 KMS/HSM、密钥托管/销毁、远程 signer 审计、公开 HTTP 管理面、TLS、HA、PITR/灾备、生产部署、完整 bootstrap 响应与 GA 均未由本迁移覆盖。
