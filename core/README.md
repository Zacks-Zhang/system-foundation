# Foundation Core PostgreSQL、内部 Trust 与 Identity 基座

`foundation-core` 是 T06/T09/T07 的内部运维、TrustBundle 发布与身份映射包：`foundation-core` CLI 提供 `migrate` 与 `db health`；内部 `foundation_core.trust*` API 与 `foundation-trust` CLI 提供冻结 Contract 验证、isolated-local Ed25519 受控签名、PostgreSQL 不可变发布/单调 head、完整六字段 pin 校验与 T09 anchor/tombstone 闭包；`foundation_core.identity` 提供真实 Keycloak OIDC/JWKS 验证、稳定 Foundation 身份解析、OrgUnit/membership/mapping 事务与 T08 prepare→evidence→activate 边界。它不提供公开 HTTP API、readiness 路由、SDK 类型、生产密钥托管或生产部署声明。

相关文档：

- [仓库 README](../README.md)
- [隔离测试栈运维](../docs/operations/foundation-core.md)
- [迁移与恢复说明](../docs/migrations/foundation-core.md)
- [TrustBundle 发布、轮换与泄露恢复](../docs/operations/trust-bundles.md)
- [Foundation Trust 内部 API 与 CLI](../docs/api/foundation-trust-internal-api.md)
- [Foundation Trust 迁移](../docs/migrations/foundation-trust.md)
- [隔离发布示例](examples/trust/README.md)
- [Foundation Identity 内部 Python API](../docs/api/foundation-identity-internal-api.md)
- [Foundation Identity 内部服务运维](../docs/operations/foundation-identity.md)
- [Identity token 解析示例](examples/identity/README.md)
- [Core 工作流](../.github/workflows/core.yml)

## 布局

- `src/foundation_core/config.py`：只从显式环境变量和权限受限的密码文件读取配置，拒绝占位符、明文密码环境变量、隐式 localhost 凭据及白名单外的数据库角色。
- `src/foundation_core/db.py`：真实 `psycopg` 连接、只读探针与事务级 advisory lock。
- `src/foundation_core/migrations.py`：迁移发现、SHA-256 账本、schema 指纹、精确 database/schema/表/函数 owner/ACL 检查和安全健康检查。
- `migrations/0001_identity_trust_foundation.sql`：identity/trust 首版表、复合 tenant 外键、RLS、信任材料时间/单调/用途约束和最小授权。
- `migrations/0002_trust_bundle_publisher.sql`：expand-only publisher 最小授权、`PUBLIC EXECUTE` 撤销和 root/key/issuer/proof 不可变/单调防线。
- `migrations/0003_identity_mapping_api.sql`：additive 的幂等 receipt、不可变 history 与事务 outbox，tenant RLS、最小 SELECT/INSERT 和 append-only 防线。
- `src/foundation_core/trust*.py`：内部验证/构造、真实 Ed25519 signer、配置、PostgreSQL repository/service 与 CLI；复用 `foundation-contract`，没有第二套 JCS/digest/JWS 算法。
- `src/foundation_core/identity/`：内部 OIDC 配置/验证、值对象、PostgreSQL repository/service、revision/epoch/CAS/幂等与稳定 PrincipalContext 解析。
- `tests/test_trust_*.py`、`tests/trust_support.py`：真实 Ed25519、PostgreSQL publisher/app、CLI、幂等/CAS/回滚/pin/轮换/泄露恢复正负测试；组件缺失时失败，不 skip。
- `tests/test_identity_*.py`、`tests/identity_support.py`：真实 PostgreSQL 事务/RLS/并发/回滚与真实 Keycloak user/client token、篡改/错 issuer/aud/alg/时间/claims 与示例输出正负测试；缺组件时失败，不 skip。
- `examples/trust/`：只使用 isolated-local 的内部 publish 示例与轮换/泄露边界说明，不包含生产密钥。
- `examples/identity/`：从 stdin 读 token、连接真实 PostgreSQL/JWKS 并只输出 allowlist Principal/digest 的内部示例。
- `deploy/compose.yaml`：固定 digest 的真实 PostgreSQL 17.12 与 Keycloak 26.8.4 test profile。
- `scripts/ci.sh`：真实栈启动、迁移、负例测试、真实 publisher/app Trust 测试、Keycloak user/client token 与 OIDC/JWKS 正负测试和失败即失败的 EXIT/INT/TERM/HUP 清理。

## 本地验证

使用 Python 3.12.12、uv 0.9.8 和可用的 Docker Compose v2。以下命令从仓库根目录执行；`uv.lock` 必须冻结：

```bash
uv sync --project core --frozen
bash core/scripts/ci.sh --skip-sync
uv run --project core --frozen pytest core/tests/test_config.py
python3 -m py_compile scripts/check_workflow.py tests/scripts/test_check_workflow.py
python3 scripts/check_docs.py
```

`core/scripts/ci.sh` 在创建临时目录前注册 EXIT/INT/TERM/HUP trap，为每次运行分别生成 bootstrap、migrator、app、publisher 与 Keycloak 临时口令/文件，只写入权限为 `0700` 的临时目录，publisher `.pw` 文件显式为 `0600`。信号清理分别保留 130/143/129 退出码。它使用唯一的 Compose project name，只清理该次运行创建的容器、卷和网络；down、任一 Docker 残留探针或临时目录删除失败都会使 CI 非零退出，不执行全局 prune。直接运行时不带 `--skip-sync` 会先执行 `uv sync --project core --frozen`。

`pytest core/tests/test_config.py` 与 `test_identity_config.py` 不连接数据库；完整 `core/tests` 必须通过 `ci.sh` 启动真实 PostgreSQL 与 Keycloak。Trust 测试只通过 `foundation_trust_publisher` 真实登录发布、由 `foundation_core_app` 真实只读回读，并生成真实 cryptography Ed25519 签名；Identity 测试通过 `foundation_core_app` 与真实 Keycloak 26.8.4 discovery/JWKS/user 与 client_credentials token 覆盖正负路径，示例只从 stdin 接 token。缺组件、缺临时口令文件或权限错误时测试失败，不 skip、不使用内存库、SQLite 或 fake IdP。

## Core 进程配置

所有字段都必填，不使用默认口令或隐式 localhost 连接：

| 变量 | 含义 |
| --- | --- |
| `FOUNDATION_DB_HOST` | PostgreSQL 网络主机 |
| `FOUNDATION_DB_PORT` | 1..65535 |
| `FOUNDATION_DB_NAME` | 数据库标识符 |
| `FOUNDATION_DB_USER` | `foundation-core` 只允许 `foundation_migrator`/`foundation_core_app`；`foundation-trust` 只允许 `foundation_core_app`/`foundation_trust_publisher` |
| `FOUNDATION_DB_PASSWORD_FILE` | 权限不得向 group/other 开放的普通文件 |
| `FOUNDATION_DB_SSLMODE` | 显式 libpq sslmode allowlist |
| `FOUNDATION_DB_CONNECT_TIMEOUT_SECONDS` | 1..300 秒 |
| `FOUNDATION_DB_STATEMENT_TIMEOUT_MS` | 1..600000 毫秒 |
| `FOUNDATION_MIGRATIONS_DIR` | 只读 SQL 迁移目录 |

`FOUNDATION_DB_PASSWORD` 被禁止。`foundation-core migrate/health` 只接受 `foundation_migrator`/`foundation_core_app`；Trust 发布只接受 `foundation_trust_publisher` 并额外要求 `FOUNDATION_TRUST_READER_PASSWORD_FILE` 指向同一数据库的 app 只读口令，Trust 查询只接受 app。Identity 内部服务只使用 `foundation_core_app`。每次 Trust 操作还必须显式设置 `FOUNDATION_TRUST_PROFILE=isolated-local|production`；`production` 没有 KMS/HSM adapter，因此签署/发布 fail-closed，只有 `isolated-local` 允许 `FileEd25519Signer`。Identity OIDC 以 `FOUNDATION_OIDC_ISSUER`、`FOUNDATION_OIDC_ALLOWED_AUDIENCES` 与有界 discovery/JWKS/cache 参数显式配置，算法仅 RS256，token 不作为 argv/env 配置。配置对象、异常和 CLI JSON 不输出口令、token 或私钥；配置会拒绝明文密码变量、占位符、group/other 可读的密码文件，pin 与私钥文件还必须严格为 `0600`。`.env.example` 是 Compose 测试栈输入，不会被 `foundation-core` 读取；Compose 的 `${VAR:?}` 只检查变量存在且非空，不拒绝 `CHANGE_ME_*`，因此运行前必须替换所有占位口令和端口。

## 命令与失败语义

```bash
uv run --project core --frozen foundation-core migrate
uv run --project core --frozen foundation-core db health
uv run --project core --frozen foundation-trust validate --bundle-file B --pin-file P
uv run --project core --frozen foundation-trust head --trust-domain D --trust-scope GLOBAL
```

`migrate` 只允许安全的 `foundation_migrator` 连接；在执行任何 DDL、advisory lock 或账本创建前，它会同时校验 migrator 与已存在 `foundation_trust_publisher` 的安全基线属性及成员关系。publisher 缺失、`BYPASSRLS`、`CREATEDB`、`INHERIT` 或其它超基线属性会以 `MigrationError` 在持久写入前拒绝，账号、schema 与迁移账本均无残留。预检通过后，它取得固定事务级 advisory lock，验证整个已应用前缀的摘要与 schema 指纹，再在同一事务应用待执行迁移。摘要漂移、文件名/序号冲突、空目录、危险 SQL 或任一 SQL 失败均非零退出，不留下部分表或账本行：扫描器拒绝顶层事务控制及别名（`BEGIN`、`START TRANSACTION`、`COMMIT`、`END`、`ROLLBACK`、`ABORT`、`SAVEPOINT`、`RELEASE`、`PREPARE TRANSACTION`）、非美元引号过程体与破坏性语句，按 `standard_conforming_strings` 开/关两种字符串语义扫描，并支持 `$é$...$é$` 等 Unicode dollar tag 且检查其过程体；先按 PostgreSQL 规则消费可含 `$` 的完整未引号标识符，`foo$tag$` 不会被误判为 dollar quote，后续顶层事务控制与真正的 dollar quote、Unicode tag、相邻引号仍按规则检查；dollar 过程体逐层检查任意嵌套内容，注释与单/双引号字符串中的 dollar 文本保持惰性。美元过程体无条件拒绝动态 `EXECUTE`；顶层 `EXECUTE` 只允许 `CREATE TRIGGER` 的 `EXECUTE FUNCTION/PROCEDURE` 与 `GRANT`/`REVOKE EXECUTE ON FUNCTION(S)`。没有 `downgrade`、`target 0`、`down` 或 `drop` 子命令；破坏性回滚必须拒绝。

`db health` 在只读事务中验证连接、账本摘要、迁移 head、schema 指纹，app/migrator/publisher 三方角色属性与成员关系、当前 database 与 managed schema/表/索引/函数所有权，以及精确 database/schema/table/function ACL。当前 database 由 `foundation_migrator` 拥有，database ACL 只允许 app 与 publisher CONNECT，拒绝 CREATE/TEMP、PUBLIC/其它角色或 grant option。额外权限、列级授权、default ACL、函数 `PUBLIC EXECUTE` 或缺失的精确 publisher helper 授权都会失败。app 无表所有权、无 `BYPASSRLS`、无 trust 写/ DELETE/TRUNCATE/DDL/SET ROLE；publisher 也无对象所有权/继承/`BYPASSRLS`，只拥有 0002 的精确 trust 写权限，不能写 identity/迁移账本、删除信任事实或运行 migrate/health。identity 表受 tenant RLS 约束，trust 表对 app 只读。

`trust_bundles`/`trust_heads` 的 revision 校验与 root usages/signing key 的用途校验必须在 READ COMMITTED 事务中运行；REPEATABLE READ 或 SERIALIZABLE 的固定快照无法在等待 advisory lock 后刷新，因此这些写路径以 SQLSTATE 40001 fail-closed 拒绝（Core 默认及合法路径为 READ COMMITTED）。当候选 root usages 是持久集合的严格子集时，repository 在同一事务先更新 key 再收窄 root；新增、不变、扩展或超集先 root 后 keys；混合替换集合不按子集路径放行，仍由既有 trigger fail-closed 并回滚整笔事务。0002 另保证 root/key 身份与公钥不可原地替换、revision 不退、同 revision 元数据不可改、REVOKED 进入不可修改终态、proof 不更新/删除且 root/key/issuer 不可删除；`trust_heads` 删除继续返回 55000。

内部 Trust 入口的完整命令、环境变量、返回值与错误分类见 [Foundation Trust 内部 API 与 CLI](../docs/api/foundation-trust-internal-api.md)。正常轮换的双签/证明、`RETIRING` 重叠期、退役、幂等/CAS、旧根泄露必须带外更换完整 pin，以及清理步骤见 [TrustBundle 运维](../docs/operations/trust-bundles.md)；示例只使用 isolated-local 文件密钥并在结束后清理，见 [Trust 示例](examples/trust/README.md)。

Identity 内部入口没有新增 CLI 或 HTTP 路由。`CommandContext`、`OidcTokenVerifier`、`IdentityService`、`MutationResult`、`ResolvedPrincipal` 与 T08 evidence/activate 边界见 [Foundation Identity 内部 Python API](../docs/api/foundation-identity-internal-api.md)；每个 `IdentityService` 实例必须显式绑定一个 `expected_issuer`，缺省时解析与启用都 fail-closed；activate 还必须显式配置匹配的 `expected_config_digest` 与 `trusted_evidence_observers` allowlist，evidence observer 未命中即拒绝。运行配置、窗口/revision/epoch、禁用与清理步骤见 [Foundation Identity 运维](../docs/operations/foundation-identity.md)。

## 明确边界

本包不创建 sessions、delegations、policy、registration、approval 表，不保存 `BootstrapTrustPin` 的数据库权威副本，不提供公开 Trust/Identity HTTP、BFF/session、OpenAPI 或 bootstrap，也不实现 T08 Keycloak Admin API/saga/对账、T10/T15 的 API/worker/Portal、生产 TLS、KMS/HSM、远程签名/托管、备份/PITR、HA、完整 bootstrap、生产 OTel/UI、发布制品或 GA。旧根泄露但尚未 `REVOKED` 时无法由密码学材料自动识别，`ACTIVE`/`RETIRING` 状态也不等于泄露证据；发现或怀疑泄露必须由受控部署停止旧 signer、带外替换完整六字段 pin 并推进撤销。T09 闭包拒绝把 `REVOKED` root 作为 pin anchor 或新 rotation 成员，并要求每个非 `REVOKED` root 都由 pin/非撤销链锚定，未锚定 `REVOKED` tombstone 只在其全部 key 已 `REVOKED` 时保留；新 pin 仍可验证含该 tombstone 的 bundle。app 的 `foundation.tenant_id` 只控制 RLS 可见性，不是调用者认证授权。T07 的 OrgUnit 状态变化只推进 Foundation revision/epoch；通用旧根泄露后的全系统 epoch 联动、Keycloak client saga/对账与运行时 Admin API 调用仍为 UNCOVERED。真实 Keycloak 测试 fixture 可以创建隔离 realm/client/user；运行时代码只验证标准 discovery/JWKS/token，不调用 Admin API，也不把 group/role claim 当作 Foundation 授权。
