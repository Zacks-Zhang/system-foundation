# Foundation Core PostgreSQL 基座

`foundation-core` 是 T06 的内部运维包，只提供 `migrate` 与 `db health` 两个命令。它连接真实 PostgreSQL，以 forward-only SQL 建立 identity/trust 基础结构；不提供 HTTP API、readiness 路由、SDK 类型或生产部署声明。

相关文档：

- [仓库 README](../README.md)
- [隔离测试栈运维](../docs/operations/foundation-core.md)
- [迁移与恢复说明](../docs/migrations/foundation-core.md)
- [Core 工作流](../.github/workflows/core.yml)

## 布局

- `src/foundation_core/config.py`：只从显式环境变量和权限受限的密码文件读取配置，拒绝占位符、明文密码环境变量和隐式 localhost 凭据。
- `src/foundation_core/db.py`：真实 `psycopg` 连接、只读探针与事务级 advisory lock。
- `src/foundation_core/migrations.py`：迁移发现、SHA-256 账本、schema 指纹、角色权限检查和健康检查。
- `migrations/0001_identity_trust_foundation.sql`：identity/trust 首版表、复合 tenant 外键、RLS、信任公钥约束和最小授权。
- `deploy/compose.yaml`：固定 digest 的真实 PostgreSQL 17.12 与 Keycloak 26.8.4 test profile。
- `scripts/ci.sh`：真实栈启动、迁移、负例测试、Keycloak OIDC/JWKS 冒烟和失败即失败的 EXIT 清理。

## 本地验证

使用 Python 3.12.12、uv 0.9.8 和可用的 Docker Compose v2。以下命令从仓库根目录执行；`uv.lock` 必须冻结：

```bash
uv sync --project core --frozen
bash core/scripts/ci.sh --skip-sync
uv run --project core --frozen pytest core/tests/test_config.py
python3 -m py_compile scripts/check_workflow.py tests/scripts/test_check_workflow.py
python3 scripts/check_docs.py
```

`core/scripts/ci.sh` 为每次运行生成临时数据库口令和临时管理员凭据，只写入权限为 `0700` 的临时目录。它使用唯一的 Compose project name，只清理该次运行创建的容器、卷和网络；清理失败会使 CI 非零退出，不执行全局 prune。直接运行时不带 `--skip-sync` 会先执行 `uv sync --project core --frozen`。

`pytest core/tests/test_config.py` 不连接数据库；完整 `core/tests` 必须通过 `ci.sh` 启动真实 PostgreSQL 与 Keycloak，缺失真实组件环境时测试失败而不是跳过或用内存替代。

## Core 进程配置

所有字段都必填，不使用默认口令或隐式 localhost 连接：

| 变量 | 含义 |
| --- | --- |
| `FOUNDATION_DB_HOST` | PostgreSQL 网络主机 |
| `FOUNDATION_DB_PORT` | 1..65535 |
| `FOUNDATION_DB_NAME` | 数据库标识符 |
| `FOUNDATION_DB_USER` | `foundation_migrator` 或 `foundation_core_app` |
| `FOUNDATION_DB_PASSWORD_FILE` | 权限不得向 group/other 开放的普通文件 |
| `FOUNDATION_DB_SSLMODE` | 显式 libpq sslmode allowlist |
| `FOUNDATION_DB_CONNECT_TIMEOUT_SECONDS` | 1..300 秒 |
| `FOUNDATION_DB_STATEMENT_TIMEOUT_MS` | 1..600000 毫秒 |
| `FOUNDATION_MIGRATIONS_DIR` | 只读 SQL 迁移目录 |

`FOUNDATION_DB_PASSWORD` 被禁止。配置对象、异常和 CLI JSON 不输出口令；`.env.example` 只包含不可用占位符，Compose 在占位值替换前由 Core 配置校验拒绝。

## 命令与失败语义

```bash
uv run --project core --frozen foundation-core migrate
uv run --project core --frozen foundation-core db health
```

`migrate` 取得固定的事务级 advisory lock，验证整个已应用前缀的摘要与 schema 指纹，再在同一事务应用待执行迁移。摘要漂移、文件名/序号冲突、空目录、危险 SQL、schema 外 DDL 或任一 SQL 失败均非零退出，不留下部分表或账本行。没有 `downgrade`、`target 0`、`down` 或 `drop` 子命令；破坏性回滚必须拒绝。

`db health` 在只读事务中验证连接、账本摘要、迁移 head、schema 指纹以及 `foundation_migrator`/`foundation_core_app` 的角色权限基线。`foundation_core_app` 无表所有权、无 `BYPASSRLS`、无 DELETE/TRUNCATE/DDL/SET ROLE；identity 表受 tenant RLS 约束，trust 表只读。

## 明确边界

本包不创建 sessions、delegations、policy、registration、approval 表，不保存 `BootstrapTrustPin` 的数据库权威副本，不实现 T07–T15 的 API/worker/Portal，也不提供生产 TLS、KMS/HSM、备份/PITR、HA、发布制品或 GA。Keycloak 冒烟只验证隔离容器的健康、master realm OIDC discovery 和公开 JWKS，不创建 tenant realm、client、role 或 claim，也不把 group/role claim 当作 Foundation 授权。
