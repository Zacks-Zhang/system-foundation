# Foundation Core 隔离测试栈运维

本文描述 T06/T09/T07 的共同真实 PostgreSQL/Keycloak 隔离测试栈。它不构成生产部署、备份、PITR、HA、TLS、KMS/HSM 或 GA 说明。代码入口见 [core/README.md](../../core/README.md)，迁移语义见 [Foundation Core 迁移说明](../migrations/foundation-core.md)，TrustBundle 受控发布、轮换与旧根泄露步骤见 [TrustBundle 运维](trust-bundles.md)，身份映射配置与失败处理见 [Foundation Identity 运维](foundation-identity.md)。

## 组件与边界

| 组件 | 固定 OCI index | 用途 |
| --- | --- | --- |
| PostgreSQL | `docker.io/library/postgres:17.12@sha256:00bac32e99d4924150fa2a55aa5ae7ef0cea493b04f9484af55219ca20152a57` | `foundation_core` 与 `foundation_keycloak` 两个独立数据库 |
| Keycloak | `quay.io/keycloak/keycloak:26.8.4@sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165` | `start-dev` 真实服务、健康检查、OIDC discovery/公开 JWKS，以及测试 fixture 创建的隔离 realm/client/user 与真实 user/client_credentials token |

Compose 使用 `test` profile 和 `internal: true` 的 `core-internal` 网络承载 PostgreSQL/Keycloak 间通信。Docker 不会为仅连接 internal 网络的容器发布宿主端口，因此每个服务另接一个单服务边界网络；边界网络关闭 IP masquerade 与 ICC，只用于把 PostgreSQL、Keycloak HTTP 与 Keycloak management 端口发布到 `127.0.0.1`。只有 PostgreSQL 使用命名数据卷；卷名由唯一 Compose project name 派生，不共享固定全局卷。

PostgreSQL 初始化脚本创建四个无继承、无 `BYPASSRLS` 的登录角色：

- `foundation_migrator`：拥有 `foundation_core`，执行 DDL migration。
- `foundation_core_app`：无表所有权，只能按迁移授权访问 `foundation_core`，不能连接 `foundation_keycloak`；T07 IdentityService 只使用该角色，0003 的 receipt/history/outbox 对其仅授予 SELECT/INSERT。
- `foundation_trust_publisher`：无对象所有权，只可按 0002 精确授权写 trust 事实并读取所需内部表；不能写 identity/迁移账本、删除信任事实或连接 `foundation_keycloak`。
- `foundation_keycloak`：拥有 `foundation_keycloak`，不能连接 `foundation_core`。

Core 与 Keycloak 跨库操作没有分布式事务。T06 不假定原子回滚；T07 的 client mapping 只创建 DISABLED，并只凭结构化回读 evidence 启用；T08 的 saga/对账负责后续外部一致性。

## 变量与秘密

`core/deploy/.env.example` 只包含变量名和 `CHANGE_ME_...` 占位符，不含可用口令。Compose 的 `${VAR:?}` 只检查以下变量在运行进程中显式存在且非空，不识别或拒绝 `CHANGE_ME_*`；启动前必须替换全部占位口令和端口：

- `FOUNDATION_BOOTSTRAP_PASSWORD`
- `FOUNDATION_CORE_MIGRATOR_PASSWORD`
- `FOUNDATION_CORE_APP_PASSWORD`
- `FOUNDATION_CORE_TRUST_PUBLISHER_PASSWORD`
- `FOUNDATION_KEYCLOAK_DB_PASSWORD`
- `KEYCLOAK_BOOTSTRAP_ADMIN_USERNAME`、`KEYCLOAK_BOOTSTRAP_ADMIN_PASSWORD`
- `FOUNDATION_POSTGRES_PORT`、`FOUNDATION_KEYCLOAK_HTTP_PORT`、`FOUNDATION_KEYCLOAK_MANAGEMENT_PORT`

这些是 Compose 测试栈输入，不会被 `foundation-core` 读取。Core migration/health CLI 使用单独的 `FOUNDATION_DB_*` 与 `FOUNDATION_DB_PASSWORD_FILE` 契约，配置入口只允许 `foundation_migrator`/`foundation_core_app`；Trust 运行时只允许 `foundation_core_app`（只读）或 `foundation_trust_publisher`（发布），并由独立 `FOUNDATION_TRUST_READER_PASSWORD_FILE` 提供只读回验的 app 口令，拒绝明文 `FOUNDATION_DB_PASSWORD` 与自身配置值/密码文件中的占位符。Identity 运行时只使用 `foundation_core_app`，OIDC issuer/audience/discovery/JWKS/cache 由单独显式变量配置；token 只经 stdin 或受控调用内存传入。`core/scripts/ci.sh` 为 bootstrap、migrator、app、publisher 与 Keycloak 分别生成随机值或口令文件，全部位于权限 `0700` 的临时目录且 `.pw` 文件为 `0600`；在创建临时目录前注册 EXIT/INT/TERM/HUP trap（兼容 macOS Bash 3.2），退出时删除；信号退出保留 130/143/129，不会把值写入仓库、命令参数或证据。

## 启动、健康与停止

推荐入口：

```bash
uv sync --project core --frozen
bash core/scripts/ci.sh --skip-sync
```

第一阶段，脚本校验 `docker compose config --quiet` 与 JSON 输出中的镜像 digest、test profile、loopback 发布、internal 网络、命名卷和健康检查；这些拓扑断言不包含数据库角色/隔离测试。第二阶段，脚本执行固定组件 `pull`、`up --detach --wait --wait-timeout 180` 与 migrate，随后运行的 pytest 在真实 PostgreSQL 中验证分库角色、精确 owner/ACL、RLS、0001→0003 迁移与 trust/identity 事实负例、publisher 真实登录发布和 app 只读回读，并用真实 Ed25519 覆盖签名、pin、轮换与泄露恢复边界；同时用真实 Keycloak 26.8.4 discovery/JWKS 与 user/client_credentials token 覆盖 T07 OIDC、映射、事务与 stdin 示例正负路径。测试 fixture 可以经 Admin REST 创建隔离 realm/client/user；生产运行时不得调用 Admin API。

PostgreSQL 健康检查使用 `pg_isready`。Keycloak 镜像不依赖 curl/wget；健康检查使用镜像已有 `/usr/bin/bash` 的 `/dev/tcp` 请求 management 端口 `9000` 的 `/health/ready`，并要求返回 `200 OK`。OIDC 检查访问 HTTP 端口 `8080` 的 `/realms/master/.well-known/openid-configuration`，再读取其 `jwks_uri`；断言只返回公开 RSA key，不含私钥参数。

手动调试同一栈时，必须使用唯一的 `-p <project>` 和 `--profile test`，并在结束时对该 project 精确执行：

```bash
docker compose -p <unique-project> -f core/deploy/compose.yaml --profile test \
  down --volumes --remove-orphans
```

禁止 `docker system prune`、全局 volume prune 或按宽泛名称删除容器/卷。`ci.sh` 的清理分别检查该 Compose project 标签下的容器、卷和网络，并分别收集每个探针的退出码；即使测试成功，只要 down、任一探针命令或临时目录删除失败，或者仍有残留资源，整个 job 也失败并保留已输出的资源 ID。

## 角色与网络隔离验证

真实测试确认：

- `foundation_core_app` 在合法 tenant 上下文下可读写 identity 表、只读 trust 表；空上下文和伪造 tenant 看不到行；跨 tenant 复合外键失败；`workloads` 与 `external_identity_mappings` 也有真实往返和 RLS 覆盖。
- T07 追加验证 0003 `command_receipts`/`identity_record_history`/`identity_outbox` 的 tenant RLS、app 精确 SELECT/INSERT、UPDATE/DELETE 不可变拒绝、同命令幂等重放/异 digest 冲突、CAS/uint64/epoch、事务失败无部分 head/outbox、多 membership fail-closed、单 service expected issuer 绑定与 evidence observer 显式 allowlist，以及真实 Keycloak token 的签名、issuer、audience、算法、时间、client/azp、ID token、外部 key/未知 kid 拒绝和 claims 不授权。
- `foundation_trust_publisher` 通过真实独立口令登录后，可在 READ COMMITTED 事务内插入/受控更新 trust 事实并推进 head；不能 DELETE/TRUNCATE/DDL、写 identity 或迁移账本、授予权限、`SET ROLE`，也不能运行 migrate/health。app 的 tenant setting 仅用于 RLS 行可见性，不是用户、调用者或 OIDC 身份认证授权。
- app 角色的 DELETE、TRUNCATE、DDL 与 `SET ROLE foundation_migrator` 均被拒绝；health 还会拒绝错误 owner、PUBLIC/其它角色或额外权限、grant option、列级授权和 default ACL。
- `foundation_keycloak` 不能连接 `foundation_core`；`foundation_core_app` 与 `foundation_trust_publisher` 不能连接 `foundation_keycloak`。
- 测试结束删除本次临时测试数据库；栈退出删除本次 Compose project 的容器与卷。

## UNCOVERED

Keycloak 以 `start-dev` 运行，只证明固定版本真实隔离组件和协议边界。T07/T09 提供内部 Python/CLI/示例、真实 Ed25519 与 OIDC/JWKS、PostgreSQL 公开回读/事务和运维文档；它们不提供生产 KMS/HSM、远程签名、公开 Identity/Trust HTTP 管理面、BFF/session、TLS、HA、备份/PITR、完整 bootstrap、T08 Keycloak client saga/对账、通用旧根泄露后的 `identity_epoch` 联动、Portal、Policy/Fence/Permit、Collector、生产制品、部署或 GA。
