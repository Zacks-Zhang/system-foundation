# Foundation Core 隔离测试栈运维

本文描述 T06 的真实 PostgreSQL/Keycloak 隔离测试栈。它不构成生产部署、备份、PITR、HA、TLS、KMS/HSM 或 GA 说明。代码入口见 [core/README.md](../../core/README.md)，迁移语义见 [Foundation Core 迁移说明](../migrations/foundation-core.md)。

## 组件与边界

| 组件 | 固定 OCI index | 用途 |
| --- | --- | --- |
| PostgreSQL | `docker.io/library/postgres:17.12@sha256:00bac32e99d4924150fa2a55aa5ae7ef0cea493b04f9484af55219ca20152a57` | `foundation_core` 与 `foundation_keycloak` 两个独立数据库 |
| Keycloak | `quay.io/keycloak/keycloak:26.8.4@sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165` | `start-dev` 真实服务、健康检查、OIDC discovery 与公开 JWKS |

Compose 使用 `test` profile 和 `internal: true` 的 `core-internal` 网络承载 PostgreSQL/Keycloak 间通信。Docker 不会为仅连接 internal 网络的容器发布宿主端口，因此每个服务另接一个单服务边界网络；边界网络关闭 IP masquerade 与 ICC，只用于把 PostgreSQL、Keycloak HTTP 与 Keycloak management 端口发布到 `127.0.0.1`。只有 PostgreSQL 使用命名数据卷；卷名由唯一 Compose project name 派生，不共享固定全局卷。

PostgreSQL 初始化脚本创建三个无继承、无 `BYPASSRLS` 的登录角色：

- `foundation_migrator`：拥有 `foundation_core`，执行 DDL migration。
- `foundation_core_app`：无表所有权，只能按迁移授权访问 `foundation_core`，不能连接 `foundation_keycloak`。
- `foundation_keycloak`：拥有 `foundation_keycloak`，不能连接 `foundation_core`。

Core 与 Keycloak 跨库操作没有分布式事务。T06 不假定原子回滚；T08 的 saga/对账负责后续一致性。

## 变量与秘密

`core/deploy/.env.example` 只包含变量名和 `CHANGE_ME_...` 占位符，不含可用口令。Compose 要求以下值在运行进程中显式存在：

- `FOUNDATION_BOOTSTRAP_PASSWORD`
- `FOUNDATION_CORE_MIGRATOR_PASSWORD`
- `FOUNDATION_CORE_APP_PASSWORD`
- `FOUNDATION_KEYCLOAK_DB_PASSWORD`
- `KEYCLOAK_BOOTSTRAP_ADMIN_USERNAME`、`KEYCLOAK_BOOTSTRAP_ADMIN_PASSWORD`
- `FOUNDATION_POSTGRES_PORT`、`FOUNDATION_KEYCLOAK_HTTP_PORT`、`FOUNDATION_KEYCLOAK_MANAGEMENT_PORT`

这些是 Compose 测试栈输入。Core CLI 使用单独的 `FOUNDATION_DB_*` 与 `FOUNDATION_DB_PASSWORD_FILE` 契约，拒绝明文 `FOUNDATION_DB_PASSWORD`。`core/scripts/ci.sh` 每次运行用安全随机源生成临时值，仅写入权限为 `0700` 的临时目录并在 EXIT trap 中删除；不会把值写入仓库、命令参数或证据。

## 启动、健康与停止

推荐入口：

```bash
uv sync --project core --frozen
bash core/scripts/ci.sh --skip-sync
```

脚本依次校验 `docker compose config --quiet` 与 JSON 输出中的镜像 digest、test profile、loopback 发布、internal 网络、命名卷、健康检查和分库角色；随后执行固定组件 `pull`、`up --detach --wait --wait-timeout 180`、migrate、健康检查、真实 PostgreSQL 负例测试和 Keycloak health/OIDC discovery/JWKS 冒烟。

PostgreSQL 健康检查使用 `pg_isready`。Keycloak 镜像不依赖 curl/wget；健康检查使用镜像已有 `/usr/bin/bash` 的 `/dev/tcp` 请求 management 端口 `9000` 的 `/health/ready`，并要求返回 `200 OK`。OIDC 检查访问 HTTP 端口 `8080` 的 `/realms/master/.well-known/openid-configuration`，再读取其 `jwks_uri`；断言只返回公开 RSA key，不含私钥参数。

手动调试同一栈时，必须使用唯一的 `-p <project>` 和 `--profile test`，并在结束时对该 project 精确执行：

```bash
docker compose -p <unique-project> -f core/deploy/compose.yaml --profile test \
  down --volumes --remove-orphans
```

禁止 `docker system prune`、全局 volume prune 或按宽泛名称删除容器/卷。`ci.sh` 的清理同时检查该 Compose project 标签下的容器、卷和网络；即使测试成功，只要清理命令失败或仍有残留，整个 job 也失败。

## 角色与网络隔离验证

真实测试确认：

- `foundation_core_app` 在合法 tenant 上下文下可读写 identity 表、只读 trust 表；空上下文和伪造 tenant 看不到行；跨 tenant 复合外键失败。
- app 角色的 DELETE、TRUNCATE、DDL 与 `SET ROLE foundation_migrator` 均被拒绝。
- `foundation_keycloak` 不能连接 `foundation_core`，`foundation_core_app` 不能连接 `foundation_keycloak`。
- 测试结束删除本次临时测试数据库；栈退出删除本次 Compose project 的容器与卷。

## UNCOVERED

Keycloak 以 `start-dev` 运行，仅证明真实隔离组件、数据库连接和 master realm 发现/JWKS。生产 TLS、hostname/代理、HA、备份/PITR、凭据轮换与 secret manager、tenant realm/client/role/claim、身份 mapping API、saga/对账、TrustBundle 发布/KMS、Portal/BFF、Policy/Fence/Permit、Collector、生产制品、部署与 GA 均不在 T06 实现范围。
