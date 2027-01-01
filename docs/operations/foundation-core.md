# Foundation Core 隔离测试栈运维

本文描述 T06/T09/T07/T08 的共同真实 PostgreSQL/Keycloak 隔离测试栈。它不构成生产部署、备份、PITR、HA、TLS、KMS/HSM 或 GA 说明。代码入口见 [core/README.md](../../core/README.md)，迁移语义见 [Foundation Core 迁移说明](../migrations/foundation-core.md)，TrustBundle 受控发布、轮换与旧根泄露步骤见 [TrustBundle 运维](trust-bundles.md)，身份映射配置与失败处理见 [Foundation Identity 运维](foundation-identity.md)，T08 saga/lease/对账运维见 [Foundation Identity Saga 运维](foundation-identity-saga.md)，FP-02 S1 Policy 编译/签名/provenance/恢复运维见 [Foundation Policy 运维](foundation-policy.md)。

## 组件与边界

| 组件 | 固定 OCI index | 用途 |
| --- | --- | --- |
| PostgreSQL | `docker.io/library/postgres:17.12@sha256:00bac32e99d4924150fa2a55aa5ae7ef0cea493b04f9484af55219ca20152a57` | `foundation_core` 与 `foundation_keycloak` 两个独立数据库 |
| Keycloak | `quay.io/keycloak/keycloak:26.8.4@sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165` | `start-dev` 真实服务、健康检查、OIDC discovery/公开 JWKS，以及测试 fixture 创建的隔离 realm/client/user、每 tenant 最小权限 Admin service-account client（含 `kc-admin-api` scope）与真实 user/client_credentials token |

Compose 使用 `test` profile 和 `internal: true` 的 `core-internal` 网络承载 PostgreSQL/Keycloak 间通信。Docker 不会为仅连接 internal 网络的容器发布宿主端口，因此每个服务另接一个单服务边界网络；边界网络关闭 IP masquerade 与 ICC，只用于把 PostgreSQL、Keycloak HTTP 与 Keycloak management 端口发布到 `127.0.0.1`。只有 PostgreSQL 使用命名数据卷；卷名由唯一 Compose project name 派生，不共享固定全局卷。

PostgreSQL 初始化脚本创建四个无继承、无 `BYPASSRLS` 的登录角色：

- `foundation_migrator`：拥有 `foundation_core`，执行 DDL migration。
- `foundation_core_app`：无表所有权，只能按迁移授权访问 `foundation_core`，不能连接 `foundation_keycloak`；T07 IdentityService 与 T08 `identity_saga` 只使用该角色，0003 的 receipt/history/outbox 与 0004 的 `client_saga_history`/`reconciliation_runs`/`reconciliation_findings` 对其仅授予 SELECT/INSERT；0004 的 `work_leases`/`client_sagas` 授予 SELECT/INSERT/UPDATE；0006 `foundation_policy` 的 `rbac_compiler_revisions`/`policy_rbac_inputs`/`policy_fragments`/`policy_revisions`/`policy_recovery_checkpoints` 授予 SELECT/INSERT，`policy_heads` 授予 SELECT/INSERT/UPDATE。
- `foundation_trust_publisher`：无对象所有权，只可按 0002 精确授权写 trust 事实并读取所需内部表；不能写 identity/迁移账本、删除信任事实或连接 `foundation_keycloak`；0004、0005 与 0006 不授予其任何新权限。
- `foundation_keycloak`：拥有 `foundation_keycloak`，不能连接 `foundation_core`。

Core 与 Keycloak 跨库操作没有分布式事务。T06 不假定原子回滚；T07 的 client mapping 只创建 DISABLED，并只凭结构化回读 evidence 启用；T08 的 saga 通过持久 stage、真实回读、`work_leases` fencing 与补偿前向收敛，对账只追加 findings 与幂等 DISABLE remediation，不宣称跨库原子回滚。

## 变量与秘密

`core/deploy/.env.example` 只包含变量名和 `CHANGE_ME_...` 占位符，不含可用口令。Compose 的 `${VAR:?}` 只检查以下变量在运行进程中显式存在且非空，不识别或拒绝 `CHANGE_ME_*`；启动前必须替换全部占位口令和端口：

- `FOUNDATION_BOOTSTRAP_PASSWORD`
- `FOUNDATION_CORE_MIGRATOR_PASSWORD`
- `FOUNDATION_CORE_APP_PASSWORD`
- `FOUNDATION_CORE_TRUST_PUBLISHER_PASSWORD`
- `FOUNDATION_KEYCLOAK_DB_PASSWORD`
- `KEYCLOAK_BOOTSTRAP_ADMIN_USERNAME`、`KEYCLOAK_BOOTSTRAP_ADMIN_PASSWORD`
- `FOUNDATION_POSTGRES_PORT`、`FOUNDATION_KEYCLOAK_HTTP_PORT`、`FOUNDATION_KEYCLOAK_MANAGEMENT_PORT`

这些是 Compose 测试栈输入，不会被 `foundation-core` 读取。Core migration/health CLI 使用单独的 `FOUNDATION_DB_*` 与 `FOUNDATION_DB_PASSWORD_FILE` 契约，配置入口只允许 `foundation_migrator`/`foundation_core_app`；Trust 运行时只允许 `foundation_core_app`（只读）或 `foundation_trust_publisher`（发布），并由独立 `FOUNDATION_TRUST_READER_PASSWORD_FILE` 提供只读回验的 app 口令，拒绝明文 `FOUNDATION_DB_PASSWORD` 与自身配置值/密码文件中的占位符。Identity 运行时只使用 `foundation_core_app`，OIDC issuer/audience/discovery/JWKS/cache 由单独显式变量配置；token 只经 stdin 或受控调用内存传入。Saga 运行时额外要求 `FOUNDATION_SAGA_PROFILE` 与 `FOUNDATION_SAGA_SCOPE_CONFIG_FILE`（每 tenant 的 Admin client/secret 文件、issuer/realm、operator caller、observer 与有界 lease/retry/超时/分页参数），只使用 `foundation_core_app`，scope 文件与配置对象不输出 secret/token；每 tenant 独立最小权限 Admin client 与 secret 文件放在权限受限位置。Policy 运行时（`foundation_core.policy` 与 `foundation-policy` CLI）除 DB 配置外必须显式设置 `FOUNDATION_POLICY_PROFILE`、`FOUNDATION_POLICY_TRUST_DOMAIN`、`FOUNDATION_POLICY_COMPILER_OWNER`/`VERSION=rbac-to-policy.v1`/`REVISION`，`isolated-local` 还需独立的 CONTENT 与 ATTESTATION 0600 PKCS#8 signer key 文件与 kid（`production` 禁止本地文件 signer 且 compile/publish fail-closed），DB 角色只允许 `foundation_core_app`，配置对象与 JSON 输出不输出口令或私钥。`core/scripts/ci.sh` 为 bootstrap、migrator、app、publisher 与 Keycloak 分别生成随机值或口令文件，全部位于权限 `0700` 的临时目录且 `.pw` 文件为 `0600`；在创建临时目录前注册 EXIT/INT/TERM/HUP trap（兼容 macOS Bash 3.2），退出时删除；信号退出保留 130/143/129，不会把值写入仓库、命令参数或证据。

## 启动、健康与停止

推荐入口：

```bash
uv sync --project core --frozen
bash core/scripts/ci.sh --skip-sync
```

第一阶段，脚本校验 `docker compose config --quiet` 与 JSON 输出中的镜像 digest、test profile、loopback 发布、internal 网络、命名卷和健康检查；这些拓扑断言不包含数据库角色/隔离测试。第二阶段，脚本执行固定组件 `pull`、`up --detach --wait --wait-timeout 180` 与 migrate，随后运行的 pytest 在真实 PostgreSQL 中验证分库角色、精确 owner/ACL、RLS、0001→0006 迁移与 trust/identity/saga/portal/policy 事实负例、publisher 真实登录发布和 app 只读回读，并用真实 Ed25519 覆盖签名、pin、轮换与泄露恢复边界；同时用真实 Keycloak 26.8.4 discovery/JWKS 与 user/client_credentials token 覆盖 T07 OIDC、映射、事务与 stdin 示例正负路径，以及 T08 Admin REST（专用最小权限 service-account client、403/401 负例、真实 client 生命周期与真实 token 经 T07 解析/拒绝）、0004 lease/fencing、每步失败注入、双 worker 竞争、旧 owner 晚写、drift 对账、CLI/示例与泄漏扫描。测试 fixture 可以经 bootstrap admin 创建隔离 realm/client/user/最小权限 Admin client 并在测试内模拟 drift；T07 运行时不调用 Admin API，T08 运行时只经受控 Admin REST 管理本 tenant client，不调用 DELETE。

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
- T08 追加验证 0004 五表 RLS ENABLE+FORCE、app 精确 3 张可变表 SELECT/INSERT/UPDATE 与 2 张 append-only 表 SELECT/INSERT、publisher 无新权限/PUBLIC 无 EXECUTE、触发器拒绝 fencing 回退/身份列变更/终态更新/删除（55000）、lease 到期以严格 +1 fencing 接管、旧 owner 晚写 `lease_lost` 零效果、0003→0004 升级保留既有行且旧二进制 `unknown_head` fail-closed、固定 26.8.4 下 Admin client 缺角色/scope 403/401 与 mapper `userinfo.token.claim=false` 归一化、真实 CREATE/ROTATE/DISABLE 与真实 token 解析/拒绝、每步失败注入/补偿/预算/超期/重启、对账四类 finding/幂等 generation/传输失败零 finding/单飞与跨 tenant RLS 隔离、CLI/示例 allowlist 输出及 secret/token 泄漏扫描。
- T10 追加验证 0005 五表 `sessions`/`portal_sessions`/`portal_login_transactions`/`portal_session_revocations`/`portal_replay_records` 的 tenant RLS ENABLE+FORCE、app 精确 SELECT/INSERT/UPDATE、publisher 无新权限/PUBLIC 无 EXECUTE、触发器拒绝 session 回退/epoch 或 revision 不推进/核心绑定列变更/login transaction 二次消费/终态撤销更新/删除（55000）、portal session 终态清 token 允许、replay 记录过期前拒绝替换与更大 `retain_until` 原子替换、0004→0005 升级保留既有行且旧二进制 `unknown_head` fail-closed；Portal BFF/View API 本身位于 `portal/bff` 而非 core 包，见 [Portal BFF 运维](portal-bff.md)。
- FP-02 S1 追加验证 0006 `foundation_policy` 六表：`rbac_compiler_revisions` 为无 tenant 列的全局 append-only 表（同 owner/version revision 严格递增），其余五表 RLS ENABLE+FORCE 且 `tenant_scope_visibility` 只允许 GLOBAL 或匹配 tenant 行；app 对五张 append-only 表仅 SELECT/INSERT、`policy_heads` SELECT/INSERT/UPDATE、七函数精确 EXECUTE、publisher/ PUBLIC 无权限；触发器拒绝 append-only 更新/删除（55000）、head revision 跳级/同 revision 改内容/compiler/依赖/cursor 或 `updated_at` 回退、checkpoint 链不连续或 tombstone 改内容、scope_key 与 scope 列不一致（23514）及跨 tenant RLS 写入（42501）；0005→0006 升级保留既有行且旧二进制 `unknown_head`/`migration_pending` fail-closed。Policy 正负测试覆盖冻结 18-op 编排与确定性、GLOBAL DENY 优先（`policy_decision` 对拍）、跨 tenant 零泄漏、审批提升原子拒绝且零副作用、空组合与畸形输入 fail-closed、CONTENT/ATTESTATION 签名用途隔离与篡改、compiler provenance/head 单调、并发单赢家与幂等重放、恢复重建与 head/checkpoint/revision/fragment/RBAC input 篡改拒绝。
- `foundation_trust_publisher` 通过真实独立口令登录后，可在 READ COMMITTED 事务内插入/受控更新 trust 事实并推进 head；不能 DELETE/TRUNCATE/DDL、写 identity 或迁移账本、授予权限、`SET ROLE`，也不能运行 migrate/health。app 的 tenant setting 仅用于 RLS 行可见性，不是用户、调用者或 OIDC 身份认证授权。
- app 角色的 DELETE、TRUNCATE、DDL 与 `SET ROLE foundation_migrator` 均被拒绝；health 还会拒绝错误 owner、PUBLIC/其它角色或额外权限、grant option、列级授权和 default ACL。
- `foundation_keycloak` 不能连接 `foundation_core`；`foundation_core_app` 与 `foundation_trust_publisher` 不能连接 `foundation_keycloak`。
- 测试结束删除本次临时测试数据库；栈退出删除本次 Compose project 的容器与卷。

## UNCOVERED

Keycloak 以 `start-dev` 运行，只证明固定版本真实隔离组件和协议边界。T07/T08/T09 提供内部 Python/CLI/示例、真实 Ed25519 与 OIDC/JWKS、PostgreSQL 事务/lease/fencing、受控 Admin REST 内部 saga 与对账、真实组件测试和运维文档；它们不提供生产 KMS/HSM、远程签名、生产 secret manager/凭据托管、公开 Identity/Trust HTTP 管理面、TLS、HA、备份/PITR、完整 bootstrap、真实 Foundation API/worker 进程装配、通用旧根泄露后的 `identity_epoch` 联动、Registration/Sync/PolicyAttestation/Fence/Permit、Collector、生产制品、部署或 GA；Policy 仅实现内部编译/合成/签名/provenance/恢复切片（无 HTTP、无 Registration/撤销/快照/attestation，生产 KMS 与 SDK 互操作 UNCOVERED）；Portal BFF/session（T10）位于独立 `portal/bff` 包并提供 `0005_portal_session.sql` 迁移，不属于 core 包内部 API，见 [Portal BFF 运维](portal-bff.md)。
