# Foundation Identity 内部解析示例

`resolve_token.py` 演示 T07 内部 Python 路径：从标准输入读取一个真实 Keycloak access token，经 discovery/JWKS 验签后在真实 Foundation PostgreSQL 中解析稳定 `PrincipalContext`。它不启动 HTTP 服务，不调用 Keycloak Admin API，也不接受命令行或环境变量中的 token。

示例只输出允许字段：`principal`、`principal_digest`、`identity_revision`、`identity_epoch`、`org_units` 与 `external_subject_digest`。原始 token、外部 subject、JWKS、数据库口令和异常详情不会写入 stdout/stderr。

## 前提

- 只使用 `foundation_core_app` 数据库配置；`FOUNDATION_DB_*` 按 [Core 配置](../../README.md#core-进程配置) 提供，令牌或口令只经权限受限文件读取。
- 按 [Foundation Identity 运维](../../../docs/operations/foundation-identity.md) 配置 `FOUNDATION_OIDC_ISSUER`、`FOUNDATION_OIDC_ALLOWED_AUDIENCES` 与必要的 discovery/JWKS/cache 参数，并让 JWKS 端点同源可用。
- 部署可同时用 `FOUNDATION_OIDC_ALLOWED_CLIENT_IDS` 显式约束允许的 `azp`；即使省略，Foundation client mapping 仍按 `verified_identity.client_id` 查找并拒绝未启用或错绑 client。
- 部署必须先写入并验证启用的 caller、client mapping 与目标用户映射/membership/OrgUnit；T08 的 `prepare → evidence → activate` 边界不得绕过。
- 该示例不是生产认证入口。tenant scope、actor kind 与可选 membership 必须来自受信调用上下文；示例通过明确的非秘密环境变量传递，不接受 token claim 自报。

## 运行

把 token 放入只读、权限受限的临时文件，避免进入 argv、shell 历史或日志：

```bash
export FOUNDATION_IDENTITY_TENANT_ID=tenant-a
export FOUNDATION_IDENTITY_AUDIENCE=foundation-api
export FOUNDATION_IDENTITY_ACTOR_KIND=END_USER
export FOUNDATION_IDENTITY_MEMBERSHIP_ID=membership-primary

uv run --project core --frozen python core/examples/identity/resolve_token.py \
  < /run/secrets/foundation-access-token
```

`FOUNDATION_IDENTITY_ACTOR_KIND` 取 `CALLER_ONLY` 或 `END_USER`。仅当受信入口已经明确选择 membership 时设置 `FOUNDATION_IDENTITY_MEMBERSHIP_ID`；同用户有多个有效 membership 且未选择时，服务必须 fail-closed。

示例把 `FOUNDATION_OIDC_ISSUER` 显式绑定到 `IdentityService(expected_issuer=...)`。服务实例缺省或携带不同 expected issuer 时，`resolve_principal` 必须拒绝；不得用一个 tenant/client mapping 服务实例解析另一 issuer 的 token。

成功时 stdout 只有一行稳定 JSON。失败时进程非零退出，stderr 只含固定的 `status=error` 与内部 `code`；不会回显输入 token 或错误原文。

## 真实组件验证与清理

`core/tests/test_identity_example.py` 只在 `core/scripts/ci.sh` 启动的真实 PostgreSQL 17.12 与 Keycloak 26.8.4 栈中运行本脚本：正例使用真实签名 token，负例覆盖缺失 token、未映射/禁用组织和输出泄露探针。测试不 skip，也不用 SQLite、内存身份库或 fake IdP。

临时 token、Keycloak admin 凭据、数据库口令、uv cache 和 Python 安装目录由任务专属临时树承载。完成后只对本次 Compose project 精确清理容器、卷、网络，并删除临时树；固定 digest 镜像可保留，不得执行全局 prune。
