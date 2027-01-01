# system-foundation

system-foundation 是 omni-agent 的公共底座仓库，包含组织与鉴权、日志与审计，以及业务模块强制接入使用的 Foundation SDK。Foundation 不承载知识库、模型、Agent 等具体业务概念。

> 当前交付在 S01–S07 之上新增 S08 HTTP / Event / Audit / Usage / Compatibility 领域契约与三端参考语义：共 109 个 schema（S08 新增 8 个对象）、13 个向量制品（12 个可运行向量文件共 619 条，含 S08 80 条；另 1 个 Policy inventory 92 条）与 18 个 Policy operation。S08 完整 OpenAPI 与 RFC 9457 Problem、显式审计 allowlist/redaction、精确十进制 Usage、CloudEvent 连续性及兼容拒绝规则由三端共享；真实 HTTP、Collector、生产投递与 GA 仍为 UNCOVERED。

T05 最终门禁在固定制品上核对 112 个对象/语义 ID、123/109/13/1 catalog 库存、619=166/453 双语言向量、S05-06 的 18 operation/314 case/534 fixture，以及 wheel、sdist、npm tarball 对全部 12 类向量的隔离执行。三制品还各执行 296 条公共 Policy case；另外 18 条依赖 harness 控制项的 case 必须显式排除并保留冻结/推进时钟控制。报告 schema 为 `7.0.0`，分别记录 machine identity、generation profile、provenance digest 与逐文件哈希。

## 当前内容

- [设计索引](docs/design/foundation/README.md)：强制依赖、产品矩阵、交付顺序和工程工作包。
- [Foundation 平台设计](docs/design/foundation/platform-design.md)：身份组织、策略、审批、审计观测、Portal、存储与部署。
- [Foundation SDK 设计](docs/design/foundation/sdk-design.md)：Python、TypeScript Node/Web 的公共 API、运行时和发布契约。
- [Wire Contract 与兼容性](docs/design/foundation/wire-contract.md)：跨进程、跨语言的 schema、签名、摘要、事件、错误和兼容规则。
- [契约工具](contract/README.md)：从 Wire 机器块生成 catalog、109 份 closed schema、13 份向量、完整第 10 章 OpenAPI 与 123 个 artifacts，并提供 S02–S08 参考语义。
- [Python SDK](sdks/python/README.md)：Python 3.12 的生成类型，RegistrationFacts、Manifest/Resource/Action/URN、身份上下文和 S04 调用绑定公共 API，Ed25519 JWS 签名/验签和 Problem 能力；FS-02 切片（T13）另提供进程内 `IdentityVerifier`（显式有界 OIDC RS256/JWKS + 注入 mapping + ActorAssertion）、`ContextFactory`（create/verify/attenuate）与经 `ReplayStore` port 的异步持久 `runtime.ReplayGuard`。
- [TypeScript SDK](sdks/typescript/README.md)：Node.js 的生成类型，RegistrationFacts、Manifest/Resource/Action/URN、身份上下文和 S04 调用绑定公共 API，Ed25519 JWS 签名/验签和 Problem 能力；FS-02 加性语言中立 `prepareContextEnvelopeSigning`/`parseJson` 导出与 §5.1.2 DataScope 衰减补齐；当前不包含 Web 运行时。
- [Node SDK Runtime](sdks/node/README.md)：`@foundation/sdk-node` 的六状态 Runtime、完整 BootstrapTrustPin、effective_now、注入式 ports、FS-02 `IdentityVerifier`/`TrustBundleMaterial`/`ContextFactory`/异步持久 `ReplayGuard` 公共 API 与 Node CI；只读复用 `@foundation/sdk-core`，真实 Core/IdP 与 GA 仍为 UNCOVERED。
- [Foundation Core 基座](core/README.md)：真实 PostgreSQL 17.12 迁移/健康内部 CLI、T09 内部 TrustBundle 验证/受控 Ed25519 签名/不可变发布、T07 内部 Keycloak OIDC/JWKS→稳定身份解析与 OrgUnit/membership/mapping 事务、T08 内部 `foundation_core.identity_saga` 与 `foundation-saga` CLI（真实 Keycloak 26.8.4 Admin REST client CREATE/ROTATE/DISABLE 可恢复 saga、drift 对账、数据库 lease/fencing、0004 additive 迁移）、T10 additive `0005_portal_session.sql`、FP-02 S1 内部 `foundation_core.policy` 与 `foundation-policy` CLI（RBAC 编译/完整合成/`EffectiveActionDescriptor`/`PolicyHead`/`PolicyBundle` 签名/compiler provenance/恢复检查点）及 additive `0006_policy_compiler.sql`、最小权限角色、隔离测试栈和独立 `core` 工作流；不包含公开 Trust/Identity/Policy HTTP、生产 KMS/HSM、生产凭据托管、Foundation API/worker 进程装配或生产部署。
- [Foundation API 与 Foundation worker](api/README.md)：T15/OP316 的最小真实进程装配——`foundation-api` 仅提供冻结 `POST /v1/foundation/sessions/{session_id}:revoke`（OpenAPI 闭合 `{"request":{}}`/`{"status":"ok"}`）与非 Wire 运维 `/healthz`/`/readyz`，复用 T07 `OidcTokenVerifier` + 部署 allowlist + `IdentityService.resolve_principal(CALLER_ONLY)`、`command_receipts` 幂等与 0005 session 表；`foundation-worker` 包装 T08 saga `run`/`reconcile`；不新增 migration、角色、Compose 服务、Wire/OpenAPI 或 `/capabilities`。
- [联合集成包](integration/README.md)：T15 真实组件联合验收——真实 PostgreSQL 17.12 + Keycloak 26.8.4 上启动两个 API、两个 worker、两个 BFF、真实 View API 与 Python/Node 双 SDK 消费者，覆盖身份子集、跨语言/跨实例 replay、故障注入、组件/镜像/DB/配置/commit 记录与零残留清理；`integration/scripts/ci.sh` 与 `.github/workflows/integration.yml`（非 required check）。
- [Portal BFF 与 Portal View API](portal/bff/README.md)：T10 真实 Portal BFF session 与签名 Context 调用切片——真实 Keycloak 26.8.4 Authorization Code + PKCE S256 登录、opaque `__Host-portal_session` 服务端 session（PostgreSQL `0005_portal_session.sql`）、每会话同步令牌 CSRF + Origin/Referer（SameSite-only 写请求负例失败）、logout 先撤销 Foundation session 再经 OIDC RFC 7009 撤销 Keycloak token（失败持久重试告警且不回滚 Foundation 拒绝）、`BFF_SESSION` ActorAssertion→`ContextFactory` 签名 Context 调用与 Portal View API `ContextFactory.verify`+`RequestBinding`+`ReplayGuard`/`PgReplayStore` 当前性检查、关闭白名单视图代理/聚合；浏览器不持有 bearer/token。接口见 [Portal BFF API](docs/api/portal-bff.md)，配置/撤销重试/清理见 [Portal BFF 运维](docs/operations/portal-bff.md)；复用只读 SDK 且不修改冻结 Wire/OpenAPI/公共 API，不是公开 Foundation API。
- [L0 conformance](conformance/README.md)：按 catalog source/operation 路由，比较 Python、TypeScript 与 source expected 三方结果，验证 FC/FS-00 的 112 对象覆盖、全部 12 类运行向量和 wheel/sdist/npm tarball 隔离安装。
- [Contract 1.0 迁移与兼容说明](docs/migrations/foundation-contract-1.0.md)：RegistrationFacts、S02–S04 与 S05 机器契约、S05-06 的无机器契约变更说明、无数据迁移的前提和未覆盖边界。

当前 Wire 原始文件 SHA-256 为 `sha256:7844c6563836140a625b80ba031e0502ea06d56237ec1eb9581c56910e6f9bed`；显式 125 个机器块的 machine identity 为 `sha256:a36bd137eac6e9ec0f1c249a6e38bc86030c9099acacd730666c8dfd34fbc9e3`，与 prose 及原始文件字节分离。generation profile digest 为 `sha256:eae6266e15837ab6234aaa6108087a73657cd670247e2174907f9f6ea98ae45d`，独立 provenance digest 为 `sha256:a23e6603a0da24bcd84f491ca20de71a6be7dcb0543c0f037a36a546f85aa508`，catalog 文件 SHA-256 为 `sha256:f46f2483944267e63d5a074e6941e576f4aafdbbe19b61e30a5d73ed8b8411ff`，OpenAPI SHA-256 为 `sha256:d8d7f1a72cf84296b02f7115211aa21c7c12edbc2cc442532f3e645d7892ae65`，Policy inventory 向量 SHA-256 为 `sha256:0268671d6af831ed133ea05a4a88fe18002fca83f7dc67e27699a092b98b9b15`；catalog/schema/vector 版本为 `0.10.0`，Contract generator 为 `0.8.0`，Python/TypeScript generator 为 `0.6.0`，Contract `1.0` 与 `min_reader_minor=0` 不变。旧 `catalog_digest`/整文身份无别名、双字段或 fallback。

按当前机器源复算，13 个向量制品由十二份可运行文件共 619 条（166 accepted / 453 rejected）和一份 Policy inventory 92 条（32 accepted / 60 rejected）组成；运行文件中 S08 覆盖 80 条（26 accepted / 54 rejected），S07 覆盖 46 条（18 accepted / 28 rejected），不计作 callable 实现。S08 向量由 Contract、Python SDK 与 TypeScript SDK 的同一冻结语义执行；真实 HTTP、Collector、生产投递、网络副作用与完整 SDK 仍为 UNCOVERED。

F3（OP447）在 Wire 机器块 `catalog.s04.v1.features` 登记 `policy-ast-v1` 与 `policy-rbac-v1`（五项按字母序）。Contract、Python SDK 与 TypeScript SDK 的规则 feature 闭合推导据此加入 marker：`rule_origin == "ROLE_BINDING"` 推导 `policy-rbac-v1`，`conditions` 或 `data_scope` 非 null 时再推导 `policy-ast-v1`，`DIRECT` 规则推导集合不变；含 RBAC 规则的 fragment 与 bundle 因此可以通过闭合检查并进入 bundle 编译与验证。OP451 已将三端 S05-03 编译器与 S05-04 闭合检查统一到同一规则来源推导：`ROLE_BINDING` 从 `conditions` 与 `data_scope.expression` 中的 `RESOURCE_ATTRIBUTE`/`RESOURCE_INSTANCE` 推导 `resource-attributes-v1`/`resource-instance-digest-v1`，与 marker 及 DataScope `required_features` 合并、去重并按 canonical 顺序输出；`DIRECT` 规则不变。

F1（OP448）使 Wire prose、机器块与 generated schema 的数组顺序标记一致：`PolicyRule` 的 `module_ids` 与 `required_features` 为唯一且拒绝重复值（`unique=true`、`SORT_AND_REJECT_DUPLICATE_VALUES`），不再去重；`actions`、`resource_types`、`module_ids`、`required_features` 等六个数组无序，声明顺序不影响 digest，test-only 清单的分类计数为 4 个 `ORDERED_PRESERVE` 与 22 个 `UNORDERED_SORT`。三端产品实现本就排序并在公共入口经 generated schema `uniqueItems=true` 拒绝重复，产品行为不变。

S03 继续覆盖稳定 `principal_digest`、完整 `execution_context_digest`、ActorAssertion 验签后 reference 单向合成、ExternalSubject 与 DelegationGrant root→leaf 结构衰减；session、delegation 和角色变化不能改变 principal，issuer、实际 key thumbprint、assertion digest/reference 错绑和委托扩权、断链均拒绝。S02 继续固定 Manifest namespace/event/风险/审批边界，T01 继续固定 Manifest 四态与只有双方 ACTIVE 可执行。以上范围只证明当前契约、双语言公共消费者和三个隔离安装制品的 L0 行为，不构成真实服务、生产互操作或准入证明。

当前未发布正式版本。Python 和 TypeScript 命令构建的是本地产物，TypeScript 包仍标记为 `private`。T06/T09/T07/T08 已提供真实固定 digest PostgreSQL/Keycloak 隔离栈、内部 Core migration/health、内部 TrustBundle 发布/pin/轮换/泄露恢复边界、内部 OIDC→稳定 PrincipalContext 身份映射/OrgUnit/membership 边界，以及真实 Keycloak Admin REST 驱动的内部 client mapping saga、drift 对账与数据库 lease/fencing；它们不是公开 Foundation API/worker 进程装配或生产部署。FS-02 Python 切片（T13）提供进程内 `IdentityVerifier`、`ContextFactory` 与异步持久 `runtime.ReplayGuard`，复用 S03/S04/FS-00/FS-01 原语，并以真实加密、loopback JWKS 与 SQLite 持久 test store 覆盖正负例；其 OIDC 生产 HTTP/TLS 适配器、真实 Core/Keycloak mapping、生产持久 ReplayStore、KMS/HSM 与 PEP/Decision 仍为 UNCOVERED。真实 ContextEnvelope/AsyncRecord JWS 验签与 S07 参考状态机已实现；生产 TrustBundle 托管/KMS/HSM、完整正向 bootstrap、当前 workload key/registration 状态、Fence primary、Flowable、Approval/Grant/Permit 持久事务、provider exactly-once、生产 HTTP/MCP/WebSocket、真实生产 IdP/Foundation API、持久 Replay/Nonce 及其跨实例与灾备语义、`registration_revision` 首次分配值及并发/恢复分配规则、完整 L2/L3、部署、安全、性能、供应链发布、生产准入和 GA 仍为 **UNCOVERED**。有界 `PolicyExpr`/DataScope 语义已在 S05-02 实现并由 test-only oracle 覆盖，生产缩权语义与真实执行仍为 UNCOVERED；独立 `SERVER_SESSION` principal 形态也未在本片提供。

## 工具链与安装

本地验证使用 Python 3.12.12、Node.js 22.22.0 和 uv 0.9.8。以下命令均从仓库根目录执行；Python 依赖使用各项目的 `uv.lock`，TypeScript 依赖使用 `package-lock.json`。Policy oracle 还要求所在平台支持 OS sandbox：macOS 使用系统 `sandbox-exec`；Linux 使用 `bubblewrap=0.9.0-1build1`，支持普通 0755 + 可用 user namespace，或非 `nosuid` 挂载上的 root-owned 4755 setuid 模式，CI 采用并检查后者。完整 Linux conformance 测试还要求 `cc` 与 CI 固定的 `liburing-dev=2.5-1build1`，用于实际证明 io_uring 网络旁路被 seccomp 拒绝；缺少这些编译依赖时测试必须失败。缺少工具、所需权限模式或隔离能力时 oracle 在运行 case 前失败，不会退回非沙箱执行。

```bash
uv sync --project contract --frozen
uv sync --project sdks/python --frozen
uv sync --project conformance --frozen
uv sync --project core --frozen
npm ci --prefix sdks/typescript
```

这些命令安装开发和验证环境，不代表 SDK 已发布。Contract 与 Python SDK 的 wheel/sdist 可实际构建到操作系统临时目录：

```bash
uv build --project contract --out-dir "$(mktemp -d)"
uv build --project sdks/python --out-dir "$(mktemp -d)"
```

`foundation-contract` 的 wheel 将 `contract/generated` 映射为安装包资源，正常安装的 sdist 也携带同一生成源并从该源构建带资源的 wheel；安装后不依赖仓库 cwd 或 `PYTHONPATH`。TypeScript 的构建和真实 tarball 隔离安装检查见下文；三种制品的独立安装及签名/验签由 conformance 入口统一验证。

## 本地文档验证

文档检查器使用 `requirements-docs.txt` 中固定版本的 PyYAML；校验脚本的回归测试使用同一文件中固定版本的 pytest 及其传递依赖。在仓库根目录创建隔离环境并执行检查：

```bash
uv venv --python 3.12.12 --seed --clear .venv
.venv/bin/python -m pip install --disable-pip-version-check --no-cache-dir --requirement requirements-docs.txt
.venv/bin/python scripts/check_workflow.py
.venv/bin/python scripts/check_docs.py
.venv/bin/python -m py_compile scripts/check_docs.py scripts/check_workflow.py
.venv/bin/python -m pytest tests/scripts/test_check_docs.py tests/scripts/test_check_workflow.py -q
```

这些步骤检查工作流结构、必需文档、本地链接、代码围栏、尾随空格、设计稿占位符和验证脚本语法，并运行文档检查器与工作流校验器回归。`test_check_docs.py` 覆盖仓库位于被排除目录名的父路径下仍检查真实内容、仓库内相对路径排除、0 个候选文件 fail-closed、参数错误退出码 2，以及既有文档失败路径。CI 在隔离 runner 中安装同一固定版本依赖并执行相同脚本。

## 契约验证

契约项目使用 `contract/uv.lock` 固定直接和间接依赖及 hash。在仓库根目录执行：

```bash
uv sync --project contract --frozen
uv run --project contract --frozen foundation-contract generate --source docs/design/foundation/wire-contract.md --output contract/generated --provenance-output contract/provenance/wire-source.json
uv run --project contract --frozen foundation-contract generate --source docs/design/foundation/wire-contract.md --output contract/generated --provenance-output contract/provenance/wire-source.json --check
uv run --project contract --frozen foundation-contract validate --catalog contract/generated/catalog.json --source docs/design/foundation/wire-contract.md --provenance contract/provenance/wire-source.json
uv run --project contract --frozen pytest contract/tests
```

Wire Markdown 的顶层精确 `foundation-contract` 机器块是唯一机器输入；`contract/generated` 是语义生成树，`contract/provenance/wire-source.json` 是独立、非语义的 prose provenance sidecar。生成器不改写 Wire，也不把 prose、原始文件哈希或 provenance 放进语义制品。`--check` 分别报告 semantic artifact drift 与 provenance drift：纯 prose/format-only 变异只报告 provenance drift，机器事实变化才报告 semantic artifact drift。Workload 与 RegistrationFacts canonical bytes/digest、四态读取和仅 ACTIVE 执行、RFC 8785、重复键、domain separator、版本/feature、S04 scope/request/async/replay/nonce 和 Problem 的正负语义测试均由该项目执行，`scripts/check_docs.py` 不再维护另一套近似实现。

完整 OpenAPI 包含 109 个共享 components 与第 10 章 28 条实际路径；三端当前阶段（`CURRENT_STAGE="S05-06"`）的 18 个 Policy callable operation 继续由 registry 的 `stage_allowlists["S05-06"]` 派生。Wire 机器块 registry 的 `current_stage` 仍为 `S05-01`，`public_router_allowlist` 为空，不是三端 callable operation 集合。全部 components 与路径通过 OpenAPI/Draft 2020-12 校验；真实 HTTP/MCP/WebSocket、Collector、Policy 与 Fence 服务仍为 UNCOVERED。

## Python SDK 验证与构建

```bash
uv sync --project sdks/python --frozen
uv run --project sdks/python --frozen foundation-sdk-generate --catalog contract/generated/catalog.json --check
uv run --project sdks/python --frozen pytest sdks/python/tests
uv run --project sdks/python --frozen python sdks/python/examples/registration-facts.py
uv run --project sdks/python --frozen python sdks/python/examples/manifest.py
uv run --project sdks/python --frozen python sdks/python/examples/identity-context.py
uv run --project sdks/python --frozen python sdks/python/examples/context-envelope.py
uv run --project sdks/python --frozen python sdks/python/examples/fs02-identity-context.py
uv build --project sdks/python --out-dir "$(mktemp -d)"
```

测试包含真实 wheel/sdist 构建和归档内容检查；`foundation-sdk-generate` 的 `--catalog` 为必填参数。需要更新生成物时，先执行同一命令并去掉 `--check`，随后再运行上述检查。`sdks/python/examples/fs02-identity-context.py` 是离线 FS-02 示例：它用运行期生成的 RSA-2048 与 Ed25519 密钥签名真实 token/assertion/TrustBundle/Envelope，演示 OIDC+映射、ActorAssertion、create/verify/attenuate 与 ReplayGuard 正负例，不输出私钥或原始凭证；生产 HTTP/TLS JWKS 适配器、Core/Keycloak 映射、生产持久 ReplayStore、KMS/HSM、PEP/Decision、HTTP/MCP/WS 与 L2/L3/GA 仍为 UNCOVERED。

## TypeScript SDK 验证与构建

```bash
npm ci --prefix sdks/typescript
npm run generate:check --prefix sdks/typescript
npm run typecheck --prefix sdks/typescript
npm test --prefix sdks/typescript
npm run build --prefix sdks/typescript
node sdks/typescript/examples/registration-facts.mjs
node sdks/typescript/examples/manifest.mjs
node sdks/typescript/examples/identity-context.mjs
node sdks/typescript/examples/context-envelope.mjs
node sdks/typescript/scripts/check-package.mjs
```

最后一个命令构建 npm tarball，在空目录安装并执行签名/验签，检查生产文件、依赖和导出边界。

## Node SDK Runtime 验证与构建

先只读安装并构建 `@foundation/sdk-core`，再验证 `@foundation/sdk-node` 的锁文件依赖、类型、测试、构建、离线示例与包清单：

```bash
npm ci --prefix sdks/typescript
npm run build --prefix sdks/typescript
npm ci --prefix sdks/node
npm run typecheck --prefix sdks/node
npm test --prefix sdks/node
npm run build --prefix sdks/node
node sdks/node/examples/runtime-bootstrap.mjs
node sdks/node/examples/fs02-identity-context.mjs
npm pack ./sdks/node --dry-run
```

FS-02 测试（`sdks/node/test/runtime/*.test.mjs`）使用 `test_only` 且无私钥的真实 Ed25519/RSA fixtures（`sdks/node/test/fixtures/fs02/`）、真实 loopback HTTP JWKS 端点、任务临时目录中的原子文件 test ReplayStore（跨实例/重启/跨进程共享，非生产实现）与冻结 `context.envelope.*` 向量回归；`fs02-identity-context.mjs` 为离线示例（ActorAssertion/JWKS 验签、create/verify/attenuate、ReplayGuard 正负例，无 secret）。sdk-core 的加性导出在 `conformance/isolation.py` 的 `NODE_EXPORTS` 中精确追加 `prepareContextEnvelopeSigning` 与 `parseJson`（未改其它 conformance 逻辑）；`bash conformance/check-isolation.sh --policy-stage S05-06` 与 `pytest conformance/tests/test_isolation.py` 覆盖该门禁。

独立 `.github/workflows/sdk-node.yml` 在 Node 22.22.0 上执行同一序列；它不改变 `main` 的 contract、python、typescript、conformance、docs 五项必需检查与平台保护。真实 IdP/Core（含 FS-02 的 T15 联合验收）、生产 KMS、完整正向 bootstrap、Collector、完整 L2/L3、部署与 GA 仍为 UNCOVERED。

## Foundation Core 基座验证

T06/T09/T07/T08 的内部 Core CLI/API 连接真实 PostgreSQL 运行 migration/health、TrustBundle 与身份映射事务，`foundation_core.identity` 使用真实 Keycloak 26.8.4 discovery/JWKS 与 user/client token 验证 OIDC→稳定 PrincipalContext；`foundation_core.identity_saga` 与 `foundation-saga` 使用真实 Keycloak 26.8.4 Admin REST（每 tenant 独立最小权限 service-account client）与 PostgreSQL 0004 lease/fencing 执行 client mapping CREATE/ROTATE/DISABLE saga、drift 对账与 `0600` 受保护 secret 文件交付。独立 `core` 工作流在 Ubuntu 24.04 上启动固定 digest 的 PostgreSQL 17.12 与 Keycloak 26.8.4，不替代或改写既有五项必需检查：

```bash
uv sync --project core --frozen
bash core/scripts/ci.sh --skip-sync
uv run --project core --frozen pytest core/tests/test_config.py
python3 -m py_compile scripts/check_workflow.py tests/scripts/test_check_workflow.py
python3 scripts/check_docs.py
```

`core/scripts/ci.sh` 验证 Compose digest/test profile/internal 网络/loopback 端口/命名卷、空库与重入迁移、摘要漂移、事务失败、并发 migrate、破坏性回滚拒绝、RLS 合法/空/伪造 tenant、跨 tenant 复合外键、角色与数据库隔离、canonical bytes、uint64 上限，以及 Keycloak health/OIDC discovery/公开 JWKS。T09 追加验证 0002 最小 publisher ACL、publisher 缺失/超权在迁移前失败且无 schema/ledger 残留、数据库不可变/单调防线、真实 publisher 登录发布、app 只读回读、完整六字段 pin 与 anchor/tombstone 闭包、真实 Ed25519 正负签名、双签/正常轮换/`RETIRING` 重叠期与 `REVOKED` 终态、旧根泄露带外换 pin、幂等/异 digest、expected-head CAS、并发与事务回滚。T07 追加验证 0003 receipt/history/outbox RLS/ACL/append-only、READ COMMITTED tenant 串行化与回滚、CAS/uint64/epoch、真实 Keycloak user 与 client_credentials 验签、重复 JSON/错 iss/aud/alg/时间/client/ID token/jku/x5u、claims 不授权、跨 tenant/禁用组织/多 membership fail-closed、`IdentityService` 显式 `expected_issuer` 绑定、`trusted_evidence_observers` allowlist、T08 evidence 正负、stdin 示例不泄露 token/subject。T08 追加验证 0004 additive 5 表 RLS/ACL/触发器/lease fencing/旧二进制 fail-closed、真实 Keycloak Admin REST 最小权限（含 403/401 负例）与 mapper 归一化、真实 CREATE/ROTATE/DISABLE 生命周期与真实 token 经 T07 解析/拒绝、每步失败注入/补偿/重试预算与超期/重启接管、双 worker 竞争与旧 owner 晚写零效果、四类 drift finding 与幂等 remediation/generation、传输与分页预算失败零 finding、对账 lease 单飞、跨 tenant RLS 隔离、CLI/示例与 secret/token 泄漏扫描。组件、Keycloak 或口令文件缺失时失败而不 skip。它生成并清理临时凭据（publisher 文件 `0600`），精确清理本次 Compose project 的容器、卷与网络，清理失败也会使 job 失败；不执行全局 prune。

内部 API/CLI、迁移与运维见 [core/README.md](core/README.md)、[Foundation Trust 内部 API](docs/api/foundation-trust-internal-api.md)、[Foundation Identity 内部 API](docs/api/foundation-identity-internal-api.md)、[Foundation Saga 内部 API](docs/api/foundation-saga-internal-api.md)、[TrustBundle 运维](docs/operations/trust-bundles.md)、[Foundation Identity 运维](docs/operations/foundation-identity.md)、[Foundation Identity Saga 运维](docs/operations/foundation-identity-saga.md)、[Core 迁移](docs/migrations/foundation-core.md) 与 [Trust 迁移](docs/migrations/foundation-trust.md)。真实 Foundation API/worker 进程装配、公开 Identity/OrgUnit/mapping HTTP、BFF/session、生产 bootstrap、生产 KMS/HSM、生产 secret manager/凭据托管、T10/T15 服务、TLS/备份/PITR/HA、通用旧根泄露后的 `identity_epoch` 联动与 GA 仍为 UNCOVERED。

## Portal BFF 与 Portal View API 验证

T10 的 Portal BFF 与同包第二入口 Portal View API 在同源浏览器接口与内部接收端层复用仅测试用真实 Keycloak 26.8.4、PostgreSQL 17.12 与真实 HTTP 上下游，使用 `@foundation/sdk-node`/`@foundation/sdk-core` 既有导出（不修改 `sdks/**`、`contract/**`、`conformance/**` 或冻结设计）：

```bash
uv sync --project core --frozen
npm ci --prefix sdks/typescript
npm run build --prefix sdks/typescript
npm ci --prefix sdks/node
npm run build --prefix sdks/node
npm ci --prefix portal/bff
npm run typecheck --prefix portal/bff
bash portal/bff/scripts/ci.sh --skip-sync
node portal/bff/examples/portal-session-context.mjs
```

`portal/bff/scripts/ci.sh --skip-sync` 以唯一 Compose project 启动固定 digest 真实 PostgreSQL 17.12 与 Keycloak 26.8.4（`test` profile，loopback 发布、internal 网络、命名卷），执行 `0001→0005` migrate 两次与 `db health`、全部 `node --test portal/bff/test/unit/*.test.mjs portal/bff/test/integration/*.test.mjs` 与真实栈示例（登录→会话→签名 Context 视图调用→logout），并精确 `down --volumes --remove-orphans` 与残留探针；缺真实组件失败不 skip，fake IdP/宽容 fake API 与 SameSite-only CSRF 负例必须失败。独立 `.github/workflows/portal.yml`（`portal` job，Node 22.22.0 / Python 3.12.12 / uv 0.9.8，35 分钟）执行同一序列，不属于 `main` 的五项必需检查。真实 Policy/PEP/DataScope/Decision、Foundation API 装配（含 `POST /v1/foundation/sessions/{session_id}:revoke`）、生产 KMS/HSM/TLS/HA/PITR/secret manager/部署、Portal Web/`@foundation/sdk-web`、多 tenant/issuer 路由、完整 OIDC discovery/动态 JWKS/前端登出、delegation/ContextEnvelope attenuation/多 hop 与官方 HTTP/MCP/WS 适配器、`PgReplayStore` 高可用/清理、T15 联合验收与 GA 仍为 UNCOVERED。配置与失败处理见 [Portal BFF 运维](docs/operations/portal-bff.md)。

## Foundation API/worker 与真实身份联合验收（T15）

T15/OP316 在 T06–T14 已合并组件之上新增 `api/`（`foundation-api` 与 `foundation-worker`）和 `integration/`（真实组件联合测试、双 SDK 消费者、示例、`ci.sh` 与脱敏组件记录），并在同一 PR 同步 [Foundation API 身份切片接口](docs/api/foundation-api-identity-slice.md)、[Foundation 集成运维](docs/operations/foundation-integration.md) 与 [最终集成文档](docs/integration/foundation-identity-slice.md)。API 只实现冻结 `POST /v1/foundation/sessions/{session_id}:revoke`（严格 OpenAPI 闭合形状）与运维 `/healthz`/`/readyz`，不实现 `/capabilities` 或其它 `/v1/foundation/**` 端点；不改 `core/**`、`portal/**`、`sdks/**`、`contract/**`、`conformance/**` 或冻结设计。

```bash
uv sync --project core --frozen
uv sync --project api --frozen
uv sync --project integration --frozen
npm ci --prefix sdks/typescript && npm run build --prefix sdks/typescript
npm ci --prefix sdks/node && npm run build --prefix sdks/node
npm ci --prefix portal/bff && npm run typecheck --prefix portal/bff
uv run --project api --frozen pytest api/tests
bash integration/scripts/ci.sh --skip-sync
```

`integration/scripts/ci.sh --skip-sync` 以唯一 Compose project 启动固定 digest 真实 PostgreSQL 17.12 与 Keycloak 26.8.4，执行 `0001→0006` migrate 两次与 `db health`，运行 `integration/tests`（双 API/worker/BFF、View API、双 SDK 消费者、跨语言/跨实例 replay、故障注入与信任负例）与真实栈示例，写出无 secret 的 `components.json` 并精确 `down --volumes --remove-orphans` 与零残留探针；缺真实组件、失败或清理残留均非零且不 skip。独立 `.github/workflows/integration.yml`（`integration` job，Python 3.12.12 / Node 22.22.0 / uv 0.9.8，45 分钟初始上限）执行同一序列，不属于 `main` 的五项必需检查。授权/PEP/Policy/DataScope/Decision、其余冻结 `/v1/foundation/**` 端点（含 `/capabilities`）、session revoke fence/Revocation 日志、生产 KMS/HSM/TLS/HA/PITR/secret manager/部署、Portal Web、多 tenant/issuer 路由、完整 OIDC discovery/前端登出、delegation/多 hop、真实 Runtime bootstrap/readiness、L2/L3 与 GA 保持 UNCOVERED；T15 不关闭 FP-01、FS-01、FS-02 或总目标。

## 跨语言 conformance

```bash
uv sync --project conformance --frozen
uv run --project conformance --frozen pytest conformance/tests
bash conformance/run-l0.sh
bash conformance/check-isolation.sh --policy-stage S05-06
```

两个入口默认在操作系统临时目录重新构建三种制品。L0 执行 619 条运行向量（166/453），独立校验 112 个对象/语义 ID 的完整覆盖，并以最终 S05-06 运行 Policy。源码树 Policy oracle 将实际 Contract、Python 和 TypeScript public dispatcher 子进程全部置于只读文件系统、无网络且禁止进程派生的 OS sandbox 中，成功报告以 `execution_isolation.status=ENFORCED` 记录机制、工具/内核版本和限制。三个隔离消费者分别安装实际 wheel、sdist 和 npm tarball，并逐领域执行全部 12 类运行向量及 296 条公共 Policy case；18 条控制项排除清单、双跑确定性、推进时钟拒绝和三制品逐领域结果都写入隔离报告。`conformance/reports/` 是带本机路径的临时报告目录，不属于提交内容；报告 schema、对象覆盖、隔离机制和三制品矩阵见 [conformance/README.md](conformance/README.md)。该门禁只约束测试 dispatcher，不代表真实 Policy 服务、业务写入、生产网络或完整 L2/L3 已通过。

CI（GitHub Actions）对上述 docs、contract、Python、TypeScript 和 conformance 五类检查分别提供真实信号，另有独立 `sdk-node` 工作流执行 Node SDK Runtime 验证（`.github/workflows/sdk-node.yml`，不属于 `main` 的五项必需检查）、独立 `portal` 工作流执行 Portal BFF/View API 真实栈验证（`.github/workflows/portal.yml`，同样不属于 `main` 的五项必需检查）与独立 `integration` 工作流执行 T15 真实身份联合验收（`.github/workflows/integration.yml`，45 分钟初始上限，同样不属于 `main` 的五项必需检查）。GitHub 的 `main` 由分支保护约束：变更只能通过 Pull Request 合并，`contract`、`python`、`typescript`、`conformance`、`docs` 五项检查为必需检查，PR 分支必须与 `main` 保持最新（strict），管理员同样受约束（`enforce_admins`）；禁止 force push 和删除 `main`，并要求线性历史。平台仅允许 squash merge。GitHub 的必需批准数为 0（仓库当前只有一个可操作的 GitHub 账号），非作者独立审查仍是项目合并门禁，不由平台批准数代替。平台配置、合并门禁与边界见 [docs/governance.md](docs/governance.md)。

## 后续生产实施顺序

1. 在 FC-S0 L0 之外补齐并冻结完整 Wire Contract 和语言无关 conformance 工具。
2. 在 T06 内部 Core 数据库基座之上实现最小 Foundation Core API/worker 与生产 SDK，并完成真实组件联合验证。
3. 在兼容矩阵明确后发布 Core 和 SDK，再接入业务模块。

上述均为后续工程事项；S02–S08 的 L0 与三制品结果不得外推为 FC-ALL、FS-00、FP-00、Core/SDK GA、真实 Keycloak/Postgres/API/worker/BFF/Collector、完整 L2/L3、生产部署或 GA 结论。

## 贡献

贡献流程、分支约定和验证要求见 [CONTRIBUTING.md](CONTRIBUTING.md)。代码托管在 GitHub：<https://github.com/Zacks-Zhang/system-foundation>，Pull Request、Issue 和 Actions 运行记录均在该仓库；Gitea 上的 `omni-agent/foundation` 仅作为历史平台保留，不再接收新 Pull Request 或合并。用户可见变化记录见 [CHANGELOG.md](CHANGELOG.md)，平台约束和分阶段治理安排见 [docs/governance.md](docs/governance.md)。

## 安全

漏洞报告路径见 [SECURITY.md](SECURITY.md)：报告前先核对仓库当前可见性，仓库公开时不存在私密报告入口，不得通过 Issue 或 Pull Request 披露漏洞细节；协作者与外部报告者的私密渠道均仍为 UNCOVERED。

## 许可证

本项目采用 [MIT 许可证](LICENSE)。

## S08 HTTP/event contract surface

Contract 1.0 generates the complete Chapter 10 OpenAPI shape, eight HTTP/event/audit/Usage schemas and cross-language vectors. Run the Contract, Python and TypeScript generators and the two http-events examples to reproduce this slice. The generated contract is not a running Foundation API or collector.

## FS-03 Policy 材料接受与 LocalPep

FS-03 双语言切片（SDK-local；真实 Foundation 在线 attestation 与平台互操作保持 UNCOVERED）提供：

- Python（`foundation_sdk.runtime` 与包根）与 Node（`@foundation/sdk-node`）：`PolicyMaterialConfig`、`PolicySnapshotAuthority`、`PolicyRefresher`/`RefreshReport`、`RuntimePolicyMaterialSource`、`VerifiedPolicySnapshot`、`PolicyRecoveryCheckpoint`、`LocalPep`/`Decision`，以及 `Runtime.material`/`effective_now()`/`refresh_now(reason?)` 加性访问器；sdk-core 加性导出语言中立 `evaluateLocalPepDecision` 与接受期类型绑定校验 `validateLocalPepBundleBindings`。bundle 级 `resource_attribute_type_map` 从已签名 `ResourceDescriptor` 派生，两语言 `LocalPep` 以当前快照 descriptor 绑定 sealed scope 与 `ResourceFacts`。
- 共享向量与跨语言执行器：`conformance/local_pep/`（`bash conformance/run-local-pep.sh`、`uv run --project conformance --frozen pytest conformance/tests/test_local_pep_vectors.py`）。
- 离线示例：`uv run --project sdks/python --frozen python sdks/python/examples/fs03-policy-pep.py`、`node sdks/node/examples/fs03-policy-pep.mjs`（均输出显式 `UNCOVERED` 标记）。
- 验证命令：`uv run --project sdks/python --frozen pytest sdks/python/tests`、`npm test --prefix sdks/typescript`、`npm test --prefix sdks/node`、`bash conformance/run-local-pep.sh`。

边界：D-FS03-05 bootstrap 响应 `policy_attestation` 不得据此 READY（依赖显式 `AttestationRequest` 往返）；D-FS03-04 仅验证 self-consistent compiler provenance；D-FS03-06 结构合法拒绝返回 `Decision(DENY, reason_code)`，完整性/篡改/过期/scope/扩权抛 `ContractError`。真实 Foundation/Keycloak/PostgreSQL、完整 provenance context、`FreshFactsBundle`/`FenceAttestation`/Grant/ExecutionPermit 审批闭环（FS-04/FS-04B）、生产 KMS/HSM/TLS/HA/PITR 与 GA 保持 UNCOVERED。
