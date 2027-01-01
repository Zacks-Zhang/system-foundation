# 贡献指南

## 开始之前

- 文档修正和小范围治理改进可直接创建 Issue 或 Pull Request。
- 新增 Foundation 能力、重大重构、新依赖、契约破坏或生产接入方式变化，请先通过 Issue 讨论目标、边界和兼容性影响。
- 安全漏洞请勿通过公开 Issue 或 Pull Request 披露，先查看 [SECURITY.md](SECURITY.md)。

## 本地开发

仓库当前包含 S01–S08 纵切（合计 109 个目标 schema，S08 新增 8 个对象与 1 个向量文件）及 S05-06 累计 18 项 Policy callable operation，并保留 Python/TypeScript 公共消费者和 catalog 驱动 conformance；T06/T09/T07/T08 另提供内部 `foundation-core` PostgreSQL migration/health、TrustBundle 验证/受控 Ed25519 签名/不可变发布、真实 Keycloak OIDC/JWKS 身份映射、OrgUnit/membership revision+epoch、T07 prepare/evidence/activate 边界、真实 Keycloak Admin REST 驱动的内部 client mapping saga、drift 对账与数据库 lease/fencing、0004 additive 迁移和真实固定 digest 隔离测试栈；T10/OP311 新增 `portal/bff` Portal BFF 与 Portal View API 切片及 `0005_portal_session.sql` additive 迁移；FP-02 S1/OP729 新增内部 `foundation_core.policy` 包与 `foundation-policy` CLI（RBAC 编译/完整合成/`EffectiveActionDescriptor`/`PolicyHead`/`PolicyBundle` 签名/compiler provenance/恢复检查点）及 `0006_policy_compiler.sql` additive 迁移（无 HTTP 端点、无公开 Wire 变更）。`future_operation_count=0`；验证工具链固定为 Python 3.12.12、Node.js 22.22.0 与 uv 0.9.8。文档检查器使用 `requirements-docs.txt` 的固定 PyYAML，回归测试使用同文件的固定 pytest。本地命令如下：

```bash
uv venv --python 3.12.12 --seed --clear .venv
.venv/bin/python -m pip install --disable-pip-version-check --no-cache-dir --requirement requirements-docs.txt
.venv/bin/python scripts/check_workflow.py
.venv/bin/python scripts/check_docs.py
.venv/bin/python -m py_compile scripts/check_docs.py scripts/check_workflow.py
.venv/bin/python -m pytest tests/scripts/test_check_docs.py tests/scripts/test_check_workflow.py -q
```

这些步骤对应 CI 的 docs 检查。新增或修改运行时代码、命令和依赖时，必须在同一 PR 更新本文和实际 CI，不得保留无法执行的占位命令。

Foundation Core 使用独立 `core/uv.lock`、`foundation_migrator`/`foundation_core_app`/`foundation_trust_publisher` 最小角色和真实固定 digest PostgreSQL/Keycloak 栈：

```bash
uv sync --project core --frozen
bash core/scripts/ci.sh --skip-sync
uv run --project core --frozen pytest core/tests/test_config.py
python3 -m py_compile scripts/check_workflow.py tests/scripts/test_check_workflow.py
python3 scripts/check_docs.py
```

`core/scripts/ci.sh` 每次为 bootstrap、migrator、app、publisher 与 Keycloak 分别生成临时凭据并启动真实 PostgreSQL 17.12 与 Keycloak 26.8.4（publisher `0600` 口令文件），执行 compose config、0001→0006 migrate/health、publisher 缺失/超权迁移前零副作用拒绝、空库/重入/摘要漂移/事务失败/并发/RLS/复合外键/角色隔离、精确 publisher 与 0003/0004/0006 app ACL/append-only 防线、publisher 真实登录发布/app 只读回读、完整六字段 pin 与 anchor/tombstone 闭包、真实 Ed25519 签名、幂等/异 digest、expected-head CAS、轮换/双签/`RETIRING` 重叠期/`REVOKED` 终态与旧根泄露带外换 pin；同时以真实 Keycloak user 与 client_credentials token 验证 RS256/issuer/audience/时间/client/ID token/claim 不授权、跨 tenant/禁用组织/多 membership fail-closed、`IdentityService` 显式 `expected_issuer` 绑定、`trusted_evidence_observers` allowlist、T08 evidence 正负及 stdin 示例不泄露 token/subject；T08 追加以真实 Keycloak Admin REST（每 tenant 最小权限 service-account client 含 `view-clients`/`query-clients`/`manage-clients`/`manage-realm` 与 `kc-admin-api` client scope，含 403/401 负例）和真实 PostgreSQL 0004 lease/fencing 验证 CREATE/ROTATE/DISABLE 生命周期、真实 token 经 T07 解析/拒绝、每步失败注入与补偿、双 worker 竞争/旧 owner 晚写零效果、四类 drift finding 与幂等 remediation、传输失败零 finding、对账单飞、跨 tenant RLS 隔离、CLI/示例与 secret/token 泄漏扫描；FP-02 S1 追加真实 TrustBundle 与真实 PostgreSQL 下的 Policy 配置 fail-closed、冻结 18-op 编排与确定性、GLOBAL DENY 优先（`policy_decision` 对拍）、跨 tenant 零泄漏、审批提升原子拒绝、CONTENT/ATTESTATION 签名用途隔离与篡改、compiler provenance/head 单调、并发单赢家与幂等重放、恢复检查点重建与 head/checkpoint/revision/fragment/RBAC input 篡改拒绝、0006 `foundation_policy` 六表 RLS/ACL/触发器与 0005→0006 升级 fail-closed。EXIT/信号清理失败也会使命令非零。不得用 SQLite、内存库、fake IdP、fake signer、代替私钥的测试密钥、floating tag、内嵌固定口令、跳过 digest 或弱化断言替代；缺真实 PostgreSQL/Keycloak/Ed25519/临时口令时测试失败而非 skip。完整 `core/tests` 必须在真实栈环境运行；`core/tests/test_config.py`、`test_identity_config.py`、`test_policy_config.py`、`test_saga_config.py`、`test_saga_models.py` 是不依赖数据库的配置/模型入口，纯验证测试不能冒充真实组件门禁。迁移只能 forward-only；不得增加 down/drop/downgrade、删除旧安全事实或通过兼容层掩盖约束缺口。开发者命令、变量、内部 API 与 0001–0006 结构见 [core/README.md](core/README.md)、[Foundation Trust 内部 API](docs/api/foundation-trust-internal-api.md)、[Foundation Identity 内部 API](docs/api/foundation-identity-internal-api.md)、[Foundation Saga 内部 API](docs/api/foundation-saga-internal-api.md)、[Core 隔离栈](docs/operations/foundation-core.md)、[TrustBundle 运维](docs/operations/trust-bundles.md)、[Foundation Identity 运维](docs/operations/foundation-identity.md)、[Foundation Identity Saga 运维](docs/operations/foundation-identity-saga.md)、[Core 迁移](docs/migrations/foundation-core.md)、[Trust 迁移](docs/migrations/foundation-trust.md)、[Foundation Policy 内部 API](docs/api/foundation-policy-internal-api.md)、[Foundation Policy 运维](docs/operations/foundation-policy.md) 与 [Foundation Policy 迁移](docs/migrations/foundation-policy.md)。

Portal BFF 与 Portal View API（T10/OP311）复用锁定的 Core/Keycloak 测试栈与 0005 迁移；先只读构建双 SDK，再安装并验证 `portal/bff`：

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

`portal/bff/scripts/ci.sh --skip-sync` 启动唯一 Compose project 的固定 digest 真实 PostgreSQL 17.12 与 Keycloak 26.8.4，执行 `0001→0006` migrate 两次与 `db health`、`portal/bff/test/unit|integration` 正负测试（真实 Authorization Code + PKCE S256 登录、opaque session、CSRF + Origin/Referer 且 SameSite-only 写请求失败、logout 先撤销 Foundation 再经 OIDC RFC 7009 撤销 Keycloak 且失败持久重试告警不回滚、`BFF_SESSION` ActorAssertion→`ContextFactory` 签名 Context、View API 验签/RequestBinding/ReplayGuard/PgReplayStore 当前性与关闭白名单视图聚合、无 bearer 扫描、fake IdP/容忍 fake API 负控）与真实栈示例，精确清理容器/卷/网络/临时目录；缺真实组件失败不 skip。`portal` 工作流（`.github/workflows/portal.yml`）不属于 `main` 的五项必需检查。接口、配置、密钥/材料文件、撤销重试与 UNCOVERED 见 [Portal BFF 与 View API](portal/bff/README.md)、[Portal BFF API](docs/api/portal-bff.md) 与 [Portal BFF 运维](docs/operations/portal-bff.md)；不修改 `sdks/**`、`contract/**`、`conformance/**` 或冻结设计。

Foundation API/worker 与真实身份联合验收（T15/OP316）复用锁定的 Core/Keycloak 栈与 0005 迁移；先只读构建双 SDK 并安装 `api`/`integration`：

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

`integration/scripts/ci.sh --skip-sync` 启动唯一 Compose project 的固定 digest 真实 PostgreSQL 17.12 与 Keycloak 26.8.4，执行 `0001→0006` migrate 两次与 `db health`、`integration/tests`（双 API/worker/BFF、真实 View API、Python/Node 双 SDK 消费者身份与 parity、跨语言/跨实例 replay、worker lease/fencing 与 drift 对账、PostgreSQL/Keycloak 停止恢复与 API 故障注入、信任 pin/bundle 负例）与真实栈示例 `integration/examples/joint-identity-slice.py`，写出无 secret 的组件记录并精确清理容器/卷/网络/临时目录；缺真实组件失败不 skip。`integration` 工作流（`.github/workflows/integration.yml`，45 分钟初始上限）不属于 `main` 的五项必需检查；`scripts/check_workflow.py` 与 `tests/scripts/test_check_workflow.py` 注册其精确命令序列，`MAX_TIMEOUT_MINUTES` 由 35 调整为 45。接口、环境变量、故障处置与 UNCOVERED 见 [Foundation API 与 Foundation worker](api/README.md)、[Foundation API 身份切片接口](docs/api/foundation-api-identity-slice.md)、[Foundation 集成运维](docs/operations/foundation-integration.md) 与 [最终集成文档](docs/integration/foundation-identity-slice.md)；不修改 `core/**`、`portal/**`、`sdks/**`、`contract/**`、`conformance/**`、冻结设计或前序组件文档。

契约生成漂移、目录校验和测试：

```bash
uv sync --project contract --frozen
uv run --project contract --frozen foundation-contract generate --source docs/design/foundation/wire-contract.md --output contract/generated --provenance-output contract/provenance/wire-source.json
uv run --project contract --frozen foundation-contract generate --source docs/design/foundation/wire-contract.md --output contract/generated --provenance-output contract/provenance/wire-source.json --check
uv run --project contract --frozen foundation-contract validate --catalog contract/generated/catalog.json --source docs/design/foundation/wire-contract.md --provenance contract/provenance/wire-source.json
uv run --project contract --frozen pytest contract/tests
```

需要更新契约生成物时，先执行同一 `generate` 命令并去掉 `--check`，随后再执行完整检查。Python SDK 的生成检查、测试及真实 wheel/sdist 构建：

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

需要更新 Python 生成物时，先执行同一 `foundation-sdk-generate` 命令并去掉 `--check`。`--catalog` 不能省略。FS-02（T13）Python 测试位于 `sdks/python/tests/runtime/test_fs02_*.py`（由上述全量 pytest 自动发现），使用运行期真实 RSA-2048/Ed25519 密钥、loopback HTTP JWKS 服务与临时 SQLite 持久 test ReplayStore，不联网、不依赖真实 Keycloak/PostgreSQL，也不会写入私钥或原始凭证；`fs02-identity-context.py` 示例离线运行并打印稳定结果与 UNCOVERED 边界。TypeScript SDK 的安装、生成漂移、类型检查、测试、构建和真实 tarball 隔离安装：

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

Node SDK Runtime（`@foundation/sdk-node`）的锁文件安装、聚焦验证与示例（先只读安装并构建 `@foundation/sdk-core`）：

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

`sdks/node/test/runtime/*.test.mjs` 自动包含 T12 Runtime 与 T14 FS-02（IdentityVerifier/ContextFactory/Async ReplayGuard、JWKS/TrustBundle/ActorAssertion/mapping/Replay 正负、真实 loopback HTTP JWKS、跨进程文件 test ReplayStore 与冻结向量回归）测试；`fs02-identity-context.mjs` 为离线 FS-02 示例。FS-02 的 sdk-core 加性导出（`prepareContextEnvelopeSigning`、`parseJson`）对 `conformance/isolation.py` 的 `NODE_EXPORTS` 只做精确追加，相关门禁为 `bash conformance/check-isolation.sh --policy-stage S05-06` 与 `uv run --project conformance --frozen pytest conformance/tests`；真实 Keycloak/Core 联合验收由 T15 覆盖。

跨语言向量、实际 wheel/sdist/npm tarball 构建和三个隔离消费者：

Policy oracle 要求真实 OS sandbox。macOS 使用系统 `sandbox-exec`，不授予 blanket `mach-lookup`，signal 仅允许 `target self`。Linux 本地需提供 `bwrap`，CI 固定安装 `bubblewrap=0.9.0-1build1`；普通 0755 + 可用 unprivileged user namespace 仍是受支持路径，CI 则使用非 `nosuid` 挂载上的 root-owned 4755 setuid 模式，以便 namespace setup 不受 hosted runner unprivileged-userns 策略影响。setuid 模式必须在 preflight 中证明 dispatcher 的四项 UID 全非 0 且五组 capability 全 0；Linux seccomp 还拒绝 `unshare`/`setns` 和携带 `CLONE_NEWUSER` 的 clone，防止重新进入 userns，并拒绝可用于外部连接的 socket syscall 而保留同进程 `socketpair`。由于 io_uring 可在共享 host network namespace 中绕过经典 socket syscall 门禁，x86_64/aarch64 的 `io_uring_setup`/`io_uring_enter`/`io_uring_register`（425/426/427）也一律拒绝。Linux conformance 测试用 `cc` 与 `liburing-dev=2.5-1build1` 编译 test-only helper，正控必须成功发送 `ESCAPED`，真实 runner sandbox 负控必须 setup 失败且 listener 零连接/数据；编译依赖缺失时测试失败。sandboxed 子进程使用独立 session；工具、所需权限模式、内核隔离能力或 seccomp 不可用时命令必须在运行 case 前非零，禁止增加非沙箱 fallback。

```bash
uv sync --project conformance --frozen
uv run --project conformance --frozen pytest conformance/tests
bash conformance/run-l0.sh
bash conformance/check-isolation.sh --policy-stage S05-06
```

F3（OP447）与 F1（OP448）的聚焦验证命令：

```bash
bash conformance/run-policy-oracle.sh --stage S05-06
bash conformance/run-policy-oracle.sh --stage S05-05
bash conformance/run-policy-oracle.sh --stage S05-04
uv run --project conformance --frozen pytest conformance/tests/test_rbac_array_order_contract.py
uv run --project conformance --frozen pytest conformance/tests/test_policy_semantic_oracle.py
PYTHONPATH=conformance uv run --project conformance --frozen python -m policy.semantic_oracle.runner
```

契约和 SDK 生成物只能由对应生成器维护，不得手改 `contract/generated`、`contract/provenance/wire-source.json` 或 `_generated`。机器块事实变化会改变 machine identity 并确定性重建受影响的语义制品；generation profile 仍按其自身规则维护。prose-only 与 format-only 修改都会更新原始文件哈希和最终 provenance digest，并同步 `contract/provenance/wire-source.json`；prose-only 还会改变 prose projection，format-only 保持 prose projection 不变。二者都不改变 machine identity、generation profile 或语义生成树。审查时必须在同一 PR 核对语义 diff 与 provenance diff，不能只保留新增文件或还旧摘要。新增 catalog 对象或向量时，同一 PR 必须同步 Contract、Python、TypeScript、conformance、公共入口、可执行示例和实际文档，并由双语言与三个隔离消费者真正执行每个新向量。新增依赖必须评估 RFC/格式能力、license、精确版本和锁文件 hash；生产语义代码不得引入测试密钥、conformance fixture 或第二套 JCS/digest 实现。`conformance/reports/` 是临时输出，不得提交。

上述命令对应 CI 的 docs、contract、Python、TypeScript、conformance 与独立 `core`、`sdk-node`、`portal`、`integration` 检查。`core`、`sdk-node`、`portal` 与 `integration` 尚不属于 `main` 的五项平台必需检查；非作者评审与合并门禁仍须核对固定 head 上 `core` 成功，相关边界见 [docs/governance.md](docs/governance.md)。conformance job 在测试前安装固定版本 bubblewrap，并由 `scripts/check_workflow.py` 与 workflow 测试冻结安装命令和顺序。源码树 Policy oracle 把三端实际 public dispatcher 与 observed runner 关在 OS sandbox 中；进程内 trap 继续作为 defense in depth，但不能代替文件、网络与进程隔离。成功报告必须出现 `execution_isolation.status=ENFORCED`，mutation 正负控必须证明 `ctypes`/libc、callback fs、`process.binding` 与 `worker_threads` 等绕过不能产生越界副作用。当前 catalog 应有 109 个 schema、13 个向量文件和 123 个 artifact（连同 catalog 共 124 个生成文件）；十二份运行向量共 619 条（166 accepted / 453 rejected，含 S08 80 条 26/54），Policy inventory 另为 92 条（32/60）且 `runnable_operations=[]`。最终 T05 报告必须由 schema `7.0.0` 校验，使用 `FC/FS-00-L0 1.0.0` 身份，证明 112 个对象/语义 ID、109 个 schema、100 个可运行 operation 与 12 个运行向量源的完整双向覆盖。三制品检查必须显式传入 `--policy-stage S05-06`：wheel、sdist、npm tarball 各自逐领域执行全部 12 类向量，并执行 S05-06 的 296 条公共 Policy case 两次；18 条 harness 控制 case 必须完整列出排除，冻结/推进时钟控制必须保留。CI 与 `scripts/check_workflow.py` 不得回退为依赖脚本默认 stage。T06/T09/T07/T08 的隔离测试栈真实运行 PostgreSQL/Keycloak 并验证内部 migration/RLS、TrustBundle 发布/pin/签名与泄露恢复、OIDC/JWKS→稳定 PrincipalContext、OrgUnit/membership revision+epoch、`IdentityService` 显式 `expected_issuer` 绑定、`trusted_evidence_observers` allowlist 与 T08 evidence 边界，以及 T08 真实 Keycloak Admin REST client saga、drift 对账、0004 lease/fencing 与失败注入/双 worker 竞争；公开 HTTP/bootstrap、生产 KMS/HSM、生产 secret manager/凭据托管、自动泄露检测/通用 `identity_epoch` 联动、真实 Foundation API/worker 进程装配（T15）、Collector、持久并发、完整 L2/L3、生产部署、发布与 GA 仍为 UNCOVERED；T10 Portal BFF/View API 的内部 session/CSRF/logout/签名 Context 切片由独立 `portal` 工作流与上述真实栈验证。

Policy raw parser 必须在解析阶段拒绝超出 RFC 8785 safe integer 的整数；registry 的 operation predicates 必须保持 global error precedence 的严格有序子序列。inventory manifest 的 16-operation 计数由 92 条 vectors 推导校验，不允许手填漂移。

## 提交变更

1. 从最新的 `main` 创建短生命周期分支，使用 `feat/...`、`fix/...`、`docs/...` 等可读名称。
2. 保持变更聚焦，只包含解决当前问题所需的修改，并补充必要的验证和文档。
3. 完成下述文档影响分析，并在同一 PR 同步所有受影响文档。
4. 用户可见的变化应更新 [CHANGELOG.md](CHANGELOG.md) 的 `Unreleased` 部分。
5. 提交前自审完整 diff，不包含敏感信息、无关文件、临时报告或无法解释的生成物。
6. 提交信息遵循 Conventional Commits，使用中文祈使句，例如 `docs(contract): 补充策略快照示例`。

## 文档同步

提交 PR 前必须完成文档影响分析，并在同一 PR 更新受影响文档：

- 安装、配置、命令或接口变化：更新 README、相关 SDK/使用文档和必要的迁移说明。
- Wire schema、状态、digest 或公共 API 变化：在同一 PR 同步实际受影响的设计正文、Wire 机器块与生成物、Contract README、双 SDK README/公共入口/示例、conformance 说明、根 README/CHANGELOG/CONTRIBUTING 和 Contract 1.0 迁移说明；不得留到后续 PR 补文档。
- 开发、测试、分支、CI 或评审流程变化：更新 CONTRIBUTING 和 [docs/governance.md](docs/governance.md)。
- 用户可见变化：更新 [CHANGELOG.md](CHANGELOG.md) 的 `Unreleased` 部分。
- 安全报告渠道变化：只在实际启用并读验后更新 [SECURITY.md](SECURITY.md)，不得提前承诺渠道或响应时限。

PR 必须列出更新的文档；无文档变化时明确写出“无文档变更”及 diff 依据。受影响文档未同步时，PR 不视为完成，不得合并。

## 风险与回滚

- 低风险：不改变契约、安全、CI、发布或依赖边界的文档和局部测试修正，重点核对文档与代码一致性。
- 中风险：可回滚的普通契约/SDK 行为和构建变化，重点验证兼容性、负例、制品和跨语言结果。
- 高风险：认证、签名与信任、安全、破坏性公共契约、CI、发布或安装路径变化，必须加强人工审查、完整验证和恢复准备。

风险等级由变更内容决定，用于确定审查重点和验证深度，不用于虚构额外审批人数。每个 PR 都要给出可执行的回滚方式和验证点。通常在短分支上通过 `git revert <squash-merge-commit>` 还原合并提交，经 Pull Request 重新运行五类检查并合并后恢复；涉及生成物时必须从同一规范源重新生成，不能只还原文档或部分生成文件。尚未合并的变更可关闭 PR 并删除短分支。

## Pull Request

仓库托管在 GitHub（<https://github.com/Zacks-Zhang/system-foundation>）。分支推送到 GitHub 后，在仓库的 Pull Request 页面新建 PR；描述模板位于 `.github/PULL_REQUEST_TEMPLATE.md`。

1. 按 GitHub PR 模板说明背景、主要变更、实际验证结果、风险等级、回滚和文档影响，并关联相关 Issue。
2. PR 标题和描述使用英文，标题遵循 Conventional Commits；使用 squash merge 时，最终合并提交标题也须符合同一规范。分支内的临时提交无需为匹配最终标题反复改写历史。
3. 合并前必须由至少一名非作者完成独立审查。agent 可以辅助发现和修复问题，但不能批准自己的变更或代替维护者合并。
4. 审查最多三轮；同类问题一次修完，新提交后重跑受影响检查。超过三轮仍未收敛时升级维护者决定，不继续自动循环。
5. 合并前保持 PR 分支与 `main` 最新：`main` 前进后先更新分支，再等待五类 GitHub Actions 必需检查（`ci` 的 `contract`、`python`、`typescript`、`conformance` 与 `docs` 的 `docs`；实际 check 名称以 PR 页面和运行记录为准）在最新头提交上全部成功。独立审查完成后，由维护者在 GitHub 上使用 squash merge，合并后自动删除来源短分支（GitHub 仓库级 `delete_branch_on_merge=true`，2026-12-10 读验），并更新或关闭关联 Issue。
6. 平台强制范围：GitHub `main` 的分支保护要求通过 Pull Request 合并，五项必需检查缺失、失败或仍在运行时拒绝合并，管理员同样不能绕过（`enforce_admins=true`）；禁止 force push 和删除 `main`，并要求线性历史。GitHub 的必需批准数为 0，平台不强制批准，非作者独立审查仍是项目合并门禁，由维护者在合并前核对。实际配置与边界见 [docs/governance.md](docs/governance.md)。

**分支保护文档同步的合并门禁（PR #18）。** PR #18 按以下七步顺序合并，其中第 3、4 步是负向验证。顺序不得调换，任一步未通过即停止：

1. 启用 branch protection，并逐字段 `GET` 读回；任一字段不一致即停止。
2. 将 PR #18 标记 ready for review，并读回 `isDraft=false`；仍为 draft 时不得执行负向验证。
3. 在 exact head 重新运行 `ci`，使至少一个 required check 进入 pending。
4. 尝试 merge，保存拒绝响应，并确认原因确为 required status check 未满足，而不是 draft、权限、冲突或其他原因；否则负向验证无效。
5. 关闭 #10/#12/#17，并读回 `closed`、`merged=false`。
6. 等待最新 head 的 contract、python、typescript、conformance、docs 五项 checks 全部 success。
7. 使用 squash merge 合并 PR #18。

第 4 步未通过时立即停止：不合并，也不关闭历史 Pull Request。该顺序与 [docs/governance.md](docs/governance.md) 和 PR #18 描述一致。

## 设计与契约变更

- Foundation 不得引入知识库、模型、Agent 等具体业务分支；业务概念只能通过通用 Manifest、URN、action 或版本化扩展表达。
- 不得新增 standalone 生产模式、可选 SDK、生产本地 Foundation Adapter、运行时模式切换、影子 IAM 或双事实源。
- 修改 Wire Contract 时，必须同步更新相关平台、SDK、golden vectors、兼容性说明和验证命令。设计通过不等于实现或实测通过。
- RegistrationFacts 的 Manifest 四态均可读取，只有 Manifest/workload 双方 ACTIVE 可执行；workload 不得增加 ACCEPTED。`DISABLED` 是未冻结 Contract 1.0 初始全集修正，保持 `min_reader_minor=0`，不新增 feature/minor、状态映射或兼容层。若发现真实已发布 RegistrationFacts/GA 消费者，必须停止该前提并重新进行兼容决策；`registration_revision` 首值、并发与恢复分配不得由实现或 golden 私选。
- Manifest/Resource/Action/URN 必须保持闭合对象、domain-separated digest、declared/effective category 边界和强制审批提升。Principal 必须与 session/delegation/角色变化解耦；Execution 摘要必须覆盖 schema/contract_version、principal、session、delegation、assertion reference、identity revision/epoch 和 extensions。ActorAssertion body 只能含顶层 issuer 与 `AssertionActorContext`，不得预置 assertion digest/reference、重复身份副本或原始凭证；验签后才能由实际 key、issuer 和完整 body digest 生成 reference 与 ExecutionContext。DelegationGrant 必须验证 issuer/audience/proof、当前状态引用和 root→leaf digests，任何扩权、断链、替换 end user、延长窗口或失效父节点都拒绝。`module_namespace` 必须约束本 Manifest 的事件名域，并且必须由同一 `publisher_id` 的 ownership 显式覆盖；`namespace_validate` 也支持直接校验委托的 module namespace。EventSchema `properties` 的每个值必须是 schema 对象；完整 `event_type` 逐段按 `(?:[a-z][a-z0-9-]{0,62}\\.)+[a-z][a-z0-9-]{0,62}`、每段不超过 63 字节校验。时间进入线值必须是 `YYYY-MM-DDTHH:mm:ss.sssZ` 的严格 UTC；submission 必须拒绝 revision 回退、超过当前 reader minor 或未知 feature；Foundation action 必须满足 create/update、delete、manage、execute 的最低风险，重复签名 `kid` 和重复 key thumbprint 必须拒绝。JWS header 仅支持已注册 `crit:["b64"]` 与 `b64:true`，拒绝 `b64:false` 和未知 crit。Policy/Hook 目前只验证声明形状和冲突，不实现策略引擎或 Hook 执行。拒绝不得保留 canonical bytes、submission status、Approval 派生 digest 或副作用；URN/namespace 不得做 Unicode、大小写、punycode 或越权“修正”。Policy/Trust/Identity/Fence/Approval 的生产服务实装及 HTTP/Event/Audit/Usage 全量能力、生产 IdP/TrustBundle 和完整生产组件仍为 **UNCOVERED**；T07 只交付内部 Python 与隔离真实 Keycloak/PostgreSQL 边界。
- S04 的 ContextEnvelope 与 AsyncContextRecord 必须使用独立 JWS typ/用途和注入 trust view 的真实 Ed25519 验签；生产 TrustBundle/bootstrap、当前 workload key/registration 状态仍不得伪装为已实现。Envelope/Async 不得复制身份、携带原始 token/cookie/bearer/API Key 或持久化派生 `scope_digest`。ActionInvocation 的比较基准只能是由验签 Envelope 或受信派生器生成的不透明 `VerifiedAuthorizationScope` provenance seal；裸 dict、普通对象、序列化 scope/digest 和业务自报 expected scope 都必须拒绝。Async 纯验证不得暗含 current actor 恢复；restore/admission 必须强制 current actor，并对 session/delegation/assertion reference 做双向 presence 比较；非 null session/delegation 必须按完整 canonical 对象相等，不能做字段子集比较。凭证扫描必须按结构路径做精确豁免，仅允许明确的 `authorization_scope` 与 `token_id_digest` 结构位置通过；不得因为 extension 或 semantic header 使用同名键而放行，其他键仍按 camel/kebab/snake 边界规范化后拒绝 auth/token/secret/credential 语义。共享 audience 的多 tenant/caller mapping 仍为 UNCOVERED 注册事实源，tenant 不能由 audience 推导。HTTPBody raw bytes 必须保持私有，不得进入线对象、日志、`repr`、异常、审计、trace 或公共 getter，content type 限 1..256 字符；Python 仅用模块私有 WeakKeyDictionary 按对象身份登记 verified registry，registry 只存私有 bytes；实例不保存 security snapshot，反射、替换公开字段或 re-copy 不能伪造 provenance；NumericDate 在 schema 范围内但语言时间转换溢出时统一返回 `invalid_request`。Scope/action/resource selector/operation/payload/完整 ResourceFacts 必须精确绑定，机械衰减不得改变 action/resource/operation/payload/facts、混用 collection/instance、放松字段/freshness/approval 或延长 deadline。RequestBinding 必须使用原始 body bytes 和同一 semantic headers 对象，拒绝 body/header/path/query 篡改、content-type 错配、重复 query/header 歧义和 unsafe body 降级。Replay owner `(iss,aud,jti)` 与 Nonce owner `(purpose,nonce)` 必须分离，`LOCAL_READ` 必须消费 jti；`InMemoryReplayStore`/`InMemoryNonceStore` 仅可为 test adapter，不能作为生产、跨实例、重启或灾备证据。
- OpenAPI components 必须逐个作为 Draft 2020-12 schema 校验；component 副本只能使用文档根可解析的 `#/components/schemas/<name>/$defs/...` 引用，不得保留 `$id`。含非空 fragment 的 `$id`、残留 `$id` 或非法 component schema 的回归必须失败。

## S08 HTTP/event documentation

When changing Chapter 10-12 machine blocks, regenerate Contract and both SDKs in the same change. Update component READMEs, HTTP/event examples and migration notes, and run all five required checks. Do not manually edit generated schemas, vectors, catalog entries or OpenAPI output.

## FS-03 Policy 材料与本地 PEP 验证

```bash
uv sync --project sdks/python --frozen
uv run --project sdks/python --frozen pytest sdks/python/tests
uv run --project sdks/python --frozen python sdks/python/examples/fs03-policy-pep.py

npm ci --prefix sdks/typescript && npm test --prefix sdks/typescript && npm run build --prefix sdks/typescript
npm ci --prefix sdks/node && npm test --prefix sdks/node && node sdks/node/examples/fs03-policy-pep.mjs

uv sync --project conformance --frozen
uv run --project conformance --frozen pytest conformance/tests
bash conformance/run-local-pep.sh
bash conformance/check-isolation.sh --policy-stage S05-06

python3 conformance/local_pep/generate_vectors.py --check
```

FS-03 写集限定于 `sdks/**`、`conformance/local_pep/**`、`conformance/isolation.py`、`conformance/README.md` 与根文档；禁止修改 `contract/**`、`docs/design/foundation/**`、`core/**`、`api/**`、`portal/**`、`integration/**`、依赖锁与 `.github/workflows/**`。真实 Foundation 在线 attestation/平台互操作、完整 provenance context、FS-04/FS-04B fresh/审批运行时与生产部署保持 UNCOVERED；当前枚举报错的 `D-FS03-05` 处置为 bootstrap 响应 `policy_attestation` 不得据此 READY。
