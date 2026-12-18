# system-foundation

system-foundation 是 omni-agent 的公共底座仓库，包含组织与鉴权、日志与审计，以及业务模块强制接入使用的 Foundation SDK。Foundation 不承载知识库、模型、Agent 等具体业务概念。

> 当前交付在 S05-06 的 Policy operation 机器契约与阶段化 registry 之上新增 S06 Trust/Identity/Registration/Snapshot 纵切：共 84 个 schema（含 17 个新对象）、11 个向量文件（493 条运行向量，其中 S06 98 条）、18 个 operation 的 registry、92 条 inventory-only Policy vectors 和 test-only oracle，同时保留 S02–S04 公共行为。S06 覆盖 TrustBundle、自包含 BootstrapTrustPin 与根轮换证明、IdentitySnapshot 与 OrgUnit 选择器、Revocation 日志/游标与固定 5000ms 生效时间窗口、RegistrationSnapshot 覆盖、SnapshotHead/Content 与 PolicyAttestation 新鲜度；真实 bootstrap、fresh 在线 attestation 与生产 KMS 仍为 UNCOVERED。S05-06 的累计 callable/public allowlist 为全部 18 个 operation（由 registry 的 `stage_allowlists["S05-06"]` 派生），不再存在以 `invalid_request` 拒绝的未来 operation；S05-02/03/04/05/06 的 Policy 语义由 test-only oracle 覆盖，真实 Policy 服务、真实 Foundation Core、生产 TrustBundle/bootstrap、持久 Replay/Nonce 和完整 SDK 仍为 UNCOVERED。

## 当前内容

- [设计索引](docs/design/foundation/README.md)：强制依赖、产品矩阵、交付顺序和工程工作包。
- [Foundation 平台设计](docs/design/foundation/platform-design.md)：身份组织、策略、审批、审计观测、Portal、存储与部署。
- [Foundation SDK 设计](docs/design/foundation/sdk-design.md)：Python、TypeScript Node/Web 的公共 API、运行时和发布契约。
- [Wire Contract 与兼容性](docs/design/foundation/wire-contract.md)：跨进程、跨语言的 schema、签名、摘要、事件、错误和兼容规则。
- [契约工具](contract/README.md)：从 Wire 机器块生成 catalog、84 份 closed schema、11 份向量和局部 OpenAPI，并提供 S05 Policy operation inventory、JCS/digest、RegistrationFacts、Manifest、身份、Context 和 Problem 校验。
- [Python SDK](sdks/python/README.md)：Python 3.12 的生成类型，RegistrationFacts、Manifest/Resource/Action/URN、身份上下文和 S04 调用绑定公共 API，Ed25519 JWS 签名/验签和 Problem 能力。
- [TypeScript SDK](sdks/typescript/README.md)：Node.js 的生成类型，RegistrationFacts、Manifest/Resource/Action/URN、身份上下文和 S04 调用绑定公共 API，Ed25519 JWS 签名/验签和 Problem 能力；当前不包含 Web 运行时。
- [L0 conformance](conformance/README.md)：按 catalog source/operation 路由，比较 Python、TypeScript 与 source expected 三方结果，并验证 wheel、sdist 和 npm tarball 的内容及隔离安装。
- [Contract 1.0 迁移与兼容说明](docs/migrations/foundation-contract-1.0.md)：RegistrationFacts、S02–S04 与 S05 机器契约、S05-06 的无机器契约变更说明、无数据迁移的前提和未覆盖边界。

当前 Wire source SHA-256 为 `sha256:14afc4661034037d5fcf6de857d58a097ab573e43632b7978645d31b1b11df92`，catalog identity 为 `sha256:fd4bfc4080865aec3483ac8144b461e3aff821047f72755b43e1234ee3010bb9`，catalog 文件 SHA-256 为 `sha256:6ca7ab1f2f425b14e9b9ea74a29347acebf08d7e77b2f209a64adb74fdac559f`，OpenAPI SHA-256 为 `sha256:42ab58e8cd857834eff149733ec3235825ca17a7bbc5652300c4330610f62944`，Policy inventory 向量 SHA-256 为 `sha256:c5faa22d1c33626a0ba2f861dac493a834a7bcba9282f6d99418b1f3328e2f94`，S06 快照向量 SHA-256 为 `sha256:1a05387a58e222517687ab1fdf514436186a1505bbdeabcc1db7dd37eacb03b5`；catalog/schema/vector 版本为 `0.8.0`，Contract `1.0` 与 `min_reader_minor=0` 不变。

按当前机器源复算，可运行向量为十份合计 493 条（122 accepted / 371 rejected），其中 S06 新增 98 条（24 accepted / 74 rejected）；另有一份 92 条 Policy inventory-only 文件（32 accepted / 60 rejected），不计作 callable 实现。S05-06 在 67 个 schema 与 18-operation registry 之上，从 `stage_allowlists["S05-06"]` 派生累计 18 个 callable Policy operation（S05-02 六项有界 AST/DataScope、S05-03 四项 RBAC source/provenance 摘要、S05-04 四项 fragment/bundle/typed validation proof 与 S05-05 四项 authorization/delegation/decision/head），不再有未来 operation。test-only oracle 累计执行 314 条 stage-owned case、534 条 fixture 与 16 条预算 case（`delegation_constraints_validate` 必选 13 条、`policy_decision` 必选 32 条），同一 case 集由 Contract、Python wheel、Python sdist 与 TS tarball 四个制品入口执行；S05-02/03/04/05/06 的 Policy 语义由 test-only oracle 覆盖；真实 Policy 服务、持久存储、业务 SQL、网络与副作用仍为 UNCOVERED。

F3（OP447）在 Wire 机器块 `catalog.s04.v1.features` 登记 `policy-ast-v1` 与 `policy-rbac-v1`（五项按字母序）。Contract、Python SDK 与 TypeScript SDK 的规则 feature 闭合推导据此加入 marker：`rule_origin == "ROLE_BINDING"` 推导 `policy-rbac-v1`，`conditions` 或 `data_scope` 非 null 时再推导 `policy-ast-v1`，`DIRECT` 规则推导集合不变；含 RBAC 规则的 fragment 与 bundle 因此可以通过闭合检查并进入 bundle 编译与验证。已知缺口 OP451 仍存在：S05-03 编译器写入的 `required_features` 与三端 marker 推导只在 marker 层面一致，未逐项一致，本 PR 不修改编译器。

F1（OP448）使 Wire prose、机器块与 generated schema 的数组顺序标记一致：`PolicyRule` 的 `module_ids` 与 `required_features` 为唯一且拒绝重复值（`unique=true`、`SORT_AND_REJECT_DUPLICATE_VALUES`），不再去重；`actions`、`resource_types`、`module_ids`、`required_features` 等六个数组无序，声明顺序不影响 digest，test-only 清单的分类计数为 4 个 `ORDERED_PRESERVE` 与 22 个 `UNORDERED_SORT`。三端产品实现本就排序并在公共入口经 generated schema `uniqueItems=true` 拒绝重复，产品行为不变。

S03 继续覆盖稳定 `principal_digest`、完整 `execution_context_digest`、ActorAssertion 验签后 reference 单向合成、ExternalSubject 与 DelegationGrant root→leaf 结构衰减；session、delegation 和角色变化不能改变 principal，issuer、实际 key thumbprint、assertion digest/reference 错绑和委托扩权、断链均拒绝。S02 继续固定 Manifest namespace/event/风险/审批边界，T01 继续固定 Manifest 四态与只有双方 ACTIVE 可执行。以上范围只证明当前契约、双语言公共消费者和三个隔离安装制品的 L0 行为，不构成真实服务、生产互操作或准入证明。

当前未发布正式版本。Python 和 TypeScript 命令构建的是本地产物，TypeScript 包仍标记为 `private`。真实 ContextEnvelope/AsyncRecord JWS 验签已实现，但生产 TrustBundle/bootstrap、当前 workload key/registration 状态、Policy/Trust/Fence/Approval、生产 HTTP/MCP/WebSocket、真实 IdP/Foundation/Core、持久 Replay/Nonce 及其跨实例与灾备语义、`registration_revision` 首次分配值及并发/恢复分配规则、完整 L2/L3、部署、安全、性能、供应链发布、生产准入和 GA 仍为 **UNCOVERED**。有界 `PolicyExpr`/DataScope 语义已在 S05-02 实现并由 test-only oracle 覆盖，生产缩权语义与真实执行仍为 UNCOVERED；独立 `SERVER_SESSION` principal 形态也未在本片提供。

## 工具链与安装

本地验证使用 Python 3.12.12、Node.js 22.22.0 和 uv 0.9.8。以下命令均从仓库根目录执行；Python 依赖使用各项目的 `uv.lock`，TypeScript 依赖使用 `package-lock.json`。

```bash
uv sync --project contract --frozen
uv sync --project sdks/python --frozen
uv sync --project conformance --frozen
npm ci --prefix sdks/typescript
```

这些命令安装开发和验证环境，不代表 SDK 已发布。Python wheel/sdist 可实际构建到操作系统临时目录：

```bash
uv build --project sdks/python --out-dir "$(mktemp -d)"
```

TypeScript 的构建和真实 tarball 隔离安装检查见下文；三种制品的独立安装及签名/验签由 conformance 入口统一验证。

## 本地文档验证

文档检查器使用 `requirements-docs.txt` 中固定版本的 PyYAML；校验脚本的回归测试使用同一文件中固定版本的 pytest 及其传递依赖。在仓库根目录创建隔离环境并执行检查：

```bash
uv venv --python 3.12.12 --seed --clear .venv
.venv/bin/python -m pip install --disable-pip-version-check --no-cache-dir --requirement requirements-docs.txt
.venv/bin/python scripts/check_workflow.py
.venv/bin/python scripts/check_docs.py
.venv/bin/python -m py_compile scripts/check_docs.py scripts/check_workflow.py
.venv/bin/python -m pytest tests/scripts/test_check_workflow.py -q
```

这些步骤检查工作流结构、必需文档、本地链接、代码围栏、尾随空格、设计稿占位符和验证脚本语法。CI 在隔离 runner 中安装同一固定版本依赖并执行相同脚本。

## 契约验证

契约项目使用 `contract/uv.lock` 固定直接和间接依赖及 hash。在仓库根目录执行：

```bash
uv sync --project contract --frozen
uv run --project contract --frozen foundation-contract generate --source docs/design/foundation/wire-contract.md --output contract/generated
uv run --project contract --frozen foundation-contract generate --source docs/design/foundation/wire-contract.md --output contract/generated --check
uv run --project contract --frozen foundation-contract validate --catalog contract/generated/catalog.json
uv run --project contract --frozen pytest contract/tests
```

Wire Markdown 机器块是唯一机器输入；`contract/generated` 和 Wire 中标记包围的生成片段均由生成器维护。`--check` 检测 source/artifact drift、漏文件和手改，不写回。Workload 与 RegistrationFacts canonical bytes/digest、四态读取和仅 ACTIVE 执行、RFC 8785、重复键、domain separator、版本/feature、S04 scope/request/async/replay/nonce 和 Problem 的正负语义测试均由该项目执行，`scripts/check_docs.py` 不再维护另一套近似实现。

局部 OpenAPI 包含 84 个共享 components，以及 Manifest 提交/读取和 Workload Registration 的四条实际路径。S05 Policy request/result 只以闭合 types 存在，不增加 Policy 路径；累计 18 个 callable operation 由三端 raw-byte dispatcher 提供（由 registry 的 `stage_allowlists["S05-06"]` 派生，`future_operation_count=0`），不声明生产 Policy 服务。全部 components 通过 Draft 2020-12 与 OpenAPI 校验；Context、Policy、Trust 和 Fence 的生产 HTTP/MCP/WebSocket 行为仍为 UNCOVERED。

## Python SDK 验证与构建

```bash
uv sync --project sdks/python --frozen
uv run --project sdks/python --frozen foundation-sdk-generate --catalog contract/generated/catalog.json --check
uv run --project sdks/python --frozen pytest sdks/python/tests
uv run --project sdks/python --frozen python sdks/python/examples/registration-facts.py
uv run --project sdks/python --frozen python sdks/python/examples/manifest.py
uv run --project sdks/python --frozen python sdks/python/examples/identity-context.py
uv run --project sdks/python --frozen python sdks/python/examples/context-envelope.py
uv build --project sdks/python --out-dir "$(mktemp -d)"
```

测试包含真实 wheel/sdist 构建和归档内容检查；`foundation-sdk-generate` 的 `--catalog` 为必填参数。需要更新生成物时，先执行同一命令并去掉 `--check`，随后再运行上述检查。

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

## 跨语言 conformance

```bash
uv sync --project conformance --frozen
uv run --project conformance --frozen pytest conformance/tests
bash conformance/run-l0.sh
bash conformance/check-isolation.sh
```

两个入口默认在操作系统临时目录重新构建三种制品。L0 执行当前 493 条向量（122/371），其中历史六文件 170 条（含 T01 RegistrationFacts）、S02/S03/S04 225 条、S06 98 条；三个隔离消费者分别安装实际 wheel、sdist 和 npm tarball，并执行双语言公共入口可运行的当前 catalog 向量。最终制品级计数、逐向量结果和报告哈希以本 PR 的实际 conformance 证据为准。`conformance/reports/` 是带本机路径的临时报告目录，不属于提交内容；详细路由、报告和显式制品参数见 [conformance/README.md](conformance/README.md)。

CI（GitHub Actions）对上述 docs、contract、Python、TypeScript 和 conformance 五类检查分别提供真实信号。GitHub 的 `main` 由分支保护约束：变更只能通过 Pull Request 合并，`contract`、`python`、`typescript`、`conformance`、`docs` 五项检查为必需检查，PR 分支必须与 `main` 保持最新（strict），管理员同样受约束（`enforce_admins`）；禁止 force push 和删除 `main`，并要求线性历史。平台仅允许 squash merge。GitHub 的必需批准数为 0（仓库当前只有一个可操作的 GitHub 账号），非作者独立审查仍是项目合并门禁，不由平台批准数代替。平台配置、合并门禁与边界见 [docs/governance.md](docs/governance.md)。

## 后续生产实施顺序

1. 在 FC-S0 L0 之外补齐并冻结完整 Wire Contract 和语言无关 conformance 工具。
2. 并行实现最小 Foundation Core 与生产 SDK，并完成真实组件联合验证。
3. 在兼容矩阵明确后发布 Core 和 SDK，再接入业务模块。

上述均为后续工程事项；S04 局部 L0 结果不得外推为 FC-ALL、FS-00、FP-00、Core/SDK GA、完整协议互操作、真实 IdP/TrustBundle、安全、性能或灾备结论。

## 贡献

贡献流程、分支约定和验证要求见 [CONTRIBUTING.md](CONTRIBUTING.md)。代码托管在 GitHub：<https://github.com/Zacks-Zhang/system-foundation>，Pull Request、Issue 和 Actions 运行记录均在该仓库；Gitea 上的 `omni-agent/foundation` 仅作为历史平台保留，不再接收新 Pull Request 或合并。用户可见变化记录见 [CHANGELOG.md](CHANGELOG.md)，平台约束和分阶段治理安排见 [docs/governance.md](docs/governance.md)。

## 安全

漏洞报告路径见 [SECURITY.md](SECURITY.md)：报告前先核对仓库当前可见性，仓库公开时不存在私密报告入口，不得通过 Issue 或 Pull Request 披露漏洞细节；协作者与外部报告者的私密渠道均仍为 UNCOVERED。

## 许可证

本项目采用 [MIT 许可证](LICENSE)。
