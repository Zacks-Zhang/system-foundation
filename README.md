# system-foundation

system-foundation 是 omni-agent 的公共底座仓库，包含组织与鉴权、日志与审计，以及业务模块强制接入使用的 Foundation SDK。Foundation 不承载知识库、模型、Agent 等具体业务概念。

> 当前交付为 S05/OP320 的 Policy、RBAC、PolicyExpr 与 DataScope 领域绿色纵切，并保留 S04 Context Envelope、AuthorizationScope、ResourceFacts/ActionInvocation、RequestBinding、Replay/Nonce、AsyncContextRecord，以及 S03 身份、S02 Manifest/Resource/Action/URN 与 T01 RegistrationFacts 回归。该切片包含机器可读契约、Python/TypeScript 公共消费者、可执行示例和跨语言制品验证；真实 Policy 服务、Foundation Core、IdP/RegistrationFacts 服务，以及生产 Trust/Snapshot 材料仍未交付。

## 当前内容

- [设计索引](docs/design/foundation/README.md)：强制依赖、产品矩阵、交付顺序和工程工作包。
- [Foundation 平台设计](docs/design/foundation/platform-design.md)：身份组织、策略、审批、审计观测、Portal、存储与部署。
- [Foundation SDK 设计](docs/design/foundation/sdk-design.md)：Python、TypeScript Node/Web 的公共 API、运行时和发布契约。
- [Wire Contract 与兼容性](docs/design/foundation/wire-contract.md)：跨进程、跨语言的 schema、签名、摘要、事件、错误和兼容规则。
- [契约工具](contract/README.md)：从 Wire 机器块生成 catalog、63 份 closed schema、局部 OpenAPI 和 10 份语言中立向量，并提供 Policy/RBAC/AST/DataScope、JCS/digest、RegistrationFacts、Manifest、身份、Context、Replay/Nonce、Descriptor JWS、兼容性和 Problem 校验。
- [Python SDK](sdks/python/README.md)：Python 3.12 的生成类型，PolicyBundle/RBAC/PolicyExpr/DataScope、RegistrationFacts、Manifest/Resource/Action/URN、身份上下文和 S04 调用绑定公共 API，Ed25519 JWS 签名/验签和 Problem 能力。
- [TypeScript SDK](sdks/typescript/README.md)：Node.js 的生成类型，PolicyBundle/RBAC/PolicyExpr/DataScope、RegistrationFacts、Manifest/Resource/Action/URN、身份上下文和 S04 调用绑定公共 API，Ed25519 JWS 签名/验签和 Problem 能力；当前不包含 Web 运行时。
- [L0 conformance](conformance/README.md)：按 catalog source/operation 路由，比较 Python、TypeScript 与 source expected 三方结果，并验证 wheel、sdist 和 npm tarball 的内容及隔离安装。
- [Contract 1.0 迁移与兼容说明](docs/migrations/foundation-contract-1.0.md)：RegistrationFacts、S02–S05 初始全集补齐、无数据迁移的前提和未覆盖边界。

当前 Wire source SHA-256 为 `sha256:30659f2210756f223f2e4a8bbb364ed0de42eecf93b16916fefc79bd11c10de1`，catalog identity 为 `sha256:968b973b5018dae944a52b21c8229d818345ebe023d4ad7e259471128a73461d`，catalog 文件 SHA-256 为 `sha256:e3c031a35c1de5fb690c815c68e56fed87a29cae2a58e436068ab8695d48b2e5`，OpenAPI SHA-256 为 `sha256:0f5212d1d9d016ded2155857a4705c253ff8d2bb2409d436f492fe8cf82d256a`，Policy 向量文件 SHA-256 为 `sha256:b0b2a3689759c341dfab4fba1a3e479a281318ec667a2ce227c3dcab35e9285e`。

当前 catalog 为 63 份 JSON Schema（61 个顶层 object）、10 个向量文件、74 个 artifacts（连同 catalog 共 75 个生成 JSON 文件）；向量为 487 条（130 accepted / 357 rejected），其中 Policy 92 条（32 accepted / 60 rejected）、历史六文件 170 条（41/129）、Manifest 103 条（27/76）、身份上下文 64 条（14/50）、S04 调用绑定 58 条（16/42）、独立 Descriptor JWS 75 条（6/69）。第 3 轮新增 16 条 Policy 向量，accepted +7、rejected +9。

S05 新增 `PolicyScope`、`PolicyBundle`、`PolicyDependency`、`PolicyFragment`、`PolicyRule`、`RoleDefinition`、`RolePermission`、`RoleBinding`、`PolicyHead`、`PolicyExpr`、`DataScope` 及摘要 preimage 语义。双语言公共入口支持确定性 RBAC 编译、GLOBAL→TENANT→CALLER 合成、DENY 优先、PolicyHead 恢复检查、受限 AST 求值、DataScope 在业务查询前编译，以及 Hook legacy `{operator:"TRUE"}`/完整 PolicyExpr、DelegationGrant 非空约束和 AuthorizationScope 非空 DataScope 的成对摘要校验。

第 1 轮独立审查后的硬化语义要求双语言在 SDK 内重算 DIRECT `source_digest` 并核对 revision；拒绝重复或冲突的 RBAC role/binding；所有集合按 RFC 8785 canonical bytes 排序；逐项绑定 RBAC dependency scope/digest；常规 validate/decision 也从 bundle 重算 `manifest_set_digest` 并拒绝额外 action；从实际内容推导 `required_features` 且拒绝未知 feature；PolicyHead 保持同 scope 与非降级 compiler provenance；编译要求显式有效时间；运行期拒绝非规范 AND/OR；selector 对 null/缺失 tenant 稳定 DENY；无序 feature 先规范化且 compile input 闭合；dispatcher 将缺字段统一映射为 `invalid_request`。文件系统与测试只证明这些本地语义，不代表生产 Policy 服务。

第 3 轮继续闭合输入规范化与 provenance：`STRING_SET` 按每个完整元素的 JCS UTF-8 字节排序，逆序输入在 canonical/digest 前稳定规范化为同一结果；`AND`/`OR` 仍严格要求发布和运行期写值均为 canonical。DataScope `required_features` 从实际 source、算子和字段映射精确推导。PolicyFragment 拒绝重复且相同或冲突的 rule/effective-action identity。非 ACTIVE、过期或已撤销 binding 只作为历史 RBAC input digest 材料，不解析其 stale role revision，也不生成规则；ACTIVE stale revision 仍整次失败。`PolicyCompileInput` 同时要求 `resource_attribute_types` 的 resource-type URN 数组与 `resource_attribute_type_map` 的 attribute-name→type 映射，并由 JSON Schema 和 Contract 双层闭合，禁止旧单字段或模糊替代。

S04 继续提供 `ContextEnvelope`、`AuthorizationScope`、`ResourceFacts`、`ActionInvocation`、`RequestBinding`、`SemanticHeaders`、`HTTPBody`、`ReplayRecord`、`NonceRecord` 与 `AsyncContextRecord` 的已实现契约和双语言 L0 行为；S03 身份、S02 Manifest/Resource/Action/URN 与 T01 四态保持回归。

S03 继续覆盖稳定 `principal_digest`、完整 `execution_context_digest`、ActorAssertion 验签后 reference 单向合成、ExternalSubject 与 DelegationGrant root→leaf 结构衰减；session、delegation 和角色变化不能改变 principal，issuer、实际 key thumbprint、assertion digest/reference 错绑和委托扩权、断链均拒绝。S02 继续固定 Manifest namespace/event/风险/审批边界，T01 继续固定 Manifest 四态与只有双方 ACTIVE 可执行。以上范围只证明当前契约、双语言公共消费者和三个隔离安装制品的 L0 行为，不构成真实服务、生产互操作或准入证明。

当前未发布正式版本。Python 和 TypeScript 命令构建的是本地产物，TypeScript 包仍标记为 `private`。Policy/RBAC/AST/DataScope 与 ContextEnvelope/AsyncRecord JWS 验签已有本地语义和跨语言 L0 验证；真实 Policy 服务、持久策略 DB/cache、生产 TrustBundle/bootstrap、Snapshot、Fence、Approval、生产 HTTP/MCP/WebSocket、真实 IdP/Foundation/Core/Postgres/Collector、持久 Replay/Nonce 及其跨实例与灾备语义、`registration_revision` 首次分配值及并发/恢复分配规则、完整 L2/L3、部署、安全、性能、供应链发布、生产准入和 GA 仍为 **UNCOVERED**。独立 `SERVER_SESSION` principal 形态也未在本片提供。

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

文档检查器使用 `requirements-docs.txt` 中固定版本的 PyYAML。在仓库根目录创建隔离环境并执行检查：

```bash
uv venv --python 3.12.12 --seed --clear .venv
.venv/bin/python -m pip install --disable-pip-version-check --no-cache-dir --requirement requirements-docs.txt
.venv/bin/python scripts/check_workflow.py
.venv/bin/python scripts/check_docs.py
.venv/bin/python -m py_compile scripts/check_docs.py scripts/check_workflow.py
```

这些步骤检查工作流结构、必需文档、本地链接、代码围栏、尾随空格、设计稿占位符、S05 当前状态/计数事实和验证脚本语法。CI 在隔离 runner 中安装同一固定版本依赖并执行相同脚本。

## 契约验证

契约项目使用 `contract/uv.lock` 固定直接和间接依赖及 hash。在仓库根目录执行：

```bash
uv sync --project contract --frozen
uv run --project contract --frozen foundation-contract generate --source docs/design/foundation/wire-contract.md --output contract/generated
uv run --project contract --frozen foundation-contract generate --source docs/design/foundation/wire-contract.md --output contract/generated --check
uv run --project contract --frozen foundation-contract validate --catalog contract/generated/catalog.json
uv run --project contract --frozen pytest contract/tests
```

Wire Markdown 机器块是唯一机器输入；`contract/generated` 和 Wire 中标记包围的生成片段均由生成器维护。`--check` 检测 source/artifact drift、漏文件和手改，不写回。Policy/RBAC/AST/DataScope、Workload 与 RegistrationFacts canonical bytes/digest、四态读取和仅 ACTIVE 执行、RFC 8785、重复键、domain separator、版本/feature、S04 scope/request/async/replay/nonce 和 Problem 的正负语义测试均由该项目执行，`scripts/check_docs.py` 只校验文档状态与生成计数，不维护第二套安全语义。

局部 OpenAPI 包含 63 个本片与历史 components，以及 Manifest 提交/读取和 Workload Registration 的四条实际路径。全部 components 通过标准 Draft 2020-12 metaschema 校验，且均不保留 `$id`；含非空 fragment 的 `$id` 或非法 component schema 会由 conformance 拒绝。Policy 与 Context 对象只有语言中立 schema、SDK 本地语义和 L0 验证，没有生产 HTTP/MCP/WebSocket 路径；真实 Policy 服务、Trust/Fence 以及第 10 章其余 API 仍未实现，不能当作完整 Foundation API。

## Python SDK 验证与构建

```bash
uv sync --project sdks/python --frozen
uv run --project sdks/python --frozen foundation-sdk-generate --catalog contract/generated/catalog.json --check
uv run --project sdks/python --frozen pytest sdks/python/tests
uv run --project sdks/python --frozen python sdks/python/examples/registration-facts.py
uv run --project sdks/python --frozen python sdks/python/examples/manifest.py
uv run --project sdks/python --frozen python sdks/python/examples/identity-context.py
uv run --project sdks/python --frozen python sdks/python/examples/context-envelope.py
uv run --project sdks/python --frozen python sdks/python/examples/policy.py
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
node sdks/typescript/examples/policy.mjs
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

两个入口默认在操作系统临时目录重新构建三种制品。L0 执行当前 487 条向量（130/357），其中历史六文件 170 条、Manifest 103 条、身份 64 条、S04 Context 58 条和 S05 Policy 92 条；三个隔离消费者分别安装实际 wheel、sdist 和 npm tarball，并分别执行 92 条 Policy 向量（32/60）。`sdks/typescript/scripts/check-package.mjs` 只负责 npm tarball 的 Manifest、身份和 Context consumer，Policy 三制品执行责任属于 `conformance/check-isolation.sh`。最终制品级计数、逐向量结果和报告哈希以本 PR 的实际 conformance 证据为准。`conformance/reports/` 是带本机路径的临时报告目录，不属于提交内容；详细路由、报告和显式制品参数见 [conformance/README.md](conformance/README.md)。

CI 对上述 docs、contract、Python、TypeScript 和 conformance 五类检查分别提供真实信号。五类检查全绿和非作者独立审查是项目合并约定，不代表 GitHub branch protection 已配置，平台边界见 [docs/governance.md](docs/governance.md)。

## 后续生产实施顺序

1. 在 FC-S0 L0 之外补齐并冻结完整 Wire Contract 和语言无关 conformance 工具。
2. 并行实现最小 Foundation Core 与生产 SDK，并完成真实组件联合验证。
3. 在兼容矩阵明确后发布 Core 和 SDK，再接入业务模块。

上述均为后续工程事项；S05 局部 L0 结果不得外推为 FC-ALL、FS-00、FP-00、Core/SDK GA、完整协议互操作、真实 Policy 服务、真实 IdP/TrustBundle、安全、性能或灾备结论。

## 贡献

贡献流程、分支约定和验证要求见 [CONTRIBUTING.md](CONTRIBUTING.md)。用户可见变化记录见 [CHANGELOG.md](CHANGELOG.md)，平台约束和分阶段治理安排见 [docs/governance.md](docs/governance.md)。

## 安全

现有协作者可按 [SECURITY.md](SECURITY.md) 使用私有仓库 Issue 报告；请勿通过公开渠道披露漏洞细节。外部 Private vulnerability reporting 和其他外部私密渠道仍为 UNCOVERED。

## 许可证

本项目采用 [MIT 许可证](LICENSE)。
