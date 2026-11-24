# system-foundation

system-foundation 是 omni-agent 的公共底座仓库，包含组织与鉴权、日志与审计，以及业务模块强制接入使用的 Foundation SDK。Foundation 不承载知识库、模型、Agent 等具体业务概念。

> 当前交付为 S04/OP305 的 Context Envelope、AuthorizationScope、ResourceFacts/ActionInvocation、RequestBinding、Replay/Nonce 与 AsyncContextRecord 局部绿色纵切，并保留 S03 Principal/Execution/ActorAssertion/Delegation、S02 Manifest/Resource/Action/URN 与 T01 RegistrationFacts 回归：包含机器可读契约、Python/TypeScript 公共消费者、可执行示例和跨语言制品验证。仓库仍无可部署的 Foundation Core、真实 IdP/RegistrationFacts 服务，也未实现生产 TrustBundle/bootstrap、持久 Replay/Nonce 和完整 Foundation SDK。

## 当前内容

- [设计索引](docs/design/foundation/README.md)：强制依赖、产品矩阵、交付顺序和工程工作包。
- [Foundation 平台设计](docs/design/foundation/platform-design.md)：身份组织、策略、审批、审计观测、Portal、存储与部署。
- [Foundation SDK 设计](docs/design/foundation/sdk-design.md)：Python、TypeScript Node/Web 的公共 API、运行时和发布契约。
- [Wire Contract 与兼容性](docs/design/foundation/wire-contract.md)：跨进程、跨语言的 schema、签名、摘要、事件、错误和兼容规则。
- [契约工具](contract/README.md)：从 Wire 机器块生成 catalog、47 份 closed schema、局部 OpenAPI 和九份向量，并提供 JCS/digest、RegistrationFacts、Manifest、Principal/Execution/ActorAssertion/Delegation、Context/Scope/RequestBinding、Replay/Nonce、AsyncContextRecord、Descriptor JWS、兼容性和 Problem 校验。
- [Python SDK](sdks/python/README.md)：Python 3.12 的生成类型，RegistrationFacts、Manifest/Resource/Action/URN、身份上下文和 S04 调用绑定公共 API，Ed25519 JWS 签名/验签和 Problem 能力。
- [TypeScript SDK](sdks/typescript/README.md)：Node.js 的生成类型，RegistrationFacts、Manifest/Resource/Action/URN、身份上下文和 S04 调用绑定公共 API，Ed25519 JWS 签名/验签和 Problem 能力；当前不包含 Web 运行时。
- [L0 conformance](conformance/README.md)：按 catalog source/operation 路由，比较 Python、TypeScript 与 source expected 三方结果，并验证 wheel、sdist 和 npm tarball 的内容及隔离安装。
- [Contract 1.0 迁移与兼容说明](docs/migrations/foundation-contract-1.0.md)：RegistrationFacts、S02、S03 与 S04 初始全集补齐、无数据迁移的前提和未覆盖边界。

当前 Wire source SHA-256 为 `sha256:cc2db996403231f4e4c1dc6696dd05a7f06f8c46a50a0407b5d5923c2e2f0dc0`，catalog identity 为 `sha256:ddcdaf7848ad99152e7e1106422c8fdb2ee24ac3bb9b5c17640b698721fff596`，catalog 文件 SHA-256 为 `sha256:3a83230d562e66b1904eacc0f4cd17ae224a8ef31cb37c6cf7286e8fede5d9c4`，OpenAPI SHA-256 为 `sha256:a5d277ca2044f6c185b4cdf805626380dee5bb68ad0b1644ae09e2a48119dd37`，S04 向量文件 SHA-256 为 `sha256:f39e36abf1e2a405d51eff8b7ca161269cc82ba2ef63d93d82f3026d0b261ab8`。

按当前机器源复算，九份向量合计 383 条，包含 97 accepted 和 286 rejected。历史六文件保持 337 条（82/255）；S02 Manifest/Resource/Action/URN 为 103 条（27/76）；S03 身份上下文为 64 条（14/50）；S04 调用绑定为 46 条（15/31）。S04 新增 `ContextEnvelope`、`AuthorizationScope`、`ResourceFacts`、`ActionInvocation`、`RequestBinding`、`SemanticHeaders`、`HTTPBody`、`ReplayRecord`、`NonceRecord` 与 `AsyncContextRecord`，复用 S03 `FieldProjection`。大对象不复制身份或原始凭证；scope/action/resource/operation/payload/完整 ResourceFacts 与请求原始字节逐项绑定，派生的 `scope_digest` 不进入线对象。ContextEnvelope 与 AsyncContextRecord 通过注入 trust view 执行真实 Ed25519 JWS 验签；Replay owner 固定为 `(iss,aud,jti)`，Nonce owner 固定为 `(purpose,nonce)`，`LOCAL_READ` 必须消费 jti。`InMemoryReplayStore`/`InMemoryNonceStore` 只是本片 test adapter，不证明持久、跨实例或重启防重放。

S03 继续覆盖稳定 `principal_digest`、完整 `execution_context_digest`、ActorAssertion 验签后 reference 单向合成、ExternalSubject 与 DelegationGrant root→leaf 结构衰减；session、delegation 和角色变化不能改变 principal，issuer、实际 key thumbprint、assertion digest/reference 错绑和委托扩权、断链均拒绝。S02 继续固定 Manifest namespace/event/风险/审批边界，T01 继续固定 Manifest 四态与只有双方 ACTIVE 可执行。以上范围只证明当前契约、双语言公共消费者和三个隔离安装制品的 L0 行为，不构成真实服务、生产互操作或准入证明。

当前未发布正式版本。Python 和 TypeScript 命令构建的是本地产物，TypeScript 包仍标记为 `private`。真实 ContextEnvelope/AsyncRecord JWS 验签已实现，但生产 TrustBundle/bootstrap、当前 workload key/registration 状态、Policy/Trust/Fence/Approval、生产 HTTP/MCP/WebSocket、真实 IdP/Foundation/Core、持久 Replay/Nonce 及其跨实例与灾备语义、`registration_revision` 首次分配值及并发/恢复分配规则、完整 L2/L3、部署、安全、性能、供应链发布、生产准入和 GA 仍为 **UNCOVERED**。DataScope 与 `PolicyExpr` 仍只接受 null，完整缩权语义留给 S05；独立 `SERVER_SESSION` principal 形态也未在本片提供。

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

局部 OpenAPI 包含 47 个本片与历史 components，以及 Manifest 提交/读取和 Workload Registration 的四条实际路径。全部 components 通过标准 Draft 2020-12 metaschema 校验，且均不保留 `$id`；含非空 fragment 的 `$id` 或非法 component schema 会由 conformance 拒绝。Context Envelope 等 S04 对象只有语言中立 schema 和 SDK 本地校验，没有生产 HTTP/MCP/WebSocket 路径；第 10 章其余 API、真实服务以及 Policy/Trust/Fence 组件仍未实现，不能当作完整 Foundation API。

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

两个入口默认在操作系统临时目录重新构建三种制品。L0 执行当前 383 条向量（97/286），其中历史 337 条、S04 调用绑定 46 条；三个隔离消费者分别安装实际 wheel、sdist 和 npm tarball，并执行双语言公共入口可运行的当前 catalog 向量。最终制品级计数、逐向量结果和报告哈希以本 PR 的实际 conformance 证据为准。`conformance/reports/` 是带本机路径的临时报告目录，不属于提交内容；详细路由、报告和显式制品参数见 [conformance/README.md](conformance/README.md)。

CI 对上述 docs、contract、Python、TypeScript 和 conformance 五类检查分别提供真实信号。五类检查全绿和非作者独立审查是项目合并约定，不代表 GitHub branch protection 已配置，平台边界见 [docs/governance.md](docs/governance.md)。

## 后续生产实施顺序

1. 在 FC-S0 L0 之外补齐并冻结完整 Wire Contract 和语言无关 conformance 工具。
2. 并行实现最小 Foundation Core 与生产 SDK，并完成真实组件联合验证。
3. 在兼容矩阵明确后发布 Core 和 SDK，再接入业务模块。

上述均为后续工程事项；S04 局部 L0 结果不得外推为 FC-ALL、FS-00、FP-00、Core/SDK GA、完整协议互操作、真实 IdP/TrustBundle、安全、性能或灾备结论。

## 贡献

贡献流程、分支约定和验证要求见 [CONTRIBUTING.md](CONTRIBUTING.md)。用户可见变化记录见 [CHANGELOG.md](CHANGELOG.md)，平台约束和分阶段治理安排见 [docs/governance.md](docs/governance.md)。

## 安全

现有协作者可按 [SECURITY.md](SECURITY.md) 使用私有仓库 Issue 报告；请勿通过公开渠道披露漏洞细节。外部 Private vulnerability reporting 和其他外部私密渠道仍为 UNCOVERED。

## 许可证

本项目采用 [MIT 许可证](LICENSE)。
