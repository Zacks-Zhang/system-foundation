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

当前 Wire source SHA-256 为 `sha256:8e69cad0a841c12e9a1047057b9ee6ab78d2b5679d0e7dd5bd816108b26d440a`，catalog identity 为 `sha256:e980ec05bfbfab772427905608935c0d7aa03f7c2ace334398e85fc5b4e29817`，catalog 文件 SHA-256 为 `sha256:434fa7c6c841b3bd73b6356857b93f01611a544c1df4ccbea9ce08061c77c394`，OpenAPI SHA-256 为 `sha256:620335b3fa460c07eac29a35ab56695768d7965288051bee2eb59a730f3c16e9`，S04 向量文件 SHA-256 为 `sha256:d61626f6ab5212291c4dae327f64a1d1c53cb845dea67314c2258026d185fa24`。

按当前机器源复算，九份向量合计 395 条，包含 98 accepted 和 297 rejected。历史六文件保持 337 条（82/255）；S02 Manifest/Resource/Action/URN 为 103 条（27/76）；S03 身份上下文为 64 条（14/50）；S04 调用绑定为 58 条（16/42）。S04 新增 `ContextEnvelope`、`AuthorizationScope`、`ResourceFacts`、`ActionInvocation`、`RequestBinding`、`SemanticHeaders`、`HTTPBody`、`ReplayRecord`、`NonceRecord` 与 `AsyncContextRecord`，复用 S03 `FieldProjection`。ActionInvocation 只接受由验签 Envelope 或受信派生器生成的不透明 `VerifiedAuthorizationScope` provenance seal，普通对象、裸 dict 和自报摘要都拒绝；Async 区分纯记录验证与强制 current actor 的 restore/admission，session/delegation/assertion presence 必须双向一致，非 null 的 session/delegation 必须完整 canonical 相等。凭证扫描按结构路径豁免，只有明确的 `authorization_scope` 与 `token_id_digest` 结构位置可通过，任意 extension 或同名 semantic header 不获得豁免；凭证键仍跨 camel/kebab/snake 识别；HTTPBody 的 raw bytes 只作为私有同调用状态，content type 限 1..256 字符，线对象和诊断不出现 raw；Python 仅用模块私有 WeakKeyDictionary 按对象身份保存 verified registry，registry 中只存私有 bytes；VerifiedContext/VerifiedAuthorizationScope 实例不保存 security snapshot，反射、替换公开字段或 re-copy 都不能伪造 provenance；NumericDate schema 上界内但语言时间转换溢出的输入统一为 `invalid_request`。同一 audience 的多 tenant/caller mapping 仍属未实现的注册事实源，保持 UNCOVERED；audience 本身不决定 tenant。Replay owner 固定为 `(iss,aud,jti)`，Nonce owner 固定为 `(purpose,nonce)`，`LOCAL_READ` 必须消费 jti；`InMemoryReplayStore`/`InMemoryNonceStore` 只是本片 test adapter，不证明持久、跨实例或重启防重放。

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

两个入口默认在操作系统临时目录重新构建三种制品。L0 执行当前 395 条向量（98/297），其中历史 337 条、S04 调用绑定 58 条；三个隔离消费者分别安装实际 wheel、sdist 和 npm tarball，并执行双语言公共入口可运行的当前 catalog 向量。最终制品级计数、逐向量结果和报告哈希以本 PR 的实际 conformance 证据为准。`conformance/reports/` 是带本机路径的临时报告目录，不属于提交内容；详细路由、报告和显式制品参数见 [conformance/README.md](conformance/README.md)。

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
