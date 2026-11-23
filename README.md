# system-foundation

system-foundation 是 omni-agent 的公共底座仓库，包含组织与鉴权、日志与审计，以及业务模块强制接入使用的 Foundation SDK。Foundation 不承载知识库、模型、Agent 等具体业务概念。

> 当前交付为 S02/OP303 的 Manifest/Resource/Action/URN 局部绿色纵切，并保留 T01 RegistrationFacts 回归：包含机器可读契约、Python/TypeScript 公共消费者、可执行示例和跨语言制品验证。仓库尚无可部署的 Foundation Core、真实 RegistrationFacts 服务，也未实现生产接入所需的完整 Foundation SDK。

## 当前内容

- [设计索引](docs/design/foundation/README.md)：强制依赖、产品矩阵、交付顺序和工程工作包。
- [Foundation 平台设计](docs/design/foundation/platform-design.md)：身份组织、策略、审批、审计观测、Portal、存储与部署。
- [Foundation SDK 设计](docs/design/foundation/sdk-design.md)：Python、TypeScript Node/Web 的公共 API、运行时和发布契约。
- [Wire Contract 与兼容性](docs/design/foundation/wire-contract.md)：跨进程、跨语言的 schema、签名、摘要、事件、错误和兼容规则。
- [契约工具](contract/README.md)：从 Wire 机器块生成 catalog、26 份 closed schema、局部 OpenAPI 和七份向量，并提供 JCS、digest、RegistrationFacts、Manifest、Descriptor JWS、兼容性和 Problem 校验。
- [Python SDK](sdks/python/README.md)：Python 3.12 的生成类型，RegistrationFacts 与 Manifest/Resource/Action/URN 公共 API，Descriptor JWS 签名/验签和 Problem 能力。
- [TypeScript SDK](sdks/typescript/README.md)：Node.js 的生成类型，RegistrationFacts 与 Manifest/Resource/Action/URN 公共 API，Descriptor JWS 签名/验签和 Problem 能力；当前不包含 Web 运行时。
- [L0 conformance](conformance/README.md)：按 catalog source/operation 路由，比较 Python、TypeScript 与 source expected 三方结果，并验证 wheel、sdist 和 npm tarball 的内容及隔离安装。
- [Contract 1.0 迁移与兼容说明](docs/migrations/foundation-contract-1.0.md)：RegistrationFacts 与 S02 初始全集补齐、无数据迁移的前提和未覆盖边界。

当前 catalog identity 为 `sha256:38711c475a68858e7d4c3ced0b36e3d71a822966e9f522ef740451b99b66cac8`，catalog 文件 SHA-256 为 `sha256:5da721e24356dc6dd7931e75c1dd5613692cf72c3cba4f4a57dda0bb716fae90`，OpenAPI SHA-256 为 `sha256:98ad5fdc163869b7e3b8e82cf9573116254c35a36abea218a17a948a3b667fde`。

按当前机器源复算，七份向量合计 273 条，包含 68 accepted 和 205 rejected。历史六文件保持 170 条（41/129），其中 RegistrationFacts 为 25 条（7/18）；S02 Manifest/Resource/Action/URN 为 103 条（27/76），覆盖 Manifest 与闭合嵌套对象、ManifestSet、declared/effective category、强制审批提升、Approval operation/payload 双 digest、submission status、URN/namespace 和拒绝无派生。Manifest 校验还固定 module namespace 与事件同域及该 namespace 的 publisher ownership 绑定、EventSchema 属性位置和 full-segment 文法、严格三位毫秒 UTC、reader minor/feature 兼容、Foundation action 最低风险、重复签名 `kid`、可选/重复 key thumbprint 和 Hook 冲突；JWS header 仅接受已注册 `crit:["b64"]` 与 `b64:true`，拒绝 `b64:false` 和未知 crit。这些是声明级契约，不包含策略引擎、事件运行时、Hook 执行或生产 TrustBundle。RegistrationFacts 的 Manifest 四态均可读取，只有 Manifest/workload 双方 ACTIVE 可执行；workload 三态不变。三个隔离消费者分别安装实际 wheel、sdist 和 npm tarball，并执行历史回归与全部 103 条 Manifest 向量。以上范围只证明所记录契约与制品的 L0 行为，不构成真实服务、生产互操作或准入证明。

当前未发布正式版本。Python 和 TypeScript 命令构建的是本地产物，TypeScript 包仍标记为 `private`。Context/Policy/Trust/Fence/Approval 实装、HTTP/Event/Audit/Usage 全量路径、真实 Foundation/RegistrationFacts/Fence/Core、生产 TrustBundle/bootstrap 与真实密钥管理、`registration_revision` 首次分配值及并发/恢复分配规则、生产消费者、完整 L2/L3、生产部署、安全、性能、灾备、供应链发布、生产准入和 GA 均为 **UNCOVERED**。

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

Wire Markdown 机器块是唯一机器输入；`contract/generated` 和 Wire 中标记包围的生成片段均由生成器维护。`--check` 检测 source/artifact drift、漏文件和手改，不写回。Workload 与 RegistrationFacts canonical bytes/digest、四态读取和仅 ACTIVE 执行、RFC 8785、重复键、domain separator、版本/feature 和 Problem 的正负语义测试均由该项目执行，`scripts/check_docs.py` 不再维护另一套近似实现。

局部 OpenAPI 包含 26 个本片与历史 components，以及 Manifest 提交/读取和 Workload Registration 的四条实际路径。26 个 components 均通过标准 Draft 2020-12 metaschema 校验，其中 18 个带本地 `$defs`，且均不保留 `$id`；含非空 fragment 的 `$id` 或非法 component schema 会由 conformance 拒绝。第 10 章其余 API、HTTP 行为、真实服务和身份/策略/信任组件仍未实现，不能当作完整 Foundation API。

## Python SDK 验证与构建

```bash
uv sync --project sdks/python --frozen
uv run --project sdks/python --frozen foundation-sdk-generate --catalog contract/generated/catalog.json --check
uv run --project sdks/python --frozen pytest sdks/python/tests
uv run --project sdks/python --frozen python sdks/python/examples/registration-facts.py
uv run --project sdks/python --frozen python sdks/python/examples/manifest.py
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

两个入口默认在操作系统临时目录重新构建三种制品。L0 执行当前 273 条向量（68/205），其中历史 170 条、RegistrationFacts 25 条、Manifest 103 条；三个隔离消费者分别执行历史回归与全部 Manifest 向量。`conformance/reports/` 是带本机路径的临时报告目录，不属于提交内容；详细路由、报告和显式制品参数见 [conformance/README.md](conformance/README.md)。

CI 对上述 docs、contract、Python、TypeScript 和 conformance 五类检查分别提供真实信号。五类检查全绿和非作者独立审查是项目合并约定，不代表 GitHub branch protection 已配置，平台边界见 [docs/governance.md](docs/governance.md)。

## 后续生产实施顺序

1. 在 FC-S0 L0 之外补齐并冻结完整 Wire Contract 和语言无关 conformance 工具。
2. 并行实现最小 Foundation Core 与生产 SDK，并完成真实组件联合验证。
3. 在兼容矩阵明确后发布 Core 和 SDK，再接入业务模块。

上述均为后续工程事项；S02 局部 L0 结果不得外推为 FC-ALL、FS-00、FP-00、Core/SDK GA、完整协议互操作、安全、性能或灾备结论。

## 贡献

贡献流程、分支约定和验证要求见 [CONTRIBUTING.md](CONTRIBUTING.md)。用户可见变化记录见 [CHANGELOG.md](CHANGELOG.md)，平台约束和分阶段治理安排见 [docs/governance.md](docs/governance.md)。

## 安全

现有协作者可按 [SECURITY.md](SECURITY.md) 使用私有仓库 Issue 报告；请勿通过公开渠道披露漏洞细节。外部 Private vulnerability reporting 和其他外部私密渠道仍为 UNCOVERED。

## 许可证

本项目采用 [MIT 许可证](LICENSE)。
