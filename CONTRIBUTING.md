# 贡献指南

## 开始之前

- 文档修正和小范围治理改进可直接创建 Issue 或 Pull Request。
- 新增 Foundation 能力、重大重构、新依赖、契约破坏或生产接入方式变化，请先通过 Issue 讨论目标、边界和兼容性影响。
- 安全漏洞请勿通过公开 Issue 或 Pull Request 披露，先查看 [SECURITY.md](SECURITY.md)。

## 本地开发

仓库当前包含 S05 PolicyBundle/RBAC/PolicyExpr/DataScope 局部契约切片，以及 S04 Context Envelope/Scope/RequestBinding/Replay/Async、S03 身份上下文、S02 Manifest/Resource/Action/URN、T01 RegistrationFacts 回归、Python/TypeScript 公共消费者和 catalog 驱动跨语言 conformance。验证工具链固定为 Python 3.12.12、Node.js 22.22.0 和 uv 0.9.8；所有命令均从仓库根目录执行。文档检查器依赖 `requirements-docs.txt` 中固定版本的 PyYAML：

```bash
uv venv --python 3.12.12 --seed --clear .venv
.venv/bin/python -m pip install --disable-pip-version-check --no-cache-dir --requirement requirements-docs.txt
.venv/bin/python scripts/check_workflow.py
.venv/bin/python scripts/check_docs.py
.venv/bin/python -m py_compile scripts/check_docs.py scripts/check_workflow.py
```

这些步骤对应 CI 的 docs 检查。新增或修改运行时代码、命令和依赖时，必须在同一 PR 更新本文和实际 CI，不得保留无法执行的占位命令。

契约生成漂移、目录校验和测试：

```bash
uv sync --project contract --frozen
uv run --project contract --frozen foundation-contract generate --source docs/design/foundation/wire-contract.md --output contract/generated
uv run --project contract --frozen foundation-contract generate --source docs/design/foundation/wire-contract.md --output contract/generated --check
uv run --project contract --frozen foundation-contract validate --catalog contract/generated/catalog.json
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
uv run --project sdks/python --frozen python sdks/python/examples/policy.py
uv build --project sdks/python --out-dir "$(mktemp -d)"
```

需要更新 Python 生成物时，先执行同一 `foundation-sdk-generate` 命令并去掉 `--check`。`--catalog` 不能省略。TypeScript SDK 的安装、生成漂移、类型检查、测试、构建和真实 tarball 隔离安装：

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

跨语言向量、实际 wheel/sdist/npm tarball 构建和三个隔离消费者：

```bash
uv sync --project conformance --frozen
uv run --project conformance --frozen pytest conformance/tests
bash conformance/run-l0.sh
bash conformance/check-isolation.sh
```

契约和 SDK 生成物只能由对应生成器维护，不得手改 `contract/generated`、Wire 生成片段或 `_generated`。catalog identity 或 Wire source 变化会更新 catalog digest，并合法传递到既有 schema/向量制品；审查时必须核对完整生成 diff，不能只保留新增文件或还旧摘要。新增 catalog 对象或向量时，同一 PR 必须同步 Contract、Python、TypeScript、conformance、公共入口、可执行示例和实际文档，并由双语言与三个隔离消费者真正执行每个新向量。新增依赖必须评估 RFC/格式能力、license、精确版本和锁文件 hash；生产语义代码不得引入测试密钥、conformance fixture 或第二套 JCS/digest 实现。`conformance/reports/` 是临时输出，不得提交。

上述命令对应 CI 的 docs、contract、Python、TypeScript 和 conformance 五类检查。当前 catalog 为 63 份 JSON Schema（61 个顶层 object）、10 个向量文件、74 个 artifacts（连同 catalog 共 75 个生成 JSON 文件）；L0 应有 487 条唯一向量（130 accepted / 357 rejected），其中 Policy 92 条（32 accepted / 60 rejected）、历史六文件 170 条（41/129）、Manifest 103 条（27/76）、身份上下文 64 条（14/50）、S04 调用绑定 58 条（16/42）。第 3 轮相对第 2 轮新增 16 条 Policy 向量，accepted +7、rejected +9。新增 S05 向量必须由 Python、TypeScript 和 conformance 运行，并由 wheel、sdist、npm tarball 三个隔离安装制品各执行 92 条 Policy 向量（32/60）。`sdks/typescript/scripts/check-package.mjs` 只覆盖 npm 包的 Manifest/身份/Context consumer；Policy 的三制品执行必须核对 `conformance/check-isolation.sh`。提交 PR 前必须在本地执行并记录退出码；PR 上还必须核对五类真实 check 全部成功并保存运行 URL。S05 L0 不证明真实 Policy 服务、持久策略 DB/cache、生产 TrustBundle/bootstrap、当前 workload key/registration 状态、持久 Replay/Nonce、真实传输、真实组件、生产互操作或 GA。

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

风险等级由变更内容决定，用于确定审查重点和验证深度，不用于虚构额外审批人数。每个 PR 都要给出可执行的回滚方式和验证点。通常通过 `git revert <squash-merge-commit>` 还原合并提交并重新运行五类检查恢复；涉及生成物时必须从同一规范源重新生成，不能只还原文档或部分生成文件。尚未合并的变更可关闭 PR 并删除短分支。

## Pull Request

1. 按模板说明背景、主要变更、实际验证结果、风险等级、回滚和文档影响，并关联相关 Issue。
2. PR 标题和描述使用英文，标题遵循 Conventional Commits；使用 squash merge 时，最终合并提交标题也须符合同一规范。分支内的临时提交无需为匹配最终标题反复改写历史。
3. 合并前必须由至少一名非作者完成独立审查。agent 可以辅助发现和修复问题，但不能批准自己的变更或代替维护者合并。
4. 审查最多三轮；同类问题一次修完，新提交后重跑受影响检查。超过三轮仍未收敛时升级维护者决定，不继续自动循环。
5. 五类 CI 检查全绿且独立审查完成后，由维护者使用 squash merge。合并后删除来源短分支，并更新或关闭关联 Issue。
6. CI 和独立审查是当前项目合并约定，不表示 GitHub branch protection 或 required checks 已在平台强制；实际边界见 [docs/governance.md](docs/governance.md)。

## 设计与契约变更

- Foundation 不得引入知识库、模型、Agent 等具体业务分支；业务概念只能通过通用 Manifest、URN、action 或版本化扩展表达。
- 不得新增 standalone 生产模式、可选 SDK、生产本地 Foundation Adapter、运行时模式切换、影子 IAM 或双事实源。
- 修改 Wire Contract 时，必须同步更新相关平台、SDK、golden vectors、兼容性说明和验证命令。设计通过不等于实现或实测通过。
- RegistrationFacts 的 Manifest 四态均可读取，只有 Manifest/workload 双方 ACTIVE 可执行；workload 不得增加 ACCEPTED。`DISABLED` 是未冻结 Contract 1.0 初始全集修正，保持 `min_reader_minor=0`，不新增 feature/minor、状态映射或兼容层。若发现真实已发布 RegistrationFacts/GA 消费者，必须停止该前提并重新进行兼容决策；`registration_revision` 首值、并发与恢复分配不得由实现或 golden 私选。
- Manifest/Resource/Action/URN 必须保持闭合对象、domain-separated digest、declared/effective category 边界和强制审批提升。Principal 必须与 session/delegation/角色变化解耦；Execution 摘要必须覆盖 schema/contract_version、principal、session、delegation、assertion reference、identity revision/epoch 和 extensions。ActorAssertion body 只能含顶层 issuer 与 `AssertionActorContext`，不得预置 assertion digest/reference、重复身份副本或原始凭证；验签后才能由实际 key、issuer 和完整 body digest 生成 reference 与 ExecutionContext。DelegationGrant 必须验证 issuer/audience/proof、当前状态引用和 root→leaf digests，任何扩权、断链、替换 end user、延长窗口或失效父节点都拒绝；非空 `resource_constraints`/DataScope 必须校验摘要并只允许父级等值或 `AND[parent,extra]` 缩窄。
- S05 的 Hook 同时接受 legacy `{operator:"TRUE"}` 和完整 PolicyExpr。Policy/RBAC/AST/DataScope 必须保持确定性摘要、跨 scope 零泄漏、DENY 优先和发布/运行双预算；SDK validate/decision 必须重算 DIRECT source digest、从内容推导并校验 feature、重算 manifest set、逐项校验 dependency/RBAC 输入，并在运行期拒绝非规范 AST。PolicyHead 不得跨 scope 或降低 compiler provenance；RBAC 编译必须取得显式有效时间，重复/冲突输入和 locale 相关排序均拒绝。selector 遇 null tenant 返回稳定的不匹配/ERROR→DENY，dispatcher 对缺字段统一 `invalid_request`。
- 第 3 轮新增边界必须保留：`STRING_SET` 按完整元素的 JCS 字节排序并把逆序在 digest 前规范化为同一结果，AND/OR 仍严格 canonical；DataScope features 精确推导；fragment 重复 identity 拒绝；inactive binding 仅进入历史 digest、不解析 stale revision；`PolicyCompileInput.resource_attribute_types` 是 URN 数组，`resource_attribute_type_map` 是 attribute-name→type 映射，两字段同时必填并由 Schema/Contract 双重闭合。
- `module_namespace` 必须约束本 Manifest 的事件名域，并且必须由同一 `publisher_id` 的 ownership 显式覆盖；`namespace_validate` 也支持直接校验委托的 module namespace。EventSchema `properties` 的每个值必须是 schema 对象；完整 `event_type` 逐段按 `(?:[a-z][a-z0-9-]{0,62}\\.)+[a-z][a-z0-9-]{0,62}`、每段不超过 63 字节校验。时间进入线值必须是 `YYYY-MM-DDTHH:mm:ss.sssZ` 的严格 UTC；submission 必须拒绝 revision 回退、超过当前 reader minor 或未知 feature；Foundation action 必须满足 create/update、delete、manage、execute 的最低风险，重复签名 `kid` 和重复 key thumbprint 必须拒绝。JWS header 仅支持已注册 `crit:["b64"]` 与 `b64:true`，拒绝 `b64:false` 和未知 crit。拒绝不得保留 canonical bytes、submission status、Approval 派生 digest 或副作用；URN/namespace 不得做 Unicode、大小写、punycode 或越权“修正”。Trust/Fence/Approval 实装、真实 Policy 服务、HTTP/Event/Audit/Usage 全量能力、真实 IdP/TrustBundle 和真实组件仍为 **UNCOVERED**。
- S04 的 ContextEnvelope 与 AsyncContextRecord 必须使用独立 JWS typ/用途和注入 trust view 的真实 Ed25519 验签；生产 TrustBundle/bootstrap、当前 workload key/registration 状态仍不得伪装为已实现。Envelope/Async 不得复制身份、携带原始 token/cookie/bearer/API Key 或持久化派生 `scope_digest`。ActionInvocation 的比较基准只能是由验签 Envelope 或受信派生器生成的不透明 `VerifiedAuthorizationScope` provenance seal；裸 dict、普通对象、序列化 scope/digest 和业务自报 expected scope 都必须拒绝。Async 纯验证不得暗含 current actor 恢复；restore/admission 必须强制 current actor，并对 session/delegation/assertion reference 做双向 presence 比较；非 null session/delegation 必须按完整 canonical 对象相等，不能做字段子集比较。凭证扫描必须按结构路径做精确豁免，仅允许明确的 `authorization_scope` 与 `token_id_digest` 结构位置通过；不得因为 extension 或 semantic header 使用同名键而放行，其他键仍按 camel/kebab/snake 边界规范化后拒绝 auth/token/secret/credential 语义。共享 audience 的多 tenant/caller mapping 仍为 UNCOVERED 注册事实源，tenant 不能由 audience 推导。HTTPBody raw bytes 必须保持私有，不得进入线对象、日志、`repr`、异常、审计、trace 或公共 getter，content type 限 1..256 字符；Python 仅用模块私有 WeakKeyDictionary 按对象身份登记 verified registry，registry 只存私有 bytes；实例不保存 security snapshot，反射、替换公开字段或 re-copy 不能伪造 provenance；NumericDate 在 schema 范围内但语言时间转换溢出时统一返回 `invalid_request`。Scope/action/resource selector/operation/payload/完整 ResourceFacts 必须精确绑定，机械衰减不得改变 action/resource/operation/payload/facts、混用 collection/instance、放松字段/freshness/approval 或延长 deadline。RequestBinding 必须使用原始 body bytes 和同一 semantic headers 对象，拒绝 body/header/path/query 篡改、content-type 错配、重复 query/header 歧义和 unsafe body 降级。Replay owner `(iss,aud,jti)` 与 Nonce owner `(purpose,nonce)` 必须分离，`LOCAL_READ` 必须消费 jti；`InMemoryReplayStore`/`InMemoryNonceStore` 仅可为 test adapter，不能作为生产、跨实例、重启或灾备证据。
- OpenAPI components 必须逐个作为 Draft 2020-12 schema 校验；component 副本只能使用文档根可解析的 `#/components/schemas/<name>/$defs/...` 引用，不得保留 `$id`。含非空 fragment 的 `$id`、残留 `$id` 或非法 component schema 的回归必须失败。
