# 变更日志

## Unreleased

### 新增

- 新增 GitHub `main` 分支保护（在本条目所在变更合并前启用并读回）：要求通过 Pull Request 合并，`contract`、`python`、`typescript`、`conformance`、`docs` 为必需检查且要求分支保持最新，管理员同样受约束，禁止 force push 和删除 `main`，并要求线性历史；GitHub 必需批准数为 0，非作者独立审查仍是项目合并门禁。README、CONTRIBUTING 和 docs/governance 同步更新平台设置、合并门禁、阻断验证与历史 Pull Request 状态。
- 新增 S05-01 阶段化 Policy 契约权威：Wire `PolicyOperationRegistry` 一次声明最终 18 个 operation，generator 派生 18 个闭合 request/result branch、Python/TypeScript 类型、operation inventory 与阶段 allowlist。Catalog 扩展至 67 个 schema；S05-01 callable/public router allowlist 为空，不生成 stub、alias 或兼容入口。
- 冻结 92 条 Policy vectors 为 inventory-only 历史回归（32 accepted / 60 rejected），`policy_bundle_validate` 标记 removed-without-alias，并建立独立 test-only oracle skeleton、全局预算/错误优先级定义和 raw-byte 基础负例。Policy 后续语义、真实服务与副作用保持 UNCOVERED。
- 导入 Foundation 平台、SDK、Wire Contract 和总体索引四份设计文档。
- 建立 catalog 契约生成链，输出 47 份 closed schema、含 Manifest/Workload Registration 四条实际路径的局部 OpenAPI 和九份语言无关向量。
- 增加 Python 3.12 和 Node.js 的 Descriptor/Context JWS 契约消费者，支持签名、验签、JCS/digest、RegistrationFacts 和 Problem 公共 API 及可执行示例。
- 增加 395 条跨语言向量（98 accepted / 297 rejected），以及 wheel、sdist 和 npm tarball 的内容检查、精确公共导出检查和三个隔离消费者验证。
- 新增 S04 Context Envelope/AuthorizationScope/ResourceFacts/ActionInvocation/RequestBinding/Replay/Nonce/AsyncContextRecord 绿色纵切：ContextEnvelope 与 AsyncContextRecord 对注入 trust view 执行真实 Ed25519 JWS 验签；ActionInvocation 只消费验签 Envelope 或受信派生器生成的 `VerifiedAuthorizationScope` provenance seal；Async 纯验证与要求 current actor 的 restore/admission 分离，session/delegation/assertion presence 双向一致，非 null 的 session/delegation 必须完整 canonical 相等。凭证扫描仅对明确的 `authorization_scope`/`token_id_digest` 结构路径豁免，extension 或同名 header 不能绕过；键名继续跨 camel/kebab/snake 统一拒绝。HTTPBody raw bytes 私有且 content type 限 256 字符，Python 仅用模块私有 WeakKeyDictionary 按对象身份登记 verified registry，registry 只存私有 bytes；实例不保存 security snapshot，反射、替换公开字段或 re-copy 不能伪造 provenance；NumericDate 转换溢出稳定返回 `invalid_request`。双语言绑定 action/resource/operation/payload/完整 ResourceFacts、原始 body 与 semantic headers，区分 collection/instance 并拒绝机械扩权、歧义传输和原始凭证进入线对象。Replay owner `(iss,aud,jti)` 与 Nonce owner `(purpose,nonce)` 分离，`LOCAL_READ` 消费 jti；内存 store 仅为 test adapter。新增 58 条向量（16 accepted / 42 rejected），总计 395 条（98 accepted / 297 rejected）。
- 增加覆盖 docs、contract、Python、TypeScript 和 conformance 的 GitHub Actions CI，并使用固定工具链和锁文件。
- 建立贡献指南、安全政策、Issue/PR 模板、文档同步、风险/回滚和非作者独立审查约定；仓库仅允许 squash merge，并在合并后自动删除来源分支。

### 变更

- CI job 超时上限改为依据 Gitea Actions 实测 job 耗时逐 job 推导：取 `max(2 × 最慢成功耗时, 2 × 仓库已观测工具下载步骤最慢耗时)`，向上取整到 5 分钟且不超过 60 分钟，不高于现值时保持；`ci.yml` 的 contract 为 20 分钟、python 为 15 分钟、typescript 为 15 分钟、conformance 为 20 分钟，`docs.yml` 的 docs 为 15 分钟；`scripts/check_workflow.py` 以单一常量 `MAX_TIMEOUT_MINUTES = 20` 约束所有 job 的 `timeout-minutes`，调整上限时必须同步该常量。（历史 Gitea 样本，不再指导当前平台；当前规则见 docs/governance.md）
- 仓库托管迁移到 Gitea（`omni-agent/foundation`），CI 由仓库级 Gitea Actions runner 执行，`main` 分支保护要求五类检查成功并禁止直接 push；GitHub 仓库保留为历史仓库（未归档），项目约定不再接收 Pull Request。合并后来源分支删除改为合并时按 PR 选择（Gitea 只提供按 PR 的删除选项，仓库级 `default_delete_branch_after_merge` 是该选项的默认值，当前为 false，没有无条件的自动删除）。（历史记录；该期间的 GitHub 历史仓库约定已随 2026-12-10 的恢复失效，GitHub 恢复为唯一权威平台）
- 恢复 GitHub 为唯一权威代码托管与工作流平台：删除 `.gitea/`，PR 描述模板改为 `.github/PULL_REQUEST_TEMPLATE.md`（要求实际 GitHub Actions 运行链接、check 名称、风险/回滚、文档影响和非作者审查说明），README、CONTRIBUTING、SECURITY 与 docs/governance 的当前平台表述改为 GitHub；Gitea 仅作为明确标注的历史平台保留，不再接收新 Pull Request 或合并。
- CI job 超时规则改为 GitHub Actions 语义：job 耗时取 GitHub Actions job 记录，步骤耗时取日志中相邻 `##[group]Run` 行的时间戳；被 job 上限取消且仍在运行的工具下载步骤不提供耗时样本、不触发上限上调；历史 Gitea 样本仅作历史证据，不再指导当前平台，当前各 job 上限保持现值。
- `requirements-docs.txt` 的 `packaging` 固定为 26.3，与 `contract/uv.lock`、`sdks/python/uv.lock`、`conformance/uv.lock` 一致。
- CI 中固定的四个 GitHub Action 升级为原生声明 Node.js 24 运行时的版本，并继续以完整 40 位 commit SHA 固定：`actions/checkout` v4.2.2 → v7.0.1、`actions/setup-python` v5.6.0 → v7.1.0、`actions/setup-node` v4.4.0 → v7.2.0、`astral-sh/setup-uv` v6.7.0 → v10.4.2；`scripts/check_workflow.py` 的 `ACTIONS` 映射同步为相同 SHA，`tests/scripts/test_check_workflow.py` 新增两项回归测试：四个 Node.js 20 固定必须被 validator 拒绝，工作流中的固定 SHA 与版本注释必须与所记录的发布标签一致。job 名称、步骤命令、工具链版本和 Action 输入均未改变。Node.js 24 Action 要求 Actions Runner 不低于 v2.327.1；`astral-sh/setup-uv` 自 v10.3.3 起默认优先从 Astral Mirror 获取版本清单与 uv 包、以 GitHub 作为回退，上游说明已知校验和仍会校验。

### 安全

- 为现有协作者明确私有仓库 Issue 漏洞报告路径；外部 Private vulnerability reporting 和其他外部私密渠道仍为 UNCOVERED。
- 仓库迁移到 Gitea 且公开后，原私有仓库 Issue 漏洞报告路径不再适用；仓库公开时不存在私密漏洞报告入口，细节披露前先由维护者确认私密渠道（当前尚未建立）。（历史记录；当前平台为 GitHub）
- 安全政策改为以 GitHub 为当前平台：仓库公开且 GitHub Private vulnerability reporting 未启用（2026-12-10 读验 `enabled=false`），协作者与外部报告者的私密渠道仍为 UNCOVERED。

### 修复

- `scripts/check_workflow.py` 移除 Gitea 专用 `.gitea/workflows` guard、相关 import 与回归测试；新增 Action `with` 必须为映射的明确失败（`checkout with: null` 报 `checkout with must be a mapping: None`）及对应回归测试。
- `scripts/check_workflow.py` 拒绝布尔型 `timeout-minutes`，并在 `.gitea/workflows` 为普通文件、悬空符号链接或不可读目录时给出明确失败，避免无效配置或 Gitea Actions 忽略已校验工作流；新增 `tests/scripts/test_check_workflow.py` 回归测试，由 docs job 在编译校验脚本后执行。（历史记录；该 Gitea 专用 guard 已于 2026-12-10 移除）
- 修复 TypeScript Policy dispatcher 把 oracle 故障注入全局带进生产路径与发布包的问题（OP440）：生产 `executePolicyOperation` 不再读取任何注入状态，`dist/policy.js` 不再包含该全局；oracle 故障注入只经不进入 npm 发布包的测试专用入口 `executePolicyOperationWithRuntimeFault(rawBytes, fault)` 按次传入，运行时故障仍在 schema、聚合结构与 budget 校验之后、语义求值之前返回 `internal`；隔离门禁登记该仅测试源文件，并在其进入 tarball 时失败。
- 修复 `scripts/check_docs.py` 带多余位置参数时静默忽略参数并返回 0 的问题：任何参数都会在检查前以用法错误和退出码 2 结束；`scripts/check_workflow.py` 在 `.gitea/workflows/` 存在时即失败（Gitea Actions 默认优先读取该目录并忽略 `.github/workflows/`），避免出现未被校验的工作流或 CI 静默消失。（历史记录；该 Gitea 专用 guard 已于 2026-12-10 移除）
- 修正 S05-01 两轮定向复审 F-01..F-07：新增四个完整、schema-valid raw 预算 fixture，由在库索引绑定 bytes、长度、SHA-256、受限 control 与唯一超限目标；保留 `json_nodes=8192` 和 work formula，将 work 上限调整为 `16384`，并要求 work plus-one 实际为 `16385`。runner 拒绝缺 fixture、hash/length/control 篡改、路径越界和额外目标超限；design/product fixture payload 与 schema 通过可执行摘要和 normalizer `--check` 双向绑定；work formula 由 generator 与安全受限 runner 精确绑定唯一规范表达式。operation predicates 必须是 global error precedence 的严格有序子序列；Contract/Python raw parser 在解析阶段拒绝超过 RFC 8785 safe integer 的整数；Policy inventory manifest 的 16-operation 计数从 92 条 vectors 推导校验；TypeScript OpenAPI `$defs` component 回归恢复为精确 57。
- 三端签名前拒绝公私钥成员不一致的 Ed25519 JWK，并拒绝返回超过 16384 ASCII 上限的 Compact JWS；新增两条语言中立负例和合法边界回归。
- 按未冻结 Contract 1.0 初始全集补齐 RegistrationFacts Manifest `DISABLED`：四态均可读取，只有 Manifest/workload 双方 ACTIVE 可执行，workload 三态不变；保持 `min_reader_minor=0`，不新增 feature/minor、状态映射或既有数据迁移。新增 25 条语言中立向量覆盖闭合结构、exact digest、跨对象绑定、错误分类和拒绝无副作用。
- 新增 S02 Manifest/Resource/Action/URN 绿色纵切：闭合 Manifest、Resource、Action、API、Hook、Microfrontend、Event、Usage、URN/namespace 及嵌套对象；Python/TypeScript 实现 declared/effective category、审批提升、ManifestSet、submission、Approval operation/payload 双 digest 和 domain-separated canonical bytes/digest。新增 103 条向量（27 accepted / 76 rejected），历史六文件保持 170 条（41/129）。
- 新增 S03 Principal/Execution/ActorAssertion/Delegation 绿色纵切：闭合稳定 PrincipalContext、完整 ExecutionContext、ActorContext、ActorAssertion 及验签后 reference、ExternalSubject、FieldProjection 和 DelegationGrant；Python/TypeScript 提供真实摘要、验签后单向投影与 root→leaf 结构衰减校验，并把 child proof 的实际 signer workload 绑定到父 grant 的 delegate workload。新增 64 条向量（14 accepted / 50 rejected），总计 337 条（82 accepted / 255 rejected）。
- 第二轮契约修复补齐 module namespace 与事件同域及同 publisher ownership 绑定、直接/委托 module namespace 校验、EventSchema 闭包和属性 schema 位置、事件 full-segment 文法、严格三位毫秒 UTC、reader minor/feature 兼容、Foundation action 最低风险、重复签名 `kid`、可选/重复 key thumbprint、Hook 冲突及 Approval 空投影边界；JWS 支持已注册 `crit:["b64"]`/`b64:true`，拒绝 `b64:false` 与未知 crit。Policy/Hook 仅到契约声明层，不代表后续实装完成。
- F-03 修复 OpenAPI component 物化：26 个 components 中 18 个保留本地 `$defs`，全部移除 `$id`，component 内引用改为从文档根解析；conformance 对每个 component 执行标准 Draft 2020-12 校验，并拒绝非法 schema 与非空 fragment `$id`。
- conformance 改为按 catalog `source_id` 和 operation capability 路由，校验 Wire source SHA、catalog identity、57 个 artifact 摘要、47 个 schema、9 个向量文件和全局唯一 ID；三个实际安装制品分别执行当前 catalog 中可由公共入口运行的向量，包括 S02、S03 与 S04。Policy/Trust/Fence/Approval 实装、生产 TrustBundle/bootstrap、持久 Replay/Nonce、HTTP/Event/Audit/Usage 全量、真实组件、完整 L2/L3、生产和 GA 仍为 UNCOVERED。
- 修复 L0 路径（`conformance/run-l0.sh` → `l0.py`）按墙钟判定 Policy 时限、CPU 负载下合法向量被拒的问题：`run_stage` 期间包装 oracle runner 的 Contract/Python 与 TypeScript observed dispatcher，对所有未带 fixture 注入的 dispatch 注入 `injected_ms=0`（Contract/Python 经模块私有 `_TEST_CLOCK`，TypeScript 经 `performance.now`），期望接受的向量与期望特定错误码的拒绝向量不再依赖主机负载；fixture 自带的 `injected_monotonic_elapsed_ms`（如 deadline limit+1 的 51）原样保留，50 ms 聚合时限与 10 ms 局部时限的判定保持有效。新增三端回归测试（真实时钟超限时接受向量仍被接受、注入时钟超限时仍按时限拒绝、`run_stage` 期间的 dispatch 注入与还原），产品代码、公共入口、向量清单/expected/计数与独立 oracle runner 不变，`conformance/README.md` 同步说明时钟注入方式及其边界。
