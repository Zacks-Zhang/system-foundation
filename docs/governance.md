# 项目治理基线

本文记录 GitHub 的平台配置、当前项目约定和 UNCOVERED 事项；除分支保护外，平台设置读验于 2026-12-10。`main` 分支保护描述启用后的最终配置。本页对应的 PR #18 按“CI 与合并门禁”中的七步顺序合并，任一步未通过即停止，因此未生效的配置不会进入 `main`。2026-12-05 至 2026-12-06 在 Gitea 上的读验结果仅作历史证据，不再指导当前平台。本地文件和项目约定不代表对应平台约束已经生效；平台设置以 API 读验结果为准。

## 平台设置

代码托管与工作流平台是 GitHub：`Zacks-Zhang/system-foundation`（<https://github.com/Zacks-Zhang/system-foundation>），默认分支 `main`。Gitea 上的 `omni-agent/foundation` 仅作为历史平台保留，不再接收新 Pull Request 或合并。

| 项目 | GitHub API 读验（2026-12-10）或目标配置 |
| --- | --- |
| 合并方式 | 仅允许 squash merge：`allow_squash_merge=true`；`allow_merge_commit=false`、`allow_rebase_merge=false` |
| 合并后删除来源分支 | `delete_branch_on_merge=true`：合并后自动删除来源分支 |
| `main` 分支保护 | 目标配置见下文“`main` 分支保护”；启用后以 `GET /branches/main/protection` 读回且逐字段一致为准 |
| Actions | `ci`（`.github/workflows/ci.yml`）与 `docs`（`.github/workflows/docs.yml`）状态为 `active`；独立 `sdk-node`（`.github/workflows/sdk-node.yml`）、`portal`（`.github/workflows/portal.yml`）与 T15 新增的 `integration`（`.github/workflows/integration.yml`）工作流文件 |
| CI runner | 各 job 固定 `runs-on: ubuntu-24.04`；2026-12-05 的成功运行读验为 GitHub-hosted runner（runner group `GitHub Actions`，镜像 `ubuntu-24.04`） |
| Issues 与 Pull Requests | `has_issues=true`、`has_pull_requests=true` |
| 仓库可见性 | 公开（`private=false`、`visibility=public`）、未归档；可见性由仓库所有者决定，调整后需复核 [SECURITY.md](../SECURITY.md) 中的报告路径 |

工作流文件只位于 `.github/workflows/`，由 GitHub Actions 读取；`.gitea/` 已从仓库删除，Gitea 专用校验不再存在。`scripts/check_workflow.py` 保留平台无关加固：布尔型 `timeout-minutes` 被拒绝，Action 的 `with` 必须为映射（`checkout with: null` 给出明确失败），Action 固定为经核验的完整 commit SHA（四个 Action 当前均原生声明 Node.js 24 运行时，该运行时要求 Actions Runner 不低于 v2.327.1）、只读权限和凭据不持久化。工作流中的 Action SHA 固定、只读权限和凭据控制属于仓库文件配置，不能据此推断平台级 Actions 策略已经改变。

`scripts/check_docs.py` 只对仓库相对路径应用排除集合，并在待检查 Markdown 数为 0 时 fail-closed。`tests/scripts/test_check_docs.py` 在临时仓库中运行真实脚本，覆盖仓库位于 `.local-run`、`build`、`dist`、`coverage` 或 `node_modules` 父路径下仍检查真实 Markdown、仓库内相对排除目录与 `conformance/reports` 仍被跳过，以及既有尾随空格、代码围栏、损坏或越界链接和设计占位符仍会失败；它直接调用正式扫描 helper 验证 0 个候选文件抛出明确错误，并确认位置参数仍以退出码 2 拒绝。

`scripts/check_workflow.py` 的回归测试位于 `tests/scripts/test_check_workflow.py`，它在临时目录布局中运行该脚本，覆盖布尔型 `timeout-minutes`、`checkout with: null`、Node.js 20 的 Action 固定被拒绝，以及工作流中固定 SHA 与版本注释的一致性。docs job 在编译校验脚本之后执行 `python3 -m pytest tests/scripts/test_check_docs.py tests/scripts/test_check_workflow.py -q`；同一命令登记在 `DOCS_COMMANDS` 中，本地文档命令也运行两份回归。

`scripts/check_workflow.py` 已登记 `sdk-node.yml` 的期望 job、精确命令序列与同一组完整 Action SHA，并要求 Node 22.22.0、只读 `contents`、`ubuntu-24.04`、超时上限与禁止 secrets/path filtering；`tests/scripts/test_check_workflow.py` 的夹具包含该文件，并保留原有 ci/docs 全部测试。`sdk-node` 工作流不是 `main` 的必需检查：`required_status_checks.contexts` 仍为 `contract`、`python`、`typescript`、`conformance`、`docs` 五项，本任务未修改任何平台保护设置。`scripts/check_workflow.py` 亦已登记 `portal.yml` 的期望 job（`portal`）、精确命令序列与同一组完整 Action SHA，要求 Python 3.12.12、Node 22.22.0、uv 0.9.8、只读 `contents`、`ubuntu-24.04`、超时不超过 35 分钟并禁止 secrets/path filtering；`tests/scripts/test_check_workflow.py` 夹具包含该文件并新增 portal 命令篡改与缺失工作流拒绝测试，既有 docs/ci/sdk-node/core 校验保留。`portal` 工作流同样不是 `main` 的必需检查，五项必需 contexts 与分支保护不变。`scripts/check_workflow.py` 亦已登记 T15 新增的 `integration.yml` 期望 job（`integration`）、精确命令序列（安装 locked Core/`api`/`integration` 依赖、构建只读双 SDK、安装并 typecheck `portal/bff` 后执行 `bash integration/scripts/ci.sh --skip-sync`）与同一组完整 Action SHA，要求 Python 3.12.12、Node 22.22.0、uv 0.9.8、只读 `contents`、`ubuntu-24.04`、超时不超过 45 分钟并禁止 secrets/path filtering；`MAX_TIMEOUT_MINUTES` 按下方推导规则由 35 调整为 45；`tests/scripts/test_check_workflow.py` 夹具包含该文件并新增 integration 命令篡改与缺失工作流拒绝测试，既有 docs/ci/sdk-node/core/portal 校验保留。`integration` 工作流同样不是 `main` 的必需检查，五项必需 contexts 与分支保护不变。

## `main` 分支保护

分支保护通过 GitHub branch protection 配置，未使用 rulesets（2026-12-10 读验为空）。目标配置如下；启用后以 `GET /branches/main/protection` 逐字段读回且一致为准，任一字段不一致即停止（合并门禁第 1 步）。

| 字段 | 值 | 含义 |
| --- | --- | --- |
| `required_pull_request_reviews` | 必须通过 Pull Request 合并；`required_approving_review_count=0`、`dismiss_stale_reviews=false`、`require_code_owner_reviews=false`、`require_last_push_approval=false` | 禁止直接 push 到 `main`；不要求 GitHub 批准 |
| `required_status_checks.contexts` | `contract`、`python`、`typescript`、`conformance`、`docs` | 五项必需检查 |
| `required_status_checks.strict` | `true` | PR 分支必须与 `main` 保持最新才能合并 |
| `enforce_admins` | `true` | 管理员同样受全部规则约束，不能绕过 |
| `required_linear_history` | `true` | `main` 只保留线性历史，与仅允许 squash merge 一致 |
| `allow_force_pushes` | `false` | 禁止 force push |
| `allow_deletions` | `false` | 禁止删除 `main` |
| `block_creations` | `false` | — |
| `required_conversation_resolution` | `false` | 不要求合并前解决全部评论，评审意见的收敛由审查流程负责 |
| `restrictions` | `null` | 不额外限制可推送的用户或团队 |
| `lock_branch` | `false` | 不把 `main` 锁定为只读 |
| `allow_fork_syncing` | `false` | — |

合并语义：变更只能通过 Pull Request 进入 `main`；PR 头提交缺少任一必需检查、检查失败或仍在运行时，GitHub 拒绝合并；`main` 前进后，PR 分支必须先更新并重新通过五项检查。

必需批准数为 0 是有意配置：仓库当前只有一个可操作的 GitHub 账号，设为 1 会让所有 PR 永久无法合并。该数字不代替审查。每个 PR 仍须由非作者独立审查，审查证据记录在 OpenProject；GitHub 不校验这项审查，agent 不得批准自己的变更或代替维护者合并。

## 当前项目约定

- 采用 GitHub Flow，从最新 `main` 创建 `feat/...`、`fix/...`、`docs/...` 短分支，推送到 GitHub 后新建 Pull Request。
- 提交信息使用中文并遵循 Conventional Commits；PR 标题和描述使用英文，PR 标题及 squash 后最终提交标题遵循同一规范。PR 描述模板位于 `.github/PULL_REQUEST_TEMPLATE.md`。
- 使用 squash merge，合并后自动删除来源分支（GitHub 仓库级 `delete_branch_on_merge=true`），并更新关联 Issue；合并方式与上述平台设置一致。
- 每个 PR 至少需要一名非作者独立审查。GitHub 必需批准数为 0，平台不强制该审查，非作者审查仍是项目合并门禁；agent 不能批准自己的变更或自行合并；审查最多三轮，同类问题一次修完。
- 提交 PR 前必须完成文档影响分析，并在同一 PR 同步受影响文档；无文档变化时说明 diff 依据。具体要求见 [CONTRIBUTING.md](../CONTRIBUTING.md)。
- PR 必须说明风险等级、验证证据和回滚方式。风险等级决定审查重点与恢复准备，不自动映射为额外审批人数。

## CI 与合并门禁

本地和 CI 均覆盖 docs、contract、Python、TypeScript、conformance 五类真实检查，包括依赖安装、生成漂移、静态检查、测试、构建、跨语言向量和隔离制品验证。独立 `core` 工作流（触发与 `ci` 相同，只读 `contents`，Python 3.12.12、uv 0.9.8、35 分钟超时）执行 `uv sync --project core --frozen` 与 `bash core/scripts/ci.sh --skip-sync`，以固定 digest 的真实 PostgreSQL 17.12/Keycloak 26.8.4 验证 0001→0006 migration（含 0006 内部 `foundation_policy` compiler/恢复表）、RLS、角色隔离、负例与 OIDC/JWKS；它不属于 `main` 的五项平台必需检查，平台强制状态保持 UNCOVERED，非作者评审和合并门禁必须单独核对固定 head 上 `core` success。本任务不修改分支保护或既有五项 checks。 `sdk-node` 是新增的独立 Node SDK Runtime 工作流（触发与 `ci` 相同，只读 `contents`，Node 22.22.0，15 分钟超时）：先只读安装并构建 `@foundation/sdk-core`，再以 `npm ci --prefix sdks/node` 安装锁文件依赖，顺序执行 typecheck、test、build、`node sdks/node/examples/runtime-bootstrap.mjs` 与 `npm pack ./sdks/node --dry-run`；它不属于 `main` 的五项必需检查。`integration` 是 T15 新增的独立真实身份联合验收工作流（触发与 `ci` 相同，只读 `contents`，Python 3.12.12、Node 22.22.0、uv 0.9.8，45 分钟初始上限）：安装 locked Core/`api`/`integration` 依赖、构建只读双 SDK、安装并 typecheck `portal/bff` 后运行 `bash integration/scripts/ci.sh --skip-sync`，以固定 digest 真实 PostgreSQL 17.12/Keycloak 26.8.4 启动双 API/双 worker/双 BFF/真实 View API 与双 SDK 消费者完成身份子集、跨语言/跨实例 replay、故障注入、脱敏组件记录与零残留清理；它不属于 `main` 的五项必需检查，45 分钟是新 job 的初始保守上限，首次成功运行后将按 GitHub Actions 实测 job 与工具下载步骤耗时重新推导。`portal` 是 T10 新增的独立 Portal BFF/View API 工作流（触发与 `ci` 相同，只读 `contents`，Python 3.12.12、Node 22.22.0、uv 0.9.8，35 分钟超时）：安装 locked Core/双 SDK/`portal/bff` 依赖并 typecheck 后运行 `bash portal/bff/scripts/ci.sh --skip-sync`，以固定 digest 真实 PostgreSQL 17.12/Keycloak 26.8.4 验证 0001→0005 migration/health、Portal BFF session/CSRF/logout/签名 Context 调用/视图聚合、真实栈示例与零残留清理；它不属于 `main` 的五项必需检查。工具链固定为 Python 3.12.12、Node.js 22.22.0 和 uv 0.9.8；Python 使用 frozen lockfile，TypeScript 使用 `npm ci`。各 job 的 `timeout-minutes` 依据 GitHub Actions 实测 job 耗时逐 job 推导：`新上限 = max(2 × 该 job 最慢成功耗时, 2 × 仓库已观测工具下载步骤最慢耗时)`，向上取整到 5 分钟且不超过 60 分钟；计算值不高于现值时保持现值。job 耗时取 GitHub Actions job 记录的 `completed_at − started_at`，只统计 success；步骤耗时取 job 日志中相邻 `##[group]Run` 行的时间戳之差（最后一个步骤取其后的 Post/清理行，被取消的步骤取日志末行）。工具下载步骤指 Set up Python、Set up uv、Set up Node.js，统计全部已观测 job（含失败与取消的 job），因为冷启动慢样本出现在这类 job 中；被 job 上限取消且仍在运行的工具下载步骤是唯一例外：它不提供耗时样本，也不触发上限上调，因为它的耗时被上限本身截断，只是真实耗时的下界，用它推导会形成“上限取消 job → 截断样本 → 再上调上限”的循环。统一上限常量 `MAX_TIMEOUT_MINUTES` 等于 `.github/workflows/` 中各 job 上限的最大值（当前 45 分钟，由 T15 新增 `integration` job 的 45 分钟初始保守上限决定；既有 job 上限不变），调整时必须同步该常量。

T05 的最终 conformance 门禁还固定验证 112 个对象/语义 ID、12 类 619 条运行向量和 S05-06 的 314 条 stage-owned Policy case。conformance job 必须安装固定版本 `bubblewrap=0.9.0-1build1` 与 `liburing-dev=2.5-1build1`，将 `/usr/bin/bwrap` 设为 root-owned 4755，并验证所在挂载不是 `nosuid`；若这些属性、setuid 模式或 io_uring 测试编译依赖不可用，门禁必须失败，不能降级为非沙箱运行。setuid bwrap 只负责 setup，`run-policy-oracle.sh` 的 preflight 必须证明进入 dispatcher 时四项 UID 均非 0 且五组 capability 全 0；普通 0755 + 可用 unprivileged userns 路径仍受支持。`run-policy-oracle.sh` 还必须在 case 运行前验证只读文件系统、seccomp 网络边界和禁止进程派生/userns 重入，工具、权限模式、内核能力或 seccomp 不满足时非零且不得 fallback。seccomp 必须拒绝经典外部 socket/connect/bind/listen/收发 syscall、保留仅同进程 `socketpair`，并在 x86_64/aarch64 拒绝 `io_uring_setup`/`io_uring_enter`/`io_uring_register`（425/426/427），防止 io_uring worker 绕过共享 network namespace 下的 syscall 门禁。`conformance/tests/test_policy_os_isolation.py` 必须以正负控证明 mutation 有效且被沙箱阻止，包括真实 `liburing` 正控发送 `ESCAPED`、runner sandbox 负控 setup 失败且 listener 零连接/数据；oracle 成功报告必须给出 `execution_isolation.status=ENFORCED`、`network_boundary=seccomp` 和 Linux `namespace_privilege`。conformance job 与 `scripts/check_workflow.py` 必须显式执行 `bash conformance/check-isolation.sh --policy-stage S05-06`；wheel、sdist、npm tarball 三个隔离制品必须逐领域匹配全部运行向量，并在冻结/推进时钟控制下执行 296 条公共 Policy case、保留 18 条 harness 控制排除清单。删除领域、弱化报告 schema、改写旧 S04/OP305 身份、改变阶段默认值、隐藏控制项、固定 workflow 安装/权限检查/依赖漂移或削弱 OS isolation mutation 均属于门禁失败；只有这些证据和五项 required checks 成立，才能声明 FC/FS-00 的 L0 门禁通过。真实 Keycloak/PostgreSQL/API/worker/BFF、Collector、持久并发、完整 L2/L3、生产部署、发布与 GA 仍不得由该门禁声明通过。

历史 Gitea 样本（2026-12-06 快照）仅作历史证据保留，不再作为当前 GitHub Actions 平台的上限推导依据：

| job | 上限（分钟） | 历史 Gitea 推导 |
| --- | --- | --- |
| contract | 20 | max(2×590=1180 秒, 868.7 秒)，向上取整为 20 |
| python | 15 | max(2×431=862 秒, 2×434.338≈868.7 秒)，向上取整为 15 |
| typescript | 15 | max(2×154=308 秒, 868.7 秒)，向上取整为 15 |
| conformance | 20 | max(2×586=1172 秒, 868.7 秒)，向上取整为 20 |
| docs | 15 | max(2×86=172 秒, 868.7 秒)，向上取整为 15 |

该历史快照中工具下载步骤最慢 434–435 秒，2 倍约 14.5 分钟。当前各 job 上限保持现值，不因历史样本重新推导；后续任何调整必须由 GitHub Actions 实测样本驱动。

已知边界：该规则取单个工具下载步骤的最慢值，不覆盖多个工具下载步骤在同一次 job 中同时变慢的叠加；出现这类样本后需要重新推导上限。

五类检查是 `main` 的必需检查，由 GitHub 平台强制：PR 头提交缺少任一检查、检查失败或仍在运行时，合并被拒绝；`strict=true` 要求 PR 分支先与 `main` 保持最新，`main` 前进后必须更新分支，并等待五项检查在最新头提交上重新通过。管理员同样受 `enforce_admins=true` 约束。每个 PR 仍必须记录实际 check 名称、结论和运行链接，并在更新后核对最新 commit 的运行。非作者独立审查不由平台强制，依赖维护者在合并前核对。

本页对应的 PR #18 按以下七步顺序合并，其中第 3、4 步是负向验证。顺序不得调换，任一步未通过即停止：

1. 启用 branch protection，并逐字段 `GET` 读回；任一字段不一致即停止。
2. 将 PR #18 标记 ready for review，并读回 `isDraft=false`；仍为 draft 时不得执行负向验证。
3. 在 exact head 重新运行 `ci`，使至少一个 required check 进入 pending。
4. 尝试 merge，保存拒绝响应，并确认原因确为 required status check 未满足，而不是 draft、权限、冲突或其他原因；否则负向验证无效。
5. 关闭 #10/#12/#17，并读回 `closed`、`merged=false`。
6. 等待最新 head 的 contract、python、typescript、conformance、docs 五项 checks 全部 success。
7. 使用 squash merge 合并 PR #18。

第 4 步未通过时立即停止：不合并，也不关闭历史 Pull Request。

## 分阶段落地

### 阶段 1：FC-S0 L0 初始化闭环

| 动作 | 责任主体 | 验收证据 |
| --- | --- | --- |
| 提交 FC-S0 L0 契约、SDK、conformance 和治理基线 | 仓库维护者 | 唯一短分支和 PR 关联 Issue，写集不含临时报告或禁止材料 |
| 验证五类工作流 | 仓库维护者 | 保存本地退出码、实际 check 名称和 PR 运行 URL；所有检查成功 |
| 完成独立审查 | 非作者审查者与维护者 | finding 均有终态，审查不超过三轮；维护者执行 squash merge |

### 阶段 2：平台约束与外部贡献

| 动作 | 责任主体 | 验收证据 |
| --- | --- | --- |
| 启用并核验 `main` 分支保护与五类必需检查 | 仓库管理员 | 本页合并门禁，按“CI 与合并门禁”的七步顺序执行：分支保护启用并逐字段读回且与本文一致；PR #18 转为 ready 后，必需检查处于 pending 时合并被拒绝，且原因确为 required status check 未满足；五项全部 success 后 squash merge |
| 接受外部漏洞报告前启用真实外部私密渠道 | 仓库管理员 | 渠道可实际提交私密报告，SECURITY 与 CHANGELOG 同步更新 |
| 持续核验 Issue 模板和标签 | 仓库维护者 | 缺陷和功能 Issue 能按模板创建，无无效默认标签 |

### 阶段 3：实现与发布

- 后续实现必须维护真实锁文件、依赖安装、静态检查、测试、构建和产物验证；新增 CI 必须同时提供贡献者本地可复现命令。
- 发布前明确版本、标签、CHANGELOG、制品、SBOM 和回滚责任，确保它们指向同一提交，并从产物实际安装或部署验证。
- 如引入 `CODEOWNERS`，必须对应真实责任范围，并通过平台设置验证；不能写入无人响应的责任人。

## UNCOVERED

| 事项 | 当前边界 |
| --- | --- |
| 私密漏洞报告路径 | 仓库公开时，协作者与外部报告者当前均无私密报告路径；GitHub Private vulnerability reporting 读验为未启用（`enabled=false`，2026-12-10），其他外部私密渠道也未启用或读验，保持 UNCOVERED。是否恢复私有可见性或启用真实私密渠道由仓库所有者决定，报告路径说明见 [SECURITY.md](../SECURITY.md)。 |
| 分支保护阻断验证范围 | 阻断验证（合并门禁第 3、4 步）只覆盖“必需检查处于 pending 时合并被拒绝，且拒绝原因确为 required status check 未满足”这一场景；检查失败、必需检查缺失等其他场景依赖同一必需检查机制，未逐一实测。 |
| 必需批准与非作者审查 | GitHub 必需批准数为 0 是目标配置，平台不强制非作者独立审查；该审查仍是项目合并门禁，以 OpenProject 中的独立审查记录为证。管理员不能绕过必需检查（`enforce_admins=true`）；仓库只有一个可操作的 GitHub 账号，合并门禁第 3、4 步的负向验证由该管理员账号执行。 |
| 托管迁移范围 | 历史 Pull Request #10、#12、#17 由恢复后的 `main` 和后续 GitHub 工作取代，不迁移其提交；三者按合并门禁第 5 步关闭并读回为 `closed`、`merged=false`，分支与讨论记录保留。Gitea 仅作历史证据，不再接收新 Pull Request 或合并。 |
| 生产能力 | T06 的真实固定 digest PostgreSQL/Keycloak 只覆盖隔离测试栈与内部 Core migration/health；T15 的 Foundation API/worker 仅装配冻结 `POST /v1/foundation/sessions/{session_id}:revoke` 与运维 `/healthz`/`/readyz`，真实身份子集联合验收不构成授权/PEP/Policy、其余 `/v1/foundation/**` 端点、生产 TrustBundle/bootstrap、L2/L3、正式发布、生产部署或生产准入。 |
