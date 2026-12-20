# 项目治理基线

本文记录 GitHub 的平台配置、当前项目约定和 UNCOVERED 事项；除分支保护外，平台设置读验于 2026-12-10。`main` 分支保护描述启用后的最终配置。本页对应的 PR #18 按“CI 与合并门禁”中的七步顺序合并，任一步未通过即停止，因此未生效的配置不会进入 `main`。2026-12-05 至 2026-12-06 在 Gitea 上的读验结果仅作历史证据，不再指导当前平台。本地文件和项目约定不代表对应平台约束已经生效；平台设置以 API 读验结果为准。

## 平台设置

代码托管与工作流平台是 GitHub：`Zacks-Zhang/system-foundation`（<https://github.com/Zacks-Zhang/system-foundation>），默认分支 `main`。Gitea 上的 `omni-agent/foundation` 仅作为历史平台保留，不再接收新 Pull Request 或合并。

| 项目 | GitHub API 读验（2026-12-10）或目标配置 |
| --- | --- |
| 合并方式 | 仅允许 squash merge：`allow_squash_merge=true`；`allow_merge_commit=false`、`allow_rebase_merge=false` |
| 合并后删除来源分支 | `delete_branch_on_merge=true`：合并后自动删除来源分支 |
| `main` 分支保护 | 目标配置见下文“`main` 分支保护”；启用后以 `GET /branches/main/protection` 读回且逐字段一致为准 |
| Actions | `ci`（`.github/workflows/ci.yml`）与 `docs`（`.github/workflows/docs.yml`）状态为 `active` |
| CI runner | 各 job 固定 `runs-on: ubuntu-24.04`；2026-12-05 的成功运行读验为 GitHub-hosted runner（runner group `GitHub Actions`，镜像 `ubuntu-24.04`） |
| Issues 与 Pull Requests | `has_issues=true`、`has_pull_requests=true` |
| 仓库可见性 | 公开（`private=false`、`visibility=public`）、未归档；可见性由仓库所有者决定，调整后需复核 [SECURITY.md](../SECURITY.md) 中的报告路径 |

工作流文件只位于 `.github/workflows/`，由 GitHub Actions 读取；`.gitea/` 已从仓库删除，Gitea 专用校验不再存在。`scripts/check_workflow.py` 保留平台无关加固：布尔型 `timeout-minutes` 被拒绝，Action 的 `with` 必须为映射（`checkout with: null` 给出明确失败），Action 固定为经核验的完整 commit SHA（四个 Action 当前均原生声明 Node.js 24 运行时，该运行时要求 Actions Runner 不低于 v2.327.1）、只读权限和凭据不持久化。工作流中的 Action SHA 固定、只读权限和凭据控制属于仓库文件配置，不能据此推断平台级 Actions 策略已经改变。

`scripts/check_workflow.py` 的回归测试位于 `tests/scripts/test_check_workflow.py`，它在临时目录布局中运行该脚本，覆盖布尔型 `timeout-minutes`、`checkout with: null`、Node.js 20 的 Action 固定被拒绝，以及工作流中固定 SHA 与版本注释的一致性；docs job 在编译校验脚本之后执行 `python3 -m pytest tests/scripts/test_check_workflow.py -q`，该命令同时登记在 `DOCS_COMMANDS` 中。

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

本地和 CI 均覆盖 docs、contract、Python、TypeScript、conformance 五类真实检查，包括依赖安装、生成漂移、静态检查、测试、构建、跨语言向量和隔离制品验证。工具链固定为 Python 3.12.12、Node.js 22.22.0 和 uv 0.9.8；Python 使用 frozen lockfile，TypeScript 使用 `npm ci`。各 job 的 `timeout-minutes` 依据 GitHub Actions 实测 job 耗时逐 job 推导：`新上限 = max(2 × 该 job 最慢成功耗时, 2 × 仓库已观测工具下载步骤最慢耗时)`，向上取整到 5 分钟且不超过 60 分钟；计算值不高于现值时保持现值。job 耗时取 GitHub Actions job 记录的 `completed_at − started_at`，只统计 success；步骤耗时取 job 日志中相邻 `##[group]Run` 行的时间戳之差（最后一个步骤取其后的 Post/清理行，被取消的步骤取日志末行）。工具下载步骤指 Set up Python、Set up uv、Set up Node.js，统计全部已观测 job（含失败与取消的 job），因为冷启动慢样本出现在这类 job 中；被 job 上限取消且仍在运行的工具下载步骤是唯一例外：它不提供耗时样本，也不触发上限上调，因为它的耗时被上限本身截断，只是真实耗时的下界，用它推导会形成“上限取消 job → 截断样本 → 再上调上限”的循环。统一上限常量 `MAX_TIMEOUT_MINUTES` 等于 `.github/workflows/` 中各 job 上限的最大值（当前 20 分钟），调整时必须同步该常量。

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

### AI PR Review 与 nightly 质量检查

`.github/workflows/ai-pr-review.yml` 由 `pull_request_target`（`opened`、`reopened`、`synchronize`、`ready_for_review`）和 `issue_comment`（`created`）触发。job 条件先排除 Bot，并只允许同仓、非草稿 PR 的 `pull_request_target`，或同仓 PR 上由 `OWNER`、`MEMBER`、`COLLABORATOR` 发出的评论；评论路径在同源 GitHub API 中再次核对 PR 来自当前仓库。工作流权限精确为 `contents: read`、`issues: write`、`pull-requests: write`，同一 PR 的旧运行会取消，job 固定 `ubuntu-24.04` 与 20 分钟上限。工作流不执行 checkout，不检出 PR head、merge ref 或 PR 提供的脚本；唯一 Action 是完整 commit SHA 固定的 `the-pr-agent/pr-agent@e673a02076ce09a4726c3d0c3cc85780e59ca52b`，其配置禁止自动批准，AI 评论仅作为建议，不代替人工判断或五项客观门禁。

AI Review 只允许 `secrets.OPENAI_API_KEY` 与 `secrets.GITHUB_TOKEN` 出现在受信步骤的验证或 PR Agent 环境绑定中；OpenAI 凭据缺失时只记录布尔状态并跳过，不打印 Secret。非敏感设置使用仓库 Variables：`AI_REVIEW_BASE_URL`、`AI_REVIEW_MODEL`、`AI_REVIEW_MODEL_TIMEOUT_SECONDS`、`AI_REVIEW_MAX_INPUT_TOKENS`、`AI_REVIEW_PROMPT_TOKEN_BUDGET`，默认分别为 OpenAI API 根、`gpt-6-astra`、900 秒、1,000,000 与 100,000；调整超时或预算时须保证单次模型请求及其重试仍落在 job 的 20 分钟内。

`.github/workflows/quality-nightly.yml` 仅由每日 UTC 18:00 的 `schedule` 与 `workflow_dispatch` 触发，权限只有 `contents: read`。它使用完整 SHA 固定的 `actions/checkout`、`actions/setup-python`、`astral-sh/setup-uv`，checkout 不保留凭据，Python 固定 3.12.12、uv 固定 0.9.8 且不启用缓存。nightly 运行 `uv sync --project contract --frozen` 与 `uv run --project contract --frozen mutmut run`；`UV_WORKING_DIRECTORY=contract` 只用于让 mutmut 读取 `contract/pyproject.toml` 中的真实配置。`mutmut==3.10.0` 固定在 `contract/pyproject.toml` 与 `contract/uv.lock`，配置复制完整 `foundation_contract` 包与冻结的 `generated` 输入，仅变异 `src/foundation_contract/jsonio.py`，并执行其低层规范测试。结果步骤在失败后仍运行 `mutmut results` 与 `mutmut results --all true`；空 target、0 mutant、只有 `no tests`/`skipped`、mock 或被替换的命令都会失败，至少一个 `killed`、`survived`、`timeout` 或 `suspicious` mutant 才留下真实执行结论。

`scripts/check_workflow.py` 对四个精确文件执行分文件校验：`ci.yml` 与 `docs.yml` 继续保留原有 jobs、命令、工具链、权限、并发与 Action SHA 断言；两个新工作流分别按完整触发、条件、权限、步骤、Secret 位置、Action SHA 与命令匹配。任何额外或名称近似的工作流都会因不在精确 allowlist 中而失败，不能借文件名通配获得 `pull_request_target`、Secret 或更宽权限。AI Review 与 nightly 不加入现有五项必需检查，本任务也不修改 GitHub 仓库设置、分支保护、Secrets 或 Variables；合并后它们的平台实际运行状态仍需独立读验。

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
| 生产能力 | 生产 TrustBundle/bootstrap、真实组件、L2/L3、正式发布和生产准入不在 FC-S0 L0 覆盖范围内。 |
