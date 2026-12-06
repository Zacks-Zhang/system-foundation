# 项目治理基线

本文区分 2026-12-05 至 2026-12-06 在 Gitea 上已读验的平台设置、当前项目约定和 UNCOVERED 事项。本地文件和项目约定不代表对应平台约束已经生效；平台设置以 API 读验结果为准。

## 已验证平台设置

仓库已从 GitHub 迁移到 Gitea：`omni-agent/foundation`（仓库 id 29，<https://git.midgar.top:10443/omni-agent/foundation>），默认分支 `main`。GitHub 上的 `Zacks-Zhang/system-foundation` 保留为历史仓库（未归档），项目约定不再接收 Pull Request。

| 项目 | 读验结果（Gitea API；未注明日期的行读验于 2026-12-05） |
| --- | --- |
| 合并方式 | 仅允许 squash merge（2026-12-06 读验）：`default_merge_style=squash`，`allow_squash_merge=true`；`allow_merge_commits=false`、`allow_rebase=false`、`allow_rebase_explicit=false`、`allow_fast_forward_only_merge=false`、`allow_manual_merge=false`（`allow_merge_update`/`allow_rebase_update` 仍为 true，只控制 PR 分支的更新方式，不是合并方式） |
| `main` 分支保护 | `enable_push=false`：禁止直接 push 和 force push；`enable_status_check=true`，必需 status checks 为 `ci / contract (pull_request)`、`ci / python (pull_request)`、`ci / typescript (pull_request)`、`ci / conformance (pull_request)`、`docs / docs (pull_request)`；`block_on_rejected_reviews=true`；`required_approvals=0` |
| CI runner | 仓库级 Gitea Runner，标签 `ubuntu-24.04`（Docker 镜像 `gitea/runner-images:ubuntu-24.04`）；`main` 的 ci 与 docs workflow 在该 runner 上产出五项 success |
| Issues 与 Pull Requests | `has_issues=true`、`has_pull_requests=true`、`has_actions=true` |
| 仓库可见性 | 读验时为公开（`private=false`）；可见性由仓库所有者决定，调整后需复核 [SECURITY.md](../SECURITY.md) 中的报告路径 |

工作流文件只位于 `.github/workflows/`，由 Gitea Actions 读取；`.gitea/workflows/` 不得以任何形式存在：Gitea Actions 默认优先读取该目录并忽略 `.github/workflows/`，`scripts/check_workflow.py` 在该路径为目录（含内容或为空）、普通文件、悬空符号链接或不可读目录时均失败；布尔型 `timeout-minutes` 同样会被拒绝。工作流中的 Action SHA 固定、只读权限和凭据控制属于仓库文件配置，不能据此推断实例级 Actions 策略已经改变。

`scripts/check_workflow.py` 的回归测试位于 `tests/scripts/test_check_workflow.py`，它在临时目录布局中运行该脚本，覆盖布尔型 `timeout-minutes` 与 `.gitea/workflows` 的悬空符号链接、普通文件、不可读目录；docs job 在编译校验脚本之后执行 `python3 -m pytest tests/scripts/test_check_workflow.py -q`，该命令同时登记在 `DOCS_COMMANDS` 中。

## 当前项目约定

- 采用 GitHub Flow，从最新 `main` 创建 `feat/...`、`fix/...`、`docs/...` 短分支，推送到 Gitea 后新建 Pull Request。
- 提交信息使用中文并遵循 Conventional Commits；PR 标题和描述使用英文，PR 标题及 squash 后最终提交标题遵循同一规范。PR 描述模板位于 `.gitea/PULL_REQUEST_TEMPLATE.md`。
- 使用 squash merge，合并时勾选删除来源分支（Gitea 仓库级默认值 `default_delete_branch_after_merge=false`，需要合并者显式勾选），并更新关联 Issue；合并方式与上述已验证平台设置一致。
- 每个 PR 至少需要一名非作者独立审查。平台未设置必需批准数（`required_approvals=0`），非作者审查是项目约定；agent 不能批准自己的变更或自行合并；审查最多三轮，同类问题一次修完。
- 提交 PR 前必须完成文档影响分析，并在同一 PR 同步受影响文档；无文档变化时说明 diff 依据。具体要求见 [CONTRIBUTING.md](../CONTRIBUTING.md)。
- PR 必须说明风险等级、验证证据和回滚方式。风险等级决定审查重点与恢复准备，不自动映射为额外审批人数。

## CI 与合并门禁

本地和 CI 均覆盖 docs、contract、Python、TypeScript、conformance 五类真实检查，包括依赖安装、生成漂移、静态检查、测试、构建、跨语言向量和隔离制品验证。工具链固定为 Python 3.12.12、Node.js 22.22.0 和 uv 0.9.8；Python 使用 frozen lockfile，TypeScript 使用 `npm ci`。各 job 的 `timeout-minutes` 依据 Gitea Actions 实测 job 耗时逐 job 推导：`新上限 = max(2 × 该 job 最慢成功耗时, 2 × 仓库已观测工具下载步骤最慢耗时)`，向上取整到 5 分钟且不超过 60 分钟；计算值不高于现值时保持现值。job 耗时取 Gitea Actions job 记录的 `completed_at − started_at`，只统计 success；步骤耗时取 job 日志中相邻 `::group::Run` 行的时间戳之差（最后一个步骤取其后的 Post/清理行，被取消的步骤取日志末行）。工具下载步骤指 Set up Python、Set up uv、Set up Node.js，统计全部已观测 job（含失败与取消的 job），因为冷启动慢样本出现在这类 job 中。统一上限常量 `MAX_TIMEOUT_MINUTES` 等于 `.github/workflows/` 中各 job 上限的最大值（当前 20 分钟），调整时必须同步该常量。

当前上限与推导依据（2026-12-06 快照）：

| job | 上限（分钟） | 推导 |
| --- | --- | --- |
| contract | 20 | max(2×590=1180 秒, 868.7 秒)，向上取整为 20 |
| python | 15 | max(2×431=862 秒, 2×434.338≈868.7 秒)，向上取整为 15 |
| typescript | 15 | max(2×154=308 秒, 868.7 秒)，向上取整为 15 |
| conformance | 20 | max(2×586=1172 秒, 868.7 秒)，向上取整为 20 |
| docs | 15 | max(2×86=172 秒, 868.7 秒)，向上取整为 15 |

该快照中工具下载步骤最慢 434–435 秒，2 倍约 14.5 分钟。

已知边界：该规则取单个工具下载步骤的最慢值，不覆盖多个工具下载步骤在同一次 job 中同时变慢的叠加；出现这类样本后需要重新推导上限。

五类检查由 `main` 分支保护作为必需 status checks 在平台强制：PR 头提交缺少任一必需上下文、检查失败或仍在运行时不能合并。每个 PR 仍必须记录实际 check 名称、结论和运行链接，并在更新后核对最新 commit 的运行。非作者独立审查尚未由平台强制，依赖维护者在合并前核对。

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
| 核验 main 分支保护的实际阻断效果 | 仓库管理员 | 设置已 GET 读验且与本文一致；后续 PR 在必需检查缺失或失败时无法合并、全部成功后可合并 |
| 接受外部漏洞报告前启用真实外部私密渠道 | 仓库管理员 | 渠道可实际提交私密报告，SECURITY 与 CHANGELOG 同步更新 |
| 持续核验 Issue 模板和标签 | 仓库维护者 | 缺陷和功能 Issue 能按模板创建，无无效默认标签 |

### 阶段 3：实现与发布

- 后续实现必须维护真实锁文件、依赖安装、静态检查、测试、构建和产物验证；新增 CI 必须同时提供贡献者本地可复现命令。
- 发布前明确版本、标签、CHANGELOG、制品、SBOM 和回滚责任，确保它们指向同一提交，并从产物实际安装或部署验证。
- 如引入 `CODEOWNERS`，必须对应真实责任范围，并通过平台设置验证；不能写入无人响应的责任人。

## UNCOVERED

| 事项 | 当前边界 |
| --- | --- |
| 私密漏洞报告路径 | 仓库公开时，协作者与外部报告者当前均无私密报告路径；平台级私密漏洞报告入口和其他外部私密渠道均未启用或读验，保持 UNCOVERED。是否恢复私有可见性或启用真实私密渠道由仓库所有者决定，报告路径说明见 [SECURITY.md](../SECURITY.md)。 |
| 分支保护阻断效果 | 设置已 GET 读验；缺失或失败的必需检查阻止合并尚未用真实 PR 验证。 |
| 必需批准与管理员绕过 | `required_approvals=0`，非作者审查未由平台强制；管理员对分支保护的绕过行为未在本轮读验。 |
| 托管迁移范围 | 实例级设置、仓库可见性决策、GitHub 历史 PR 和 Issue 迁移不在本轮范围；GitHub 仓库保留为历史仓库（未归档），项目约定不再接收 Pull Request。 |
| 生产能力 | 生产 TrustBundle/bootstrap、真实组件、L2/L3、正式发布和生产准入不在 FC-S0 L0 覆盖范围内。 |
