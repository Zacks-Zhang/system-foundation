# 项目治理基线

本文区分 2026-12-10 在 GitHub 上已读验的平台设置、当前项目约定和 UNCOVERED 事项；2026-12-05 至 2026-12-06 在 Gitea 上的读验结果仅作历史证据，不再指导当前平台。本地文件和项目约定不代表对应平台约束已经生效；平台设置以 API 读验结果为准。

## 已验证平台设置

代码托管与工作流平台是 GitHub：`Zacks-Zhang/system-foundation`（<https://github.com/Zacks-Zhang/system-foundation>），默认分支 `main`。Gitea 上的 `omni-agent/foundation` 仅作为历史平台保留，不再接收新 Pull Request 或合并。

| 项目 | 读验结果（GitHub API；读验于 2026-12-10） |
| --- | --- |
| 合并方式 | 仅允许 squash merge：`allow_squash_merge=true`；`allow_merge_commit=false`、`allow_rebase_merge=false` |
| 合并后删除来源分支 | `delete_branch_on_merge=true`：合并后自动删除来源分支 |
| `main` 分支保护 | 无 branch protection（`GET /branches/main/protection` 返回 404），rulesets 为空：五类必需检查、禁止直接 push 和必需批准数都未由平台强制 |
| Actions | `ci`（`.github/workflows/ci.yml`）与 `docs`（`.github/workflows/docs.yml`）状态为 `active` |
| CI runner | 各 job 固定 `runs-on: ubuntu-24.04`；2026-12-05 的成功运行读验为 GitHub-hosted runner（runner group `GitHub Actions`，镜像 `ubuntu-24.04`） |
| Issues 与 Pull Requests | `has_issues=true`、`has_pull_requests=true` |
| 仓库可见性 | 公开（`private=false`、`visibility=public`）、未归档；可见性由仓库所有者决定，调整后需复核 [SECURITY.md](../SECURITY.md) 中的报告路径 |

工作流文件只位于 `.github/workflows/`，由 GitHub Actions 读取；`.gitea/` 已从仓库删除，Gitea 专用校验不再存在。`scripts/check_workflow.py` 保留平台无关加固：布尔型 `timeout-minutes` 被拒绝，Action 的 `with` 必须为映射（`checkout with: null` 给出明确失败），Action SHA 固定、只读权限和凭据不持久化。工作流中的 Action SHA 固定、只读权限和凭据控制属于仓库文件配置，不能据此推断平台级 Actions 策略已经改变。

`scripts/check_workflow.py` 的回归测试位于 `tests/scripts/test_check_workflow.py`，它在临时目录布局中运行该脚本，覆盖布尔型 `timeout-minutes` 与 `checkout with: null`；docs job 在编译校验脚本之后执行 `python3 -m pytest tests/scripts/test_check_workflow.py -q`，该命令同时登记在 `DOCS_COMMANDS` 中。

## 当前项目约定

- 采用 GitHub Flow，从最新 `main` 创建 `feat/...`、`fix/...`、`docs/...` 短分支，推送到 GitHub 后新建 Pull Request。
- 提交信息使用中文并遵循 Conventional Commits；PR 标题和描述使用英文，PR 标题及 squash 后最终提交标题遵循同一规范。PR 描述模板位于 `.github/PULL_REQUEST_TEMPLATE.md`。
- 使用 squash merge，合并后自动删除来源分支（GitHub 仓库级 `delete_branch_on_merge=true`），并更新关联 Issue；合并方式与上述已验证平台设置一致。
- 每个 PR 至少需要一名非作者独立审查。平台未设置必需批准数（当前没有分支保护），非作者审查是项目约定；agent 不能批准自己的变更或自行合并；审查最多三轮，同类问题一次修完。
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

五类检查目前是项目约定，尚未由 GitHub 平台强制：`main` 没有分支保护，PR 头提交缺少任一检查、检查失败或仍在运行时平台不会阻止合并。每个 PR 仍必须记录实际 check 名称、结论和运行链接，并在更新后核对最新 commit 的运行。非作者独立审查同样未由平台强制，依赖维护者在合并前核对。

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
| 启用并核验 `main` 分支保护与五类必需检查 | 仓库管理员 | 分支保护已启用并 GET 读验且与本文一致；后续 PR 在必需检查缺失或失败时无法合并、全部成功后可合并 |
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
| 分支保护阻断效果 | GitHub `main` 当前无 branch protection、rulesets 为空（2026-12-10 读验）；启用分支保护并验证阻断效果不在本轮范围。 |
| 必需批准与管理员绕过 | 平台未设置必需批准数（无分支保护），非作者审查未由平台强制；管理员绕过行为未在本轮读验。 |
| 托管迁移范围 | GitHub 上仍有 3 个历史 open Pull Request（#10、#12、#17），本轮不关闭、不迁移；Gitea 仅作历史证据，不再接收新 Pull Request 或合并。 |
| 生产能力 | 生产 TrustBundle/bootstrap、真实组件、L2/L3、正式发布和生产准入不在 FC-S0 L0 覆盖范围内。 |
