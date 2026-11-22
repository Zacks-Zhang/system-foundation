# 项目治理基线

本文区分 2026-11-22 已读验的 GitHub 设置、当前项目约定和 UNCOVERED 事项。本地文件和项目约定不代表对应平台约束已经生效。

## 已验证平台设置

| 项目 | 观察结果 |
| --- | --- |
| 仓库 | `Zacks-Zhang/system-foundation`，私有仓库，默认分支 `main` |
| 合并策略 | 仅允许 squash merge；merge commit 和 rebase merge 均关闭 |
| 分支清理 | 合并后自动删除来源分支已开启 |
| Issues | Issues 已启用；私有仓库 Issue 仅供已有访问权限的协作者使用 |

以上合并策略和分支清理是已读验的平台设置。工作流中的 Action SHA 固定、凭据和权限控制属于仓库文件配置，不能据此推断仓库级 Actions 策略已经改变。

## 当前项目约定

- 采用 GitHub Flow，从最新 `main` 创建 `feat/...`、`fix/...`、`docs/...` 短分支。
- 提交信息使用中文并遵循 Conventional Commits；PR 标题和描述使用英文，PR 标题及 squash 后最终提交标题遵循同一规范。
- 使用 squash merge，合并后删除来源分支并更新关联 Issue；这与上述已验证平台设置一致。
- 每个 PR 至少需要一名非作者独立审查。agent 不能批准自己的变更或自行合并；审查最多三轮，同类问题一次修完。
- 提交 PR 前必须完成文档影响分析，并在同一 PR 同步受影响文档；无文档变化时说明 diff 依据。具体要求见 [CONTRIBUTING.md](../CONTRIBUTING.md)。
- PR 必须说明风险等级、验证证据和回滚方式。风险等级决定审查重点与恢复准备，不自动映射为额外审批人数。

## CI 与合并门禁

本地和 CI 均覆盖 docs、contract、Python、TypeScript、conformance 五类真实检查，包括依赖安装、生成漂移、静态检查、测试、构建、跨语言向量和隔离制品验证。工具链固定为 Python 3.12.12、Node.js 22.22.0 和 uv 0.9.8；Python 使用 frozen lockfile，TypeScript 使用 `npm ci`。

五类 CI 全绿和非作者独立审查是项目约定的合并门禁。每个 PR 必须记录实际 check 名称、结论和运行 URL，并在更新后核对最新 commit 的运行。当前不能把这些项目约定描述为 GitHub required checks 或平台强制阻断。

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
| 如未来需要平台强制，单独评估主分支保护和 required checks | 仓库管理员 | 失败检查实际阻止合并，成功后允许合并；设置经 GET 读验 |
| 接受外部漏洞报告前启用真实外部私密渠道 | 仓库管理员 | 渠道可实际提交私密报告，SECURITY 与 CHANGELOG 同步更新 |
| 持续核验 Issue 模板和标签 | 仓库维护者 | 缺陷和功能 Issue 能按模板创建，无无效默认标签 |

### 阶段 3：实现与发布

- 后续实现必须维护真实锁文件、依赖安装、静态检查、测试、构建和产物验证；新增 CI 必须同时提供贡献者本地可复现命令。
- 发布前明确版本、标签、CHANGELOG、制品、SBOM 和回滚责任，确保它们指向同一提交，并从产物实际安装或部署验证。
- 如引入 `CODEOWNERS`，必须对应真实责任范围，并通过平台设置验证；不能写入无人响应的责任人。

## UNCOVERED

| 事项 | 当前边界 |
| --- | --- |
| branch protection / rulesets | 当前私有套餐查询返回 HTTP 403，无法配置或读验，不能宣称已生效。强推/删除限制、required checks 和必需审批均无平台强制证据；未来变更需要单独授权和读验。 |
| 外部漏洞报告 | GitHub Private vulnerability reporting 和其他外部私密渠道均未确认可用，保持 UNCOVERED。[SECURITY.md](../SECURITY.md) 只提供现有协作者可访问的私有 Issue 路径。 |
| 生产能力 | 生产 TrustBundle/bootstrap、真实组件、L2/L3、正式发布和生产准入不在 FC-S0 L0 覆盖范围内。 |
