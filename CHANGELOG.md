# 变更日志

## Unreleased

### 新增

- 导入 Foundation 平台、SDK、Wire Contract 和总体索引四份设计文档。
- 建立 FC-S0 L0 契约生成链，输出 catalog、三份 closed schema、局部 OpenAPI 和五份语言无关向量。
- 增加 Python 3.12 和 Node.js Descriptor JWS 契约消费者，支持签名、验签、JCS/digest 和 Problem 公共 API。
- 增加 145 条跨语言向量验证，以及 wheel、sdist 和 npm tarball 的内容检查和三个隔离消费者验证。
- 增加覆盖 docs、contract、Python、TypeScript 和 conformance 的 GitHub Actions CI，并使用固定工具链和锁文件。
- 建立贡献指南、安全政策、Issue/PR 模板、文档同步、风险/回滚和非作者独立审查约定；仓库仅允许 squash merge，并在合并后自动删除来源分支。

### 安全

- 为现有协作者明确私有仓库 Issue 漏洞报告路径；外部 Private vulnerability reporting 和其他外部私密渠道仍为 UNCOVERED。

### 修复

- 三端签名前拒绝公私钥成员不一致的 Ed25519 JWK，并拒绝返回超过 16384 ASCII 上限的 Compact JWS；新增两条语言中立负例和合法边界回归。
