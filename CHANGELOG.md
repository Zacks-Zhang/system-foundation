# 变更日志

## Unreleased

### 新增

- 导入 Foundation 平台、SDK、Wire Contract 和总体索引四份设计文档。
- 建立 catalog 契约生成链，输出 37 份 closed schema、含 Manifest/Workload Registration 四条实际路径的局部 OpenAPI 和八份语言无关向量。
- 增加 Python 3.12 和 Node.js Descriptor JWS 契约消费者，支持签名、验签、JCS/digest、RegistrationFacts 和 Problem 公共 API及可执行示例。
- 增加 337 条跨语言向量（82 accepted / 255 rejected），以及 wheel、sdist 和 npm tarball 的内容检查、精确公共导出检查和三个隔离消费者验证。
- 增加覆盖 docs、contract、Python、TypeScript 和 conformance 的 GitHub Actions CI，并使用固定工具链和锁文件。
- 建立贡献指南、安全政策、Issue/PR 模板、文档同步、风险/回滚和非作者独立审查约定；仓库仅允许 squash merge，并在合并后自动删除来源分支。

### 安全

- 为现有协作者明确私有仓库 Issue 漏洞报告路径；外部 Private vulnerability reporting 和其他外部私密渠道仍为 UNCOVERED。

### 修复

- 三端签名前拒绝公私钥成员不一致的 Ed25519 JWK，并拒绝返回超过 16384 ASCII 上限的 Compact JWS；新增两条语言中立负例和合法边界回归。
- 按未冻结 Contract 1.0 初始全集补齐 RegistrationFacts Manifest `DISABLED`：四态均可读取，只有 Manifest/workload 双方 ACTIVE 可执行，workload 三态不变；保持 `min_reader_minor=0`，不新增 feature/minor、状态映射或既有数据迁移。新增 25 条语言中立向量覆盖闭合结构、exact digest、跨对象绑定、错误分类和拒绝无副作用。
- 新增 S02 Manifest/Resource/Action/URN 绿色纵切：闭合 Manifest、Resource、Action、API、Hook、Microfrontend、Event、Usage、URN/namespace 及嵌套对象；Python/TypeScript 实现 declared/effective category、审批提升、ManifestSet、submission、Approval operation/payload 双 digest 和 domain-separated canonical bytes/digest。新增 103 条向量（27 accepted / 76 rejected），历史六文件保持 170 条（41/129）。
- 新增 S03 Principal/Execution/ActorAssertion/Delegation 绿色纵切：闭合稳定 PrincipalContext、完整 ExecutionContext、ActorContext、ActorAssertion 及验签后 reference、ExternalSubject、FieldProjection 和 DelegationGrant；Python/TypeScript 提供真实摘要、验签后单向投影与 root→leaf 结构衰减校验，并把 child proof 的实际 signer workload 绑定到父 grant 的 delegate workload。新增 64 条向量（14 accepted / 50 rejected），总计 337 条（82 accepted / 255 rejected）。
- 第二轮契约修复补齐 module namespace 与事件同域及同 publisher ownership 绑定、直接/委托 module namespace 校验、EventSchema 闭包和属性 schema 位置、事件 full-segment 文法、严格三位毫秒 UTC、reader minor/feature 兼容、Foundation action 最低风险、重复签名 `kid`、可选/重复 key thumbprint、Hook 冲突及 Approval 空投影边界；JWS 支持已注册 `crit:["b64"]`/`b64:true`，拒绝 `b64:false` 与未知 crit。Policy/Hook 仅到契约声明层，不代表后续实装完成。
- F-03 修复 OpenAPI component 物化：26 个 components 中 18 个保留本地 `$defs`，全部移除 `$id`，component 内引用改为从文档根解析；conformance 对每个 component 执行标准 Draft 2020-12 校验，并拒绝非法 schema 与非空 fragment `$id`。
- conformance 改为按 catalog `source_id` 和 operation capability 路由，校验 Wire source SHA、catalog identity、46 个 artifact 摘要、37 个 schema、8 个向量文件和全局唯一 ID；三个实际安装制品分别执行历史回归、全部 103 条 Manifest 与全部 64 条身份向量。Envelope/Policy/Trust/Fence/Approval 实装、HTTP/Event/Audit/Usage 全量、真实组件、完整 L2/L3、生产和 GA 仍为 UNCOVERED。
