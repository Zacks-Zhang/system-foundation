# 变更日志

## Unreleased

### 新增

- 导入 Foundation 平台、SDK、Wire Contract 和总体索引四份设计文档。
- 建立 catalog 契约生成链，当前输出 63 份 closed schema（61 个顶层 object）、含 Manifest/Workload Registration 四条实际路径的局部 OpenAPI 和 10 份语言无关向量。
- 增加 Python 3.12 和 Node.js 的 Descriptor/Context JWS 契约消费者，支持签名、验签、JCS/digest、RegistrationFacts 和 Problem 公共 API 及可执行示例。
- 当前包含 487 条跨语言向量（130 accepted / 357 rejected），以及 wheel、sdist 和 npm tarball 的内容检查、精确公共导出检查和三个隔离消费者验证。
- 新增 S04 Context Envelope/AuthorizationScope/ResourceFacts/ActionInvocation/RequestBinding/Replay/Nonce/AsyncContextRecord 绿色纵切：ContextEnvelope 与 AsyncContextRecord 对注入 trust view 执行真实 Ed25519 JWS 验签；ActionInvocation 只消费验签 Envelope 或受信派生器生成的 `VerifiedAuthorizationScope` provenance seal；Async 纯验证与要求 current actor 的 restore/admission 分离，session/delegation/assertion presence 双向一致，非 null 的 session/delegation 必须完整 canonical 相等。凭证扫描仅对明确的 `authorization_scope`/`token_id_digest` 结构路径豁免，extension 或同名 header 不能绕过；键名继续跨 camel/kebab/snake 统一拒绝。HTTPBody raw bytes 私有且 content type 限 256 字符，Python 仅用模块私有 WeakKeyDictionary 按对象身份登记 verified registry，registry 只存私有 bytes；实例不保存 security snapshot，反射、替换公开字段或 re-copy 不能伪造 provenance；NumericDate 转换溢出稳定返回 `invalid_request`。双语言绑定 action/resource/operation/payload/完整 ResourceFacts、原始 body 与 semantic headers，区分 collection/instance 并拒绝机械扩权、歧义传输和原始凭证进入线对象。Replay owner `(iss,aud,jti)` 与 Nonce owner `(purpose,nonce)` 分离，`LOCAL_READ` 消费 jti；内存 store 仅为 test adapter。新增 58 条向量（16 accepted / 42 rejected），总计 395 条（98 accepted / 297 rejected）。
- 新增 S05 Policy/RBAC/AST/DataScope 绿色纵切：交付 PolicyScope/Bundle/Dependency/Fragment/Rule、RoleDefinition/Permission/Binding、PolicyHead、PolicySource/Composition/RBACInputs、PolicyExpr/Operand/DataScope。Python/TypeScript 公共入口支持确定性 RBAC 编译、GLOBAL→TENANT→CALLER 完整合成、跨 scope 隔离、DENY 优先、恢复检查点、受限 AST 求值、DataScope 查询前编译，以及 Hook legacy TRUE/完整表达式、DelegationGrant 非空约束与 AuthorizationScope 非空 DataScope 的成对摘要和收窄校验。第 3 轮新增 16 条 Policy 向量（+7 accepted / +9 rejected），当前 Policy 92 条（32 accepted / 60 rejected），总计 487 条（130 accepted / 357 rejected）。真实 Policy 服务、持久策略 DB/cache 和真实业务数据源仍为 UNCOVERED。
- 根据第 1 轮独立审查强化 S05：SDK 重算 DIRECT source digest；拒绝冲突 RBAC input；统一 RFC 8785 排序并逐项绑定 dependency/RBAC scope；常规 validation/decision 强制重算 manifest-set；从内容推导并校验 feature 闭包；PolicyHead 保持 scope 与 compiler provenance 单调；编译要求显式有效时间；运行期拒绝非规范 AST；selector/dispatcher 使用稳定映射；unordered feature 与 compile input 跨语言一致。TypeScript npm tarball 的实际口径修正为 24 files；`check-package.mjs` 只覆盖 Manifest/身份/Context consumer，Policy 三制品执行归 `conformance/check-isolation.sh`，每个制品执行 76 条 Policy 向量（25/51）。
- 根据第 3 轮审查补齐 S05：`STRING_SET` 按完整元素 JCS bytes 排序并稳定规范化逆序输入，AND/OR 仍要求 canonical；DataScope features 精确推导；PolicyFragment 拒绝重复 identity；inactive binding 只进入历史 RBAC digest，不解析 stale role revision；新增闭合 `PolicyCompileInput`，以 `resource_attribute_types` URN 数组和 `resource_attribute_type_map` name→type 映射区分资源覆盖与静态表达式类型。三制品各执行 92 条 Policy 向量（32/60）。
- 增加覆盖 docs、contract、Python、TypeScript 和 conformance 的 GitHub Actions CI，并使用固定工具链和锁文件。
- 建立贡献指南、安全政策、Issue/PR 模板、文档同步、风险/回滚和非作者独立审查约定；仓库仅允许 squash merge，并在合并后自动删除来源分支。

### 安全

- 为现有协作者明确私有仓库 Issue 漏洞报告路径；外部 Private vulnerability reporting 和其他外部私密渠道仍为 UNCOVERED。

### 修复

- 三端签名前拒绝公私钥成员不一致的 Ed25519 JWK，并拒绝返回超过 16384 ASCII 上限的 Compact JWS；新增两条语言中立负例和合法边界回归。
- 按未冻结 Contract 1.0 初始全集补齐 RegistrationFacts Manifest `DISABLED`：四态均可读取，只有 Manifest/workload 双方 ACTIVE 可执行，workload 三态不变；保持 `min_reader_minor=0`，不新增 feature/minor、状态映射或既有数据迁移。新增 25 条语言中立向量覆盖闭合结构、exact digest、跨对象绑定、错误分类和拒绝无副作用。
- 新增 S02 Manifest/Resource/Action/URN 绿色纵切：闭合 Manifest、Resource、Action、API、Hook、Microfrontend、Event、Usage、URN/namespace 及嵌套对象；Python/TypeScript 实现 declared/effective category、审批提升、ManifestSet、submission、Approval operation/payload 双 digest 和 domain-separated canonical bytes/digest。新增 103 条向量（27 accepted / 76 rejected），历史六文件保持 170 条（41/129）。
- 新增 S03 Principal/Execution/ActorAssertion/Delegation 绿色纵切：闭合稳定 PrincipalContext、完整 ExecutionContext、ActorContext、ActorAssertion 及验签后 reference、ExternalSubject、FieldProjection 和 DelegationGrant；Python/TypeScript 提供真实摘要、验签后单向投影与 root→leaf 结构衰减校验，并把 child proof 的实际 signer workload 绑定到父 grant 的 delegate workload。新增 64 条向量（14 accepted / 50 rejected），总计 337 条（82 accepted / 255 rejected）。
- 第二轮契约修复补齐 module namespace 与事件同域及同 publisher ownership 绑定、直接/委托 module namespace 校验、EventSchema 闭包和属性 schema 位置、事件 full-segment 文法、严格三位毫秒 UTC、reader minor/feature 兼容、Foundation action 最低风险、重复签名 `kid`、可选/重复 key thumbprint、Hook 冲突及 Approval 空投影边界；JWS 支持已注册 `crit:["b64"]`/`b64:true`，拒绝 `b64:false` 与未知 crit。当时 Policy/Hook 仅到契约声明层，该局部能力已由后续 S05 补齐。
- F-03 修复 OpenAPI component 物化：26 个 components 中 18 个保留本地 `$defs`，全部移除 `$id`，component 内引用改为从文档根解析；conformance 对每个 component 执行标准 Draft 2020-12 校验，并拒绝非法 schema 与非空 fragment `$id`。
- conformance 按 catalog `source_id` 和 operation capability 路由，校验 Wire source SHA、catalog identity、74 个 artifact 摘要、63 个 schema、10 个向量文件和全局唯一 ID；三个实际安装制品分别执行当前 catalog 中可由公共入口运行的向量，包括 S02、S03、S04 与 S05。真实 Policy 服务、Trust/Snapshot/Fence/Approval 实装、生产 TrustBundle/bootstrap、持久 Replay/Nonce、HTTP/Event/Audit/Usage 全量、真实组件、完整 L2/L3、生产和 GA 仍为 UNCOVERED。
