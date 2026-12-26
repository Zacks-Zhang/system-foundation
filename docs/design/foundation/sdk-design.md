# Foundation SDK 设计

## 0. 定位、边界与成功标准

### 0.1 强制前提

官方 Foundation SDK 与 Foundation Core 都是所有受纳管业务模块的生产强制依赖。SDK 是业务进程内库，不是 sidecar、独立守护进程、第二服务或业务流量代理；每个业务实例通过自己的 SDK 完成接入，同一进程内的多个业务组件共享一个受控运行时。

生产环境不存在 standalone、可选 SDK、生产本地 Foundation/授权 Adapter、运行时模式切换、影子 IAM 或双事实源。尚未提供官方 SDK 的语言不得绕开 SDK 自造生产客户端，也不得把另一语言的 SDK 包装成业务私有鉴权服务来规避语言准入。开发测试 fixtures 只能存在于 test/conformance 包，生产 BOM 不得包含测试信任根、内存假 Foundation 或传输替身。

Foundation 故障后的降级只是已成功 bootstrap 的实例在有限 freshness 内执行已声明的安全策略，不是部署模式或授权来源变化。任何配置、请求头、环境变量和管理 API 都不得关闭这些不变量。

### 0.2 与业务及平台的所有权边界

| 能力 | SDK 负责 | 明确不负责 |
|---|---|---|
| 控制面接入 | bootstrap、Manifest 注册/对账、能力协商、显式 fresh 请求 | 拥有 Foundation 控制面或用本地实现替代 Core |
| 身份 | 验证外部认证结果和 Foundation 已签发的身份材料 | 用户、角色、tenant、caller、session、delegation、policy 的权威写入 |
| 本地执行 | 使用已验证材料执行本地 PEP、生成约束、验证和缩权 Envelope | 业务资源状态机、资源 ACL 事实、repository、RLS 和数据库迁移 |
| 密钥 | 通过 KeyProvider 使用 workload 私钥，缓存已验证公钥 | token issuer、信任根签发、浏览器私钥托管 |
| 业务执行 | 提供授权结果、DataScope、字段约束和当前授权复核输入 | 任务中心、业务 saga、领域事务、业务资源版本与副作用 |
| 事件 | 调用业务事务内 outbox/inbox，签名并异步投递 | 拥有业务数据库、另建审计/Usage 权威库或任务事实库 |
| 遥测 | 使用官方 OTel API/SDK 输出有界遥测 | 把 OTel 当审计、Usage、授权或账单事实源 |

SDK 可以保存经验证的快照副本、最高 revision/head 水位和诊断状态，这些只是防回滚与重启所需的派生材料，不是第二事实源。业务 repository 和 RLS 仍由业务实现；SDK 不生成业务 SQL、不持有业务连接，也不能用资源 ACL 扩大 Foundation 决策。

### 0.3 规范引用

`docs/design/foundation/wire-contract.md` 是 Manifest、ActorContext、Context Envelope、JCS/JWS、策略快照、同步 attestation、`AuthorizationFence.GetCurrent`、ApprovalCase/Grant、审批回调、审计事件、UsageRecord、错误、事件和兼容版本的唯一线协议依据。本文只规定 SDK 的进程内 API 与运行语义，不另造字段名、Header、媒体类型、枚举线值、摘要输入、签名编码或错误码。

SDK 的“fresh facts/fence”统一指 `AuthorizationFence.GetCurrent` 返回并经验签/绑定的当前签名事实包。`FreshFactsBundle` 必须包含当前完整 `PolicyBundle`、独立的 `FenceAttestation`、包含 `OrgUnitRecord` 的 `IdentityFacts`、`RegistrationFacts`、适用的 `ApprovalGrant`/`ExecutionPermit`、`fence_epoch` 以及精确 source、head 和撤销位置；它不是远程 allow/deny decision ticket。`FenceAttestation` 固定绑定 `policy_bundle_digest`、`trust_bundle_digest`、`identity_facts_digest`、`revocation_page_digest`、`registration_facts_digest` 五个 exact 组件，fresh 路径不得要求重算完整 `identity_snapshot_digest`；后台快照同步证明仍使用 `PolicyAttestation`，两种 attestation 不得互换。`FenceResponse` schema 已删除 `effect`、`deny_code`、`matched_rule_ids`、`policy_attestation` 等核心评估字段；响应出现这些字段必须按 schema 闭合失败整体拒绝，**不得容忍解析、忽略、剥离后继续或转入兼容分支**。缺少当前完整签名内容时同样直接 fail-closed。

`ActorContext` 是受签名保护的 `principal` 与 `execution` 两个投影。`principal` 只包含 tenant/caller、actor kind、稳定 client mapping 和稳定 end-user/membership/org 身份，**不包含** session、delegation、角色/角色绑定状态、请求证据或材料 revision；因此同一主体更换 session、delegation 或角色后 `principal_digest` 保持不变。OrgUnit 状态变化只推进 identity revision 与 identity epoch，不改变稳定 `principal_digest`，也不改变 principal 中的稳定 org 标识。`execution_context_digest` 的唯一 preimage 是完整 `{schema,contract_version,principal_digest,session,delegation,assertion_reference,identity_revision,identity_epoch,extensions}`，不得挑选子集；仅修改已注册 extension 也必须改变摘要。`assertion_reference` 固定为 `{actor_issuer,actor_issuer_key_thumbprint,assertion_digest}`，只能来自首跳 ActorAssertion 的实际验证结果；跨 hop 必须逐字段相等，并由接收方用当前 TrustBundle 复核 issuer/key，不能从 hint、FenceResponse 或 issuer 列表猜测。上述投影只能从已验证认证结果和当前签名材料构造，不能使用 tenant/user/session/delegation hint。

`AuthorizationScope` 是 Envelope 签名保护的完整授权范围，至少包含 action、resource type/instance-or-collection、DataScope 的机械可比较表示、字段投影、effective freshness、approval 要求、deadline、operation digest、payload digest 和 resource-attribute digest。`scope_digest` 只是从完整签名 scope 本地重算的派生值，用于绑定和比较，不是 Envelope payload 字段。`LocalPep.authorize` 不接受与比较基准无关的“顺手 action/resource 参数”：普通调用必须与 Envelope 签名 scope 精确相等，`APPROVAL_REQUEST` 必须与已验证的派生申请 scope 精确相等，并携带同摘要的 `ResourceFacts`。目标 Envelope/FenceRequest 不替换成派生 scope，派生过程也不经过跨 hop 缩权。`ExecutionPermit` 是 Foundation 为一次 Grant 消费签发的单次执行事实，不是 bearer token，也不是客户端生成的 attempt 计数。

`PolicyBundle` 是 Foundation 为目标 scope 完整合成的唯一策略包：目标 `TENANT` 只包含适用 `GLOBAL` 与本 tenant，目标 `CALLER` 只包含适用 `GLOBAL`、本 tenant 与本 caller；禁止混入其他 tenant/caller 的角色、绑定、action、resource type、condition 或 DataScope。合成按 `GLOBAL`→`TENANT`→`CALLER` 固定顺序和确定性算法完成，DENY 优先于 ALLOW 和 `APPROVAL_REQUIRED`；bundle 携带 `policy_dependencies`（每项含源 scope、revision、digest）、每条规则的 `source_scope`/`source_revision`/`source_digest` 和 `composition_digest`，其中 `composition_digest` 覆盖目标 scope、compiler owner/revision/version 与全部 `policy_dependencies`。SDK 只对一个完整合成 bundle 求值，不自行合并多份 scope bundle，也不能从请求 hint 补齐缺失来源。

`PolicyAttestation`、`FenceAttestation`、`SnapshotHead`/`SnapshotContent`、`ApprovalGrant` 和 `ExecutionPermit` 分别表示后台快照同步证明、fresh exact-facts 证明、快照、审批授权事实，以及单次 Grant 消费对应的单 owner、单逻辑发送流程执行事实。物理传输尝试次数只由 `PermitConsumption.send_attempt_count` 和指标表达；仅 provider 的合同与实际响应都证明按同一 `permit_id` 去重时，原 owner 才能在原 `SEND_STARTED` 内有界同键重试，非幂等 provider 仍禁止自动二次发送。存储、日志、诊断和错误都不得把上述对象改写成可复用的正授权缓存。

`docs/design/foundation/platform-design.md` 规定 Foundation 的权威边界和部署语义；`docs/design/foundation/README.md` 规定交付顺序与生产门禁。若实现需要新增线字段或改变线语义，必须先演进 Wire Contract 并重新生成两语言类型和向量，不能在 SDK 内增加私有分支。

`AuthorizationFence.GetCurrent` 分为 `APPROVAL_REQUEST` 与 `EXECUTE` 两种闭合模式。`APPROVAL_REQUEST` 只校验申请权限且不要求 Grant，不能用于执行目标 operation；`EXECUTE` 才进入 Grant/Permit 执行链。后台 `SnapshotContent` 另含完整 `RegistrationSnapshot`，`PolicyAttestation` 绑定其 digest；`RevocationPage` 只用于增量同步，不能作为冷启动的完整撤销证明。

### 0.4 成功标准

1. 普通 `LOCAL_READ`/`LOCAL_WRITE` 决策全程无同步 Foundation 网络调用；高风险动作只通过显式 `AuthorizationFence.GetCurrent` 取得完整签名材料，再由本地 PEP 独立重算。
2. 首次无有效快照、当前 Manifest digest 未接受、撤销/回滚无法排除、root pin 不匹配、在线 attestation 缺失或材料越界时，不会 readiness，也不会产生受保护副作用。
3. Python 与 TypeScript Node 对同一冻结向量产生相同 `principal_digest`、`execution_context_digest`、`scope_digest`、规范化结果、决策、约束和错误分类；Web 不获得权威 PEP 或秘密。
4. 所有远程操作均有完整 deadline、取消、背压和有界重试；物理请求的 jti、fresh nonce 和 attestation nonce 每次重新生成，业务幂等重试仍使用同一 Idempotency-Key。
5. 审计与 Usage 的源事实先进入业务事务，中央投影和 OTel 故障不会成为普通调用的同步单点；Usage `CHARGE` 等记录类型在 SDK 签名前完成符号校验。
6. 所有受保护内部请求（含 `LOCAL_READ`）都先经持久、跨实例、原子的 `ReplayStore` 消费；`PUBLIC_NONSECURITY` 豁免。permit 消费状态由 `PermitConsumptionStore` 证明；两者都不是正授权缓存。
7. 包版本、兼容矩阵、联合 conformance、攻击与故障证据齐全后才 GA；本文中的目标不视为已经通过实测。

## 1. 多语言评估与包结构

### 1.1 首批语言选择

| 目标 | 选择理由 | 完整能力 | 明确限制 |
|---|---|---|---|
| Python 3.12 服务端 | ARS 与 FastAPI 是首批完整数据面；asyncio 适合控制面 I/O，同步策略核心可保证请求路径确定性 | Manifest、身份、Context、快照、完整五类 action 的本地/fresh 协作、审批、审计、Usage、OTel、诊断 | 不在 Web 进程分叉后台任务模型；不在同步 PEP 中做 I/O |
| TypeScript for Node 服务端 | Portal BFF 需要共享契约类型、服务端会话和权威本地 PEP；与 Web 共用类型可降低漂移 | 与 Python 对等的服务端能力，包括 BFF 的 session 映射、PEP、Envelope 和控制面客户端 | 不把 BFF 的权限 hint 当授权；不把 Node 专属密钥和存储 API 泄漏到 Web |
| TypeScript for Web | Portal Shell/视图需要类型安全、BFF session、权限展示和一致诊断 | 契约类型、BFF session client、权限 hint、error/trace 展示关联 | 浏览器不保存 workload/Foundation 私钥，不持有信任根，不运行权威 PEP，不直接签发或验证生产授权 Envelope |

Node 与 Web 必须拆包，避免打包器把 Node 密钥、文件系统和网络适配器带入浏览器。Web 的权限 hint 只能用于隐藏或展示控件，API 仍由 BFF/业务服务端重新认证并授权；hint 的缺失、陈旧或篡改只能影响界面，不能改变授权事实。

Python 与 Node 共享语言中立语义而非实现代码。JCS、JWS、时间边界、Policy AST、DataScope、Envelope 和错误分类全部由同一向量约束，禁止用某语言更易表达的语义重新定义契约。

表中的“完整能力”描述该语言最终要覆盖的 SDK 1.x 范围；具体 1.0/1.x 放行项以第 13 章为准。审批契约已在 Wire Contract 1.0 冻结，SDK 可先生成类型，但只有实现、Core 支持和 Manifest `required_capabilities` 同时满足时才可声明可运行。

### 1.2 包结构

| 包/模块 | 内容 | 依赖方向 |
|---|---|---|
| `foundation-sdk` / `foundation_sdk` | Python 3.12 服务端发行包；client、identity、context、policy、approval、events、telemetry、ports、diagnostics | 只依赖契约生成物、公开 OSS 库和 ports |
| `@foundation/sdk-core` | TypeScript 环境中立类型、纯验证/策略语义和 Web 可安全消费的只读类型 | 不依赖 Node、浏览器密钥或业务包 |
| `@foundation/sdk-node` | Node 运行时、完整服务端 API、KeyProvider、SnapshotStore、dispatcher 和 OTel Node 配置 | 依赖 `sdk-core`，不被 Web 依赖 |
| `@foundation/sdk-web` | BFF session、权限 hint、安全错误和 trace 关联 | 只依赖 Web 安全子集，不导入 `sdk-node` |
| `foundation-conformance` / `@foundation/conformance` | 语言中立向量运行器、报告和测试 fixtures | 仅 test/conformance 使用，生产包不得依赖 |

线协议类型由 Wire Contract 的可执行 schema 生成并纳入各语言包，业务不得复制一份手写线模型。各包可以独立 SemVer，但同一发布必须声明契约主版本、Core 兼容区间和跨语言向量版本。

### 1.3 后续语言准入

新增语言必须同时满足：有明确的首批业务消费者和维护 owner；支持异步取消、deadline、加密 JWS/JCS、不可变数据和原子持久化；能实现全部服务端 ports 与本地 PEP；通过同一语言中立 conformance 和真实 Core 联合测试；具备供应链、签名发布和兼容维护能力。

新语言先以实验包完成向量与组合测试，再进入兼容矩阵。不得先交付只有注册、没有 PEP/撤销/freshness 的“轻量生产 SDK”；也不得让不支持语言通过私有 HTTP client 直接拼生产线协议。仅需要公开业务 API 的外部调用方不受此限，因为它们不是平台纳管的数据面。

## 2. 公共 API 与语言映射

### 2.1 通用规则

公共 API 使用语言中立名称；`async` 表示可能执行网络、KMS 或持久化 I/O，`sync` 表示纯内存/CPU 操作。所有 async 方法接受取消令牌/语言和 deadline 等价物，所有返回对象只读。配置启动后不可原地修改；变更信任、能力或 Manifest 必须走显式刷新、对账或重建运行时，不存在运行时模式切换。

下表中的类型名是进程内 API 类型，不是新增 Wire Contract。请求/响应中的线字段、序列化和错误均以 Wire Contract 为准。SDK 内部统一使用以下不可变投影，禁止业务另造同名结构或从 hint 补齐字段：

| 进程内类型 | 必含内容 | 摘要与不变量 |
|---|---|---|
| `PrincipalProjection` | `schema`、`contract_version`、`tenant_id`、`caller_id`、`actor_kind`、`client`、`end_user`、已注册 `extensions` | 只含稳定身份；不含 session、delegation、角色/角色绑定、evidence、材料 revision 或 hint；`principal_digest` 对包含全部上述字段的完整投影重算，不得省略或私增版本字段 |
| `ExecutionProjection` | `schema`、`contract_version`、`principal_digest`、`session`、`delegation`、`assertion_reference{actor_issuer,actor_issuer_key_thumbprint,assertion_digest}`、`identity_revision`、`identity_epoch`、已注册 `extensions` | 对完整对象重算 `execution_context_digest`，不得使用字段子集；角色变化不改变本投影，session/epoch、delegation、assertion reference 或 extension 变化必须改变摘要；assertion reference 跨 hop 逐字段相等并复核当前 TrustBundle |
| `AuthorizationScope` | `action`、`resource`（type、instance 或 collection selector）、`data_scope`、`field_projection`、`effective_freshness`、`approval`、`deadline`、`operation_digest`、`payload_digest`、`resource_attribute_digest` | 完整内容参与签名并由 `scope_digest` 绑定；DataScope 保留可机械比较的 AST，不只看摘要 |
| `VerifiedAuthorizationScope` | 已验证 scope 的不可变规范字节、摘要与 provenance | 只能由成功验签的 Envelope 或受信派生流程生成；不提供业务可构造入口，不接受线上对象、自报摘要或可序列化 scope 冒充 provenance |
| `ResourceFacts` | `resource_id`、`version`、`attributes` | 业务在完成资源查询/ACL 过滤后提供的只读内存投影；规范摘要必须等于签名 scope 的 `resource_attribute_digest`；不得来自 hint、请求体或未签名缓存；敏感原值不进入日志/诊断 |
| `ActionInvocation` | 实际 `action`、实际 `resource`、`ResourceFacts{resource_id,version,attributes}`、`operation_digest`、`payload_digest`、`resource_attribute_digest` | 只表示本次真实调用，不携带 `authorization_scope` 或派生比较基准；比较基准必须是 `VerifiedAuthorizationScope` provenance seal，普通执行来自验签 Envelope，APPROVAL_REQUEST 来自受信派生器。`ResourceFacts` 的规范摘要必须等于 sealed scope 的 `resource_attribute_digest`，且 `resource_id/version` 与本次实际资源一致；不能由调用方自行放宽 |
| `PolicyBundle` | `policy_dependencies`、`rules[].source_scope`、`composition_digest`、`rbac_compiler_owner/revision/version`、`rbac_input_digest` | 目标 scope 的完整合成策略：TENANT 只引用 GLOBAL/本 tenant，CALLER 只引用 GLOBAL/本 tenant/本 caller；DENY 优先；不得出现其他 tenant/caller 的规则或依赖 |
| `FreshFactsBundle` | 当前完整 `PolicyBundle`、`FenceAttestation`、`IdentityFacts`（含 `OrgUnitRecord`）、`RegistrationFacts`、适用 `ApprovalGrant`/`ExecutionPermit`、`fence_epoch`、source/head/撤销位置 | 全部签名、request/nonce、workload、operation 与当前内容校验通过；fresh 只核对 exact `identity_facts_digest`/`registration_facts_digest`，不要求重算完整 `identity_snapshot_digest`；`FenceResponse` 出现已删除的 `effect`/`deny_code`/`matched_rule_ids` 即 schema 拒绝 |
| `FenceAttestation` | 固定五组件 `policy_bundle_digest`、`trust_bundle_digest`、`identity_facts_digest`、`revocation_page_digest`、`registration_facts_digest`；另绑定 `fence_epoch`、request/nonce/workload 和 Grant/Permit 摘要 | fresh 专用，独立 domain/签名用途，独立于后台 `PolicyAttestation`；任一 exact 组件、请求绑定或当前内容不匹配即拒绝；不得要求完整 `identity_snapshot_digest` |
| `RegistrationFacts` | 闭合 `{manifest{publisher_id,module_id,manifest_revision,manifest_digest,state},workload{workload_id,state,revision}}`；Manifest 四态、workload 三态均可读取；Portal 另从完整 RegistrationSnapshot 读取 microfrontend 状态 | 由 Fence exact digest、EffectiveActionDescriptor 和请求 workload 绑定保护；API 只在双方 ACTIVE 时允许执行；view 状态不得进入 API PEP |
| `ExecutionPermit` | `permit_id`、Grant/Case 绑定、完整 `binding.authorization_scope`、operation/payload/resource-attribute digest、第二次 `fence_epoch`、消费后 `grant_digest`、`issued_at`/`not_before`/`expires_at`、签名 | 服务端签发的单次执行授权对象；`scope_digest` 只从 `binding.authorization_scope` 本地重算，不进入闭合 Wire 对象。v1 每个 operation 至多一个 permit；EXHAUSTED 只禁止新 Permit，匹配且未撤销/未过期 Permit 可恢复未发送操作；不能转用、重签、批量复用或由客户端 attempt 代替 |
| `PermitConsumption` | `permit_id`/`permit_digest`、`operation_digest`、`consumption_state`、`business_outcome`、`send_owner_id`、`send_attempt_count`、outbox 引用和状态时间 | 业务持久化的发送事实；owner、逻辑发送状态、物理尝试和业务结果均属于本对象，不写回 ExecutionPermit。CAS 后才绑定 owner；物理尝试数不是 Grant 使用次数 |
| `AsyncContextRecord` | 完整 `principal`/`execution`/`AuthorizationScope`、operation/payload/resource-attribute digest、仅 effective `CRITICAL_APPROVAL` 的 permit/Grant 关联、原 deadline、材料位置和安全扩展 | 独立签名；不持久化原始 Envelope、token、cookie 或 bearer，也不持久化派生 `scope_digest`；worker 从 `authorization_scope` 重算摘要并做结构缩权比较 |

| 语言中立 API | Python 3.12 映射 | TypeScript Node 映射 | 效果与约束 |
|---|---|---|---|
| `bootstrap(config) -> Runtime` | `async FoundationSdk.bootstrap(config)` | `FoundationSdk.bootstrap(config): Promise<FoundationSdk>` | 创建唯一运行时并完成启动门禁；失败不返回可执行业务的半实例 |
| `Runtime.close(grace) -> None` | `await runtime.close(grace)` | `await runtime.close(grace)` | 取消刷新/dispatcher，停止接收新工作，有界等待后关闭连接 |
| `Runtime.capabilities() -> CapabilitySet` | 同步属性/方法 | 同步只读属性/方法 | 返回 SDK、契约、Core 和 Manifest required capabilities 的交集 |
| `ManifestClient.register(manifest, idempotency) -> RegistrationResult` | `async register(...)` | `register(...): Promise<...>` | 显式网络；不可变 Manifest 按契约算 digest，不用旧回执替代 |
| `ManifestClient.reconcile(cursor?) -> ReconcileResult` | `async reconcile(...)` | `reconcile(...): Promise<...>` | 显式网络；返回 accepted/active/disabled/revoked 状态并驱动 digest 门禁 |
| `IdentityVerifier.verify(credential, expectation) -> VerifiedIdentity` | `async verify(...)` | `verify(...): Promise<...>` | 验证认证凭证及 Foundation mapping；ActorAssertion 只携带顶层 `issuer` 与 `AssertionActorContext{principal,execution_facts}`，验签后才生成 assertion reference 和完整 ExecutionProjection；JWKS 获取必须显式、有界 |
| `ContextFactory.create(identity, execution, scope, binding) -> Envelope` | `async create(...)` | `create(...): Promise<...>` | workload 本地 JWS；异步仅因 KeyProvider；principal/execution 必须来自当前已验证材料，不签发新身份权限 |
| `ContextFactory.verify(envelope, expectation) -> VerifiedContext` | 同步 `verify(...)` | 同步 `verify(...)` | 本地验签、用途、audience、有效期、链和请求绑定，无网络；`VerifiedContext` 内持有不可由业务构造的 `VerifiedAuthorizationScope` provenance seal；其安全快照只保存不可变私有 canonical bytes，不向业务暴露可修改的 scope/action 对象 |
| `ContextFactory.attenuate(context, reduction, binding) -> Envelope` | `async attenuate(...)` | `attenuate(...): Promise<...>` | 只允许第 8.3 节的机械缩权并换受众/请求绑定；KeyProvider 可异步，无权限放大 |
| `ReplayGuard.consume(context, binding) -> ReplayReceipt` | `async consume(...)` | `consume(...): Promise<...>` | 所有受保护内部请求（含 `LOCAL_READ`）持久、跨实例原子消费 `(iss,aud,jti)`；`PUBLIC_NONSECURITY` 豁免；与纯 verify 分离，store 不可用 fail-closed |
| `PolicyRefresher.refresh_now(reason) -> RefreshReport` | `async refresh_now(...)` | `refreshNow(...): Promise<...>` | 显式网络并 singleflight；只发布全部验证通过的新不可变快照 |
| `LocalPep.authorize(context, invocation, fresh_facts?) -> Decision` | 同步 `authorize(...)` | 同步 `authorize(...)` | 无网络、无锁等待、无业务 DB；普通/EXECUTE 只以 `VerifiedContext` 内的 `VerifiedAuthorizationScope` seal 为基准；fresh 类没有当前完整 `FenceAttestation`/`RegistrationFacts` 即拒绝 |
| `LocalPep.authorize_approval_request(context, approval_operation, invocation, fresh_facts) -> Decision` | 同步 `authorize_approval_request(...)` | 同步 `authorizeApprovalRequest(...)` | 仅供 APPROVAL_REQUEST；内部从目标签名 scope、签名 descriptor 和完整 ApprovalOperation 派生并验证申请 scope，再由受信路径生成 `VerifiedAuthorizationScope` seal 作为 PEP 比较基准，不接受业务自报派生 scope |
| `FreshFactsProvider.fetch(context, operation, idempotency) -> FreshFactsBundle` | `async fetch(...)` | `fetch(...): Promise<...>` | 显式调用 `AuthorizationFence.GetCurrent` 取得完整签名材料；SDK 验签后由本地 PEP 独立重算；响应含已删除评估字段即 schema 拒绝 |
| `ApprovalClient.request/get/cancel(...) -> ApprovalResult` | async 方法 | Promise 方法 | 管理态审批显式网络；返回 Case/Grant 投影，不直接执行业务副作用 |
| `ApprovalClient.issue_permit(grant, operation, idempotency) -> ExecutionPermit` | `async issue_permit(...)` | `issuePermit(...): Promise<...>` | 仅 effective `CRITICAL_APPROVAL` 可调用；独立 permit 签发命令携带稳定 `Idempotency-Key`，服务端原子消费该 Grant/operation 的唯一名额并签发单次 permit；同一 operation 不得签发第二个 permit |
| `PermitExecutor.execute(permit, operation, store, send) -> ExecutionOutcome` | `async execute(...)` | `execute(...): Promise<...>` | 仅 effective `CRITICAL_APPROVAL` 使用；与业务 `PermitConsumptionStore` 唯一登记 permit/operation/outbox，CAS 到 `SEND_STARTED` 并绑定唯一 `send_owner_id` 后，才允许该 owner 推进一个逻辑发送流程 |
| `ApprovalCallbackVerifier.verify(raw_request) -> VerifiedCallback` | 同步 `verify(...)` | 同步 `verify(...)` | 在原始字节上验签和绑定；不直接 ACK、不写 inbox、不恢复任务 |
| `AuditDispatcher.dispatch_batch(...) -> DispatchReport` | async，亦可由运行时调度 | Promise，亦可由运行时调度 | 从业务 outbox 读取、按契约签名批量投递；不生成源事实 |
| `UsageDispatcher.dispatch_batch(...) -> DispatchReport` | 同上 | 同上 | 与审计分离配额和幂等；不将 OTel 指标转为 Usage |
| `configure_otel(config) -> TelemetryHandle` | 官方 OTel Python API/SDK | 官方 OTel JS API/SDK Node 配置 | 使用本地 Collector、有界队列、drop 计数与 redaction |
| `Runtime.health() -> HealthSnapshot` | 同步只读快照 | 同步只读快照 | 状态、readiness/liveness、能力和有界诊断，不泄露秘密或策略内容 |

`Decision` 至少向业务表达允许/拒绝、实际 effective risk class、适用的 DataScope、字段投影/脱敏约束、审批要求、permit/Grant 绑定、所使用的材料代际和安全可记录的拒绝原因。fresh 类由调用方先显式获取 `FreshFactsBundle`，再交给同一 `authorize` 做独立重算；SDK 可以提供编排 helper，但 helper 必须把网络阶段和纯本地阶段分开，不得让 `LocalPep.authorize` 隐式联网。

`FreshFactsBundle` 只承载完整签名当前材料、精确 source 状态、head、fence epoch、Grant/Permit 状态和绑定输入；它不能替代本地 PEP 和业务资源 ACL，也不能产生“取回即执行”的远程 allow/deny API。`ReplayStore` 只记录防重放消费事实，不保存 Decision、ALLOW 或可复用的授权结论。

### 2.1.1 语言中立核心签名与语言映射

以下签名是进程内 API 的唯一语言中立定义；实现可改变语法形式，不能改变同步性、网络可见性、取消、错误或返回语义。`?` 表示显式可选，`[no-io]` 表示方法返回前不得启动网络、数据库、文件、KMS 或异步刷新等待。

```text
bootstrap(config: SdkConfig) -> Runtime                              [async]
Runtime.capabilities() -> CapabilitySet                              [no-io]
Runtime.health() -> HealthSnapshot                                   [no-io]
Runtime.close(grace: Duration, cancel: Cancellation) -> void         [async, idempotent]
ManifestClient.register(manifest, idempotency, cancel) -> RegistrationReceipt
                                                                     [async]
ManifestClient.reconcile(cursor?, cancel) -> ReconcileResult         [async]
IdentityVerifier.verify(credential, expectation, cancel) -> VerifiedIdentity
                                                                     [async]
ContextFactory.create(identity, execution, scope: AuthorizationScope,
                      binding, cancel) -> Envelope
                                                                     [async; KeyProvider only]
ContextFactory.verify(envelope, expectation) -> VerifiedContext      [no-io]
ContextFactory.attenuate(context, reduction, binding, cancel) -> Envelope
                                                                     [async; KeyProvider only]
ReplayGuard.consume(context, binding, cancel) -> ReplayReceipt        [async; persistent]
PolicyRefresher.refresh_now(reason, cancel) -> RefreshReport         [async, singleflight]
LocalPep.authorize(context, invocation: ActionInvocation,
                   fresh_facts?: FreshFactsBundle) -> Decision
                                                                     [no-io]
LocalPep.authorize_approval_request(context, approval_operation: ApprovalOperation,
                   invocation: ActionInvocation,
                   fresh_facts: FreshFactsBundle) -> Decision            [no-io]
FreshFactsProvider.fetch(context, operation, idempotency, cancel)
  -> FreshFactsBundle                                                [async]
ApprovalClient.request/get/cancel(..., cancel) -> ApprovalResult     [async; capability-gated]
ApprovalClient.issue_permit(grant, operation, idempotency, cancel)
  -> ExecutionPermit                                                 [async; capability-gated]
PermitExecutor.execute(permit, operation, store: PermitConsumptionStore,
                       send, cancel) -> ExecutionOutcome              [async; one send]
ApprovalCallbackVerifier.verify(raw_request) -> VerifiedCallback      [no-io]
AuditDispatcher.dispatch_batch(input, cancel) -> DispatchReport      [async; business outbox only]
UsageDispatcher.dispatch_batch(input, cancel) -> DispatchReport      [async; business outbox only]
configure_otel(config) -> TelemetryHandle                            [no remote decision]
```

| 语言中立入口 | Python 3.12 | TypeScript Node | 语义断言 |
|---|---|---|---|
| `bootstrap` / `close` | `await FoundationSdk.bootstrap(...)`；`await runtime.close(...)` | `await FoundationSdk.bootstrap(...)`；`await runtime.close(...)` | 失败无半实例；close 幂等且可从取消路径进入 |
| `register` / `reconcile` | `async def register(...)` | `async register(...): Promise<...>` | 显式控制面网络；不可变 digest；不把回执当授权 |
| `verify` identity | `async def verify(...)` | `async verify(...): Promise<...>` | JWKS 只做显式有界刷新；不验签即拒绝 |
| `create` / `attenuate` | `async def create(...)` | `async create(...): Promise<...>` | 只允许 workload KeyProvider 签名；principal/execution/scope 均来自已验证材料，无权限签发或扩权 |
| `verify` context | `def verify(...)` | `verify(...)` | 只做本地验签、投影与绑定校验；返回带 provenance seal 的已验证 scope；不消费 jti、不读 hint、不得触发信任刷新 |
| `consume` replay | `async def consume(...)` | `async consume(...): Promise<...>` | 所有受保护内部请求（含 `LOCAL_READ`）在持久跨实例 store 原子消费；`PUBLIC_NONSECURITY` 豁免；纯 verify 不写全局状态，store 不可用拒绝 |
| `refresh_now` | `async def refresh_now(...)` | `async refreshNow(...)` | singleflight；成功必须含本次新签 `PolicyAttestation`，但该对象不用于 fresh fence |
| `authorize` | `def authorize(...)` | `authorize(...)` | 单次读取不可变快照引用；只接受 `VerifiedAuthorizationScope` seal，先比较实际 action/resource、`ResourceFacts` 摘要；任何 I/O、锁等待、远程请求或裸 scope 均违约 |
| `fetch` fresh facts | `async def fetch(...)` | `async fetch(...)` | 只取完整签名材料与 `FenceAttestation`/`RegistrationFacts`；FenceResponse 删除字段 schema 拒绝；无当前内容或试图返回 allow/deny 即拒绝 |
| `approve` / permit / callback | `async` / `def verify(...)` | `Promise` / `verify(...)` | 审批能力未协商时不可调用；permit 仅 effective `CRITICAL_APPROVAL` 由服务端签发，FRESH 仅 fence；回调验签无 I/O |
| dispatch audit/usage | `async def dispatch_batch(...)` | `async dispatchBatch(...)` | 只消费业务 outbox；SDK 不创建事实库 |

`LocalPep.authorize` 不接收 `now`、策略对象、原始 token 或可注入回调；时间由已验证 `Clock` 提供，策略与信任只能来自当前不可变快照。普通/EXECUTE 使用 Envelope 验签后封装的 `VerifiedAuthorizationScope`；`APPROVAL_REQUEST` 必须调用独立的 `authorize_approval_request`，由 SDK 内部从该目标 scope、签名 descriptor 和完整 ApprovalOperation 派生并验证申请 scope，再封装为同一 provenance seal，不接受业务自报派生 scope，也不能用目标 scope 作为申请 action 的比较基准。裸 `dict`、普通对象、仅复算摘要、自行 new/seal 或反序列化得到的 scope 都不能进入 ActionInvocation 比较。**第一步**比较 `ActionInvocation.action/resource` 与 sealed scope，并验证 `ResourceFacts` 规范摘要等于其 `resource_attribute_digest`，任一不相等直接拒绝；后续再检查 principal selector（含 membership 有效和 OrgUnit ACTIVE）、签名 effective risk、freshness、DataScope、RegistrationFacts、Grant/Permit。实现不得在该方法内惰性刷新 JWKS、等待刷新任务、访问业务数据库、执行远程 OTel exporter 或触发 KMS。若所需材料不在当前快照、fresh facts 不属于当前操作或能力未协商，直接返回安全拒绝，不“顺手联网补齐”。

`ContextFactory.verify` 与 `ReplayGuard.consume` 必须分离：前者是 `[no-io]` 的纯验签/投影校验，不能修改全局缓存，并生成 ActionInvocation 可接受的不可伪造 scope provenance；后者在进入受保护业务处理或副作用前显式调用持久 store。`ReplayGuard.consume` 覆盖所有受保护内部请求，包括 `LOCAL_READ`；只有已证明的 `PUBLIC_NONSECURITY` 豁免。任何物理请求都生成新的 Envelope `jti`、fresh nonce 或 attestation nonce；同一业务逻辑重试使用新的 `jti`/nonce，但保留同一 `Idempotency-Key` 和 operation digest。防重放消费失败、store 不可达或结果不确定时，请求 fail-closed。

### 2.2 生命周期调用顺序

业务先构造 ports 和不可变配置，再 `bootstrap`。bootstrap 依次验证 SDK/契约兼容、KeyProvider 与持久化材料、完整自包含 `BootstrapTrustPin`/`trust_domain`/最低 trust revision、当前 Manifest digest、注册/accepted 状态、在线 attestation、目标 scope 的完整合成 PolicyBundle、完整 `IdentitySnapshot`（含 `OrgUnitRecord`）及其 `identity_snapshot_digest`、逐项 scope 能力，并启动有界刷新和 dispatcher。启动和重启只使用完整 `IdentitySnapshot`，不要求虚构业务 actor/operation 来取得 fresh 专用 `IdentityFacts`；后者只在具体 fresh/审批 action 中从 `FenceResponse` 获取并绑定 `FenceAttestation`。任何必需步骤失败都不 readiness；持久化材料本身不是启动证据。

请求路径先由入口完成认证，再使用 `IdentityVerifier` 和 `ContextFactory` 建立已验证上下文；所有受保护内部请求（含 `LOCAL_READ`）随后由 `ReplayGuard.consume` 原子消费 `(iss,aud,jti)`，只有已证明的 `PUBLIC_NONSECURITY` 可跳过。本地类使用 `LocalPep.authorize(context, invocation)`；`FRESH_SENSITIVE` 只重新取得 fence/完整材料并由本地 PEP 重算，不申请 permit；只有 effective `CRITICAL_APPROVAL` 才额外取得当前 `ExecutionPermit` 并登记 permit 消费。业务随后在自己的事务中编译 DataScope、复核 ACL/版本、写源审计/Usage outbox 并执行领域操作。

`close` 是幂等 async 操作：先标记不再接受新刷新和投递，再取消任务、传播取消到 HttpTransport/KMS、等待不超过 grace，最后关闭连接并释放引用。已取出的不可变快照仍可供调用方做只读检查，但关闭后的 Runtime 不得接受新业务授权或重新启动；需要重启用新实例。

### 2.3 能力与诊断

`CapabilitySet` 同时包含 SDK 能实现、Core 已支持和当前 accepted Manifest 已要求/允许的能力。声明了未支持 required capability 的 Manifest 不得激活或 readiness；不能通过忽略未知 action、Hook、DataScope 算子或审批要求来运行。

健康输出分为进程 liveness、实例 readiness 和 action/capability 级可服务状态。诊断至少包含状态及原因、Core/SDK/契约版本、Manifest digest/head、快照 revision/head、attestation 时间与剩余 freshness、最近刷新/对账结果、fresh/fuse 状态、ReplayStore/PermitConsumptionStore 可用性、permit 已登记/发送状态、队列深度和 drop/outbox 积压计数。诊断只输出安全标识和摘要，不输出凭证、私钥、原始 token、完整策略或跨租户数据。

### 2.4 TypeScript Web API

Web 仅提供 `createBffSessionClient`、`getPermissionHints`、`mapError` 和 `getTraceContext` 等进程内接口。session 请求使用 HttpOnly/Secure/SameSite 的 BFF 会话和 CSRF 机制，不把 bearer token 暴露给 JavaScript；权限 hint 带 BFF 生成的上下文/代际并在每次视图变化时重新获取。`mapError` 对面向具体对象的无权、不存在和跨 tenant 访问一律投影为 `404 not_found`，不根据状态码、长度或 detail 暴露对象是否存在；`403 forbidden` 只用于不绑定具体对象的操作或已明确可见的管理操作。

Web 不提供 `LocalPep`、`KeyProvider`、快照信任根、审批 Grant 验证或 Envelope 签名 API。即使浏览器完整重放策略计算，其结果也只是展示 hint，不能成为服务端授权输入。

## 3. 启动配置与公共类型约束

配置至少包含服务/workload 身份、Manifest 字节及其来源版本、Core endpoints、契约/能力要求、不可变 trust anchor、SnapshotStore、KeyProvider、Clock、ReplayStore、HttpTransport、业务 outbox/inbox/idempotency/permit-consumption ports、刷新和 deadline/queue 限额、OTel Collector 配置。业务通过依赖注入提供这些 ports，SDK 不扫描或接管业务容器。

| trust anchor 字段 | 必填约束 |
|---|---|
| `trust_domain` | 固定部署信任域字符串；不得由请求、响应或 hint 指定，也不得在运行时热切换 |
| `root_pin` | 完整、自包含的 `BootstrapTrustPin`：必须含 `trust_domain`、`root_id`、`min_root_revision`、`root_digest`、`public_key_jwk` 和 `public_key_thumbprint`。SDK 在发出 bootstrap 前自行校验 JWK 与 thumbprint/digest 一致；不得接受 digest-only、缺 JWK 或从响应补 key 的配置，也不得用响应中的 key 自举信任 |
| `min_trust_revision` | 非负 revision；bootstrap 的 trust revision 低于它即拒绝，用于抵抗首次连接或恢复时的信任回滚 |
| `trust_epoch` | 部署侧信任代际；正常轮换不变，紧急 root 泄露时由带外新配置提升 |

所有配置在 bootstrap 时完成交叉校验：endpoint 与信任用途匹配，完整 `root_pin` 的 `trust_domain` 与配置一致，JWK 公钥、thumbprint、root digest 与 root revision 自洽，trust revision 不低于最小值，action 与 required capabilities 匹配，限额为有限正数，文件和密钥权限满足部署基线，生产配置无测试 fixture。错误配置 fail-closed，不自动回落到默认值、测试根、自签根或 insecure 模式。TLS 只保护传输，不能替代 root pin。

时间同时需要可信 wall clock 与 monotonic clock。SDK 对每个接收到的签名响应或材料 `m` 在完整字节到达时记录 `received_wall(m)` 与 `received_mono(m)`，并只在本进程内保存 monotonic 锚点。求值使用：

```text
monotonic_elapsed(m) = monotonic_now - received_mono(m)
effective_now(m)     = max(now_wall, received_wall(m) + monotonic_elapsed(m))
age_ms(m)            = max(0, effective_now(m) - m.issued_at)
```

`effective_now` 同时用于 age 和 `valid_until` 的等号判定，不允许用较晚的 wall clock 或较短的 wall age 延长授权。`monotonic_now < received_mono(m)` 表示单调时钟回拨或锚点损坏，必须立即 fail-closed，不能钳制成 0 后继续使用；monotonic 值不得由请求、响应、环境变量或持久化材料注入。wall clock 向前跳变可以提前失效，但不得把已拒绝的结论重新放行。重启后 monotonic 锚点不存在或不可信，持久材料必须在线重新取得 attestation 和当前完整材料后才能 READY；不得仅凭本地文件、剩余 wall window 或旧 `issued_at` 离线恢复放行。

## 4. Ports 与业务事务注入

### 4.1 Port 契约

所有 port 都是窄接口，方法接收显式 deadline/cancellation；涉及业务事务的方法同时接收由业务创建的 `TransactionContext`。该上下文是业务 Unit of Work 的不透明句柄，只能传给同一业务适配器，SDK 不持有连接、不擅自 commit/rollback，也不把另一个库的事务伪装成同一事务。

| Port | 语言中立职责 | 关键约束 |
|---|---|---|
| `SnapshotStore` | `load() -> VerifiedMaterialBundle?`、`compare_and_save(expected_watermark, bundle) -> SaveResult` | 原子替换最后已验证材料与最高水位；拒绝更低 revision/head/epoch；不接收未验签对象。可保存接收 wall 时间和原始字节用于取证，但重启后不得据此证明当前性 |
| `KeyProvider` | `sign(key_ref, payload, purpose) -> Signature`、`public_metadata(key_ref) -> KeyMetadata` | workload 私钥只通过引用使用；支持 KMS/HSM 或受控挂载；purpose 隔离，不能签发 token/root |
| `Clock` | `wall_time() -> Instant`、`monotonic() -> MonotonicInstant` | 提供 `effective_now(m)` 的输入；monotonic 回拨、锚点缺失或不可信时 fail-closed；不可由请求输入覆盖 |
| `ReplayStore` | `consume(namespace, key, binding_digest, ttl) -> NEW/REPLAY/CONFLICT` | 所有受保护内部请求（含 `LOCAL_READ`）必须消费，`PUBLIC_NONSECURITY` 豁免；持久、跨实例、带 TTL 的原子消费；业务 Envelope 使用 `(iss,aud,jti)`；fresh/attestation/bootstrap/permit nonce 的独立 namespace 仅是接口形状，owner 仍是 Foundation primary NonceStore，业务适配器不得承接；不可用或结果不确定时 fail-closed；只存防重放事实，不存 allow/Decision |
| `HttpTransport` | `send(request, limits, cancellation) -> Response` | 支持连接池、逐阶段 deadline、取消、响应大小上限和受控 TLS；不自动鉴权重试 |
| `AuditOutboxPort` | `append(tx, event)`、`lease_batch(...)`、`ack/nack(...)` | append 与业务源事实同事务；lease/ack 可恢复、可重放，来源序列和 gap 不丢 |
| `UsageOutboxPort` | `append(tx, record)`、`lease_batch(...)`、`ack/nack(...)` | 与业务计量源同事务；更正按契约追加，不重写已投递历史 |
| `Inbox` | `persist(callback, dedup) -> InboxReceipt`、`mark_processed(...)` | Manifest 通知和审批回调先持久提交再 ACK；重放返回原处理结果，不重复副作用 |
| `IdempotencyStore` | `begin(tx, key, operation_digest)`、`complete(tx, outcome)`、`lookup(...)` | 与业务写入同事务绑定操作摘要；冲突不覆盖原结果，未知结果可对账 |
| `PermitConsumptionStore` | `register(tx, permit, operation_digest, outbox_ref)`、`claim_send(tx, permit_id, operation_digest) -> SEND_STARTED`、`record_outcome(...)`、`lookup(...)` | 唯一登记 `(permit_id, operation_digest)` 与 outbox 引用；未发送 `REGISTERED` 可由同一 permit 继续，一次 CAS 到 `SEND_STARTED`；已发送/未知/terminal 的重复 permit 或换 permit 重发拒绝；不得由 SDK 提供生产默认库 |

`SnapshotStore.load` 返回的字节仍必须重新完整验签、检查撤销与最高水位，持久化成功不代表永久可信；重启后还必须在线重新 attestation。`KeyProvider.sign` 的 payload 由 SDK 按 Wire Contract 构造，业务不能借该 port 请求任意用途签名。`ReplayStore` 与 `PermitConsumptionStore` 是安全状态机的一部分：业务 ReplayStore 只能判断业务 jti 是否已消费，Foundation 服务若复用相同 nonce port 形状，其适配器仍必须落在 Foundation primary 的 NonceStore，不能由业务数据库接管；PermitConsumptionStore 只能判断某个 permit 是否已登记/发送。二者都不能返回或替代 `Decision`。

### 4.2 默认实现与禁止事项

SDK 可提供 `AtomicFileSnapshotStore`、系统 `Clock`、有界 `HttpTransport`、KMS/HSM 和只读挂载文件 `KeyProvider` 的生产实现。原子文件实现按实例隔离目录并配置文件权限；KMS 实现不导出私钥。上述实现只提供通用机制，不改变 Foundation 或业务事实所有权。

SDK 不提供通用生产 SQLite/PostgreSQL Audit、Usage、Inbox、Idempotency、`ReplayStore` 或 `PermitConsumptionStore` 默认库，因为那会绕开业务事务或形成第二事实源。业务必须用自身事务或经审核的跨实例原子存储实现这些 ports；缺少必须持久化的 port 时，相关 Manifest capability 和实例 readiness 失败。内存实现的 `ReplayStore`/`PermitConsumptionStore` 只能用于 test/conformance，不能以进程内 map 替代跨实例防重放或 permit 消费。

内存 SnapshotStore、内存 inbox/outbox、脚本密钥和 fake transport 只能用于 test/conformance。生产装配必须按包来源和类型拒绝测试实现，不能用环境变量将其变成“临时生产模式”。

### 4.3 业务事务编排

受保护写操作由业务开启事务，并在同一事务内完成资源 ACL 与版本复核、领域写入、幂等记录、必需安全审计和 Usage outbox。SDK 负责提供当前 Decision/DataScope、构造契约事件和后续异步投递，不代替业务 repository 或 RLS。

跨 Foundation fresh 请求、业务数据库和外部 provider 没有全局事务。需要二次复核的操作在副作用前用新的 fresh nonce 重新取得 `FreshFactsBundle`、验证当前完整材料并执行本地 PEP；`FRESH_SENSITIVE` 到此为止，不申请 permit。只有 effective `CRITICAL_APPROVAL` 还必须用服务端 `ExecutionPermit` 与 `PermitConsumptionStore` 建立一次性执行边界，而不是只依赖 IdempotencyStore。网络结果不确定时记录 `outcome_unknown` 的契约语义并对账，不直接假设失败重放。

## 5. 生命周期、readiness 与降级状态机

### 5.1 状态定义

| 状态 | 进入条件 | 业务行为 | readiness / liveness |
|---|---|---|---|
| `EMPTY` | 已构造未 bootstrap，或 close 后对象已处置 | 无材料、无后台任务、不接受授权 | 不 ready；liveness 仅表示宿主进程可响应 |
| `BOOTSTRAPPING` | 正在验证配置、注册、当前 Manifest digest、信任或初始材料 | 不执行受保护操作；瞬时故障有界重试 | 不 ready；liveness 可正常 |
| `READY` | 当前 digest 已接受，root pin/信任/完整快照/当前在线 attestation/能力均完整且最近同步成功 | 按实际 effective risk 正常执行 | ready；liveness 正常 |
| `DEGRADED` | 已从 READY 进入，刷新、对账或非当前性依赖故障，但当前材料仍有可验证剩余窗口；**不存在仅凭持久材料进入的离线 DEGRADED** | 本地类按各自 freshness 执行；不可用 fresh/审批类拒绝 | 按 required capabilities 和 action 级健康决定；不掩盖故障 |
| `STALE` | 所有可服务本地类都越过有效边界，或必需材料已不能证明安全 | 不执行本地受保护操作；不得靠本地时钟续期 | 不 ready；liveness 仍可正常 |
| `BLOCKED` | 当前 digest 被拒/撤销、必需能力不支持、持久水位异常、当前信任被撤销或安全不变量破坏 | 阻断受影响能力；无法证明隔离范围时阻断全部受保护操作 | 不 ready；liveness 用于诊断而非放行 |

`LOCAL_WRITE` 到 60 秒边界后先失去该类可服务状态，不必同时终止仍有效的 `LOCAL_READ`；到 300 秒或更早 `valid_until` 后读也停止。实例聚合 readiness 必须考虑其声明为必需的 action 类，不能用仍可执行公开接口掩盖必需写能力已失效。

### 5.2 状态迁移

1. `EMPTY -> BOOTSTRAPPING`：仅由 `bootstrap` 触发，加载并重新验证持久材料，同时访问真实 Core。
2. `BOOTSTRAPPING -> READY`：仅完整在线 bootstrap 成功，且 root pin、当前注册/信任、当前完整材料与本次新签 attestation 全部通过。
3. `BOOTSTRAPPING -> STALE/BLOCKED`：在线引导失败、Core 不可达、attestation 无法取得或持久材料无法重新建立当前性时进入；**禁止** `BOOTSTRAPPING -> DEGRADED` 或离线重启放行。
4. `READY -> DEGRADED`：刷新/对账/fresh 依赖失败但已在线验证的当前材料仍有剩余窗口；单个非法候选快照被拒绝时不覆盖当前有效快照，并记录安全诊断。
5. `DEGRADED -> READY`：当前 Manifest 对账成功且获得每次新签的 attestation，所有 required capabilities 恢复；若只是依赖恢复但未重新证明当前性，只能保持 DEGRADED。
6. `READY/DEGRADED -> STALE`：action 级窗口依次关闭，最终没有可安全执行的本地类；不会先切换某种运行模式。
7. 任意未关闭状态 `-> BLOCKED`：发现当前材料被撤销、回滚已影响持久状态、root pin/最低 trust revision 不匹配、当前 digest 明确拒绝或无法维持安全不变量。仅收到一份较旧候选而当前材料仍有效时，拒绝候选并进入/保持 DEGRADED，不扩大为全局不可用。
8. `STALE/BLOCKED -> BOOTSTRAPPING`：只能由新的完整在线同步恢复；BLOCKED 还必须先修复撤销/信任/兼容/root pin 问题并通过显式重新 bootstrap，不能自动忽略阻断原因。
9. 任意状态 `-> EMPTY`：`close` 取消全部工作并处置实例；重新接入必须创建新 Runtime。

所有迁移由单一运行时控制点串行提交，健康读取看到的是不可变状态快照。旧刷新任务即使在取消竞态后返回，也只能以启动代际和最高水位 compare-and-publish，不能把新状态覆盖回旧状态。

### 5.3 首次启动、重启与恢复

首次启动没有任何已验证快照时不得 ready，即使 `PUBLIC_NONSECURITY` 或 liveness 可用也不例外。当前实际 Manifest 字节计算出的 digest 未被 accepted、已被撤销或与当前 SDK/Contract 不兼容时不得 ready；旧 digest 的历史回执不能套用到新字节。

重启不重置持久材料上的 `issued_at`、age 或 `valid_until`，但**持久材料本身不构成当前性证明**。重启后的 monotonic 锚点已失效，SDK 必须重新连接 Foundation、验证完整 `root_pin`/最高水位/撤销，并取得本次在线新签 `PolicyAttestation` 与完整当前材料后才能 READY。控制面不可达时保持 BOOTSTRAPPING/STALE/BLOCKED，不得用本地文件、旧 `issued_at` 或剩余 wall window 进入可服务状态。

恢复必须重新验证当前 Manifest head/accepted 集、完整 `RegistrationSnapshot`、`OrgUnitRecord` 状态/revision、信任链、撤销、最高 head/revision/epoch、`policy_dependencies`/`composition_digest` 与 `rbac_compiler_owner/revision/version`/`rbac_input_digest`，并取得包含本次 `issued_at + content digest + head + request_digest/nonce` 的新签名 `PolicyAttestation`。仅进程重启、HTTP 200、旧 revision 相同、本地文件存在或未重新 attestation 都不得 READY；这是为了防止离线重启绕过撤销和单调时钟锚点。具体 fresh/审批 action 另行取得 `RegistrationFacts` 与 `FenceAttestation`，readiness 不得虚构一次业务 FenceRequest。

恢复时还必须取得并验证完整 `RegistrationSnapshot` 的 scope、coverage、相关 REVOKED tombstone 和 `registration_snapshot_digest`，不能只检查 fresh `RegistrationFacts` 或单页撤销日志。新 `PolicyAttestation` 必须同时绑定该快照摘要；缺少完整投影时不得 READY。

### 5.4 健康语义

readiness 回答“该实例当前是否可承接其声明的生产能力”，liveness 回答“进程是否仍能运行事件循环和诊断”。STALE/BLOCKED 可以保持 liveness 以便观测，但不能因此接收业务流量。`authorize` 永远做最后的 action 级检查，readiness 不是授权缓存。

## 6. 信任、快照与持久化

### 6.1 密钥用途与 JWKS

SDK 分别处理 IdP token、workload Envelope、策略内容、`PolicyAttestation`、`FenceAttestation` 和审批回调的验签材料；一个用途的 key/JWKS 不得自动信任为另一用途。信任配置固定 issuer、audience、算法、key 来源和契约允许的重叠期，`kid` 只用于在已授权集合内选键，不构成信任依据。

只有显式 `IdentityVerifier.verify` 等允许获取 JWKS 的网络入口，才能对未知 `kid` 触发一次有界 singleflight 刷新；纯本地 `ContextFactory.verify` 和审批回调验签遇到未知 `kid` 必须 fail-closed，等待调用方显式刷新信任后重试。不得追随 token 中的 `jku`/`x5u`，不得加载远程证书链作为临时 root，也不能因验签失败改用不验签。JWKS 响应有大小、key 数量和复杂度上限，缓存的是公钥而非任何授权决定。

### 6.2 快照接受流程

候选材料必须完整通过以下顺序才可发布：schema/主版本和大小限制；tenant/service/Manifest/action 绑定；principal/execution 投影和 `AuthorizationScope` 完整性；内容 digest 与内容签名；后台同步 `PolicyAttestation` 的签名、request/nonce/workload 绑定与当前 head；信任链、完整 `root_pin`、key/root revision 和撤销；identity/policy/trust epoch；最高 head/revision 防回滚；`PolicyBundle.policy_dependencies`、`rules[].source_scope`、`composition_digest` 与 `rbac_compiler_owner/revision/version`、`rbac_input_digest` 的来源和签名；完整 `IdentitySnapshot` 中 `OrgUnitRecord` 的状态/revision 以及 `identity_snapshot_digest` 与 `PolicyAttestation.component_digests` 的一致性；时间、规则复杂度、RBAC principal selector、DataScope 与 required capabilities。目标 bundle 出现其他 tenant/caller 来源、缺失 GLOBAL 依赖、DENY 合成优先级不一致或 compiler provenance 不可验证时，整个候选拒绝。`IdentityFacts` 不参与普通快照接受，只有具体 fresh/审批 action 才从 `FenceResponse` 获取并校验 exact `identity_facts_digest`。

每次刷新都必须使用独立的 `AttestationRequest`，body 精确且只包含 Wire 闭合字段 `schema`、`contract_version`、`snapshot_id`、`workload_id`、`request_id`、cryptographically random 的 `nonce`（>=128 bit）和 `known_content_digest`。workload 的 issuer/audience 由外层已验证认证上下文提供，已观察 head 只用于本地选择 `snapshot_id`/`known_content_digest`，均不得序列化成额外 body 字段。`request_digest` 由服务端对完整请求对象计算，SDK 仅在本地按同一 preimage 重算并核对响应，绝不提交该字段；响应必须回显同一 `request_digest`、`request_id`、`nonce` 和 `workload_id`。每次物理重试生成新的 nonce/request_id 及其新摘要，不得复用；服务端按 TTL 记录并拒绝跨请求、跨实例重复 nonce。额外 issuer/audience/observed_head/request_digest 字段均按 schema 拒绝。内容 revision/digest 不变也必须获得新的 `attestation_id`、`issued_at` 和新签名；SDK 自己修改本地时间、只收到静态缓存响应、重复旧签名或缺少当前完整材料均不算刷新成功。

相同 revision 出现不同 digest、head/epoch 回退、撤销视图回退、未来时间异常、完整 `root_pin`/最低 trust revision 不匹配或信任缺口均拒绝。若当前已发布材料仍有效，可隔离非法候选并维持有界 DEGRADED；若持久最高水位、当前信任或 root pin 已被破坏，则 BLOCKED。policy/trust/identity/replica 内容不一致时，以已验签的当前 head 和完整内容为准；无法证明同一 primary 当前内容时拒绝，不得回退到旧内容或远程评估结果。

候选材料还必须包含完整 `RegistrationSnapshot`：其覆盖当前 PolicyBundle 的 `EffectiveActionDescriptor` 引用的全部 Manifest、本次请求 workload 以及这些 Manifest 声明的全部 Portal view，保留相关 REVOKED tombstone，并可独立重算 `coverage.required_subjects_digest`、对象计数和条目集合。`SnapshotHead` 与 `PolicyAttestation` 均绑定 `registration_snapshot_digest`。`RevocationPage` 只用于增量更新和 gap replay；缺对象、额外对象、coverage 不完整或只提供单页撤销日志时，整个候选拒绝。

### 6.3 freshness 硬边界

对每个 action，SDK 以第 3 章的 `effective_now(m)` 计算 `age_ms(m) = max(0, effective_now(m) - m.issued_at)`，并取动作 `max_stale`、所有适用 `valid_until`、已知撤销和信任有效期的最短边界。`age_ms >= max_stale` 或 `effective_now >= valid_until` 均拒绝，等号不允许额外一个调度 tick；`LOCAL_READ` 的 300 秒和 `LOCAL_WRITE` 的 60 秒是上限，Manifest/策略可要求更短。wall clock 回拨、monotonic 回拨、重启后缺少在线 attestation 或持久材料无法重新证明当前性，都不得产生新窗口。

fresh 类没有本地陈旧预算。每次请求都必须取得当前 primary 的 `FreshFactsBundle`：当前完整签名 `PolicyBundle`、`FenceAttestation`、含 `OrgUnitRecord` 的 `IdentityFacts`、`RegistrationFacts`、适用 `ApprovalGrant`/`ExecutionPermit`、`fence_epoch`、精确 source 状态、当前 head 和撤销位置。`FenceAttestation` 必须绑定本次响应的 `identity_facts_digest`、`registration_facts_digest`、策略/信任/撤销等 exact 材料；SDK 验证这些 exact 摘要和绑定，不要求也无法从 partial facts 重算完整 `identity_snapshot_digest`。SDK 必须逐项验签、核对 request/nonce/workload/operation/resource 绑定和当前内容，再由 `LocalPep` 使用该 bundle 独立重算；本地快照可以用于请求前的输入校验和纯组合计算，但不能提供 fresh 的正授权或延长 Envelope/Grant。

`FenceResponse` 使用闭合 schema，`effect`、`deny_code`、`matched_rule_ids`、`policy_attestation` 等已删除核心字段不得出现在响应中。出现任一删除字段时，SDK 必须在 schema 校验阶段整体拒绝响应并 fail-closed；不得容忍解析、忽略后继续、剥离后交给业务、写入兼容分支或作为 fallback。`PolicyBundle`、`FenceAttestation`、`IdentityFacts`、`RegistrationFacts` 或当前 Grant/Permit 任一缺失、签名无效、exact digest 不匹配或内容与 head 不一致，同样立即 fail-closed，不使用上次正结果补齐。`PolicyAttestation` 也不能替代 fence 的 `FenceAttestation`。

### 6.4 最后验证材料与防回滚

持久化包至少保留已验证的原始快照和签名材料、当前及最高 revision/head/epoch、撤销/信任代际、`PolicyAttestation`、accepted Manifest digest 与完整 `RegistrationSnapshot` 证明、`OrgUnitRecord` revision、`rbac_compiler_owner/version/revision` 与 `rbac_input_digest`、成功 bootstrap 标记。具体线字段由 Wire Contract 决定；SDK 本地存储元数据也必须版本化、校验完整性并有大小上限。`RegistrationFacts` 只随具体 fresh action 获取，`FenceAttestation` 只证明当次 fence 的 exact facts，二者都不能持久化为长期授权；可以保存接收 wall 时间和原始字节用于取证，但不得把持久化 monotonic 锚点、重启前 `issued_at` 或“曾成功 bootstrap”当作当前性证明。

文件保存采用同目录临时文件、完整写入和 flush/fsync、原子 rename、必要的目录同步，再以 compare-and-swap 更新最高水位。候选全部验证并持久化成功后，才一次性替换内存中的不可变快照引用；读取者只看到完整旧版或完整新版。崩溃恢复只从原子结果加载，忽略临时文件并重新验签。

多实例不能共享一个未协调的文件来“简化”持久化。默认按实例路径隔离；确需共享时由 SnapshotStore 实现跨进程锁和单调 CAS，且仍不得接受更低水位。

### 6.5 key/root 轮换、撤销与离线

正常轮换先发布新 key/root 信任并确认目标 SDK 支持，再切换签名用途，保留契约规定的最短必要重叠，最后撤销旧 key。新 root 必须由已固定 root pin 的签名链证明，且 trust revision 不得低于配置最小值。紧急撤销可跳过重叠；SDK 已获知撤销后立即拒绝对应材料，fresh 类由 primary 立即执行最新撤销。

新 root 不能仅因自签或由未知 key 签名而被接受，必须沿已配置信任链和 Wire Contract 的轮换证明验证。首次 bootstrap 的 root、attestation、Manifest 和 workload key 都必须从完整 `BootstrapTrustPin`（`trust_domain`、`root_id`、`min_root_revision`、`root_digest`、`public_key_jwk`、`public_key_thumbprint`）验证；SDK 先从 pin 的 JWK 重建并核对 thumbprint/digest，再验证签名链，不接受 digest-only 配置或响应自选 key。TLS endpoint 或响应中的 root 摘要不能自举信任。root 泄露或紧急轮换必须通过带外渠道替换完整 `root_pin` 并提升 `trust_epoch`，再以新 Runtime 重新 bootstrap；不得通过响应、请求头、环境变量或运行时热替换 pin。回滚 SDK 或文件不得回滚已持久化的撤销和最高水位；恢复点无法证明撤销完整时保持 BLOCKED，等待权威重新同步或提升 epoch。

完全离线时，已在线验证且仍在剩余窗口内的运行实例只能按本地动作剩余时间运行；不能即时学习撤销。重启后的实例没有在线 attestation 和 monotonic 锚点，不得离线恢复流量。签名 attestation 能力故障时不伪造本地续期；fresh/审批立即失败，本地读/写按 300/60 秒及更早截止边界依次失败。

### 6.6 私钥保护

workload 私钥通过 KeyProvider/KMS/HSM 或最小权限挂载文件使用，按服务或实例隔离并支持轮换。私钥不进入浏览器、Foundation 快照、业务数据库、日志、诊断或 Envelope；挂载文件不作为第二信任根。

SDK 减少明文副本、避免长期缓存可导出密钥并依赖 OS/KMS 的访问控制，但不承诺绝对 zeroization。垃圾回收、运行时内存、崩溃转储和被完全控制的进程都无法提供该保证，残余风险通过短委托、最小 scope、撤销和审计控制。

## 7. 本地 PEP 与业务资源授权

### 7.1 五类 action 的统一执行

| 类别 | SDK 决策方式 | 失败与副作用约束 |
|---|---|---|
| `PUBLIC_NONSECURITY` | 仅 accepted Manifest 明确标记的公开、无敏感数据、无副作用能力 | 运行实例可对已证明公开子集 fail-open；不能返回 tenant/user/内部资源数据，启动门禁不豁免 |
| `LOCAL_READ` | 本地身份/委托/策略/DataScope，材料 `max_stale <= 300s` | 越界、上下文不全或 ACL/DataScope 不支持即拒绝，不泄露计数和存在性 |
| `LOCAL_WRITE` | 本地 PEP，`max_stale <= 60s`，并要求幂等、资源版本和源审计 | 任一本地事务前置条件失败则无副作用；不跳过审计或版本复核 |
| `FRESH_SENSITIVE` | 显式 `FreshFactsProvider` 取得完整签名 `FreshFactsBundle`（含 `FenceAttestation`、`RegistrationFacts`、`OrgUnitRecord`），再由本地 PEP 独立重算当前策略、身份、注册状态和资源 ACL；**不申请 ExecutionPermit** | Core/primary 不可达、超时、当前内容缺失、manifest/workload 已撤销或 exact facts 绑定无效即 fail-closed，不退回本地正决策；FenceResponse 删除字段出现即 schema 拒绝 |
| `CRITICAL_APPROVAL` | 完整 fresh facts/fence + 当前 `ApprovalGrant` + 唯一 `ExecutionPermit` + 本地 PEP 与操作绑定 | Grant/Permit 过期、撤销、摘要不匹配、permit 重复或本地重算失败即拒绝；每个 operation 最多一个 permit，历史批准不能执行 |

每次决策只读取当前签名 `EffectiveActionDescriptor.effective_category` 作为 **effective risk class**，不得在请求期根据规则或 Hook 是否命中重新计算或降低类别。Manifest 声明类别只是发布输入；只要任一已发布规则或 Hook 可能产生 `APPROVAL_REQUIRED`/`REQUIRE_APPROVAL`，Foundation 就已在发布期把 descriptor 提升为 `CRITICAL_APPROVAL`，因此条件命中与不命中都必须走有效 Grant + `ExecutionPermit` + fresh fence + 本地 PEP 路径。规则和 Hook 的本次命中结果只能进一步收紧约束，不能把签名类别降回 `LOCAL_READ`/`LOCAL_WRITE`。descriptor 低于规则所需风险、缺少 OA required feature/capability、approval template 或可执行 permit 路径时，候选策略/Manifest 不得激活，已运行实例必须阻断受影响 action。

RBAC 的 Role/RoleBinding 必须在 PolicyBundle 发布期确定性编译为 `PolicyRule.principal_selector`，运行期不存在“按角色名查权限”的分支。Foundation 只为目标 scope 发布一份完整合成 bundle：TENANT 输入严格限定为适用 `GLOBAL` 与本 tenant，CALLER 输入限定为适用 `GLOBAL`、本 tenant 与本 caller，按固定顺序确定性合成；每条编译规则带 `source_scope`/`source_revision`/`source_digest`，bundle 带 `policy_dependencies` 和 `composition_digest`，DENY 优先于 ALLOW 和 `APPROVAL_REQUIRED`。`rbac_input_digest` 只覆盖实际参与该 bundle 的上述 scope 输入（每个参与 scope 的完整 RoleDefinition/RoleBinding，含未生效/非 ACTIVE 项，按 scope 排序），不得因其他 tenant 的角色变化而改变；其他 tenant/caller 的规则、依赖、角色、action、resource type、condition 或 DataScope 一律不得出现。`rbac_compiler_owner`、`rbac_compiler_revision`、`rbac_compiler_version` 与 `rbac_input_digest` 全部进入签名内容、恢复检查点和审计。SDK 只对一个完整合成 bundle 求值，不自行合并多份 scope bundle，也不能从 hint 补齐缺失来源。

`principal_selector` 只能匹配稳定 `PrincipalProjection`（tenant/caller、actor kind、client mapping、user/membership/org 等）。`ORG_UNIT_ID` 只有在 membership 当前有效且对应 `OrgUnitRecord.state` 为 `ACTIVE` 时才匹配；`OrgUnitRecord` 至少携带 tenant、org unit、state、revision、not_before、valid_until。`identity_org_unit_match` 对匹配到的完整 `OrgUnitRecord` 使用 Wire 1.3 已登记的 `omni.foundation.org-unit-record.v1` 计算摘要；该域不作为线对象自身 digest，也不得替换其他对象域。OrgUnit 状态变化必须在同一事务推进 identity revision 与 identity epoch，使 selector 基于当前状态重新求值，但不改变稳定 `principal_digest`，也不能只保留 membership 中的旧 `org_unit_ids`。selector 不得读取 hint、请求身份字段或未签名组织缓存。角色调整产生新的 policy revision，同样不改变 `principal_digest`。无法编译、引用未知字段、compiler provenance 不可验证或依赖未签名角色状态的规则使候选 bundle 整体拒绝。

未声明 action、未知风险类别、未知 Hook/算子、principal selector 不匹配或声明与实际副作用不一致均 fail-closed。Foundation 可以收紧 Manifest 的风险等级，业务不得用别名、多个低风险步骤、远程 effect 或 Web hint 规避 fresh/审批。

### 7.2 纯同步决策管线

`LocalPep.authorize(context, invocation, fresh_facts?)` 与 `LocalPep.authorize_approval_request(context, approval_operation, invocation, fresh_facts)` 只读取当前不可变快照和调用方显式提供的上下文/fresh facts，不访问网络、数据库、文件或可变全局缓存。普通/EXECUTE 的比较基准是 Envelope 签名 scope；`authorize_approval_request` 在内部从该目标 scope 和完整 ApprovalOperation 派生并验证申请 scope，申请 scope 不得经 `attenuate` 生成，也不替换 Envelope/FenceRequest 中的目标签名 scope。管线严格按以下顺序执行：

1. 比较实际 `ActionInvocation.action/resource` 与对应比较基准的 action/resource，并验证 `ResourceFacts{resource_id,version,attributes}` 的规范摘要等于基准的 `resource_attribute_digest`、`resource_id/version` 与本次实际资源一致；任一不一致立即拒绝。`authorize_approval_request` 必须先验证目标签名 scope、完整 ApprovalOperation、内部派生 scope 和 `approval_request_scope_digest` 的完整绑定。
2. 用 `PrincipalProjection` 匹配当前 PolicyBundle 的 `principal_selector`；`ORG_UNIT_ID` 还要求 membership 有效且当前 `OrgUnitRecord.state` 为 `ACTIVE`；不得读取角色字符串、hint 或请求身份字段补足。
3. 读取当前签名 `EffectiveActionDescriptor.effective_category`，确认能力、OA template 和执行路径符合该类别；禁止按本次条件命中结果降级。
4. 校验 `execution_context_digest`、session/delegation 当前材料、`effective_now` 与所有 freshness 边界。
5. 对 fresh/approval 类校验 `FreshFactsBundle` 的签名、request/nonce/workload/operation 绑定、`FenceAttestation` 对 `identity_facts_digest`/`registration_facts_digest` 的 exact 绑定、`RegistrationFacts` 当前可执行性以及 action 对应 manifest/workload 的撤销状态；任一非 ACTIVE、缺失或不匹配即拒绝。MICROFRONTEND 状态只影响 Portal，不进入 API allow/deny。不得要求从 partial facts 重算完整 `identity_snapshot_digest`。
6. 在当前签名 PolicyBundle 和 Hook 上独立求值；`RESOURCE_ATTRIBUTE` 只读取本次 `ResourceFacts.attributes`，不得读取 hint、请求体、业务数据库或未签名缓存。再应用 `AuthorizationScope` 的 DataScope/字段投影/deadline。
7. 仅对 effective `CRITICAL_APPROVAL` 校验当前 Grant 与唯一 `ExecutionPermit` 的绑定、状态、有效期和 fence；`FRESH_SENSITIVE` 到此为止，不得申请或消费 permit。

`ResourceFacts.attributes` 是完成业务资源查询/ACL 过滤后的只读内存投影。属性摘要不匹配、缺少条件所需属性或属性值与实际资源不一致均 fail-closed；敏感属性原值不得进入日志、审计、OTel、错误详情或诊断，只能保留安全摘要。

LocalPEP 对 fresh/approval 类必须核对 `FenceResponse.RegistrationFacts` 中 action 对应 manifest、workload 的当前状态；对本地类必须核对完整 `RegistrationSnapshot` 中的当前生命周期状态和 `EffectiveActionDescriptor`。状态非 ACTIVE、已被撤销、digest 不匹配、RegistrationSnapshot 缺对象或无法由签名材料证明时，均返回 deny；MICROFRONTEND 的状态只由 Portal 使用，不参与 API 授权。

`AuthorizationFence.GetCurrent` 只提供经签名/绑定的完整当前材料，授权结论始终由本地 PEP 产生；响应若出现 `effect`、`deny_code` 或 `matched_rule_ids`，按 schema 错误整体拒绝，不能进入上述管线。

Foundation allow 只是资源访问的必要条件，最终业务授权是 **Foundation policy AND 业务资源 ACL**。业务 ACL 由资源属主服务在自己的事务/查询中判定，只能缩小范围，不能把 Foundation deny、过期、撤销或 approval required 改判为 allow。

### 7.3 DataScope 与查询安全

DataScope 是 Wire Contract 定义的受限 AST，不是 SQL。业务提供字段映射、类型和算子白名单编译器，SDK 只交付已验证 AST 和能力要求；未知字段、算子、类型、空值语义、深度/大小超限或不支持组合必须整体拒绝，不能丢弃节点继续执行。

列表、分页、计数、聚合、导出和逐条读取都必须在查询执行前把 Foundation DataScope 与业务 ACL 取交集。禁止先分页/计数再内存过滤，否则会产生总数、页边界和跨页泄漏。RLS 可作为业务第二道防线，但不代替应用鉴权，也不由 SDK 代管。

### 7.4 写事务、字段与审批复核

按 ID 的写操作不能仅凭入口 ID 和一次预查询执行。业务必须在实际写事务内重新检查 tenant/caller、资源 ACL、资源版本和当前 Decision，并以条件写防止 TOCTOU；版本不符、资源不可见或授权变化时整体回滚。需要 fresh 的外部副作用在真正提交/发送前用新的 nonce 再次获取完整 `FreshFactsBundle`，并由本地 PEP 重算决定。

字段过滤和脱敏是授权结果的一部分，应在查询投影、序列化、日志和下游 Envelope 扩展前执行；不能先读取/记录全部秘密再只隐藏响应。字段权限变化后不得复用旧正授权，敏感错误不得回显被过滤值。

ApprovalGrant 只作为执行前置证据；实际执行还需要服务端签发的 `ExecutionPermit`。每次有效 `CRITICAL_APPROVAL` 都重检当前 principal/execution、Foundation policy、业务 ACL、资源版本、操作摘要、fresh fence、Grant 和 Permit 的有效期/撤销/消费状态；审批 callback 本身不恢复任务、不修改资源，也不延长 Grant、Permit 或 Envelope。申请人不能自批：Case、Decision 和回调重检统一比较稳定 `principal_digest`，同一 principal 换 session、delegation 或角色仍视为自批并拒绝。

### 7.5 缓存边界

SDK 1.0 不缓存正向授权，也不建立跨请求 Decision/Grant/fresh facts 正缓存。允许缓存公钥和不可变签名材料，当前不可变快照是经验证的运行时状态而非按 caller 复用的授权结果。`ReplayStore` 只记录 `(iss,aud,jti)`/nonce 是否已消费，不记录 allow 或 Decision；它不能被当作正授权缓存，也不能让后续请求跳过 PEP。每请求重新组合身份、资源、scope、操作摘要、材料代际和新鲜度，避免串 tenant/caller 与撤销后旧 allow 复活。

## 8. Context Envelope 与跨 hop 调用

### 8.1 生成、签名与内容边界

Context Envelope 只能在首跳认证、Foundation mapping、session/delegation 和 ActorContext 校验完成后生成，由已注册 workload 使用自己的私钥在本地完成 JWS 签名。签名密钥通过 `KeyProvider` 引用使用，SDK 不向浏览器、业务数据库、快照、日志或诊断暴露私钥，也不允许业务指定任意 key 或绕过用途隔离。

ActorAssertion 采用单向转换，不在签名 body 内预置 assertion reference 或 assertion digest。body 只包含顶层 `issuer` 和 `AssertionActorContext{principal,execution_facts}`；session/delegation/identity revision/identity epoch 不再以顶层副本重复出现。`IdentityVerifier.verify` 先校验 JWS 算法、实际签名 key thumbprint、body issuer 和 TrustBundle，再按 Wire 的 ActorAssertion preimage 计算 assertion digest，最后将 `{actor_issuer:issuer,actor_issuer_key_thumbprint:实际验签 key,assertion_digest:重算值}` 与 `AssertionExecutionFacts` 合成完整 ExecutionContext，并把 execution_facts 的 schema 改为 `omni.foundation.execution-context.v1`。body issuer 必须等于实际验签 issuer，reference key/digest 必须等于刚完成的验签结果；任何 issuer/key/digest 或 execution_facts 不一致都在 PEP/Fence 前拒绝。这样 reference 始终指向已验证 assertion，而不会形成自摘要或同一对象内两套身份来源。PrincipalProjection 的摘要 preimage 必须显式包含 `schema` 和 `contract_version`，不得由不同语言自行决定是否补入。

Envelope 的线字段、JWS protected header、摘要域和传输编码全部引用 `wire-contract.md` 第 1.3、1.4、5.1、5.2、5.3 节。SDK 只按生成物构造和验证，不复制手写字段模型，不新增 Header、媒体类型、`extensions` 语义或摘要算法。

| Envelope 内容 | 线协议依据 | SDK 绑定要求 |
|---|---|---|
| `iss`、`sub`、`schema`/`contract_version` | Wire Contract 5.1、1.4 | `iss` 必须是当前 workload issuer，`sub` 必须是当前注册 workload，不能由请求 hint 指定 |
| `aud` | Wire Contract 5.1 | 至少包含目标服务 audience；跨 hop 只能缩小，不能使用默认受众放大 |
| `iat`、`nbf`、`exp` | Wire Contract 1.2、5.1 | `exp-iat` 不超过 120 秒；同步按绝对时间与进程 deadline 双重校验；保留 schema NumericDate 上界，语言时间转换溢出稳定映射为 `invalid_request` |
| `not_after` | Wire Contract 5.1 | 不得晚于上游授权终点，后续 hop 只能缩短；审批、fresh 或业务 deadline 不得被签名续期 |
| `jti` | Wire Contract 5.1、5.4 | issuer 内唯一；每次物理请求新生成，不得复用父 `jti`，也不得把 `jti` 当业务幂等键 |
| `principal`、`principal_digest` | Wire Contract 4.1、5.1 | 完整稳定 principal 投影；摘要只覆盖 principal，不含 session/delegation/角色/evidence。SDK 重算并比较，不得从请求体或 hint 补字段 |
| `execution`、`execution_context_digest` | Wire Contract 4.1、5.1 | 完整 `{schema,contract_version,principal_digest,session,delegation,assertion_reference,identity_revision,identity_epoch,extensions}`；修改任一字段均重算摘要。摘要不是当前有效性证明 |
| `authorization_scope` | Wire Contract 5.1 | Envelope payload 中的完整签名 `AuthorizationScope`：action、resource、DataScope、字段投影、effective freshness、approval、deadline、operation/payload/resource-attribute digest；SDK 逐字段比较 |
| `scope_digest`（本地派生，非 payload 字段） | Wire Contract 5.1 | SDK 从收到的签名 `authorization_scope` 重算，用于 scope 比较与 `parent_scope_digest` 绑定；不得序列化为 Envelope 字段，额外出现该字段时按闭合 schema 拒绝 |
| `request_binding` | Wire Contract 5.2 | 必须绑定实际 method、完整 URI、body digest、semantic headers digest 和当前 operation digest；写/fresh/approval 不得省略 operation |
| `policy_revision`、`trust_revision`、`identity_revision`、`fence_epoch` | Wire Contract 1.1、5.1 | 只记录签发时材料位置；不能据此证明当前有效，需重新验签、查撤销和 freshness |
| `hop`、`parent_envelope_digest`、`traceparent`、`extensions` | Wire Contract 5.1 | hop 严格递增；父摘要绑定实际 JWS 字节；扩展只使用已注册 namespace，不能覆盖核心语义 |

Envelope 必须携带可校验的 principal/execution 投影，而不是只有不可逆的主体摘要；投影中不得出现角色名或角色绑定原文。Envelope 不得包含原始 User-JWT、access token、ActorAssertion 原文、OAuth/OIDC token、委托 bearer、cookie、API Key、client secret、provider secret、KMS 私钥明文或可直接重放的认证材料。`assertion_digest`、`execution_context_digest` 和 `scope_digest` 只是完整性关联，不是可替代原凭证的授权票据。业务不得把 Envelope 当作用户登录态、外部 API Key 容器或跨安全域通行证。

### 8.2 请求绑定与传输

`ContextFactory.create` 和 `attenuate` 接受的 `binding` 必须来自实际出站请求，而不是业务自行拼出的展示字符串。请求绑定使用 Wire Contract 5.2 的 canonicalization：method 必须大写；URI 保留原始 query 顺序与保留字符；body digest 使用 `omni.foundation.http-body.v1` 对原始字节计算；semantic headers 只包含契约允许的字段，并按 Wire Contract 1.3 的固定 domain `omni.foundation.semantic-headers.v1` 计算摘要。SDK conformance 必须覆盖多值、重复值、空对象和非法 header 名。`HTTPBody` 的 raw bytes 只保存在不可公开读取的同调用 storage 中，不提供 `raw` 字段或 getter，也不进入线对象、日志、`repr`、异常、审计、事件、trace 或诊断；content type 在所有入口限制为 1..256 字符。凭证扫描按结构路径做精确豁免，只有 `authorization_scope` 和 `token_id_digest` 结构位置可通过，extension 或同名 header 不能绕过；其他 header 名、扩展键先按 camel/kebab/snake 边界 tokenize，`authorization`、`x-auth-token`、`x-access-token`、`x-api-token`、auth/token/secret/credential 等语义即使值不是 Bearer 也拒绝。`cookie`、`set-cookie`、代理凭证和其他原始秘密同样不进入摘要输入。

Envelope audience 表示允许接收的 workload 目标，不唯一标识 tenant 或 caller。同一 audience 的 multi-tenant/caller workload mapping 属于后续注册事实源，当前仍为 UNCOVERED；SDK 必须先验签，再从签名 actor 和当前注册 mapping 取得 tenant/caller，不能把 audience 当作 tenant selector。

HTTP、MCP 和 WebSocket 只能通过官方接口注入和读取 Envelope：

| 传输 | SDK 行为 | 拒绝条件 |
|---|---|---|
| HTTP | 出站使用官方拦截器/适配器写入 `Omni-Foundation-Context` 和可选 `Omni-Foundation-Context-Id`；入站由官方 adapter 读取 | 多个逻辑 Envelope、重复 Header 不一致、长度超限、JWS 非 compact 或业务自行覆盖 Header |
| MCP | 每个受保护 request/notification 使用 `_meta["com.omniagent.foundation/context"]`，不得塞入业务 params | 缺 `_meta`、context 与业务 params 冲突、同一消息多个不完全相同的 context |
| WebSocket | 握手使用 HTTP `Omni-Foundation-Context`，首帧使用 `{type:"omni.foundation.context",context:"<compact-jws>"}`；绑定握手 URI、空 body 和语义 headers | 首帧晚于业务帧、首帧绑定与握手不一致、把首帧当长期会话授权、后续受保护帧未按契约重新绑定 |

外部入口必须在认证前剥离客户端自带的 Foundation Context、Context-Id、MCP context `_meta` 和 WS context 首帧，再由 SDK 根据已验证首跳事实重新生成。SDK 不提供手工拼 Header、手工构造 compact JWS 或“关闭 Context 校验”的公共函数。若框架无法保留原始请求目标或 body 字节，应返回契约化错误并拒绝，而不是根据反序列化后的对象猜测摘要。

### 8.3 跨 hop 只允许衰减

下游收到 Envelope 后先本地验签，再检查 issuer scope、workload key/trust、audience、时间、`request_binding`、principal/execution 投影、hop 和撤销/freshness，并从签名 `authorization_scope` 重算 `scope_digest`。验证通过后，`ContextFactory.attenuate` 只能生成严格受限的新 Envelope；以下条件全部满足才允许，缺少任一原字段或无法机械证明收窄即拒绝：

1. **action/resource type 不变**：child action 与 parent 完全相同，child resource type 与 parent 完全相同；不得把 action 换成另一个“看起来风险更低”的 action，也不得跨资源类型衰减。
2. **resource selector 全等**：child 的 selector kind 与实例/集合摘要必须逐字段等于 parent；Contract 1.0 完全禁止跨 hop `COLLECTION→INSTANCE`、`INSTANCE→COLLECTION`、collection 替换和 instance 替换。需要实例级下游调用时，必须以实际实例重新完成首跳授权，不能从集合 Envelope 派生实例 Envelope。
3. **DataScope 仅交集收窄**：child `data_scope` 必须等于 parent，或在实际 JSON AST 的 `AND` 参数中直接包含未改写的 parent 并只新增 `extra` 约束（结构写法 `AND[parent,extra]`）；`extra` 只能增加对父级已允许字段/算子的合取条件，不得改写、删除、取反或用 `OR`/`NOT` 包裹父节点，不得改变 `resource_type`、`scope_id` 或扩大结果集。`ALL` 不是合法算子，也不存在额外 normalization 字段；规范化只由同一闭合 AST 的排序、去重和结构判定。运行求值仍按 fail-closed 处理错误。
4. **字段投影子集**：child 只能删除父级字段或增加脱敏，不得新增父级未授权的字段，不得把敏感字段重新暴露。
5. **deadline 缩短**：child `exp`、`not_after`、operation deadline 与 effective freshness 截止均不得晚于 parent；`max_stale` 只能减小，不能增加；父已过期或已到 `not_after` 时不得衰减。
6. **fresh/approval 只收紧**：child 不能移除父级要求的 fresh/approval；可以新增 fresh 或 approval，但不能降低 effective freshness、删除 approval、换成更宽模板或把 `CRITICAL_APPROVAL` 降回本地类。child 若因此成为 effective `CRITICAL_APPROVAL`，必须绑定 Grant/Permit 路径。
7. **operation/payload/ResourceFacts 全等**：`operation_digest`、`request_payload_digest`、`resource_attribute_digest` 必须分别等于 parent；child `ResourceFacts` 与对应实际 operation 必须保持同一绑定，不能派生另一份 payload、替换 resource_id/version/attributes 或保留旧摘要。
8. **principal 与执行身份稳定**：`tenant_id`、`caller_id`、`actor_kind`、`principal_digest`、委托 root 和 session 不得改变；不得把 `CALLER_ONLY` 改成 `END_USER`，不得替换 leaf delegation。delegation `remaining_depth` 只能减少，不能增加；`assertion_reference` 的 issuer/key thumbprint/digest 必须逐字段相等并用当前 TrustBundle 复核；session/delegation 的当前状态仍由接收方用当前签名材料复核。
9. **受众与链字段**：`aud` 是父受众的非空子集，目标服务必须在集合内；`hop` 严格加一且不超过 32；`parent_envelope_digest` 绑定父 JWS 实际字节；`jti` 由当前 workload 新生成，不能重用父 `jti`。
10. **请求与扩展**：`request_binding` 必须重新绑定下一跳实际请求，不能把父 body digest 复用于不同 URI、method 或 operation；`extensions` 只能保留已注册且被父级允许的键，新增扩展若改变授权语义、扩大数据范围或包含原始凭证，整体拒绝。

跨 hop 不重新签发身份，也不重新解释 Foundation 角色；角色变化只反映为新的 PolicyBundle revision 和 principal selector，不改变 principal 投影。被攻破的 workload 只要仍持有有效私钥，就可能在其 issuer scope 内伪造自身断言；信任边界通过最小 scope、短委托、受众收窄、fresh facts/fence、防重放和撤销降低影响，但不宣称被完全控制的进程不可伪造。

### 8.4 本地验证、撤销与错误

`ContextFactory.verify` 是纯本地操作，只读取当前不可变快照、已加载公钥和调用方提供的 Envelope；验证签名后构造完整 principal/execution/scope 投影，并重算 principal、execution 与 scope 摘要。它不得读取 tenant/user/session/delegation hint、隐式刷新 JWKS、访问 Foundation、等待另一个刷新任务或修改全局缓存。未知 `kid`、未知 issuer、key 不在授权用途、`jku`/`x5u` 或未注册 `crit` 均 fail-closed；需要更新信任时由调用方显式刷新后重新验证。

`FenceSource` 只能由已验证 Envelope 的签名投影和当前签名材料构造：client/mapping ID 来自 principal，workload issuer/key 来自已验证 JWS 与 TrustBundle，`actor_issuer`、`actor_issuer_key_thumbprint`、`assertion_digest` 逐项来自签名 `execution.assertion_reference` 并用当前 TrustBundle 复核，session/delegation ID/epoch/leaf/chain 来自 execution，mapping/session/delegation 的当前状态与 revision 来自当前 `IdentityFacts`，org unit 当前状态来自 `OrgUnitRecord`，manifest/workload 当前注册状态来自 `RegistrationFacts`。`CALLER_ONLY` 和 `SERVER_SESSION` 的 assertion reference 为 null 时，FenceSource、`AsyncContextRecord.assertion_digest`、`IdentityFacts.actor_issuer` 与 `FenceEvidence.assertion_digest` 必须全部为 null；null reference 与任何非空 issuer/key/digest 的组合均拒绝，不得伪造占位 digest。`RAW_TLS_EPHEMERAL` 等独立外部证据必须使用单独命名的 evidence 对象、issuer/subject/evidence domain 和绑定规则，不得复用 ActorAssertion 字段。带 ActorAssertion 的主体则要求三字段完整且逐项匹配。任何字段缺失、无法映射或只存在于 hint/请求体/FenceResponse 时，不得发起 fence。

同一 `(iss,aud,jti)` 的 `jti` 至少保留到 `exp` 后 120 秒。`ReplayGuard.consume` 必须在持久、跨实例的 `ReplayStore` 上对 `(iss,aud,jti)` 做原子消费并保存请求绑定摘要；覆盖所有受保护内部请求，包括 `LOCAL_READ`；只有 `PUBLIC_NONSECURITY` 豁免。store 不可用、超时或结果不确定时 fail-closed。受保护物理请求重复同一 `jti` 一律拒绝；LOCAL_READ、LOCAL_WRITE、FRESH_SENSITIVE 和 CRITICAL_APPROVAL 对同一 `jti` 的不同请求绑定均标记为完整性冲突。同一业务幂等重试必须使用**新 `jti` + 同一 Idempotency-Key**，不能复用 Envelope `jti`、fresh nonce 或 attestation nonce。`FenceResponse` 出现已删除的 `effect`/`deny_code`/`matched_rule_ids` 即 schema 拒绝；验签失败、audience 不匹配、`not_after` 已到、请求摘要不匹配、hop 回退、父摘要错误和证据不足均返回 Wire Contract 的安全错误，不泄露其他 tenant、策略内容或密钥细节。

FRESH_SENSITIVE 和 CRITICAL_APPROVAL 的外部副作用统一采用 `mode=EXECUTE` 的两次 fence：首次取得当前 `FreshFactsBundle` 并做本地 PEP/资源准备；在真正签发 Permit、提交或释放资源前，用新的 `fresh_nonce` 再次取得完整 facts 并重算，第二次必须绑定相同 operation/payload/resource-attribute digest 和同一 `ResourceFacts` 摘要，`fence_epoch` 不低于第一次。第一次响应不能复用为第二次，第二次失败、超时、epoch 回退、材料过期、manifest/workload 已撤销或本地 PEP 失败时禁止发送。FRESH_SENSITIVE 在第二次本地 PEP 通过后进入业务发送事务，不申请 permit。CRITICAL_APPROVAL 只能在第二次 fence 后凭该完整响应签发或恢复原 operation 唯一的 `ExecutionPermit`，再登记 PermitConsumption/outbox 并 CAS `SEND_STARTED`；不得在两次 fence 之间提前签发 Permit，也不得要求 Permit 后再补一个尚未发生的 fence。

SDK 不把验证成功的 Envelope 转成可缓存的 session 或 bearer。后续调用必须重新验证、重新消费新的 `jti`，并重新执行本地 PEP；Envelope 的签名只证明 workload 的断言，不证明当前资源 ACL、fresh facts 或审批 Grant/Permit 仍有效。

### 8.5 异步 worker 的重检与重签

异步任务只能持久化并携带 Wire Contract 5.6 定义的**完整签名** `AsyncContextRecord`。记录至少包含：`principal` 与 `principal_digest`；`execution` 与 `execution_context_digest`；完整 `AuthorizationScope`（action、resource type/instance-or-collection、DataScope、字段投影、effective freshness、approval、deadline）；`operation_digest`、`payload_digest`、`resource_attribute_digest`；仅 effective `CRITICAL_APPROVAL` 所需的 Grant/Permit 绑定；`original_not_after`；policy/trust/identity 材料位置；安全 `extensions`；记录签名和签名 workload/key 关联。记录**不持久化 `scope_digest` 派生字段**；worker 必须从 `authorization_scope` 重算 `scope_digest`，用于结构缩权和父 scope 绑定。记录缺少任一安全字段、签名无效或无法映射完整 scope 时不得入队/执行。不得把原始 Envelope JWS、ActorAssertion、User-JWT、access token、cookie 或 secret 作为后续执行凭证写入任务队列或业务表。

纯记录验证与 worker restore/admission 必须是两个入口。`verifyAsyncContextRecord` 只验证签名、闭合 schema、记录自身 binding、workload/deadline 和 scope 结构，不接收或推断 current actor，也不构成执行许可；`restoreAsyncContextRecord` 必须显式提供 current actor，并在纯验证后绑定当前身份。两者不得用可选参数合并成一个“带/不带 actor”的模糊入口。

worker 每次执行前必须按以下顺序处理：

1. 先调用纯验证入口，验签 `AsyncContextRecord`，核对其 tenant/caller、issuer/key、schema、签名用途、workload 和记录自身 binding；不信任队列中的未签名旁路字段，也不把验证成功当作执行许可。
2. 恢复当前 actor 后重新读取当前 session/delegation/membership/client mapping、`OrgUnitRecord`、当前 PolicyBundle 和资源 ACL，并执行 restore/admission 绑定。记录与原 current actor 的 session、delegation、assertion reference 必须双向 presence 相等：原值为 null 时 current 必须为 null；原值非 null 时 session/delegation 必须完整 canonical 对象相等、assertion reference 必须完整相等，禁止恢复时新增、删除、漏字段或替换安全事实。principal 必须相同，identity epoch 必须相等，identity revision 只能前进。普通本地任务使用完整 `IdentitySnapshot`/`RegistrationSnapshot`，fresh/审批任务使用当次 `IdentityFacts`/`RegistrationFacts` 和独立 `FenceAttestation`，二者不得互相替代；任何实体缺失、org unit 非 ACTIVE、撤销、epoch 回退或不一致即拒绝。重算完整 execution 摘要，并逐项复核 assertion reference 与当前 TrustBundle。业务必须重新构造本次 `ResourceFacts` 并验证其摘要等于记录中的 `resource_attribute_digest`，不得从队列旁路或 hint 补属性。
3. 校验原 deadline 与 `effective_now`；`original_not_after` 已到、材料过期或无法重新证明当前性时拒绝，不能续期。
4. 读取签名 `EffectiveActionDescriptor.effective_category` 并执行本地 PEP，不得按本次规则命中结果降级。`FRESH_SENSITIVE` 必须重新取得完整 `FreshFactsBundle` 和当前 fence，但**不得申请 permit**；只有 effective `CRITICAL_APPROVAL` 才取得当前 Grant 和 `ExecutionPermit` 并走 permit 消费路径。
5. 从记录中的 `authorization_scope` 重算 `scope_digest`，再将本次拟执行的 scope 与该签名 scope 做结构缩权比较：action/resource type 与 resource selector 必须全等，禁止 collection→instance；DataScope 只能是 parent 或在实际 JSON AST 的 `AND` 参数中直接包含未改写的 parent 并只新增约束（结构写法 `AND[parent,extra]`），字段投影只能子集，deadline/freshness 只能缩短或维持，approval 不能移除，delegation depth 只能减少；operation、payload、`ResourceFacts` 及其摘要必须全等；**缺失、扩大、替换或无法机械证明**均拒绝。不得使用未注册的 `ALL` 算子或额外 normalization 字段。

只有全部重检通过后，worker 才以自身注册 workload、当前 audience 和新 `jti` 签新 Envelope；`exp`、`not_after` 不得晚于原记录和当前材料，action/resource type/resource selector/operation/payload/ResourceFacts 必须全等，DataScope/字段投影不得扩大。重签只是在新执行时证明当前上下文，不是延长原授权；异步重放与重签都不能复活已撤销授权，也不能产生第二次业务副作用。

permit 只属于 effective `CRITICAL_APPROVAL`，且必须与原 scope、operation 和 payload 绑定。`permit_ref` 只允许同一未发送、未过期 operation 在重新验签、当前 `mode=EXECUTE` fence 和完整绑定检查通过后沿用；如果消费记录仍为 `REGISTERED`、从未进入 `SEND_STARTED`，worker 沿用同一 `permit_id` 并完成原登记，不得申请新 permit。跨 operation、Permit 过期，或已进入 `SEND_STARTED`/`SENT`/`OUTCOME_UNKNOWN` 后复用、换发均拒绝；只能按原状态查询/对账处置。新的独立业务操作必须拥有自己的 Case/Grant/Permit，不得使用旧 Grant 的“当前余量”。

## 9. 并发、超时、重试与背压

### 9.1 Python、TypeScript Node 与纯同步 PEP

Python 3.12 使用 asyncio 承载控制面、KMS、持久化和 fresh facts I/O；TypeScript 使用 Node 标准 Promise、`AbortSignal` 和计时器。两种语言的本地 PEP 都是纯同步、无 I/O、无锁等待的确定性函数，输入是已验证上下文、当前不可变快照、显式 fresh facts 和资源/action 描述，输出是不可变的本地 `Decision`。

| 运行时 | I/O 与并发模型 | PEP 约束 | 禁止项 |
|---|---|---|---|
| Python 3.12 服务端 | 单事件循环 + asyncio 任务；网络、KMS、存储走显式 await；CPU 工作有上限 | `authorize` 为同步函数，只读快照引用，不 await、不 sleep、不排队等待 | 在请求路径 `run_until_complete`、同步 HTTP、阻塞文件 I/O、无界线程池、隐式后台刷新 |
| TypeScript Node 服务端 | Promise/async、`AbortController`、有界连接池和队列；计时器在 close 中清理 | `authorize` 为同步纯函数，不返回 Promise，不触发 fetch 或文件访问 | 事件循环中做无界同步计算、`execSync`、手工轮询、未清理 timer、阻塞式 KMS |
| Web | 没有 PEP、KeyProvider、SnapshotStore 或信任根 | 只能展示 permission hint、mapError 和 trace 关联 | 在浏览器做权威授权、保存 workload 私钥、直接验签生产 Grant/Envelope |

Node 和 Python 不得为了共享实现而引入运行时解释器、兼容层或第二套策略语义。公共 API 的同步/异步性由第 2.1.1 节固定；Python 的 `async def` 与 Node 的 `Promise` 必须保持相同取消和 deadline 语义。PEP 内不得访问时钟之外的环境状态；`Clock` 由运行时注入且不可由请求覆盖。

### 9.2 singleflight、不可变快照与原子替换

快照、JWKS、Manifest 对账和显式刷新使用 singleflight，但 key 必须包含完整作用域：tenant/caller/service、workload 或 trust 用途、契约/Manifest digest、刷新目的和材料代际。不得把不同 tenant、不同 audience 或不同 action 的刷新合并；等待者只能共享同一个已验证结果或有界错误，不能共享正向授权。

刷新流程先在后台构建候选对象，完成 schema、digest、签名、attestation、信任、撤销、epoch、head/revision 和大小/复杂度校验，再持久化为候选，最后通过一次不可变引用替换发布。读请求只取一个快照引用，不在 `authorize` 内持锁、等待写入或观察到半个对象。候选失败时继续使用仍在有效期内的旧快照；旧快照越界后即拒绝，不因刷新失败而延长。

每次刷新成功都必须获得本次上线新签的 `PolicyAttestation`，其 `issued_at`、内容 digest 和当前 head 按 Wire Contract 校验。相同 revision/digest 也只能发布新 `PolicyAttestation` 的新陈旧窗口；旧 HTTP 响应、静态 CDN 缓存、SDK 本地 `issued_at` 修改或仅 revision 相同均不能发布为成功刷新。

### 9.3 有限连接池、队列与刷新并发

SDK 的所有资源均有静态或运行时可审计的上界：

- 控制面、fresh facts、Manifest/对账和 KMS 使用独立连接池或独立并发额度，避免低优先级刷新耗尽高风险管理路径。
- HTTP 连接池、请求队列、singleflight 等待队列、待处理回调、审计/Usage 批次和 OTel 导出队列均有大小上限。
- 刷新并发按 tenant/service/manifest 分片，并限制全局并发、每 scope 并发和等待者数量；事件风暴按 head 合并，不逐事件全量下载。
- 队列高水位时在入口快速拒绝新工作、返回契约化暂不可用或缩小批次；不得无限堆内存，也不得以丢弃安全审计换取可用性。
- OTel 使用官方 SDK/Collector 队列并单独计数 drop；普通遥测丢弃不得被解释为审计或 Usage 已成功投递。

不同能力可以有不同配额。fresh 队列满时新 fresh 请求快速失败，本地类在其剩余 freshness 内继续；控制面刷新被背压时不得自动开启无验证轮询，也不得将失败结果缓存为成功。所有限额进入诊断和指标，但标签只能使用低基数、已脱敏维度。

### 9.4 远程调用 deadline 与取消

所有网络、KMS、持久化和队列等待都显式接收 deadline 与取消令牌。每个远程调用都必须映射出 connect/初始化、read、write、pool 和 total 五个可检测预算；协议不区分这些阶段时，由 adapter 把建连/请求写入/响应读取映射到对应阶段，任何未映射或无限值都视为配置错误。HTTP 的 DNS/TLS 归入 connect，响应体读取归入 read，重试和退避归入 total。实际阶段预算不得超过 total，任一阶段超时都终止后续工作和副作用准备。

| 预算 | 起点 | 终点与约束 |
|---|---|---|
| connect | 开始解析/连接 | TCP/TLS/代理握手完成；包含 DNS 和证书验证 |
| pool | 请求进入客户端 | 获得连接或执行额度；不得阻塞调用线程/事件循环 |
| write | 开始写入请求 | 请求头和 body 写完；不可重放流不得留下半写入状态 |
| read | 开始等待响应 | 状态码、响应头和受限 body 读完；超过响应大小上限即拒绝 |
| total | 整个逻辑操作 | 包含 pool、connect、write、read、重试和退避；到期后不得继续启动新尝试 |

取消必须传播到 socket、TLS、响应 body、KMS 调用和等待中的 singleflight。Python 使用任务取消/超时传播，Node 使用 `AbortSignal`；取消后不得留下不可回收任务、定时器、回调或已排队副作用。已提交的远程事务不会被“取消”伪撤销，业务需要按结果未知处理。

### 9.5 重试、幂等与结果未知

自动重试只允许幂等操作，或携带稳定幂等键且该 API 规定的逻辑操作摘要不变的命令。GET/HEAD 等安全读取可在总预算内重试；带 `Idempotency-Key` 的写入只有在同一身份、同一逻辑操作摘要和同一幂等键下才可重试。ExecutionPermit 签发/恢复是专用幂等协议：唯一判定使用 Wire 9.4 的 `logical_operation_digest`，不得让通用 body Request digest 或“同键异体”中间件先行拒绝；schema/认证、消费新 nonce、验证当前 fence 和逻辑绑定后，才查询 PermitIssueRecord 并返回原响应。首次与恢复请求中的 nonce/request_id/grant_digest/fence_proof 均允许变化，逻辑 operation/scope 改变才冲突。Permit 只读发现接口不属于写命令结果重放，按安全读取的当前授权与输入绑定处理。其他 API 仍使用通用请求摘要规则。非幂等且没有稳定幂等键的请求不得自动重试，包括连接在发送后中断、响应超时和部分响应。

重试使用指数退避、随机 jitter、最大次数和总 deadline；服务端 `Retry-After` 只在不超过调用 deadline 时遵守，并仍受本地限流和熔断约束。认证失败、权限错误、契约不兼容、请求摘要冲突、验证失败和永久 4xx 不重试。取消、deadline 到期或熔断打开后不启动新尝试。

物理请求重试的关联字段必须重新生成：Envelope `jti`、fresh nonce、attestation nonce 和对应 `request_digest` 每次新生成，不能复用；同一业务逻辑重试保持同一 `Idempotency-Key`、operation digest 和 payload digest。普通 API 按通用幂等规则识别原结果，新 `jti`/nonce 仍必须做防重放消费。ExecutionPermit 签发/恢复例外地先消费新 nonce并验证当前 fence/逻辑绑定，再按 `logical_operation_digest` 查询原结果，通用 body 摘要不得提前拒绝；恢复请求的消费后 grant_digest 和新 fence proof 不参与逻辑冲突判断。物理请求已发出但响应未知时，不得用旧 `jti`/nonce 再次发送。

上述“新 jti”规则针对 Foundation/API 的独立物理调用。`PermitExecutor` 已进入 `SEND_STARTED` 后的 provider 传输重试属于同一逻辑发送流程，必须保持同一 owner、permit、payload 和 provider 幂等键，不得通过新 jti、新 Permit 或新 operation 规避防重放；是否允许该重试只由第 10.2.1 节的 provider 可验证幂等能力决定。

当请求可能已经被对端提交、但 SDK 没有收到可验证结果时，返回契约化的 `outcome_unknown`，并把操作摘要、幂等键、attempt、目标依赖和可对账信息交给业务；不得默认成功，也不得自动重放一个可能已产生外部副作用的请求。稳定幂等键可以用原结果查询或安全重试来收敛，非幂等操作只能通过对账和业务状态机解决。

### 9.6 熔断、背压与 close

熔断器按依赖和用途隔离，不能用一个全局 breaker 掩盖 fresh、审计或 OTel 的不同故障。连续可归类失败达到阈值后快速失败；半开状态只允许有界探测，探测成功才恢复。熔断打开不改变 action 语义：fresh/approval 继续 fail-closed，本地类只在剩余 freshness 内按策略运行，`PUBLIC_NONSECURITY` 也只对已证明公开子集有效。

背压通过有界队列、并发额度、租户/服务公平性和快速拒绝实现。请求排队时间计入 total deadline；队列满、连接池满、等待者超限或内存到达水位时，优先拒绝新工作和非关键刷新，不阻塞事件循环、不延长已有 freshness、不丢弃本地安全审计。系统需暴露 queue depth、wait time、drops、breaker state 和 outcome_unknown 计数，诊断不含敏感内容。

`close(grace)` 先停止接受新业务授权和刷新，再通知 singleflight 等待者、取消计时器和 dispatcher、传播取消到连接与 KMS，最后在有界 grace 内关闭资源。close 幂等；超时后继续强制关闭并返回明确诊断，但不能留下后台任务。关闭后的 Runtime 不得重启或执行授权；需要重新接入时创建新实例并重新 bootstrap。

## 10. Manifest、审批、审计、Usage 与 OTel

### 10.1 Manifest 注册、对账与 digest 门禁

SDK 的 Manifest client 只在显式调用中访问 Foundation，使用 Wire Contract 2.1–2.4 的 Manifest、WorkloadDescriptor、ActionDescriptor、`required_capabilities`、SDK requirement、Hook、微前端、事件和 usage meter 字段。Manifest 的不可变 revision、digest 计算输入和签名域按 Wire Contract 1.3、1.4 执行；SDK 不增加私有字段、不重排数组、不自行规范化业务内容，也不把手写语言模型当作第二份 schema。

`action_descriptor_digest` 的唯一源类型是完整 `EffectiveActionDescriptor`，使用 `omni.foundation.effective-action-descriptor.v1`，仅排除自身 `action_descriptor_digest` 后计算；该对象没有独立 `signatures` 字段，外层 PolicyBundle 的签名排除规则另行适用。不得对 Manifest 原始 ActionDescriptor 或任意投影混用该字段。WORKLOAD 的唯一摘要源是独立闭合的 `WorkloadRegistrationDescriptor{schema,contract_version,workload_id,registration_revision,manifest_digest,workload_key_thumbprint}`，按 `omni.foundation.workload-registration.v1` 对去除 `descriptor_digest` 与 `signatures` 的完整对象计算。`workload_key_thumbprint` 来自本次注册请求实际用于签名并经 Foundation 验证的 JWS key，不得从 Manifest `WorkloadDescriptor.key_thumbprints` 数组中任意选择；Manifest 中的 WorkloadDescriptor 只声明 issuer、audience 和候选 key 集，不是撤销摘要源。描述符自身的 `signatures` 是 Foundation 注册签名，与该 workload 注册请求 key 是不同用途。`registration_revision` 是 Foundation 为每次不可变 workload 注册分配的独立 revision，更换 Manifest digest 或实际注册 key 必须产生新的注册描述符和更高 registration revision；它不等于 Manifest revision、`RegistrationSnapshot.registration_revision` 或 `RegistrationStateRecord.revision` 的生命周期状态版本。Revocation 的 `subject_revision` 使用该 registration revision，`RegistrationStateRecord.descriptor` 携带同一完整对象，`subject_digest` 必须等于其重算 digest；生命周期 state/revision 不进入不可变 subject preimage。Revocation、RegistrationSnapshot 和 SDK 必须使用同一个对象与摘要，不能由实现猜测 revision、key 或撤销前后的 state。

`register(manifest,idempotency)` 提交实际交付字节及其 contract digest。响应只表示注册候选被接受、拒绝或需要审核，不表示任何 action 已授权，也不表示实例已 ready。同 digest 重提按幂等重放处理；同 `(publisher_id,module_id,manifest_revision)` 不同 digest 返回契约冲突，不允许覆盖。旧注册回执、旧 accepted 证明和旧策略材料不得套用到新 Manifest 字节。

`reconcile(cursor?)` 返回 accepted/active/disabled/revoked 事实、当前 head 和兼容性结果，并驱动本实例能力与最近对账状态。对账 cursor、分页和错误字段以 Wire Contract 10 为准；SDK 不把 cursor 当作授权，不跨 tenant 复用。发现运行 digest 与 active/accepted 不一致时，只更新本地状态并阻断受影响能力；不得自动激活本地 Manifest、把旧 digest 当 fallback 或修改控制面事实。

Manifest、workload 和 microfrontend 撤销是独立的注册事实，但影响面不同。v1 `Revocation` 必须支持 `MANIFEST`、`WORKLOAD`、`MICROFRONTEND`，撤销提交、完整 `RegistrationSnapshot`/registration facts/head 推进和 policy head/fence epoch 推进必须由 Foundation primary 同一事务完成。`SnapshotContent` 必须包含按 Wire Contract coverage 覆盖当前 PolicyBundle 引用 Manifest、本次请求 workload 及其 Portal view 的完整 `RegistrationSnapshot`，保留相关 REVOKED tombstone，并由 `SnapshotHead` 与 `PolicyAttestation` 的 `registration_snapshot_digest` 绑定；`RevocationPage` 只用于增量同步和 gap replay。普通本地 API 仅凭完整 RegistrationSnapshot 判定 manifest/workload，fresh/approval 另核对 `RegistrationFacts`，因此撤销日志超过一页或冷启动都不会复活旧对象。MICROFRONTEND 撤销只由 Portal 用于拒绝加载、移除导航和权限提示，绝不进入普通或 fresh API PEP；`required_actions` 不能反推出执行依赖。

SDK 的 RegistrationFacts 读取 API 必须接受闭合对象中 Manifest 的 `ACCEPTED/ACTIVE/DISABLED/REVOKED` 与 workload 的 `ACTIVE/DISABLED/REVOKED`，不得增加 workload `ACCEPTED`、把 `DISABLED` 映射为 `REVOKED` 或给缺失状态默认值。执行 API 在相同闭合 schema、完整对象 JCS/`omni.foundation.registration-facts.v1` 摘要、EffectiveActionDescriptor manifest digest 和请求 workload 绑定之上，仅允许双方 ACTIVE；其他合法状态返回 `forbidden`，结构或绑定参数语法错误返回 `invalid_request`，格式合法但 digest/跨对象绑定不符返回 `integrity_error`。两种 API 的成功结果都必须能给出完整 RegistrationFacts canonical bytes 与 exact digest，拒绝结果不得返回部分 canonical/digest 或产生五类禁止副作用。该四态读取规则属于未冻结 Contract 1.0 初始全集，`min_reader_minor=0` 且不新增 feature；`registration_revision` 分配规则仍未覆盖。

首次启动和重启都必须重新计算当前实际 Manifest digest，并证明它属于已 accepted、未撤销且与 SDK/Contract 兼容的版本。当前 digest 被拒、撤销、未知、与 required capability 不匹配或无法验证时不得 readiness。重启必须完成在线 attestation 和当前完整材料验证后才能 READY；持久 accepted 证明、旧进程成功启动、HTTP 200、同 revision 或本地文件存在都不构成离线恢复依据。

Manifest 声明的 required capabilities 必须与 SDK 实际实现、Core 支持和当前 accepted 生命周期同时匹配。未知 feature、未知 Hook/算子、审批能力未实现或语言未获准入时，拒绝该 Manifest，不得忽略后继续。能力协商只缩小可运行范围，不产生授权。

### 10.2 审批、执行许可与业务 inbox

#### 10.2.1 审批与执行许可

审批相关字段、Case、Grant、Permit 和错误必须引用 Wire Contract 第 9 章；SDK 不新增私有字段或私有回调格式。ApprovalCase 的幂等唯一键统一为 `(tenant_id,caller_id,operation_id,idempotency_key)`，其中 `operation_id=APPROVAL_CASE_CREATE`；同 caller/operation/key 且完整申请摘要相同才返回原 Case，摘要不同返回冲突，不得先按 tenant/key 返回另一 caller 的记录。`ApprovalClient.request` 保留 Envelope 与 FenceRequest.authorization_scope 中的**目标签名 scope**，并在 `APPROVAL_REQUEST` 请求中提交闭合的完整 `approval_operation`。SDK 按 `approval-request-scope.v1` 从目标签名 scope、目标签名 EffectiveActionDescriptor 和完整 ApprovalOperation 派生申请 scope：action 改为 `approval_request_action`，resource/DataScope/ResourceFacts 与目标一致，字段投影取签名 `approval_request_field_projection`，freshness 为 `FRESH_SENSITIVE`、`approval_required=false`，`not_after` 不晚于目标和 Case 创建 deadline；operation/payload digest 使用独立申请 domain。另在派生元数据中计算 `derived_from_scope_digest=target_scope_digest`，它不是 `AuthorizationScope` 字段，也不是跨 hop parent；原 Envelope 与 FenceRequest 的 request_binding_digest 仍绑定目标业务请求，派生 operation/payload 只用于申请求值。FenceRequest 携带目标签名 scope、完整 ApprovalOperation 和重算的 `approval_request_scope_digest`，不得只发送派生 scope 而丢失目标输入。SDK 验签后调用 `LocalPep.authorize_approval_request(context, approval_operation, invocation, fresh_facts)`，由该方法内部重新派生并验证申请 scope 后作为比较基准，ActionInvocation 的 action/operation/payload/ResourceFacts 必须与该派生 scope 一致，业务不得自报比较基准。不得通过 `ContextFactory.attenuate` 生成 A→B Envelope，也不得跳过通用 PEP 检查。此时不要求、也不允许伪造 `grant_id/grant_digest`，只允许创建 PENDING Case；执行必须重新使用目标 scope、`mode=EXECUTE` 并取得后续 Grant/Permit。Grant 由 Foundation 在回调验签和当前授权重检后签发。v1 中 Grant 绑定单个 operation，`max_uses` 固定为 1，每个 operation 最多签发一个 `ExecutionPermit`；不提供多 use 语义。`FRESH_SENSITIVE` 只重新 fence，不申请 permit。客户端不得生成 `use_attempt_id` 作为消费凭据，也不得自行扣减、退回或重签 permit。

`ApprovalClient.issue_permit(grant, operation, idempotency)` 只能在首次 `mode=EXECUTE` fence、无副作用准备和第二次 `mode=EXECUTE` fence 全部通过后调用，并携带第二次完整签名响应及稳定 `Idempotency-Key`。服务端在同一次 primary 事务中验证 Grant、Case、当前 principal/execution、scope、operation/payload/resource-attribute digest 和 fence，原子消费该 Grant/operation 的唯一名额，返回仅绑定该次执行的 `ExecutionPermit` 与**消费后** Grant。Permit 的 `grant_digest` 固定指向 `issued_permit_count=1`、`remaining_uses=0` 的消费后 Grant revision/digest。`EXHAUSTED` 只禁止再签 Permit；恢复时 `EXHAUSTED + 匹配且未撤销/未过期 Permit` 可继续既定未发送路径，无 Permit、Permit 不匹配或申请第二 Permit 均拒绝，`REVOKED/EXPIRED` 不得例外放行。

若首次 Permit 响应在任何响应字节到达前丢失，SDK 不能假装已知服务端生成的标识，也不能以 EXHAUSTED + 无 Permit 请求 fence。`ApprovalClient.discover_permit` 必须先调用 Wire 的只读 `POST /v1/foundation/execution-permits:discover`，只凭原 Grant、原 Idempotency-Key 和逻辑 operation 提交发现请求；Foundation 按当前认证 tenant/caller/workload 重算逻辑摘要并校验绑定。无匹配 Permit 时返回当前 Grant 与 `execution_permit=null`，客户端继续正常首次签发流程；存在匹配 Permit 时返回签名的消费后 Grant 与原 Permit，客户端由此取得 `grant_id/grant_digest/permit_id/permit_digest`。发现不消费 nonce、不扣减 Grant、不签发或修改 Permit，也不包含 fence proof 或执行许可，绝不能直接触发发送。

Permit 的逻辑幂等摘要有且只有以下 JSON preimage：`{schema,contract_version,tenant_id,caller_id,workload_id,grant_id,principal_digest,authorization_scope,idempotency_key}`。tenant/caller/workload 来自外层已验证认证上下文，其余来自已验证请求材料；`grant_digest`、`execution_context_digest` 与物理 `nonce/request_id/fence_proof` 不进入该摘要，字段名统一 snake_case，禁止以中文说明或 `Idempotency-Key` 混用线字段。发现到既有 Permit 后，客户端先以完整四项引用取得新的 `mode=EXECUTE` fence，再以新 nonce、新 request_id、新当前 fence proof 和原 Idempotency-Key/逻辑 operation 调用签发恢复接口。该接口只按 `logical_operation_digest` 判断逻辑幂等，通用同键不同 body 摘要检查不得先行拒绝。返回相同 `permit_id/permit_digest` 与消费后 Grant，`issued_permit_count` 保持 1。改变任一逻辑字段返回 409，重放旧 nonce 拒绝，换键签第二 Permit 也拒绝；无既有 Permit、换键或换 operation/scope 不得借发现接口绕过这些约束。

`ExecutionPermit` 至少绑定 `permit_id`、Grant/Case、principal/execution、完整 `binding.authorization_scope`、operation/payload/resource-attribute digest、第二次 `fence_epoch`、消费后 `grant_digest`、`issued_at`/`not_before`/`expires_at` 和 Foundation 签名。`scope_digest` 只从 `binding.authorization_scope` 本地重算，不是闭合 Wire 对象字段；出现该额外字段即 schema 拒绝。`send_owner_id`、`consumption_state`、`business_outcome` 和 `send_attempt_count` 只属于业务 `PermitConsumption`，不写回 Permit。相同 permit 不得转用、重签、批量复用或用于另一个 operation；服务端按 `(grant_id, operation_digest)` 不得为同一 operation 生成第二个可发送 permit。SDK 在发起新 permit 请求前必须查询业务 `PermitConsumptionStore`：未发送的同一操作沿用原 permit，已进入 `SEND_STARTED`/`OUTCOME_UNKNOWN` 时不得申请新 permit；新的独立业务操作必须拥有自己的 Case/Grant/Permit。服务端或业务消费记录发现 permit 重复使用时直接拒绝，不得返回“原结果”后继续放行另一逻辑发送。

`PermitExecutor.execute` 的一个发送 owner 和一个逻辑发送流程固定为：

1. 业务在自身事务中调用 `PermitConsumptionStore.register(tx, permit, operation_digest, outbox_ref)`，以唯一约束登记 `(permit_id, operation_digest)` 与源审计/Usage outbox 引用。若已存在完全相同 permit/operation/outbox 的 `REGISTERED` 且从未进入 `SEND_STARTED`，返回原登记供同一未发送操作继续，不得申请新 permit；若已存在 `SEND_STARTED`/`OUTCOME_UNKNOWN`/terminal 状态、不同 operation/outbox 或同一 operation 的另一 permit，整体拒绝，不覆盖、不合并。
2. 在同一事务内验证 permit 签名/状态/有效期、消费后 Grant/Case 绑定、签发时第二次 fence proof、operation/payload/resource-attribute digest 和 outbox 已持久化。不得在持有数据库事务或行锁时补做远程 fence；恢复/异步路径需要的当前 fence 必须先完成，再进入该事务。
3. 只有成功 CAS `REGISTERED -> SEND_STARTED` 的 owner 才允许调用外部 provider；owner 身份与 CAS winner 一并持久化。在 `REGISTERED` 状态下允许同一 permit 由重启后的新 owner 或另一实例通过 CAS 接管，但仍只能有一个 winner。CAS 失败、状态已是 `SEND_STARTED`、terminal 或结果未知时必须拒绝发送。
4. `SEND_STARTED` 内只允许该 owner 推进同一逻辑发送。provider 支持并实际校验同一 `permit_id` 的幂等语义时，该 owner 可在总 deadline 和有限次数内按原 permit/payload/operation 做同键传输重试；不得改变 owner、payload、operation 或申请第二 Permit，Grant 计数不得增加。无幂等能力的 provider 不得自动进行第二次物理传输；跨 owner 或进程重启后更换 owner 的传输重试同样禁止，只能查询/对账。
5. 发送前不得把 `SEND_STARTED` 回滚为可发送状态。provider 明确返回成功或失败都表示本次逻辑发送已经完成，`PermitConsumptionStore.record_outcome` 必须把 `consumption_state` 统一写为 `SENT`，并分别记录独立 `business_outcome=SUCCEEDED` 或 `FAILED`；只有响应无法判定时才写 `consumption_state=OUTCOME_UNKNOWN`、`business_outcome=UNKNOWN`。`SUCCEEDED/FAILED` 不是 consumption_state 枚举值，也不决定能否重发。若无幂等能力的 provider 出现超时/连接中断，结果记为 `outcome_unknown`，不得自动重发，也不得恢复或重开该 Grant/operation 的唯一名额。

一旦进入 `SEND_STARTED` 或 `OUTCOME_UNKNOWN`，不得为该 operation 申请新 permit 重发；只能按原 permit/发送记录查询、对账或人工处置。只有 operation_digest、payload 或资源 instance 均不同、且属于新的独立业务操作时，才允许在新的 Grant 条件下申请新 permit。即使外部 provider 支持幂等键，SDK 也不承诺第三方 exactly-once；它只保证单 owner、单逻辑发送流程，并在上述严格条件下允许有界同键传输重试。指标分别记录逻辑发送次数、物理传输尝试次数、同键重试次数和非幂等拒绝次数，不得把一次逻辑发送等同于一次网络包。`PermitConsumptionStore` 是业务事实，不是 SDK 正授权缓存；不得用内存 map、普通日志或 OTel 记录替代。

#### 10.2.2 回调验签与 inbox

`ApprovalCallbackVerifier.verify(raw_request)` 必须在原始请求字节上验证 JWS，校验算法 allowlist、`kid`、issuer/audience、contract/type、有效期、Case 与执行映射、操作摘要和来源信任，然后才允许解析业务 payload。未知 key、重复字段、`jku`/`x5u`、签名后改写和摘要不匹配均 fail-closed。

回调消费者采用持久 inbox，不以“验签通过”作为 ACK：

1. 在业务事务中写入回调 inbox 记录；幂等键、来源序列和原始请求摘要由 Wire Contract 定义，冲突或不完整时拒绝。
2. 只有 inbox 事务成功提交后才允许返回 ACK。提交失败、数据库不可用或无法证明持久化时返回非成功结果，让发送方重试。
3. 回调处理与业务状态变更在同一可重试事务中完成，或用持久 inbox 驱动幂等 worker；重放必须返回原处理结果，不重复 Grant、不重复副作用。
4. `mark_processed` 与需要提交的业务事实同事务；不能先 ACK 后无记录地处理，也不能用内存去重替代业务持久性。

回调处理期间重新读取当前申请人/审批人、membership、策略、撤销、操作摘要、Case 状态和 Grant 条件。申请人自批检查必须使用稳定 `principal_digest`，不能使用 session/delegation 维度的摘要；同一 principal 更换 session、delegation 或角色仍拒绝自批。Flowable 完成状态、回调验签成功或历史批准都不等于当前授权；`CRITICAL_APPROVAL` 仍需完整 `FreshFactsBundle`、当前 Grant、有效 `ExecutionPermit` 和本地 PEP。SDK 不直接恢复 Agent 任务、不直接执行敏感业务副作用，也不修改 Foundation 管理事实。

### 10.3 审计源事实与签名批量投递

安全审计的源事实属于产生动作的业务数据库或本地持久 outbox，不属于 SDK 内存、OTel 或中央查询库。业务把资源写入、幂等记录、安全审计和 Usage 以同一事务写入自己的 outbox；若安全审计无法持久化，受保护写操作不得提交。SDK 只提供契约对象构造、workload 签名和批量投递，不创建默认业务数据库表，不提供生产 SQLite/PostgreSQL 事实库。

`AuditDispatcher.dispatch_batch` 从业务 `AuditOutboxPort` 租赁有界批次，按 Wire Contract 的 AuditRecord/CloudEvents 字段和签名输入签名后投递；批次大小、序列、幂等键、重试和确认位置均受契约约束。发送成功才 ack；租约到期由新 owner 以 fencing 接管，旧 owner 的 ack 必须被拒绝。重复投递由中央 inbox 和业务来源序列去重，不承诺跨 aggregate 全局顺序。

中央审计不可用时只允许源 outbox 有界积压并增加 projection lag；普通本地调用不被同步阻塞，但达到容量或保留阈值时应限制新的敏感动作、扩容或告警，不能删除源审计。审计 gap 必须可发现、可重放和可展示来源位置；OTel drop、中央 UI 成功或“事件已发送”都不能替代源事实已持久化。

### 10.4 UsageRecord 与计量边界

UsageRecord 与其业务结果或本地持久 outbox 同事务写入，字段、来源序列、幂等和更正关系引用 Wire Contract 第 11 章。SDK 只负责签名/投递或提供 dispatcher 调用点，不从 OTel metric、日志文本或响应推断用量，不内置 token、embedding、GPU 秒等业务 meter，也不成为中央计费事实库。

SDK 在签名/投递前按 `record_kind` 校验数值符号，不能把语义交给下游猜：

| `record_kind` | 数值约束 | 追加与聚合 |
|---|---|---|
| `CHARGE` | `value` 必须非负；零值允许但不改变成本，`corrects_usage_id` 必须为 null | 正向累加原始用量 |
| `REVERSAL` | `value` 必须为正的绝对值，`corrects_usage_id` 必须指向原 `CHARGE` | 按绝对值冲销原记录，不改写历史 |
| `ADJUSTMENT` | `value` 必须非零且允许正负，`corrects_usage_id` 必须指向原 `CHARGE` 或先前 `ADJUSTMENT` | 正数增加、负数减少，作为显式追加调整；可形成 CHARGE→ADJUSTMENT→ADJUSTMENT 链 |

负 `CHARGE`、负/零 `REVERSAL`、零 `ADJUSTMENT`、缺失更正指向、REVERSAL 指向非 CHARGE，或 ADJUSTMENT 指向 CHARGE/先前 ADJUSTMENT 以外的记录，均拒绝签名和投递。整条更正链必须保持同 tenant/caller/source/meter/unit/dimensions，`correction_scope` 与被引用记录一致，来源 `source_position` 严格递增且无循环，所有更正只追加、不改写历史。Manifest meter 的 `value_type`/聚合方式与上述记录类型同时校验；不能通过负数绕过计费或抵消其他租户/来源的成本。Usage 与 Audit 使用不同队列、配额和幂等范围，避免审计积压挤占计量投递。重复使用稳定幂等键去重。中央不可用只增加 lag 和源积压，不阻塞普通业务；正式账单对账仍需业务或 provider 侧证据，不能把 SDK 自报记录当作不可伪造的财务事实。

### 10.5 OTel 官方 API/SDK 与本地 Collector

SDK 只使用 OpenTelemetry 官方 API/SDK 创建 trace、metric、log 和 W3C 上下文，不另写生产 exporter 协议或把 OTel SDK 包成业务代理。默认导出到部署侧本地 Collector；Collector 使用有界内存队列、批次、超时、重试和可选持久队列，后端既可复用企业 OTLP 平台，也可组合 Prometheus/Grafana、Loki、Tempo。

遥测属性采用字段允许列表，不记录原始 token、Envelope/JWS、ActorAssertion、cookie、私钥、client/provider secret、完整请求体或敏感 DataScope 值。tenant/caller/module/result 等低基数属性可用于指标；user、session、delegation、resource instance、request 和 trace 等不得直接作为 Prometheus 高基数标签。SDK 暴露队列深度、丢弃数、导出失败和 redaction 拒绝计数，drop 必须可观测且不冒充审计丢失。

OTel 是观测面，不是授权、审计或 Usage 事实源。Collector 或后端故障不得阻塞普通业务线程/事件循环，也不得触发授权拒绝或 allow；其丢失通过 drop/告警处理。`traceparent` 与 Envelope 的 trace 关联只用于观察，不能作为身份或决策输入。

### 10.6 SDK 不持有第二事实库

SDK 只保存已验证快照副本、公钥、最高 head/revision/epoch 水位、运行状态和必要诊断，这些是防回滚与重启的派生材料，不是身份、策略、审批、审计、Usage 或 Manifest 的权威库。Manifest 生命周期由 Foundation 拥有，业务审计/Usage 源事实由业务事务拥有，Grant 由 Foundation 审批事实拥有，OTel 只保存可丢弃遥测。

因此 SDK 不提供生产默认 SQLite/PostgreSQL inbox、outbox、idempotency、审批或审计仓库，也不向业务数据库写“已同步”“已审计”“已计费”反向事实。缺少必需 port 时，对应 capability、Manifest 激活和 readiness 必须失败；不能用 SDK 内部文件或中央投影补写源事实。

### 10.7 错误映射与对象存在性

`mapError` 是 Python/Node 服务端与 Web 共用的安全投影，不得把上游 `error_code`、`detail`、`revision` 或授权原因直接暴露给外部。规则如下：

1. 请求面向具体对象（按 ID 的 read/update/delete、对象级管理操作）时，上游的 `forbidden`、`not_found`、跨 tenant 或“存在但无权”一律映射为 `404 not_found`，状态码、响应体字段、关键 header 和可观察错误结构保持一致；内部审计保留真实原因和授权事实。
2. `403 forbidden` 只用于不绑定具体对象的操作（例如已明确可见的集合/管理操作、创建前的能力拒绝）或调用方已在同一受权上下文明确看到对象可见性的管理操作；不得仅凭上游 403 与 404 的差异推断对象存在。
3. `approval_required`/`grant_invalid` 面向对象时同样不得绕过存在性保护；只有对象可见性已独立建立且操作属于明确的管理流程时才保留 403 语义。
4. 对象不存在与跨 tenant 不得通过响应长度、detail、revision、header 或主动引入的计时分支区分；计时侧信道仍需实测，不能以“未测”替代 404 语义。
5. Web `mapError` 与服务端使用同一规则；permission hint 缺失/陈旧不得改变 404 映射，也不得把 403 当授权。

## 11. 测试与语言中立 conformance

### 11.1 分层策略与替身边界

`foundation-conformance` / `@foundation/conformance` 只存在于 test/conformance 发布单元，提供语言中立向量、运行器、报告和测试夹具。生产发行包、生产 BOM 和生产镜像不得依赖该包，也不得包含测试信任根、测试私钥、内存假 Foundation、能返回正授权的 fake policy 或固定 tenant 身份。

| 层 | 依赖 | 允许内容 | 不证明 |
|---|---|---|---|
| L0 纯向量 | 无网络、无 Foundation | JCS/JWS、digest、Policy/DataScope、时间边界、Envelope 正负例 | 不证明传输、刷新、真实互操作 |
| L1 SDK 单元 | 语言标准库 + 测试 HTTP transport | 只验证 HTTP adapter 的 Header/body/取消/错误映射机械行为 | 不证明授权、fence、审批或真实核心 |
| L2 组合测试 | 真实 Keycloak、Postgres、Foundation API/worker、Collector | bootstrap、注册、快照、撤销、fresh、回调、投递、恢复 | 不自动证明其他部署拓扑 |
| L3 生产准入 | 与目标部署同形的真实组件 | 升级、故障注入、灾备、容量和业务接入 | 不能由设计或单次 demo 代替 |

transport fake 只允许用于 HTTP 单测，并且只测试传输层机械行为；不得用 fake HTTP 产生或验证 conformance 决策，不得伪造 Foundation、PEP、fence、审批或时间。MCP/WS 组合测试使用真实 loopback 服务或真实网关，不以进程内假协议替代。任何 L1 结果都不能作为 GA、生产互操作或安全结论。

### 11.2 语言中立向量

向量以语言无关 JSON 描述输入、确定性环境、原始字节和期望结果；测试密钥、测试时钟、测试 fixture 只由 conformance 包生成并标注非生产。正负向量至少覆盖：

| 领域 | 正向量 | 负向量 |
|---|---|---|
| JCS/JWS | 规范键序、数字、Unicode、Ed25519 有效签名；ActorAssertion body 仅排除 `signatures`，验签后才计算 assertion digest，RootRotationProof/PolicyHead/SnapshotHead/AuditRecord/UsageRecord 排除各自自身 digest 和签名字段；PrincipalProjection 必含 schema/contract_version，EffectiveActionDescriptor 使用独立 domain 且仅排除自身 digest，PermitRequest 使用唯一 snake_case 逻辑 preimage，WORKLOAD 使用不可变 WorkloadRegistrationDescriptor digest；ActionDescriptor、ManifestSet、RequestBinding 使用独立 domain 与完整输入；`omni.foundation.semantic-headers.v1` 对多值、重复值、空对象和非法 header 名的 canonical bytes/`request_binding` | 重复键、非有限数、`alg:none`、RSA/HMAC、`jku`/`x5u`、未知 `kid`、未知 `crit`、签名后改写；自摘要进入 preimage、Principal 缺版本字段、原始/effective descriptor 混用、PermitRequest 使用 Idempotency-Key/中文认证说明、WORKLOAD 把可变 state 放入 subject preimage、混用 revision 或从候选 key 数组任取 key、排除规则不一致、ActionDescriptor/ManifestSet/RequestBinding 缺 domain 或元素漏项；semantic headers 自定义 domain 或键序不一致 |
| Principal/execution | 同 principal 换 session、delegation、角色后 `principal_digest` 不变且 `execution_context_digest` 改变；两语言对完整 preimage 得到同一摘要；actor issuer 不同于两个 workload issuer 的 A→B fresh 可从签名 assertion reference 唯一构造 FenceSource | session/delegation 混入 principal；角色名进入 digest；从请求体补 user/session；用旧 digest 替换新投影；使用旧子集摘要；修改 extension 或 issuer/key thumbprint/assertion digest 后摘要不变；从 hint、FenceResponse 或 issuer 列表猜 assertion reference |
| Policy/DataScope/RBAC | 允许的规则深度、字段、集合/范围交集、字段投影；RoleBinding 编译为 principal selector；GLOBAL+tenant+caller 合成 bundle 的 DENY 优先、`source_scope`/`policy_dependencies`/`composition_digest` 可验证；compiler owner/revision/version/input digest 可区分 | 未知算子/字段、超深/超大、非确定函数、运行期角色字符串查找、principal selector 缺失、丢弃节点后继续；caller ALLOW 覆盖 tenant/GLOBAL DENY、其他 tenant 规则泄漏、compiler revision 不同但签名材料不可区分 |
| AuthorizationScope | 实际 action/resource 等于 scope；resource selector 与 operation/payload/ResourceFacts 跨 hop 全等；DataScope=parent 或实际 AST `AND[parent,extra]` 且 parent 为直接未改写成员；字段子集、deadline 缩短、审批只收紧、depth 减少 | action/resource 替换、collection→instance 或其他 selector 替换、payload/operation/ResourceFacts 派生或替换、摘要保留旧值、ResourceFacts 来自 hint、DataScope `OR`/`NOT` 包裹父节点/删除父节点/扩大、使用 `ALL` 或额外 normalization 字段、字段新增、deadline 延长、移除审批、depth 增加、scope 字段缺失 |
| Envelope/attenuate | 合法 audience、请求摘要、`exp/not_after`、机械缩权链、新 `jti`；合法 payload 不含 `scope_digest`，两语言从 authorization_scope 重算同一派生值 | 原始 token/assertion/cookie、错误 body/URI、audience 扩大、`jti` 复用、hop 回退、父摘要错误、scope 扩大、额外序列化 `scope_digest`、篡改 scope 后沿用旧派生值或 parent 绑定 |
| fresh/fence | 完整签名 PolicyBundle、`FenceAttestation`、IdentityFacts/OrgUnitRecord、RegistrationFacts、Grant/Permit、fence_epoch 由本地 PEP 独立重算；`FenceAttestation` 绑定 exact `identity_facts_digest`/`registration_facts_digest`；FRESH 只 fence；撤销后拒绝 | 缺 PolicyBundle/FenceAttestation/identity/registration/Grant/Permit、fence 响应出现删除字段仍被接受、要求重算完整 identity_snapshot_digest、FRESH 申请 permit、主备策略内容不一致、只给 revision、过期、epoch 回退、网络超时 |
| 时钟/attestation/信任 | `effective_now` 上界、新 nonce/request_digest、仅含 Wire 闭合字段的 AttestationRequest、完整自包含 BootstrapTrustPin/最低 revision、后台 PolicyAttestation 同 revision 新签；正常 root 沿 pinned 根的完整双签 proof 链轮换 | wall 回拨延长窗口、monotonic 回拨被钳制、重启无在线 attestation 仍 ready、nonce 重用、request_digest 循环/不绑定 workload、额外 issuer/audience/observed_head/request_digest 进入 AttestationRequest、digest-only/missing JWK pin、自签根/测试根、旧根泄露后仅凭在线旧根签名轮换、trust revision 回退 |
| Replay/permit | 所有受保护内部请求（含 LOCAL_READ）跨实例原子消费 `(iss,aud,jti)`；PUBLIC_NONSECURITY 豁免；幂等重试新 jti 同 Idempotency-Key；首次 Permit 响应丢失后只读发现原引用，再以全部物理字段变化的新 body 和原逻辑身份恢复，专用 logical_operation_digest 优先且计数保持 1；单 owner 在 provider 可验证同 permit_id 幂等时可有界同键传输重试，逻辑发送与物理尝试分别计数；provider 成功/明确失败均写 SENT+独立 SUCCEEDED/FAILED，超时写 OUTCOME_UNKNOWN；未发送同一操作沿用原 permit，CAS `SEND_STARTED`；v1 每 operation 至多一个 permit | LOCAL_READ 跳过 ReplayStore、通用同键异体中间件提前 409、内存去重、跨实例重复 jti、复用旧 nonce、发现接口扣次/签第二 Permit/替代 fence/直接发送、同一 operation 第二个 permit、非幂等 provider 自动二次发送、跨 owner/permit/payload 重试、进程重启换 owner 重试、私增 SUCCEEDED/FAILED 到 consumption_state、SEND_STARTED/unknown 后申请新 permit 重发、未 CAS 即调用 provider、store 不可用仍放行 |
| Async worker | 完整签名 record 重检后结构缩权、新 jti 重签；CALLER_ONLY/SERVER_SESSION 的 assertion reference/digest 均为 null 可合法恢复；无持久 `scope_digest` 字段，worker 从 `authorization_scope` 重算；仅 CRITICAL 携带 permit，FRESH 只 fence | 未签名记录、记录含 `scope_digest` 派生字段、null reference 与非空 issuer/key/digest 混用、伪造占位 digest、缺 scope/operation/resource attr/permit、action/resource/DataScope 扩大、deadline 过期仍重签、FRESH 申请 permit、已开始/未知发送换新 permit |
| 有效风险/审批 | 签名 descriptor 提升后无论条件是否命中都走 Grant+Permit；目标 Envelope/FenceRequest 保留原 scope，完整 ApprovalOperation 派生申请 scope 仅作为本地 PEP 基准并创建 PENDING Case；同 principal 换 session 仍拒绝自批 | 按条件命中降级为 LOCAL、无 OA capability 仍激活策略、FenceRequest 只给派生 scope 丢失目标输入、用 attenuate 生成 A→B Envelope、跳过通用 PEP、篡改申请 action/operation/payload/ResourceFacts、申请模式执行目标 operation、按 session digest 判断自批、历史 Grant 代替当前检查 |
| 错误/Usage/事件 | 对象无权/不存在/跨 tenant 统一 404；CHARGE 非负；`CHARGE C → ADJUSTMENT A1 → ADJUSTMENT A2` 追加更正链；稳定错误码、`outcome_unknown`、gap replay | 403/404 oracle、负 CHARGE、负/零 REVERSAL、REVERSAL 指向非 CHARGE、零 ADJUSTMENT、ADJUSTMENT 指向非 CHARGE/先前 ADJUSTMENT、跨 tenant/caller/source/meter/unit/dimensions、来源位置不递增或循环、错误信息泄露、同键不同摘要、OTel drop 被当审计成功 |

每个向量给出 canonical bytes 的十六进制或 base64url、domain、期望 digest、期望本地 `Decision` 投影、有效风险类别、DataScope/字段约束、错误码和可重试分类。时间边界使用固定 wall/monotonic 时钟，并显式包含单调回拨锚点；Python 与 TypeScript 不按文本错误消息比较，而按契约字段、错误码和决策约束逐项比较。

### 11.3 真实组件联测

L2 组合测试必须启动真实 Keycloak 的 OIDC/JWKS、真实 PostgreSQL primary、真实 Foundation API/worker 和本地 OTel Collector；不得用 fake Foundation、fake Keycloak 或内存权限表代替。测试至少覆盖：

1. 首次 bootstrap、完整自包含 `BootstrapTrustPin`（JWK/thumbprint/digest/domain/min revision）/最低 trust revision、digest-only pin 拒绝、Manifest digest accepted 门禁、注册/对账 drift、重启必须在线 attestation、离线重启拒绝和过期拒绝。
2. 身份验证、PrincipalProjection 必含 schema/contract_version 的跨语言摘要、ActorAssertion 只含顶层 issuer 与 AssertionActorContext/AssertionExecutionFacts 且验签后合成 assertion reference、body issuer 与实际 JWS key/digest 交叉绑定、重复 issuer/identity/session/delegation 或自引用 assertion reference 拒绝、reference 跨 hop 全等和当前 TrustBundle 复核、actor issuer 不同于两个 workload issuer 时仅凭签名 Envelope 构造 FenceSource、session/delegation 换发、`OrgUnitRecord` 禁用后 `ORG_UNIT_ID` selector 拒绝、AuthorizationScope 每跳验签、resource selector/operation/payload/ResourceFacts 全等与 collection→instance 拒绝、机械缩权与 scope 扩大拒绝、Envelope 额外 `scope_digest` 字段拒绝、HTTP/MCP/WS 官方适配、semantic headers 跨语言 canonical bytes 一致。
3. 策略快照每次新签 `PolicyAttestation`、仅含 Wire 闭合字段的 AttestationRequest、nonce/request_digest/workload 绑定、额外 issuer/audience/observed_head/request_digest 拒绝、同 revision 不续期、撤销/回滚/未知 key、GLOBAL/tenant/caller 合成 DENY 优先、跨 tenant 规则零泄漏、compiler owner/revision/version/input digest 可审计恢复、ActionDescriptor/ManifestSet/RequestBinding 和各自摘要对象跨语言 canonical bytes 一致、AST 仅接受规范 `AND` 缩权且拒绝 `ALL`/额外 normalization 字段、`age>=max_stale` 和 `effective_now>=valid_until` 等号边界、wall/monotonic 回拨。
4. FRESH_SENSITIVE 的完整 `FreshFactsBundle` 验签与本地 PEP 独立重算、`FenceAttestation` 的 `identity_facts_digest`/`registration_facts_digest` exact 绑定、不要求重算完整 `identity_snapshot_digest`、不申请 permit、`FenceResponse` 出现 `effect`/`deny_code`/`matched_rule_ids`/`policy_attestation` 时 schema 拒绝、action 对应 manifest/workload 撤销后 fresh 请求拒绝、view 撤销只阻断 Portal 加载且不改变 API 结果、不可达 fail-closed、primary/backup 策略内容不一致时拒绝。
5. `ReplayGuard.consume` 对所有受保护请求（含 LOCAL_READ）的跨实例原子消费、`PUBLIC_NONSECURITY` 豁免、进程/DB 重启前后重复 jti、nonce 重用、幂等重试新 jti 同 Idempotency-Key、store 不可用 fail-closed。
6. `APPROVAL_REQUEST` 在无 Case/Grant 时保留目标 Envelope/FenceRequest scope、提交完整 ApprovalOperation，并仅以派生申请 scope 作为本地 PEP 比较基准创建 PENDING Case；Case 幂等唯一键为 tenant/caller/APPROVAL_CASE_CREATE/key，同 tenant 不同 caller 的同 key 请求相互隔离，同 caller 同键同摘要返回原 Case，摘要不同冲突。无申请权限拒绝且不能执行 operation，FenceRequest 只给派生 scope、A→B attenuate、跳过 PEP 或篡改申请 operation/payload/ResourceFacts 均拒绝。`EXECUTE` 按首次 fence→准备→第二次 fence→签发/恢复 Permit→登记→CAS→发送完成；`EXHAUSTED + 有效匹配 Permit` 可恢复，`EXHAUSTED + 无/错误 Permit` 与第二 Permit 拒绝；Permit 绑定消费后 grant_digest。故障固定在 PermitIssueRecord/Permit/消费后 Grant 已提交而客户端未收到任何响应字节，客户端只保留原 ACTIVE Grant、Idempotency-Key 和逻辑 operation，必须先只读发现原引用，再取得新 fence，以全新 nonce/request_id/grant_digest/fence_proof 和原逻辑身份恢复相同响应；专用 logical_operation_digest 必须先于通用 body 冲突判断，`issued_permit_count=1`。发现不得扣次、签第二 Permit 或直接发送，无既有 Permit、旧 nonce、换 operation/scope、换键均拒绝。provider 可验证同 permit_id 幂等时，同一 owner 可在 `SEND_STARTED` 内有界同键重试且 Grant 计数不增加；非幂等 provider、跨 owner/permit/payload 或进程重启换 owner 的重试均为零。provider 成功/明确失败分别映射 SENT+SUCCEEDED/FAILED，超时映射 OUTCOME_UNKNOWN，均不得开始另一逻辑发送。未发送同一操作沿用原 permit，已开始/unknown 不申请新 permit，自批按 principal_digest 拒绝。
7. 审批回调验签、inbox 先持久后 ACK、重放/乱序/冲突、Grant/Permit 绑定与当前授权重检；仅在 OA 能力纳入该发布矩阵时执行。
8. 异步 worker 的完整签名 `AsyncContextRecord`、记录 schema 不接受持久 `scope_digest`、worker 从 `authorization_scope` 重算、缺失/扩大/过期拒绝、FRESH 只 fence、CRITICAL 沿用未发送 permit、结构缩权后新 jti 重签、队列篡改和二次副作用测试。
9. 审计/Usage 源 outbox、CHARGE/REVERSAL/ADJUSTMENT 符号与引用类型、`CHARGE C → ADJUSTMENT A1 → ADJUSTMENT A2` 正向链、同来源/范围与严格递增位置、跨范围/循环/后向引用拒绝、签名批量投递、中央故障积压、OTel 有界队列和 redaction。
10. 对象级错误 403/404 不可区分、Web `mapError`、Python 与 TypeScript 对同一向量和同一真实材料的 digest、有效风险、决策、约束、错误分类一致。

组合测试必须记录真实组件版本、数据库模式、时钟偏差、网络延迟、故障注入点和原始结果。只有真实平台与 SDK 同时运行的结果才算联合 conformance；fixtures 只能辅助开发，不能替代组合测试。

### 11.4 一致性与生产 fake 门禁

SDK 仓库的 CI 至少运行：schema/类型生成漂移检查；JCS/JWS/digest 向量；principal/execution/scope 正负例；Policy/DataScope 与 principal selector 正负例；新鲜材料、时钟、重放、permit、异步、错误和事件向量；Python/TypeScript 交叉报告。跨语言报告必须从同一向量生成同一 digest 和同一 `Decision` 语义；无法比较的字段显式标记为诊断，不得用“看起来相同”替代。

发布门禁扫描包依赖、导出符号、构建产物和部署清单，发现 test/conformance fixture、测试私钥、fake Foundation、AllowAll PEP、固定 tenant provider 或能关闭验签的开关即失败。生产包不得通过环境变量、启动参数或私有 adapter 绕过本门禁。测试报告必须可追溯到 commit、契约版本、向量版本、包 digest 和实际运行环境。

## 12. 版本、兼容、发布与升级

### 12.1 独立包版本与契约版本

`foundation_sdk`、`@foundation/sdk-core`、`@foundation/sdk-node`、`@foundation/sdk-web` 和 conformance kit 分别使用 SemVer；Wire Contract、Manifest schema、策略 AST、DataScope、事件和向量集有独立版本。SDK 包 minor 增加不得改变已冻结线字段的语义；patch 只能修复实现并保持线协议和公共 API 兼容。Contract major 不兼容时不得让新旧 SDK 自由解释同一 head，必须通过并行契约/策略流和明确迁移窗口升级。

同一发布必须声明 `contract_version`、支持的最小/最大 contract minor、Core 兼容范围、Manifest `min_reader_minor`、feature 集、向量版本和语言运行时范围。`required_features` 或 `min_reader_minor` 超出 SDK 能力时拒绝 Manifest；不能忽略未知 feature、Hook、字段或错误后继续运行。每个包有独立 owner、变更说明、弃用窗口和安全响应流程。

RegistrationFacts Manifest `DISABLED` 是未冻结 Contract 1.0 初始全集修正，完整读者从该全集起即支持四态，因此不触发上一段的 feature/minor 升级规则，也没有已发布 RegistrationFacts 数据迁移。若发现真实已发布 RegistrationFacts 数据或 GA 消费者，该前提失效，必须停止实现并重新进行兼容决策，不能用 SDK 映射或默认值维持旧行为。

兼容矩阵不是“安装成功”列表，而是经过联合 conformance 的组合清单，至少包含 SDK 包版本、Contract 版本、Core API/worker 版本、Postgres/Keycloak 兼容范围和向量版本。未列入矩阵的组合不得进入生产；不提供 standalone、可选 SDK 或生产 adapter 的兼容入口。

### 12.2 schema drift 与生成物门禁

Wire Contract 的可执行 schema 是唯一源头。Python/TypeScript 类型、枚举、错误码、HTTP/MCP/WS 适配器和 conformance fixture 必须由固定 codegen 生成，生成结果纳入仓库并记录 schema 摘要。CI 在干净环境重新生成，出现任何差异即失败；禁止手改生成文件、双写字段或语言私有分支。

兼容检查至少包括：字段删除/重命名、类型收窄、必填性变化、枚举新增的读取行为、默认值、nullable、数组顺序、JCS 数字/Unicode 处理、错误码和事件主版本。新增字段必须证明旧读者安全、参与规定的摘要语义，并更新 schema hash。生成器升级必须作为独立发布验证，不得在同一变更中悄悄改变环境和线字节。

### 12.3 升级、回滚与弃用

升级采用 expand-migrate-contract：先发布可读旧/新契约的控制面和 SDK 兼容版本，再迁移调用方和持久材料，最后删除旧分支。SDK 的旧实例在兼容窗口内必须得到可验证快照和新 `PolicyAttestation`；不兼容的旧读者不能继续接收同一策略 head。滚动升级期间不得混用两个 JSON 解析器、两个 JCS 实现或两套错误分类。

回滚只能回到仍在 accepted 集、未撤销且处于兼容矩阵内的 Manifest/SDK/Core 组合。回滚不得恢复旧撤销、旧 epoch、旧 Grant、旧 session 或旧策略 head；数据库迁移采用向前修复或兼容视图，不通过降级表结构抹除已提交的撤销事实。回滚后若当前性无法证明，实例保持 BLOCKED/not-ready，而不是以旧材料恢复流量。

弃用必须经过公告、兼容测试、迁移工具和最短支持窗口；安全撤销或紧急根吊销可以缩短窗口，但必须明确受影响版本和拒绝边界。已弃用的 API/字段不得通过本地 adapter 继续伪装支持；业务必须升级到矩阵内版本，或在未获支持时停止生产接入。弃用不等于允许业务自造客户端。

### 12.4 供应链、SBOM 与锁版

发布制品必须锁版：Python 使用锁文件与哈希，Node 使用 lockfile 与完整性校验，构建镜像固定基础镜像 digest；禁止浮动 tag、未锁定 Git 分支、运行时下载依赖和测试制品混入生产。每个发布生成 SBOM、来源证明、制品签名和校验摘要，并记录生成环境、编译器、依赖与 schema/向量版本。

签名验证覆盖 Python wheel/sdist、npm tarball、容器/部署制品和 conformance 报告。私钥与发布签名用途隔离；生产安装只接受受信发布者签名和 allowlist registry。SBOM 差异、未知依赖、撤回的许可证或高危漏洞必须经过明确安全评审；不能以“可运行”替代供应链门禁。

### 12.5 发布顺序与放行门槛

顺序固定为：

1. 冻结 Wire Contract、schema、digest/签名、错误、事件、兼容矩阵和正负向量。
2. 用同一冻结契约实现最小真实 Foundation Core 与官方 SDK，并完成真实 Keycloak、Postgres、Collector 的联合 conformance。
3. Python、TypeScript Node 和 Web 安全子集在同一向量集上通过；Core 与 SDK 只有在联合证据齐全后分别 GA。
4. 业务模块在 Core/SDK GA、Manifest accepted 和自身接入验收通过后才能生产上线；声明 `CRITICAL_APPROVAL` 的业务还必须等待完整 v1 OA 扩展及 SDK 审批能力联合认证。

审批契约已在 Contract 1.0 冻结，但不能因为“契约已冻结”而激活审批能力；实现、Core 支持和 Manifest required capabilities 必须同时满足。任何阶段都不得以 fixtures、单语言测试、设计文档或一次 demo 替代 joint conformance。GA 声明必须绑定精确兼容矩阵和不可变证据。

## 13. SDK 1.0、v1.x 与延后范围

### 13.1 SDK 1.0 最小可生产能力

SDK 1.0 不是精简权限模型，而是可完成受支持生产接入的最小完整纵切，但不含可执行 OA。Python 3.12 和 TypeScript Node 必须对等提供以下服务端能力；Web 只提供安全子集。Flowable 是完整 v1/启用 `CRITICAL_APPROVAL` 时的强制扩展，不属于 SDK 1.0 或 Core 1.0 可随意省略的组件。

| 能力 | Python 3.12 服务端 | TypeScript Node | Web |
|---|---|---|---|
| 生命周期 | bootstrap、状态机、readiness/health、幂等 close、取消 | 对等 | 无 SDK Runtime |
| Manifest | 注册、对账、digest 门禁、能力协商 | 对等 | 类型和安全错误映射 |
| 身份/Context | principal/execution 投影、AuthorizationScope、创建/验证/机械衰减 Envelope、ReplayGuard、HTTP/MCP/WS 官方绑定 | 对等 | BFF session，不持有密钥或不产生 Envelope |
| 材料/PEP | 完整 `BootstrapTrustPin`、在线 attestation、防回滚快照、`effective_now`、五类 action + effective risk、完整合成 PolicyBundle、`ResourceFacts`、纯同步本地 PEP | 对等，TS 实现不得改变决策语义 | 仅显示 permission hint |
| fresh 类 | 完整签名 `FreshFactsBundle` 验签，再由本地 PEP 独立重算 | 对等 | 无 fresh facts 或 PEP |
| 审批 | 契约类型、风险分类、未满足能力时 fail-closed；Grant/Permit 完整实现按 13.2 放行 | 对等 | 无 Grant、Permit 或审批验证 |
| 错误映射 | 对象级 403/404 统一 `not_found`，内部审计保留真实原因 | 对等 | `mapError` 使用同一规则 |
| 审计/Usage | 业务 outbox port、签名批量投递 | 对等 | 无 |
| OTel | 官方 API/SDK、本地 Collector、redaction/drop | 对等 | 仅 trace 关联展示 |

1.0 必须能对 `CRITICAL_APPROVAL` 和“本地 action 被策略/Hook 提升”的 effective risk 正确分类，并拒绝不满足能力/证据的请求；若审批实现、Core 支持或 Flowable 闭环未就绪，Manifest 声明审批能力或包含可提升规则的 PolicyBundle 均不得激活或 readiness，不能降级为 `FRESH_SENSITIVE`，也不能把“已发送审批请求”、Grant 或旧 permit 当作执行许可。审批契约已在 Contract 1.0 冻结，类型可先发布，但运行时能力必须与 Manifest 的 `required_features` 中 `approval-grant-v1` 和 `required_capabilities` 中 `urn:omni:capability:foundation:approval.grant` 精确匹配。

1.0 必须支持 HTTP、MCP、WS 的官方 Envelope 接口和真实组合测试；不得以“后续再补”为由只交付注册或本地策略。普通本地类主链路不得依赖 Foundation 同步调用，fresh 类不得缓存正向结果。Python 和 Node 的公共 API 必须带语言中立签名、同步性声明和映射表；Web 包不得被 Node 依赖反向污染。

### 13.2 v1.x 增量

v1.x 对应平台完整 v1 的 SDK 增量；SDK 1.0 GA 不等于完整 v1，也不表示审批能力可运行。

| 版本主题 | 增量 | 前置与约束 |
|---|---|---|
| 审批闭环 | ApprovalClient、派生申请 scope、申请/执行分模、仅 CRITICAL 的第二次 fence 后 Permit 签发、只读 Permit 发现与新 fence 恢复、消费后 Grant digest、逻辑幂等与物理 nonce 分离、回调 verifier、PermitExecutor/PermitConsumptionStore、业务 inbox 接入 | 无 Grant 时以派生申请 scope 创建 PENDING Case但不能执行；EXHAUSTED 只禁止新 Permit；首次响应丢失先发现原引用，再以新 nonce/proof + 原逻辑幂等身份恢复原 Permit 且不重复扣次；第二 Permit、旧 nonce、换 operation/scope、已开始/unknown 重发均拒绝；inbox 先持久后 ACK、required capability 协商通过 |
| 策略与 DataScope 增强 | 更多受限算子、投影、Hook 组合和诊断 | 全部进入同一 AST/向量；未知或超限仍 fail-closed |
| 运维增强 | 更细的 backpressure、刷新配额、breaker 诊断、批量投递调优 | 不改变 freshness、状态机或事实所有权 |
| 更多语言 | 按第 1.3 节准入的新官方包 | 真实联合 conformance、发布/供应链/兼容矩阵通过；不得先以私有客户端上线 |
| 生态适配 | 官方 OTel、框架适配和 BFF 安全子集增强 | 不新增授权入口，不把 Node 密钥或 PEP 带入 Web |

审批增量只有在实现和真实平台联合验证后才可声明能力；之前 Manifest 的可激活性必须保持拒绝。v1.x 增量不得改变 SDK 1.0 的 fail-closed、同步 PEP、无正缓存、principal/execution 分离或 persist-before-ACK 约束。

### 13.3 延后与永久不支持

延后项包括跨区 active-active、复杂委托/capability 分发、可视化策略编排、额外语言和更丰富的诊断分析。延后不等于允许业务先自建生产替代实现；没有官方包和联合 conformance 时，业务不得绕过生产门禁。

永久不支持：standalone/可选 SDK、生产本地 Foundation 或授权 adapter、运行时模式切换、影子 IAM、双事实源、浏览器权威 PEP、浏览器保存 workload 私钥、远程 allow/deny 或 effect 替代本地 PEP、SDK 自建审计/Usage 事实库、测试 fixture 进入生产、第三方 exactly-once 承诺。任何“临时兼容”实现若改变这些边界，不得作为 1.x 发布内容。

### 13.4 审批能力的冻结与实现顺序

Wire Contract 第 9 章已冻结 Case、Grant、回调、操作摘要和错误语义，SDK 可先生成只读类型和 verifier 接口；但正式实现必须与 Manifest `required_features`/`required_capabilities`、Core 实际能力和 Flowable 可用性同时匹配。缺少任一条件时，Manifest 审核/激活门禁应明确拒绝或保持未激活，SDK 返回稳定 capability 错误，不允许静默降级、伪造 Grant/Permit 或把审批回调、Grant 当执行许可。

## 14. FS 工程工作包

### 14.1 工作包与依赖

以下工作包由官方 SDK 团队交付，依赖 Foundation Contract（FC）、Foundation Platform（FP）和对应业务的真实接入材料。包编号用于拆分和验收，不表示已经实现或通过。

| 工作包 | 依赖 | 交付物 | 退出条件 |
|---|---|---|---|
| `FS-00 契约消费与生成` | FC 冻结 schema/向量 | 两语言类型、JCS/JWS/digest 工具（含完整 ExecutionContext、ActionDescriptor/ManifestSet/RequestBinding、`approval-request-scope.v1` 与 `omni.foundation.semantic-headers.v1` 向量）、错误/事件枚举、生成漂移门禁 | schema hash 和生成物可复现；全部自摘要排除规则、完整 execution preimage、申请 scope 派生、RequestBinding/ManifestSet/semantic headers 跨语言逐字节一致；Envelope/AsyncContextRecord 不序列化派生 scope_digest；未知/不兼容 feature 缺省拒绝；无手写线模型 |
| `FS-01 Runtime 与 ports` | FS-00 | 配置校验、完整 `BootstrapTrustPin`、状态机、`effective_now` Clock、KeyProvider、SnapshotStore、ReplayStore、HttpTransport、关闭/取消基础 | bootstrap 失败无半实例；digest-only/缺 JWK pin 拒绝；离线重启不 ready；六状态和边界测试通过；close 无后台泄漏 |
| `FS-02 身份与 Context` | FS-01，真实 IdP | IdentityVerifier、单一 ActorAssertion execution_facts、验签后 assertion reference、完整 principal/execution 投影、AuthorizationScope、`ResourceFacts`、Envelope create/verify/attenuate、ReplayGuard、JWKS 信任 | PrincipalProjection 含 schema/contract_version；body issuer/JWS key/assertion digest/execution_facts 交叉一致；重复身份副本、自摘要和 reference 篡改拒绝；验签/受众/时间/请求绑定/scope 相等/机械缩权/ResourceFacts 摘要匹配与篡改拒绝向量通过；assertion reference 可唯一构造跨 hop FenceSource；resource selector/operation/payload/ResourceFacts 全等且 collection→instance 拒绝；所有受保护请求含 LOCAL_READ 消费 jti，PUBLIC 豁免；Envelope 不含原始凭证、派生 scope_digest 或 hint 依赖 |
| `FS-03 材料与本地 PEP` | FS-02，FP 快照接口 | 策略/信任/完整 IdentitySnapshot 与 `identity_snapshot_digest`、完整 RegistrationSnapshot、完整 `BootstrapTrustPin`、每次新 `PolicyAttestation`、防回滚、签名 effective risk、GLOBAL/tenant/caller 完整合成 bundle、compiler provenance、OrgUnitRecord、DataScope/Hook 校验 | 300/60 秒与 `valid_until` 等号边界、monotonic 回拨、重启在线 attestation、1001+ 撤销后的冷启动 tombstone 完整、回滚、跨 tenant 零泄漏、DENY 优先、OrgUnit 禁用拒绝、条件命中/不命中均不降低签名 effective category、AST `AND` 与 `ALL` 负例、AttestationRequest 闭合字段、compiler owner/revision/version/input digest 可验证、跨语言决策一致；普通快照接受不要求 IdentityFacts，具体 fresh action 必须另取 IdentityFacts |
| `FS-04 fresh facts 与审批门禁` | FS-03，FP fresh facts 接口 | 完整 `FreshFactsBundle` 客户端、`FenceAttestation`/`RegistrationFacts`、本地独立重算、FRESH 仅 fence、审批契约类型与能力门禁 | 撤销后零新 allow；Fence exact facts 绑定、manifest/workload 当前状态、FenceResponse 删除字段 schema 拒绝；审批能力未协商时 Manifest/PolicyBundle 不可激活 |
| `FS-04B 审批闭环（v1.x）` | FS-04、FS-05，真实 Flowable/Foundation | ApprovalClient、Case 完整幂等命名空间、目标 scope 保留与派生申请 scope、申请/执行分模、仅 CRITICAL 的第二次 fence 后 Permit 签发、只读 Permit 发现、消费后 Grant digest、专用逻辑幂等恢复、回调 verifier/inbox、PermitExecutor、PermitConsumptionStore 适配 | 同 tenant 不同 caller 的同 key Case 隔离且同 caller 同键同摘要返回原 Case；无 Grant 时目标 Envelope/FenceRequest scope 保留且派生 scope 仅用于本地 PEP，能创建 PENDING Case但不能执行；顺序为首次 fence→准备→第二次 fence→签发 Permit→CAS→发送；首次响应丢失按发现→新 EXECUTE fence→物理字段全变的专用逻辑幂等恢复原响应，通用 body 冲突不提前拦截且计数保持 1；EXHAUSTED + 有效匹配 Permit 可恢复，EXHAUSTED + 无/错误 Permit 拒绝；单 owner 仅在 provider 可验证同 permit_id 幂等时有界同键重试，非幂等/跨 owner/换 payload/换 Permit 重试拒绝；第二 Permit、旧 nonce、换 operation/scope、已发送/unknown 开始另一逻辑发送均拒绝 |
| `FS-05 审计、Usage 与 OTel` | FS-01，业务 outbox ports | outbox 批量签署/投递、inbox 适配、Usage 符号/更正链校验、官方 OTel 配置、redaction/drop 诊断 | 源事实失败阻断敏感动作；负 CHARGE 拒绝；REVERSAL 仅引用 CHARGE，ADJUSTMENT 可引用 CHARGE/先前 ADJUSTMENT，CHARGE→ADJUSTMENT→ADJUSTMENT 正向链及范围/顺序/循环负例通过；中央/Collector 故障不阻塞普通调用；drop 可观测 |
| `FS-06 HTTP/MCP/WS 适配` | FS-02、FS-05 | 官方 header/_meta/首帧注入与提取、请求原始字节绑定、外部输入剥离、`mapError` 对象存在性 | 三传输真实服务测试通过；客户端伪造 context 被剥离；对象级 403/404 不可区分；摘要字节一致 |
| `FS-07 联合 conformance` | FS-00–FS-06，真实 FP/Keycloak/Postgres/Collector | L0/L1/L2 运行器、真实组合报告、Python/TS 交叉结果 | 正负向量全通过；Principal/EffectiveActionDescriptor/PermitRequest/WorkloadRegistrationDescriptor 唯一 preimage、ActorAssertion execution_facts 与验签后 reference、Case 完整幂等命名空间、单 owner 幂等/非幂等发送重试、ActionInvocation 独立比较基准、ExecutionPermit 派生 scope_digest 不序列化、申请 scope 派生、Permit 发现后新 fence 恢复、collection→instance 拒绝、Envelope 派生 scope_digest 闭合 schema、Usage 追加更正链，以及 policy 合成/DENY/跨 tenant、OrgUnit 禁用、registration 撤销、ResourceFacts、compiler provenance、完整 root pin、semantic headers、AsyncContextRecord schema、FenceAttestation exact facts、单 permit、LOCAL_READ/PUBLIC 重放边界、跨实例 jti/nonce、FRESH 无 permit、主备策略内容变化和 scope 扩大覆盖；无 fake Foundation |
| `FS-08 包、供应链与兼容发布` | FS-00–FS-07 | 独立包、SBOM、签名、锁版、兼容矩阵、升级/回滚/弃用说明 | 生产制品无 fixture；矩阵内组合可安装；回滚不复活撤销或旧 allow |
| `FS-09 Web/BFF 安全子集` | FS-00、BFF 契约 | Web 类型、BFF session client、permission hint、mapError、trace 关联 | 包依赖图无 Node/PEP/私钥；hint 篡改不影响 API 授权；对象级错误统一 not_found |
| `FS-10 SDK 1.0 GA 与业务接入` | FS-01–FS-09（不含 FS-04B），FP Core GA 候选 | 1.0 制品、接入指南、业务验收清单、兼容矩阵和证据包 | 真实业务纵切通过；Manifest 当前 digest accepted 且完整 RegistrationSnapshot/PolicyAttestation 证明适用 manifest/workload 当前 ACTIVE，RegistrationFacts 只在具体 fresh action 验证；effective risk/required capabilities 精确匹配；全部安全向量均有跨语言证据；声明 `CRITICAL_APPROVAL` 或本地提升审批的版本须转入 FS-04B/完整 v1 放行 |

`FS-05` 的审计/Usage 投递与 `FS-04B` 的审批 inbox 只实现通用 port 和契约逻辑；业务表、业务事务和业务 ACL 的适配由各业务仓库交付，不进入 SDK 生产默认实现。

### 14.2 可实施切分

第一纵切（可最先联调）：`FS-00` + `FS-01` + `FS-02` 的最小 bootstrap、root pin、IdentityVerifier、principal/execution 投影、Context verify/scope 校验和 HTTP binding，接入真实 Keycloak/Foundation，只验证身份与上下文，不宣称授权完成。

第二纵切：`FS-03` 的受控 read 路径，验证在线 attestation、`effective_now`、签名快照、RBAC principal selector、本地 PEP、DataScope 输出和 300 秒边界；同时跑 Python/TS 同一向量，禁止只在一个语言修语义。

第三纵切：`FS-01` 的 LOCAL_WRITE 事务 port、`FS-05` 的审计/Usage outbox 和 `FS-06` 的 HTTP 适配，验证敏感副作用前本地审计持久化、幂等与中央故障解耦。此纵切不得以内存 outbox 代替生产 port。

第四纵切：`FS-04` 的完整 `FreshFactsBundle` 验签与本地独立重算，再加 `FS-06` 的 MCP/WS，验证撤销、超时、无正缓存和传输绑定。`FS-04B` 的审批/permit 实现独立排在能力契约、真实回调和 `FS-04` 之后，不阻塞 1.0 的 fresh 门禁。

第五纵切：`FS-07` + `FS-08` 的跨语言、真实组件、升级/回滚、供应链和故障矩阵；`FS-09` 与 `FS-10` 只在必要依赖完成后收口。各包可并行开发，但真实联合验收不能提前。

### 14.3 交付约束

每个工作包必须提交：公共 API 变更说明、线字段引用位置、正负向量、真实组件测试、失败/取消测试、可观测指标和回滚边界。测试不得只证明成功路径；必须覆盖错误配置、wall/monotonic 回拨、重启、LOCAL_READ 与 PUBLIC 的重放边界、跨实例 jti/nonce、scope 扩大、collection→instance、完整 execution preimage/assertion reference、申请 scope 派生、Permit 首次响应丢失后的发现与新 fence 恢复、完整策略合成与跨 tenant 泄漏、OrgUnit 禁用、registration 撤销、ResourceFacts 篡改、compiler provenance、semantic headers、Envelope/AsyncContextRecord 无派生 scope_digest 字段、FenceAttestation exact facts、FRESH 无 permit、单 operation 单 permit、未发送 permit 复用、已开始/unknown 拒绝新 permit、Usage 追加更正链、主备策略内容变化、撤销、队列满、deadline、关闭竞态、版本不兼容和测试替身禁用。缺少证据的工作包保持未完成，不以代码合并或文档描述替代退出条件。

## 15. 待实测与验收证据

### 15.1 证据状态与边界

本章全部是待实测目标和验收方法，不表示任何性能、安全、互操作或灾备已经通过。未完成真实测试前，SDK 只能标记为候选，不得对外宣称“兼容”“生产就绪”“安全通过”或“高可用”。

S04 当前局部 L0 支持面是：使用注入 trust view 验证 ContextEnvelope/AsyncContextRecord 的 Ed25519 JWS；用 `VerifiedAuthorizationScope` provenance seal 绑定 ActionInvocation；分离 Async 纯验证与 current actor restore，并双向检查 session/delegation/assertion presence；按结构路径精确豁免 `authorization_scope`/`token_id_digest` 并拒绝 extension/同名 header 绕过；保持 HTTPBody raw 私有、Python 仅用模块私有 WeakKeyDictionary 按对象身份登记 verified registry，registry 只存私有 bytes，实例不保存 security snapshot，反射、替换公开字段或 re-copy 不能伪造 provenance，并把 content type 限制为 256 字符；把 NumericDate 转换溢出稳定映射为 `invalid_request`。同时验证 actor/execution、ResourceFacts、原始 body 与 semantic headers 的请求绑定、机械缩权、Replay/Nonce owner 分离及 `LOCAL_READ` 消费 jti。共享 audience 的 multi-tenant/caller mapping 仍为 UNCOVERED。内存 store、test-only trust 与示例只用于 test/conformance，不表示生产 TrustBundle、当前 workload key/registration 状态、HTTP/MCP/WS 适配、持久 Replay/Nonce、Policy、Trust、Fence、Grant/Permit 或真实 Core 互操作已交付。

S05-04 的 SDK 支持面是累计十四项 public runtime：S05-02 的六项有界 AST/DataScope（`data_scope_compile`、`data_scope_digest`、`data_scope_validate`、`hook_expression_validate`、`policy_expr_validate`、`policy_scope_validate`）、S05-03 的四项 RBAC source/provenance 摘要（`policy_source_digest`、`policy_composition_digest`、`policy_rbac_inputs_digest`、`policy_rbac_compile`）与 S05-04 的四项 fragment/bundle/typed validation proof（`policy_fragment_digest`、`policy_bundle_compile`、`policy_bundle_self_validate`、`policy_bundle_provenance_validate`）。Contract/Python 从 package root 导出唯一 `execute_policy_operation(raw_bytes)`，TypeScript 导出唯一 `executePolicyOperation(rawBytes)`；三者从同一 catalog `stage_allowlists["S05-04"]` 精确派生这十四项。generated branch、callable dispatcher 与 manifest allowlist 必须同时等于这十四项 operation；runnable case 是独立的 stage-owned case 集合，不按 operation allowlist 计数；operation 同名 helper 保持模块私有，4 个未来 operation 和旧 `policy_bundle_validate` 没有 stub、alias、固定错误 route 或 decoded-object 宽入口。`--stage S05-02` 仍按六项运行且结果不变。

S05-03 的四个 operation 共用同一 raw-byte dispatcher、聚合预算与错误优先级：`policy_source_digest` 以 `{permission,role_binding,role_definition,scope}`（ROLE_BINDING）或 `{direct_rule,scope}`（DIRECT）为 preimage，domain `omni.foundation.policy-source.v1`；`policy_composition_digest` 要求依赖按 GLOBAL→TENANT→CALLER 严格排序且只含目标 scope 可用依赖，preimage 为 `{policy_dependencies,rbac_compiler_owner,rbac_compiler_revision,rbac_compiler_version,scope}`；`policy_rbac_inputs_digest` 对按 scope 秩排序的 `[{scope,role_definitions,role_bindings}]` 以 `omni.foundation.policy-rbac-inputs.v1` 摘要并保留 inactive 历史；`policy_rbac_compile` 是唯一要求 `effective_now` 的 S05-03 operation，只编译 ACTIVE 且时间有效的 binding×permission，`rule_id` 由 `omni.foundation.rbac-rule-id.v1` 域摘要派生，`source_digest` 与 standalone source digest 共用 preimage，输出 fragment 以 `omni.foundation.policy-fragment.v1` 摘要。role/binding 跨 scope、permission 非成员、role 不存在与 digest preimage 篡改为 `integrity_error`；scope key 不一致、union 形状、ACTIVE binding 的 stale revision、重复/冲突元素、依赖乱序与缺 `effective_now` 为 `invalid_request`。work units 对所有 operation 统一为 `json_nodes + policy_expr_nodes + 2*rule_count + 2*effective_action_count + relation_edge_count`，其中 rule/effective-action/relation-edge 为请求形状的结构计数（S05-02 六项均为 0；S05-04 的 relation_edge_count 为 dependencies、rule actions、manifest_actions、permissions 与 bindings×permissions 之和，policy_expr_nodes 只计 fragment/bundle 规则 conditions 内的表达式节点）。

S05-04 的四个 operation 共用同一 raw-byte dispatcher、聚合预算与错误优先级：`policy_fragment_digest` 对规范化后的 `{scope,policy_revision,rules,effective_actions}` 以 `omni.foundation.policy-fragment.v1` 摘要；`policy_bundle_compile` 要求 fragments、policy_dependencies 与 rbac_inputs 一一对应且 fragment/dependency/per-scope rbac_input digest 精确一致，descriptor 在合并前重算自身 digest，输出 bundle 的 `content_digest` 以 `omni.foundation.policy-bundle.v1` 对去除 `content_digest/content_signatures` 的完整 bundle 计算；`policy_bundle_self_validate` 只接收 bundle，成功结果固定 `proof_kind="SELF_ONLY"`、`provenance_proof=null`、digest 为 content digest；`policy_bundle_provenance_validate` 接收完整 PolicyBundleValidationContext，成功结果 `proof_kind="PROVENANCE"` 并携带完整 `PolicyProvenanceProof`，其 `proof_digest` 以 `omni.foundation.policy-provenance-proof.v1` 域覆盖 proof 去 digest 的 body。self 与 provenance 结果类型互斥，均不输出 ALLOW、Grant、Permit 或执行证明；`effective_now` 只属于 compile 与 provenance validate（缺失 `invalid_request`，过期或等号边界 `snapshot_stale`）。feature 名称以 generated catalog.features 为唯一权威：未知名称在任何语义求值前为 `invalid_request`；catalog 现登记 approval-grant-v1、policy-ast-v1、policy-rbac-v1、resource-attributes-v1、resource-instance-digest-v1，规则 `required_features` 必须与按规则语义推导的集合精确相等。三端为 `ROLE_BINDING` 规则推导 `policy-rbac-v1`，并在 `conditions` 或 `data_scope` 不为 null 时推导 `policy-ast-v1`；三端 S05-03 编译器与 S05-04 闭合检查现共用同一来源推导，为 `ROLE_BINDING` 合并 markers、DataScope `required_features` 以及 `conditions` 与 `data_scope.expression` 中 `RESOURCE_ATTRIBUTE`/`RESOURCE_INSTANCE` 推导出的来源 feature，去重并排序；因此编译产出的 ROLE_BINDING 规则可以通过 S05-04 operation 的闭合检查；此前这类规则以 `integrity_error`（rule required_features do not match the rule semantics）失败闭合。`DIRECT` 规则不推导这两个 marker，声明任一项即破坏闭合。test-only `reference_evaluator.py` 同步同一 marker 推导。S05-04 产品 oracle 中 14 条此前以 DIRECT 规则请求“接管”冻结向量 id 的 case 已回退为真实冻结向量：原地改写这 14 条 case 绑定的 `.public` fixture 为冻结 input 的公共 request 形式，不新增 fixture，fixture ID 与 511 计数不变，期望改为冻结 golden，其中 `policy.bundle.reject-resource-types-unknown` 的冻结 golden 经裁决更新为 `invalid_request`；`policy.bundle.reject-unknown-feature` 仍携带 `future-unsafe-v1` 并以 `invalid_request` 拒绝。

S05-05 的 SDK 支持面是累计十八项 public runtime：在 S05-02 的六项、S05-03 的四项与 S05-04 的四项之上新增 `authorization_data_scope_validate`、`delegation_constraints_validate`、`policy_decision` 与 `policy_head_validate`。Contract/Python 的唯一 `execute_policy_operation(raw_bytes)` 与 TypeScript 的唯一 `executePolicyOperation(rawBytes)` 都从 catalog `stage_allowlists["S05-06"]` 精确派生这十八项（S05-05 与 S05-06 的 allowlist 是同一组十八项）；generated branch、callable dispatcher 与 manifest allowlist 必须同时等于这十八项 operation；runnable case 是独立的 stage-owned case 集合，S05-06 原样复用累计 314 条（296 条公开请求 + 18 条 harness 控制），fixture 索引为 534 条，均不按 operation allowlist 计数，`future_operation_count=0`，不存在第 19 个路由、alias、stub 或兼容层，operation 同名 helper 保持模块私有。catalog `policy_operation_inventory` 中这四项的 `uncovered` 为空；真实 Policy 服务、生产部署与 E2E 不属于 S05-05 验收范围。

`authorization_data_scope_validate` 按 Wire registry 的 rank 语义映射：纯 schema、缺字段、字段类型或请求形状错误先落在更早的 `invalid_request`；`effective_action` 自摘要、action/resource_type 三方一致、selector/实例绑定、DataScope 配对与摘要、field projection 配对及 `fields ⊆ declared_fields` 等跨对象关系失败为 rank 6 `integrity_error`，不返回 `context_mismatch`；`effective_freshness_class` 低于 `effective_action.effective_category`，或 `effective_action.effective_category == CRITICAL_APPROVAL` 而 `value.approval_required == false` 为 rank 11 `AUTHORIZATION_WIDENING` → `forbidden`（rejected、零副作用）。registry 中的 `CROSS_SCOPE_SOURCE` 与 `AUTHORIZATION_WIDENING` 都必须可达，`forbidden` 不能成为死分支。该 operation 与既有 ContextEnvelope 同类输入的错误码差异是新 operation 的 registry 语义，不是兼容层；既有 `attenuate_authorization_scope` 不修改，新 operation 与它的语义差异写入设计 supersession。

`delegation_constraints_validate` 按 D1-A 钉死比较范围：key 集是四个参与表达式的属性引用名并集，即 `data_scope.expression`、`parent_data_scope.expression`（存在时）、`resource_constraints`（非 null 时）与 `parent_resource_constraints`（非 null 时）。引用但未在 `resource_attribute_type_map` 声明为 rank 3–5 `invalid_request`，三端可观察错误码必须是 `invalid_request`；声明但未被任何参与表达式引用（extra）为 rank 6 `integrity_error`，且必须先于 rank 7 与 rank 8，落地位置紧接 missing 与 data_scope/data_scope_digest 配对检查之后、DataScope 关系校验之前，三端与参考求值器使用同一顺序。时间窗 `not_before` 与 `expires_at` 可选、`effective_now` 必填：`effective_now` 严格早于 `not_before` 或等于/晚于 `expires_at` 为 rank 10 `snapshot_stale`，`not_before > expires_at` 为 `invalid_request`，两字段同时缺省则不触发时间谓词，不引入 wall-clock 依赖。`resource_constraints` 按 §5.1.2 DataScope 式 AND-root 结构收窄：父为 null 时子为任意合法表达式；父非 null 时子必须与父规范相等，或子根为 `AND` 且恰含一个与父规范相等的成员、其余参数为合法谓词；禁止 OR 包裹与否定父级；AND-root 分支下子 DataScope 除 `scope_id` 与 `scope_digest` 外的非表达式字段必须与父相等（fail-closed）。`parent_resource_constraints` 缺失或为 null 时同样参与判定，不得跳过。其余情况为 rank 11 `forbidden`。

`policy_decision` 的 feature 派生闭包采用 B1-B：bundle、rule 与 DataScope 声明的每个 feature 名必须属于 catalog `features`（否则 `invalid_request`），并对每条规则的 conditions 与非 null `data_scope.expression` 重新派生所需 feature，要求 `declared ⊇ derived`，任一派生 feature 未声明为 rank 8 `integrity_error`（rejected、零副作用），声明多于派生仍合法。rank 9 采用 B2-A 的 DataScope provenance：每条非 null `rule.data_scope.policy_revision` 必须等于 `bundle.policy_revision`，否则 rank 9 `revision_conflict`。多条命中 ALLOW 的 `field_projection` 按 B3-A 取交集：`null` 表示不限制，全部为 null 时 subject 的 `field_projection` 为 null，否则忽略 null 并对所有非 null `fields` 取集合交集、按 canonical bytes 排序去重，交集为空为 `{"fields": []}` 而不是 DENY error；`data_scopes` 按集合语义规范化后按 canonical bytes 排序去重，不同元素不合并、不丢弃。`authorization_baseline` 存在时按 addendum-3 的候选 A 取有效授权（action/resource_type 取自 `environment.request`，data_scope 与 field_projection 取自命中的 ALLOW 规则并逐条比较，category 取自目标 `effective_actions[].effective_category`，有效期终点为 `min(bundle.valid_until, rule.expires_at)`），按 action、resource_type、data_scope、field_projection 与有效期五维与基线比较，任一维扩大为 rank 11 `forbidden`（rejected、零副作用）；无 ALLOW 命中视为空集，不触发 rank 11；category 与 approval_required 不参与 `policy_decision` 的 rank 11。

D3-B 的求值预算口径：instruction 或 duration 超限时立即停止继续求值，不得返回部分 ALLOW；但必须以超限前已收集的匹配完成 rank 11 `AUTHORIZATION_WIDENING` 判定——存在 ALLOW 命中且其有效授权相对 baseline 扩大为 rank 11 `forbidden`，否则为 rank 12 `RUNTIME_EVALUATION_ERROR`（`DENY`、accepted_decision）。rank 11 不得因预算超限被跳过，机器 error precedence 固定 rank 11 先于 rank 12；duration 超限在完整求值后才发现时匹配已完整，rank 11 按完整匹配判定。Wire §7.3「运行期任何超限立即 `DENY`，不能截断表达式、跳过规则或返回部分结果」的解释边界是：不得产生部分 ALLOW、不得为给出 allow 而截断表达式；rank 11 使用已收集匹配判定不属于「跳过规则以返回部分结果」。

`policy_head_validate` 采用「同 revision 全等幂等，否则严格 +1」：`previous=null` 时不施加 head 转移约束并继续全部独立校验；`value.head_revision == previous.head_revision` 时按各自 schema 规范化后做完整 canonical equality（scope、policy_revision、content_digest、composition_digest、compiler owner/version/revision、policy_dependencies、revocation_cursor、updated_at、head_digest、head_signatures 及 schema/contract_version，数组按各自 `x-unordered`/canonical 规则规范化后比较），全部相等视为幂等重放并继续独立校验，任一字段不同为 rank 9 `revision_conflict`；`value.head_revision == previous.head_revision + 1` 允许并继续 scope、policy revision、content digest、checkpoint、compiler、dependencies、revocation cursor 等既有单调与绑定校验；回退或跳级为 rank 9 `revision_conflict`。

D2-C 的 work units：`policy_head_validate` 的 `rule_count = len(bundle.rules)`（bundle 存在，否则 0）、`effective_action_count = len(bundle.effective_actions)`（bundle 存在，否则 0）、`relation_edge_count = len(value.policy_dependencies) + (previous 存在时) len(previous.policy_dependencies) + (checkpoint 存在时) len(checkpoint.policy_dependencies)`，`bundle.policy_dependencies` 不单独计入（它必须与 value 的逐元素相等，比较工作量已由 value 的边数约束，bundle 的贡献体现在 rule_count 与 effective_action_count）；`authorization_data_scope_validate` 与 `delegation_constraints_validate` 的三项均为 0。本阶段不新增 budget fixture，三端 work_units 一致性用现有 S05-05 请求复算自验。

S05-05 的必选 case 集为 `delegation_constraints_validate` 13 条、`policy_decision` 32 条、`authorization_data_scope_validate` 7 条与 `policy_head_validate` 8 条；stage-owned case 累计 314 条，fixture 索引 534 条，budget case 16 条。`injected_runtime_fault` 的注入点从 S05-05 起位于 rank 11 求值之后，fault 可以是结构化对象以表达「扩大结果」；Contract、Python SDK 与 TypeScript SDK 的公开入口均不读取共享、模块级或全局故障状态，也不暴露故障注入参数；Contract 与 Python SDK 使用仅接收显式逐实例回调、无共享状态的内部 `create_policy_operation_dispatcher` seam 且不从 package root 导出，oracle 故障仅由不随 wheel/sdist 发布的 test-only `conformance/policy/oracle/test_only_policy_fault.py` 按调用传入；TypeScript 在 `sdks/typescript/src/policy.ts` 的 `createPolicyOperationDispatcher` 上保留 rank-11 之后的显式注入点且不从 `index.ts` 导出，既有字符串 fault 继续走不进入 npm 包的 `sdks/typescript/src/test-only-policy-fault.ts`，package-root 不可访问断言与 S05-04 字符串 fault 回归不变。

S05-06 的 SDK 支持面与 S05-05 相同：累计十八项 public runtime 不变，三端 `CURRENT_STAGE` 推进到 `S05-06`，dispatcher 仍从 `stage_allowlists["S05-06"]` 精确派生这十八项，S05-06 不新增 operation、不改 Wire、不改生成物。S05-06 拥有 0 条新 case 并原样重跑前序阶段累计 314 条 stage-owned case，fixture 索引仍为 534 条，budget case 仍为 16 条；`case-manifest.json` 的 `stage` 与 runner 的阶段映射同步推进到 `S05-06`。发布制品侧的覆盖由 `conformance/isolation.py` 的制品级 oracle 承担：Python wheel、Python sdist 与 TS tarball 在隔离安装后各自执行同一批 296 条公开请求 case 并与 case 预期逐条比对，其余 18 条依赖 harness 注入控制（deadline 时钟、命名 runtime fault、预算测量）的 case 仍只由源码级 oracle 覆盖并被显式登记。真实 Policy 服务、生产部署与 E2E 仍不属于 S05-06 验收范围。

`data_scope_validate` 的 request 固定为顶层闭合 `{operation,value,resource_attribute_type_map}`。type map 始终必填，key 集精确等于实际出现的 `RESOURCE_ATTRIBUTE.name`；成功 canonical DataScope 且 digest 为内嵌 `scope_digest`。PolicyExpr/DataScope 分别执行 256/128 nodes、16/8 depth、64/32 fanout、64/32 属性引用的局部上界，并共享 65,536/32,768 canonical-byte、1,048,576 request-byte、8,192 JSON-node、16,384 work-unit 与 50 ms deadline。instruction 预算 4,096/2,048 在三端使用同一公式：`op` 节点计 2+len(args)+Σ子节点，`STRING_SET` 字面量计 1+len(value)，其他节点计 1；调用方原序（strict）与 normalized 表达式均须在上限内，exact-limit 接受、limit+1 拒绝。`AND`/`OR` 的每个参数先递归规范化，再以规范化副本的完整 canonical JCS bytes 作为排序与唯一性依据；调用方必须已按该键升序且唯一。接收方验证并拒绝未排序、重复、额外标记、未知或非法结构，不自动重排或去重。`STRING_SET` 是无序集合，规范化时按完整元素 canonical bytes 排序，但重复或类型错误仍拒绝。

`policy_expr_validate` 与 `hook_expression_validate` 不带属性类型映射，因此其 `RESOURCE_ATTRIBUTE.name` 只能在结构与算子维度作为受限未绑定操作数：三端共用逐槽位签名算法，按算子的 generated signature table 枚举兼容签名，仅当恰好一个签名兼容时接受（`IN(unbound,unbound)` 唯一对应 STRING/STRING_SET；`CONTAINS(unbound,STRING)` 二义拒绝；多个 UNBOUND 同样按唯一签名判定）；普通类型 mismatch 继续拒绝。DataScope validate/digest/compile 必须用精确 mapping 解析实际属性类型，不得借用该通配。`required_features`/`available_features` 的成员校验只读取 generated `catalog.features`（S05-02 起包含 `resource-attributes-v1`；Wire 机器块登记 `policy-ast-v1` 与 `policy-rbac-v1` 后同时包含这两个名称），SDK 不得维护私有 feature allowlist；未登记名称在任何 source/type-map/digest 关系工作之前返回 `invalid_request`。

接受结果 `suppressed_effects=[]`；拒绝结果 canonical/digest/proof/decision 全空、`matched_rule_ids=[]`、固定五项 suppressed effects，实际 `side_effects=[]`。raw 拒绝路径无法可靠确定 operation identity，或 identity 不在 operation inventory 时，三端统一返回 `operation="unknown"` 的 result 侧哨兵（仅 `invalid_request`、结果字段全空、五项 suppressed effects），不 route、不执行语义；identity 由三端相同的 raw-prefix 单调单遍扫描确定（首个顶层 `operation` string；BOM、非法 UTF-8、非 string 值或无法跳过的畸形前置值均视为不可确定）。`unknown` 由 generator 物化为 `PolicyOperationResult.$defs/UnknownResult`，不出现在 request、inventory、registry 或 stage allowlist 中，不新增 feature、不升级 minor；禁止空 operation 或任何 schema 外结果。S05-03 不提供真实 Policy service/store、SQL/query executor、PEP/Decision、bundle/head/authorization 或生产互操作；这些路径仍由后续阶段和真实组件验收承接。

S05 源码树 Policy oracle 的零副作用结论现在同时依赖 OS sandbox、运行时 trap 与静态 import guard，三者承担不同边界。`run-policy-oracle.sh` 在运行每个 case 前验证 OS sandbox，并把 Contract、Python 与 TypeScript 的实际 public dispatcher（包括 observed runner）全部放入其中；npm/uv 准备虽可在宿主完成，最终 dispatcher 不允许非沙箱 fallback。每个 sandboxed 子进程从独立 session 启动，以 `close_fds=True` 关闭继承文件描述符，并在没有 dispatcher payload 时使用 `/dev/null` stdin。macOS 使用系统 `sandbox-exec` Seatbelt 默认拒绝策略，不授予 blanket `mach-lookup`，仅允许 `signal (target self)`，因此外部 signal 不能送达宿主父进程而 self-signal 仍可用。Linux 使用固定的 `bubblewrap=0.9.0-1build1` 和只读宿主挂载，按权限模式隔离 user/PID/IPC/UTS/cgroup namespace。CI 在非 `nosuid` 挂载上使用 root-owned 4755 setuid bubblewrap，使 hosted runner 的 namespace setup 不依赖 unprivileged-userns 策略；bwrap 完成 setup 后 dispatcher 必须回到调用者的非 root UID，且 preflight 从 `/proc/self/status` 强制四项 UID 全非 0、`CapInh/CapPrm/CapEff/CapBnd/CapAmb` 全为 0。普通 0755 bubblewrap 在 unprivileged userns 可用时继续受支持，并显式使用 `--unshare-user`/`--disable-userns`。两种模式中 seccomp 都拒绝 `unshare`、`setns` 和任何携带 `CLONE_NEWUSER` 的 `clone`，因此 dispatcher 不能重新进入 user namespace；它还拒绝 `fork`/`vfork` 与非线程 `clone`。

Linux 有意共享宿主 network namespace：bubblewrap 0.9 在新建 network namespace 时会自动配置 loopback，而 hosted runner 可能以 `RTM_NEWADDR/EPERM` 拒绝；因此报告把 `network_boundary` 固定为 `seccomp`。seccomp 拒绝 `socket`/`connect`/`bind`/`listen`/`accept*`/`send*`/`recv*`，覆盖 IP、路径与 abstract `AF_UNIX`，仅保留只能连接同进程端点的 `socketpair`。io_uring 可由 ring worker 在不调用经典 socket syscall 的情况下执行 socket/connect，因此在 x86_64/aarch64 上还必须拒绝 `io_uring_setup`/`io_uring_enter`/`io_uring_register`（425/426/427），使共享 host network namespace 下不存在这条旁路。`clone3` 返回 `ENOSYS` 供 libc 回退，`CLONE_THREAD` 保持允许，因此 `worker_threads` 即使创建线程也仍处于同一只读、无网络隔离域。报告同时记录 Linux `namespace_privilege` 为 `setuid-root`、`root` 或 `unprivileged-userns`；工具、所需 namespace/userns/seccomp 不可用、setuid owner/mode 不安全或 UID/capability 断言失败时，命令必须在 case 前非零。

现有运行时 trap 保留为 defense in depth：Python audit hook 与 TypeScript worker 继续记录各自覆盖的写入和网络/进程事件并把命中注入 actual 结果；其未覆盖的 Python `ctypes`/libc、`libc.system`、`os.utime`/`chown`，以及 Node `process.binding('fs')`、回调式 `fs.mkdir/rename/chmod/utimes/chown`、`child_process` 和 `worker_threads` 均由 OS sandbox 独立阻止。`conformance/tests/test_policy_os_isolation.py` 以无沙箱正控和沙箱负控证明 mutation 本身有效、文件与 loopback 网络哨兵不变、路径及 abstract Unix socket 不能跨域、外部 signal 不达父进程且 self-signal 正常，并证明越界过程不能派生。Linux test-only `liburing` 回归必须让无沙箱正控通过 `IORING_OP_SOCKET`、`CONNECT` 与 `write` 向 listener 发送 `ESCAPED`，而 runner sandbox 的负控在 ring setup 以 `EPERM`/`ENOSYS` 失败且 listener 零连接/数据；`cc` 或 `liburing-dev=2.5-1build1` 缺失时测试失败。oracle 报告以 `execution_isolation.status=ENFORCED` 及机制、内核/工具版本和 filesystem/network/process 限制给出机器可判证据；真实 Policy service/store、外部网络、业务副作用与完整 L2/L3 仍不属于该结论。

静态 import 闭包 guard `conformance/tests/test_policy_import_guard.py` 继续以 AST/TS lexer 拒绝静态可达的禁用能力，并跟随绝对包子模块、alias 与 re-export；无法解析为项目文件的 `from . import <name>` fail-closed。它只检查静态 import/export/require/`import()`，不检测 computed module names、`importlib`、原生调用或 `process.binding`；这些路径由 OS sandbox 包含，不能由静态 guard 的存在推断已排除。

所有 raw-byte parser 必须在 schema 之前拒绝重复成员、leading UTF-8 BOM、非法 UTF-8/Unicode，以及解析后 IEEE-754 double 非有限或绝对值超过 RFC 8785 safe integer `9007199254740991` 的 JSON number（不按 token 是否为整数判断）。operation registry 的 predicate 列表只能按其项在 global `error_precedence` 中的 rank 排序；不得由各实现临时重排。

| 类别 | 待实测内容 | 目标/通过条件 | 失败判据 |
|---|---|---|---|
| 本地性能 | Python/TypeScript 纯同步 PEP 附加 p99、策略/DataScope 复杂度、内存上界 | 参考平台初始目标 p99≤5ms，按语言和策略形状分别报告；无正缓存时内存稳定 | 平均值代替 p99；测试含业务查询/外部副作用；连续负载内存无界 |
| 启动与刷新 | bootstrap、完整 `BootstrapTrustPin`/最低 trust revision、首次 material 获取、无业务 actor/operation 的 readiness、重启在线 attestation、正常 root proof 链轮换、刷新→99% 在线实例收敛、singleflight | 完整 pin 自洽且不匹配/自签测试根拒绝；有效完整 IdentitySnapshot+RegistrationSnapshot+PolicyAttestation 即可 readiness，IdentityFacts/RegistrationFacts 仅具体 fresh action 需要；正常链轮换可接受、旧根泄露仅在线轮换拒绝；重启无在线 attestation 不 ready；每次刷新有新 `PolicyAttestation`；同 revision 不续期 | 复用旧 attestation、离线重启放行、必须虚构 FenceRequest/IdentityFacts 才能 ready、缺完整 IdentitySnapshot/identity_snapshot_digest/coverage 仍 ready、把 RegistrationFacts 当启动输入、正常/应急轮换混用、只改本地时间、trust revision 回退、响应自选 root key、事件丢失后不收敛、刷新风暴 |
| 信封与密码学 | JCS/digest 吞吐、完整 principal/execution preimage、assertion reference、AuthorizationScope/`ResourceFacts` 绑定、Ed25519 签名/验签、5.1/5.2 绑定、`semantic-headers.v1` 向量、跨语言字节一致 | 所有向量逐字节一致；修改 extension/assertion reference 必须改变 execution digest；跨 hop assertion reference 全等且当前 TrustBundle 有效；无原始凭证或 hint 依赖；ResourceFacts 摘要等于 `resource_attribute_digest`；Envelope 额外 scope_digest 字段拒绝；跨 hop 只机械缩权且 resource selector/operation/payload/ResourceFacts 全等 | 任一语言 digest 不同、使用 execution 旧子集、principal 混入 session/delegation、assertion reference 来自 hint/列表猜测、collection→instance 成功、ResourceFacts 来自 hint 或篡改、semantic headers domain 不一致、scope 扩大、未知 alg 被接受、请求绑定可替换 |
| 取消与背压 | connect/read/write/pool/total 边界、HTTP/MCP/WS 取消、队列高水位、close | 无泄漏任务/连接/定时器；超时后无新尝试；背压快速拒绝且不丢源审计 | 内存/连接无界、取消失败仍执行副作用、close 后仍授权 |
| 安全攻击 | IDOR、token confusion、`jku/x5u`、伪造/重放 Envelope、execution 摘要子集或 assertion reference 篡改、collection→instance、LOCAL_READ 跨实例重复 jti、nonce 重放、委托扩权、快照回滚、fence 重放、回调重放、hint 篡改、OrgUnit 禁用、MANIFEST/WORKLOAD/MICROFRONTEND 撤销、ResourceFacts 篡改、同 operation 第二 permit | 全部 fail-closed；跨 tenant/caller/principal 零放行；禁用 OrgUnit 后 ORG_UNIT_ID 零放行；action 对应 manifest/workload 撤销后 fresh 零放行；view 撤销后 Portal 零加载且 API 结果不变；ResourceFacts 篡改与 collection→instance 零放行；同 operation 第二 permit 拒绝；所有受保护请求（含 LOCAL_READ）跨实例/重启后旧 jti/nonce 不复活，PUBLIC_NONSECURITY 按定义豁免 | 任一攻击向量产生受保护数据或副作用；LOCAL_READ 跳过 ReplayStore；内存去重；错误泄露存在性/策略 |
| freshness/撤销/时钟 | `age>=max_stale`、`effective_now>=valid_until`、wall/monotonic 回拨、重启、同 revision 新签、撤销与二次复核 | 等号及之后零本地 allow；回拨不延长窗口；monotonic 回拨 fail-closed；重启必须在线重证；primary 提交后新的 fresh/approval 类本地 allow 为零 | 多一个 tick、缓存或后端副本越过撤销、单调回拨被钳制、离线重启放行、审批历史放行 |
| fresh/fence | 完整签名 PolicyBundle/`FenceAttestation`/IdentityFacts+OrgUnitRecord/RegistrationFacts/Grant/Permit/fence_epoch；exact `identity_facts_digest`/`registration_facts_digest`；本地独立重算；FRESH 不申请 permit；主备策略内容变化 | 无当前内容 fail-closed；FenceAttestation exact facts 不匹配拒绝；不要求重算完整 identity_snapshot_digest；FenceResponse 出现 effect/deny_code/matched_rule_ids 即 schema 拒绝；primary/backup 不一致时拒绝或使用可证明当前内容 | 只靠 revision/effect 放行、FenceAttestation 复用或错绑 facts、要求完整 snapshot digest 导致误拒、容忍删除字段、用旧快照补齐、缺 Grant/Permit 执行 |
| 审批与 permit（OA 启用时） | 回调验签、先持久后 ACK、重复/乱序/撤回、自批 principal_digest、Case tenant/caller/operation/key 幂等、v1 `max_uses=1`、同 operation 第二 permit、未发送沿用原 permit、CAS `SEND_STARTED`、provider 超时/幂等能力 | 重放不重复 Grant/副作用；每个 operation 只有一个可发送 permit 和一个 owner/逻辑发送流程；仅 provider 可验证同 permit_id 幂等时允许同 owner 有界同键传输重试且 Grant 计数不变；第二 Permit、非幂等自动二次发送、跨 owner/payload 重试和已开始/unknown 开始另一逻辑发送均拒绝；能力缺失 Manifest/PolicyBundle 不激活 | 验签即 ACK、内存去重、跨 caller Case 误命中、同一 operation 多 permit、同一 permit 无幂等二次发送、已开始后换 owner/permit 重发、未 CAS 即发送、历史批准替代当前 PEP |
| 审批申请与 Permit 恢复 | 目标 Envelope/FenceRequest 保留原 scope、完整 ApprovalOperation、派生 scope 仅作本地 PEP 基准、`EXECUTE` 两次 fence 后签发、EXHAUSTED 状态、消费后 grant_digest、首次响应任何字节到达前丢失后的恢复 | 有申请权限可创建 PENDING Case 但不能执行；只读发现不扣次/不签 Permit/不替代 fence；物理 nonce/request_id/grant_digest/fence_proof 全变时专用 logical_operation_digest 仍返回原响应且计数保持 1 | FenceRequest 只给派生 scope、A→B attenuate、申请模式直接执行；通用同键异体中间件提前 409；发现接口扣次/签第二 Permit/直接发送；EXHAUSTED + 无/错误 Permit 放行；第二 Permit；旧 nonce、换 operation/scope、换键恢复成功 |
| 错误与 Usage | 对象级 403/404/跨 tenant 一致性、Web mapError、CHARGE/REVERSAL/ADJUSTMENT 符号和引用类型、CHARGE C→ADJUSTMENT A1→ADJUSTMENT A2、迟到/重复更正 | 无权/不存在/跨 tenant 统一 404；负 CHARGE 拒绝；REVERSAL 仅引用 CHARGE；ADJUSTMENT 可引用 CHARGE/先前 ADJUSTMENT；更正同 tenant/caller/source/meter/unit/dimensions、追加且幂等、来源位置严格递增 | 状态码/长度/detail/计时 oracle、负 CHARGE 反向记账、非法引用类型、跨范围更正、后向引用/循环、零/负语义歧义 |
| 审计/Usage/OTel | 业务事务 outbox、签名批量投递、gap replay、Collector drop/redaction | 源审计失败阻断敏感动作；中央故障只增 lag；OTel 不进授权/账务源 | 中央替代源事实、drop 被当成功、日志/trace 泄露秘密 |
| 真实互操作 | 真实 Keycloak/Postgres/Foundation API+worker/Collector；Python/TS 同输入；完整合成 PolicyBundle/compiler provenance/OrgUnit/RegistrationFacts/FenceAttestation/ResourceFacts | 联合 conformance 同 digest、Decision、约束和错误分类；DENY 优先且无跨 tenant 规则；compiler owner/revision/version/input digest 可审计恢复；无 fake 组合 | 用 HTTP fake 产生决策、fixture 代替真实平台、单语言通过即宣称 GA、跨 tenant 规则泄漏或 compiler 版本不可辨 |
| 升级与灾备 | expand/contract、相邻版本、回滚、PITR、撤销缺失、outbox 重放、RPO/RTO | 回滚不复活旧 allow/Grant/session；撤销缺口提升 epoch/quarantine；历史副作用不重复 | 备份恢复直接放行、旧 owner 晚写成功、审计 gap 不可检测 |
| 供应链 | SBOM、签名、锁文件、schema drift、生产 BOM | 生产制品无 test/conformance fixture；生成物可复现；依赖与签名可追溯 | 未锁版本、浮动 tag、测试密钥/AllowAll PEP 进入制品 |

### 15.2 实测设计

性能测试至少区分冷启动、稳定状态、refresh 与 fresh 并发、策略复杂度、DataScope 规模和慢消费者；分别报告 Python/Node/Web 安全子集，不能用一台空闲机器的单次平均值。所有样本记录硬件、OS、运行时、TLS、时钟同步、Keycloak/Postgres/Foundation/Collector 版本和数据集。

安全测试使用独立攻击向量和真实部署，不复用生产秘密；对每个拒绝记录请求类别、错误码、审计关联和资源影响。取消/背压测试必须注入 pool 满、连接半开、body 慢读、Collector 停写、outbox 租约过期和 close 竞态，检查进程退出后的 goroutine/任务/连接/回调残留。

重放与 permit 测试必须使用至少两个真实实例和共享持久 store：LOCAL_READ 与 LOCAL_WRITE 的同一 jti 只能成功一次，`PUBLIC_NONSECURITY` 不得被强制要求 jti；同一业务幂等重试生成新 jti 但保留原 Idempotency-Key。FRESH_SENSITIVE 只验证 fence；CRITICAL 的未发送 permit 可沿用，进入 `SEND_STARTED` 或 `OUTCOME_UNKNOWN` 后不得换取新 permit 重发。首次 Permit 响应丢失测试必须在服务端提交后、客户端收到任何字节前切断，客户端不得读取服务端数据库或预知 permit_id；只读发现、取得新 EXECUTE fence、恢复原响应后 issued_permit_count 必须为 1。`FenceResponse` 注入 `effect`/`deny_code`/`matched_rule_ids` 必须 schema 拒绝，不得被忽略或兼容解析。

逻辑发送与传输重试必须分别注入四类故障：幂等 provider 已接收后断连、非幂等 provider 超时、两个实例竞争和进程重启。幂等路径只允许原 CAS owner 在原 `SEND_STARTED`、原 permit/payload/operation 和总 deadline 内做有限同键重试，Grant 消费保持 1；非幂等路径第二次物理传输为零；跨 owner、跨 permit/payload 或重启后更换 owner 的尝试全部拒绝。指标必须能分别证明逻辑发送数、物理传输尝试数和同键重试数，不能用“单次网络尝试”混淆这些口径。

专项验收必须分别构造：tenant/GLOBAL DENY 与 caller ALLOW 的合成冲突；tenant A 规则不得进入 tenant B bundle；禁用 OrgUnit 但保留 ACTIVE membership；1001+ 撤销后的无缓存冷启动；Microfrontend 撤销只阻断 Portal；`RESOURCE_ATTRIBUTE` 和 ResourceFacts 篡改；collection→instance 拒绝；完整 execution preimage、assertion reference 篡改及 CALLER_ONLY/SERVER_SESSION 全 null 的 fresh/async；目标 scope 保留+完整 ApprovalOperation 的派生申请正例，FenceRequest 只给派生值和 A→B attenuate 负例；条件命中/不命中均不降低签名 effective category；ActorAssertion body 仅排除 signatures 并在验签后计算 digest，RootRotationProof/PolicyHead/SnapshotHead/AuditRecord/UsageRecord 自摘要排除及 ActionDescriptor/ManifestSet/RequestBinding 跨语言 digest；AST 规范 `AND` 与 `ALL`/额外 normalization 负例；AttestationRequest 闭合字段及额外字段负例；EXHAUSTED + 匹配/不匹配 Permit、物理字段全变的专用逻辑幂等恢复、通用 body 冲突不提前拦截、同一 operation 第二 Permit；provider 成功/明确失败/超时的 SENT+business outcome/OUTCOME_UNKNOWN 映射；正常 root proof 链轮换与旧根泄露仅在线轮换拒绝；无业务调用时仅凭完整 RegistrationSnapshot readiness；CHARGE C→ADJUSTMENT A1→ADJUSTMENT A2 及非法引用/循环；两个 compiler revision、digest-only root pin、semantic headers、Envelope/AsyncContextRecord 派生 scope_digest、FenceAttestation exact facts。任何一项无法仅用签名响应证明，均判未通过。

身份与类型验收还必须覆盖：ActorAssertion body 只有顶层 issuer 和 AssertionActorContext/AssertionExecutionFacts，实际 JWS key、issuer、assertion digest 与验签后 reference 一致；分别篡改 issuer/key/digest、identity/session/delegation 均在 PEP/Fence 前拒绝，且 body 不存在自引用 assertion reference。PrincipalProjection 的 schema/contract_version 缺一即拒绝，两语言对完整对象得到相同 canonical bytes/digest。EffectiveActionDescriptor 与 Manifest 原始 ActionDescriptor 不得混算，PermitRequest 的逻辑摘要只接受固定 snake_case 字段集，WORKLOAD 撤销只使用不可变 WorkloadRegistrationDescriptor digest，registration revision 与实际注册 JWS key 的来源唯一且生命周期 state 不改变 subject digest。ActionInvocation 不接受业务自报比较基准，ExecutionPermit 不序列化派生 scope_digest；Case 在同 tenant 不同 caller 的同 key 下独立，在同 caller/operation/key 下按完整申请摘要重放或冲突。任一语言或实现给出不同结果均不得放行。

灾备测试覆盖 Foundation PITR、Keycloak 对账、撤销位于恢复窗口、outbox/inbox gap 和业务未决 `outcome_unknown`；启用 OA 时还必须覆盖 Flowable 对账和旧 Grant。恢复后先隔离、对账、重签名、重新 bootstrap，再逐类开放；任何“恢复到旧备份即恢复流量”的路径均判失败。

### 15.3 验收记录

每次验收生成不可变证据包，至少包含：commit/制品 digest、Contract/schema/向量版本、SDK/Core/Keycloak/Postgres/Collector 版本、环境与故障脚本、原始指标/日志摘要、测试通过/失败清单、未覆盖项和剩余风险。证据包可被复现和审计，不能只保留截图或人工结论。

未通过、未覆盖或环境不匹配的项继续保持“待实测”；安全撤销和修复不得等待性能或兼容测试完成。只有对应真实证据齐全后，才能把该项在发布说明中标记为已验证，且不得把单项结果外推为整个 Foundation/SDK 生产承诺。
