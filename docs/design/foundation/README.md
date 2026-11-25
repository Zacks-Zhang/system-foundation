# Foundation 公共底座与 Foundation SDK 设计索引

## 1. 定位与强制前提

Foundation 是 omni-agent 平台**唯一受支持的公共控制面与接入体系**，官方 Foundation SDK 是业务模块接入该体系的**强制生产依赖**。Foundation 由 Foundation Core、Portal Shell、共享 Wire Contract、官方 SDK 及其契约工具共同组成；它不是 AI 业务服务，也不是把公共名词集中存放的代码包。

ARS 与 Agent 内核可以拥有独立 SKU、仓库、进程、发布节奏和数据生命周期，但“独立业务产品”不等于“可脱离 Foundation”。任何 ARS、Agent 内核或第三方业务模块的生产 BOM 都必须包含兼容版本的 Foundation Core 和官方 Foundation SDK。没有 Foundation，就没有受支持的业务生产部署。

以下能力不属于受支持架构：

- standalone 生产模式、可选 SDK、生产环境本地 Foundation 替代实现或本地授权 Adapter；
- 运行时 standalone/managed 切换，或以配置开关绕过 Foundation 启动门禁；
- 业务模块自建通用用户、tenant、caller/client、角色、token issuer、身份撤销或 identity fence 权威；
- 身份、组织、委托、策略等事实的双写、双事实源或影子 IAM；
- 将开发测试 fixtures、传输 stub 或测试信任域包装为生产 Foundation。

开发测试只允许使用同一冻结契约生成的 fixtures、golden vectors、conformance kit，以及真实 Foundation、IdP、Postgres 等组件的组合测试。测试替身不能作为生产互操作、安全或可用性的证明。

本文所称“降级”，仅指**已经成功 bootstrap、且当前进程仍持有有效单调时钟锚点的运行实例，在 Foundation 某组件故障时依据本地可验证材料和 action 风险等级执行的有界安全策略**。它不是另一种部署模式，也不允许业务模块接管 Foundation 的身份或策略权威。进程重启后单调锚失效，必须在线重新完成 bootstrap/attestation 和当前状态校验才能 ready；控制面不可达时选择 not-ready，而不是沿用重启前的剩余窗口。这是明确的可用性权衡。

## 2. 设计目标与成功标准

### 2.1 设计目标

1. 用一套与 AI 领域无关的公共能力承载身份、组织、授权、审批、观测和 Portal，避免每个业务产品重复建设控制面。
2. 用版本化 Wire Contract 和官方 SDK 固定跨产品语义，使业务模块可以独立开发，同时保持生产接入的一致性。
3. 将策略配置与策略执行分离：普通资源调用在业务进程内使用本地可验证材料，高风险操作才按契约访问在线 fresh fence。
4. 让业务资源所有权、资源 ACL 和行数据留在资源属主服务，Foundation 不吸收知识库、本体、模型、Agent 等领域模型。
5. 让最小交付能够真正上线，而不是以未来完整平台为前提堆积不可验证的架构承诺。

### 2.2 成功标准

设计满足以下条件后，才具备进入实施拆分的依据：

- 所有生产 SKU、发布顺序和启动顺序都明确包含 Foundation Core 与兼容官方 SDK，不存在绕过路径。
- 身份、组织、委托、策略、撤销、资源 ACL 等事实均有唯一权威、唯一写入口和明确的派生投影边界。
- Manifest、URN、Hook、Context Envelope 和策略模型不包含知识库、本体、模型、Agent 等 AI 专用分支。
- 普通调用不存在对 PDP、IAM、Portal、Manifest 注册、日志或 OTLP 后端的同步依赖；离线授权有硬有效期和最大陈旧边界。
- 签名的稳定 principal/当前 execution、AuthorizationScope 和确定性 RBAC 编译足以让本地 PEP 独立授权，跨 hop 只能结构性缩权。
- 每个目标 scope 只有一份完整合成 `PolicyBundle`：TENANT 仅含适用 GLOBAL/本 tenant，CALLER 仅含适用 GLOBAL/本 tenant/本 caller；带 `policy_dependencies`、`source_scope`、`composition_digest`，DENY 优先且无跨 tenant 泄漏；SDK 不自行合并。
- 启动、重启和普通快照接受使用完整 `IdentitySnapshot`/`RegistrationSnapshot`，具体 fresh/审批 action 使用当次 `IdentityFacts`/`RegistrationFacts`；两者都含 `OrgUnitRecord`，ORG_UNIT_ID 仅在 membership 有效且 OrgUnit ACTIVE 时匹配，不得为 readiness 虚构 fresh 请求。`ResourceFacts`、RBAC compiler provenance、完整 `BootstrapTrustPin`、semantic headers、AsyncContextRecord 与两类 attestation 语义闭合。
- 五类 action 的本地执行、返回完整当前策略材料而非远程 effect 的 fresh fence、完整 v1 审批/permit 与故障拒绝语义可以统一实现和测试。
- Foundation 的 `PolicyAttestation`/`FenceAttestation` nonce 与业务的 jti replay/permit consumption 都有跨实例持久状态，重启和恢复不会静默重放或重复发送。
- Python 与 TypeScript 制品消费同一份冻结契约和测试向量，兼容、升级和回滚不依赖业务私有解释。
- 最小 Core、完整 v1、后续延后项和永久不支持项之间没有范围重叠。
- FC、FP、FS、FB 工作包可以分别拆成工程任务，并由统一生产准入门禁衔接。

## 3. 规范优先级与文档地图

本目录中的三份专题设计与本索引共同构成 Foundation 相关工作的权威设计依据。实施者不得从不同文档中挑选对自己方便的表述组合系统。

| 文档 | 权威范围 | 主要内容 |
| --- | --- | --- |
| [Foundation 平台设计](platform-design.md) | 平台控制面、部署与运行语义 | 产品边界、身份组织、Manifest/URN、PDP、OA、审计观测、Portal、存储事件、可靠性、安全与 SLO |
| [Foundation SDK 设计](sdk-design.md) | 官方 SDK 的公共 API 与运行时语义 | 多语言范围、依赖方向、本地 PEP、Envelope、缓存并发、密钥信任、发布兼容、开发测试与 conformance |
| [Wire Contract 与兼容性](wire-contract.md) | 跨进程、跨语言的可互操作契约 | Schema、版本、规范化与摘要、签名材料、Envelope、Manifest、策略快照、fresh fence、事件错误和兼容矩阵 |

规范按问题域适用，优先级如下：

1. **跨产品强制边界、SKU 组合和三类顺序**以本索引为准。
2. **线上字段、错误、签名、版本协商和兼容性**以 Wire Contract 为准；任何实现不得私增隐式语义。
3. **平台内部职责、控制面状态与部署运行行为**以平台设计为准。
4. **SDK 公共 API、并发模型、包发布和业务接入方式**以 SDK 设计为准。
5. 同一问题域出现冲突时，该部分视为未决设计缺陷；不得由实施者自行选择或发明兼容层，必须先修正设计并重新冻结受影响的契约。

本目录统一使用以下术语：后台快照的同步证明是 Wire Contract 的 `PolicyAttestation`；高风险动作的当前事实入口是 `AuthorizationFence.GetCurrent`，其响应使用独立 `FenceAttestation` 固定绑定 `policy_bundle_digest`、`trust_bundle_digest`、`identity_facts_digest`、`revocation_page_digest`、`registration_facts_digest` 五个 exact 组件，不要求重算完整 `identity_snapshot_digest`，两种 attestation 不可互换。快照由 `SnapshotHead` 与含完整 `RegistrationSnapshot` 的 `SnapshotContent` 组成；审批授权事实是 `ApprovalGrant`，一次性执行事实是 `ExecutionPermit`。`AuthorizationFence.GetCurrent` 返回同一 primary 的完整签名当前策略材料、精确事实状态和按 `APPROVAL_REQUEST`/`EXECUTE` 模式适用的 Grant/Permit，不返回 `effect` 或远程 allow/deny；最终授权仍由 SDK 本地 PEP 结合 `ResourceFacts`、业务资源 ACL/DataScope 独立产生。RBAC 由 Foundation 确定性编译为目标 scope 的唯一完整合成签名 `PolicyBundle`，SDK 不读取平台内部角色表，也不自行合并多份 scope bundle。

现有 ARS 文档中，凡允许脱离 Foundation 生产交付、将 SDK 视为可选、由 ARS 自建 caller/client/token issuer/通用身份撤销或 identity fence、提供生产 standalone/managed 双模式的表述，均不得作为实施依据。后续 ARS 维护任务必须依据本目录设计重构这些边界；本次 Foundation 设计交付不修改 ARS 正文。

## 4. 产品矩阵与交付边界

| 交付形态 | 必选生产 BOM | 业务价值 | 对外业务契约 |
| --- | --- | --- | --- |
| Foundation 公共底座 | Foundation Core + Portal Shell + 官方 SDK + Wire Contract（完整 v1 另加强制 OA 扩展 Flowable） | 统一 IAM/组织/RBAC、声明式 URN、PDP、管理态 OA（完整 v1/启用 CRITICAL_APPROVAL 时）、OTel/审计/成本归因和门户接入 | OIDC/OAuth2、OTLP、Foundation Wire Contract、URN 权限清单 |
| SKU 1：AI 资源中台 | Foundation 公共底座 + ARS | 统一纳管和暴露 AI 资源，供已有或第三方 Agent 使用 | 冻结的 OpenAI-compatible profile、标准 MCP facade、ARS 领域 API |
| SKU 2：端云 Agent 平台 | Foundation 公共底座 + Agent 内核 | 提供云端 Agent 运行与端侧协同 | Agent 领域 API、标准 MCP、WS 隧道契约 |
| SKU 3：企业全栈套件 | Foundation 公共底座 + ARS + Agent 内核 | 组合两个正交业务内核 | Agent 内核通过标准协议挂载 ARS，同时保留必要的领域 API |

SKU 的独立性体现为业务代码、运行进程、数据所有权、扩缩容和发布解耦；不体现为身份与授权独立。组合 SKU 不复制 Foundation，也不因为部署在同一套 Portal 或集群中而共享业务数据库。

第三方业务模块与 ARS、Agent 内核遵循同一接入规则：声明通用 Manifest，使用兼容官方 SDK，由 Foundation 管理通用身份和策略，由资源属主服务管理领域资源与 ACL。

## 5. 总体依赖图与架构边界

```text
                           管理浏览器 / 业务 UI
                                   |
                           Foundation Portal Shell
                     登录态、权限过滤、受控微前端路由
                                   |
                 ------------------+------------------
                 |                                     |
        +--------v---------+                  +--------v---------+
        | ARS / 业务内核 A  |--标准业务 API--->| Agent / 业务内核 B |
        | + 官方 Foundation |<--标准业务 API---| + 官方 Foundation |
        |      SDK          |                  |      SDK          |
        +--------+----------+                  +--------+----------+
                 | 本地身份验证、PEP、Envelope、审计与 OTel 接入 |
                 +----------------------+----------------------+
                                        |
                  控制面：Manifest / 策略快照 / AuthorizationFence.GetCurrent / OA（完整 v1 扩展）
                  遥测面：异步 OTLP 与审计投影，不承载普通调用决策
                                        |
        +-------------------------------------------------------+
        | Foundation Core                                       |
        | OIDC 接入 | 组织/IAM/RBAC | URN/PDP | OA（完整 v1） | 注册与撤销  |
        | Portal BFF | 审计与成本归因投影 | 契约与兼容管理         |
        +-------------------------------------------------------+
                 |                 |                    |
             企业 IdP           Postgres             OTel Collector
          （如 Keycloak）   （事务与 outbox/inbox）   （及现有观测后端）
```

图中存在三种不能混淆的依赖：

- **业务数据面**：ARS、Agent 内核与第三方模块之间通过明确的业务协议通信；普通调用的授权决策在业务进程内完成。
- **Foundation 控制面**：负责注册、组织权限、策略和信任材料的分发，以及确实需要实时性的 fresh fence；它不是普通业务请求的同步代理。
- **观测与审计投影面**：异步采集和查询，不向普通资源调用引入日志后端单点。

具体边界如下：

1. OpenAI-compatible 只表示冻结 profile 中明确列出的端点、字段、流式行为、错误和重试语义，**不承诺 100% 兼容所有 OpenAI 当前或未来能力**。
2. 标准 MCP 是工具与资源调用的共同协议或薄 facade，**不是全域唯一业务 API**。摄入、版本物化、运维、状态机控制等仍由资源属主的领域 API 负责。
3. OpenAI-compatible、MCP、Agent API 和 WS 隧道是业务间契约；Foundation Wire Contract 是身份、授权和公共控制面的横切契约。二者可以组合，但不得互相替代。
4. Foundation 核心不得出现知识库、本体、模型路由、Skill、MCP task、Agent loop、端侧设备等专用实体。业务通过 URN、action、受限属性声明、Hook 元数据和微前端元数据表达自身能力。
5. 原始 User-JWT、access token、委托 bearer、API Key 和其他秘密**不得进入 Context Envelope**。Envelope 只携带认证后形成的必要签名身份投影和 `AuthorizationScope`：`principal_digest` 跨 session/delegation 稳定，`execution_context_digest` 绑定当前执行状态，scope 绑定 action/resource/DataScope/字段投影/deadline/operation；实际调用另带 `ResourceFacts{resource_id,version,attributes}`，其摘要必须等于 scope 的 `resource_attribute_digest`。跨 hop 只能结构性缩权；semantic headers 使用 Wire Contract 固定的 canonical domain。客户端直接提交的 tenant、actor、caller、role 或 delegation 字段不能提升身份或范围。同一 audience 可以支持多个 tenant/caller 的 workload mapping；该 multi-tenant mapping/注册事实源仍为 UNCOVERED。audience 只限定接收目标，不能单独决定 tenant 或 caller，后者必须来自已验证 actor/mapping。
6. 业务资源 ACL 可以引用 Foundation 的稳定 principal、tenant、caller 或 role 标识，但不能重新定义这些身份的成员关系、全局角色或通用策略。
7. Foundation DataScope 是版本化声明式 AST，不是 SQL。业务必须在分页、计数、聚合、导出和逐条读取前，将其与自身资源 ACL 取交集并编译为查询；未知字段、算子、类型或编译失败一律拒绝，不能先查询后过滤。

## 6. 三条顺序必须分别执行

### 6.1 业务接入依赖顺序

```text
冻结 Wire Contract → 接入兼容官方 SDK → 业务模块实现与接入
```

业务模块不得先发明私有身份 Header、权限语义或错误模型，再要求 Foundation 和 SDK 反向兼容。业务可以在 Contract 冻结后并行整理 Manifest、action 和资源授权映射，但不能用 fixtures 代替真实 SDK 与平台的联合验收。

### 6.2 制品发布与生产准入顺序

```text
Wire Contract 冻结
  → 最小 Foundation Core 与官方 SDK 并行实现
  → Core + Python SDK + TypeScript 消费者通过同一联合 conformance
  → Foundation Core / 官方 SDK GA
  → 集成该兼容组合的业务版本获得生产准入
```

SDK 与平台可以并行开发，但不能分别宣布“互操作完成”。发现破坏性契约问题时，必须升级相应契约版本并重新认证，不能在某一语言或业务模块中放置私有兼容分支。

Core 1.0 与 SDK 1.0 的 GA 只覆盖不含可执行 OA 的最小纵切；声明 `CRITICAL_APPROVAL` 的业务还必须等待完整 v1 OA 扩展及对应 SDK 审批能力通过联合认证，不能以 Core GA 或 OA 契约冻结替代该准入。

### 6.3 生产部署与实例启动顺序

```text
部署并运行 Foundation Core
  → 初始化 trust、tenant、caller、URN namespace、角色与策略
  → 业务模块通过官方 SDK 完成 bootstrap、当前实际交付 Manifest digest 接受和初始材料获取
  → 业务实例 readiness 通过
  → 接收受保护业务流量
```

首次 bootstrap 没有部署时带外配置且匹配的完整自包含 `BootstrapTrustPin`、可验证信任材料、注册结果或必需策略快照时，业务实例不得 ready，也不得生成临时身份、临时策略或执行受保护业务副作用。该 pin 必须含 `trust_domain`、`root_id`、`min_root_revision`、`root_digest`、`public_key_jwk` 和 `public_key_thumbprint`；SDK 先校验 JWK/thumbprint/digest/domain/revision 自洽，再验证 TrustBundle。digest-only、缺 JWK、自签根、测试根和任何 pin 不匹配的 bundle 均拒绝；root 泄露只能带外更换完整 pin 并推进 epoch。只有**当前运行中**且已完成 bootstrap 的实例遇到组件故障时，才进入专题文档定义的 degraded/not-ready 状态机；进程重启必须在线重新 attestation，这与 standalone 无关。

运行状态以 SDK 设计的 `READY`、`DEGRADED`、`STALE`、`BLOCKED` 为准：`DEGRADED` 仅表示当前进程在 `effective_now` 证明的剩余有效材料内降级服务，不能跨进程重启；`STALE` 与 `BLOCKED` 均不得 ready，也不能借故障切换运行模式。

## 7. 核心架构决策

| 编号 | 决策 | 强制结论 |
| --- | --- | --- |
| FD-01 | 强制公共底座 | Foundation Core 与兼容官方 SDK 是所有业务生产 BOM 的必选项；独立 SKU 不提供任何豁免。 |
| FD-02 | 单一事实源 | IdP 负责认证事实，Foundation 负责通用 principal/tenant/caller、组织（含 OrgUnitRecord）、RBAC、委托、策略、撤销和 identity fence；RBAC compiler 的 owner、版本、revision 和 input digest 全部随签名策略版本化并进入恢复/审计。资源属主服务只负责资源所有权、资源 ACL、版本与行数据。派生缓存和只读投影不是第二事实源。 |
| FD-03 | PDP/PEP 分离 | Foundation PDP 管理、确定性合成、签名、发布和撤销策略；每个目标 scope 只产生一份完整合成 `PolicyBundle`（TENANT=GLOBAL/本 tenant，CALLER=GLOBAL/本 tenant/本 caller，带 `policy_dependencies`/`source_scope`/`composition_digest`，DENY 优先）。官方 SDK 的 PEP 只对这一份 bundle、`ResourceFacts` 和现有身份状态独立执行。业务不得另建通用 PDP，Foundation 不进入普通调用同步主链路。 |
| FD-04 | 本地快照与 fresh fence | 普通授权使用签名、可抗回滚且有硬有效期的本地快照；SnapshotContent 含完整 RegistrationSnapshot，PolicyAttestation 绑定其 digest，RevocationPage 只用于增量同步。敏感或关键动作使用在线 fresh fence 获取完整签名当前策略材料、`FenceAttestation`、OrgUnit/Registration exact facts 和按模式适用的 Grant/Permit。MANIFEST/WORKLOAD 撤销影响 API；MICROFRONTEND 撤销只影响 Portal，不进入 API PEP。fresh fence 不返回 effect；响应 schema 闭合，出现 effect 或已删除/未知核心字段即整份拒绝。不可用时对应动作 fail-closed，不得自动退化为本地决策。 |
| FD-05 | 五类 action | 所有 action 统一归入 PUBLIC_NONSECURITY、LOCAL_READ、LOCAL_WRITE、FRESH_SENSITIVE、CRITICAL_APPROVAL。Manifest 声明只是发布输入，运行时只读取签名 EffectiveActionDescriptor.effective_category；任一规则/Hook 可能要求审批时必须在发布期提升，不得按本次条件命中降级。 |
| FD-06 | 可信 Envelope | Envelope 在认证与委托校验后生成，跨进程仍需验证；它携带签名 principal/execution 双摘要、assertion reference 和 AuthorizationScope，不包含原始 User-JWT 或任何 bearer/secret。ActorAssertion body 只含顶层 issuer 与 AssertionActorContext/AssertionExecutionFacts，验签后才合成 assertion reference 和完整 ExecutionContext，不保留重复身份副本或自摘要。Principal/Execution 的完整 preimage 都包含 schema/contract_version。跨 hop 的 resource selector/operation/payload/ResourceFacts 必须全等，DataScope/字段/deadline 只能结构性收窄；v1 禁止 collection→instance。`scope_digest` 只本地重算，不进入 Envelope 或 ExecutionPermit 的闭合 Wire payload。 |
| FD-07 | OA 与 HITL 分流 | Foundation OA 负责异步、跨角色、管理态审批。Envelope/FenceRequest 始终保留目标签名 scope，`APPROVAL_REQUEST` 另带完整 ApprovalOperation 和派生摘要；派生申请 scope 只作为申请时本地 PEP 的比较基准，不经过跨 hop 缩权，不要求 Grant，也不能执行 operation，`EXECUTE` 才进入执行链。执行顺序固定为首次 fence→准备→第二次 fence→签发/恢复 Permit→PermitConsumption/CAS→发送。首次响应丢失时按只读发现原引用→新 fence→原逻辑幂等恢复，专用 logical_operation_digest 优先于通用 body 摘要，返回原 Permit且不重复扣次。Permit 绑定消费后 grant_digest；EXHAUSTED 只禁止新 Permit。Case 幂等键包含 tenant/caller/operation/key。新操作使用独立 Case/Grant/Permit；FRESH 只 fence。每个 Permit 只有一个 owner 和一个逻辑发送流程，只有 provider 可验证同 permit_id 幂等时才允许同 owner 有界同键传输重试，不承诺第三方 exactly-once。 |
| FD-08 | 审计与 OTel 分离 | 安全审计事实先按业务持久性要求写入本地事务/outbox 或持久日志，再异步形成中央投影；OTel 使用有界异步队列。中央日志或 Collector 故障不得阻塞普通调用，要求可靠审计的写操作在本地也无法持久化时必须失败。 |
| FD-09 | Portal 不是授权点 | Portal Shell 负责登录态、导航、权限过滤和微前端组合；隐藏按钮、菜单过滤和 `postMessage` 都不是授权。业务 API 必须独立认证与授权，浏览器不是权威 PEP。 |
| FD-10 | Postgres outbox v1 | v1 使用 Postgres 事务、outbox/inbox、游标与幂等消费处理可靠事件；只承诺明确的聚合顺序和至少一次投递，不宣称全局顺序或外部副作用 exactly-once。 |
| FD-11 | 标准 OSS 优先 | Keycloak/企业 IdP、Postgres、OTel Collector 与现有日志后端承担成熟能力；Foundation 实现跨产品契约、组织授权、策略分发和组合控制，不重复建设通用 IAM、OA 设计器或观测后端。 |
| FD-12 | 指纹拆分与结构缩权 | Envelope 分开稳定 `principal_digest` 与当前 `execution_context_digest`；OrgUnit 状态变化只推进 identity revision 与 identity epoch，不改变稳定 `principal_digest`。actor issuer/key/assertion 通过签名 assertion reference 传递并参与 execution digest。AuthorizationScope 绑定完整操作和资源事实，跨 hop 只允许可机械验证的缩权，禁止 collection→instance；Envelope/AsyncContextRecord 不持久化派生 `scope_digest`，接收方和 worker 从 `authorization_scope` 重算。 |
| FD-13 | 有效时钟、重启与信任引导 | 时间判断使用服务端 wall 基准与当前进程 monotonic 锚构成的 `effective_now`；运行中可有限降级，重启必须在线 re-attestation 才能 ready。初始 root 使用带外完整自包含 `BootstrapTrustPin`（JWK/digest/thumbprint/domain/min revision），digest-only 不成立，自签/测试根拒绝。正常轮换沿 pinned 根的完整双签 proof 链和单调 revision 验证；泄露/失配时才带外换完整 pin 并提升 epoch。 |
| FD-14 | 持久防重放与执行边界 | Foundation 用跨实例持久 NonceStore 防 PolicyAttestation/FenceAttestation nonce 重放；业务用持久 ReplayStore 对所有受保护内部请求（含 `LOCAL_READ`）原子消费 jti，仅 `PUBLIC_NONSECURITY` 豁免；Foundation/API 的独立物理重试必须新 jti + 同幂等键。审批由服务端单次消费签发每 operation 唯一 ExecutionPermit，物理 nonce/request_id/fence proof 不进入逻辑幂等摘要，新证明可恢复原 Permit；业务唯一 PermitConsumption/CAS `SEND_STARTED`，无幂等能力时结果未知不自动二次发送。provider 明确支持同 permit_id 幂等时，仅同一 owner 可在同一逻辑发送流程内有界同键重试，且逻辑发送与物理尝试分别计量。 |
| FD-15 | 错误与计量边界 | 对象级不存在、无权、跨 tenant 和已撤销统一外部 404；403 仅用于非对象操作或明确可见管理。UsageRecord 必须来自已签名注册 producer，CHARGE/REVERSAL/ADJUSTMENT 的符号与关联规则完全按 Wire Contract 执行。 |

### FP-00 基线闭合与局部交付边界

SSOT 按平台设计第 4 章的唯一 owner、写入口、revision、撤销与恢复点执行：IdP/Keycloak 只拥有认证凭证，Foundation 拥有通用身份映射、组织、RBAC、trust、registration、Grant/Permit，业务拥有资源 ACL、ReplayStore、PermitConsumption 和源审计。SDK 快照、中央投影、Flowable 执行记录均不可回写为第二事实源，跨 Foundation/业务/Keycloak/Flowable 也不存在可假定的全局原子事务。

Foundation 的 Attestation/Bootstrap/Fence/PermitIssue nonce 只由 Foundation primary 的持久 NonceStore 管理：每个 nonce 至少 128 bit，按 `(purpose,nonce)` 在签发前原子消费，记录至少保留到对应响应 `valid_until + 120s`；业务 ReplayStore 只按 `(iss,aud,jti)` 保护所有受保护内部请求，二者即使复用持久技术或接口形状也不交换 owner。Permit 的签发与逻辑恢复由 Foundation 唯一负责，`PermitConsumption`/CAS `SEND_STARTED` 由业务唯一负责；GetCurrent、只读发现、验签或审计均不得替代这些状态边界。任何 store 不可用、跨实例/重启重放、恢复水位不确定或第二 Permit 都 fail-closed，禁止以内存表、outbox 或第二事实源放行。

RegistrationFacts 的当前局部契约切片只包含闭合 `{manifest,workload}`，不包含 microfrontends。Manifest 四态 `ACCEPTED/ACTIVE/DISABLED/REVOKED` 均可读取，workload 保持 `ACTIVE/DISABLED/REVOKED` 三态；只有双方 `ACTIVE` 可执行，其余合法状态拒绝且不产生业务写入、Grant 扣次、Permit 签发、成功审计或外部发送。该 `DISABLED` 补齐是未冻结 Contract 1.0 初始全集修正，保持 `min_reader_minor=0`，不新增 feature、状态映射或数据迁移；其前提仍是不存在真实已发布 RegistrationFacts/GA 消费者。`registration_revision` 的首次分配值、并发与恢复分配规则继续 UNCOVERED，本切片不选择 0/1、默认值或恢复算法，也不代表真实 RegistrationFacts 服务、Fence/Core、完整 L2/L3 或 GA 已交付。

S05 当前局部实现把声明确定性编译为唯一完整 PolicyBundle，并提供受限 AST/DataScope 语义：PolicyScope 固定 GLOBAL/TENANT/CALLER 标识；RBAC compiler 过滤非 ACTIVE/时间窗外输入、逐 RoleBinding×RolePermission 生成稳定规则，并按 GLOBAL→TENANT→CALLER 用 `policy_dependencies`、`source_digest`、`rbac_input_digest`、`composition_digest` 和 `manifest_set_digest` 证明来源与输出；求值固定 DENY 优先、审批不算 ALLOW、错误和空规则默认 DENY。PolicyHead 绑定 compiler owner/version/revision、依赖、composition 和内容摘要；`PolicyExpr`/`DataScope` 使用闭合算子、来源、字段、规范化与发布/运行双预算；业务适配器必须在分页、计数、聚合、排序、导出和逐条读取前编译 DataScope。HookDescriptor 同时接受 legacy `{operator:"TRUE"}` 与完整 PolicyExpr，DelegationGrant 和 AuthorizationScope 的非空 DataScope/约束必须完成摘要、配对与结构收窄校验。`PolicyCompileInput` 由机械 Schema 闭合，以 resource type URN 数组和 attribute-name→type 映射分离资源覆盖与静态表达式类型，Contract 在其上执行跨对象来源、时间窗、摘要与 feature 语义检查。当前 catalog 为 63 份 JSON Schema（61 个顶层 object）、10 个向量文件、74 个 artifacts（连同 catalog 共 75 个生成 JSON 文件）、487 条向量（130 accepted / 357 rejected），其中 Policy 92 条（32 accepted / 60 rejected）；第 3 轮相对 Policy 第 2 轮新增 16 条。

第 1 轮独立审查后，S05 还必须满足以下闭包：SDK 重算 DIRECT source digest；完整重复/冲突 RBAC 输入拒绝；语言实现统一按 JCS canonical bytes 排序；RBAC input 逐项绑定 dependency；validate/decision 始终重算 manifest set；feature 从实际内容推导且未知值拒绝；PolicyHead 保持同 scope，compiler owner/version/revision 不降级；RBAC 编译要求显式有效时间；运行期拒绝非规范 AST；selector 对 null tenant 稳定拒绝；无序 feature 规范化和 compile input 跨语言一致；dispatcher 缺字段稳定返回 `invalid_request`。上述为本地纯语义门槛，真实 Policy 服务仍不在本切片。

第 3 轮进一步要求：`STRING_SET` 按完整元素 JCS bytes 排序，逆序写值在 canonical/digest 前规范化为相同集合，AND/OR 仍严格 canonical；DataScope features 精确推导；fragment 重复 identity 拒绝；inactive binding 只作为历史 RBAC digest 材料，不解析 stale role revision；`PolicyCompileInput.resource_attribute_types` 是 resource-type URN 数组，`resource_attribute_type_map` 是 attribute-name→type 映射，两字段同时必填并由 Schema 与 Contract 双重闭合。

S04 继续把已验证 ActorContext 绑定到一次具体调用：`ContextEnvelope`/`AsyncContextRecord` 使用真实 Ed25519 JWS 和注入 trust view 验签；`ActionInvocation` 只接受 `VerifiedAuthorizationScope` provenance seal；Async 纯验证与 current actor restore/admission 分离，session/delegation/assertion presence 双向一致。RequestBinding、Replay/Nonce owner、原始 body 与 semantic headers 的绑定保持有效。Python/TypeScript 公共消费者和 test-only 内存 store 只证明语言中立 L0 语义；`InMemoryReplayStore`/`InMemoryNonceStore` 不证明生产持久化、跨实例、重启或灾备行为。真实 Policy 服务、持久策略 DB/cache、生产 TrustBundle/bootstrap、当前 workload key/registration 状态、Trust/Fence/Approval/Grant/Permit、生产 HTTP/MCP/WebSocket、真实 IdP/Core/Postgres/Collector、完整 L2/L3、部署和 GA 仍为 UNCOVERED。

S03 的稳定 PrincipalContext 与当前 ExecutionContext 分离、ActorAssertion 验签后单向构造 reference、ExternalSubject、FieldProjection 和 DelegationGrant root→leaf 衰减继续有效；非根 child 的每个 proof 必须等于父 grant 的 `delegate_workload_id`。S02 Manifest/Resource/Action/URN、T01 四态与 D-REG-REV 未决也保持不回退。独立 `SERVER_SESSION` principal 形态仍未提供。

### 7.1 五类 action 的统一语义

| 类别 | 适用范围 | Foundation 故障时的原则 |
| --- | --- | --- |
| PUBLIC_NONSECURITY | 经显式注册、确实不依赖身份与授权安全判断的公共操作 | 不构成“鉴权失败后放行”的逃生类别，仍须执行输入校验、限流和基础安全控制。 |
| LOCAL_READ | 本地 PEP + 业务资源 ACL/DataScope，`max_stale <= 300 秒` | 仅在材料有效且满足该 action 陈旧边界时继续；过期、撤销状态不可满足或上下文不完整时拒绝。 |
| LOCAL_WRITE | 本地 PEP + 业务资源 ACL/DataScope + 可靠审计 + 幂等，`max_stale <= 60 秒` | 除本地授权材料有效外，还必须满足可靠审计、资源版本和副作用保护要求；不得因 PDP 不可用跳过这些条件。 |
| FRESH_SENSITIVE | 同步 `AuthorizationFence.GetCurrent` 取得完整签名当前策略材料、`FenceAttestation`、OrgUnit/Registration exact facts 和 `ResourceFacts`，本地陈旧预算为 0；本地 PEP 独立结合业务资源 ACL/DataScope | 远程响应不提供 effect；超时、不可达、exact facts 不匹配、action 对应 manifest/workload 已撤销或无法绑定当前操作均 fail-closed；MICROFRONTEND 撤销不影响 API；不要求完整 identity_snapshot_digest。 |
| CRITICAL_APPROVAL | 同步 `AuthorizationFence.GetCurrent` + 当前 `ApprovalGrant` + 该 operation 唯一的 `ExecutionPermit`，本地陈旧预算为 0；OA 扩展未启用时不得激活 | 同时校验有效审批、执行时授权和唯一 PermitConsumption；v1 `max_uses=1`，第二 Permit 拒绝；EXHAUSTED 仅禁止新 Permit，不撤销匹配且未撤销/未过期的原 Permit；异步 worker 仅在未发送同操作中沿用 Permit，已发送/未知不得重发；FRESH 不消费 Permit。 |

五类分类用于选择最小必要的安全机制，不允许业务将危险动作自行标为低风险。各类别的条件、错误和证据格式由专题设计与 Wire Contract 统一定义。

策略或 Hook 对任一 action 可能产生 `APPROVAL_REQUIRED` 时，Foundation 必须把签名的 EffectiveActionDescriptor 提升为 `CRITICAL_APPROVAL` 并绑定模板/OA 能力；否则整次发布拒绝，不能留下无法完成的审批路径。

本地类每次刷新都必须取得本次新签的 `PolicyAttestation`；freshness 使用服务端有效时间与当前进程 monotonic 锚形成的 `effective_now`，即使 revision、digest 和 head 不变，也不能复用旧 attestation。fresh 请求则必须使用新的 `FenceAttestation` 绑定 exact facts，不能复用后台 `PolicyAttestation`。`age >= max_stale` 或 `effective_now >= valid_until` 均拒绝，等号不额外放行。单调锚不能跨进程重启：重启必须在线重新 attestation 才能 ready。

## 8. 最小 Core、完整 v1 与 SDK 范围

### 8.1 最小 Core：可生产的完整纵切

最小 Core 是范围受控的生产版本，不是演示环境或降低安全标准的单机玩具。它必须完成：

- 冻结 Wire Contract、版本协商、错误模型和联合 conformance 的最小闭环；
- OIDC/SSO 接入，基础组织（含 OrgUnitRecord 状态/revision）、tenant、用户与 machine caller，以及受控委托身份；
- Manifest、启动所需的完整 RegistrationSnapshot、具体 fresh action 所需的 RegistrationFacts、URN namespace、action、基础 RBAC 和确定性 compiler，包含 GLOBAL/tenant/caller 完整合成 PolicyBundle、compiler owner/version/revision/input digest、签名策略快照、完整 BootstrapTrustPin、信任轮换、撤销、抗回滚和 fresh fence；
- 官方 SDK bootstrap、注册、本地 PEP、签名 principal/execution 与 AuthorizationScope、ResourceFacts、持久 jti ReplayStore、审计/OTel 的必要链路；
- Foundation 持久 NonceStore、含 OrgUnit/Registration 的精确 Identity/Fence 状态、FenceAttestation、在线 re-attestation 重启门禁和备份恢复水位；
- 可执行 OA 不在最小 Core 范围；未部署完整 v1 OA 扩展（Flowable + Grant 闭环）时，`CRITICAL_APPROVAL` Manifest 不得激活，也不得降级为 `FRESH_SENSITIVE`；运行态 HITL 仍由业务运行时负责；
- Portal 基础登录、服务端权限过滤和受控微前端接入；
- 无状态服务、Postgres 持久化与 outbox/inbox、基础多实例、迁移、备份恢复和运行诊断。

最小 Core 已接入的业务只能使用已联合认证的能力。尚未实现的 v1 功能不得通过业务私有接口补齐。

### 8.2 完整 v1：在同一安全模型上补齐产品能力

完整 v1 保留最小 Core 的全部不变量，补齐专题文档中标记为 v1 的组织与 RBAC 运营、策略发布治理、审批运营、审计查询与成本归因、Portal 微前端治理、兼容运维、滚动升级和灾备能力。审批运营包含受控单步/双人 Flowable 流程、`APPROVAL_REQUEST`/`EXECUTE` 分模、`ApprovalGrant`/`ExecutionPermit` 全生命周期和唯一 PermitConsumption/`SEND_STARTED`；v1 每个 Grant/operation `max_uses` 固定为 1，每 operation 至多一个 Permit，并支持新 nonce/fence proof 下按原逻辑幂等身份恢复且不重复扣次。启用 `CRITICAL_APPROVAL` 时 Flowable 是强制扩展，不是 Core 可随意省略的组件。

Wire Contract 1.0 已冻结 OA 契约，Manifest 通过 `required_features` 含 `approval-grant-v1`、`required_capabilities` 含 `urn:omni:capability:foundation:approval.grant` 协商可运行性；契约冻结不等于 Core 1.0 可执行 OA。完整 v1 不要求引入多地域 active-active、自研 IdP 或通用脚本执行平台。

最小 Core 与完整 v1 的差别只能是功能覆盖和运营深度，不能是身份权威、签名验证或契约兼容规则的差别；对同一 action 不得降低安全等级，不支持的类别必须拒绝，不能改判为低风险。

### 8.3 首批官方 SDK

| SDK | 首批目标 | 边界 |
| --- | --- | --- |
| Python | 优先服务 ARS/FastAPI 与其他 Python 数据面，提供完整服务端接入、本地 PEP、Envelope、Manifest、快照、fresh fence、审计与 OTel 能力 | 不拥有业务 repository、领域状态机或身份数据库，不成为第二个业务服务。 |
| TypeScript for Node | 服务 Portal BFF 和 Node 服务接入，提供共享契约类型、验证、Envelope、平台客户端及专题设计规定的运行时能力 | 与 Python 消费同一契约和测试向量，不另建权限或身份语义。 |
| TypeScript for Web | 服务 Portal Shell、微前端和类型安全的契约消费 | 浏览器不持有信任根私钥，不作为权威 PEP，不以菜单状态替代 API 鉴权。 |

### 8.4 后续延后项

以下能力不进入最小 Core 和完整 v1 的承诺范围，后续必须重新进行契约与兼容设计：

- 自研 OIDC Provider、完整通用 OA 流程设计器、自研 Trace/Metric/Log 存储分析后端；
- 任意脚本 Hook、通用 Rego/WASM 执行平台和普通请求上的远程同步 Hook；
- 跨信任域、跨租户复杂委托与通用 capability 分发；
- 可视化策略编排、复杂策略仿真和自动冲突分析；
- 更多语言 SDK、完整浏览器端授权运行时和不受信第三方微前端市场；
- 多地域 active-active、全局强一致策略和精细账单结算系统。

延后不等于允许业务先自建生产替代实现。尤其是更多语言尚未提供官方 SDK 时，相应业务数据面不能通过私有实现绕过生产接入门禁。

## 9. 标准组件复用原则

| 成熟能力 | 首选承担者 | Foundation 保留的职责 |
| --- | --- | --- |
| SSO、OIDC/OAuth2、密码/MFA 与认证会话 | 企业 IdP 或 Keycloak | 接入配置、principal 映射、组织授权、caller 管理、统一撤销与审计关联 |
| 事务、事实存储、幂等、outbox/inbox | Postgres | 领域无关的控制面模型、事务边界、事件重放和投影一致性 |
| Trace/Metric/Log 采集与转发 | OTel Collector 及现有后端 | 公共上下文、归因维度、脱敏规范、有界异步导出与故障策略 |
| 通用流程执行与人工任务能力 | 已验证的现有 OA/流程组件 | 审批与 URN/action 的关联、版本化回调、执行时重新授权 |
| Portal 基础 UI 与微前端运行能力 | 成熟 Web 框架和受控微前端机制 | Shell 组合、登录态、清单治理、权限过滤与安全策略 |

引入开源组件不等于完成架构。组件的权威边界、数据所有权、故障行为、版本兼容和升级恢复仍由本设计约束。Kubernetes 等基础设施只提供部署和运维能力，不能替代 IAM、PDP、审计一致性、契约兼容或灾备设计。

## 10. 工程实施地图

工作包编号用于拆分任务和表达依赖，不表示任何实现或验收已经完成。

| 工作包 | 范围 | 必要输入与输出 | 衔接关系 |
| --- | --- | --- | --- |
| FC：Foundation Contract | 共享契约与兼容工具 | 输出冻结的 Wire Contract、schema、golden vectors、负例、错误语义、兼容规则和 conformance kit | 是 FP、FS、FB 的共同前置；principal/execution、AuthorizationScope/ResourceFacts、PolicyBundle 合成与 compiler provenance、OrgUnit、RegistrationSnapshot/RegistrationFacts/撤销、两类 attestation、semantic headers、AsyncContextRecord、审批申请/执行分模、Permit 顺序与幂等恢复、完整 root pin 和错误语义须一次冻结。 |
| FP：Foundation Platform | Core、Portal 与控制面 | 消费 FC，输出最小 Core、部署与迁移、初始化工具、平台 conformance 证据和 GA 制品 | 与 FS 并行实现；验证持久 nonce、在线 re-attestation、OrgUnit/Registration 精确 facts、完整 RegistrationSnapshot、完整 policy 合成、compiler provenance、schema 关闭和恢复水位后才能 GA。 |
| FS：Foundation SDK | Python、TypeScript Node/Web 与测试工具 | 消费 FC，输出独立版本化包、公共 API、SDK conformance 证据、兼容矩阵和升级回滚说明 | 与 FP 并行实现；本地 PEP 只消费一份完整合成 PolicyBundle 与 ResourceFacts，覆盖完整 RegistrationSnapshot、全受保护请求 jti ReplayStore、FenceAttestation、FRESH 仅 fence 与 CRITICAL 两次 fence 后签发/恢复 Permit 的接入。 |
| FB：Foundation Business Onboarding | ARS、Agent 内核与第三方模块接入 | 消费已冻结 FC 和兼容 FS，输出 Manifest、action 映射、ResourceFacts/资源授权适配、bootstrap/readiness 与业务接入验收 | Contract 冻结后可并行开发；必须证明签名 scope、完整 root pin、OrgUnit/Registration facts、replay/permit 边界后才能生产发布。声明 `CRITICAL_APPROVAL` 的 FB 还必须等待完整 v1 OA 扩展和 SDK 审批能力联合认证。 |

### 10.1 推荐拆分顺序

1. FC 先冻结首条纵切所需的全部线上语义，再冻结其余 v1 契约；禁止以“实现后再补规范”的方式形成事实标准。
2. FP 与 FS 按同一契约并行实施，持续运行同一 golden vectors 和负例，而非各自维护期望结果。
3. FB 可以在 FC 冻结后开展不依赖真实平台的部分，例如领域 action 梳理、资源 ACL 映射和基于 fixtures 的单元测试。
4. FP 与 FS 完成联合 conformance 后，FB 必须切换到真实 SDK 与真实最小 Core 做集成验收。
5. 业务生产发布只依赖已 GA 且兼容矩阵明确的 Core/SDK 组合，不引用未发布分支、私有 patch 或测试制品；声明 `CRITICAL_APPROVAL` 的业务还必须包含完整 v1 OA 扩展及对应 SDK 审批能力。

### 10.2 业务生产准入总门禁

每个 FB 版本进入生产前必须同时证明：

- BOM 包含受支持 Foundation Core 和兼容官方 SDK，版本组合位于已发布兼容矩阵内；
- 生产配置中存在带外固定且匹配的完整 `BootstrapTrustPin`（JWK/digest/thumbprint/domain/min revision）；不存在 digest-only pin、standalone、可选 SDK、本地身份签发、自签/测试信任根或运行时模式切换；
- trust、tenant、caller、OrgUnit、URN namespace、角色和策略已完成初始化，当前实际交付 Manifest digest 已被接受，完整 RegistrationSnapshot 证明适用 manifest/workload 当前 ACTIVE 且 coverage 完整；RegistrationFacts 只在具体 fresh/审批 action 中另行验证，不得为启动伪造 FenceRequest；
- 实例只有在 bootstrap、在线 attestation、含完整 RegistrationSnapshot 的初始快照、必要注册和 OrgUnit 状态校验全部成功后才 ready；重启不得沿用旧 freshness；
- 普通调用主链路无同步 Foundation 远程依赖，`AuthorizationFence.GetCurrent` 和审批动作按类别执行；
- 声明 `CRITICAL_APPROVAL` 的业务已部署完整 v1 OA 扩展，并证明 Flowable、申请/执行分模、Grant/唯一 ExecutionPermit、消费后 grant_digest、新证明幂等恢复、PermitConsumption 与 SDK 审批能力的联合认证；否则不得声明该类 action；
- 资源 ACL 与行级条件由资源属主服务实施，未复制或新写通用身份、角色和策略事实；
- 审计持久性、OTel 背压、Portal 鉴权、NonceStore/ReplayStore 跨实例语义、迁移、升级回滚和恢复达到相应验收要求；
- fixtures 和 testkit 不进入生产信任域，生产镜像不包含测试私钥、AllowAll PEP 或固定租户 provider。

## 11. 设计通过与实施验证的边界

设计通过只表示范围、契约、责任边界和验收方法具备评审与实施条件，不代表系统已经互操作、安全、高性能或可灾备。文档中的测试矩阵是后续验收要求，不是测试通过证据。

以下事项必须通过真实实现和指定目标环境实测：

| 验收类别 | 必测内容 |
| --- | --- |
| 协议互操作 | Python、TypeScript、真实 Foundation Core 与真实 IdP 的完整 Principal/Execution preimage、ActorAssertion execution_facts 与验签后 assertion reference、AuthorizationScope/ResourceFacts、GLOBAL/tenant/caller 完整合成 PolicyBundle、compiler provenance、OrgUnitRecord、RegistrationSnapshot/RegistrationFacts、RBAC 编译、Envelope、Manifest、PolicyAttestation/FenceAttestation、semantic headers、AsyncContextRecord、无 effect 的 fresh fence、审批申请/执行分模、Case 完整幂等命名空间、Permit 签发与恢复、EffectiveActionDescriptor/PermitRequest/WorkloadRegistrationDescriptor 唯一摘要、错误、版本协商和 golden vectors；正常轮换、紧急撤销和 SDK 升级回滚。 |
| 安全攻击 | IDOR/404 oracle、跨租户读取与计数泄漏、跨 tenant 策略规则泄漏、caller ALLOW 覆盖 tenant/GLOBAL DENY、客户端身份字段伪造、ActorAssertion issuer/key/digest 与 execution_facts 矛盾、Principal/Execution preimage 子集或 assertion reference 篡改、scope 扩权、collection→instance 或其他 resource selector/operation/payload/ResourceFacts 派生替换、ResourceFacts 摘要篡改或 hint 注入、委托断链、OrgUnit 禁用后 ORG_UNIT_ID 误放行、Manifest ACCEPTED/DISABLED/REVOKED 与 workload DISABLED/REVOKED 被误执行、workload ACCEPTED 非法值被误接受、1001+ 撤销后冷启动复活旧对象、MICROFRONTEND 撤销后视图仍加载或 API 结果被错误改变、自签/测试 root、digest-only/缺 JWK root pin、`jku`/`x5u` 注入、token confused deputy、快照回滚、跨实例 nonce/jti 重放（含 `LOCAL_READ`）、Fence 残留 effect/已删除字段、FenceAttestation 错绑 exact facts、仅替换申请 action 而沿用目标 scope、无 Grant 的申请被误拒或借申请模式执行、EXHAUSTED 误拒有效 Permit 或放行无 Permit 操作、第二次 fence 前签发、首次响应丢失后无法经只读发现→新 fence→原逻辑幂等恢复、Case 跨 caller 幂等误命中、同 operation 第二 Permit、非幂等 provider 自动二次发送、跨 owner/payload 重试、异步 Permit 重用/重发、审批回调绕过（启用 OA 时）、Usage 非法更正引用/循环和恶意微前端。 |
| 性能与背压 | 本地 PEP 延迟、快照刷新、singleflight、缓存上限、慢消费者、OTel 队列丢弃、审计 WAL/outbox 压力、高并发和限流；不得以未经测量的“纳秒级”等表述代替结果。 |
| 多实例与故障 | PDP、IAM、Manifest、OA（启用时）、Portal、OTel、日志后端和网络分区故障；撤销已提交但事件丢失、重复与乱序、首次 bootstrap、重启无在线 attestation、快照过期、OrgUnit 状态变化、registration 撤销与 fence epoch 同事务、wall/monotonic 时钟异常、跨实例 NonceStore/ReplayStore/Permit 竞争、首次 Permit 响应完全丢失后的只读发现→新 fence→原逻辑幂等恢复、物理重试新 jti + 同幂等键。 |
| 滚动升级 | Core 与 SDK 相邻版本兼容、数据库 expand-migrate-contract、策略与 Manifest 版本共存、业务回滚、旧实例在途请求和事件重放。 |
| 灾备恢复 | 身份（含 OrgUnit revision）、策略（含合成依赖与 compiler provenance）、完整 RegistrationSnapshot/RegistrationFacts、信任、撤销/fence、nonce/replay/permit 单次消费水位、Permit 的消费后 grant_digest、outbox/inbox 与业务事实的一致性恢复；备份恢复、显式 epoch 提升、RPO/RTO、恢复后重新 PolicyAttestation/FenceAttestation 门禁。 |

完全离线实例无法即时获知撤销，只能通过短硬有效期限制暴露窗口；要求即时撤销的 action 必须使用在线 fresh fence。外部不可逆副作用也无法与 Foundation 决策组成全局事务，必须通过请求绑定、资源版本、执行前复核、唯一 PermitConsumption/`SEND_STARTED` 和可恢复 outbox 缩短 TOCTOU。上述边界只限制授权发送尝试，不能宣称第三方 exactly-once 或绝对消除 TOCTOU。

## 12. 总体实施约束

- 先冻结契约，再让平台、SDK 和业务围绕同一事实标准演进；不用兼容层保留已经被禁止的双模式或双事实源。
- 优先实现能完成真实身份、真实签名策略、真实业务调用和真实审计的最小纵切，再扩展管理体验与运营能力。
- 所有安全边界都必须有失败行为、测试向量和运行证据；“已签名”“已接入 SDK”“已通过审批”本身都不是充分授权。
- Foundation 的复用边界以通用元数据和稳定契约实现，不以预测未来业务、吸收业务实体或提前建设大而全平台实现。
