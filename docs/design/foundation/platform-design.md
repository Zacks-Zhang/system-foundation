# Foundation 平台设计

## 0. 设计定位与规范边界

### 0.1 目标与强制前提

Foundation 是 omni-agent 及第三方业务模块共用的身份、组织、策略、审批、审计观测和 Portal 控制面。它不是 AI 资源服务，不理解知识库、本体、记忆、模型、Skill、MCP、Agent、工具调用或 Token 用量等领域实体。业务模块通过通用 Manifest 注册资源 URN、action、Hook 切面和微前端元数据，Foundation 只验证其通用结构、命名空间、版本、签名和生命周期。

平台采用“一个必选公共底座、ARS 与 Agent 两个正交业务内核、一套标准契约”的组合方式。Foundation 平台和官方 Foundation SDK 均为生产强制前置：

- 没有真实 Foundation、兼容的官方 SDK、已接受 Manifest、有效信任材料和策略快照，就没有受支持的 ARS 或其他业务模块生产部署。
- “独立 SKU”只表示独立业务边界、仓库、发布节奏和数据生命周期，不表示可脱离 Foundation 交付。任何业务 SKU 的生产 BOM 都必须包含 Foundation 和每个业务进程所使用的兼容 SDK。
- 不定义 standalone、Foundation optional、本地生产授权服务器、生产 Foundation Adapter、运行时 standalone/managed 切换、影子 IAM 或双事实源。开发和契约测试可以使用由同一 Wire Contract 生成的 fixtures，但 fixtures 不是生产组件、部署 profile 或验收替代品。
- 故障降级仅适用于已经完成 bootstrap、且当前进程仍持有有效单调时钟锚点的运行实例。首次 bootstrap 没有有效快照不得 readiness；已接入实例重启后必须在恢复受保护业务流量前完成在线 bootstrap/attestation、当前 head、撤销和精确状态校验，不能沿用重启前材料的剩余 freshness。Foundation 不可达时实例保持 not-ready；这是明确的可用性权衡，不是 standalone。
- 业务运行状态以 SDK 设计的 `READY`、`DEGRADED`、`STALE`、`BLOCKED` 为准；`DEGRADED` 只能使用 `effective_now` 证明仍在有效窗口内的材料，且不能跨越进程重启；`STALE`/`BLOCKED` 不得 readiness。
- 普通资源调用使用本地已验签快照执行 PEP，不同步访问 Foundation。`FRESH_SENSITIVE` 与 `CRITICAL_APPROVAL` 是显式例外，它们同步调用 `AuthorizationFence.GetCurrent` 取得 primary 完整签名当前 `PolicyBundle`、独立 `FenceAttestation`、精确 identity/registration facts 和 Grant/Permit，再由本地 PEP 结合资源 ACL 独立产生决定，不能用本地快照或远程 effect 伪装同等安全性。

平台成功不是“部署了 Keycloak、PostgreSQL、Flowable 和 OTel”，而是形成可验证的闭环：同一身份事实只有一个权威写入口；业务进程能够验证并执行签名策略；撤销和 freshness 有确定边界；敏感副作用在授权或安全审计无法确认时失败；跨模块调用能够证明 tenant、caller、actor、委托链和策略版本；所有中央异步投影都可重建且不成为普通调用单点。

### 0.2 与 Wire Contract 的关系

`docs/design/foundation/wire-contract.md` 是 Manifest、Context Envelope、ActorContext、委托证明、策略快照、同步 attestation、`AuthorizationFence.GetCurrent`、审批回调、审计事件、UsageRecord、错误、事件和兼容版本的线协议规范。本文不重复定义字段名、Header 名、媒体类型、JCS 摘要输入、签名编码、时间格式、错误码、事件 payload 或枚举线值。

术语以 Wire Contract 为准：后台快照的同步证明是 `PolicyAttestation`，fresh fence 使用独立 `FenceAttestation`；后者固定绑定 `policy_bundle_digest`、`trust_bundle_digest`、`identity_facts_digest`、`revocation_page_digest`、`registration_facts_digest` 五个 exact 组件，不要求重算完整 `identity_snapshot_digest`。两种 attestation 不可互换。“快照”由 `SnapshotHead` 与 `SnapshotContent` 组成，“fresh fence”即 `AuthorizationFence.GetCurrent`，“Grant”即 `ApprovalGrant`。`AuthorizationFence.GetCurrent` 返回同一 primary 的完整签名当前 `PolicyBundle`、`FenceAttestation`、精确事实状态以及 Grant/ExecutionPermit；不返回 `effect`、远程 allow/deny 或匹配规则结论，最终授权始终由本地 PEP 独立产生。

Envelope 的签名 ActorContext 分为稳定 principal 与当前 execution：`principal_digest` 只覆盖跨 session/delegation 稳定的主体输入，`execution_context_digest` 绑定 session/delegation 与当前执行材料。Envelope 另携带签名 `AuthorizationScope`，绑定 action、resource type/instance、DataScope、字段投影、deadline 和 operation 等授权范围。RBAC 的 role/role-binding 由 Foundation 通过版本化、确定性 compiler 编译进目标 scope 的唯一完整合成 `PolicyBundle`：TENANT 只含适用 GLOBAL/本 tenant，CALLER 只含适用 GLOBAL/本 tenant/本 caller；带 `policy_dependencies`、`source_scope`、`composition_digest`，DENY 优先且禁止跨 tenant 泄漏；SDK 不读取平台内部角色表或未签名 hint，也不自行合并多份 scope bundle。

本文规定组件职责、事实所有权、状态机、一致性、安全边界、部署和验收要求。线协议的细节以 Wire Contract 为准；平台语义与契约冲突时，必须在实施前同时修订并重新冻结契约，禁止 Python、TypeScript 或各业务模块自行解释。业务扩展只能进入契约规定的命名空间扩展，并参与同一规范化摘要和兼容检查。

### 0.3 关键决策中的张力与解决方式

| 表面张力 | 本文决策 | 原因 |
|---|---|---|
| Keycloak 持有 token/JWKS，Foundation PostgreSQL 持有身份授权记录 | 两者拥有不同事实：Keycloak 证明外部认证和客户端凭证，PostgreSQL 证明 tenant/caller、组织授权和平台会话/委托 | 若用 Keycloak group/role claim 再表达平台授权，就会形成第二事实源；因此 token claim 只用于认证关联，不作为 RBAC 权威 |
| Foundation 强制前置，但普通调用可短期降级 | 将“部署前置”和“运行期故障策略”分开 | 强制底座不要求每次调用远程鉴权；降级有时间、动作和撤销边界，且绝不能转为独立部署 |
| 普通调用本地 PEP，高风险动作要求同步 current facts/fence | 五类 action 明确区分 | 对所有调用同步 PDP 会形成单点；对所有调用使用缓存又无法满足撤销即时性，必须按风险付费 |
| Flowable 保存流程执行，Foundation 保存 ApprovalCase/Grant | Flowable 只拥有 workflow execution；Foundation 只拥有授权申请关联、最终 Grant、ExecutionPermit 和该 Grant/operation 的单次消费状态 | Flowable 任务完成不等于授权；Foundation 经回调验证和当前授权复核后才签发 Grant/permit；v1 每个 Grant/operation 只允许一个 permit，避免双写同一状态 |
| 业务本地保存审计事实，中央保存审计查询视图 | 业务本地审计/outbox 是源，中央只是带来源位置的投影 | 两个存储不是双事实源；中央可重建，源序列和 gap 检测可证明完整性 |
| Envelope 由业务 workload 私钥本地签名，又要防伪造 | 签名只证明受注册 workload 在其 issuer scope 内作出断言，不代表该模块绝对可信 | 首跳必须先认证，跨 hop 只能缩权；被攻破模块仍可能在授权范围内冒充和窃取数据，该残余风险必须接受、监测并缩小，而不能宣称零信任 |
| 最小单主机可交付与 HA | 单主机运行全部真实 Foundation 组件，可作为小规模生产形态；HA 是独立部署等级 | 单主机不等于假 Foundation，也不承诺节点级高可用；两者仅共享存储拓扑和运维等级不同 |
| 内容 revision 与同步新鲜度 | revision 标识内容；后台快照由本次新签 `PolicyAttestation` 证明同步，fence 由 `FenceAttestation` 证明 exact facts | 旧 revision 可能仍是当前 head，也可能只是被长期缓存；不同粒度不能复用一个 attestation 结构 |
| 同一主体需要稳定摘要，但 session/delegation 会变化 | 拆分稳定 `principal_digest` 与当前 `execution_context_digest` | 审批自批检查必须绑定稳定主体，当前撤销和 fence 又必须覆盖可变执行状态；单一摘要无法同时满足 |
| RBAC 事实保存在 Foundation，本地 PEP 又必须离线决策 | Foundation 为每个目标 scope 确定性合成一份完整 `PolicyBundle`，签名 compiler owner/revision/version/input digest | 既保留 RBAC 唯一权威，又让业务只依赖一份可验证签名材料；SDK 不解析内部角色表、不合并多份 bundle，也不从 hint 补角色 |
| 运行中的短期降级与进程重启后的恢复 | 只有当前进程可用 monotonic 锚继续有界降级；重启必须在线重新 attestation | 重启后旧单调锚失效，无法证明材料没有被回滚或 replay；牺牲可用性换取可证明 freshness |
| Fence 提供当前事实，但授权必须由本地 PEP 产生 | Fence 返回完整签名当前策略材料、`FenceAttestation` 绑定的精确 identity/registration facts 和 Grant/Permit，不返回 `effect` | 只依赖远程 effect 会把本地 PEP 变成远程票据执行器；exact facts 与本地重算才能保持控制面/执行面分离 |

### 0.4 不照搬的参考表述

- 不承诺“100% OpenAI 兼容”。兼容范围由具体业务 SKU 的字段、流事件、错误和 SDK 向量定义，不属于 Foundation。
- 不设置“全域唯一 MCP 入口”，也不把知识、本体和记忆合并为三元 `ContextPlugin`。Foundation 只提供横切契约，不吞并有损领域语义。
- Envelope 不携带原始 User-JWT、access token、client secret、cookie、provider key 或其他可重放凭证。
- 不承诺“纳秒 PEP”、固定“200ms 构建”、固定“UDS 小于 0.2ms”或“100% 内存回收”。本文只给出有测试环境边界的待实测预算。
- 不把 Zero-Env 描述为绝对安全。凭据仍可能通过参数、内存、日志、响应反射和允许的网络泄露；Foundation 只提供通用身份和审计控制，业务运行时仍需 OS 隔离和出网控制。

## 1. 产品范围与交付边界

### 1.1 产品范围

Foundation 包含以下通用能力：

1. 通过 Keycloak 接入 OIDC SSO、外部 IdP 联邦、OAuth2 机器客户端和基础 token/JWKS。
2. 管理 tenant、组织单元、外部用户映射、membership、caller、client mapping、workload、RBAC、URN 命名空间、session、delegation 和信任事实。
3. 接收并审核业务 Manifest，发布资源类型、action、Hook 和微前端元数据，不解释业务含义。
4. 作为 PDP 控制面，签名、发布、同步和撤销策略；向 SDK 提供可验证快照、同步 attestation 和高风险动作的 `AuthorizationFence.GetCurrent` 完整签名当前策略材料、精确 facts/fence、Grant/ExecutionPermit。
5. 提供受控管理审批（完整 v1），将 Flowable 的执行结果转换为独立、可撤销、可重新授权的 ApprovalGrant。
6. 接收业务审计与通用 UsageRecord 的异步投影，提供成本归因和审计完整性检查。
7. 提供 Portal Shell、BFF 登录态、权限过滤和受信/第三方微前端隔离。
8. 通过本地 OTel Collector 接入标准日志、指标和 trace 后端。
9. 提供多实例、事件投递、幂等、备份恢复、滚动升级和故障隔离所需的控制面机制。

### 1.2 非目标

- 不实现 OIDC Provider、OAuth 授权服务器、BPMN 引擎、trace 系统、SQL 数据库、前端框架或通用日志查询引擎。
- 不保存 ARS 或其他业务的资源实例、知识文档、图数据、模型路由、Agent loop、MCP task、provider grant、任务 deadline 或行级业务记录。
- 不把业务资源 ACL 搬进 Foundation。资源 ACL 是业务领域事实，但只能与 Foundation policy 取交集，不能扩大 Foundation 已允许的范围。
- 不生成业务 SQL，不知道业务表结构，也不通过远程过滤服务替代业务 DataScope 编译。
- 不提供运行态秒级 HITL。端侧弹窗、终端确认、Agent 状态机挂起和恢复由业务运行时负责。
- 不把 OTel metric 当账单事实，不在 Foundation 内解释 token、embedding、rerank 等领域 meter。
- 不做跨区 active-active 写入，不用 Redis 或消息系统替代 PostgreSQL 的授权事实和一致性。
- 不在首版提供自定义 BPMN 设计器、任意脚本 Hook、远程代码下发或无隔离的第三方微前端。

### 1.3 SKU 与生产 BOM

| 交付形态 | 业务模块 | 强制公共 BOM | 条件组件 | 对外边界 |
|---|---|---|---|---|
| 公共底座 | 无 AI 业务实体 | Foundation API/worker、Keycloak、Foundation PostgreSQL、Portal BFF/Web、同步签名能力、OTel Collector | 完整 v1 扩展：Flowable（启用 `CRITICAL_APPROVAL` 时强制）、审计/用量后端、标准可视化后端 | OIDC、Foundation 管理 API、OTLP、通用注册与策略契约 |
| SKU 1：AI 资源中台 | ARS 及其独立数据库/worker | 公共底座；ARS 每个接入进程内嵌兼容官方 SDK | 启用审批 action 时必须部署完整 v1 Flowable 扩展 | OpenAI-compatible profile、MCP facade 和 ARS 原生领域 API |
| SKU 2：端云 Agent 平台 | Agent 云和微客户端运行时 | 公共底座；各服务端接入进程内嵌兼容官方 SDK | 启用审批 action 时必须部署完整 v1 Flowable 扩展 | Agent API、WS 隧道及契约化端侧接口 |
| SKU 3：企业全栈套件 | ARS 与 Agent 两个独立内核 | 同一份公共底座；两个内核分别使用兼容 SDK | 按实际 Manifest 启用扩展 | 内核间只通过公开协议组合 |
| 第三方业务模块 | 独立业务服务及数据 | 公共底座、兼容官方 SDK、已分配 namespace | 按声明的审批和观测能力 | 业务自有 API 与 Foundation 通用 Manifest |

外部 OpenAI/MCP/HTTP client 不必因为调用业务公开协议就嵌入 Foundation SDK；强制 SDK 的对象是被平台纳管、执行 PEP 和生成/验证内部 Envelope 的业务模块。外部 client 仍须按公开 API 完成认证，不能借标准协议绕过 Foundation 授权。

最小私有化部署可在单台主机上运行真实 Keycloak、PostgreSQL、Foundation API、worker、Portal BFF/Web 和本地 OTel Collector，并使用真实签名密钥和持久卷。单主机生产形态没有节点级 HA，必须明确备份、恢复和停机窗口；它不允许用 fixture、进程内假 IdP 或业务本地 IAM 代替上述组件。

### 1.4 与业务模块的职责边界

| 能力 | Foundation | 业务模块 | 禁止事项 |
|---|---|---|---|
| 通用身份 | 外部身份映射、tenant/caller、client、session、delegation、workload 和信任 | 消费验证结果，不另建通用用户或客户端权威 | 业务私有签发 caller token、另建 role/client/policy 写 API |
| 资源授权 | URN/action、RBAC 编译、策略、freshness、撤销和 fence | 资源实例 ACL、行级规则、provider grant、任务 binding/deadline | 业务 ACL 绕过或放大 Foundation allow |
| 普通调用 | 异步提供签名控制材料 | 官方 SDK 本地 PEP、业务 DataScope 编译与执行 | 每次普通调用同步 Manifest/PDP/日志服务 |
| 高风险调用 | `AuthorizationFence.GetCurrent` 完整签名当前策略材料、精确 facts/fence、审批 Grant/ExecutionPermit | 唯一 PermitConsumption、CAS SEND_STARTED、幂等准备、副作用前复核、领域副作用和对账 | 用审批记录、远程 effect、旧 permit 或缓存 allow 代替当前授权 |
| 审计与成本 | 通用投影、gap/lag、价目和归因 | 源审计事实、领域 meter、业务事务内 outbox | 中央投影反向成为源，或 OTel 指标直接记账 |
| UI | Shell、登录、通用权限展示和视图安全 | 业务页面和业务 API 最终鉴权 | 以按钮隐藏、postMessage 或 remote 注册代替 API 授权 |

### 1.5 生产不支持清单

以下配置即使技术上能够启动，也不属于受支持生产部署：

- 缺少 Foundation 任一核心控制面组件、官方 SDK 或有效契约兼容证明。
- 通过环境变量、启动参数或请求 Header 切换 standalone/managed、关闭 PEP、关闭 Manifest 校验或信任自报 tenant/caller。
- 业务服务自行创建通用 tenant、user、role、OAuth client、delegation、policy 或信任根，并与 Foundation 双向同步。
- 使用 Keycloak group/role claim 与 Foundation RBAC 同时决定同一权限。
- 用本地缓存、事件已到达或 Redis 正缓存代替 fresh primary fence。
- 使用开发 fixtures、mock JWKS、自签永久 token、静态永不过期策略或旧注册回执绕过生产 bootstrap。
- 用中央日志、审计、成本、Portal 或 Manifest 注册服务的可用性替代业务 API 的最终授权。

## 2. 逻辑架构与依赖方向

### 2.1 组件拓扑

```mermaid
flowchart TB
    IdP["企业外部 IdP"]
    Browser["管理用户浏览器"]
    KC["Keycloak<br/>OIDC SSO / IdP 联邦 / Client / JWKS"]
    BFF["Portal BFF + Web"]
    API["Foundation API<br/>无状态控制面"]
    Worker["Foundation Worker<br/>注册对账 / 投递 / 投影"]
    DB[("Foundation PostgreSQL<br/>身份授权与平台事实")]
    Flowable["Flowable<br/>完整 v1 审批扩展<br/>启用 CRITICAL_APPROVAL 时强制"]
    Signer["策略与同步签名能力<br/>KMS/HSM 或受控密钥服务"]
    SDK["业务进程内官方 Foundation SDK<br/>本地 PEP / Envelope / 缓存"]
    Business["ARS / Agent / 第三方业务模块<br/>独立 API、worker 与数据库"]
    Collector["本地 OTel Collector"]
    Obs["既有 OTLP 后端或<br/>Grafana / Prometheus / Loki / Tempo"]

    IdP --> KC
    Browser --> BFF
    BFF --> KC
    BFF --> API
    API --> DB
    Worker --> DB
    API --> KC
    Worker --> KC
    API --> Signer
    Worker --> Signer
    API --> Flowable
    Worker --> Flowable
    Business --> SDK
    SDK -->|bootstrap / 刷新 / fresh action| API
    SDK -->|普通调用本地执行| Business
    Business -->|审计与 Usage 异步事件| Worker
    API --> Collector
    Worker --> Collector
    Business --> Collector
    Collector --> Obs
    BFF -->|已认证管理 API| Business
```

图中普通调用的箭头终点是业务自身，不是 Foundation。SDK 到 Foundation 的连接只用于启动、注册、刷新、明确 fresh 的动作和异步控制交互；Manifest 注册、中央审计、成本和 OTLP 都不得隐式进入每次资源调用。

### 2.2 进程边界

- `foundation-api`：无状态 HTTP 控制面，处理身份映射、注册、策略、`AuthorizationFence.GetCurrent`、审批接入、Portal BFF 支撑和管理查询。请求内状态只来自当前认证上下文和数据库，不依赖本地内存。
- `foundation-worker`：无状态执行单元，负责 saga、注册对账、outbox 投递、审计/Usage 投影、审批回调处理、过期清理和恢复检查。任务通过数据库 lease 和 fencing 竞争，不以 Pod 名作为正确性依据。
- `portal-bff`：保存服务端 Web 会话，执行 Authorization Code + PKCE、CSRF 防护、API 代理和视图聚合。浏览器不保存 Foundation 或业务 bearer token。
- `portal-web`：静态 Shell 和经过签名的第一方/第三方视图资源。静态资源服务故障不影响业务 API 的强制 Foundation 接入状态。
- `Keycloak`：独立认证组件。Foundation 通过管理接口和认证结果集成，不修改其 token 语义来表达平台 RBAC。
- `Foundation PostgreSQL`：平台业务事实主库。审计、Usage、Flowable 和 Keycloak 可使用独立 database/schema 或独立实例，但不能因此宣称跨库原子事务。
- `Flowable`：完整 v1 的审批扩展，不是 Core 可随意省略的组件。任一启用 Manifest 声明 `CRITICAL_APPROVAL` 时必须部署；缺少 Flowable、受控模板或回调通道时，该类 Manifest 不得激活，也不能降级为 `FRESH_SENSITIVE`。
- `同步签名能力`：为策略内容和每次同步 attestation 提供受控签名。私钥不得进入 SDK、浏览器、业务数据库或普通 API 请求。
- `OTel Collector`：靠近业务和控制面部署，使用有界内存队列及可选持久队列。其后端可复用企业已有 OTLP 平台，也可以组合 Grafana、Prometheus、Loki、Tempo；这些后端不承担授权事实。

### 2.3 自研与开源分工

| 能力 | 承担组件 | Foundation 自研范围 |
|---|---|---|
| OIDC、SSO、IdP 联邦、机器 client、JWKS | Keycloak | client/mapping saga、认证结果到平台身份的关联、审计和生命周期治理 |
| 组织、tenant/caller、RBAC、URN、session/delegation、策略 | PostgreSQL + Foundation API | 权威模型、写 API、事务、撤销、签名发布、fresh fence |
| 管理审批执行（完整 v1） | Flowable | 受控流程模板、ApprovalCase/Grant、回调验证和当前授权复核 |
| 可观测采集 | OTel Collector 及标准后端 | 通用语义约定、隐私过滤、审计与 Usage 的独立持久事实 |
| Portal 基础 | 成熟 Web 框架和服务端 BFF 模式 | Shell 集成、视图签名/版本/权限、CSP 和第三方隔离 |
| 数据与投递 | PostgreSQL 事务、LISTEN/NOTIFY、polling | outbox/inbox、lease/fencing、幂等、重建和一致性 |

自研代码只覆盖平台特有模型和集成。选择开源组件并不自动解决租户隔离、撤销、故障和跨库一致性，这些仍由本文的事务和验收设计承担。

### 2.4 依赖规则

1. Foundation 不 import ARS、Agent 或第三方业务包，不读取业务数据库，不根据 AI 资源类型分支。
2. 业务模块只通过官方 SDK 和公开 API 依赖 Foundation；不得直接写 Foundation 数据库或调用 Keycloak 管理接口创建影子身份。
3. Portal 与业务 UI 可以组合，但 Portal 不成为业务服务间调用代理的必经链路。
4. Foundation 对 Flowable、Keycloak 和观测后端的适配必须置于各自边界内，不能把其内部表模型泄漏为业务公共 API。
5. 中央审计、Usage 和成本投影只消费通用事件，不向业务源库反向写入“已审计”“已计费”事实。

## 3. 身份、组织与调用链

### 3.1 身份概念

- **外部用户身份**：由企业 IdP/Keycloak 认证的主体，只证明“认证系统认为是谁”。
- **Foundation user mapping**：把外部 issuer/subject 关联到稳定平台用户记录；一个外部身份可按要求关联多个 tenant membership，但不能由请求参数自选未授权身份。
- **tenant**：数据、策略、配额和计费边界。跨 tenant 访问必须显式建立平台授权，不允许通过全局 ID 猜测。
- **org unit 与 membership**：描述用户在 tenant 内的组织归属和有效状态，是策略输入，不直接等同于业务资源 ACL。签名 `IdentitySnapshot` 与 fence identity facts 都必须携带 `OrgUnitRecord`（tenant、org unit、state、revision、not_before、valid_until）；`ORG_UNIT_ID` selector 只在 membership 有效且 org unit 当前 `ACTIVE` 时匹配。OrgUnit 状态变化必须在同一事务推进 identity revision 与 identity epoch，使 selector 基于当前状态重新求值，但不改变稳定 `principal_digest`，也不能只保留 membership 中的旧 `org_unit_ids`。
- **caller**：逻辑调用方安全边界。同一 tenant 的不同 Agent 产品、内部系统或外部集成应是不同 caller，资源默认不共享。
- **client**：Keycloak 认证的机器凭证主体。client 只证明凭证身份，不能单独决定 tenant/caller；Foundation 的启用 mapping 才完成授权关联。
- **workload**：被纳管业务服务的运行身份，用于 Manifest 注册、控制面访问和 Envelope 签名。workload 与外部 caller client 是不同身份，不能混用权限。
- **actor/end user**：caller 内实际操作者或委托主体。没有用户上下文的纯机器调用使用 caller-only 语义，不得伪造 end user。
- **session 与 delegation**：分别表达交互登录代际和调用链授权。二者都可撤销，撤销事实属于 Foundation，不属于业务缓存。

所有稳定身份和验证证据分离。合法 key rotation 不应改变长期资源 owner；token 代际、验证时间和请求 ID 属于请求证据，不得改变稳定主体摘要。

Envelope、ApprovalOperation 和 FenceRequest 必须分别绑定稳定 `principal_digest` 与当前 `execution_context_digest`。前者跨 session、delegation 和请求重试保持不变，供审批自批检查、资源 owner 和稳定审计归因使用；后者必须随 session/delegation/fence 等执行状态变化，并由接收方用当前签名状态复核。不能用同一个摘要同时承担稳定主体和可变执行上下文语义。

ActorAssertion 的签名 body 只保留一份身份与执行事实：顶层 `issuer` 和 `AssertionActorContext{principal,execution_facts}`。session/delegation/identity revision/identity epoch 只存在于 `AssertionExecutionFacts`，不再以顶层副本重复出现，也不在 body 内预置 assertion digest/reference，避免自引用。首跳先校验 JWS 算法、实际签名 key thumbprint、body issuer 和 TrustBundle，再从 body 计算 assertion digest，最后把 `{actor_issuer:issuer,actor_issuer_key_thumbprint:实际验签 key,assertion_digest:重算值}` 与 execution_facts 合成签名 Envelope 使用的完整 ExecutionContext，并将 execution_facts 的 schema 改为 `omni.foundation.execution-context.v1`。body issuer 必须等于 TrustBundle 中实际验签 issuer，reference 的 key/digest 必须等于刚完成的验签结果；任何 issuer/key/digest 或 execution_facts 不一致都在 PEP/Fence 前拒绝。跨 hop 时 assertion reference 逐字段相等并由接收方使用当前 TrustBundle 复核，不能从 hint、issuer 列表或 FenceResponse 反推。`execution_context_digest` 的唯一 preimage 是完整 `{schema,contract_version,principal_digest,session,delegation,assertion_reference,identity_revision,identity_epoch,extensions}`；schema、assertion reference 或任一已注册 extension 变化均必须改变摘要。PrincipalContext 的摘要输入同样必须包含 `schema`、`contract_version` 及其余完整字段。

`CALLER_ONLY` 和 `SERVER_SESSION` 的 assertion reference 为 null 时，FenceSource、AsyncContextRecord 的 assertion digest、IdentityFacts.actor_issuer 和 FenceEvidence.assertion_digest 必须全部为 null；null reference 与任何非空 issuer/key/digest 的组合均拒绝，禁止以占位 digest 通过闭合 schema。带 ActorAssertion 的主体则要求三字段完整且与首跳验证结果一致。`RAW_TLS_EPHEMERAL` 等独立外部证据另用显式 evidence 对象、issuer/subject/evidence domain 和绑定规则，不得复用 ActorAssertion 字段。

### 3.2 浏览器 SSO 与 BFF 会话

1. Portal BFF 使用 Authorization Code + PKCE S256，验证 state、nonce、issuer、audience、签名、时间和 code 一次性交换结果。禁止 Implicit 流程和浏览器自行提交 token claims。
2. Keycloak token 保存在 BFF 服务端会话中；浏览器只接收 opaque、随机、高熵的会话 cookie。cookie 使用 Secure、HttpOnly、合理 SameSite 和 `__Host-` 约束，不写入 localStorage。
3. BFF 根据外部 issuer/subject 查询 Foundation user mapping、tenant membership 和 session epoch。SSO token 不能直接作为 caller token，也不能凭其 group/role claim 调用业务资源。
4. BFF 调用 Foundation 或业务 API 时，使用自身 workload 身份以及经 Foundation 验证的会话/委托上下文生成契约化调用证明。业务重新认证 BFF workload，并通过 SDK 验证 actor/delegation 和当前策略。
5. 所有状态变更请求要求 CSRF token 或等价同源证明，校验 Origin/Referer，不接受仅靠 SameSite 的多租户写操作。CORS 默认拒绝跨源凭证请求。
6. logout 先在 Foundation 主库提升或关闭对应 session epoch，使 BFF 后续请求立即失败，再撤销 Keycloak 会话并清除 cookie。Keycloak 撤销失败必须重试和告警，但不能回滚 Foundation 已生效的拒绝。
7. BFF 每次请求检查 Foundation session 状态或其极短、可撤销的服务端会话记录；长期缓存不能让已登出用户继续管理操作。业务侧普通调用仍按 action freshness 边界处理已下发委托。

### 3.3 机器 client 与 caller mapping

机器 access token 只用于认证 Keycloak client。SDK/入口服务必须验证 issuer、audience、签名、有效期和 token 类型，再从 Foundation 已验证控制材料中取得 client 到 tenant/caller 的启用 mapping。请求中的 tenant、caller 或角色 hint 只能用于一致性检查，不能创建或提升 mapping。

client 与 mapping 的创建采用可恢复 saga：

1. 以稳定幂等操作创建或轮换 Keycloak client，记录处于未完成状态的 saga。
2. 在 Foundation PostgreSQL 中创建 client mapping，但保持未启用。
3. 回读 Keycloak 实际状态和 Foundation mapping，核对请求摘要、所属管理主体和预期配置后，在同一 Foundation 事务中启用 mapping 并提交审计/outbox。
4. 任一步失败可重试同一操作。无法完成时先保持 mapping 禁用，再撤销或禁用孤立 Keycloak client；对账 worker 定期发现两边 drift。

禁用顺序相反：先在 Foundation 主库禁用 mapping 并提交撤销，使 fresh 路径立即拒绝，再撤销 Keycloak 凭证。Keycloak 暂时不可用不能使 Foundation mapping 自动恢复。两个系统之间不伪装分布式原子事务，也不让 Keycloak 管理事件反向覆盖 Foundation 的禁用事实。

### 3.4 JWKS 与 token audience

- JWKS 只按已配置 issuer 的固定信任地址获取，禁止使用 token 中的 `jku`、`x5u` 或自报 URL 自举信任。
- 缓存按 issuer 和 key 标识隔离；未知 key 只允许有界、限频刷新，不能把网络失败解释为有效。
- 每个 API 明确自己的 audience 和接受的 token 类型。IdP token、client token、delegation、Envelope、审批回调和 webhook 不能互换。
- 正常 key rotation 与安全撤销分开。rotation 允许契约规定的短暂重叠；撤销必须进入 Foundation 信任/撤销事实，fresh action 不得继续接受旧 key。
- 只验证 JWT 签名不等于验证当前授权。membership、caller mapping、session/delegation 和策略仍须通过本地有效快照或 fresh primary 校验。

### 3.5 外部身份到组织授权

首次出现的外部用户不会自动获得 tenant 权限。平台支持受控邀请、管理员绑定或已批准的组织同步规则，将外部 subject 映射到稳定用户，再创建 membership 和角色绑定。自动同步只能由配置的权威来源驱动，并具有版本、审计和撤销；同步进 Foundation 后，Foundation PostgreSQL 是平台 membership/RBAC 唯一权威，不再同时相信 Keycloak group claim。

删除外部用户或 IdP 失联时，认证和平台授权分别处理：Keycloak 阻止新的登录；Foundation 可立即禁用 mapping/membership、提升 session epoch 并撤销 delegation。外部 IdP 暂时不可用不自动删除平台组织记录，但也不能通过旧缓存无限延长权限。

RBAC 不通过 SDK 运行时查询 Foundation 内部表或读取未签名角色 hint。Foundation 使用版本化、确定性的 RBAC compiler，把角色、role-binding 和 permission-grant 编译为目标 scope 的唯一完整合成 `PolicyBundle`：TENANT 输入仅限适用 GLOBAL/本 tenant，CALLER 输入仅限适用 GLOBAL/本 tenant/本 caller，按固定顺序合成；规则带 `source_scope`，bundle 带 `policy_dependencies` 和 `composition_digest`，DENY 优先于 ALLOW 和 `APPROVAL_REQUIRED`。`rbac_input_digest` 只覆盖实际参与该 bundle 的输入（每个参与 scope 的完整 RoleDefinition/RoleBinding，含未生效/非 ACTIVE 项，按 scope 排序），其他 tenant 的角色变化不得改变该摘要。compiler owner、版本、revision 和 input digest 全部是签名策略材料，并进入恢复检查点和审计；同一 revision 的编译结果必须可复现。业务 PEP 只消费这一份签名 bundle、签名 principal/execution 状态和自身资源 ACL，不得自行合并 scope、解释角色层级或补全角色，也不得接收其他 tenant/caller 的规则元数据。

### 3.6 委托与 Context Envelope

首跳必须先验证外部 client 或用户会话，取得 Foundation 当前 tenant/caller/actor 和允许委托范围，之后才能由已注册 workload 使用私钥在本地签名 Envelope。Envelope 是短期、audience 限定、可验证的上下文断言，不是 bearer token 容器，不包含任何原始凭证。

跨 hop 处理必须满足：

1. 每个接收方验证 workload 签名、信任状态、issuer scope、audience、有效期、委托链连续性、签名 principal/execution 摘要、`AuthorizationScope` 和当前撤销/freshness。
2. 后续 hop 只能对签名 `AuthorizationScope` 做结构性缩权：action、resource type/selector、operation、payload 和 ResourceFacts 必须全等，DataScope 只能等于父级或在实际 JSON AST 的 `AND` 参数中直接包含未改写的父级并只新增约束（结构写法 `AND[parent,extra]`），字段投影只能取子集，deadline 不得延长；不得更换 tenant/caller 或稳定 principal，不得增加角色。`ALL` 不是合法算子，也不存在额外 normalization 字段，规范化只由闭合 AST 的排序、去重和结构判定。v1 禁止 collection→instance 及其他 resource selector 粒度转换，实例粒度变化必须重新完成首跳精确授权。实际请求必须与签名 scope 逐项匹配，不能把 action/resource 当作未绑定的 PEP 调用参数。凭证扫描必须按结构路径精确豁免，仅 `authorization_scope` 与 `token_id_digest` 结构位置可通过；extension 或 semantic header 使用同名键不能绕过。其他 header/扩展键先按 camel/kebab/snake 边界 tokenize，任何 auth/token/secret/credential 语义即使不含 Bearer 值也不能进入摘要。
3. caller-only 上下文不能通过请求中的 user、agent、session 等 hint 变成用户委托上下文。所有 actor 子身份只能来自已验证事实。
4. 每跳保留可审计的委托链、父 scope 摘要和策略/compiler 版本，但下游只获得完成操作所需的最小签名身份投影与授权范围。`scope_digest` 只从签名 `authorization_scope` 本地重算，不是 Envelope payload 字段；出现该额外字段即按闭合 schema 拒绝。
5. 对高风险副作用，Envelope 的签名和短期有效不能替代 fresh fence、操作幂等和防重放。

下游必须仅使用签名 ActorContext/AuthorizationScope、当前 TrustBundle/IdentitySnapshot、精确 Identity/Fence 状态和签名 PolicyBundle 构造 PEP 与 FenceSource。ActionInvocation 的比较基准只能是由成功验签 Envelope 或受信派生器构造的 `VerifiedAuthorizationScope` provenance seal；裸 dict、普通对象、序列化 scope 和自报摘要都不能替代验签 provenance。其中 `actor_issuer`、`actor_issuer_key_thumbprint`、`assertion_digest` 逐项来自签名 `execution.assertion_reference` 并经当前 TrustBundle 复核。请求体、query、业务缓存或 Header 中与这些材料不一致的身份、角色、session、delegation、action、DataScope 或 deadline 一律不能进入授权输入。

Envelope audience 说明允许接收的 workload 目标，不唯一标识 tenant/caller。同一 audience 的 multi-tenant/caller workload mapping 属于后续注册事实源，当前仍为 UNCOVERED；tenant/caller 只能从签名 actor、当前注册 mapping 与当前授权材料取得，禁止把 audience 映射固定成单一 tenant。`HTTPBody` raw bytes 只驻留同一次受控 binding 的私有内存，不进入线对象、日志、`repr`、例外、审计、事件、trace 或公共 getter；content type 必须在 1..256 字符内。`iat`/`nbf`/`exp` 保持 schema NumericDate 上界，语言原生时间转换溢出统一按 `invalid_request` 拒绝，不得泄漏未分类运行时异常或产生副作用。

workload 私钥按服务或实例隔离，优先由 KMS/HSM 或受控密钥文件保护，支持重叠轮换和紧急撤销。若模块被攻破，攻击者可能使用该 workload 密钥在其允许 issuer scope 内伪造 actor、调用有权限的下游并读取本模块可访问的数据。平台通过最小 scope、短委托、audience、fresh fence、异常审计和快速撤销缩小爆炸半径，但不声称能从一个已完全控制的进程中恢复零信任。

异步任务必须在业务持久存储中保存完整签名的 `AsyncContextRecord`，而不是只保存可被业务重写的摘要。记录至少固定签名 principal/execution、完整 `AuthorizationScope`（含 action/resource/DataScope/字段投影/operation/deadline）、原委托范围和父 scope 摘要；记录**不持久化 `scope_digest` 派生字段**，worker 必须从 `authorization_scope` 重算。纯记录验证只证明签名、结构、原 workload 和记录自身绑定，不接收也不推断 current actor，不能单独作为执行许可；restore/admission 必须显式取得 current actor，并要求 principal 一致、identity epoch 相等、revision 只能前进，session/delegation/assertion reference 与记录双向 presence 相等。原值 null 时 current 不得新增，原值非 null 时 session/delegation 必须完整 canonical 对象相等、assertion reference 必须完整相等，禁止恢复时新增、删除、漏字段或以语义等价替换现有安全事实。worker 每次执行前还重新验证 client/mapping、membership、`OrgUnitRecord`、策略、action 对应 manifest/workload 撤销和资源 ACL，并重新构造本次 `ResourceFacts` 校验 `resource_attribute_digest`。普通本地任务使用完整 `IdentitySnapshot`/`RegistrationSnapshot`，fresh/审批任务使用当次 `IdentityFacts`/`RegistrationFacts` 和独立 `FenceAttestation`，不得为任务启动或普通快照接受伪造 fresh 请求。`FRESH_SENSITIVE` worker 只重新执行 fence，不申请或消费 ExecutionPermit；`CRITICAL_APPROVAL` worker 才使用 permit，且同一尚未发送的操作必须沿用已绑定的唯一 permit，不能重新消费 Grant 或申请新 permit。进入 `SEND_STARTED` 或结果未知后，不得为同一操作申请新 permit、重新发送，只能对账原发送尝试。只有新 scope 是原 scope 的结构性子集、deadline 未延长且当前状态全部有效时，worker 才能用自身 workload 重签短期 Envelope；记录缺失、签名失效、scope 不可比较、deadline 已过或重检失败均不得执行或产生下游 Envelope。

### 3.7 防 IDOR 与行级隔离

业务 API 的资源查询必须同时约束 tenant、caller、资源 owner/ACL 和当前 ActorContext/DataScope，不能只按资源 ID 查询。跨租户外键使用包含 tenant/caller 的复合键；数据库 RLS 是第二道防线，不代替应用鉴权。对象级读取和写入无论资源不存在、跨 tenant、存在但无权还是已撤销，外部统一返回 `404 not_found`，状态码、响应体形状、字段和可观察时序不得形成存在性 oracle；`403` 只用于不绑定具体对象的操作，或明确允许披露存在性的管理对象。内部审计可以记录真实拒绝原因，但不得进入外部响应。

缓存键必须包含完整有效授权上下文、资源版本、策略/信任代际和 DataScope 摘要。禁止只按 token ID、caller ID 或资源 ID 共享正缓存。secret reference、provider grant 和任务 binding 只能在原授权上下文及当前授权同时允许时解析。

Foundation 下发的 DataScope 是版本化、声明式约束，不是 SQL。业务模块在分页、计数、聚合、导出和逐条读取之前，使用本服务字段映射和算子白名单把它编译为自身查询：

- 不支持的字段、算子、类型、空值语义或组合必须 fail-closed，不能忽略后继续查询。
- Foundation DataScope 与业务资源 ACL 取交集；任一编译或授权失败都拒绝。
- 不能先分页/计数再做内存过滤，否则会泄露总数、破坏页边界并产生跨页不一致。
- Foundation 不下发 SQL 片段、表名、数据库函数或业务连接信息；SDK 也不替代业务编译器。

## 4. 单一事实源与一致性矩阵

### 4.1 所有权原则

“单一事实源”不是所有数据放一个数据库，而是每类事实只有一个权威写入口、一个可识别 revision 和明确撤销路径。只读缓存、事件投影、Keycloak 认证记录和 Flowable 执行记录不能越权成为另一种平台授权事实。

下表中的“动作预算”指第 6 节的 action 最大陈旧：`LOCAL_READ` 不超过 300 秒，`LOCAL_WRITE` 不超过 60 秒，fresh 类为零。所有缓存还必须受 `valid_until`、已知撤销、head 回滚和信任缺口约束，不能因为未到时间上限就继续使用。

| 事实 | Owner 与唯一写入口 | 只读投影/消费方 | revision 与撤销 | 最大陈旧 | 恢复点 |
|---|---|---|---|---|---|
| 外部用户凭证、IdP 联邦 | 外部 IdP；Keycloak 管理配置 | Keycloak token；Foundation user mapping | IdP/Keycloak 自身版本；禁用认证主体 | 不超过 token 有效期；平台授权另受动作预算 | Keycloak 配置备份加 Foundation 恢复检查点；无法证明时重新认证 |
| OAuth client 凭证与基础 JWKS | Keycloak 管理面 | SDK token 验证缓存；Foundation client mapping | Keycloak key/client 状态；Foundation mapping 可独立禁用 | JWKS 有界缓存；授权仍按动作预算 | Keycloak 与 Foundation saga 对账；孤立 client 不得自动启用 |
| tenant/org/user mapping/membership | Foundation PostgreSQL 管理 API | SDK 身份快照、Portal 查询 | 单调身份 revision、禁用、identity epoch；`OrgUnitRecord.state/revision` 与 membership 同快照；禁用 org unit 推进 identity revision | 按动作预算；fresh 同步主库 | Foundation PITR、签名检查点和 identity epoch；恢复时校验 OrgUnit 当前状态 |
| caller 与 client mapping | Foundation PostgreSQL 管理 API/saga | SDK caller 快照、BFF | mapping revision、禁用、epoch | 按动作预算；fresh 同步主库 | 与身份事实同点恢复并与 Keycloak 对账 |
| workload 与 actor issuer trust | Foundation 信任管理 API；私钥在 KMS/HSM | SDK 验签材料 | key/root revision、重叠轮换、紧急撤销 | 按动作预算；已知撤销立即失效 | trust/root/revocation 与不可变签名检查点核对 |
| RBAC 编译输入与 URN 绑定 | Foundation RBAC compiler 为唯一 owner；Role、RoleBinding、PermissionGrant 由授权管理 API 写入 | SDK 本地 PEP 只消费一个目标 scope 的完整合成 `PolicyBundle`；Portal 仅消费权限投影 | role/binding revision；`policy_dependencies`、`source_scope`、`composition_digest`；compiler owner/version/revision 与 `rbac_input_digest` 全部签名并随 policy head 发布和撤销 | 按动作预算 | compiler owner/version/revision、input digest、binding revision、PolicyHead 与 identity epoch 同批次恢复 |
| session/delegation 与 revocation | Foundation PostgreSQL | BFF、SDK、fresh fence | session/delegation revision、epoch、显式撤销 | BFF 管理请求近实时；业务按动作预算，fresh 为零 | session、delegation、fence 同点；不确定则提升 epoch |
| AuthorizationFence | Foundation primary PostgreSQL | 仅 fresh 请求同步读取；事件仅提示失效 | 单调 fence epoch 与精确撤销事实同事务；`FenceAttestation` 固定五组件摘要，不要求完整 `identity_snapshot_digest` | fresh 类为零；不得由事件或缓存替代 | fence、`FenceAttestation` 与全部撤销事实同恢复点 |
| Attestation/Bootstrap/Fence/PermitIssue nonce | Foundation primary PostgreSQL 的持久 NonceStore | 对应签发 API；跨实例共享 | 每个 nonce 至少 128 bit；`(purpose,nonce)` 唯一键和签发前原子消费；内存缓存或业务 ReplayStore 不能替代 | 消费记录至少保留到对应响应 `valid_until + 120s` | 检查点记录 nonce 水位；恢复不确定即提升 identity/fence epoch 并使旧 nonce 失效 |
| namespace/Manifest/action/Hook/view | Foundation 注册 API 与发布 API | 完整签名 `RegistrationSnapshot`、fresh `RegistrationFacts`、Portal、PDP | 不可变 digest、accepted/active/disabled/revoked head、签名 EffectiveActionDescriptor；`Revocation` 支持 MANIFEST/WORKLOAD/MICROFRONTEND，撤销与 head/fence epoch 同事务 | 启动与重启必须在线重新 attestation；运行按动作及视图策略 | Manifest、RegistrationSnapshot/RegistrationFacts、effective action、head、签名和撤销同点恢复 |
| 策略内容、同步 head 与 attestation | Foundation PDP；签名由受控签名能力完成 | 官方 SDK 已验签快照 | 内容 revision 单调；目标 bundle 完整合成且 DENY 优先；compiler owner/version/revision/input digest 固定；后台 `PolicyAttestation` 每次刷新新签；撤销不可回滚 | `effective_now` 到界或 `valid_until` 到界即拒绝 | policy/trust/PolicyAttestation/FenceAttestation key/head 与检查点一致 |
| Approval workflow execution | Flowable 流程 API | Foundation 只读执行投影 | Flowable 执行版本和任务状态 | 不直接用于授权 | Flowable 备份与 Foundation Case 对账，不以投影补签 Grant |
| ApprovalCase、ApprovalGrant 与 ExecutionPermit | Foundation 审批 API/回调处理器 | 业务回调、`AuthorizationFence.GetCurrent` | Case/Grant revision、到期、撤销；v1 每个 Grant/operation `max_uses` 固定为 1、至多一个 permit、单次消费；`remaining_uses` 只能为 1 或 0，不提供多 use 范围 | `CRITICAL_APPROVAL` 同步为零 | Grant、单次消费状态、permit、撤销、回调 inbox 与 fence 同点；不确定不复活 |
| Envelope jti replay | 各业务服务的持久 ReplayStore，同服务跨实例共享 | SDK 验证与业务审计 | 除 `PUBLIC_NONSECURITY` 外所有受保护请求（含 `LOCAL_READ`）原子消费 `(iss,aud,jti)`；物理重试新 jti + 同幂等键 | 至少覆盖 `exp` 后约定窗口 | 业务恢复检查点记录 replay 水位；不确定时提升 replay epoch 并隔离旧 jti |
| PermitConsumption 与 SEND_STARTED | 业务数据库为唯一 owner | 业务 outbox、对账和审计 | 每个 permit 唯一消费记录；发送前 CAS 到 SEND_STARTED | 不因超时或重试延长；未知结果进入对账 | 业务检查点记录 consumption/send 水位；恢复不确定不自动二次发送 |
| 业务资源实例、资源 ACL、provider grant、任务 binding/deadline | 各业务数据库及领域 API | 业务自身查询；`ResourceFacts` 是完成 ACL 过滤后的内存投影；Foundation 仅收到通用审计 | 业务 revision/撤销；`ResourceFacts` 摘要绑定签名 `resource_attribute_digest` | 由业务契约和 Foundation 动作共同约束 | 业务独立 PITR；恢复后与 Foundation epoch/fence 对账 |
| 审计源事实 | 产生事实的 Foundation 或业务本地数据库/持久 outbox | 中央审计投影 | 来源序列、aggregate seq、gap 和 replay | 中央可延迟；源敏感审计必须先持久化 | 源事务恢复点；中央从源重放 |
| UsageRecord | 业务计量源事务/持久 outbox | Foundation 用量投影 | 来源序列、幂等、按 record_kind 固定的符号/更正关系 | 异步，不进入普通授权 | 与业务源同恢复点；投影可重建 |
| 价目与成本归因 | Foundation 价目管理 API；成本为异步只读结果 | Portal 报表 | 不可变价目版本、成本更正 revision | 不参与实时授权；按报表 freshness 展示 | 价目与 Usage 游标/投影检查点一致恢复 |

`RegistrationSnapshot` 是目标 scope 的**完整当前状态投影**，不是撤销日志的一页。它必须覆盖当前 PolicyBundle 的 `EffectiveActionDescriptor` 引用的全部 Manifest、本次请求 workload 以及这些 Manifest 声明的全部 Portal view，并保留这些被引用对象的 REVOKED tombstone；只有不再被任何可执行策略、当前请求 workload 或 Portal 清单引用的历史对象才可按保留策略移出投影。`coverage.required_subjects_digest`、对象计数和条目集合必须可按 Wire Contract 独立重算。`SnapshotHead`、后台 `PolicyAttestation` 和签名内容必须绑定 `registration_snapshot_digest`，冷启动先验证投影的 scope、coverage 和完整性，再允许 ready。`RevocationPage` 只承担增量同步与 gap replay，普通本地 PEP 使用完整 `RegistrationSnapshot` 判定 MANIFEST/WORKLOAD 状态，Portal 使用其中的 MICROFRONTEND 状态，禁止用单页撤销日志或集合 digest 代替当前状态证明。

`RegistrationFacts` 只投影本次 action 的 Manifest 与请求 workload，不含 Portal view。Manifest 的 `ACCEPTED/ACTIVE/DISABLED/REVOKED` 与 workload 的 `ACTIVE/DISABLED/REVOKED` 都是闭合 Contract 1.0 的合法线值；读取合法状态与执行授权是两个步骤，只有双方 ACTIVE 才能进入执行，其他合法状态、未知/缺失状态、exact digest 不符及 action/workload 绑定错配均不得产生副作用。`registration_revision` 的首次分配值、并发和恢复分配算法不属于本局部切片，仍由后续生产注册决策闭合；显式 revision 的 schema/golden 只证明语法和摘要。

WORKLOAD 的撤销与注册快照统一引用独立闭合的 `WorkloadRegistrationDescriptor`。Foundation 为每次不可变注册分配独立 `registration_revision`，描述符固定绑定 workload、Manifest digest 和本次注册请求实际用于签名并经 Foundation 验证的 JWS key thumbprint；Manifest revision、`RegistrationSnapshot.registration_revision` 和 `RegistrationStateRecord.revision` 的生命周期状态版本都不能代替它。更换 Manifest digest 或实际注册 key 必须产生新的描述符和更高 registration revision。`RegistrationStateRecord.descriptor` 保存同一完整对象，Revocation 的 `subject_revision` 取该 registration revision，`subject_digest` 按 Wire Contract 从描述符重算；生命周期 state/revision 不进入不可变 subject preimage，实际注册请求 key 不得从 Manifest 的候选 `key_thumbprints` 数组中任意选择。描述符自身的 `signatures` 是 Foundation 注册签名，不得与 workload 注册请求 key 混为一谈。

### 4.2 禁止影子 IAM

业务模块可以保存资源 owner、资源共享 ACL、行级规则、provider 授权和领域任务绑定，因为这些描述具体资源而非通用身份权威。但业务不得：

- 提供第二套通用 user、tenant、role、client、session、delegation、policy 或 trust 写 API。
- 把外部 IdP group 直接复制成可写本地角色并长期独立决策。
- 用“本地管理员”“紧急 token”绕过 Foundation policy 或撤销。
- 将 Foundation 的只读投影反向同步为本地可写事实，或同时向两个权威写入。
- 通过资源 ACL 将 Foundation deny、`approval_required`、过期快照或撤销状态改判为 allow。

业务紧急运维必须走 Foundation 的受控 break-glass 身份、短时高风险策略和审计流程，而不是隐藏的第二套 IAM。

## 5. Manifest、URN 与扩展注册

### 5.1 Manifest 内容边界

Manifest 是业务能力的通用声明，包含契约规定的 schema/service/API/SDK 兼容信息、服务身份、URN 资源类型、action 风险等级、Hook 切面、DataScope 能力声明、微前端元数据、依赖能力、内容摘要和签名证明。Foundation 只把这些内容作为通用元数据处理。

资源 URN 表达稳定类型和命名空间，不把具体资源实例复制进 Foundation。action 必须声明风险类别、是否产生副作用、是否需要 fresh、是否需要审批以及允许的数据范围能力。业务不能用多个别名规避高风险分类；PDP 发布时必须按实际副作用复核，Manifest 声明不能自我授予权限。

发布策略或 Hook 时，Foundation 必须生成签名的 `EffectiveActionDescriptor`。任何已发布 PolicyRule 或 Hook 对该 action 可能产生 `APPROVAL_REQUIRED`/`REQUIRE_APPROVAL` 时，effective category 必须提升为 `CRITICAL_APPROVAL`，绑定已发布审批模板、`approval-grant-v1`、OA capability、fence 和 Grant/permit 路径；目标 Core 未具备完整 v1 OA、模板不可用或 action 无法完成该路径时，整个发布操作必须原子拒绝，不能留下“策略要求审批但执行链不可用”的部分状态。Foundation 只能收紧风险等级，业务不能反向降级。

### 5.2 namespace 分配与防抢占

- namespace 由平台根注册机构分配给 publisher，再按租户或服务进行受限委托。不能采用“先启动先占”作为所有权证明。
- publisher 身份、签名公钥和 namespace 委托链进入信任事实。第三方不能使用相似名称、大小写、Unicode 规范化差异或父 namespace 未授权子路径抢占。
- 全局 namespace 与 tenant-private namespace 分开；跨租户可见的全局 URN 需要平台级审核。
- 转让、撤销和 publisher key 轮换均为版本化操作。撤销 publisher 不自动删除历史审计，但禁止新激活其 Manifest。

### 5.3 注册、审核、发布和对账

1. SDK 以已认证 workload 提交不可变 Manifest revision。API 验证 schema、契约主版本、SDK 兼容、namespace 委托、签名、action/Hook/view 完整性和摘要。
2. 注册结果只表示候选被接受或拒绝，不表示任何调用已获授权。新 namespace、高风险 action、公共视图或第三方 remote 可要求额外管理审批。
3. 发布操作把通过审核的 revision 加入 accepted 集，并以 CAS 移动 active head。策略引用必须解析到同版本 action/Hook，缺失依赖不得发布；同时重新计算签名 `EffectiveActionDescriptor`，完成 RBAC 确定性编译和审批能力校验，任一失败都不得移动 head。
4. 回滚只能指向仍在 accepted 集且未撤销的不可变 revision；紧急撤销可立即把某 digest 移出可用集合。Manifest、workload、microfrontend 的撤销分别以 `MANIFEST`/`WORKLOAD`/`MICROFRONTEND` 撤销事实表达；该事实、完整 `RegistrationSnapshot`/head 推进和 policy head/fence epoch 推进必须在 Foundation primary 同一事务提交。Manifest/workload 撤销后，即使 PolicyBundle 未重编译，对应 fresh action 也必须拒绝。MICROFRONTEND 撤销只阻止 Portal 加载、导航和权限提示，不得进入 API PEP/fresh allow；`required_actions` 只用于导航过滤，不能反推出 API 执行依赖。历史 revision 字节和审计不被修改。
5. worker 定期对比服务实际运行 digest、active head、accepted 集、SDK/API 版本和 Portal 可用视图，发现 drift 只产生对账命令或 quarantine，不创建第二注册事实。
6. 注册和对账是异步控制操作。已完成 bootstrap 的实例暂时对账失败可按动作预算继续；首次注册、未知 digest、已拒绝或已撤销 digest、完整 `RegistrationSnapshot` 与当前 head/coverage 不一致均不得 readiness。`RegistrationFacts` 只在具体 fresh/审批 action 求值时获取，不得为启动伪造 FenceRequest。

### 5.4 重启 digest 门禁

每次进程启动或重启都必须根据当前实际交付的 Manifest 计算 digest，并证明该 digest 属于已接受、未撤销且与当前契约兼容的版本：

- 不得因为上一次启动成功，就把旧注册回执套用到新的 Manifest 字节。
- 当前 digest 与已接受 digest 不一致，或完整 `RegistrationSnapshot` 显示适用 manifest/workload 当前已撤销/非 ACTIVE、缺项或 coverage 不完整时，即使旧策略快照仍新鲜，也不得复用旧注册结果或进入 readiness。
- 新 digest 可提前注册并进入 accepted 集，以支持滚动升级和安全回滚；旧 digest 只有在明确撤销后才不可用。
- 已完成过 bootstrap 的重启实例即使持有旧 accepted 证明和策略材料，也不能仅凭剩余 freshness 进入 readiness；必须先在线完成当前 bootstrap/attestation、head、撤销和精确状态校验。控制面不可达时保持 not-ready，且不得处理受保护业务流量。运行中进程断连与重启是两类状态：前者可在 `effective_now` 证明的剩余窗口内有界降级，后者不适用。

### 5.5 Hook 与微前端元数据

Hook 只声明 SDK 本地支持的确定性切面，例如决策前检查、决策后约束、字段投影和需要审批。规则只能使用契约化表达式和有限算子，输入来自已验证上下文与声明数据；禁止下发 JavaScript、Python、WASM、Shell、远程 URL 代码或任意数据库语句。

SDK 对 Hook 设置指令数、表达式深度、输入大小、执行时间和输出大小上限。未知 Hook 类型、不支持算子、非确定函数、网络/文件访问或超限均 fail-closed。Hook 可以收紧权限，不能绕过 PDP deny 或降低 action 的风险类别；若 Hook 可产生 `REQUIRE_APPROVAL`，发布器必须按第 5.1 节把 `EffectiveActionDescriptor` 提升为 `CRITICAL_APPROVAL` 并绑定模板/OA 能力，否则拒绝发布。

微前端注册只描述视图入口、制品 digest/签名、来源、Shell/API 兼容、所需 action 和安全策略。注册成功不授予用户权限，Portal 加载成功也不授予 API 权限。

## 6. PDP、PEP、freshness 与撤销

### 6.1 控制面与执行面分离

Foundation PDP 负责策略编辑、校验、RBAC 确定性编译、目标 scope 完整合成、签名、发布、撤销、同步和 `AuthorizationFence.GetCurrent`。业务进程内官方 SDK 是 PEP，负责验证快照、`PolicyAttestation`、`FenceAttestation`、签名 ActorContext/AuthorizationScope、`ResourceFacts` 和信任，评估策略与 Hook，输出 allow/deny/约束/审批要求，并把 DataScope 交给业务编译器；远程接口不返回 `effect`、匹配规则结论或可下传的 allow/deny 决定。

普通资源调用只访问本地已验签材料。策略内容 revision 是内容标识，不是新鲜度证明；即使 revision 不变，控制面每次快照刷新也必须签发并返回新的 `PolicyAttestation`，包含本次服务端有效时间、内容 digest 和当前 head。fence 则在每次请求时产生独立 `FenceAttestation`，绑定该响应中的 exact identity/registration facts，不能复用后台 `PolicyAttestation`。`AttestationRequest` 的规范摘要由服务端按冻结 schema 计算，客户端自报摘要不能作为签名依据；每个 nonce 由 primary 的持久 NonceStore 原子消费，跨实例拒绝重用。禁止通过复用静态 attestation、SDK 自己延长 `issued_at` 或只比较 revision 来宣称同步成功。

内容签名、`PolicyAttestation` 签名和 `FenceAttestation` 签名采用契约规定的用途隔离密钥：内容签名保护不可变来源，两类 attestation 证明对应粒度的本次服务端事实。全部由 SDK 按契约验证，私钥都不下发到业务进程。签名能力应有独立可用性和限流保护，防止大量模块同时刷新拖垮普通控制面。

### 6.2 快照验证与缓存

每次加载、在线刷新和重启后的重新认证至少验证：

1. schema/契约主版本、SDK 支持范围、tenant/caller/service 绑定和 action 覆盖。
2. 内容 digest、内容签名、`PolicyAttestation` 签名、head、信任链、完整 `BootstrapTrustPin`、key/root 状态和撤销；`PolicyBundle.policy_dependencies`、`source_scope`、`composition_digest` 与 `rbac_compiler_owner/revision/version`、`rbac_input_digest` 必须可验证且只引用目标 scope 允许的 GLOBAL/tenant/caller 来源。
3. 服务端有效时间的合理范围、`effective_now` 窗口、`valid_until`、identity/policy/trust epoch 和已持久化的最高 head/revision。
4. 数据完整性、大小上限、规则复杂度、`OrgUnitRecord`/membership 当前状态、完整 `RegistrationSnapshot` 及其 coverage、DataScope 能力是否被当前 Manifest 支持；fresh 响应中的 `FenceAttestation` 必须绑定 exact `identity_facts_digest`/`registration_facts_digest`，不得要求完整 `identity_snapshot_digest`。

freshness 使用本次 `PolicyAttestation` 的服务端有效时间与当前进程 monotonic 锚共同推进的 `effective_now`，不是裸 wall clock、内容创建时间或上次进程启动时间。Foundation 以可信 wall time 签发有效时间基准，SDK 验签时记录本地 monotonic 锚，此后以“签名基准 + 单调推进”计算；任何 wall clock 回拨或跳变都不得减少 age、延后 `valid_until` 或延后 deadline。对每一 action：

- 当 `effective_now` 推得的 `age >= max_stale` 时拒绝使用该快照，等号也拒绝，不能多用一个调度周期。
- 当 `effective_now >= valid_until` 时拒绝，等号也拒绝；即使 age 很小或 revision 仍是 head 也不例外。
- 未来时间异常、head 回滚、epoch 回退、撤销缺口、签名无法验证或快照不完整均拒绝。
- 对可本地执行的动作，有效使用窗口是动作 max_stale、所有适用 `valid_until`、已知撤销和信任有效期共同形成的最短边界。

单调锚只在当前进程生命周期内有效。进程一旦重启，不能把持久化的旧时间、旧 `PolicyAttestation` 或重启前的剩余窗口继续当作 freshness 证明；必须在线完成新的 attestation、当前 head/撤销、完整 `RegistrationSnapshot` 和含 `OrgUnitRecord` 的状态校验后才能 ready，在线同步不可用时保持 not-ready。具体 fresh/审批 action 再读取 action 级 `RegistrationFacts`，启动不得虚构业务 actor/operation 来获取它。SDK 仍应持久化小型已验证材料和安全回滚水位，防止接受更旧快照，但该缓存只用于比较和重认证，不是新事实源，也不能绕过重启门禁。刷新采用事件提示加带 jitter 的轮询；LISTEN/NOTIFY 丢失时轮询仍能收敛。

### 6.3 五类 action 与故障矩阵

未声明 action、未知类别或声明与实际副作用不一致时缺省 fail-closed。所谓 fail-open 只允许 `PUBLIC_NONSECURITY`，且响应不得包含 tenant/user/内部资源数据，不得产生任何业务或安全副作用。不能把普通读默认设为 fail-open。

| 类别 | 语义 | 决策位置与最大陈旧 | 控制面运行期不可用 | 快照过期、撤销缺口或验证失败 |
|---|---|---|---|---|
| `PUBLIC_NONSECURITY` | 明确公开、无敏感数据、无副作用的静态能力 | 由已接受 Manifest 标识；不涉及受保护数据决策 | 已 bootstrap 的运行进程可对公开子集 fail-open | 不扩大公开范围；无法证明公开描述符时拒绝。重启仍须在线重新 bootstrap/attestation 后才能 ready |
| `LOCAL_READ` | 返回受保护数据但不改变状态的普通读 | 本地 PEP；`max_stale <= 300s` | 在有效快照、身份和信任窗口内继续 | fail-closed，不返回数据、计数或存在性 |
| `LOCAL_WRITE` | 有业务副作用但未被列为 fresh/审批的普通写 | 本地 PEP；`max_stale <= 60s`，并校验幂等 | 仅在有效窗口内继续 | fail-closed，副作用和安全审计提交前失败 |
| `FRESH_SENSITIVE` | 撤销必须即时生效或读取高度敏感数据 | 每次同步调用 `AuthorizationFence.GetCurrent` 取得完整签名策略、`FenceAttestation`、OrgUnit/Registration exact facts 与 `ResourceFacts`，由本地 PEP 独立重算；不允许陈旧正决策 | fail-closed | fail-closed；不能回退为 `LOCAL_READ` 或 `LOCAL_WRITE` |
| `CRITICAL_APPROVAL` | 高危副作用，除当前授权外还需有效审批 Grant 和该 operation 唯一的 ExecutionPermit | 每次同步调用 `AuthorizationFence.GetCurrent` + 当前 Grant/唯一 permit，由本地 PEP 组合；v1 `max_uses=1`，不允许陈旧 | fail-closed | fail-closed；审批历史、Flowable 完成状态、旧 permit 或旧 allow 均不能放行 |

`PUBLIC_NONSECURITY` 的 fail-open 只用于已运行实例的控制面故障，不构成无 Foundation 部署：首次 bootstrap 无有效快照仍不得 readiness；进程重启后必须在线重新 attestation 并验证当前状态，否则不得重新开放业务服务。运维 liveness 可以报告进程存活，但 readiness 必须反映不可接入状态。

### 6.4 普通与高风险故障行为

| 故障 | 普通本地读/写 | fresh/审批动作 | 中央审计/OTLP | 首次启动或重启 |
|---|---|---|---|---|
| Manifest 对账暂失败 | 已接受 digest 和快照在窗口内可用 | fresh 请求核对当前注册状态，失败则拒绝 | 不阻塞 | 新 digest 未接受则拒绝；重启必须在线重新 attestation，旧 digest 证明不能跨进程复用 |
| org unit 被禁用但 membership 仍 ACTIVE | `ORG_UNIT_ID` selector 在当前身份快照上不再匹配；已撤销/过期则拒绝 | `FenceAttestation` 的 OrgUnit exact facts 必须为当前 ACTIVE，否则拒绝 | 记录身份 revision 变化，不阻塞其他 tenant | identity revision 未推进或 OrgUnit 状态不可证明则 not-ready |
| MANIFEST/WORKLOAD 已撤销 | 完整 `RegistrationSnapshot` 中对应 tombstone 使 API 拒绝；单页 `RevocationPage` 只用于增量同步 | fresh 的 `RegistrationFacts` 必须证明 action 对应 manifest/workload 当前 ACTIVE，否则拒绝 | 不阻塞，记录撤销审计 | 撤销与 head/fence epoch 未同事务可见则 not-ready |
| MICROFRONTEND 已撤销 | 不改变普通本地或 fresh API 决策 | 不改变 API allow；Portal 按完整 `RegistrationSnapshot` 拒绝加载并移除导航/权限提示 | 记录视图撤销审计，不把 API 授权写成视图依赖 | 不影响 API readiness；受影响视图保持不可用 |
| `ResourceFacts` 摘要不匹配、缺条件属性或来自 hint | 本地 PEP 拒绝，不读请求体/业务缓存补属性 | fresh 路径同样拒绝，第二次 fence 必须绑定同一摘要 | 不记录敏感原值，只记录摘要/错误 | 不适用；启动不以资源属性为门禁 |
| PolicyBundle 合成来源/compiler provenance 不可验证 | 当前快照不得发布；保持旧有效快照或隔离候选 | fresh 返回的 bundle 同样拒绝，不自行合并或补 scope | 记录 compiler owner/revision/version/input digest 诊断 | 新候选不得 readiness |
| `FenceAttestation` exact facts 不匹配或复用后台 `PolicyAttestation` | 不改变本地路径 | 整份 fence 拒绝；不要求完整 `identity_snapshot_digest`，但 exact digest 必须匹配 | 记录 attestation 类型/摘要错误 | fresh 不可用，不得降级 |
| 同一 operation 申请第二个 permit 或 `max_uses>1` | 不进入本地路径 | 服务端拒绝，不签发第二个可发送 permit | 记录重复 permit 告警 | 不适用 |
| `BootstrapTrustPin` 为 digest-only、缺 JWK 或响应自选 root key | 不适用 | 不适用 | 记录配置错误 | bootstrap 直接拒绝，不信任响应补 key |
| Envelope jti 已消费或 ReplayStore 不可用 | 所有受保护的 `LOCAL_READ`/`LOCAL_WRITE` 均 fail-closed；只有 `PUBLIC_NONSECURITY` 豁免 | 在进入 fence 前拒绝 | 记录重放/不可用指标，不阻塞 `PUBLIC_NONSECURITY` | ReplayStore 必须具备跨实例持久性；无法确认水位则 not-ready |
| `FenceResponse`/`FenceAttestation` 含 effect 或已删除/未知核心字段 | 不改变普通本地路径 | 整份响应 schema 拒绝，fail-closed，不能忽略残留字段 | 记录 schema/contract 告警 | fresh 不可用，但不得降级为本地路径 |
| PDP 内容未变化且刷新成功 | 接受同 revision、同 digest/head 的新 `PolicyAttestation` | 正常 fresh | 记录同步指标 | 新 `PolicyAttestation` 刷新剩余窗口 |
| PDP/同步签名暂不可达 | 运行中进程按 300/60 秒及 `valid_until` 最短边界降级 | 立即拒绝新操作 | 异步重试，不阻塞普通调用 | 首次或重启均拒绝；单靠剩余本地材料不能 ready |
| 已知策略/key/session/delegation 撤销 | 立即删除相关正缓存；本地路径最迟在动作预算内收敛 | primary 提交后新请求立即拒绝 | 记录撤销和拒绝审计 | 撤销材料未验证不得启动 |
| 快照 head 回滚或撤销事件有 gap | 隔离该快照并拒绝受影响动作 | 拒绝 | 告警，不从旧缓存补齐 | 不得 readiness |
| 本地安全审计无法持久化 | 普通读按策略决定是否终止；敏感读不得返回 | 副作用前失败 | 中央恢复不能弥补源缺口 | 敏感服务不得 readiness |
| 中央审计/Usage 不可用 | 源 outbox 持久积压，普通调用不受同步影响 | `AuthorizationFence.GetCurrent` 可继续，但源审计仍必须落盘 | 投影 lag 增长并告警 | 不以中央可用性代替本地源持久性 |
| Foundation primary 不可达 | 运行中进程的本地类只在剩余窗口内运行 | 全部 fail-closed | 本地源持续持久化 | 首次或重启均拒绝；不能跨进程沿用剩余 freshness |

### 6.5 策略发布、撤销与信任根轮换

策略草稿不可直接执行。发布事务必须锁定相关 policy head，检查基于的 revision、Manifest/action 引用、namespace、规则复杂度、`rbac_compiler_owner/version/revision` 与 `rbac_input_digest`、完整合成来源、EffectiveActionDescriptor、兼容版本和审批要求，然后写入不可变 revision、更新 head、提交撤销/变更事实和 outbox。TENANT bundle 只能引用适用 GLOBAL/本 tenant，CALLER bundle 只能引用适用 GLOBAL/本 tenant/本 caller；`policy_dependencies`/`source_scope`/`composition_digest` 必须可验证，且 `composition_digest` 覆盖目标 scope、compiler provenance 与全部 `policy_dependencies`，DENY 优先且不得出现其他 tenant 的规则。任何可能产生 `APPROVAL_REQUIRED` 的规则都必须通过 CRITICAL 提升、模板和 OA 能力校验。内容签名可在发布前完成，但只有在 head 提交后才成为当前策略；签名成功不等于已发布。

撤销不是删除旧内容，而是追加不可变撤销事实并推进 head/fence。Manifest/workload/microfrontend 撤销必须与完整 `RegistrationSnapshot`、registration facts/head 以及 policy head/fence epoch 在同一 Foundation primary 事务提交；普通 API 的 LocalPEP 使用完整 `RegistrationSnapshot` 判定 MANIFEST/WORKLOAD 当前状态，fresh 路径使用 `RegistrationFacts`，不能只凭单页 `RevocationPage`、`manifest_set_digest` 或旧 accepted 回执放行。MICROFRONTEND 状态只由 Portal 消费，不进入 API 判定。SDK 已看到撤销时必须立即移除对应正缓存；未收到事件的实例只能在其动作陈旧预算内继续本地类操作。事件不能替代轮询和 fresh primary。

信任根轮换分四步：发布新 root/key 的信任但暂不用于唯一签名；等待所有目标版本确认支持；切换内容或 attestation 签名并保留必要重叠；最后撤销旧 key。紧急撤销跳过正常重叠，旧 key 签名的材料按动作预算或 fresh 立即失效。任何步骤都不能要求 SDK 关闭验签或信任未知 key。

Bootstrap 强制使用部署时带外配置的完整自包含 `BootstrapTrustPin`：必须含 `trust_domain`、`root_id`、`min_root_revision`、`root_digest`、`public_key_jwk` 和 `public_key_thumbprint`。SDK 必须先验证 JWK/thumbprint/digest/domain/revision 自洽，再沿该 pin 验证 TrustBundle；digest-only、缺 JWK 或从 bootstrap 响应补 key 的配置一律拒绝。SDK 不得从 bootstrap 响应、TLS 对端或环境自报中取得初始 pin；生产启动拒绝自签根、测试根、fixture 根和任何未匹配 pin 的 bundle，即使其内部签名自洽。正常 root 轮换只要求从已固定 pin 开始、由旧根签名授权且新根证明持有的完整 rotation proof 链和单调 revision，不要求逐实例预置新 pin；初始 pin 继续作为链的信任起点。若 root 私钥泄露或 pin 失配，旧根在线签名不再可信，只能在带外更换完整 pin 并推进 root/trust epoch，随后使旧根签发的全部材料、attestation、Envelope 和 Grant 失效。in-band 响应不能替换 bootstrap pin，正常链轮换与泄露应急换 pin 不得混用。

`PolicyAttestation` 每次由当前 head 新签，不能被 CDN 或 API 缓存成永久静态响应。可为单次请求内的一致性复用数据库快照，但不能把上一次 HTTP 响应原样当作下一次刷新。head 相同、内容 digest 相同也必须产生新的本次签发证明。

### 6.6 fresh fence 的线性化与副作用边界

`FRESH_SENSITIVE` 和 `CRITICAL_APPROVAL` 调用 `AuthorizationFence.GetCurrent` 时，必须从 Foundation primary 的同一数据库快照读取完整当前 `PolicyBundle`、独立 `FenceAttestation`、含 `OrgUnitRecord` 的精确 caller/client/mapping/actor issuer trust 与 membership/session/delegation 状态、`RegistrationFacts`、identity epoch、Grant/ExecutionPermit（按 fence mode 和调用阶段需要）及 fence epoch。响应是这些当前材料和精确状态的完整签名投影，`FenceAttestation` 以五组件 `policy_bundle_digest`、`trust_bundle_digest`、`identity_facts_digest`、`revocation_page_digest`、`registration_facts_digest` 绑定 exact 材料；不返回 `effect`、远程 allow/deny、匹配规则结论或可下传授权票据。SDK 必须用本地 PEP 重新评估签名策略，并结合 `ResourceFacts`、业务资源 ACL/DataScope 与操作绑定独立产生决定；LocalPEP 必须验证 action 对应 manifest、workload 为 ACTIVE，且 fresh 路径不重算完整 `identity_snapshot_digest`。MICROFRONTEND 状态只属于 Portal，不属于该 API 判定。读副本、事件流、Redis、本地正缓存或“撤销消息已发出”都不能替代该读取。

FenceResponse 和 `FenceAttestation` 的 schema 是闭合的。收到 `effect`、`deny_code`、`matched_rule_ids`、`policy_attestation` 或任何已删除/未知核心字段时，SDK 必须把整个响应判为 schema 不兼容并 fail-closed，不能忽略这些字段继续使用其余内容，也不能把它们转成本地事实输入。`PolicyAttestation` 不能替代 `FenceAttestation`。

策略、manifest、workload、microfrontend 撤销与完整 RegistrationSnapshot/registration facts/head、policy head 和 fence epoch 推进必须在同一 Foundation primary 事务提交。fresh 请求只有看到包含该提交的快照，才属于撤销后的线性化点。API 多实例都访问同一 primary 一致性边界，不能因路由到不同 Pod 而得到跨越提交的旧 allow。

对外部副作用，Foundation 与业务数据库之间不存在原子事务。业务必须采用以下闭环：

1. 以 `mode=EXECUTE` 完成首次 `AuthorizationFence.GetCurrent`，本地 PEP 后以稳定操作标识和幂等键准备领域记录，不先产生外部副作用。
2. 在真正签发 Permit 或发送前，以新 `fresh_nonce` 完成第二次 `AuthorizationFence.GetCurrent`；第二次必须绑定相同 operation/payload/resource-attribute digest，且 `fence_epoch` 不低于首次。`FRESH_SENSITIVE` 在第二次本地 PEP 通过后才能进入业务发送事务，不申请 Permit。
3. `CRITICAL_APPROVAL` 凭第二次完整签名 fence 响应调用 Permit 签发或恢复接口。Foundation 在同一 primary 事务内原子消费该 Grant/operation 的唯一名额，返回该 operation 唯一的 ExecutionPermit 及**消费后** Grant；v1 `max_uses=1`，不得生成第二个 permit。
4. 业务在本地同一事务中写入唯一 PermitConsumption 与 outbox，并以 CAS 把发送状态推进到 `SEND_STARTED` 并绑定唯一 `send_owner_id`；只有该 owner 才能推进一个逻辑发送流程。Permit 绑定消费后 `grant_digest` 和第二次 fence proof，不再要求一个尚未发生的后续 fence。
5. 发送后网络不确定时进入 `outcome_unknown` 并对账，不能自动创建第二 permit、不能盲目重试无幂等外部发送。需要恢复丢失的 Permit 响应时，以新 nonce、新当前 fence proof 和原逻辑幂等身份返回原 Permit，不再次扣次。
6. 长任务在每次新的独立上游操作前重新执行完整链路；新操作必须使用自己的 Case/Grant/Permit，不得使用旧 Grant 的“剩余次数”。

第二次检查与外部系统真正执行之间仍存在无法由单一平台消除的极小跨系统竞态。ExecutionPermit、唯一 PermitConsumption 和 CAS `SEND_STARTED` 只能给出授权发送尝试的上限，不能对不配合幂等的第三方承诺 exactly-once。平台以幂等、上游条件执行、可撤销授权和审计对账降低风险，但不宣称跨 Foundation、业务和第三方 provider 的全局线性化。

### 6.7 策略可用性与 DoS 防护

- 快照、Manifest、策略表达式和 DataScope 均有字节数、规则数、嵌套深度和单 tenant 数量上限。
- 刷新按 tenant/service 分片，采用有界并发、指数退避和 jitter；事件风暴合并为按 head 刷新，不逐事件全量下载。
- `PolicyAttestation` 签名设置每服务刷新下限和批量同步机制，但不能为节省签名而重放旧 attestation。
- `AuthorizationFence.GetCurrent` 有独立连接池、超时和 tenant/caller 配额；普通刷新不得耗尽 fresh 所需资源。
- 超限、未知算子或求值超时一律 deny，并记录不含敏感内容的策略诊断。

## 7. 管理审批与运行态 HITL

### 7.1 分流原则

运行态 HITL 是当前交互用户对一次运行动作的即时确认，例如终端命令、文件修改或端侧工具执行。它由 Agent/业务运行时挂起状态机、通过自身通道确认并恢复，要求低延迟，不经过 Foundation OA。

管理态 OA 用于跨角色合规，例如上级批准生产高危操作、双人批准全局发布或第三方 namespace 启用。OA 是异步管理流程，不能承担毫秒级工具确认，也不能代替调用时的身份认证、PDP、资源 ACL、DataScope 或 fence。

### 7.2 Flowable 与 Foundation 的事实边界

Flowable 拥有 process instance、task、assignee、候选组、流程变量和完成状态等 workflow execution 事实。Foundation 拥有 ApprovalCase 的授权申请语义、目标操作摘要、申请人/审批人约束、当前授权状态、ApprovalGrant、ExecutionPermit 和该 Grant/operation 的单次消费状态；业务数据库拥有唯一 PermitConsumption 与 `SEND_STARTED` 发送状态。

Foundation 向 Flowable 写入的只有受控流程模板所需的执行数据；Flowable 不直接写 Foundation Grant，也不向业务直接发送“允许执行”。Foundation 中的 Flowable 状态是只读投影，其来源位置清晰。审批授权只由 Foundation 回调处理器在验证执行完成和当前策略后写入，因此不存在两个系统同时决定“是否已授权”。

Flowable 是完整 v1/启用 `CRITICAL_APPROVAL` 时的强制扩展，不属于最小 Core。没有兼容 Flowable、已发布模板和回调通道时，声明审批能力的 Manifest 必须被拒绝或保持未激活。

### 7.3 最小审批流程

v1 只提供平台审核并版本化发布的单步审批和双人审批模板：

- 单步：指定角色或组织负责人完成一次批准/拒绝。
- 双人：两个不同有效主体依次批准，禁止申请人自批和同一主体通过多个角色重复计入。
- 支持到期、撤回、拒绝、管理员撤销和重新申请；不支持租户自定义 BPMN 设计器或上传流程脚本。
- 流程模板、候选审批组来源和操作摘要 schema 均版本化。Manifest 声明需要 OA 时，`required_features` 必须含 `approval-grant-v1`，`required_capabilities` 必须含 `urn:omni:capability:foundation:approval.grant`，且部署存在兼容 Flowable、已发布模板和回调通道；任一缺失则 Manifest 不得激活。

### 7.4 申请、回调与 Grant

1. 业务通过 SDK 提交审批申请。Envelope 与 `FenceRequest.authorization_scope` 始终保留目标签名 scope，`APPROVAL_REQUEST` 请求另带闭合的完整 `approval_operation` 和重算的 `approval_request_scope_digest`。Foundation 按 `approval-request-scope.v1` 从目标签名 scope、目标签名 EffectiveActionDescriptor 和完整 ApprovalOperation 派生申请 scope：action 改为 `approval_request_action`，resource/DataScope/ResourceFacts 与目标一致，字段投影取签名 `approval_request_field_projection`，freshness 为 `FRESH_SENSITIVE`、`approval_required=false`，deadline 不晚于目标和 Case 创建期限，operation/payload 使用独立申请 domain。另在派生元数据中计算 `derived_from_scope_digest=target_scope_digest`，它不是 `AuthorizationScope` 字段，也不是跨 hop parent；原请求绑定不回写派生 operation/payload。Foundation 验签后调用 `LocalPep.authorize_approval_request(context, approval_operation, invocation, fresh_facts)`，由该方法内部重新派生并验证申请 scope 后作为比较基准，ActionInvocation 的 action/operation/payload/ResourceFacts 必须全部与该派生 scope 一致，业务不得自报比较基准。不得通过 `attenuate` 生成 A→B Envelope，不得只发送派生值导致目标输入丢失，也不得跳过通用 PEP 检查。此时 Grant 尚不存在，请求不得携带 `grant_id/grant_digest`，响应也不伪造 Grant。该模式只允许创建 PENDING Case，绝不能用于执行目标 operation。执行同一 operation 时必须重新使用目标 scope、`mode=EXECUTE`，并满足后续 Grant/Permit 门禁。
2. Foundation 创建 Flowable 执行实例，保存关联映射和审计。跨库创建采用可恢复 saga；Case 未确认关联前保持不可批准。
3. Flowable 回调只作为版本化命令进入 Foundation。回调必须认证来源、验证 audience/签名、校验 Case 与执行实例对应关系，并经 inbox 幂等处理。
4. 回调处理重新读取申请人、审批人、membership、角色、策略、撤销、操作摘要和 Case 状态。只有全部满足当前规则，才在同一 Foundation 事务内追加 Grant、审计和 outbox。
5. 业务收到通知或轮询到 Grant 后，先完成首次 `mode=EXECUTE` fence 和无副作用准备，再以新 nonce 完成第二次 fence。只有第二次本地 PEP 通过，才能凭该完整响应由 Foundation primary 原子消费该 Grant/operation 的唯一名额，取得该 operation 唯一的 ExecutionPermit 与消费后 Grant；业务随后在自己的事务/outbox 中写入唯一 PermitConsumption 并 CAS 到 `SEND_STARTED`。
6. 若首次 Permit 响应在任何响应字节到达前丢失，客户端只保留原 ACTIVE Grant、Idempotency-Key 和逻辑 operation，必须先调用只读 `POST /v1/foundation/execution-permits:discover`。Foundation 按当前认证 tenant/caller/workload 重算逻辑摘要并校验绑定，返回签名的消费后 Grant 与原 Permit；无匹配 Permit 时返回当前 Grant 和 `execution_permit=null`，客户端继续正常首次签发流程。发现不消费 nonce、不扣减 Grant、不签发或修改 Permit，也不包含 fence proof 或执行许可，不能直接触发发送。取得 `grant_id/grant_digest/permit_id/permit_digest` 后，客户端再完成新的 `mode=EXECUTE` fence，以新 nonce、新 request_id、新当前 fence proof 和原 Idempotency-Key/逻辑 operation 调用同一签发恢复接口。逻辑幂等摘要的唯一 JSON preimage 为 `{schema,contract_version,tenant_id,caller_id,workload_id,grant_id,principal_digest,authorization_scope,idempotency_key}`，tenant/caller/workload 来自外层认证，其余来自已验证请求材料；不覆盖 `grant_digest`、`execution_context_digest` 或物理 nonce/request_id/fence_proof。逻辑身份一致且当前授权通过时返回原 Permit 和消费后 Grant，不再次扣次，改变任一逻辑字段才返回冲突。

ApprovalCase 的幂等唯一键统一为 `(tenant_id,caller_id,operation_id,idempotency_key)`，其中 `operation_id` 固定为 `APPROVAL_CASE_CREATE`。同一 tenant 的不同 caller 或不同 operation namespace 不会先按 tenant/key 命中对方记录；同 caller/operation/key 且完整申请摘要相同才返回原 Case，摘要不同返回冲突。数据库唯一键、查询和错误响应都按该完整作用域执行，不泄露其他 caller 的 Case 或存在性。

重复回调返回同一处理结果但不重复签发；乱序回调不能由“完成”回退到“处理中”。暂时失败按幂等键重试，永久校验失败进入拒绝/隔离并告警。审批完成后的 Grant 可独立撤销，撤销与 fence 同事务生效。

### 7.5 撤回、撤销和执行复核

- 申请撤回或流程取消只终止未决 Case，不删除历史审计。
- 操作摘要、资源范围或风险级别变化必须新建 Case，禁止复用旧批准。
- 申请人或审批人权限撤回后，未决 Case 重新校验；已发 Grant 按策略撤销或至少不再通过 fresh 检查。
- 审批通过不保证执行成功；执行失败、超时和结果未知由业务状态机管理，不修改审批事实来伪造执行结果。
- 回调重放、通知重放和业务重试均使用稳定幂等语义。任何审批通知都不是最终授权证明，只有 fresh 查询返回的当前 Grant/Permit 和完整签名策略材料才可用于高危动作。
- 单次 permit 边界只约束该 operation 的一个发送 owner 和一个逻辑发送流程，不承诺第三方副作用 exactly once。只有 provider 支持并实际校验同一 `permit_id` 的幂等语义时，同一 owner 才能在 `SEND_STARTED` 内按原 permit/payload/operation 做有界传输重试；不得更换 owner 或申请第二 Permit。没有幂等保证的外部发送一旦超时即保持 `outcome_unknown`，不得自动进行第二次物理传输。

### 7.6 ExecutionPermit、PermitConsumption 与结果未知

v1 的 `ApprovalGrant.max_uses` 固定为 1，每个 operation 最多签发一个 ExecutionPermit。Grant/operation 的消费必须在 primary 的同一事务内完成：只有 Grant 当前有效、操作绑定一致且该 operation 尚未签发 permit 时，Foundation 才能签发绑定 Grant、operation、actor/execution、deadline 和发送尝试的唯一 permit；撤销、fence epoch 推进和消费提交保持同一线性化边界。Permit 与返回的 Grant 均绑定**消费后** Grant revision/digest，即 `issued_permit_count=1`、`remaining_uses=0` 的版本。`EXHAUSTED` 只禁止再次签发 Permit，不自动撤销已签发 Permit；只有 `REVOKED`、`EXPIRED` 才使原 Permit 不可用。后续恢复或 worker 的 `mode=EXECUTE` fence 携带匹配 `permit_id/permit_digest` 时，`EXHAUSTED + 当前有效且完整绑定的 Permit` 可继续既定未发送路径；无 Permit、Permit 不匹配、已过期/撤销或试图签发第二 Permit 均拒绝。

Permit 签发记录同时保存 `(tenant_id,caller_id,grant_id,idempotency_key)`、逻辑 operation digest 和 `(grant_id,operation_digest)` 唯一约束。`grant_digest`、`execution_context_digest` 与物理 `nonce/request_id/fence_proof` 每次重新验证但不进入逻辑幂等摘要；同 Idempotency-Key、同逻辑 operation 在新 nonce 和当前 fence 全部有效时返回原 Permit 与消费后 Grant，不再次扣次。换 Idempotency-Key 或为同一 operation 请求第二 Permit 返回冲突，不能借恢复语义绕过单 Permit 上限。

只读 Permit 发现接口按 `(tenant_id,caller_id,grant_id,Idempotency-Key,logical_operation_digest)` 查询同一 PermitIssueRecord，解决首次响应完全丢失时客户端尚不知道 `permit_id/permit_digest` 的前置输入问题。它只返回签名的消费后 Grant、原 Permit 或明确的空结果，不提供 fence proof、不消费 Grant、不签新 Permit，也不能代替恢复前的当前 `mode=EXECUTE` fence。恢复链固定为“发现原引用→新 fence→原逻辑幂等恢复”，不得允许 `EXHAUSTED + 无 Permit` 直接执行。

业务必须把 ExecutionPermit 映射为唯一 PermitConsumption 记录，并在发送前以 CAS 从准备态推进到 `SEND_STARTED`。同一 permit 只能产生一个 `SEND_STARTED` 和一个发送 owner；没有该记录、记录冲突、Grant 撤销、permit 过期或当前 fence 失败时不得调用外部系统。`SEND_STARTED`、发送 owner、outbox 和后续对账状态必须在本地持久事务中保持一致，进程重启不能重置 owner 或把它当成可再次发送的空白状态。

只有 `CRITICAL_APPROVAL` 使用 ExecutionPermit；`FRESH_SENSITIVE` 异步 worker 只重新 fence，不进入 Grant/permit 消费。`permit_ref` 只允许同一未发送、未过期 operation 在重新验签、当前 `mode=EXECUTE` fence 和完整绑定检查通过后沿用；跨 operation 或在 `SEND_STARTED`/`SENT`/`OUTCOME_UNKNOWN` 后复用、换发均拒绝。新独立操作必须拥有自己的 Case/Grant/Permit，不得使用旧 Grant 的“当前余量”。

该机制保证的是“一个 Permit 只有一个发送 owner 和一个逻辑发送流程”，不是“第三方只收到一次网络包”。provider 支持并实际校验同一 `permit_id` 的幂等语义时，同一 owner 可在 `SEND_STARTED` 内按原 payload/operation 做有界同键传输重试，Grant 消费计数不得增加；指标分别记录逻辑发送次数和物理传输尝试次数。无幂等能力的 provider、跨 owner/permit/payload 的重试、进程重启后换 owner 的重试均禁止，进程崩溃或结果不确定时保持 `outcome_unknown` 并只对账。任何情况下都不得自动生成第二 Permit。

## 8. 审计、观测与成本归因

### 8.1 审计源事实与中央投影

审计必须记录谁在什么 tenant/caller/委托上下文中，对哪个通用 URN/action 或平台对象作出了什么决定，关联策略/信任/身份 revision、请求与 trace，并区分允许、拒绝、失败和结果未知。具体资源内容、prompt、文档、模型响应和 provider secret 不进入 Foundation 核心审计。

Foundation 自身的控制面变更与审计、outbox 在同一 PostgreSQL 事务提交。业务模块也必须把领域审计事实与业务事务或本地持久 outbox 同提交，再异步发送到中央投影。中央只保存带来源、来源序列和接收位置的可重建视图，不向业务源反向确认“事实已发生”。

敏感动作在产生副作用或释放敏感数据之前，必须证明本地安全审计可持久化。若本地数据库/持久 outbox 不可用，该动作失败；不能先执行再依赖中央恢复补记。普通非敏感遥测丢弃可以降级，但安全审计不能伪装成可丢失日志。

中央审计不可用只造成 projection lag，源 outbox 在有界保留和容量告警下积压。积压达到存储安全阈值时，系统应优先限制新的敏感动作并扩容/恢复投递，而不是删除源审计换取可用性。

### 8.2 顺序、gap 与重放

- 每个审计/Usage 来源具有稳定身份和单调序列；单 aggregate 的事件序号连续。
- 中央 inbox 与投影游标在同一事务更新，重复事件幂等忽略，迟到事件按来源规则处理。
- 发现 gap 时不把后续事件当作连续完整历史。对应来源进入待补齐状态，显示缺口范围并通过 replay 请求补齐。
- 不承诺跨 tenant、跨 aggregate 的全局顺序，也不承诺外部通知、webhook 或第三方副作用 exactly once。
- 投影可清空重建；重建期间界面必须显示 source revision、cursor 和 lag，不能把旧投影当成当前授权。

审计事实缺失与中央投影延迟分别度量。前者是安全完整性事件，后者是运维延迟，两者不能合并为一个“日志正常”指标。

### 8.3 OTel 观测

所有控制面和业务进程向本地 OTel Collector 异步发送标准 trace、metric 和 log。SDK 传播 W3C trace context，并把 tenant/caller/actor 等归因信息放在契约允许的安全属性中；不得把原始 token、Envelope 私钥、委托证明、cookie、client secret、provider key、完整请求体或敏感 DataScope 值写入 span/log。

Collector 队列、批处理、重试和磁盘缓冲必须有上限。后端不可用时优先丢弃可重建或非关键遥测并暴露 drop 指标，不阻塞业务线程/事件循环。安全审计与 UsageRecord 使用第 8.1 和 8.5 节的持久事实通道，不依赖 OTLP 的送达率。

默认后端复用企业已有 OTLP 平台；没有既有平台时可采用 Prometheus/Grafana 呈现指标、Loki 呈现受控日志、Tempo 呈现 trace。后端选型不改变 Foundation 的线协议和授权语义。

### 8.4 脱敏与高基数治理

审计和观测采用字段允许列表，而非事后依赖正则覆盖所有秘密。敏感值默认省略或保留不可逆摘要；只有经过单独授权的诊断视图才能看到必要的受限元数据。日志、trace、错误和回调均使用同一脱敏分类。

tenant、caller、module 和 result 等低维标签可用于指标；user、session、delegation、resource instance、request、trace、Envelope digest 等不得直接成为 Prometheus 高基数标签。详细关联留在受访问控制的审计或 trace 属性中，并有采样、保留期和容量限制。

策略错误对外只返回 Wire Contract 的安全错误，不返回完整策略、内部 SQL、密钥标识的可利用细节或其他 tenant 的存在性。内部诊断也必须经过 tenant 隔离和权限控制。

### 8.5 UsageRecord 与成本归因

UsageRecord 是通用计量事实，只描述来源、tenant/caller/actor 归因、meter namespace、数量、发生时间、来源序列和更正关系。meter 的名称和值由业务版本化声明，Foundation 不知道 token、embedding、rerank、GPU 秒或 Agent 步骤的业务语义。

业务 UsageRecord 与业务结果或本地持久 outbox 同提交。中央按稳定幂等键和来源序列去重，迟到的记录保留实际发生时间，更正采用追加冲销/调整而不是改写历史。计量源与审计一样可重建投影，但不要求中央可用才完成普通调用。

Foundation 只接受已注册 producer 签名且通过当前 schema/序列校验的 UsageRecord，并严格按 Wire Contract 的 `record_kind` 符号和关联规则执行：`CHARGE` 非负，零值不产生成本；`REVERSAL` 必须引用被冲销的 `CHARGE` 并沿契约固定方向抵扣；`ADJUSTMENT` 可正可负且必须引用被调整记录。成本投影、导出和更正不得自行选择正负号，也不得把负 `CHARGE` 解释为信用或折扣。

价目是独立、不可变、带生效区间和适用范围的版本化数据。成本任务按 UsageRecord 发生时间、租户合同和价目版本异步归因，保存计算所用价目和输入摘要。价目修正产生新的归因 revision，不覆盖已导出账务事实；正式财务对账可再导出到企业财务系统。

OTel metric 用于容量和趋势，不作为账单事实。Foundation 可检查 Usage 序列、重复、异常范围和来源注册状态，但无法仅凭业务自报证明第三方 provider 的真实成本；成本伪造属于残余风险，需要通过 provider 账单对账、来源隔离和异常审计降低。

## 9. Portal Shell 与微前端

### 9.1 信息架构与登录态

Portal Shell 提供组织、用户、caller/client、角色、URN 权限、Manifest、策略、审批、审计和成本等底座页面，并根据已接受 Manifest 动态挂载业务视图。Shell 只处理通用导航和集成，不在前端代码中出现知识库、本体或 Agent 的专用条件分支。

登录态完全由 BFF 管理。tenant/caller 切换是重新计算服务端会话上下文并重新授权的命令，不是浏览器修改一个 Header。切换后取消旧页面请求、清空视图缓存并使用新的会话代际，避免跨上下文数据串页。

### 9.2 权限过滤不是授权

Portal 根据当前会话的权限投影过滤菜单、按钮和 remote，只用于减少不可操作界面。业务 API 和 Foundation API 必须再次认证 workload、验证 actor/delegation、执行 PEP/资源 ACL/DataScope 和必要 fence。直接调用被隐藏按钮对应的 API 与点击按钮必须得到同一授权结果。

Portal 权限投影有 revision 和过期提示，但它不是 SDK 本地 PEP 的第二份策略源。投影与业务结果不一致时以 API 拒绝为准，不能用前端缓存放行。

### 9.3 视图制品与版本门禁

每个微前端 revision 必须具有不可变制品 digest、签名、publisher/namespace、Shell/API 兼容范围、所需 action、来源和安全声明。Shell 在加载前验证签名、digest、撤销状态和版本；不满足兼容矩阵或签名信任时拒绝加载。

第一方受信视图可使用 Module Federation，但仍必须锁版本、验证制品、使用严格 CSP，并尽可能采用 SRI 或等价的构建期完整性校验。签名只证明来源和制品未被篡改，不证明代码无漏洞；第一方 remote 仍按供应链受信代码管理。

第三方视图必须来自独立 origin，并通过 sandbox iframe 隔离。默认禁止 same-origin、顶层导航、弹窗、下载、剪贴板、摄像头和其他能力，确需开启时逐项审核。CSP 限制脚本、连接、框架和资源来源，第三方 remote 不直接获得 BFF cookie、父页面 DOM 或平台 token。

### 9.4 postMessage 与 API 安全

`postMessage` 只承载版本化、可校验的导航或交互意图。接收方必须验证确切 origin、source window、schema、大小和允许消息类型；消息中的 tenant、caller、actor、role、Grant 或 allow 字段一律不可信，不能用来授权。

需要业务数据时，视图通过受控 BFF/API 路径发起请求，由服务端重新建立身份上下文并鉴权。iframe 不共享父页面敏感会话材料；如确需独立认证，使用单独、最小 scope 的授权流程，不能在消息中传递 bearer token。

## 10. API、事件与存储模型

### 10.1 API 分类

| API 面 | 调用方 | 同步性 | 主要用途 |
|---|---|---|---|
| 身份与组织管理 | 平台管理员、BFF | 同步控制面 | tenant/org/mapping/membership/caller/client/workload/RBAC 生命周期 |
| 注册与命名空间 | 业务 workload、发布管理员 | 同步接收、异步对账 | Manifest、URN/action/Hook/view、accepted/active/disabled/revoked 生命周期 |
| 策略同步 | 官方 SDK | 启动和周期刷新 | 签名快照、每次新 `PolicyAttestation`、服务端计算的请求摘要、持久 nonce、撤销和 head 对账 |
| `AuthorizationFence.GetCurrent` | 官方 SDK | 每次 fresh action 同步 | primary 完整签名当前 PolicyBundle、`FenceAttestation`、OrgUnit/Registration exact facts、Grant/Permit；不返回 effect 或可下传决策票据 |
| 审批 | 管理员、Flowable、业务 SDK | 异步流程加同步查询 | Case、受控流程、回调、Grant、ExecutionPermit、单次消费和撤销 |
| 审计与 Usage 接入 | 业务 workload、Foundation worker | 异步、可重放 | 持久事件投影、gap replay、游标和完整性 |
| Portal BFF | 浏览器 | 同步管理 API | 登录态、通用查询和代理，不替代业务授权 |
| 运维 | 运维系统 | 同步 | 健康、readiness、容量、恢复、对账和 quarantine |

所有 API 的版本、认证方式、请求/响应、幂等、错误、分页和事件 schema 均引用 Wire Contract。Bootstrap 必须校验部署带外的完整自包含 `BootstrapTrustPin`；digest-only、缺 JWK、pin 不匹配、自签根或测试根均不得完成 bootstrap。管理命令在提交前验证当前 revision；乐观并发冲突返回契约错误，不做最后写入覆盖。分页游标必须绑定授权上下文和查询 digest，授权变化后旧游标不能扩大结果。

### 10.2 主要实体与所有权

下表描述逻辑实体和数据库不变量，不定义线协议字段。物理实现可按模块拆 schema，但不得改变事实所有权。

| 实体组 | 主要实体 | 归属 | 关键约束与生命周期 |
|---|---|---|---|
| 组织身份 | Tenant、OrgUnit、UserPrincipal、ExternalIdentityMapping、Membership | Foundation PostgreSQL | 外部 issuer/subject 唯一映射；membership 以 tenant/user/org 为复合边界；OrgUnit 状态/revision 进入身份快照，禁用/恢复严格推进 identity revision 与 identity epoch，不改变稳定 principal_digest；禁用和删除采用可审计状态，不级联抹除历史 |
| 调用方 | Caller、ClientMapping、Workload、WorkloadKey、ActorIssuerTrust | Foundation PostgreSQL；私钥在外部密钥系统 | client 和 workload 身份不同；client mapping 唯一指向启用 tenant/caller；key thumbprint 唯一；信任有重叠、撤销和 epoch |
| 授权 | Role、RoleBinding、PermissionGrant、RBACCompilerRevision、Session、Delegation、IdentityEpoch、RevocationFact、AuthorizationFence | Foundation PostgreSQL | 角色只引用已注册 URN/action；compiler owner/version/revision 与 input digest 固定并签名；完整合成 bundle 只含目标 scope 允许的 GLOBAL/tenant/caller 来源；session/delegation 可撤销；fence epoch 单调；跨 tenant 引用使用复合外键 |
| 注册 | Publisher、Namespace、NamespaceDelegation、ModuleRegistration、ManifestRevision、ManifestHead、RegistrationSnapshot、RegistrationFacts、ActionDescriptor、EffectiveActionDescriptor、HookDeclaration、MicrofrontendRevision | Foundation PostgreSQL | publisher/namespace 规范化后唯一；Manifest revision 按 digest 不可变；effective action 只由 Foundation 收紧并签名；accepted/active/disabled/revoked 由受控状态机变更；MANIFEST/WORKLOAD/MICROFRONTEND 撤销与完整 RegistrationSnapshot/head/fence epoch 同事务；head 只能 CAS |
| 策略 | PolicyDocument、PolicyRevision、PolicyHead、PolicyRevocation、TrustRoot、SigningKeyState、SyncHead | Foundation PostgreSQL + 签名系统 | 内容不可变；发布和撤销追加事实；head/revision/epoch 防回滚；后台 `PolicyAttestation` 与 fresh `FenceAttestation` 分别签发，不以数据库 revision 代替时间证明或 exact facts |
| 审批 | ApprovalCase、ApprovalGrant、ApprovalRevocation、ExecutionPermit、ApprovalOperationConsumption、FlowableExecutionMapping、ApprovalCallbackInbox | Foundation PostgreSQL；执行状态在 Flowable | Case 与操作摘要绑定；Grant 唯一对应批准范围；每个 operation 只签发一个 permit，签发与单次消费同事务；回调按来源事件幂等；执行投影与 Grant 不互相覆盖 |
| 审计与用量 | AuditProjection、AuditGap、UsageProjection、PriceBook、PriceRevision、CostAllocation | Foundation 中央投影/价目库；源事实在产生方 | 投影 append-only；来源序列和 aggregate seq 可检查 gap；Usage 更正追加；价目不可变；成本保留输入/价目 revision |
| 可靠性 | EventOutbox、EventInbox、IdempotencyRecord、AttestationNonce、FenceNonce、WorkLease、SagaInstance、RecoveryCheckpoint、QuarantineState | 各事实所属数据库 | outbox 与源事务同提交；inbox 与投影同事务；两类 attestation nonce 唯一且原子消费；lease 带 fencing；恢复检查点签名且不可变，并记录 compiler provenance 与单次消费状态 |

### 10.3 唯一键、复合外键与 RLS

- 所有 tenant-owned 表携带 tenant 边界，唯一键至少包含 tenant；caller-owned 事实还包含 caller。不能用全局自增 ID 的唯一性替代租户唯一约束。
- 跨表引用使用包含 tenant/caller 的复合外键，使跨租户 ID 组合在数据库层无法成立。全局 trust/root/publisher 表与 tenant 表分开，并通过显式委托关系引用。
- 对 tenant-owned 表启用并强制 RLS，应用连接使用无绕过权限的数据库角色。事务内 tenant 上下文只由已认证服务端身份设置，不能直接执行用户提供的 SQL 值。
- worker 领取任务时也必须验证任务的 tenant 与当前处理上下文；不能因 worker 是高权限角色就省略行级条件。
- Foundation 不保存业务资源数据库。业务侧应采用同等的复合外键和 RLS 原则，但由业务自己的数据模型实现。

### 10.4 append-only、head 与更正

策略 revision、Manifest revision、撤销事实、审计投影、Usage 更正、Grant 撤销和恢复检查点采用 append-only。当前状态由受控 head 或物化视图表达，更新 head 必须基于前一 revision CAS。

删除权限、审批或审计不通过物理删行伪造“从未发生”。隐私删除需要单独的数据保留策略，对必须删除的内容执行最小化或加密擦除，同时保留不含敏感内容的完整性证明。法律保留与隐私删除冲突时由部署合规策略明确优先级，不能由业务自行修改历史。

### 10.5 幂等、outbox/inbox 与 lease

幂等记录按调用身份、操作类型、幂等键和该 API 规定的逻辑操作摘要限定。通用 API 的同一键同一请求摘要返回原结果，同一键不同摘要拒绝。ApprovalCase 的唯一键固定为 `(tenant_id,caller_id,operation_id,idempotency_key)`，`operation_id=APPROVAL_CASE_CREATE`，同 caller/operation/key 还须比较完整申请摘要，禁止先按 tenant/key 返回其他 caller 的记录。ExecutionPermit 签发/恢复使用专用 `logical_operation_digest`：通用 body Request digest 和“同键异体”中间件不得提前拒绝；按闭合 schema/认证、消费新 nonce、验证当前 fence 和逻辑绑定后，再查询 PermitIssueRecord 并返回原响应。其唯一 JSON preimage 为 `{schema,contract_version,tenant_id,caller_id,workload_id,grant_id,principal_digest,authorization_scope,idempotency_key}`，tenant/caller/workload 来自外层认证，其余来自已验证请求材料。首次与恢复请求的 nonce/request_id/grant_digest/fence_proof 变化不冲突，逻辑 operation/scope 改变才冲突。Permit 只读发现不属于写命令结果重放。所有幂等记录的保留期必须覆盖客户端和跨系统最大重试窗口，过期后的行为必须在 API 契约中明确。

`PolicyAttestation` 和 `FenceAttestation` 的 nonce 使用 Foundation primary 的持久 NonceStore，在跨实例、重启和灾备恢复边界上原子去重，不能由进程内 Set、普通正缓存或业务幂等表替代。业务 Envelope 的 `(iss,aud,jti)` 使用各业务服务的持久 ReplayStore，在同一服务的多实例和重启间共享；除 `PUBLIC_NONSECURITY` 外，所有受保护内部请求（含 `LOCAL_READ`）都必须在进入业务处理前原子消费 jti，相同 key 的不同请求绑定立即拒绝。ReplayStore 失败、不可读或无法确认原子消费时，所有受保护请求 fail-closed；只有 `PUBLIC_NONSECURITY` 豁免。物理重试必须生成新 jti 并复用同一业务幂等键，复用 jti 属于重放。ReplayStore 也不等于业务幂等表，不能互相替代。

outbox 与业务状态同事务写入，包含单 aggregate 连续序号。dispatcher 使用数据库 lease 和 fencing 领取；发送成功后在事务内记录位置。LISTEN/NOTIFY 只用于降低延迟，进程重启、通知丢失或监听断开后由 polling 发现全部未投递记录。

inbox 先验证来源和契约，再与投影更新同事务去重。重复、乱序和 gap 按第 8.2 节处理。外部 webhook、Flowable 命令和业务通知都是至少一次语义，调用方仍需幂等和对账。

lease 到期只允许新 owner 以更高 fencing 接管；旧 owner 的状态写入、游标推进和回调提交必须检查 fencing。数据库锁只保护短事务，不能在持有行锁时调用外部系统。

### 10.6 错误与事件

同步错误使用 Wire Contract 的统一问题详情、稳定错误码、可重试分类和安全 `outcome_unknown` 语义。对象级读取和写入统一用 `404 not_found` 隐藏“不存在、无权、跨 tenant 或已撤销”的差异；`403` 只用于不绑定具体对象的操作或明确披露存在性的管理对象。认证失败、快照陈旧、fence 不可达、Grant/Permit 失效和内部故障不能通过状态码、错误字段、revision、响应长度或详细错误泄露其他租户、资源存在性或敏感策略。

事件只描述已提交事实，不作为未提交命令的授权依据。消费者必须验证 schema 主版本、来源、序列、digest 和必要的签名。未知主版本或不兼容核心类型拒绝；兼容新增字段按契约处理，不能静默丢弃影响授权的字段。

## 11. 多实例、升级与灾备

### 11.1 部署等级

**单主机私有化形态**运行全部真实组件，PostgreSQL、Keycloak、Foundation、Portal 和 Collector 使用持久卷与独立进程。它适合明确接受单点停机的小规模环境，必须提供备份和恢复工具；不得把单主机形态描述为 HA。

**HA 形态**至少部署两个 Foundation API、两个 worker、两个 BFF 和冗余签名路径，前端由负载均衡分发。PostgreSQL 使用受支持的高可用和同步/半同步副本方案，Keycloak 与 Flowable 采用其官方共享数据库集群方式，OTel Collector 至少本地/侧车冗余。负载均衡只负责流量分配，不承担身份或 fencing。

两种形态使用同一 Wire Contract、SDK、bootstrap 门禁和数据库语义。HA 不是通过增加 Redis 或消息总线获得，而是靠持久事实、无状态进程、数据库约束、lease/fencing 和经过演练的故障转移。

### 11.2 无状态服务与并发正确性

- API 不保存会话、注册结果、策略 head、nonce 消费结果或 worker 所有权的进程内权威状态。NonceStore 和 RBAC compiler revision 必须来自 primary 持久事实；内存缓存可重建且有 tenant/授权上下文键。
- 多个 `AuthorizationFence.GetCurrent` 请求都读取同一 primary 一致性边界。读副本只用于非授权报表，绝不用于 fresh facts、revocation 或 Grant。
- worker 通过 `SELECT ... FOR UPDATE SKIP LOCKED` 或等价数据库机制领取短任务，提交时校验 fencing；长外部调用不持锁，状态分阶段持久化。
- 同一 policy/Manifest/namespace head 的并发发布通过 CAS 只产生一个赢家，其他请求重读后返回冲突或基于新 revision 重试。
- Keycloak/Flowable 的内部集群机制只覆盖其自身事实；与 Foundation 的跨库流程仍使用 saga 和 inbox/outbox。

### 11.3 容量、背压与超时

每类进程设置数据库连接池、HTTP 连接池、请求并发、队列长度、请求体、快照大小、响应时间和取消传播上限。普通同步刷新、`AuthorizationFence.GetCurrent`、管理 API、审计接入和报表使用独立配额，避免低优先级流量挤占撤销和 fresh 路径。

负载超过容量时在入口快速返回契约化限流或暂不可用，不无限堆积内存。按 tenant/caller/service 设置公平队列和突发额度，防止单一大租户或失控模块占用全部刷新和签名能力。慢消费者由有界批量、分页和重放控制处理；不得为追赶投影而无界并发读取数据库。

重试只用于幂等操作或具有稳定幂等键的命令，并采用指数退避、jitter 和最大截止时间。网络超时可能发生在对端已提交之后，非幂等副作用不能自动重放；应返回结果未知并通过对账确定。取消必须停止等待、释放连接并阻止后续副作用，但不能假装撤销已提交事务。

v1 使用 PostgreSQL outbox/inbox、LISTEN/NOTIFY 和 polling，不强制 NATS。未来若引入消息系统，只能替换投递机制，不能改变事实源、顺序、幂等和撤销语义。

### 11.4 滚动升级与回滚

数据库采用 expand-migrate-contract：

1. 先添加兼容表、列、索引和新事件/策略 schema，旧版本仍可运行。
2. 部署能同时读取当前契约的新版本，分批迁移和回填；回填 worker 有 fencing、批次上限和可重入检查点。
3. 所有旧实例下线且兼容窗口验收完成后，再删除旧列、旧视图或旧事件支持。

契约主版本不兼容时不得混用同一 head 让新旧 SDK 自由解释。应通过并行命名空间/策略流、明确迁移窗口和新旧 accepted Manifest 集控制升级。策略回滚只回到未撤销的兼容 revision；数据库回滚不得把已经提交的撤销或更高 epoch 回退。

滚动发布顺序为：数据库 expand、控制面兼容版本、SDK 兼容版本、业务 Manifest/业务版本、数据迁移完成、contract。需要紧急安全撤销时可直接收紧，不必等待功能升级；兼容性不能成为延迟撤销的理由。

### 11.5 备份与不可变恢复检查点

- Foundation PostgreSQL 启用持续归档、PITR、定期全量备份和跨故障域副本。备份包含身份、策略、Manifest、信任、session/delegation、fence、Grant、ExecutionPermit、Grant/operation 单次消费状态、attestation/fence nonce、outbox/inbox、幂等和 saga 状态。
- 业务恢复检查点必须覆盖 jti ReplayStore、PermitConsumption、`SEND_STARTED` 和外部发送 outbox 水位。Foundation 与业务任一侧无法证明这些水位时，都不能以旧状态继续授权或发送。
- 信任私钥由 KMS/HSM 独立备份；恢复只需要受控密钥材料，不把私钥写进数据库dump或普通制品库。
- Manifest、策略内容、视图制品和恢复检查点按 digest 不可变保存。检查点由独立恢复签名 key 签名，并记录各存储的逻辑位置、identity/policy/trust/fence epoch、head、撤销位置、`OrgUnitRecord` revision、完整 `RegistrationSnapshot`/`RegistrationFacts`、MANIFEST/WORKLOAD/MICROFRONTEND 撤销、`PolicyBundle` 的 `policy_dependencies`/`composition_digest`、`rbac_compiler_owner/version/revision` 与 `rbac_input_digest`、attestation/fence nonce 水位、Grant/ExecutionPermit 及其消费后 Grant digest/单次消费水位、outbox/inbox 与 replay 游标，以及关联的 Keycloak/Flowable 对账位置。
- 检查点本身不能证明所有跨库操作原子一致，只提供可验证的对账基线。恢复流程必须处理缺口，而不是宣称一个时间点覆盖所有外部系统。
- 审计和 Usage 中央投影可重建，但源事实、gap 和 replay 游标必须纳入相应源系统的恢复方案。

### 11.6 恢复流程与撤销丢失处理

恢复先在隔离网络或 quarantine 中启动，冻结非幂等 worker、审批回调、业务 fresh-sensitive 写入和外部通知。恢复人员选择目标恢复点，校验备份、制品和签名检查点，再按以下顺序开放：

1. 恢复并验证 trust root、签名 key 状态、撤销日志、policy/Manifest head、完整 `RegistrationSnapshot`/`RegistrationFacts`、`OrgUnitRecord` revision、session/delegation、identity/fence epoch、Grant/ExecutionPermit、nonce 与 replay/permit 水位，以及 `rbac_compiler_owner/version/revision`/`rbac_input_digest` 和 `policy_dependencies`/`composition_digest`。
2. 对照最新可用的不可变签名恢复检查点，检查各存储位置、outbox/inbox 和 saga 是否可重放到一致状态。
3. 与 Keycloak 对账 client/key/session，与 Flowable 对账执行实例，与业务对账未决操作和 `outcome_unknown`。不通过投影或旧缓存补写源事实。
4. 完成策略、Manifest 和信任的新签名发布及同步 `PolicyAttestation`，要求 SDK 获取高于恢复基线的当前材料；fresh 路径重新生成 `FenceAttestation` 并绑定恢复后的 exact facts。
5. 先开放只读运维和对账，再逐类开放本地写、fresh 和审批动作；每步检查审计 gap、撤销和幂等。

**如果 RPO 可能丢失已经提交的撤销、registration 状态或 compiler provenance，或无法证明 trust/policy/session/delegation/fence/nonce/ExecutionPermit/replay/outbox 的当前性，必须按不可信恢复处理：**

- 提升全局或受影响范围的 identity、fence、replay 和 permit epoch，使旧 session、delegation、Envelope、nonce、ExecutionPermit 和本地身份快照不能继续通过。
- 将 `FRESH_SENSITIVE` 与 `CRITICAL_APPROVAL` 置于 quarantine，并暂停相关本地写；只有重新建立 fresh primary、撤销基线和新 Grant/ExecutionPermit 校验后才能开放。
- 使既有策略/attestation freshness 不足以单独证明安全，要求所有模块重新同步带新 epoch 和当前 head 的签名材料。
- 重新认证交互会话，撤销或轮换无法证明状态的 workload/delegation 信任；必要时要求用户重新授权。
- 不复活备份中的历史 allow、旧 Grant/Permit、旧 nonce/replay 记录、旧 session、旧 key、旧策略 head 或“曾经 verified”的记录。无法证明有效的对象保持 deny/quarantine，而不是按备份时状态恢复放行。
- 对可能在 RPO 窗口内已执行的外部副作用进行人工或自动对账；outbox 重放保持稳定幂等键，不能因恢复而制造第二次副作用。

恢复完成后生成新的不可变检查点，记录恢复决策和剩余缺口。设计目标 RPO/RTO 只是第 13 节的待实测指标，不能用来推断某次真实恢复没有丢撤销。

## 12. 威胁模型与剩余风险

### 12.1 信任边界

主要信任边界包括浏览器与 BFF、外部 IdP 与 Keycloak、Keycloak 与 Foundation 映射、业务进程与官方 SDK、workload 与下游 workload、Foundation API 与 PostgreSQL、Flowable 回调、中央异步投影，以及 Portal Shell 与第三方 remote。每个边界都独立认证和校验消息用途，不能因为位于同一内网就跳过。

| 威胁 | 必要控制 | 故障/拒绝行为与剩余风险 |
|---|---|---|
| IDOR、跨 tenant/caller 读取 | 完整签名 ActorContext/AuthorizationScope、复合外键、RLS、资源 ACL 与 DataScope 前置编译、对象级统一 404 | 任何维度缺失即拒绝；`403` 只用于非对象操作或可见管理对象，业务错误实现仍可能泄露，需要跨模块攻击测试 |
| token confused deputy、SSO token 当 caller token | token 类型/issuer/audience 白名单，client 到 caller 唯一映射，禁用 group/role 授权 claim | 不匹配即拒绝；错误配置 audience 是高风险运维错误 |
| `jku/x5u` 注入、未知 key 刷新 DoS | 固定 JWKS 信任地址、缓存隔离、限频刷新和大小/超时上限 | 未知道或无法验证 key 不接受；JWKS 服务仍是认证可用性依赖 |
| 伪造或重放 Envelope | workload 注册公钥、issuer scope/audience、principal/execution 双摘要、AuthorizationScope、持久 jti ReplayStore 和高风险 fence | 除 `PUBLIC_NONSECURITY` 外所有受保护请求（含 `LOCAL_READ`）均原子消费 jti；跨实例/重启重放、摘要替换或 scope 扩大均拒绝；物理重试须新 jti + 同幂等键 |
| 跨 hop 提权或 hint 冒充 | 稳定 principal、当前 execution、签名 AuthorizationScope；请求 hint 仅一致性检查，权限和期限只能结构性收窄 | 委托链、resource、DataScope、字段投影、operation 或 deadline 不一致即拒绝；下游不得自行补全身份或范围 |
| 快照或 attestation 回滚 | 内容 digest/签名、每次新 `PolicyAttestation`、head/revision/epoch 持久最高水位、`effective_now` 严格边界 | 回滚、wall clock 回拨、未来时间、age 到界或 `valid_until` 到界均拒绝；签名密钥被攻破需紧急根撤销 |
| Fence schema 残留已删除字段 | 响应 schema 闭合；出现 `effect`、`deny_code`、`matched_rule_ids` 或未知核心字段即整份拒绝 | 不得忽略字段或继续使用其余内容；fresh 失败而不是本地降级 |
| RegistrationFacts 状态降级或跨对象错绑 | 闭合 `{manifest,workload}`、FenceAttestation exact digest、EffectiveActionDescriptor manifest 与请求 workload 绑定；Manifest 四态/workload 三态可读取，仅双方 ACTIVE 可执行 | 未知/缺失状态、额外字段、digest/绑定不符及非 ACTIVE 执行全部 fail-closed 且无副作用；`DISABLED` 不映射 `REVOKED`，view 状态不进入 API 决策 |
| 重启后旧材料复活 | 单调锚只限当前进程；重启强制在线 re-attestation 与 head/撤销校验 | 无法在线同步即 not-ready；运行期有界降级不能跨重启 |
| 把旧 revision 当永久新鲜 | 每次刷新即使内容不变也新签服务端有效时间 + digest + head | 静态缓存响应不能续期；同步签名 DoS 会导致本地类按时失败 |
| key/root 撤销与轮换竞态 | 版本化信任、带外 bootstrap root pin、重叠轮换、紧急撤销、fresh primary 和缓存失效 | 自签根、测试根或 pin 不匹配的 bundle 拒绝；root 泄露触发带外换 pin 和 epoch 失效 |
| attestation/fence nonce 重放 | Foundation primary 持久 NonceStore、跨实例原子消费、服务端按冻结 schema 计算请求摘要 | 同一 nonce 在双实例、重启或旧响应中复用均拒绝；恢复水位不明时提升 epoch |
| namespace 抢占和恶意 publisher | 根分配、委托链、规范化唯一键、publisher 签名和撤销 | 未授权或冲突 namespace 不激活；已签名恶意内容仍需审核和最小权限 |
| 恶意/被攻破微前端 | 第一方制品签名/CSP/SRI；第三方独立 origin sandbox iframe；最小能力 | 非法 remote 不加载；第一方 remote 漏洞仍可能影响同源 Shell，需供应链治理 |
| postMessage 提权 | 严格 origin/source/schema 校验，消息仅作意图，API 重新鉴权 | 消息身份字段一律忽略；BFF 配置错误可能扩大风险 |
| 审批回调重放或伪造 | 来源认证、Case/执行映射、inbox 幂等、当前授权复核、Grant 与操作摘要绑定 | 重放返回原结果不新增 Grant；Flowable 被攻破不能单独签 Grant，但可造成审批 DoS |
| 审批替代实时鉴权 | `CRITICAL_APPROVAL` 每次 fresh + 当前 Grant/ExecutionPermit + fence + 唯一 PermitConsumption；FRESH 只 fence | 历史批准、完成状态、通知或旧 permit 均不足以执行；FRESH 不得误用 permit |
| 同一 Grant 重复外部发送 | 服务端单次消费和每 operation 唯一 permit；业务唯一 PermitConsumption、CAS SEND_STARTED | 同一 operation 第二 permit 拒绝；同一未发送操作只能沿用原 permit；已 `SEND_STARTED` 或未知不得新申请重发；只保证一次授权发送尝试 |
| 审计泄露或篡改 | 源事务/outbox、append-only、访问控制、脱敏、序列/gap 和签名检查点 | 中央可重建；源数据库高权限攻击者仍可能破坏事实，需要外部备份和告警 |
| Usage/成本伪造 | 注册计量来源、签名、序列、幂等、record_kind 符号/关联校验、异常检测和 provider 对账 | 负 CHARGE、错误 REVERSAL/ADJUSTMENT 拒绝；仍无法完全证明被攻破业务自报用量 |
| 错误响应存在性 oracle | 对象级不存在、无权、跨 tenant、已撤销统一 404；`403` 仅非对象或明确可见管理 | 状态码、长度、字段、revision 和可观察时序必须一致；真实原因只进受控审计 |
| 策略/Hook/DataScope DoS | 大小、深度、算子、时间、输出、并发和配额上限 | 未知或超限 fail-closed；过严限制可能造成合法策略无法发布，需要发布前验证 |
| `AuthorizationFence.GetCurrent` 资源耗尽 | 独立池、每 tenant/caller 配额、有界队列和快速超时 | fresh 失败不影响本地类剩余窗口，但高风险操作会不可用 |
| outbox 重放导致重复副作用 | 稳定幂等键、inbox、fencing、外部对账和结果未知 | 不支持幂等的第三方不能承诺 exactly once |
| 数据库恢复回滚撤销 | 隔离恢复、签名检查点覆盖 nonce/replay/permit 水位、提升 identity/fence/replay/permit epoch、quarantine fresh-sensitive | 当前性不可证时保持拒绝；历史 nonce/permit/replay 不复活，恢复可用性降低是有意安全选择 |
| 恶意内部管理员 | 最小管理权限、双人高危审批、不可变审计和外部检查点 | 平台无法防御所有拥有根密钥和主库联合控制的管理员，需要组织分权 |

### 12.2 明确剩余风险

1. 本地读/写的撤销窗口最长分别可达其有效 max_stale，但实际还受更早 `valid_until` 和已知撤销限制。不能接受该窗口的动作必须划为 fresh，而不能依靠缩短轮询“通常更快”。
2. workload 私钥签名意味着被攻破业务进程是受信断言方之一。最小 issuer scope 和短期委托只能缩小损失，不能证明进程内所有 actor 都真实。
3. Foundation 与业务、Keycloak、Flowable、第三方 provider 之间没有全局原子事务。saga、二次 fence 和幂等可减少窗口，但跨系统极端竞态和结果未知必须可运维处理。
4. 单主机部署的数据库、主机和签名服务都是共同故障域；HA 部署若共享同一主库也仍存在主库故障域。
5. 中央成本归因依赖业务 UsageRecord 的真实性。没有 provider 独立账单或可信硬件计量时，不能宣称抗业务侧欺诈。
6. 第一方微前端与 Shell 同源运行，制品签名不能消除其代码漏洞；高不可信第三方必须走 iframe 隔离。
7. 重启必须在线重新 attestation 意味着 Foundation 或网络不可用时选择 not-ready，而不是沿用旧窗口；这是以可用性换取可证明 freshness 的明确权衡。
8. ExecutionPermit 与 `SEND_STARTED` 只能限制授权发送尝试次数，无法对不配合幂等的第三方提供 exactly-once；发送结果未知必须保留并通过对账处理。

## 13. 待实测 SLO、容量与验收

### 13.1 证据边界

本节全部是后续实施需要验证的初始目标，不是当前已经达成的性能、可用性或安全承诺。每次验收必须记录硬件、区域拓扑、组件版本、数据集、策略复杂度、并发模型、时钟同步、TLS、签名算法、故障注入点和原始结果。设计文本、组件默认配置或单次 demo 不能作为通过证据。

### 13.2 初始容量基线

首轮实验室基线采用两个 Foundation API、两个 worker、两个 BFF、独立高可用 PostgreSQL、冗余同步签名能力和本地 Collector。数据规模为 100 个 tenant、5000 个外部用户映射、1000 个 caller、50 个业务服务、每服务 200 个 action 和 20 个 Hook，包含跨组织 RBAC、委托链和多版本 Manifest。

在 60 分钟稳定负载中，混合执行每秒 200 次管理读、50 次控制面写、50 次 `AuthorizationFence.GetCurrent` 和每秒 200 次快照/撤销查询等效请求，并叠加事件丢失、慢消费者和单实例重启。业务侧另以每进程每秒 2000 次本地 PEP 决策测量附加延迟和内存上界。上述数字只是首轮压测形状，实施前可根据真实私有化规模调整，但不能在测试后只保留有利子集。

### 13.3 服务与安全目标

| 维度 | 待实测目标 | 验证方法与失败判据 |
|---|---|---|
| 控制面可用性 | HA 形态 Foundation 管理和同步 API 月度可用性目标 99.9%；`AuthorizationFence.GetCurrent` 单独计量 | 排除约定维护窗口后按真实请求统计；普通同步与 fresh 不得合并掩盖高风险不可用 |
| fresh 延迟 | 基线负载下同区域 `AuthorizationFence.GetCurrent` 服务端 p99 不超过 100ms，超时和取消有界 | 包含 primary 读取、完整签名策略材料、`FenceAttestation` exact facts 和 Grant/Permit 检查；任何以缓存正决策替代 fresh 的样本均判失败 |
| 本地 PEP 开销 | 基线策略下本地决策附加 p99 不超过 5ms，进程内存有稳定上界 | 不含业务查询和外部副作用；按 Python/TypeScript 分别报告，不能用“纳秒”或平均值替代 |
| 快照同步 | 正常发布到 99% 在线兼容实例获得新材料不超过 30 秒；事件完全丢失时仍由轮询收敛 | 同 revision 刷新也必须返回新签名 `PolicyAttestation`；复用旧 attestation、混用 `FenceAttestation` 或只改本地时间判失败 |
| freshness 边界 | `effective_now` 推得的 `age == max_stale`、`effective_now >= valid_until` 及之后均为零本地 allow；边界前合法样本按策略执行 | 对五类 action、wall 回拨/跳变、monotonic 锚、重启和持久缓存做精确边界测试；任何回拨增加窗口即失败 |
| 回滚防护 | 旧 head、旧 epoch、旧撤销视图、旧 accepted Manifest 和旧 attestation 的重放接受数为零 | 覆盖磁盘缓存、API/CDN、双实例和灾备恢复；任何历史 allow 复活均失败 |
| bootstrap 门禁 | 无完整 `BootstrapTrustPin`、digest-only/缺 JWK、pin 不匹配、自签/测试根、无 Foundation、无 SDK、无有效快照、未知/未接受 Manifest digest、重启未在线 re-attestation 时 readiness 成功数为零 | 分别测试首次启动、已接入重启、Foundation 不可达重启和 root 泄露换完整 pin；不得出现 standalone 分支 |
| 普通调用解耦 | PDP、Manifest、中央审计、Usage、Portal 或 OTLP 后端单独故障时，有效窗口内普通调用无同步依赖 | 追踪网络调用证明主链路无同步请求；超过窗口后必须按类别失败 |
| 撤销时效 | primary 撤销提交后，新的 fresh/critical allow 为零；本地读/写不超过各自有效窗口 | 两个以上 API/业务实例、事件永不投递和 fence 超时都要测试；缓存或事件不得放宽 |
| 二次 fence | 在业务准备提交后、外部发送前插入撤销，外部副作用为零 | 覆盖首次 fence 成功、撤销提交、第二次 fence 成功/超时/回滚各分支；响应不得携带 effect 或匹配规则结论，残留字段必须整份拒绝 |
| 租户与 actor 隔离 | 跨 tenant/caller、同 caller 不同 principal/session/delegation、请求 hint 与签名 scope 不一致的越权读写和缓存命中为零；PolicyBundle 跨 tenant 规则泄漏为零 | IDOR、hint 冒充、token confusion、GLOBAL/tenant/caller 合成与 DENY 优先、RBAC compiler 跨实现差异、游标复用、计数/分页和导出均纳入 |
| 身份与 OrgUnit | 禁用 OrgUnit 但保持 membership 不变时，`ORG_UNIT_ID` selector allow 为零；identity revision 推进且稳定 principal_digest 不变 | 静态快照和 fresh facts 都覆盖；不得只靠 membership 旧 `org_unit_ids` 或 hint 判断 |
| 身份凭证结构 | ActorAssertion 的 body issuer 与实际 JWS key、验签后 assertion reference/digest 和 execution_facts 一致；PrincipalContext 的 schema/contract_version 参与摘要，重复身份副本或自引用不存在 | 分别篡改 issuer/key/digest、identity/session/delegation 和 Principal 版本字段，必须在 PEP/Fence 前拒绝；CALLER_ONLY/SERVER_SESSION 的合法 null 不受影响 |
| 摘要与撤销类型 | EffectiveActionDescriptor、PermitRequest 逻辑对象和 WorkloadRegistrationDescriptor 都有唯一 canonical JSON/domain/digest；WORKLOAD 撤销与 RegistrationSnapshot 以不可变 descriptor digest 对齐 | 原始/effective descriptor 混用、PermitRequest 使用 Idempotency-Key 或中文认证字段、WORKLOAD 把可变 state 放入 subject preimage、混用 Manifest/Snapshot/生命周期 revision 或从候选 key 数组任取 key、两语言结果不同均判失败 |
| 注册生命周期 | Manifest/workload 撤销后 action fresh allow 为零；microfrontend 撤销后 Portal 视图加载为零且不改变 API 决策；撤销、完整 RegistrationSnapshot/RegistrationFacts/head 与 fence epoch 跨实例可见性一致 | 先撤销对象再追加 1000 条以上其他撤销，以无缓存实例冷启动，最早和最新撤销均须生效；不重编译 PolicyBundle、事件丢失、双实例和重启场景均需覆盖，不能只用单页撤销日志或 `manifest_set_digest` 证明当前状态 |
| 资源属性条件 | `RESOURCE_ATTRIBUTE` 的 allow/deny 正确；摘要不匹配、来自 hint、属性篡改或 collection→instance 的 allow 为零 | 覆盖 owner_id 等条件、敏感值不进入日志/审计/OTel、resource selector/operation/payload/ResourceFacts 跨 hop 全等，以及 collection→instance 和其他粒度转换拒绝 |
| compiler provenance | 同输入不同 compiler revision 产生可区分签名 bundle；owner/version/revision/input digest 可从签名材料和恢复检查点审计 | 两个 revision 同 version 字符串、恢复后 provenance 丢失或跨 tenant input digest 耦合均判失败 |
| 规范化与跨语言 | `semantic-headers.v1` digest、`request_binding`、JCS/JWS、PolicyBundle `composition_digest` 在 Python/TS 逐字节一致 | 多值、重复值、空对象、非法 header 名、数字/Unicode 和请求绑定向量；任一语言不同即失败 |
| 跨 hop 缩权 | action/resource/DataScope/字段投影/operation/deadline 任一扩大或替换的放行数为零 | 同一 method/URI/body 绑定 action A 后改调 action B 必须拒绝；验证 principal 稳定而 execution 随 session/delegation 变化 |
| DataScope | 不支持字段/算子、分页/计数前未编译或先查询后过滤的放行数为零 | 验证页大小、总数、聚合、导出与逐条读取一致，Foundation 输出中无 SQL |
| 审批安全 | 无 Grant 时有申请权限可创建 PENDING Case，申请模式不能执行 operation；回调重放不重复 Grant/Permit；自批、双人同人、过期/撤销 Grant、操作摘要变化、同 operation 第二 permit、重复 permit 消费和未经 SEND_STARTED 的发送放行数为零 | 覆盖 `APPROVAL_REQUEST`/`EXECUTE` 分模、首次 fence→准备→第二次 fence→签发/恢复 Permit→CAS→发送、Flowable 故障、乱序回调、权限撤回、Grant 撤销、`EXHAUSTED + 有效匹配 Permit` 的恢复、`EXHAUSTED + 无/错误 Permit` 拒绝、消费后 grant_digest、v1 `max_uses=1`、`SEND_STARTED` 后崩溃和非幂等 provider 超时 |
| 审批幂等命名空间 | 同 tenant 不同 caller 使用同一 Idempotency-Key 可独立创建 Case；同 caller/APPROVAL_CASE_CREATE/key 且完整申请摘要相同返回原 Case，摘要不同冲突 | 先按 tenant/key 返回其他 caller 的 Case、跨 caller 伪冲突或泄露存在性均判失败 |
| 逻辑发送与重试 | 单 owner 在幂等 provider 上按原 permit/payload/operation 做有界同键传输重试，Grant 消费保持 1；逻辑发送与物理尝试分别计量 | 幂等 provider 已接收后断连、非幂等 provider 超时、双实例竞争和进程重启分别注入；非幂等第二次物理传输、跨 owner/permit/payload 重试、重启换 owner 重试和第二 Permit 均为零 |
| Permit 响应恢复 | 新 nonce/request_id/当前 fence proof + 原 Idempotency-Key/逻辑 operation 返回相同 permit_id/permit_digest 和消费后 Grant，计数保持 1 | 旧 nonce 重放、换 operation/scope、换键签第二 Permit 均拒绝；物理 nonce/request_id/fence proof 不得进入逻辑幂等摘要 |
| 异步 permit 分工 | FRESH worker 仅 fence 且不消费 permit；CRITICAL 同一未发送操作不重复申领，已 SEND_STARTED/unknown 后新申请和重发数为零 | 构造 worker 崩溃于 permit 签发后、SEND_STARTED 前后、outbox 重放和 provider 未知结果 |
| 审批发布 | 非 CRITICAL action 的 Policy/Hook 产生 `APPROVAL_REQUIRED` 时，未提升 EffectiveActionDescriptor、未绑定模板/OA 能力仍发布成功的数量为零 | 分别测试策略规则和 Hook；缺失 capability 必须原子拒绝整个发布，不得留下部分 head |
| Nonce/Replay | 两个实例及重启前后重放同一 `PolicyAttestation`/`FenceAttestation` nonce 或 Envelope jti，第二次成功数为零；所有受保护请求含 `LOCAL_READ` 均消费 jti，仅 `PUBLIC_NONSECURITY` 豁免 | 覆盖 Foundation NonceStore、业务 ReplayStore、TTL 边界、ReplayStore 故障、物理重试新 jti + 同幂等键、灾备恢复水位和旧响应重放 |
| Fence schema | 返回 `effect`/`deny_code`/`matched_rule_ids` 或已删除/未知核心字段时，接受响应或忽略字段后继续决策的样本数为零；`FenceAttestation` exact facts 不匹配或复用 `PolicyAttestation` 的接受数为零 | 用当前与旧版混合响应验证整份 schema 拒绝；合法 fence 不得因缺完整 `identity_snapshot_digest` 被误拒，且不得回退本地 allow |
| 审计完整性 | 本地安全审计无法持久化时敏感副作用为零；中央故障只增加 lag，不丢源事实 | 在副作用前、提交中和投递后注入故障；审计 gap 必须可检测、可重放 |
| 投影延迟 | 正常负载下中央审计 projection lag p99 不超过 60 秒，Usage/成本归因 p99 不超过 5 分钟 | 分别报告源缺口和投影延迟；OTel drop 不得计入审计/Usage 丢失 |
| 隐私 | 日志、trace、错误和回调中的原始凭证、secret、cookie、敏感请求体检出数为零 | 使用秘密扫描和人工抽查；高基数标签超过预算必须阻断发布 |
| 错误与 Usage | 对象级不存在/无权响应外部不可区分；负 CHARGE、错误 REVERSAL/ADJUSTMENT 和绕过签名计量的接收入数为零 | 对 404/403、长度、时序和内部审计差异做 oracle 测试；验证 CHARGE/REVERSAL/ADJUSTMENT 投影与 Wire Contract 一致 |
| Portal | 非法签名/digest/version remote、恶意 postMessage、第三方越权和被隐藏 API 直调的放行数为零 | 覆盖 CSP、iframe sandbox、会话切换、CSRF、logout 和 API 重新鉴权 |
| 多实例 | 杀 API/worker、lease 转移、旧 owner 晚写、跨实例 nonce/jti/permit 竞争后，已提交事实丢失、重放接受和重复发送均为零 | 不依赖 Pod 亲和或 Redis；检查 outbox/inbox/head/fencing、NonceStore、ReplayStore 和 PermitConsumption 的一致性 |

### 13.4 故障与灾备目标

| 场景 | 待实测目标 |
|---|---|
| 单 API/BFF/worker 故障 | 不丢已提交事实；其余实例继续服务，异常实例 readiness 摘除；在途非幂等操作进入明确结果或对账 |
| PostgreSQL 主库故障转移 | HA 形态目标 60 秒内恢复 fresh 写入；故障期间本地类仅在有效窗口内服务，fresh 类 fail-closed |
| 同步签名能力故障 | 运行中实例不伪造 attestation，按 300/60 秒及更早截止边界降级；重启或无法在线 re-attestation 时 not-ready；fresh 类按依赖失败；恢复后无刷新风暴 |
| ReplayStore 不可用 | 除 `PUBLIC_NONSECURITY` 外所有受保护请求 fail-closed，不降级为本地读；恢复后同一逻辑重试须新 jti + 同幂等键 |
| Fence schema 残留字段 | 收到 effect 或已删除/未知核心字段时整份拒绝；fresh 失败，不忽略字段，也不回退本地 allow |
| 异步 permit 恢复 | FRESH 只 fence；v1 每 operation 至多一个 permit；未发送 CRITICAL 同操作沿用原 permit；`SEND_STARTED` 或 unknown 后不得新申请或重发 |
| 事件/通知完全丢失 | polling 在动作预算内收敛；审计/Usage gap 可见且可 replay，无全局顺序假设 |
| 备份恢复 | 初始目标控制面 `RPO <= 5 分钟`、`RTO <= 60 分钟`，以季度真实恢复演练验证 |
| 撤销位于 RPO 缺口 | 恢复必须提升受影响 identity/fence/replay/permit epoch、quarantine fresh-sensitive、重新认证和重新同步；历史 allow/Grant/permit/session/nonce 复活数为零 |
| Root pin 泄露或失配 | 只能带外更换完整 `BootstrapTrustPin` 并推进 root/trust epoch；旧根材料立即失效，自签/测试根、digest-only/缺 JWK pin 无法通过 bootstrap |
| 身份/注册状态故障 | OrgUnit 禁用推进 identity revision/epoch 但稳定 principal_digest 不变；Manifest/workload 撤销与完整 RegistrationSnapshot/RegistrationFacts/head/fence epoch 同事务，对应 fresh action 零旧 allow；view 撤销后 Portal 零加载且 API 结果不变 |
| 跨系统恢复 | Foundation、Keycloak、Flowable、业务和 outbox/inbox 通过签名检查点对账，覆盖 nonce、jti replay、PermitConsumption、SEND_STARTED、RegistrationFacts、OrgUnit revision 和 compiler provenance；不宣称跨库原子恢复，不重复外部副作用 |

安全验收还包括 IDOR、`jku/x5u` 注入、伪造/重放 Envelope（含 `LOCAL_READ`）、Fence schema 残留字段、跨实例 jti/nonce 重放、principal/execution 摘要混淆、AuthorizationScope/ResourceFacts 扩权或摘要篡改、策略合成跨 tenant 泄漏与 DENY 覆盖、OrgUnit 禁用、MANIFEST/WORKLOAD/MICROFRONTEND 撤销、compiler provenance、semantic headers、AsyncContextRecord scope_digest schema、FenceAttestation exact facts、同 operation 第二 permit、委托链断裂、自签/测试 root、参数审批绕过、异步 permit 重用/重发、恶意 remote、namespace 抢占、回调重放、策略 DoS、密钥撤销、404 oracle、Usage 符号伪造和审计泄露。协议互操作、安全攻击、性能、故障和灾备都必须有实际测试报告后，才能把对应目标改为“已验证”。

## 14. 分阶段交付与工程工作包

### 14.1 强制上线顺序

顺序固定为：

1. **冻结 Wire Contract**：先冻结核心 schema、版本、digest/签名、错误、兼容矩阵和 golden/conformance 向量，明确五类 action、Envelope principal/execution/AuthorizationScope/`ResourceFacts`、完整 execution preimage 与 assertion reference、全受保护请求 jti ReplayStore、GLOBAL/tenant/caller 完整合成 `PolicyBundle` 与 `policy_dependencies`/`source_scope`/`composition_digest`、RBAC compiler owner/version/revision/input digest、`OrgUnitRecord`、完整 `RegistrationSnapshot`/`RegistrationFacts` 与 MANIFEST/WORKLOAD/MICROFRONTEND 撤销、`PolicyAttestation`/`FenceAttestation`、semantic headers domain、Envelope/AsyncContextRecord 无派生 scope_digest 字段、申请 scope 确定性派生、第二次 fence 后 Permit 签发、只读发现后新 fence 的逻辑幂等恢复、完整 `BootstrapTrustPin`、NonceStore、有效时钟与重启门禁、DataScope、错误和 OA/permit 契约；OA 契约冻结不等于 Core 可执行 OA。
2. **最小真实平台 + 官方 SDK 互操作纵切**：实现真实 Keycloak、PostgreSQL、Foundation API/worker 与官方 SDK 的端到端 bootstrap、Manifest、快照、PEP、Envelope、撤销、审计和故障门禁。fixtures 只辅助开发，不能代替真实互操作。
3. **SDK GA 与 Foundation Core GA 相互放行**：兼容矩阵和 conformance 全部通过，Core 的单主机部署、备份恢复和生产安全门禁可用。两者版本可以独立发布，但必须是同一冻结契约的真实实现。
4. **业务模块接入生产**：ARS、Agent 和第三方模块只有在其 Manifest 被接受、官方 SDK conformance 通过、目标 Foundation Core 已 GA 后才能生产上线。业务可以基于冻结契约并行开发，但不得提前以 mock/fixture 进入生产。声明 `CRITICAL_APPROVAL` 的业务还必须等待完整 v1 OA 扩展及 SDK 审批能力联合认证，Core GA 不覆盖该类 action。
5. **完整 v1**：在 Core 之后增加受控单步/双人 OA、成本归因、完整 Portal 体验、HA 和灾备强化；启用 `CRITICAL_APPROVAL` 时 Flowable 为强制扩展，新增能力不得改变 Core 的事实源或重新引入同步普通调用。

该顺序解决“业务需要 SDK、SDK 又需要平台”的循环：先共享契约并行开发，再用一个最小真实纵切同时验证平台和 SDK，最后才扩展业务与平台功能。禁止先让 ARS 自建临时 IAM 再迁移，因为那会形成双事实源和不可逆的数据所有权问题。

### 14.2 Foundation Core、完整 v1 与后续阶段

**最小可用 Foundation Core**包含：

- 真实 Keycloak OIDC/SSO、机器 client/JWKS，以及 Foundation 的 tenant/org/user mapping、membership、org unit 状态/revision、caller/client mapping、workload、RBAC 和确定性 compiler owner/version/revision。
- Manifest/namespace/action/Hook/view 注册、accepted/active/disabled/revoked 生命周期、完整 `RegistrationSnapshot`/`RegistrationFacts`、MANIFEST/WORKLOAD/MICROFRONTEND 撤销和重启 digest 门禁。
- 目标 scope 完整合成 `PolicyBundle`、每次新 `PolicyAttestation`、持久 NonceStore、五类 action、本地 PEP 所需 `ResourceFacts`、撤销、无 effect 的 fresh fence 与 `FenceAttestation`、信任轮换。
- 首跳认证后的签名 principal/execution、AuthorizationScope、Envelope/委托验证所需平台事实、业务持久 jti ReplayStore 接入约束，以及业务资源 ACL/DataScope 的通用输入。
- 带外完整 `BootstrapTrustPin`、含 `OrgUnitRecord` 的精确身份状态、启动所需的完整 `RegistrationSnapshot`，以及重启必须在线 re-attestation 的 readiness 门禁；`RegistrationFacts` 只在具体 fresh action 中验证。
- 本地源审计约束、Foundation 事务 outbox/inbox、基本中央审计投影、OTLP 接入和最小 Usage 接入。
- Portal 登录、组织/权限/注册/策略管理页面和受信第一方视图；第三方 iframe 安全边界。
- 单主机真实部署、HA 所需的无状态架构基础、备份/PITR、quarantine 和恢复检查点。
- 官方 SDK 真实互操作、conformance 和生产缺失门禁。

Core 不含可执行 OA。因此在没有 Flowable 扩展时，`CRITICAL_APPROVAL` Manifest 必须被拒绝或保持未激活，不能把它静默降级为 `FRESH_SENSITIVE`。声明该类 action 的 Manifest 还必须在 `required_features` 中含 `approval-grant-v1`，并在 `required_capabilities` 中含 `urn:omni:capability:foundation:approval.grant`；缺少任一条件时，即使 Wire Contract 已冻结 OA 契约也不得激活。

**完整 v1**在 Core 上增加受控单步/双人 OA、Grant/ExecutionPermit 全生命周期、唯一 PermitConsumption/`SEND_STARTED`、完整审计 gap/replay、版本化价目和成本报表、标准 HA 部署、滚动升级工具、完整故障注入和灾备演练，以及更完整的 Portal 审计/审批/成本体验。OA 是完整 v1 的强制子项；启用 `CRITICAL_APPROVAL` 时不能省略 Flowable、模板、回调、Grant 或 permit 闭环。

**后续阶段**才评估更多审批模板、自定义 BPMN 设计器、更多身份源、跨区灾难恢复自动化、provider 独立账单对账和更丰富的策略分析。跨区 active-active、任意远程代码 Hook、无 sandbox 第三方视图和生产本地 IAM 不在路线图中。

### 14.3 工作包

| 工作包 | 依赖 | 交付物 | 退出条件 |
|---|---|---|---|
| `FP-00 契约与威胁基线` | 无 | Wire Contract、术语和 SSOT 映射、五类 action、版本/兼容矩阵、golden vectors、攻击与故障目录 | 所有核心对象有唯一 owner；nonce/replay/permit 归属明确；principal/execution、AuthorizationScope/ResourceFacts、完整 policy 合成、RBAC compiler provenance、OrgUnit、RegistrationSnapshot/RegistrationFacts、两类 attestation、完整 root pin、semantic headers、AsyncContextRecord、申请/执行分模、Permit 恢复与单 permit、重启、DataScope 和恢复门禁没有开放分支；仅 `registration_revision` 首值/并发/恢复分配保持 UNCOVERED 并阻断 FP-02 生产分配，不得由 schema/golden 私选 |
| `FP-01 真实部署与身份纵切` | `FP-00` | Keycloak/PostgreSQL/API/worker/BFF 最小部署，组织/OrgUnit 与 caller/client mapping，saga/对账、BFF session | 真实 OIDC + PKCE 和机器 client 可用；完整 `BootstrapTrustPin` 强制且 digest-only/缺 JWK、测试/自签根拒绝；OrgUnit 禁用/恢复严格推进 identity revision 与 identity epoch 且不改变稳定 principal_digest；SSO token 不能直接当 caller token；半完成 saga 不启用 mapping；无 Foundation 时业务 readiness 失败 |
| `FP-02 注册与策略同步纵切` | `FP-00`、`FP-01`，官方 SDK 对应最小包 | namespace/Manifest/完整 RegistrationSnapshot/RegistrationFacts 生命周期、RBAC 完整合成/EffectiveActionDescriptor 发布、compiler provenance、策略签名、同步 API、服务端 attestation digest/NonceStore、SDK 本地 PEP | 同一 Manifest/ActorContext/AuthorizationScope/PolicyBundle 向量在真实平台与 SDK 互操作；DENY 优先且无跨 tenant 泄漏；同 revision 每次刷新新 `PolicyAttestation`；1001+ 撤销后的冷启动仍保留最早和最新 tombstone；`effective_now`、重启在线门禁和 300/60 秒边界通过 |
| `FP-03 委托、撤销与 fresh fence` | `FP-01`、`FP-02` | workload trust、principal/execution、session/delegation/OrgUnit/RegistrationFacts、MANIFEST/WORKLOAD/MICROFRONTEND 撤销、全受保护请求 jti ReplayStore 接入、primary `AuthorizationFence.GetCurrent`/`FenceAttestation`、二次 fence 接入规范 | fresh 撤销提交后零新 allow；事件不投递仍正确；`LOCAL_READ` 也消费 jti；跨实例 nonce/jti 重放、摘要混淆、scope 扩权、ResourceFacts 篡改和跨 actor 缓存测试通过；Fence exact facts/schema 残留字段拒绝且不可达时无缓存替代 |
| `FP-04 审计、OTel 与 Portal Core` | `FP-01` 至 `FP-03` | 控制面源审计/outbox、中央投影、Collector 配置、Shell/BFF、第一方和 iframe 视图加载 | 审计本地失败阻断敏感动作；OTLP/中央故障不进普通主链路；remote/postMessage/CSRF/API 重鉴权攻击用例通过 |
| `FP-05 Core GA 与生产门禁` | `FP-01` 至 `FP-04`，SDK GA 候选 | 单主机安装升级、备份/PITR、恢复检查点（nonce/replay、Identity/Registration、compiler provenance 水位）、quarantine、兼容发布和 SDK/平台 GA 证据 | 真实 SDK/平台 conformance 全通过；缺失/不兼容/伪造 fixture 均无法生产启动；恢复不确定时提升 epoch 且不复活 allow/nonce/jti/旧 registration/旧 compiler；业务方可开始不含 `CRITICAL_APPROVAL` 的生产接入 |
| `FP-06 业务接入门禁` | `FP-05` | ARS/Agent/第三方接入指南、Manifest/RBAC 审核、Envelope scope 映射、业务 ACL/DataScope 编译约束、生产 BOM 检查 | 业务无影子 IAM；当前 digest 被接受；PEP 只用签名身份/scope；DataScope 在分页/计数前编译；业务使用官方 SDK 而非生产 adapter；真实故障矩阵通过 |
| `FP-07 OA 审批扩展` | `FP-05` | Flowable 受控单步/双人模板、ApprovalCase/Grant/ExecutionPermit、Case 完整幂等命名空间、申请/执行分模、单次消费与逻辑幂等恢复、回调 inbox、PermitConsumption/SEND_STARTED 接入、撤销和业务通知 | 无 Flowable 时审批 Manifest 不可激活；同 tenant 不同 caller 的同 key Case 不串扰；无 Grant 可申请但不能执行；顺序固定为首次 fence→准备→第二次 fence→签发/恢复 Permit→CAS→发送；EXHAUSTED 仅禁止新 Permit，消费后 grant_digest 可验证；新 nonce/proof + 原逻辑幂等身份恢复原 Permit 且不重复扣次；单 owner 仅在 provider 可验证同 permit_id 幂等时做有界同键重试，非幂等/跨 owner/换 payload/换 Permit 重试拒绝；未发送同操作沿用原 permit，SEND_STARTED/unknown 后不开始另一逻辑发送，FRESH 只 fence |
| `FP-08 Usage 与成本完整版` | `FP-05` | Usage 投影、gap/replay、record_kind 符号校验、版本化价目、成本报表和更正导出 | 重放不重复计费；负 CHARGE 和错误 REVERSAL/ADJUSTMENT 拒绝；OTel 不作为账务源；价目、符号和输入可追溯 |
| `FP-09 HA、升级与灾备完整版` | `FP-05` 至 `FP-08` | 多实例 Helm/等价部署、连接池/配额、expand-migrate-contract 工具、跨实例 nonce/replay/permit 故障注入和恢复演练 | 第 13 节目标在声明环境中实测；旧 owner 无法写；RPO 缺口触发 identity/fence/replay/permit epoch 与 quarantine；滚动升级不回退撤销 |
| `FP-10 完整 v1 发布门禁` | 所有前序工作包、业务真实接入 | 统一 BOM、运维手册、兼容矩阵、SLO 面板、恢复手册和发布清单 | Core 与扩展组件协同通过全量验收；完整 policy 合成、OrgUnit、registration 撤销、ResourceFacts、compiler provenance、两类 attestation、单 permit 均有真实证据；所有承诺都有测试证据，未完成项明确不承诺 |

### 14.4 可并行与不可并行的边界

契约冻结后，ARS/Agent 可并行实现领域模型、资源 ACL、业务 API 和基于 golden vectors 的 SDK 接入测试；Keycloak、Portal、Flowable 和观测后端也可并行准备。但以下依赖不可颠倒：

- 没有冻结契约，不得分别发明 Python/TypeScript 线协议。
- 没有真实平台与 SDK 纵切，不得宣称 SDK GA 或 Foundation Core GA。
- 没有 Core GA 和生产门禁，不得以 fixtures 支撑业务生产。
- 没有 Flowable/Grant 闭环，不得激活审批 action。
- 没有恢复当前性证明，不得为了 RTO 直接复活历史授权。

## 15. 明确未实现与待实测项

本文定义平台目标；当前仓库已交付 S02–S04 的 Contract、Python/TypeScript L0 公共消费者、示例与隔离制品验证，并完成 S05-01 Policy operation 机器契约冻结。S05-01 只提供 18-operation registry、67 schema、inventory-only vectors 和 test-only oracle skeleton，不提供 Policy callable；后端平台和真实组合证据仍未交付。下列生产组件、传输、持久化和验收结果不能由局部 L0 结果替代：

- Foundation API/worker、数据库 migration、Keycloak realm/client 配置、签名/KMS 集成、Portal、Flowable 模板、Collector 后端和部署制品尚待工程实现。
- 当前 Python/TypeScript 包仍是本地候选制品，真实 Foundation/Keycloak/Postgres/Collector 互操作、正式版本与发布兼容矩阵、生产业务 SDK 接入尚未完成。S04 的 `InMemoryReplayStore`/`InMemoryNonceStore` 只用于 test/conformance，不提供跨实例、重启或灾备正确性。
- S02–S04 已有 Manifest、ContextEnvelope、AuthorizationScope、`ResourceFacts`、RequestBinding、Replay/Nonce 记录、AsyncContextRecord 和错误等闭合 schema、双语言行为与语言中立向量；ContextEnvelope/AsyncContextRecord 已执行真实 Ed25519 JWS 验签并通过注入 trust view 校验密钥用途。ActionInvocation 现在只接受 `VerifiedAuthorizationScope` provenance seal；Async 纯验证与 current actor restore 分离并双向校验 null presence；凭证扫描按结构路径精确豁免，extension/同名 header 不能绕过；HTTPBody raw 私有，Python 仅用模块私有 WeakKeyDictionary 按对象身份登记 verified registry，registry 只存私有 bytes，实例不保存 security snapshot，反射、替换公开字段或 re-copy 不能伪造 provenance；NumericDate 溢出边界仍有稳定 `invalid_request` 负例。共享 audience 的 multi-tenant mapping 仍为 UNCOVERED。S05-01 只冻结 Policy operation 契约和阶段，不执行编译或决策。生产 TrustBundle/bootstrap、当前 workload key/registration 状态、持久 Replay/Nonce、真实 Policy/Identity/Postgres/Collector 和真实传输仍未实现。OrgUnitRecord、完整 RegistrationSnapshot、PolicyAttestation/FenceAttestation、审批申请/执行分模、Permit 签发与恢复、审计和 Usage 仍待后续交付或实测。
- 策略签名、GLOBAL/tenant/caller 合成与跨 tenant 泄漏、DENY 优先、RBAC compiler owner/version/revision/input digest 跨实现确定性、OrgUnit 禁用、MANIFEST/WORKLOAD/MICROFRONTEND 撤销与 head/fence 同事务、1001+ 撤销后的冷启动、ResourceFacts 摘要/篡改、resource selector/operation/payload/ResourceFacts 跨 hop 全等与 collection→instance 拒绝、完整 execution preimage/assertion reference、申请 scope 派生、semantic headers 跨语言、Envelope/AsyncContextRecord 无派生 scope_digest 字段、完整 root pin/轮换/泄露、撤销、快照回滚、`effective_now` 回拨、重启在线门禁、缓存串上下文、IDOR/404 oracle、token confusion、principal/execution 混淆、scope 扩权、委托伪造、跨实例 nonce/jti 重放（含 `LOCAL_READ`）、FenceAttestation exact facts/schema 残留字段、无 Grant 的派生申请 scope 审批、EXHAUSTED 与有效 Permit 的组合、第二次 fence 前签发、首次响应丢失后的只读发现→新 fence→原 Permit 恢复、单 operation 第二 permit、审批重放、异步 permit 重用/重发、恶意 remote、Usage 更正链和审计泄露等攻击必须实测。
- 本地 PEP 延迟、fresh 延迟、同步收敛、容量、背压、签名 DoS、NonceStore/ReplayStore 竞争、慢消费者、多实例 lease/fencing、滚动升级和故障注入必须实测。
- 备份/PITR、签名恢复检查点、RPO 缺口中的撤销/nonce/replay/permit 丢失、identity/fence/replay/permit epoch 提升、fresh-sensitive quarantine、Keycloak/Flowable/业务对账以及 RPO/RTO 必须演练。
- UsageRecord 的成本真实性仍需具体 provider 账单对账；被攻破 workload 的 scoped 伪造风险、本地类有限撤销窗口和跨系统副作用竞态属于设计保留风险，不能通过文档宣称消除。
- 任何“兼容”“高可用”“安全”“性能达标”或“灾备通过”的对外声明，都必须在上述实现和实测完成后单独取得证据。
