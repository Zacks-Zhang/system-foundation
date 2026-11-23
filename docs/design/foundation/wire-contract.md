# Foundation Wire Contract 1.0

## 0. 规范地位与强制前提

本文是 Foundation 字段、线协议、错误、密码学编码与兼容性的唯一规范；Foundation 平台、官方 SDK、Portal、业务模块和 conformance kit 必须引用本文，不得另建同义字段或私有解释。本文只定义通用契约，不定义业务资源模型、业务数据库访问或业务实现代码。

平台职责与部署语义见 [Foundation 平台设计](platform-design.md)，SDK 运行时语义见 [Foundation SDK 设计](sdk-design.md)，交付顺序与生产门禁见 [Foundation 设计索引](README.md)。TypeScript for Web 不持有信任根或 workload 私钥，不运行权威 PEP；浏览器 permission hint、微前端、`postMessage` 和 BFF session 都不能替代服务端授权。

Foundation Core 与兼容的官方 Foundation SDK 是所有受纳管业务模块的生产强制前置。Contract 1.0 不支持 standalone、可选 SDK、生产本地 adapter、运行时模式切换、影子 IAM 或双事实源；没有真实 Foundation、官方 SDK、已接受 Manifest、有效信任材料和初始快照，实例不得 ready。fixtures、golden vectors 和测试信任根仅用于测试，不是部署 profile 或生产互操作证明。

普通 `LOCAL_READ`、`LOCAL_WRITE` 在已成功 bootstrap 的部署中使用本地验签快照；`FRESH_SENSITIVE`、`CRITICAL_APPROVAL` 每次同步调用 `AuthorizationFence.GetCurrent` 取得同一 primary 的当前 facts/fence，再由本地 PEP 结合资源 ACL/DataScope 产生决定。首次启动没有已验证快照时不得 ready。故障降级只适用于已成功 bootstrap 的部署，且受 `max_stale`、`valid_until`、撤销和资源约束共同限制。`PUBLIC_NONSECURITY` 的故障放行不得返回受保护数据或产生副作用，其余失败缺省 fail-closed。

### 0.1 规范用语与通用 schema 约定

“必须”“不得”“可以”分别表示强制、禁止和可选。所有 JSON 对象缺省 `additionalProperties: false`，但 `extensions`、明确标记的开放 map 和兼容新增字段除外；接收方不得忽略标记为 critical 的未知字段。字段名为 snake_case，线枚举为 UPPER_SNAKE_CASE。

复合字段只要以 `object` 或 `object[]` 出现，就必须由后续嵌套字段表或明确的开放 map 规则闭合；未列出的线字段一律非法。生成 JSON Schema 时不得用 unrestricted object 占位，也不得把可选字段写成 nullable。

| 逻辑类型 | JSON 表示与约束 |
| --- | --- |
| `string` | UTF-8；比较按字段规定执行，不隐式 trim、大小写折叠或 Unicode 规范化 |
| `id` | 小写 ASCII，`^[a-z][a-z0-9_-]{0,127}$`；在所属 scope 内稳定且不可复用 |
| `revision` | 无符号十进制整数的 JSON string，范围 `0..18446744073709551615`，禁止前导零（`"0"` 除外） |
| `digest` | 小写十六进制 SHA-256，格式 `sha256:<64 hex>` |
| `bytes` | RFC 4648 base64url 无 padding 字符串；解码后必须符合字段字节上限 |
| `time` | UTC RFC 3339，固定 `YYYY-MM-DDTHH:mm:ss.sssZ`，毫秒精度；禁止 year 0000、offset、`24:00` 和闰秒线值 |
| `duration_ms` | 非负整数 JSON number，最大 `2147483647`；不得使用浮点秒 |
| `cursor` | ASCII 字符串，1..1024 字节；API 游标不透明且服务端认证，撤销游标为规范 `rev:<scope_key>:<sequence>`；不得编码授权主体 |
| `uri` | 绝对 URI，按 RFC 3986 语法校验；敏感比较使用本文 canonicalization |
| `json` | 任意 JSON 值；进入 digest 前必须可按 RFC 8785 序列化，禁止 NaN、Infinity 和非有限数 |
| `jws` | RFC 7515 Compact Serialization，三段 base64url；禁止内嵌未受信证书链和远程信任参数 |

未声明 nullable 的字段不得为 `null`。可选字段缺省与显式 `null` 不等价；生成 schema 时必须保留二者区别。数组顺序只有在字段说明中声明“无序”时才可规范化排序；去重必须基于完整元素值而非显示名称。

## 1. Contract 1.0 基础编码、ID 与密码学

### 1.1 术语、身份与版本标识

| 术语 | 线值或组成 | 唯一性与边界 |
| --- | --- | --- |
| `contract_version` | `"1.0"` | 本文所有 schema 的线协议版本，不等于平台或 SDK 包版本 |
| `tenant_id` | `id` | Foundation 分配；资源、策略、审计与计费边界 |
| `caller_id` | `id` | tenant 内逻辑调用方边界；不等于 client 或 workload |
| `client_id` | `id` | 外部认证 client 在 Foundation mapping 中的稳定 ID |
| `workload_id` | `id` | 签名 Envelope、注册与控制面访问的服务身份 |
| `user_id` | `id` | 稳定平台用户；key rotation、token 代际变化不改变它 |
| `session_id` | `id` | 登录会话稳定 ID，单独携带当前 `session_epoch` |
| `delegation_id` | `id` | 委托链节点稳定 ID，跨 hop 不重新解释其上游主体 |
| `module_id` | `id` | publisher namespace 下的模块身份 |
| `manifest_revision` | `revision` | publisher/module 内单调递增；内容不可变 |
| `policy_revision` | `revision` | policy scope 内单调内容 revision |
| `trust_revision` | `revision` | trust scope 内单调 revision |
| `identity_revision` | `revision` | tenant/caller identity scope 内单调 revision |
| `fence_epoch` | `revision` | fence scope 内单调；撤销提交必须推进或绑定可见的新 epoch |
| `request_id` | 恰好 128 bit 随机值的 32 位小写 hex，或服务端 `id` | 单次 API 请求关联，不作为授权主体 |
| `trace_id`/`span_id` | W3C Trace Context 的 32/16 位小写 hex | 仅观测关联，不参与授权 |

所有复合引用都使用结构化对象而非拼接显示字符串。例如 tenant-owned 对象必须同时携带 `tenant_id` 与对象 ID；跨 tenant 引用只有契约明确允许时才合法。

### 1.2 时间、数值与时钟规则

- `issued_at`、`not_before`、`valid_until`、`expires_at` 均为绝对 `time`；有效区间统一为 `[not_before, valid_until)`。`not_before` 缺失表示不立即可用以外的历史起点，具体对象可强制该字段。`time` 的唯一线格式为 UTC RFC 3339 `YYYY-MM-DDTHH:mm:ss.sssZ`，年份不得为 `0000`，小数秒恰好三位，必须使用字面 `Z`；数字时区偏移、无小数秒、非三位小数、无时区本地时间和小写 `z` 均拒绝，解析失败稳定返回 `invalid_request`。
- 接收方对每份验签材料保存签名的 `issued_at`/`valid_until`，并在同一进程内保存接收时的 wall time `received_wall`、monotonic time `received_monotonic` 和进程启动随机标识 `monotonic_epoch`。令 `elapsed = now_monotonic - received_monotonic`，则安全时间下界为：

  ```text
  effective_now = max(now_wall, received_wall + elapsed)
  age = max(0, effective_now - issued_at)
  ```

  `elapsed < 0`、monotonic 值来自请求/网络、锚点不属于当前 `monotonic_epoch` 或时钟无法读取时按完整性失败处理。`issued_at > received_wall + 5000ms` 的未来材料拒绝。
- 所有 `max_stale_ms`、`valid_until`、`not_before`、`expires_at`、重放 TTL 和 deadline 比较都使用同一份材料的 `effective_now`，不得使用裸 `now_wall`。当 `age >= max_stale_ms` 或 `effective_now >= valid_until` 时拒绝，等号即过期；不得用较长 `valid_until` 延长 `max_stale_ms`。
- wall clock 回拨只可能改变 `now_wall`，`received_wall + monotonic_elapsed` 仍提供不可倒退的运行期下界；wall clock 前跳会增加 `effective_now`，同样只会使材料更早失效。检测到异常回拨、跳变或 monotonic 不可信时进入 not-ready 或拒绝受影响 action。
- monotonic 锚点只在当前进程生命周期内有效。进程重启后不得把旧锚点或持久化 monotonic 值当作新鲜度证明；可以加载已签名材料用于在线重新 attestation，但在取得新的当前 attestation、验证当前 head/撤销并建立新锚点前，实例不得 ready，也不得执行受保护调用。离线重启不能凭剩余 wall-clock 窗口直接放行。
- 数量、次数、epoch、revision 使用整数；JSON number 仅允许安全整数范围 `[-9007199254740991,9007199254740991]`，更大 revision 必须使用字符串类型。金额不属于 Foundation 通用字段。

### 1.3 RFC 8785 JCS 与 domain-separated digest

`canonical_json(value)` 必须是 RFC 8785 输出字节：对象键按 UTF-16 code unit 排序，数字使用 ECMAScript 最短往返表示，字符串只做 JSON 必需转义，无多余空白。输入含非有限数、非 Unicode 标量序列或重复键时必须拒绝；解析器必须先拒绝重复对象键，不能“后者覆盖前者”后再摘要。

对象中声明为无序的数组在进入 digest 前必须先去重，再按每个元素 canonical JSON 的 UTF-8 字节升序排列；声明为有序的数组保持原顺序。实现不得让集合字段的输入顺序改变安全 digest。

所有结构化对象摘要统一为：

`SHA-256(UTF-8(domain) || 0x00 || canonical_json(value))`

原始 HTTP body 按 5.2 使用相同 domain separator 但直接摘要原始字节。线值为 `sha256:` 加小写 hex。`domain` 是下表固定 ASCII 字符串，不允许业务自造同域别名；新增对象必须分配新 domain 并升级兼容元数据。

| 对象 | `domain` | 摘要输入 |
| --- | --- | --- |
| Manifest | `omni.foundation.manifest.v1` | 去除 `signatures`、`manifest_digest` 的完整 Manifest |
| PrincipalContext | `omni.foundation.principal-context.v1` | `principal` 对象，不含 session、delegation、角色绑定和 evidence |
| ExecutionContext | `omni.foundation.execution-context.v1` | 完整 `{schema,contract_version,principal_digest,session,delegation,assertion_reference,identity_revision,identity_epoch,extensions}`；不得挑选子集 |
| ActorContext | `omni.foundation.actor-context.v1` | `{principal,execution}` 的最小签名投影 |
| ActorAssertion | `omni.foundation.actor-assertion.v1` | 去除 `signatures` 的完整 assertion body；body 不含 assertion digest 或 assertion reference，不含外部凭证原文 |
| External subject | `omni.foundation.external-subject.v1` | `{issuer,subject}`；不含 token 或用户资料 |
| DelegationGrant | `omni.foundation.delegation-grant.v1` | 去除 `proofs`、`grant_digest` 的 grant body |
| Delegation chain | `omni.foundation.delegation-chain.v1` | 从 root 到 leaf 的 grant digest 有序数组 |
| Envelope | `omni.foundation.context-envelope.v1` | 待签名 payload；JWS 自身另按 RFC 7515 计算 |
| AuthorizationScope | `omni.foundation.authorization-scope.v1` | 完整 scope body，不含自身 scope digest |
| EffectiveActionDescriptor | `omni.foundation.effective-action-descriptor.v1` | 去除 `action_descriptor_digest` 的完整 EffectiveActionDescriptor，含 schema/contract_version、action/resource/risk/approval/manifest/effective_revision 全部字段 |
| DataScope | `omni.foundation.data-scope.v1` | 去除 `scope_digest` 的完整 DataScope |
| FieldProjection | `omni.foundation.field-projection.v1` | `{fields}` 规范集合 |
| PolicyBundle | `omni.foundation.policy-bundle.v1` | 去除 `content_signatures`、`content_digest` 的完整 bundle |
| PolicyHead | `omni.foundation.policy-head.v1` | 去除 `head_digest`、`head_signatures` 的完整 head |
| PolicyAttestation | `omni.foundation.policy-attestation.v1` | 去除 `signatures`、`attestation_digest` 的 body |
| Policy source | `omni.foundation.policy-source.v1` | 产生单条规则的精确 scope 输入对象，含 source scope 与源 revision |
| Policy fragment | `omni.foundation.policy-fragment.v1` | 单个参与 scope 的 `{scope,policy_revision,rules,effective_actions}` |
| Policy composition | `omni.foundation.policy-composition.v1` | 目标 bundle 的 `{scope,rbac_compiler_owner,rbac_compiler_revision,rbac_compiler_version,policy_dependencies}` |
| AttestationRequest | `omni.foundation.attestation-request.v1` | 完整请求；`request_digest` 不在请求内 |
| BootstrapRequest | `omni.foundation.bootstrap-request.v1` | 完整请求；`request_digest` 不在请求内 |
| BootstrapResponse | `omni.foundation.bootstrap-response.v1` | 去除 `signatures`、`response_digest` 的响应 body |
| TrustBundle | `omni.foundation.trust-bundle.v1` | 去除 `content_signatures`、`content_digest` 的完整 bundle |
| Trust root digest | `omni.foundation.trust-root-pin.v1` | `{trust_domain,root_id,usages,public_key_jwk}`；root_digest 的 preimage，revision 单独单调校验 |
| Root rotation proof | `omni.foundation.root-rotation-proof.v1` | 去除 `new_root_possession_proof`、`old_root_signature`、`rotation_digest` 的完整 rotation body |
| RBAC input | `omni.foundation.rbac-input.v1` | 排序后的 `{role_definitions,role_bindings}` |
| Policy RBAC inputs | `omni.foundation.policy-rbac-inputs.v1` | 按 scope 排序的 `[{scope,role_definitions,role_bindings}]`，仅含实际参与合成的 scopes |
| IdentitySnapshot | `omni.foundation.identity-snapshot.v1` | 去除 `content_signatures`、`content_digest` 的完整 snapshot |
| SnapshotHead | `omni.foundation.snapshot-head.v1` | 去除 `head_digest`、`head_signatures` 的完整 head |
| SnapshotContent | `omni.foundation.snapshot-content.v1` | `{policy_bundle,trust_bundle,identity_snapshot,registration_snapshot,revocation_page}` 的完整内容对象 |
| RegistrationSnapshot | `omni.foundation.registration-snapshot.v1` | 去除 `signatures`、`snapshot_digest` 的完整当前注册状态投影 |
| Registration coverage | `omni.foundation.registration-coverage.v1` | 排序后的完整 `(subject_type,subject_id,subject_digest)` 主体集合 |
| Revocation | `omni.foundation.revocation.v1` | 去除 `signatures`、`revocation_digest` 的 revocation body |
| RevocationPage | `omni.foundation.revocation-page.v1` | 去除 `signatures`、`page_digest` 的 page body |
| ResourceFacts | `omni.foundation.resource-facts.v1` | `{resource_id,version,attributes}` 完整对象 |
| Approval operation | `omni.foundation.approval-operation.v1` | principal/execution/AuthorizationScope/policy revisions 的绑定对象 |
| ApprovalRequest operation | `omni.foundation.approval-request-operation.v1` | `{target_scope_digest,approval_request_action,approval_operation_digest}`；申请 scope 的 operation digest |
| ApprovalRequest payload | `omni.foundation.approval-request-payload.v1` | 完整 ApprovalOperation body；申请 scope 的 payload digest |
| ApprovalCase | `omni.foundation.approval-case.v1` | 去除 `signatures`、`case_digest` 的 case body |
| Approval callback | `omni.foundation.approval-callback.v1` | 去除 `signatures`、`callback_digest` 的 callback body |
| ApprovalGrant | `omni.foundation.approval-grant.v1` | 去除 `signatures`、`grant_digest` 的 grant body |
| ExecutionPermitRequest | `omni.foundation.execution-permit-request.v1` | `{schema,contract_version,tenant_id,caller_id,workload_id,grant_id,principal_digest,authorization_scope,idempotency_key}`；逻辑操作摘要排除 grant_digest、execution_context_digest、fence_proof、request_id、nonce |
| ExecutionPermit | `omni.foundation.execution-permit.v1` | 去除 `signatures`、`permit_digest` 的 permit body |
| ExecutionPermitResponse | `omni.foundation.execution-permit-response.v1` | 去除 `signatures`、`response_digest` 的响应 body；含原 Permit 与消费后 Grant |
| ExecutionPermitDiscoveryResponse | `omni.foundation.execution-permit-discovery-response.v1` | 去除 `signatures`、`response_digest` 的发现响应 body；含当前 Grant 与可选原 Permit |
| Permit consumption | `omni.foundation.permit-consumption.v1` | `{tenant_id,caller_id,permit_id,permit_digest,operation_digest,outbox_event_id}` |
| AsyncContextRecord | `omni.foundation.async-context-record.v1` | 去除 `record_signatures`、`record_digest` 的 record body |
| FenceRequest | `omni.foundation.fence-request.v1` | 完整 FenceRequest body；请求不含签名，摘要由响应计算 |
| FenceResponse | `omni.foundation.fence-response.v1` | 去除 `signatures`、`response_digest` 的响应 body |
| FenceAttestation | `omni.foundation.fence-attestation.v1` | 去除 `signatures`、`attestation_digest` 的 fence attestation body |
| Fence identity facts | `omni.foundation.fence-identity-facts.v1` | FenceResponse 中完整的 `identity_facts` 对象 |
| RegistrationFacts | `omni.foundation.registration-facts.v1` | FenceResponse 中完整的 `registration_facts` 对象 |
| Workload registration | `omni.foundation.workload-registration.v1` | 去除 `descriptor_digest`、`signatures` 的完整 `WorkloadRegistrationDescriptor`；用于 WORKLOAD 撤销的 subject digest，不含 state 或当前生命周期 revision |
| Fence state | `omni.foundation.fence-state.v1` | 8.3 的 fence_state_digest 输入对象 |
| Semantic headers | `omni.foundation.semantic-headers.v1` | `canonical_json(semantic headers)`；键为小写 header 名，值为有序 `string[]` |
| RequestBinding | `omni.foundation.request-binding.v1` | 完整 `{method,uri,body_digest,semantic_headers_digest,operation_digest}`；用于 Envelope、FenceRequest 和 AsyncContextRecord |
| Request | `omni.foundation.request.v1` | API 幂等请求规范化 body 与约定 query/path 参数 |
| ManifestSet | `omni.foundation.manifest-set.v1` | 按 `(publisher_id,module_id,manifest_revision,manifest_digest,action)` 排序并去重的完整成员集合；同一 `(publisher_id,module_id,manifest_revision)` 的不同 digest 拒绝 |
| Verification evidence | `omni.foundation.verification-evidence.v1` | `{mode,raw_format,principal_digest,execution_context_digest,assertion_reference,raw_body_digest,request_id}`；不复用 ActorAssertion 摘要 |
| Event data | `omni.foundation.event-data.v1` | CloudEvents `data` 值 |
| CloudEvent | `omni.foundation.cloud-event.v1` | 去除 `omnisignature` 的完整结构化事件 |
| Event schema | `omni.foundation.event-schema.v1` | 内联 JSON Schema 的 JCS 字节 |
| AuditRecord | `omni.foundation.audit-record.v1` | 去除 `record_digest`、`signatures` 的完整脱敏记录 |
| UsageRecord | `omni.foundation.usage-record.v1` | 去除 `record_digest`、`signatures` 的完整计量记录 |
| Usage dimensions | `omni.foundation.usage-dimensions.v1` | 完整 `dimensions` 对象 |
| HTTP body | `omni.foundation.http-body.v1` | domain separator 后的原始请求 body 字节，不做 JCS |

摘要只证明字节完整性，不证明对象已发布、已接受、未撤销或已授权。任何 digest 比较都必须同时检查 scope、版本和当前 head。

### 1.4 Ed25519 JWS 与算法 allowlist

Manifest、ActorAssertion、WorkloadRegistrationDescriptor、PolicyBundle、PolicyHead、TrustBundle、IdentitySnapshot、SnapshotHead、RegistrationSnapshot、Revocation、RevocationPage、PolicyAttestation、FenceAttestation、BootstrapResponse、FenceResponse、DelegationGrant、ApprovalCase、ApprovalGrant、ExecutionPermit、ExecutionPermitResponse、ExecutionPermitDiscoveryResponse、ApprovalCallback、AsyncContextRecord、AuditRecord、UsageRecord、CloudEvent 和 Context Envelope 使用 RFC 7515 Compact JWS；RootRotationProof 的两个 proof 同样使用 Compact JWS。只允许下表组合，其他 `alg`（包括 `none`、RSA、ECDSA、HMAC 和 `EdDSA` 的非 Ed25519 key）一律拒绝。

| 用途 | `alg` | `crv` | protected header 必填 | 禁止项 |
| --- | --- | --- | --- | --- |
| 内容/撤销/事件签名 | `EdDSA` | `Ed25519` | `alg`,`kid`,`typ`,`contract_version`,`digest_domain` | `jku`,`x5u`,`jwk`,`crit` 未知项 |
| 快照 attestation | `EdDSA` | `Ed25519` | 同上，并含 `attestation_id` | 与内容签名复用 key、`kid` |
| Fence attestation/response | `EdDSA` | `Ed25519` | 同上，并含 `attestation_id` 或 `response_digest`，`digest_domain` 必须为 `omni.foundation.fence-attestation.v1` 或 `omni.foundation.fence-response.v1` | 与内容签名或 PolicyAttestation 复用 key、`kid` |
| Bootstrap/root proof | `EdDSA` | `Ed25519` | `alg`,`kid`,`typ`,`contract_version`,`response_digest` 或 `rotation_digest` | 未 pin 根、测试根、远程 key URL |
| ActorAssertion | `EdDSA` | `Ed25519` | `alg`,`kid`,`typ`,`contract_version`,`digest_domain` | 原始 token/cookie/assertion、未知 actor issuer |
| Context Envelope | `EdDSA` | `Ed25519` | `alg`,`kid`,`typ:"omni-context-envelope+jwt"` | 非注册 workload key、远程 key URL |
| Grant/Case/Permit/回调 | `EdDSA` | `Ed25519` | `alg`,`kid`,`typ`,`contract_version`,`digest_domain` | bearer secret、cookie、原始 token |

`kid` 格式为 `id`，必须在已验证 TrustBundle 的对应用途、issuer、有效区间和 key state 内解析。解析顺序固定为：无重复键解析 protected header → allowlist 校验 → 本地 trust 查 key → 验证 JWS → 解析并验证 payload → 校验业务绑定。禁止先解 payload 再据此选择信任根。`crit` 只允许精确的 `["b64"]`，且同一 header 必须同时携带 `b64:true`；这是唯一允许的已注册 critical extension。`b64:false`、未声明 `crit` 却出现 `b64`、包含 `b64` 以外的 `crit` 值、detached payload 和非紧凑序列化均拒绝。

## 2. Manifest 与不可变注册 revision

### 2.1 Manifest 根对象

下表给出可直接生成 JSON Schema/OpenAPI 的字段约束；除注明可选外均必填。

| 字段 | 类型 | 约束 |
| --- | --- | --- |
| `schema` | string const | `omni.foundation.manifest.v1` |
| `contract_version` | string const | `1.0` |
| `required_features` | string[] | 无序唯一小写 feature 名；读者缺任一项即拒绝 |
| `min_reader_minor` | integer | `0..65535`；低于该 minor 的 reader 拒绝 |
| `publisher_id` | `id` | 已注册 publisher |
| `module_id` | `id` | publisher 内唯一 |
| `module_namespace` | reverse-DNS string | 小写 ASCII 反向域名；事件类型必须使用其严格段后缀，不得从 publisher/module ID 拼接 |
| `module_version` | SemVer string | 模块制品版本，无 build metadata 参与兼容判断 |
| `manifest_revision` | `revision` | 同 module 单调且不可变 |
| `created_at` | `time` | 候选创建时间，不是激活时间 |
| `workload` | object | 下表 WorkloadDescriptor |
| `apis` | object[] | 至少 1 项；API 声明见 2.3 |
| `sdk_requirements` | object[] | Python/TypeScript 等独立 SemVer range 与最低 Contract |
| `required_capabilities` | string[] | 无序唯一 capability URN；不自动授权 |
| `resources` | object[] | ResourceDescriptor；URN namespace 必须归 publisher |
| `actions` | object[] | ActionDescriptor；action key 唯一 |
| `hooks` | object[] | HookDescriptor，可为空数组 |
| `microfrontends` | object[] | MicrofrontendDescriptor，可为空数组 |
| `events` | object[] | EventDescriptor，可为空数组 |
| `usage_meters` | object[] | UsageMeterDescriptor，可为空数组 |
| `environment_bindings` | object[] | 可选部署绑定；不得含 secret，不自动授权 |
| `reconciliation` | object | Idempotency/ReconciliationDescriptor |
| `extensions` | object | 键为已注册 namespace，值参与 digest |
| `manifest_digest` | `digest` | 按 1.3 计算，签名提交时外置或自描述 |
| `signatures` | `jws`[] | 至少一个 publisher 有效内容签名 |

同一 `(publisher_id,module_id,manifest_revision)` 的字节和 `manifest_digest` 永久不可变。同 digest 重提是幂等重放；同 revision 不同 digest 返回 `409 revision_conflict`。accepted/active/disabled/revoked 是 Foundation 的独立生命周期事实，不回写 Manifest。环境绑定、幂等键和对账成功只证明交付或处理一致，不授予角色、namespace、资源或 action 权限。

`module_namespace` 是独立的 namespace ownership 候选，不得从 `publisher_id` 或 `module_id` 拼接或默认。调用方提供 `namespace_ownerships` 时，除 resource/action/meter 外，还必须证明某个有效 ownership 覆盖该 `module_namespace`，且其 `owner_publisher_id` 等于 Manifest `publisher_id`；任一不足或 owner 不符使候选不可接受。

提交前必须扫描全部 existing 记录：只要同 `(publisher_id,module_id,manifest_revision)` 存在不同 digest，就先返回 `revision_conflict`，不得因列表前项同 digest 而提前判为幂等。候选 revision 低于该 `(publisher_id,module_id)` 已存在的最大 revision 时同样返回 `revision_conflict`。`min_reader_minor` 高于本 catalog reader minor，或 `required_features` 含非本 catalog feature 时，Manifest 本身即 `invalid_request`，不得进入 ACCEPTED。

Manifest digest 固定使用 `omni.foundation.manifest.v1`，对去除 `manifest_digest` 与 `signatures` 的 Manifest body 计算。body 中声明为无序的数组必须先去重，再按各元素 RFC 8785 字节排序；`extensions` 内由业务定义的数组不是 Manifest 的结构集合，保持其原始顺序。实现不得接受调用方替换 digest domain。

S02 对 Manifest 与微前端 `signatures` 执行 Compact 三段 base64url、无重复键 protected header、`EdDSA`/`kid`/`typ`/`contract_version`/`digest_domain` 结构检查及同一签名集重复 `kid` 拒绝。该检查不解码信任 payload、不查 TrustBundle、不执行 Ed25519 验签；真实签名者授权和生产 key 状态仍为 UNCOVERED，不能因结构通过就宣称签名有效。

Manifest 撤销必须与所有受影响 tenant/caller 的 policy head 更新或 tombstone、`fence_epoch`/`fence_state_digest` 推进以及对应 `Revocation(MANIFEST)` 投影追加在同一 primary 事务提交。`Revocation(MANIFEST)` 必须写入每个受影响 tenant/caller 的撤销流，`subject_id`/`subject_digest` 绑定全局 Manifest，`scope` 为实际生效的目标 scope；这样普通 tenant/caller 快照无需读取另一 scope 的撤销流即可发现撤销。允许策略规则暂未重编译，但 fresh 响应必须带当前 `RegistrationFacts` 中该 `manifest_digest` 的 `REVOKED` 状态，LocalPEP 必须据此拒绝；不能只推进 `manifest_set_digest` 或只发异步事件。workload 和微前端撤销同样按受影响 scope 追加 `Revocation` 投影。微前端撤销可以与共享 RegistrationSnapshot/head 一并推进 `fence_epoch`，但该推进只承担版本同步和失效通知，不得进入 `RegistrationFacts` 或成为 API allow/deny 条件。

### 2.2 Workload、capability 与环境描述符

| 对象.字段 | 类型 | 约束 |
| --- | --- | --- |
| `WorkloadDescriptor.workload_id` | `id` | Foundation 已注册 workload，不等同 `client_id` |
| `WorkloadDescriptor.issuer` | `uri` | 允许签发 Envelope 的固定 issuer |
| `WorkloadDescriptor.default_audiences` | `uri`[] | 可声明默认受众；实际 Envelope 必须更窄或相等 |
| `WorkloadDescriptor.key_thumbprints` | string[] | 可选预期公钥 thumbprint；信任状态仍以 TrustBundle 为准 |
| `required_capabilities[]` | capability URN | 只声明运行前提，Foundation 校验可用性与兼容性 |
| `EnvironmentBinding.environment_id` | `id` | 部署环境标识，不使用 URL secret 区分 |
| `EnvironmentBinding.issuer_allowlist` | `uri`[] | 可收窄允许 issuer，空数组表示无可用 issuer |
| `EnvironmentBinding.endpoint_allowlist` | `uri`[] | HTTPS origin，不含 path/query/userinfo |
| `EnvironmentBinding.expected_config_digest` | `digest` | 可选配置对账摘要，不是授权证明 |
| `ReconciliationDescriptor.idempotency_scope` | string enum | `MODULE` 或 `ENVIRONMENT` |
| `ReconciliationDescriptor.max_clock_skew_ms` | `duration_ms` | 不得放大 Envelope/快照硬有效期 |

`WorkloadRegistrationDescriptor` 是 Foundation 在接受一次 workload 注册时生成并签名的独立闭合对象，不是 Manifest 中的 `WorkloadDescriptor`，也不是 `RegistrationSnapshot` 或其生命周期状态。字段固定如下：

| 字段 | 类型 | 约束与唯一来源 |
| --- | --- | --- |
| `schema` | string const | `omni.foundation.workload-registration-descriptor.v1` |
| `contract_version` | string const | `1.0` |
| `workload_id` | `id` | 与 Manifest `WorkloadDescriptor.workload_id` 及 Foundation 已注册 workload 完全一致 |
| `registration_revision` | revision | Foundation 在该 `workload_id` 的不可变注册序列上分配的单调 revision；不同于 `manifest_revision`、`RegistrationSnapshot.registration_revision` 和 `RegistrationStateRecord.revision` |
| `manifest_digest` | `digest` | 本次注册实际使用且已被 Foundation 接受的不可变 Manifest digest；不得取当前 active head 代替 |
| `workload_key_thumbprint` | string | 本次注册请求实际用于签名并经 Foundation 验证的单个 JWS key 的 RFC 7638 thumbprint；若 Manifest `key_thumbprints` 非空，必须属于该数组且当前受 TrustBundle 信任，不得从数组任意选择或改用其他 key |
| `descriptor_digest` | `digest` | 去除本字段和 `signatures` 后按 `omni.foundation.workload-registration.v1` 对完整对象计算 |
| `signatures` | `jws`[] | 至少一个 Foundation 注册签名；签名 key 用途必须与注册描述符一致 |

**WorkloadRegistrationDescriptor 的 Compact JWS payload。** 从完整 `WorkloadRegistrationDescriptor` 的顶层去除 `descriptor_digest` 与 `signatures` 后，剩余六字段必须精确为 `schema`、`contract_version`、`workload_id`、`registration_revision`、`manifest_digest` 和 `workload_key_thumbprint`。按 1.3 对这六个字段组成的完整 preimage 执行 `canonical_json` 所得的 UTF-8 字节，就是该描述符 Compact JWS 的 payload；不得补字段或替换任一字段值。payload 既不是保留 `descriptor_digest` 的七字段对象，也不是 `descriptor_digest` 字符串，并且不得包含 `descriptor_digest` 或 `signatures`。

这些 payload 字节与 `descriptor_digest` 的 canonical 输入字节完全相同：摘要按 `SHA-256(UTF-8("omni.foundation.workload-registration.v1") || 0x00 || payload bytes)` 计算，不得对 payload 重新解析后另取子集、重新排序或加入字段。签名方必须先由上述六字段 preimage 生成 JCS payload，再生成 Compact JWS；只有签名生成后才可把该 Compact JWS 加入 full Descriptor 的 `signatures` 数组。

验签方在 JWS 签名验证成功后必须按以下顺序完成 Descriptor 绑定校验；任一步失败都整体拒绝：

1. 对解码后的 payload 原始字节解析六字段对象，并要求原始字节与对该对象重新执行的 `canonical_json` 结果逐字节相等；非 canonical payload、重复键、额外字段或缺少字段均拒绝。
2. 直接以步骤 1 的 payload 原始字节和 `omni.foundation.workload-registration.v1` 计算摘要，并要求结果等于 full Descriptor 的 `descriptor_digest`。
3. 要求 full Descriptor 的六个 preimage 字段分别与 payload 中同名同类型且值完全一致；full Descriptor 顶层只能包含这六个字段、`descriptor_digest` 与 `signatures`。字段替换、摘要错绑或 full Descriptor 与 payload 不一致均拒绝。

本定义只确定 `WorkloadRegistrationDescriptor` 的签名输入及其验签绑定，不改变 1.4 的 protected header 必填项、解析顺序和禁止项，也不建立新的 `typ` 固定值或 allowlist；内容签名仍须按既有规则提供 `typ`。`registration_revision` 的首次取值、分配方式及本对象其他语义均不因本定义而改变。

首次接受注册时，Foundation 为 `workload_id` 建立不可变注册序列。Manifest digest 变化、实际注册 key 轮换或任何描述符字段变化都必须以更高的 `registration_revision` 创建新对象，旧对象字节和 `descriptor_digest` 永久不变。`RegistrationStateRecord.revision` 仅表示接受、激活、禁用、撤销等生命周期状态版本；`RegistrationSnapshot.registration_revision` 仅表示整个目标 scope 投影的位置，两者都不能替代描述符的 `registration_revision`。环境绑定、健康、在线状态和后续对账结果不回写该不可变对象。

以下是该描述符的规范性 golden 输入示例（省略派生 `descriptor_digest` 与 `signatures`）：

```json
{"contract_version":"1.0","manifest_digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","registration_revision":"1","schema":"omni.foundation.workload-registration-descriptor.v1","workload_id":"wl_example","workload_key_thumbprint":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
```

上述单行就是 canonical JCS 字节；其 `descriptor_digest` 必须为 `sha256:8f9c3bb64035388ae75df0ba9b1c8ff5a8663f4415bb709487495f35d30daeae`。仅改变 RegistrationStateRecord 的生命周期 `state` 不得改变该摘要；改变 `registration_revision`、`manifest_digest` 或 `workload_key_thumbprint` 必须重新计算并得到不同摘要。该示例同时是 Python/TypeScript 的 canonical bytes 与 digest 对照向量。

`RegistrationStateRecord` 对 `WORKLOAD` 必须携带完整 `WorkloadRegistrationDescriptor` 作为 `descriptor`，其 `subject_digest` 必须等于 `descriptor_digest`，`subject_revision` 必须等于该描述符的 `registration_revision`。撤销记录必须引用同一对象和摘要；SDK 必须按同一闭合字段集重算，不得用其他 revision、生命周期 state 或 `key_thumbprints` 数组中的另一 key 生成替代值。

Manifest 不得含 AI 领域专用分支；知识、模型、Agent、工具等概念如由业务需要，只能作为普通 namespace 资源、action 或 `extensions` 数据，Foundation 不解释其领域含义。

### 2.3 Resource、Action 与 API 描述符

| 对象.字段 | 类型 | 约束 |
| --- | --- | --- |
| `ResourceDescriptor.resource_type` | resource type URN | 见第 3 章；不含实例 ID |
| `ResourceDescriptor.display_name` | string | `1..128` 字符，仅展示 |
| `ResourceDescriptor.attributes` | object[] | `{name,type,required,sensitive}`；类型仅 `STRING`,`NUMBER`,`BOOLEAN`,`TIME`,`STRING_SET` |
| `ResourceDescriptor.data_scope_features` | string[] | S02 只允许固定 marker `resource-instance-digest-v1` 或同一 ResourceDescriptor 已声明的 `ResourceAttribute.name`；其他值拒绝 |
| `ActionDescriptor.action` | action URN | resource 与 action 分离，可引用通用或扩展 action |
| `ActionDescriptor.resource_type` | resource type URN | 必须在本 Manifest resources 中 |
| `ActionDescriptor.declared_category` | enum | publisher 声明的五类之一；运行时权威类别是签名 `EffectiveActionDescriptor.effective_category` |
| `ActionDescriptor.side_effect` | boolean | 与 declared_category 及 effective descriptor 一致性校验 |
| `ActionDescriptor.max_stale_ms` | `duration_ms` | 按 declared category 约束：LOCAL_READ ≤300000，LOCAL_WRITE ≤60000，其他必须为 0；有效类别更高时进一步收紧 |
| `ActionDescriptor.approval_template_id` | `id`/null | 仅声明为 CRITICAL_APPROVAL 时必填；策略/Hook 提升出的有效审批模板由 `EffectiveActionDescriptor` 绑定 |
| `ActionDescriptor.approval_template_revision` | `revision`/null | 与 `approval_template_id` 同时出现或同时为 null；发布后不可替换 |
| `ActionDescriptor.idempotency_required` | boolean | LOCAL_WRITE/FRESH_SENSITIVE/CRITICAL_APPROVAL 且副作用时必为 true |
| `ActionDescriptor.request_schema` | `digest` | 业务已版本化操作摘要 schema 的内容地址，不是远程代码 |
| `ApiDescriptor.api_id` | `id` | module 内唯一 |
| `ApiDescriptor.api_version` | SemVer string | 业务 API 独立版本 |
| `ApiDescriptor.protocol` | enum | `HTTP`,`MCP`,`WEBSOCKET` |
| `ApiDescriptor.base_uri` | `uri` | 不含 userinfo/query/fragment |
| `ApiDescriptor.operations` | object[] | `{operation_id,action,method?,path?,mcp_method?}`；按协议校验 |
| `SdkRequirement.language` | enum | `PYTHON`,`TYPESCRIPT` |
| `SdkRequirement.package_name` | string | 已注册官方包名；与 language 一一对应，不允许其它包冒充 |
| `SdkRequirement.package_version` | SemVer range | 只使用显式 comparator 集合，不暗示 Contract 包版本 |
| `SdkRequirement.min_contract_minor` | integer | 与 Contract major 共同判断 |

| category | 固定线语义 | Foundation 不可用时的硬边界 |
| --- | --- | --- |
| `PUBLIC_NONSECURITY` | 已审核公开、无受保护数据、无副作用 | 仅已成功 bootstrap 且能证明公开描述符的进程可对公开子集 fail-open；不能证明则拒绝 |
| `LOCAL_READ` | 本地 PEP + 业务资源 ACL/DataScope | `max_stale_ms<=300000` 且不超过快照 `valid_until`；失败不给数据 |
| `LOCAL_WRITE` | 本地 PEP + ACL + 可靠审计 + 幂等 | `max_stale_ms<=60000` 且不超过 `valid_until`；失败无副作用 |
| `FRESH_SENSITIVE` | 每次同步 `AuthorizationFence.GetCurrent`；本地 PEP 仍须结合资源 ACL/DataScope | 超时、不可达、无效证明均 fail-closed |
| `CRITICAL_APPROVAL` | 同步 `AuthorizationFence.GetCurrent` + 当前有效 Grant + ExecutionPermit；无完整 v1 OA 扩展或 required feature/capability 时不得激活 | 任一条件失败即拒绝，审批/Grant 非 allow ticket，远程响应不得替代本地 PEP |

`ActionDescriptor.declared_category` 不是执行期授权输入。PolicyBundle 必须为每个可执行 action 发布签名的 `EffectiveActionDescriptor`，本地 PEP、`FenceRequest` 和 `ApprovalOperation` 只使用 effective category。

| `EffectiveActionDescriptor` 字段 | 类型 | 约束 |
| --- | --- | --- |
| `schema` | string const | `omni.foundation.effective-action-descriptor.v1`；摘要源类型明确为有效描述符，不是 Manifest 原始 ActionDescriptor |
| `contract_version` | string const | `1.0` |
| `action` | action URN | 与 Manifest action 精确一致 |
| `resource_type` | resource type URN | 与 action 描述符一致 |
| `declared_category` | enum | 五个 category 之一，必须等于 Manifest 声明 |
| `effective_category` | enum | 五个 category 之一；风险等级不得低于 declared category |
| `effective_max_stale_ms` | `duration_ms` | 按 effective category 计算；FRESH_SENSITIVE/CRITICAL_APPROVAL 必须为 0 |
| `approval_template_id` | `id`/null | effective category 为 CRITICAL_APPROVAL 时必填 |
| `approval_template_revision` | `revision`/null | 与模板 ID 同时出现，发布后不可替换 |
| `oa_capability` | capability URN/null | effective category 为 CRITICAL_APPROVAL 时必须为 `urn:omni:capability:foundation:approval.grant` |
| `approval_request_action` | action URN/null | effective category 为 CRITICAL_APPROVAL 时必填；指向同一 Manifest 中仅用于创建 Case 的独立 action，其 effective category 必须为 FRESH_SENSITIVE，不能指向目标 CRITICAL action 自身 |
| `approval_request_field_projection` | object/null | effective category 为 CRITICAL_APPROVAL 时必填；申请 scope 的固定 `{fields:string[]}`，无序去重，且目标 scope 已限制字段时只能是其子集 |
| `action_descriptor_digest` | `digest` | 按 `omni.foundation.effective-action-descriptor.v1` 对去除本字段的完整 EffectiveActionDescriptor 计算；不得改用 Manifest 原始 ActionDescriptor 或挑选字段子集 |
| `manifest_digest` | `digest` | 声明该 action 的已接受 Manifest `manifest_digest`；与 Manifest 当前生命周期事实一起校验 |
| `effective_revision` | `revision` | action 有效风险描述单调 revision |

声明为 CRITICAL 的 action 必须使用 Manifest `approval_template` 的已发布版本；由策略/Hook 提升的 action 必须绑定触发提升的规则/Hook 模板。任一 PolicyRule 的 effect 为 `APPROVAL_REQUIRED`，或任一 Hook 在该 action 上为 `REQUIRE_APPROVAL`，发布事务必须把对应 action 的 effective category 提升为 `CRITICAL_APPROVAL`；同一 action 出现多个不同模板、缺少模板版本或缺少 OA capability 时发布失败。无法完成提升时整个策略发布/Manifest 激活失败，不能发布“需要审批但没有审批路径”的 action。Core 未部署完整 v1 OA 或 required feature/capability 时不得激活任何 effective category 为 `CRITICAL_APPROVAL` 的 action。

`approval_request_action` 只表达“申请人可以提交指定 Approval operation 的 Case”，不授予目标 operation 的执行权。该 action 也必须具有签名 EffectiveActionDescriptor、独立 RBAC 规则和幂等要求；其 `APPROVAL_REQUIRED`/`CRITICAL_APPROVAL` 分类会使发布失败，禁止递归要求审批。审批申请 fence 用它做本地 PEP 判断，目标 CRITICAL action 的 Grant/Permit 只在执行模式校验。

申请 action 的完整 `AuthorizationScope` 不从目标 scope 直接改一个 action 字段，而由目标签名 scope、目标签名 EffectiveActionDescriptor 和 ApprovalOperation 按 `approval-request-scope.v1` 确定性派生。派生输入全部已签名，因此派生 scope 无需第二个 Envelope 字段或独立签名；任何实现不得自行选择映射：

1. `action=approval_request_action`，`resource`、`data_scope` 与 `resource_attribute_digest` 与目标 scope 完全相同，ResourceFacts 保持同一对象；申请 action 的 resource type 必须与目标相同。
2. `field_projection=approval_request_field_projection` 并重算字段摘要。目标 projection 为 `null` 表示未限制；目标为 `{fields:[]}` 表示不允许任何字段，申请 projection 必须也为空；目标非空时申请必须是其子集。`effective_freshness_class=FRESH_SENSITIVE`，`approval_required=false`，`not_after=min(目标 not_after,本次 Case 创建 deadline)`。
3. `operation_digest=SHA256("omni.foundation.approval-request-operation.v1" || 0x00 || JCS({target_scope_digest,approval_request_action,approval_operation_digest}))`；`request_payload_digest=SHA256("omni.foundation.approval-request-payload.v1" || 0x00 || JCS(ApprovalOperation))`。另计算 `derived_from_scope_digest=target_scope_digest` 作为逻辑派生绑定的元数据；它不是 `AuthorizationScope` 字段，也不是 5.1.2 的跨 hop `parent_scope_digest`，其余核心字段按目标 scope 复制，禁止加入执行 Grant/Permit。
4. 对派生 scope 以 `omni.foundation.authorization-scope.v1` 重算 `approval_request_scope_digest`。Envelope 始终保留完整目标签名 scope，FenceRequest 另携带完整 ApprovalOperation；派生 scope 只在上述签名输入验证后作为 ActionInvocation/LocalPEP 的比较基准，不替换请求中的目标 scope，也不得通过 `attenuate` 生成 A→B Envelope。申请 scope 只能创建 PENDING Case，不得进入目标 operation 的 EXECUTE 路径。原 Envelope 与 FenceRequest 的 `request_binding_digest` 继续绑定原目标业务请求，派生 operation/payload 只用于申请求值，不回写原请求绑定。

`EffectiveActionDescriptor.manifest_digest` 必须等于声明该 action 的 Manifest 当前 `manifest_digest`。Manifest 被替换、撤销或当前 digest 不再 accepted/active 时，旧 descriptor 不得继续用于本地或 fresh 决策；发布事务必须重建 descriptor，fresh 路径还必须以 `RegistrationFacts` 当前状态复核。

### 2.4 Hook、微前端、事件与 usage meter

| 对象.字段 | 类型 | 约束 |
| --- | --- | --- |
| `HookDescriptor.hook_id` | `id` | module 内唯一 |
| `HookDescriptor.point` | enum | `PRE_DECISION`,`POST_DECISION`,`FIELD_PROJECTION`,`REQUIRE_APPROVAL` |
| `HookDescriptor.actions` | action URN[] | 只能收紧；不得降低 effective category 或覆盖 DENY；`REQUIRE_APPROVAL` 触发第 2.3 节的强制提升 |
| `HookDescriptor.approval_template_id` | `id`/null | `REQUIRE_APPROVAL` 必填，其他 point 必须为 null |
| `HookDescriptor.approval_template_revision` | `revision`/null | 与模板 ID 同时出现，发布后不可替换 |
| `HookDescriptor.expression` | `S02HookExpression` | S02 仅支持闭合对象 `{operator:\"TRUE\"}`；完整 PolicyExpr 归 S05，当前未实现 |
| `HookDescriptor.output_schema` | object | 声明允许输出；未知输出字段拒绝 |
| `MicrofrontendDescriptor.view_id` | `id` | module 内唯一 |
| `MicrofrontendDescriptor.entry_uri` | `uri` | HTTPS，禁止运行时远程代码下载授权 |
| `MicrofrontendDescriptor.artifact_digest` | `digest` | 不可变制品 |
| `MicrofrontendDescriptor.artifact_signatures` | `jws`[] | publisher 制品签名 |
| `MicrofrontendDescriptor.required_actions` | action URN[] | 只用于导航过滤，不是 API 授权 |
| `MicrofrontendDescriptor.shell_api_range` | SemVer range | 与 Shell 独立协商 |
| `MicrofrontendDescriptor.csp` | object | 固定 allowlist 的 `script_src`,`style_src`,`connect_src`,`img_src` |
| `EventDescriptor.event_type` | reverse-DNS string | 必须为 Manifest `module_namespace` 加至少一个严格段后缀；CloudEvents `type` |
| `EventDescriptor.data_schema` | object | JSON Schema 2020-12 的受限非可执行子集 |
| `EventDescriptor.aggregate_type` | string | 通用聚合类型，不进入 Foundation 授权语义 |
| `UsageMeterDescriptor.meter` | meter URN | namespace 归 publisher，Foundation 不解释单位业务含义 |
| `UsageMeterDescriptor.unit` | string | 稳定展示单位，例如 `count`、`ms`；不内置 AI meter |
| `UsageMeterDescriptor.value_type` | enum | `INTEGER`,`DECIMAL_STRING` |
| `UsageMeterDescriptor.aggregation` | enum | `SUM`,`MAX`,`LAST` |
| `UsageMeterDescriptor.correction_policy` | string const | 必须为 `REVERSAL_ADJUSTMENT_V1`；不允许 negative CHARGE 或自定义冲销语义 |
| `UsageMeterDescriptor.dimensions` | string[] | 仅允许低基数、已脱敏维度名 |

未知 Hook、critical event 扩展、未注册 meter namespace、不支持的 DataScope feature 均使 Manifest 候选不可激活；不得静默丢弃后继续。

S02 的 `HookDescriptor.expression` 只是为审批提升和声明投影保留的常量表达式 `{operator:"TRUE"}`，不是第 7 章完整 `PolicyExpr` 的实现，也不表示其他算子、来源引用、递归子表达式或求值器已支持。S05 引入完整 PolicyExpr 时必须形成可验证的后续契约变更和向量；在此之前 `{}`、`{operator:"EQ"}` 等输入必须稳定拒绝，不能由 SDK 猜测或兼容层补成 `TRUE`。本约束只冻结 S02 的 Hook 声明边界，不代表 Policy 域已完成。

### 2.5 嵌套对象、开放扩展与 schema 闭合

| 对象.字段 | 类型 | 必填与约束 |
| --- | --- | --- |
| `ApiOperation.operation_id` | `id` | 同一 `api_id` 内唯一，不得复用 |
| `ApiOperation.action` | action URN | 必须精确匹配本 Manifest 的 ActionDescriptor |
| `ApiOperation.method` | enum | HTTP 必填：`GET`,`HEAD`,`POST`,`PUT`,`PATCH`,`DELETE`；其他协议禁止 |
| `ApiOperation.path` | string | HTTP 必填：以 `/` 开头；禁止 query、fragment、`..`、重复 `/`；参数只能占完整段 `{name}`，最多 8 个 |
| `ApiOperation.mcp_method` | string | MCP 必填：小写点分方法名，最大 128 ASCII 字节；其他协议禁止 |
| `ApiOperation.ws_message_type` | `id` | WEBSOCKET 必填：握手或业务帧类型；其他协议禁止 |
| `ResourceAttribute.name` | string | `^[a-z][a-z0-9_]{0,63}$`；同资源类型内唯一；不是 SQL 列名或 JSONPath |
| `ResourceAttribute.type` | enum | `STRING`,`NUMBER`,`BOOLEAN`,`TIME`,`STRING_SET` |
| `ResourceAttribute.required` | boolean | 为 true 时业务必须在授权前提供，缺失即 fail-closed |
| `ResourceAttribute.sensitive` | boolean | 为 true 时值不得进入审计、事件、trace 或错误 detail，只可携带 digest |
| `EventDescriptor.data_schema.schema` | object | 内联 JSON Schema 2020-12 子集；每个 schema 节点必须有 `type`，对象节点必须显式 `additionalProperties:false`，required 必须存在于 properties；禁止远程 `$ref`、脚本关键字和自定义求值器 |
| `EventDescriptor.data_schema.schema_digest` | `digest` | 对内联 schema 的 JCS 字节以 `omni.foundation.event-schema.v1` 摘要 |
| `MicrofrontendDescriptor.csp.script_src` | `uri`[] | 无序唯一；只允许精确 HTTPS origin 或 nonce 表达式，空数组表示禁止脚本 |
| `MicrofrontendDescriptor.csp.style_src` | `uri`[] | 同上；禁止 `unsafe-eval` 与 `unsafe-inline` |
| `MicrofrontendDescriptor.csp.connect_src` | `uri`[] | 只允许 HTTPS origin，不含 path、通配符跨域或 `*` |
| `MicrofrontendDescriptor.csp.img_src` | `uri`[] | 只允许 HTTPS origin 或 `data:` 中经审核的静态类型 |
| `extensions.<namespace>` | `json` | 键必须是已注册 namespace；JCS 序列化后不超过 16384 字节；不得含 secret、token、原始凭证或核心字段替代品 |
| `signatures[]` | `jws` | 数组 1..8；同一 `kid` 不得重复；单个 compact JWS 不超过 16384 ASCII 字节 |

`ApiDescriptor.operations` 按协议闭合：HTTP 使用 `method`+`path`，MCP 使用 `mcp_method`，WEBSOCKET 使用 `ws_message_type`；同一 operation 不得同时出现两种协议字段。路径参数名只做业务模板占位，不进入 Foundation 授权主体。

`extensions` 中的值不能覆盖或重解释同名的核心字段；未知 namespace 使 Manifest 不可激活。兼容新增的扩展字段必须声明为可选，且不得改变 action 类别、身份、授权约束、错误语义或事件顺序。

### 2.6 ManifestSet

`ManifestSet` 是本片用于表达“哪些不可变 Manifest action 可用”的结构化侧表，不是授权票据，也不替代 Manifest 当前生命周期事实。闭合对象固定为：

| 字段 | 类型 | 约束 |
| --- | --- | --- |
| `schema` | string const | `omni.foundation.manifest-set.v1` |
| `contract_version` | string const | `1.0` |
| `entries` | object[] | manifest/action 成员集合；有意允许重复输入后再确定性去重 |
| `entries[].publisher_id` / `module_id` | `id` | 定位已接受 Manifest |
| `entries[].manifest_revision` | `revision` | 不可变 Manifest revision |
| `entries[].manifest_digest` | `digest` | 与该 revision 永久绑定 |
| `entries[].action` | action URN | 完整 action URN |

`ManifestSet` 的 canonical 成员序列先按完整成员 RFC 8785 字节去重，再按 `(publisher_id,module_id,manifest_revision,manifest_digest,action)` 的 UTF-8 字节序排序。set digest 固定为 `SHA-256("omni.foundation.manifest-set.v1" || 0x00 || JCS(sorted_and_deduplicated_entries))`。输入成员顺序变化或完全重复不改变 digest；任一成员字段变化必须改变 digest；同一 `(publisher_id,module_id,manifest_revision)` 出现不同 `manifest_digest` 时返回 `revision_conflict`，不得挑选其中一个。本定义不决定 `manifest_revision` 首值或分配算法，也不把 set digest 当作 action 授权。

## 3. URN grammar、规范化与所有权

### 3.1 三类 URN

资源类型、action、capability、meter 使用不同 URN，禁止把 resource 与 action 拼成单个权限字符串。统一前缀为 `urn:omni:`。

```text
resource-type = "urn:omni:resource:" namespace ":" resource-name
action        = "urn:omni:action:" namespace ":" action-name
capability    = "urn:omni:capability:" namespace ":" capability-name
meter         = "urn:omni:meter:" namespace ":" meter-name
namespace     = global-namespace / tenant-namespace
global-namespace = segment *("." segment)
tenant-namespace = "tenant-" tenant-id ":" segment *("." segment)
tenant-id        = 1..56 byte lower-alpha *(lower-alpha / digit / "-")
segment       = lower-alpha *(lower-alpha / digit / "-")
resource-name = segment *("/" segment)
action-name   = segment *("." segment)
capability-name = segment *("." segment)
meter-name    = segment *("." segment)
```

完整 URN 最大 512 ASCII 字节，每段 1..63 字节，resource-name 最多 8 层。tenant namespace 的首段整体为 `tenant-` 加 tenant-id，总长也必须 `1..63` 字节，因此 tenant-id 最多 56 字节；tenant-id 后的 namespace 段仍逐段校验。禁止空段、连续点、尾随分隔符、大写、下划线、百分号、反斜线、query、fragment、userinfo、Unicode 同形替代和 `xn--` punycode label。实例标识由业务请求单独携带，不能追加到 resource type URN。

### 3.2 Canonicalization 与比较

URN 创建时只允许上述小写 ASCII 文法，因此 canonical form 就是原字节；不得先做 NFC、大小写转换或 punycode 猜测。API 接收到非 canonical 形式必须返回 `400 invalid_urn`，不能自动修正后授权。URN 相等按 UTF-8 字节精确比较；父子关系只按文法段边界计算，字符串前缀不代表所有权。

action URN 的 `action-name` 不含 resource 名。通用 action 归 `urn:omni:action:foundation:*`，Contract 1.0 内置如下名称，其类别仍须由 Manifest 明确声明并经 Foundation 审核：

| 通用 action | 含义 | 允许扩展 |
| --- | --- | --- |
| `read` | 读取单个资源表示 | 业务不得以别名规避敏感读分类 |
| `list` | 枚举资源并应用 DataScope | 分页、计数前应用范围 |
| `create` | 创建资源 | 必须声明副作用与幂等 |
| `update` | 修改资源 | 必须声明副作用与幂等 |
| `delete` | 删除资源 | 至少 LOCAL_WRITE，高风险时 fresh/approval |
| `execute` | 触发通用执行 | 缺省不得标 PUBLIC_NONSECURITY |
| `manage` | 管理配置或授权关系 | 至少 FRESH_SENSITIVE，除经平台明确例外 |

业务扩展 action 必须位于自有 namespace，例如 `urn:omni:action:acme.search:publish`。Foundation 不猜测扩展 action 语义，只校验文法、所有权、描述符一致性和最低风险约束。

### 3.3 Namespace 所有权与委托

| 字段 | 类型 | 约束 |
| --- | --- | --- |
| `namespace` | namespace string | canonical URN 中的 namespace 部分 |
| `scope` | enum | `GLOBAL` 或 `TENANT` |
| `tenant_id` | `id` | 可选字段；TENANT 必须出现，GLOBAL 必须省略，不得用 null 占位 |
| `owner_publisher_id` | `id` | 根注册机构分配，不是先启动先占 |
| `delegation_id` | `id` | 可选：存在时是受限子 namespace 委托，无委托时省略该字段 |
| `allowed_prefixes` | string[] | 只能位于 owner/上游委托范围内 |
| `valid_until` | `time` | 到期不得激活新 revision，历史审计保留 |
| `delegation_revision` | `revision` | 单调，转让/撤销不得回滚 |

全局 namespace 的跨租户可见性必须经平台审核；tenant-private namespace 不能声明全局 URN。namespace 转让、publisher key 轮换、环境绑定和 Manifest 对账均不自动产生任何 action 授权。

Namespace ownership 校验既接受 resource/action/capability/meter URN，也接受 `kind="namespace"` 的裸 namespace 字符串。裸字符串先按第 3.1 节 namespace 文法逐字节校验，再执行同一 GLOBAL/TENANT、tenant scope、owner/allowed-prefix 段边界、`valid_until` 和 `delegation_revision` 规则，不做 URN 前缀补全、大小写修正或从身份字段推导。Manifest `module_namespace` 始终以这种裸 namespace candidate 形式校验。

## 4. PrincipalContext、ExecutionContext、ActorAssertion 与 DelegationGrant

### 4.1 PrincipalContext、ExecutionContext 与 ActorContext

身份分为稳定 principal 和当前 execution 两层。`principal_digest` 只标识“谁以哪个平台主体、caller、client mapping 调用”，不随 session、delegation、角色绑定或审批状态变化；`execution_context_digest` 绑定 principal、当前 session/delegation 状态引用和 identity 代际。角色不是 identity 输入，RBAC 只通过 6.1 的确定性编译进入签名 PolicyBundle。

`PrincipalContext`：

| 字段 | 类型 | 必填与约束 |
| --- | --- | --- |
| `schema` | string const | `omni.foundation.principal-context.v1` |
| `contract_version` | string const | `1.0` |
| `tenant_id` | `id` | 必填；只能来自已验证 mapping/membership |
| `caller_id` | `id` | 必填；不能由 client 或 hint 自行选择 |
| `actor_kind` | enum | `CALLER_ONLY` 或 `END_USER` |
| `client` | object | `{client_id,mapping_id}`，均为 `id`；外部 client 与 caller mapping 的稳定引用 |
| `end_user` | object/null | END_USER 必填：`{user_id,membership_id,org_unit_ids}`；CALLER_ONLY 必须为 null |
| `extensions` | object | 仅已注册 namespace；参与 principal digest，不得改变 tenant/caller/actor_kind |

`org_unit_ids` 为无序唯一 `id[]`。`principal_digest` 按 `omni.foundation.principal-context.v1` 对 `PrincipalContext` 计算；同一用户换 session、换 delegation 或角色绑定变化时不得改变。user/membership/org/client mapping 的稳定绑定发生变化时才产生新 principal；当前启用/撤销状态仍须由签名身份材料和 fresh primary 判断。

`ExecutionContext`：

| 字段 | 类型 | 必填与约束 |
| --- | --- | --- |
| `schema` | string const | `omni.foundation.execution-context.v1` |
| `contract_version` | string const | `1.0` |
| `principal_digest` | `digest` | 必须等于 principal 重算值 |
| `session` | object/null | END_USER 交互会话必填：`{session_id,session_epoch,session_revision,state}`；其他为 null |
| `delegation` | object/null | 无委托为 null；有委托见下表 |
| `assertion_reference` | object/null | 首跳使用 ActorAssertion 时必填：`{actor_issuer,actor_issuer_key_thumbprint,assertion_digest}`；SERVER_SESSION/CALLER_ONLY 为 null |
| `identity_revision` | `revision` | 签发时看到的 identity head |
| `identity_epoch` | `revision` | 签发时看到的 identity 恢复/强制失效代际 |
| `extensions` | object | 仅已注册 namespace；参与 execution digest |

`session.state` 和 delegation 状态只允许 `ACTIVE`,`REVOKED`,`DISABLED`，是签发时的状态引用，不是当前仍然有效的证明。`ActorAssertionReference.actor_issuer` 为 assertion 的注册 issuer URI，`actor_issuer_key_thumbprint` 为首跳实际验签 key 的 RFC 7638 thumbprint，`assertion_digest` 为首跳 assertion 的规范摘要；三者只能来自首跳验证结果，跨 hop 必须逐字段相等，并用当前 TrustBundle 复核 issuer/key 当前状态，不能从 issuer 列表、请求 hint 或 FenceResponse 反推。

`execution_context_digest` 按 `omni.foundation.execution-context.v1` 对**完整** `ExecutionContext` 计算，preimage 固定包含 `schema`、`contract_version`、`principal_digest`、`session`、`delegation`、`assertion_reference`、`identity_revision`、`identity_epoch`、`extensions`。不得沿用只含 principal/session/delegation/revision 的子集；仅修改已注册 extension 或 assertion reference 中任一值都必须改变摘要。

`delegation` 字段固定为 `{root_delegation_id,leaf_delegation_id,leaf_grant_digest,remaining_depth,chain_digest,chain_refs}`。`chain_refs` 按 root 到 leaf 有序，每项为 `{delegation_id,delegation_revision,state}`；`chain_digest` 按从 root 到 leaf 的 DelegationGrant digest 有序数组以 `omni.foundation.delegation-chain.v1` 计算；`remaining_depth` 为 `0..32`；`leaf_grant_digest` 必须等于 leaf 节点 `grant_digest`。

`ActorContext` 是 Envelope 中实际传输的最小签名投影。ActorAssertion 不直接携带它，而是携带 4.2 定义的 `AssertionActorContext`；首跳验签后才构造完整 ActorContext：

| 字段 | 类型 | 必填与约束 |
| --- | --- | --- |
| `schema` | string const | `omni.foundation.actor-context.v1` |
| `contract_version` | string const | `1.0` |
| `principal` | PrincipalContext | 完整稳定 principal 投影 |
| `execution` | ExecutionContext | 完整当前 execution 投影 |
| `principal_digest` | `digest` | 必须等于 principal 重算值 |
| `execution_context_digest` | `digest` | 必须等于 execution 重算值 |

ActorContext 只包含完成授权、撤销核对和 FenceSource 构造所需的最小身份字段，不包含原始 token、cookie、ActorAssertion、DelegationGrant 或外部凭证。它由首跳 workload 在验证 ActorAssertion 后生成，并由每跳 Context Envelope 的 JWS 再次保护。下游只能从签名 ActorContext 读取 user/membership/org/client/session/delegation 输入；请求体、query、header、缓存或角色 hint 中的同名值一律不能作为授权输入。

`CALLER_ONLY` 必须具有有效 `tenant_id`、`caller_id`、`client` 和当前 mapping，不代表匿名，也不得携带虚构 `end_user`、`session` 或用户委托。公共匿名请求不属于 ActorContext；只有 `PUBLIC_NONSECURITY` 可在无 ActorContext 时执行，且不得返回受保护数据或产生副作用。

业务 agent、机器人、设备、插件等不是 Foundation 新增根主体类型。确需业务语义时，只能在 `extensions` 的已注册 namespace 中声明；扩展值参与 digest、schema 校验和兼容检查，不能改变 `actor_kind`、tenant/caller、principal digest 或绕过验证。

### 4.2 ActorAssertion 与 verification evidence

ActorAssertion 是首跳认证完成后对主体与执行事实的请求级证明，不是可转交的 bearer token。为避免重复事实和自摘要循环，断言只携带下述 `AssertionActorContext`，不携带 `ActorAssertionReference`、`assertion_digest`、顶层 identity/session/delegation 副本或 ExecutionContext digest。

`AssertionExecutionFacts` 固定为 `{schema,contract_version,principal_digest,session,delegation,identity_revision,identity_epoch,extensions}`：`schema` 为 `omni.foundation.assertion-execution-facts.v1`，`contract_version` 为 `1.0`，其余字段与 4.1 ExecutionContext 的同名事实字段完全一致。它不得包含 `assertion_reference` 或 `execution_context_digest`。`AssertionActorContext` 固定为 `{schema,contract_version,principal,execution_facts,principal_digest}`：`schema` 为 `omni.foundation.assertion-actor-context.v1`，`principal` 是完整 PrincipalContext，`principal_digest` 必须与 principal 重算值及 execution_facts 中的值同时相等。

| 字段 | 类型 | 约束 |
| --- | --- | --- |
| `schema` | string const | `omni.foundation.actor-assertion.v1` |
| `contract_version` | string const | `1.0` |
| `assertion_id` | `id` | issuer 内唯一，用于审计关联 |
| `issuer` | `uri` | Foundation 信任的 actor issuer |
| `audience` | `uri`[] | 非空；接收方必须精确匹配 |
| `actor` | AssertionActorContext | 唯一的主体与执行事实载体；principal digest 必须重算一致，execution_facts 不得含 assertion reference |
| `issued_at`/`not_before`/`expires_at` | `time` | 有效期最长 120000ms，且不得超过上游授权 deadline |
| `verification_evidence` | object | 请求证据，见下表；不参与 principal/execution digest |
| `signatures` | `jws`[] | 注册 actor issuer 的 Ed25519 JWS |

| verification_evidence 字段 | 类型 | 约束 |
| --- | --- | --- |
| `method` | enum | `OIDC_USER`,`OAUTH_CLIENT`,`BFF_SESSION`,`DELEGATION`,`WORKLOAD` |
| `verified_at` | `time` | 本次验证时间 |
| `issuer` | `uri` | 已配置外部 issuer，不来自 token 自举 |
| `subject_digest` | `digest` | 对 `{issuer,subject}` 以 `omni.foundation.external-subject.v1` 摘要；不携带原始凭证 |
| `auth_time` | `time` | 可选原始认证时间 |
| `key_thumbprint` | string | 验证使用公钥 thumbprint，不影响稳定 owner |
| `token_id_digest` | `digest` | 可选请求代际关联，不携带原始 JWT/access token |
| `source_request_id` | `request_id` | 首跳请求关联 |
| `evidence_extensions` | object | 仅注册 namespace；不得含 secret、cookie、assertion 原文 |

首跳验证必须先按闭合 schema 检查上述唯一事实载体，再用 `issuer` 与实际 JWS `kid` 对应的注册 key 验签。验证通过后，SDK 以 `omni.foundation.actor-assertion.v1` 对去除 `signatures` 的完整 assertion body 计算 `assertion_digest`，并生成 `ActorAssertionReference{actor_issuer:issuer,actor_issuer_key_thumbprint:实际验签 key 的 RFC 7638 thumbprint,assertion_digest:重算值}`。随后把 execution_facts 映射为 ExecutionContext：将 `schema` 固定改写为 `omni.foundation.execution-context.v1`，保留 `contract_version`、`principal_digest`、`session`、`delegation`、`identity_revision`、`identity_epoch`、`extensions`，再加入该 reference，重算 execution digest并组成 ActorContext。JWS key、issuer、reference 和 assertion digest 必须一一对应，任何替换都在进入 PEP/Fence 前拒绝。`verification_evidence.issuer` 是外部认证来源，不与 assertion issuer 混用。

Assertion 不得内嵌原始 User-JWT、access token、API Key、cookie 或委托 bearer。下游只接收 ActorContext 最小投影和 assertion reference，不接收 AssertionActorContext 作为第二身份来源；高风险复核可按 8.5 经 TLS 提交原证据，但 Foundation 不记录原证据。

### 4.3 DelegationGrant

| 字段 | 类型 | 约束 |
| --- | --- | --- |
| `schema` | string const | `omni.foundation.delegation-grant.v1` |
| `contract_version` | string const | `1.0` |
| `tenant_id`/`caller_id` | `id` | 全链保持一致，不得借委托换租户或 caller |
| `delegation_id` | `id` | 当前节点；root 时等于 chain root |
| `parent_delegation_id` | `id`/null | root 为 null，其他必填且构成无环链 |
| `grantor_principal_digest` | `digest` | 授权人的稳定 principal |
| `delegate_workload_id` | `id` | 被委托 workload |
| `delegate_principal_digest` | `digest` | 被委托后的稳定 principal，不得增加用户身份或替换 end user |
| `allowed_actions` | action URN[] | 非空；子节点只能是父节点子集 |
| `allowed_resource_types` | resource type URN[] | 非空；实例 ACL 仍由业务检查 |
| `resource_constraints` | PolicyExpr/null | 只能比父节点更严格 |
| `data_scope` | DataScope/null | 只能比父节点更严格 |
| `data_scope_digest` | `digest`/null | 与 `data_scope` 同时存在；按 `omni.foundation.data-scope.v1` 重算 |
| `field_projection` | object/null | `{fields:string[]}`；只能比父节点更窄 |
| `field_projection_digest` | `digest`/null | 与字段投影同时存在；按 `omni.foundation.field-projection.v1` 重算 |
| `not_before`/`expires_at` | `time` | 子节点不得超出父节点区间 |
| `max_remaining_depth` | integer | `0..32`；子节点严格递减 |
| `identity_revision`/`policy_revision` | `revision` | 签发依据，不是当前有效证明 |
| `grant_digest` | `digest` | 按第 1 章计算 |
| `proofs` | `jws`[] | 上游授权方或 Foundation 的有效签名 |

验证时至少检查签名、chain_digest、深度、action/resource/DataScope/字段投影子集关系、时间和当前撤销。任一父节点失效则全链失效。委托证明只能 attenuate，不得添加角色、替换 end user、把 CALLER_ONLY 变成 END_USER、把 collection scope 扩回集合或延长 deadline。

### 4.4 非权威 hints

`tenant_hint`、`caller_hint`、`user_hint`、`session_hint`、`delegation_hint`、`role_hint` 和任何角色/权限名称只能作为查询定位或一致性检查的字符串，不属于 ActorContext，不进入授权摘要。服务端必须根据认证结果重建上下文；hint 与已验证事实不一致时返回通用 `400 context_mismatch`，不得用 hint 创建 mapping、补充用户、授予角色或提升权限。LocalPEP 不得读取未签名 role hint，只能使用 PolicyRule 中已签名的 `principal_selector` 和编译结果。

## 5. Context Envelope 与传输绑定

### 5.1 Envelope JWS payload

Envelope 由已注册 workload 使用本地私钥短期签发。签名证明该 workload 在 issuer scope 内作出上下文断言，不替代业务 PEP、资源 ACL、fresh fence 或审批。

| 字段 | JSON 类型 | 约束 |
| --- | --- | --- |
| `schema` | string const | `omni.foundation.context-envelope.v1` |
| `iss` | `uri` | workload 注册 issuer |
| `sub` | `id` | `workload_id` |
| `aud` | `uri` 或 `uri`[] | 接收方必须包含在受众内；hop 后只能缩小 |
| `iat`/`nbf`/`exp` | NumericDate integer | UTC 秒；`exp>iat`，`exp-iat<=120`，接收方同时按毫秒 deadline 校验 |
| `not_after` | `time` | 上游授权终点；必须不晚于 `exp`；`authorization_scope.not_after` 不得晚于本字段 |
| `jti` | `id` | 当前物理请求内唯一；每个物理请求和业务重试都必须重新生成 |
| `actor` | ActorContext | 完整 principal/execution 最小投影；不得由请求 hint 覆盖 |
| `assertion_digest` | `digest`/null | 必须等于 `actor.execution.assertion_reference.assertion_digest`；无 assertion reference 时为 null，不携带 assertion 原文 |
| `authorization_scope` | object | 5.1.1 的完整签名授权 scope |
| `request_binding` | object | 5.2 的 method、完整 URI、body 与语义 header 绑定 |
| `policy_revision`/`trust_revision`/`identity_revision` | `revision` | 签发时材料位置；接收方不得据此接受回滚 |
| `fence_epoch` | `revision`/null | fresh 请求可绑定最近 fence；不能替代本次 fence |
| `hop` | integer | `0..32`；后续 hop 严格加一 |
| `parent_envelope_digest` | `digest`/null | 首跳为 null；后续为父 JWS 字节摘要 |
| `traceparent` | string | W3C `traceparent` 语法；不得含全零 trace/span ID |
| `extensions` | object | 仅注册 namespace；全部受 JWS 与 digest 保护 |

禁止在 payload、protected header 或 extensions 中出现原始 User-JWT、access token、ActorAssertion 原文、DelegationGrant bearer、cookie、API Key、client secret、provider secret 或私钥。Envelope 只在受信内部调用链传输，不是外部客户端登录凭证。

每跳接收方重新验签并检查 issuer/audience、workload key 状态、`actor.principal_digest`、`actor.execution_context_digest`、请求绑定、有效期、撤销与 freshness。`tenant_id`/`caller_id` 只从签名 `actor.principal` 读取，不得与请求参数合并。生成下一跳时只能按 5.1.2 机械衰减；任何字段无法证明为等值或更窄即拒绝，不采用“业务认为等价”的推断。

### 5.1.1 AuthorizationScope

`AuthorizationScope` 是 Envelope 的必填签名授权输入，表达本次操作被允许的精确 action、资源范围、数据范围、字段投影、风险、审批与 deadline。它不是可转交的 bearer，也不是 Foundation 远程决策。

`scope_digest` 只是从签名 `authorization_scope` 重算的本地派生值，**不是 Envelope payload 字段**。合法 Envelope 不得携带该额外字段；接收方必须重算后用于 `parent_scope_digest`、Grant/Permit 和异步记录比较，不能信任传输来的自选 scope digest。

| 字段 | 类型 | 约束 |
| --- | --- | --- |
| `schema` | string const | `omni.foundation.authorization-scope.v1` |
| `contract_version` | string const | `1.0` |
| `action` | action URN | 精确 action，不从 HTTP method/path 推导 |
| `resource` | object | `{resource_type,selector}`；见下表 |
| `data_scope` | DataScope/null | 第 7.4 节 AST；null 表示没有额外 DataScope，不表示绕过资源 ACL |
| `data_scope_digest` | `digest`/null | 与 `data_scope` 同时存在；按 `omni.foundation.data-scope.v1` 重算 |
| `field_projection` | object/null | `{fields:string[]}`；字段为 Manifest/业务响应 schema 声明名，无序唯一，`null` 表示父级未限制字段 |
| `field_projection_digest` | `digest`/null | 与字段投影同时存在；按 `omni.foundation.field-projection.v1` 重算 |
| `effective_freshness_class` | enum | 五个 category 之一；不得低于当前签名 `EffectiveActionDescriptor.effective_category` |
| `approval_required` | boolean | effective category 为 CRITICAL_APPROVAL 时必须为 true；为 false 时不得调用审批路径 |
| `not_after` | `time` | 本操作授权终点；后续 hop 只能缩短 |
| `operation_digest` | `digest` | 必填业务操作语义摘要，不得为 null |
| `request_payload_digest` | `digest` | 业务 payload 规范摘要；不得用 HTTP body digest 代替 |
| `resource_attribute_digest` | `digest` | `ResourceFacts` 的规范摘要（字段名保留）；绑定已完成 ACL 过滤的 `{resource_id,version,attributes}`，不得只给属性哈希或提交敏感原值 |
| `parent_scope_digest` | `digest`/null | 首跳为 null；后续必须等于父 Envelope `authorization_scope` 的规范摘要 |

`resource` 的 `selector` 为 `{kind:"COLLECTION"|"INSTANCE",resource_instance_digest:digest|null}`：`COLLECTION` 必须为 null；`INSTANCE` 必须携带不可逆实例摘要。实例摘要只用于授权绑定与审计，不替代业务 ACL。`authorization_scope` 的规范摘要以 `omni.foundation.authorization-scope.v1` 对完整 scope body 计算。

`data_scope_digest` 必须等于 `data_scope.scope_digest`；`field_projection_digest` 必须等于字段投影的规范摘要。两者不匹配即拒绝，不能“以 digest 为准”或“以对象为准”二选一。

`ResourceFacts` 是 `RESOURCE_ATTRIBUTE` 条件唯一的求值载体，不是可从请求体或缓存任意补全的旁路：

| `ResourceFacts` 字段 | 类型 | 约束 |
| --- | --- | --- |
| `resource_id` | `id` | 业务资源稳定 ID；`INSTANCE` 为具体实例，`COLLECTION` 为集合本身的稳定 ID；不得进入审计、事件、trace 或错误 detail |
| `version` | `revision` | 该事实投影的业务 revision；属性或资源身份变化必须推进 |
| `attributes` | object | 受声明约束的开放 map；键必须是 Manifest `ResourceDescriptor.attributes` 声明的 `name`，值为对应声明类型；最多 64 项；未知键、类型不符或 `required` 属性缺失即拒绝 |

`attributes` 的线值按声明类型固定：`STRING` 为 UTF-8 string，`NUMBER` 为有限 JSON number，`BOOLEAN` 为 boolean，`TIME` 为第 1 章 `time`，`STRING_SET` 为非空、无序去重的 string[]。数组元素不可为 null 或混合类型。

`resource_attribute_digest` 固定为：

```text
SHA-256("omni.foundation.resource-facts.v1" || 0x00 ||
  JCS({resource_id, version, attributes}))
```

`AuthorizationScope` 为兼容既有字段名，使用 `resource_attribute_digest` 承载完整 `ResourceFacts` 摘要，不新增同义字段；实现不得把它解释为仅 `attributes` 子对象的摘要。

`ActionInvocation` 是业务进程调用 LocalPEP 的内存对象，只描述真实调用，至少包含实际 `action`、实际 `resource`、`resource_facts`、实际 `operation_digest` 和 `request_payload_digest`。比较基准 `expected_scope` 是 SDK 独立验证的输入：普通执行来自已验签 Envelope，审批申请来自 SDK 按 2.3 派生的申请 scope，绝不能由业务在 ActionInvocation 中自报。业务必须从完成自身资源查询/ACL 过滤后的内存投影构造 `resource_facts`；LocalPEP 在求值前重算 `resource_attribute_digest`，必须与 expected_scope 完全相等。属性值被篡改、替换资源 ID/version、补入未声明键或保留旧 digest 时一律拒绝，不能回退到请求体、缓存、数据库二次查询或未签名旁路字段。LocalPEP 不重新查询业务数据库，只在同一调用内使用该受摘要绑定的内存投影。

`INSTANCE` 的 `resource_facts.resource_id` 必须与业务实际实例一致，且 `resource.resource_instance_digest` 必须由同一实例按业务规则导出；`COLLECTION` 的 `attributes` 只允许集合级属性，逐行属性条件必须编译进 DataScope 并在分页/计数/导出前由业务求值，不能把单行属性塞入集合 scope 绕过检查。敏感属性值只可驻留内存，禁止写入日志、审计、事件、trace、错误 detail 或 outbox；需要关联时只使用 `resource_attribute_digest`。

`INSTANCE` selector 的 action 必须声明 feature `resource-instance-digest-v1`；未声明时发布/接收均拒绝。Contract 1.0 不允许跨 hop 将 `COLLECTION` 改为 `INSTANCE`：需要实例级下游调用的模块必须以实际实例重新完成首跳授权，不能从集合 Envelope 派生实例 Envelope。

LocalPEP 的实际调用必须与独立验证的 expected_scope 精确匹配：

1. 实际 action 与 `resource.resource_type` 必须分别等于 `expected_scope.action` 与 `expected_scope.resource.resource_type`；不得仅因路由、method 或 handler 相同而替换 action。
2. `INSTANCE` scope 的实际资源实例摘要必须完全相同；`COLLECTION` scope 必须在业务编译 DataScope 后确认实际资源属于该集合，不能把集合调用改成任意单实例。
3. 实际字段投影必须是签名投影的子集；实际 payload、operation 必须等于签名值；`ActionInvocation.resource_facts` 重算的 `resource_attribute_digest` 必须等于签名值，且 `RESOURCE_ATTRIBUTE` 只能读取该内存投影。
4. 当前 `EffectiveActionDescriptor`、freshness 与审批要求不得弱于签名 scope；scope 缺字段、未知字段、digest 不匹配或无法编译时 fail-closed。

### 5.1.2 机械衰减

下一跳必须同时满足以下全部条件，任一不满足即拒绝；本契约不定义通用逻辑蕴含、策略证明器或“由业务保证等价”的例外。

| 维度 | 允许变化 |
| --- | --- |
| principal | `actor.principal` 必须逐字段相等，`principal_digest` 不变；不得新增/替换 end user、membership、org、client mapping 或 actor_kind |
| session | `session_id`、`session_epoch` 与 `state` 必须相等且为 ACTIVE；不得通过换 session 重新获得权限 |
| delegation | `root_delegation_id`、`leaf_delegation_id`、`leaf_grant_digest`、`chain_digest` 与 `chain_refs` 必须相等，引用状态必须为 ACTIVE；`remaining_depth` 只能减小，不能增加 |
| assertion reference | `actor_issuer`、`actor_issuer_key_thumbprint`、`assertion_digest` 必须逐字段相等；不得换成另一 issuer/key，当前 TrustBundle 必须仍允许该引用 |
| identity refs | `identity_revision` 只能前进，`identity_epoch` 必须相等；旧 epoch 立即拒绝 |
| audience | 子集，不得增加父级未包含的 audience |
| action/resource type | 必须精确相等，不能变更 |
| operation/payload/attrs | `operation_digest`、`request_payload_digest`、`resource_attribute_digest` 必须精确相等 |
| resource selector | `kind` 与实例/集合摘要必须逐字段相等；`COLLECTION→INSTANCE`、`INSTANCE→COLLECTION` 和任何实例替换均拒绝，需要另一粒度时重新完成首跳授权 |
| DataScope | 父为 null 时子可为任意合法 DataScope（从无限制收窄）；父非 null 时必须与父规范相等，或根为 `AND`、参数中恰好包含一个与父表达式规范相等的成员、其余参数均为合法 DataScope 谓词；不得使用 `OR` 包裹父级、否定父级或依赖未声明字段；参数按规范排序，比较按集合结构而非首位 |
| field projection | 父为 null 时可收窄到任意字段列表；父为列表时子必须为列表且为父集合子集；字段为无序去重集合，空列表表示不投影任何字段 |
| freshness | 按 `PUBLIC_NONSECURITY < LOCAL_READ < LOCAL_WRITE < FRESH_SENSITIVE < CRITICAL_APPROVAL` 排序，子级只能不降级 |
| approval | `approval_required` 只能从 false 变为 true；true 不得变为 false |
| deadline | `authorization_scope.not_after`、Envelope `not_after` 和 `exp` 均只能提前，不能延后 |
| parent binding | `parent_scope_digest` 必须等于父 scope 的规范摘要；`parent_envelope_digest` 必须等于父 JWS 实际字节摘要 |
| extensions | 只能保留父级允许的已注册 key，不得新增改变授权语义的扩展 |

DataScope 的 `AND`/`OR` 参数在发布和签名前按 canonical JCS 字节排序并去重；接收方发现未排序、重复或未知节点即拒绝。衰减只做上述结构比较，不把 `(A OR B)` 推断为 `A`，也不做字段级逻辑等价证明。

### 5.2 请求绑定 canonicalization

| request_binding 字段 | 类型 | 约束 |
| --- | --- | --- |
| `method` | string | 大写 HTTP method；MCP 使用 `POST`，WS 首帧绑定握手 `GET` |
| `uri` | `uri` | 实际请求的完整 absolute URI，含 path 与原始 query 顺序，不含 fragment/userinfo |
| `body_digest` | `digest` | `SHA-256(UTF-8("omni.foundation.http-body.v1")\|\|0x00\|\|raw_body)`；空 body 摘要空字节串 |
| `semantic_headers_digest` | `digest` | 对规范化 semantic headers 对象以 `omni.foundation.semantic-headers.v1` 计算 |
| `operation_digest` | `digest` | 必填；必须等于目标 `authorization_scope.operation_digest`。APPROVAL_REQUEST 派生的申请 operation digest 不回写本字段；9.1 独立计算的 `approval_operation_digest` 仅用于 Case/Grant 绑定，另行校验 |

`request_binding_digest` 按 `SHA-256(UTF-8("omni.foundation.request-binding.v1") || 0x00 || canonical_json({method,uri,body_digest,semantic_headers_digest,operation_digest}))` 计算。该输入恰好包含上表五个字段，不得加入 `request_id`、nonce、jti、原始 token 或 API 幂等键，也不得改用 10.4 的 `omni.foundation.request.v1`。Envelope、FenceRequest 和 AsyncContextRecord 必须重算并绑定同一值；任一字段变化都必须改变摘要。

URI 的 scheme/host 小写，移除默认端口，发送前解析 dot segment；不重新排序 query、不解码保留字符、不把 `%2F` 当作 `/`。接收方从实际 method、request target、可信 TLS/代理解释的 scheme/host 和原始 body 重算，不能信任客户端自报 forwarded header。

HTTP method、URI 和 body 只证明“实际传输的是哪个请求”，不证明业务 action。LocalPEP 必须使用签名 `authorization_scope.action`；相同 method/URI/body 不能借不同 handler 或调用参数切换到另一 action。

semantic headers 是对象：键为小写 header 名，值为保持原始顺序的 string[]，仅去除字段值两侧 OWS。必须纳入 `content-type`（有 body 时）、`accept`、`idempotency-key`、`if-match`、`if-none-match`、`mcp-protocol-version` 及 Manifest 标记 `semantic: true` 的其他 header。禁止纳入 `authorization`、`cookie`、`set-cookie`、proxy credential 或任何 secret；这些值不得通过变通编码进入 digest 输入。多值字段不擅自逗号合并。

| SemanticHeaders 约束 | 线值 |
| --- | --- |
| 键 | 小写 HTTP field-name，符合 RFC 9110 token 字符集；不得含冒号、空格或控制字符；最多 32 个 |
| 值 | `string[]`，1..16 项，每项 UTF-8 不超过 4096 字节，保留顺序与重复 |
| 缺失 | 对象中不出现该键；不得用空数组或空字符串假装缺失 |
| digest | `SHA-256(UTF-8("omni.foundation.semantic-headers.v1")\|\|0x00\|\|canonical_json(headers))` |
| 传输 | 实际发送的语义 header 必须与绑定值逐项一致；代理新增的 hop-by-hop header 不自动成为语义 header |

空对象是合法输入，其 digest 必须稳定；多值 header 保持原始顺序和重复项，不得逗号合并或去重。非法 field-name（含大写、冒号、空格、控制字符）、超过 32 个键、空值数组、空字符串假值、非 string[] 值以及敏感 header（`authorization`、`cookie`、`set-cookie`、proxy credential）出现在输入中一律拒绝。semantic headers 的 digest 和 `request_binding` 必须使用同一规范对象，不能一边排序/去重、另一边保留原数组。

### 5.3 HTTP、MCP 与 WebSocket 线值

| 传输 | 位置与线值 | 必填规则 |
| --- | --- | --- |
| HTTP | Header `Omni-Foundation-Context: <compact-jws>` | 每个受保护内部请求恰好一个逻辑值；总长度上限 16384 ASCII 字节 |
| HTTP 关联 | Header `Omni-Foundation-Context-Id: <jti>` | 可选；存在时必须等于 JWS `jti` |
| MCP | `_meta["com.omniagent.foundation/context"]` | 值为 compact JWS string；每个受保护 request/notification 均携带，不能放在业务 params |
| WS 握手 | HTTP `Omni-Foundation-Context` | 绑定升级请求；只授权握手声明的 operation，不自动授权后续帧 |
| WS 首帧 | JSON `{type:"omni.foundation.context",context:"<compact-jws>"}` | 首帧必须早于任何业务帧；其 request_binding 绑定握手 URI、空 body 与语义 headers |
| Trace | 标准 `traceparent` header 或 MCP `_meta["traceparent"]` | 必须与 Envelope `traceparent` 一致，不能替代签名 |

同一逻辑消息出现多个 Envelope 来源时，接收方必须逐一解析；字节不完全相同即 `400 duplicate_context`，即使身份看似相同也不得任选一个。单个入站请求中完全相同的重复 header 值可在边界规范化为一个逻辑值；新的物理请求即使携带完全相同的 Envelope 字节也必须由 5.4 的重放状态拒绝。`Context-Id`、traceparent 或签名值不一致一律拒绝。

外部入口必须在认证前剥离传入的 `Omni-Foundation-Context`、`Omni-Foundation-Context-Id`、MCP context `_meta` 和 WS context 首帧，再由官方 SDK 基于已验证首跳事实生成；内部接收方只监听受信入口。不得把外部自报 Envelope 当作已认证身份。

### 5.4 持久 ReplayStore 与纯验签分离

`ContextFactory.verify` 只做本地密码学、结构和绑定校验，不写全局缓存、不消费重放状态、不改变 next-seen 水位；`ReplayGuard.consume(verified_context)` 是独立副作用操作，必须在任何受保护调用或副作用前完成。验签成功但未成功消费 `jti` 的上下文不得执行。

ReplayStore 必须持久、跨实例并在同一原子边界唯一消费 `(iss,aud,jti)`；此处的 `aud` 是当前接收服务的精确单值 audience，不是 Envelope 中 audience 数组的拼接或重排：

- 记录至少包含 `iss`、`aud`、`jti`、完整 request binding digest、首次消费时间、`exp` 和保留至 `exp + 120s` 的清理水位；TTL 比较使用 1.2 的 `effective_now`。
- 同一 key 第二次出现，无论同一实例、另一实例、重启后还是灾备切换后，均返回 `409 integrity_error` 或等价安全拒绝；同一 key 不同 request binding 同样拒绝。
- 每个物理请求使用新 `jti`。业务幂等重试必须生成新 `jti`/新 Envelope，但沿用同一 `Idempotency-Key` 和操作摘要；不得复用 `jti` 冒充同一请求。
- 原 `jti` 重放不是业务幂等响应重放通道。重复请求只能由第 10 章的原 `Idempotency-Key` 记录返回原响应；重放旧 `jti` 必须先被 ReplayStore 拒绝，不能借业务幂等记录绕过。
- ReplayStore 不能用进程内 LRU、业务 IdempotencyStore、outbox/inbox 或事件游标代替；上述记录可以复用同一持久实现，但必须提供独立的 `(iss,aud,jti)` 原子消费边界。
- 所有受保护内部请求，包括 `LOCAL_READ`、`LOCAL_WRITE`、`FRESH_SENSITIVE`、`CRITICAL_APPROVAL`，都必须消费 `jti`；只有不依赖身份/授权的 `PUBLIC_NONSECURITY` 豁免。ReplayStore 不可用、状态无法确认或恢复检查点不一致时，受保护请求 fail-closed，不得退化为进程内去重或跳过。
- ReplayStore 的恢复不确定时，实例保持 not-ready，等待 Foundation 提升 `identity_epoch`、重新 attestation 并建立新的持久水位后才可恢复受保护入口。仅等待 TTL 不能作为恢复证明。

### 5.5 Foundation NonceStore

Attestation、Fence、Bootstrap 和 ExecutionPermit 签发使用同一 Foundation 持久 NonceStore。每个请求 `nonce` 至少 128 bit，按 `(purpose,nonce)` 原子唯一消费；`purpose` 至少为 `ATTESTATION`、`BOOTSTRAP`、`FENCE`、`PERMIT_ISSUE`。消费记录保留到对应响应 `valid_until + 120s`，使用服务端安全时间比较。

Nonce 必须在签发前消费；重复 nonce、已消费 nonce、跨实例重放、重启后重放和恢复后重放一律拒绝。重试必须使用新 nonce，不能复用旧请求或旧响应。NonceStore 不可用或恢复完整性不确定时，相关签发端点和 fresh 路径 fail-closed；Foundation 必须在恢复服务前提升 `identity_epoch` 与 `fence_epoch`，重新验证当前材料，不能仅清理内存表后继续。

NonceStore 不能用进程内去重表、业务 IdempotencyStore、outbox/inbox 或审计游标代替；这些组件可以共享持久数据库，但用途隔离、原子消费和 TTL 必须独立成立。

### 5.6 AsyncContextRecord 与 worker 重签

异步持久化只允许 `AsyncContextRecord`，它不是可直接下游使用的 Envelope，也不是 bearer。

| 字段 | 类型 | 约束 |
| --- | --- | --- |
| `schema` | string const | `omni.foundation.async-context-record.v1` |
| `contract_version` | string const | `1.0` |
| `record_id` | `id` | producer 内唯一 |
| `record_issued_at` | `time` | 入队签名时间 |
| `actor` | ActorContext | 完整 principal/execution 投影 |
| `authorization_scope` | AuthorizationScope | 完整操作、资源、DataScope、字段、审批和 deadline；不持久化派生 `scope_digest` |
| `assertion_digest` | `digest`/null | `actor.execution.assertion_reference` 非 null 时必填并与其 digest 相等；无 assertion reference 的 CALLER_ONLY/SERVER_SESSION 必须为 null，禁止伪造占位值 |
| `request_binding_digest` | `digest` | 入队时业务请求绑定摘要 |
| `original_workload_id` | `id` | 签记录的原 workload |
| `original_not_after` | `time` | 原授权终点；不得被 worker 重签延长 |
| `approval_ref` | object/null | `{grant_id,grant_digest}`；仅审计和重检定位，不是可执行授权 |
| `permit_ref` | object/null | `{permit_id,permit_digest}`；仅允许同一 REGISTERED、未发送、未过期 operation 在重新验签、当前 fresh 和完整 binding 检查后沿用；禁止跨 operation 复用，禁止在 SEND_STARTED/SENT/OUTCOME_UNKNOWN 后复用或换发 |
| `policy_revision`/`trust_revision` | `revision` | 入队时材料位置，不是当前证明 |
| `extensions` | object | 仅注册 namespace；不得含原始凭证 |
| `record_digest` | `digest` | 去除本字段和 `record_signatures` 后计算；覆盖完整 `authorization_scope`、actor 和 `original_not_after` |
| `record_signatures` | `jws`[] | `original_workload_id` 的专用记录签名；不得复用 Envelope 签名用途 |

`AsyncContextRecord` 不持久化 `scope_digest` 字段；该值是派生值，必须由 worker 在读取记录后按 `omni.foundation.authorization-scope.v1` 从完整 `authorization_scope` 重算。记录中出现 `scope_digest` 字段时按闭合 schema 拒绝；worker 重算值用于与父 scope、`parent_scope_digest` 和新 Envelope 绑定比较，不得信任记录旁路值或缓存摘要。

worker 执行前必须完成并全部通过：

1. 按当前 TrustBundle 验证 `record_signatures`、`record_digest`、原始 workload 注册状态和签名用途；原 workload 撤销或 key 失效时拒绝。
2. 从当前签名身份材料和 fresh primary 重建 principal/execution，`principal_digest` 必须相等，actor_kind、user/membership/org、client mapping 和委托 root 不得替换；按原 actor_kind/委托状态要求存在的当前 session/delegation 必须存在且未撤销，剩余深度不得高于记录。
3. 从 `authorization_scope` 重算 scope 摘要，再执行 5.1.2 的结构比较：action/resource type 不变，operation/payload/属性摘要不变，DataScope/字段投影不扩大，freshness/approval 不降级，deadline 不延长，实例范围不扩大。
4. `FRESH_SENSITIVE` 必须重新调用 `AuthorizationFence.GetCurrent` 并由本地 PEP 重算，不需要审批 permit。`CRITICAL_APPROVAL` 必须重新 fence、由本地 PEP 重算并满足当前 Grant；若同一未发送操作已有 REGISTERED、未进入 `SEND_STARTED` 且未过期的原 `ExecutionPermit`，可在本契约允许的执行边界内沿用原 permit，不得为同一操作重复消耗 Grant 申请第二个 permit；`SEND_STARTED`、`SENT` 或 `OUTCOME_UNKNOWN` 后不得申请新 permit 重发同一操作。新的独立 operation 必须拥有自己的 Case/Grant/Permit，不得使用旧 Grant 的所谓剩余额度。
5. 缺字段、digest 不符、原 deadline 已过、当前授权不足、scope 无法表达或任一比较失败时，不执行且不得生成下游 Envelope。

验证通过后，worker 以自身 workload、当前 audience、新 `jti` 和新 `request_binding` 签短期 Envelope；新 Envelope 必须包含当前验证后的 ActorContext，以及以原记录 scope 摘要作为 `parent_scope_digest`、其余安全字段相等或更窄的新 AuthorizationScope。记录本身不得被当作 Envelope 转发、缓存为长期授权或用于第二次副作用。

## 6. 策略、身份、信任快照与同步证明

### 6.1 scope、revision 与 head

所有策略、身份、信任和撤销对象都有不可变 scope。scope 一旦发布不得修改；跨 scope 复制内容必须产生新的对象 ID、revision 和签名。

| `PolicyScope` 字段 | 类型 | 约束 |
| --- | --- | --- |
| `scope_type` | enum | `GLOBAL`,`TENANT`,`CALLER` |
| `tenant_id` | `id`/null | `TENANT`、`CALLER` 必填；`GLOBAL` 必须为 null |
| `caller_id` | `id`/null | 仅 `CALLER` 必填；其他必须为 null |
| `scope_key` | string | 由 Foundation 规范化生成：`global`、`tenant:<tenant_id>`、`caller:<tenant_id>:<caller_id>` |

`scope_key` 只用于索引、游标和诊断，不是授权字符串；客户端不得自行拼接后替代结构化 scope。tenant/caller 引用必须同时满足其当前 membership 和 mapping 状态。

`PolicyBundle` 是不可变内容，且必须是**目标 scope 的完整有效合成策略**，不是单 scope 规则碎片。Foundation 只允许按目标 scope 合成适用输入：目标 `GLOBAL` 仅包含 GLOBAL 输入；目标 `TENANT` 包含适用 GLOBAL 与目标 tenant 输入；目标 `CALLER` 包含适用 GLOBAL、目标 tenant 与目标 caller 输入。不得把其他 tenant 或其他 caller 的 role、binding、permission、condition、DataScope、模板或 source 标识写入目标 bundle；合成不得改变 7.2 的决策优先级，任何来源的适用 `DENY` 仍然优先于 caller/tenant `ALLOW`。

| 字段 | 类型 | 约束 |
| --- | --- | --- |
| `schema` | string const | `omni.foundation.policy-bundle.v1` |
| `contract_version` | string const | `1.0` |
| `bundle_id` | `id` | 目标 scope 内唯一；不可复用 |
| `scope` | `PolicyScope` | 目标 scope；bundle 内容是该目标 scope 的完整有效合成策略 |
| `policy_revision` | `revision` | 目标 scope 内严格递增；任一参与输入或合成结果变化才创建新 revision |
| `created_at` | `time` | 内容创建时间；不是同步时间 |
| `not_before` | `time` | 早于该时刻不得用于决策 |
| `valid_until` | `time` | 硬截止；等号即过期 |
| `max_stale_ms` | `duration_ms` | 本 bundle 的陈旧预算；动作另有更小预算时取最小值 |
| `default_effect` | string const | 只能为 `DENY` |
| `rbac_compiler_owner` | `id` | RBAC compiler 的稳定 owner ID；参与内容签名与恢复检查点 |
| `rbac_compiler_version` | string const | 必须为 `rbac-to-policy.v1` |
| `rbac_compiler_revision` | `revision` | 实际执行本次合成的 compiler revision；同一输入不同 revision 产生不同签名材料 |
| `rbac_input_digest` | `digest` | 仅覆盖实际参与合成的 `[{scope,role_definitions,role_bindings}]`，按 scope 排序后以 `omni.foundation.policy-rbac-inputs.v1` 计算；不得混入其他 tenant/caller |
| `policy_dependencies` | `PolicyDependency[]` | 1..3；按 `GLOBAL`→`TENANT`→`CALLER` 排序；精确列出实际参与的源 scope |
| `composition_digest` | `digest` | 覆盖目标 scope、compiler owner/revision/version 与全部 `policy_dependencies`；按 `omni.foundation.policy-composition.v1` 计算 |
| `rules` | `PolicyRule[]` | 0..4096；无序；每条规则必须携带来源 scope/revision/digest，按 `(source_scope.scope_key,rule_id)` 唯一 |
| `effective_actions` | `EffectiveActionDescriptor[]` | 0..4096；每个当前可执行 action 至多一项 |
| `required_features` | string[] | 无序唯一小写 feature；读者缺任一项即拒绝 |
| `manifest_set_digest` | `digest` | 按 `omni.foundation.manifest-set.v1` 对目标 scope 实际引用的排序去重 `{manifest_digest,action}` 集合计算；不得包含其他 tenant 私有 Manifest |
| `content_digest` | `digest` | 去除本字段和 `content_signatures` 后按 1.3 计算 |
| `content_signatures` | `jws`[] | 至少一个当前 content signing key 的有效签名 |

`PolicyDependency` 固定字段：

| `PolicyDependency` 字段 | 类型 | 约束 |
| --- | --- | --- |
| `scope` | `PolicyScope` | 必须是 `GLOBAL`、目标 tenant 或目标 caller；出现其他 tenant/caller 即拒绝 |
| `revision` | `revision` | 该源 scope 的当前 `policy_revision`，与对应 fragment 精确一致 |
| `digest` | `digest` | 该源 scope 的 `PolicyFragment` 摘要，按 `omni.foundation.policy-fragment.v1` 计算 |
| `rbac_input_digest` | `digest` | 该源 scope 完整 RBAC 输入摘要，按 `omni.foundation.rbac-input.v1` 对 `{role_definitions,role_bindings}` 计算，包括未生效/非 ACTIVE 项 |

`PolicyFragment` 固定为 `{scope,policy_revision,rules,effective_actions}`，是内部规范化和依赖证明对象，不单独上线；其中 `rules`/`effective_actions` 与 `PolicyBundle` 一样声明为无序集合，进入摘要前按 1.3 去重并排序。其摘要只覆盖单个参与 scope 的编译结果，不包含其他 tenant 元数据。目标 bundle 的 `policy_dependencies` 必须与实际采用的 fragment 一一对应，`composition_digest` 必须按上述域重算一致；缺依赖、重复依赖、额外依赖、revision/digest 不匹配或出现未参与 scope 即整份拒绝。

`manifest_set_digest` 的元素来自全部 `effective_actions` 以及全部规则引用 action：先按目标 `EffectiveActionDescriptor.manifest_digest` 将每个 action 映射为 `{manifest_digest,action}`，再按 `manifest_digest,action` 升序去重。规则引用的 action 没有有效 descriptor、同一 action 对应多个 Manifest digest，或集合包含未参与目标 scope 的项时，整个 bundle 拒绝。`SnapshotHead.manifest_set_digest` 必须对该同一集合重算；任一元素增加、删除或替换都必须改变摘要。

`PolicyBundle.scope` 为 `TENANT` 时，`policy_dependencies` 只能包含 `GLOBAL` 与该 tenant；为 `CALLER` 时只能包含 `GLOBAL`、该 tenant 与该 caller。目标 bundle 的 `rules` 必须全部来自这些依赖，且每条规则的 source scope 必须在依赖集合内。目标 bundle 不得复制其他 tenant 的 role ID、binding ID、permission ID、action、resource type、condition、DataScope、field projection、approval template 或 source digest；出现任一其他 tenant/caller 标识即完整性失败。

GLOBAL fragment 只包含全局发布的共享规则；Foundation 不得把某个 tenant/caller 的规则复制、提升或重写为 GLOBAL 以绕过隔离。目标 tenant/caller 只贡献自己的规则，全局规则的条件仍在 LocalPEP 按签名输入求值。

`PolicyRule` 字段：

| 字段 | 类型 | 约束 |
| --- | --- | --- |
| `rule_id` | `id` | 与 `source_scope.scope_key` 组成 bundle 内唯一身份；编译规则由 Foundation 生成，发布后不可复用 |
| `rule_revision` | `revision` | 规则内容 revision；direct 规则单调，编译规则等于源 RoleBinding 的 `role_binding_revision` |
| `rule_origin` | enum | `DIRECT` 或 `ROLE_BINDING` |
| `effect` | enum | `ALLOW`,`DENY`,`APPROVAL_REQUIRED` |
| `principal_selector` | object/null | `{kind,value}`；`ROLE_BINDING` 规则必填，`DIRECT` 规则可为 null |
| `module_ids` | `id`[] | 可选；空数组等于无模块限制，非空时只匹配所列模块 |
| `actions` | action URN[] | 非空唯一；必须存在于目标 scope 可用的 Manifest 集 |
| `resource_types` | resource type URN[] | 非空唯一；实例 ACL 仍由业务检查 |
| `conditions` | `PolicyExpr`/null | 第 7 章有界 AST；null 表示仅按 action/resource 匹配 |
| `data_scope` | `DataScope`/null | 只可收窄；不得扩大资源实例 ACL |
| `field_projection` | object/null | `{fields:string[]}`；只可收窄 |
| `approval_template_id` | `id`/null | 仅 `APPROVAL_REQUIRED` 必填，其他 effect 必须为 null |
| `approval_template_revision` | `revision`/null | 与模板 ID 同时出现 |
| `source_role_binding_id` | `id`/null | `ROLE_BINDING` 必填，其他必须为 null |
| `source_role_binding_revision` | `revision`/null | `ROLE_BINDING` 必填 |
| `source_role_definition_revision` | `revision`/null | `ROLE_BINDING` 必填 |
| `source_permission_id` | `id`/null | `ROLE_BINDING` 必填 |
| `source_scope` | `PolicyScope` | 产生该规则的源 scope；必须是目标 bundle 的 `policy_dependencies` 成员 |
| `source_revision` | `revision` | 产生该规则的源对象 revision；编译规则为 `role_binding_revision`，direct 规则为 direct rule revision |
| `source_digest` | `digest` | 精确源输入摘要；按 `omni.foundation.policy-source.v1` 覆盖源 scope 与 `{role_definition,role_binding,permission}` 或 direct rule body |
| `not_before` | `time`/null | 可选规则级起点，不得早于 bundle 起点 |
| `expires_at` | `time`/null | 可选规则级终点，不得晚于 bundle 终点 |
| `required_features` | string[] | 规则使用的新 feature；未声明算子或字段时 fail-closed |

### 6.1.1 RoleDefinition/RoleBinding 到 PolicyRule

RBAC 不在 PEP 运行时解析。RoleDefinition 和 RoleBinding 是 Foundation 管理的版本化输入，发布策略时由固定 compiler 编译为 PolicyRule；PolicyBundle 的签名同时证明 compiler owner/version/revision、实际参与输入摘要、合成摘要和输出规则。PEP 不接收角色名、RoleBinding 或未签名权限 hint。

| `RoleDefinition` 字段 | 类型 | 约束 |
| --- | --- | --- |
| `role_id` | `id` | scope 内唯一 |
| `role_revision` | `revision` | 内容或引用变化严格递增 |
| `scope` | `PolicyScope` | 不得跨 tenant/caller 解释权限 |
| `state` | enum | `ACTIVE`,`DISABLED`,`REVOKED`；非 ACTIVE 不参与编译 |
| `permissions` | object[] | 1..1024；每项见下 |
| `not_before`/`expires_at` | `time`/null | 有效区间 |

| `RolePermission` 字段 | 类型 | 约束 |
| --- | --- | --- |
| `permission_id` | `id` | role 内唯一 |
| `actions` | action URN[] | 非空唯一 |
| `resource_types` | resource type URN[] | 非空唯一 |
| `conditions` | PolicyExpr/null | 有界 AST；不得引用角色 |
| `data_scope` | DataScope/null | 只可收窄 |
| `field_projection` | object/null | `{fields:string[]}` |

| `RoleBinding` 字段 | 类型 | 约束 |
| --- | --- | --- |
| `role_binding_id` | `id` | scope 内唯一 |
| `role_binding_revision` | `revision` | 任一输入或引用变化严格递增 |
| `role_id` | `id` | 必须引用同 scope 的 RoleDefinition |
| `role_definition_revision` | `revision` | 精确版本；变化必须产生新 binding revision |
| `scope` | `PolicyScope` | 与 role 和目标 principal 同 scope |
| `state` | enum | `ACTIVE`,`DISABLED`,`REVOKED`；非 ACTIVE 不参与编译 |
| `principal_selector` | object | `{kind,value}`；kind 仅 `PRINCIPAL_DIGEST`,`USER_ID`,`MEMBERSHIP_ID`,`ORG_UNIT_ID` |
| `not_before`/`expires_at` | `time`/null | 只能位于 role 有效区间内 |

编译规则固定为：

1. 过滤未生效、已过期、状态非 ACTIVE 的 role/binding；任一 ACTIVE role 含无法解析的 permission，或任一启用 binding 引用的 role revision 不匹配时发布失败，不跳过、不静默删权限。
2. 每个 `RoleBinding × RolePermission` 生成恰好一个 `ALLOW` PolicyRule；`rule_id` 为 `rb-` 加 `SHA-256("omni.foundation.rbac-rule-id.v1" || 0x00 || JCS({scope_key,role_binding_id,role_binding_revision,role_id,role_definition_revision,permission_id}))` 的小写 hex，确保不同 scope 的同名 binding 不会碰撞。
3. 生成的规则复制 permission 的 actions/resource_types/conditions/data_scope/field_projection，填入 `rule_origin:"ROLE_BINDING"`、`rule_revision:role_binding_revision`、`principal_selector`、`source_scope`、`source_revision:role_binding_revision`、`source_digest` 和全部 source 引用字段；`source_digest` 覆盖源 scope 与精确 `{role_definition,role_binding,permission}`。不得合并、扩大或依赖数组顺序。
4. 每个源 scope 的 `rbac_input_digest` 以 `omni.foundation.rbac-input.v1` 对排序后的完整 `{role_definitions,role_bindings}`（包括未生效/非 ACTIVE 项）计算；目标 bundle 的 `rbac_input_digest` 只以 `omni.foundation.policy-rbac-inputs.v1` 对实际参与合成的 `[{scope,role_definitions,role_bindings}]` 计算，不包含任何其他 tenant/caller 输入。同 `(scope,role_binding_id,role_binding_revision)` 必须产生逐字节相同规则；同一 PolicyBundle 不得混合不同 compiler owner/revision/version 的编译结果。
5. 合成顺序固定为 `GLOBAL`→目标 `TENANT`→目标 `CALLER`：先分别生成各自 `PolicyFragment`，再按该顺序拼接规则并合并 `effective_actions`，`manifest_set_digest` 只覆盖这些 fragment 实际引用的 Manifest/action，`required_features` 取实际规则与 effective actions 所需 feature 的并集。目标 bundle 的 `not_before` 不得早于任一参与输入起点，`valid_until` 不得晚于任一参与输入终点，`max_stale_ms` 不得大于任一参与输入的陈旧预算；交集为空即发布失败。不得重写 effect、condition、DataScope、字段投影或 principal selector；同一 action 的 effective category 取最高风险，`effective_max_stale_ms` 取最严格值；同一 action 的 `manifest_digest`/审批模板不一致，或任一 promoted action 缺少模板/OA 能力时发布失败。
6. PolicyBundle 发布后在 `effective_actions` 中按 2.3 完成风险提升检查；任一权限或 Hook 引入审批但无法提升时整次发布失败。`manifest_set_digest` 必须等于实际引用 Manifest/action 集合的重算值。目标 bundle 缺少任一实际参与依赖、依赖 digest 与 fragment 不一致、规则 source 不在依赖集合或出现其他 tenant/caller 元数据时，整次发布失败。

`principal_selector` 只匹配签名 `ActorContext.principal` 与当前签名身份事实：`PRINCIPAL_DIGEST` 精确匹配 `principal_digest`，`USER_ID` 匹配 `end_user.user_id`，`MEMBERSHIP_ID` 匹配 `end_user.membership_id` 且 membership 当前有效，`ORG_UNIT_ID` 只有在 membership 当前有效、`end_user.org_unit_ids` 含该 ID、且 6.4 的 `OrgUnitRecord` 同一 tenant 下 `state=ACTIVE` 并处于有效区间时才匹配。缺少 `OrgUnitRecord`、org unit 已 DISABLED/REVOKED/过期或 tenant 不一致均按不匹配处理，不能把未知组织单元当作仍有效。selector 必须与规则的 action/resource/conditions/data_scope/field_projection 同时满足才匹配；它不读取 session、delegation、请求参数或角色缓存。换 session 不改变 selector 结果；`principal_digest` 只随稳定主体映射变化。OrgUnit `state`/`revision` 变化只推进 `identity_revision` 与 `identity_epoch`，不改变 `principal_digest`；角色绑定变化只产生新的 policy revision，也不改变 `principal_digest`。

`PolicyHead` 表达 scope 当前发布位置，不等于策略内容。

| 字段 | 类型 | 约束 |
| --- | --- | --- |
| `schema` | string const | `omni.foundation.policy-head.v1` |
| `contract_version` | string const | `1.0` |
| `scope` | `PolicyScope` | 与 bundle 完全一致 |
| `head_revision` | `revision` | 每次发布、撤销或 head 变更严格加一；不得回退 |
| `policy_revision` | `revision` | 当前内容 revision；撤销可推进 head 而不新建内容 |
| `content_digest` | `digest` | 当前 bundle 或其 tombstone 摘要 |
| `rbac_compiler_owner`/`rbac_compiler_version`/`rbac_compiler_revision` | `id`/string const/`revision` | 产生当前内容的 compiler owner、version 与 revision；version 必须为 `rbac-to-policy.v1`；恢复检查点必须原样持久化并核对 |
| `composition_digest` | `digest` | 当前目标 bundle 的合成摘要；必须与 `content` 中 `PolicyBundle.composition_digest` 一致 |
| `policy_dependencies` | `PolicyDependency[]` | 当前目标 bundle 实际参与的源 scope；恢复后必须按相同依赖重建 |
| `revocation_cursor` | `cursor` | 该 head 已覆盖的撤销位置 |
| `updated_at` | `time` | head 提交时间 |
| `head_digest` | `digest` | 去除本字段和 `head_signatures` 后计算 |
| `head_signatures` | `jws`[] | 当前 attestation signing key 签名 |

同一 scope 的 `(policy_revision,content_digest)` 永久绑定；同 revision 不同 digest 是完整性冲突。`head_revision`、`policy_revision`、`trust_revision`、`identity_revision` 和 `revocation_cursor` 均只能单调前进。tombstone head 仍必须携带最后一次有效 bundle 的 `policy_dependencies`、`composition_digest` 和 compiler 字段，不得用空依赖掩盖历史。恢复检查点必须同时记录目标 bundle 的 `rbac_compiler_owner`、`rbac_compiler_version`、`rbac_compiler_revision`、`policy_dependencies` 和 `composition_digest`；恢复时任一字段不一致即拒绝恢复，不能只凭 `policy_revision` 或 `rbac_compiler_version` 重建。客户端必须持久化见过的最高水位；任何回退、跳级缺口或无法解释的 epoch 回退都不得进入 ready。

`PolicyHead`、`SnapshotHead` 和 `Revocation` 本身不作为可继续使用的授权窗口：head 只表达当前位置，必须与本次 attestation 和内容时间窗一起使用；撤销事实没有 `valid_until`/`max_stale_ms`，不会因时间经过被遗忘或失效，只在其 `effective_at` 前不改变既有状态。`PolicyBundle`、`TrustBundle`、`IdentitySnapshot` 和 `PolicyAttestation` 的 `not_before`/`valid_until`/`max_stale_ms` 必须分别校验，不能用一个对象的时间代替另一个。

### 6.2 PolicyAttestation 与刷新证明

`PolicyAttestation` 证明“本次同步在某个时刻验证了某个 head 和内容”，不是内容签名，也不是可复用授权。每次成功刷新都必须由在线 attestation key 新签；**即使 policy revision、内容 digest 和 head 完全不变，也返回新的 `attestation_id`、本次 `issued_at`、内容 digest、head 与新的 JWS。**

刷新请求是独立闭合对象：

| `AttestationRequest` 字段 | 类型 | 约束 |
| --- | --- | --- |
| `schema` | string const | `omni.foundation.attestation-request.v1` |
| `contract_version` | string const | `1.0` |
| `snapshot_id` | `id` | 本次要求证明的快照 |
| `workload_id` | `id` | 当前已认证 SDK workload，不接受请求体自报身份 |
| `request_id` | `request_id` | 本次刷新请求唯一 |
| `nonce` | `bytes` | 16..32 随机字节，至少 128 bit；每次请求和每次重试新生成 |
| `known_content_digest` | `digest`/null | 客户端已知内容摘要；只用于一致性检查，不得替代当前 head 读取或跳过新签名 |

`request_digest` 不在请求对象中，由服务端按 `SHA-256(UTF-8("omni.foundation.attestation-request.v1") || 0x00 || canonical_json(AttestationRequest))` 计算。客户端不得提交一个自选 digest；服务端必须先完整解析、拒绝重复键，再按同一 preimage 重算并签名。`known_content_digest` 与 server 当前内容不一致时返回当前证明或安全拒绝，不能签发与不一致内容相关的证明。

AttestationRequest body 恰好包含上表字段。workload 的 issuer/audience 来自外层已认证上下文，本地 observed head 只用于选择刷新和回滚检查，均不得序列化为额外 body 字段；额外 issuer/audience/observed head/request_digest 均按闭合 schema 拒绝。SDK 可以本地重算 request_digest 用于核对响应，但不得把它提交为请求字段。

| 字段 | 类型 | 约束 |
| --- | --- | --- |
| `schema` | string const | `omni.foundation.policy-attestation.v1` |
| `contract_version` | string const | `1.0` |
| `attestation_id` | `id` | 全局唯一；每次刷新新生成，不得复用 |
| `snapshot_id` | `id` | 本次下载/校验的快照身份；与 `snapshot_digest` 一致 |
| `scope` | `PolicyScope` | 被证明的 scope |
| `issued_at` | `time` | 本次在线签名时间；陈旧度唯一基准 |
| `not_before` | `time` | 不得早于快照各内容的 `not_before`；通常等于 `issued_at` |
| `valid_until` | `time` | 本次证明硬截止；不得超过内容、trust 或服务端上限 |
| `max_stale_ms` | `duration_ms` | 本次证明预算；动作上限更小时取动作上限 |
| `content_digest` | `digest` | 6.6 `SnapshotContent` 摘要 |
| `component_digests` | object | `{policy_bundle_digest,trust_bundle_digest,identity_snapshot_digest,registration_snapshot_digest,revocation_page_digest}`；只用于完整快照下载，逐项与 `SnapshotContent` 一致 |
| `head` | `SnapshotHead` | 本次看到的 policy/trust/identity/revocation head；必须携带与 PolicyBundle 一致的 `policy_dependencies` 和 `policy_composition_digest` |
| `request_id` | `request_id` | 回显并绑定 `AttestationRequest.request_id` |
| `workload_id` | `id` | 回显并绑定已认证 workload |
| `nonce` | `bytes` | 回显 `AttestationRequest.nonce`；服务端已原子消费 |
| `request_digest` | `digest` | 服务端按独立 preimage 重算的完整请求摘要；不得复制客户端任意值 |
| `attestation_digest` | `digest` | 去除本字段和 `signatures` 后按 1.3 计算 |
| `signatures` | `jws`[] | 仅 `ATTESTATION` 用途的 attestation signing key；不得与内容签名或 `FENCE_ATTESTATION` 用途共用 key/kid |

`component_digests` 固定且只包含上述五个 `digest` 字段；缺字段、额外字段或任何一项为 null 均使 attestation 无效。`PolicyAttestation` 只证明完整快照，不得用于 fence；fence 必须使用 8.3 的独立 `FenceAttestation`，不能要求客户端从 `identity_facts` 重算完整 `identity_snapshot_digest`。

SDK 必须为完整快照与 fence 使用两套独立验签路径：快照验证 `PolicyAttestation` 五组件（含 RegistrationSnapshot）；fence 验证 `FenceAttestation` 五组件和 exact facts。不得把 fence 响应送入 `PolicyAttestation` 验证器，也不得为缺失完整 `IdentitySnapshot` 的 fence 构造伪摘要。

验证顺序固定为：验签 attestation → 校验 `request_id`/`workload_id`/`nonce`/`request_digest` 与本次请求逐项一致 → 校验 scope 和 NonceStore 消费结果 → 校验 `head` 单调与缺口 → 分别验签 content/trust/identity/revocation → 比较 `content_digest` 与 `component_digests` → 最后评估使用窗口。出现未来 `issued_at`、非正时间窗、`issued_at >= valid_until`、与已持久化 head 冲突、nonce 已消费或签名用途不符时拒绝。旧 attestation、跨 workload/agent 响应和旧 nonce 均因绑定不一致失败。

有效窗口同时满足：

```text
effective_now_attestation >= attestation.not_before
effective_now_policy >= policy.not_before
effective_now_trust >= trust.not_before
effective_now_identity >= identity.not_before
age_attestation < min(attestation.max_stale_ms, policy.max_stale_ms, action.max_stale_ms)
age_trust < trust.max_stale_ms
age_identity < identity.max_stale_ms
effective_now_attestation < attestation.valid_until
effective_now_policy < policy.valid_until
effective_now_trust < trust.valid_until
effective_now_identity < identity.valid_until
```

其中 `effective_now_x` 和 `age_x` 按 1.2 使用每份材料自己的接收锚点计算；只有实际声明 `issued_at` 的材料才可计算 `age_x = max(0, effective_now_x - x.issued_at)`，不得给 PolicyBundle 的 `created_at` 或其他不同语义字段虚增 `issued_at`。没有 `issued_at` 的不可变内容只校验 `not_before`/`valid_until`、当前 head 和依赖它的 attestation 新鲜度。任一比较等号到界即拒绝。`age >= max_stale_ms` 与 `effective_now >= valid_until` 都是硬拒绝，不能因为 revision 仍是 head、内容未变化或刷新任务已排队而继续放行。attestation 不能自行延长 `issued_at`；SDK 也不能在本地重签 attestation。monotonic 锚点缺失、时钟回拨后无法重建下界或进程已重启时，必须在线重新 attestation，不能继续使用旧窗口。

### 6.3 TrustBundle、root 与 signing key

`TrustBundle` 是当前 scope 可用的信任材料。它不包含私钥，不包含远程 `jku`/`x5u` 拉取参数，也不因 tenant 自定义而绕过全局 root。

| 字段 | 类型 | 约束 |
| --- | --- | --- |
| `schema` | string const | `omni.foundation.trust-bundle.v1` |
| `contract_version` | string const | `1.0` |
| `trust_domain` | `id` | 预置信任域；不能由 bootstrap 响应首次指定或替换 |
| `trust_scope` | enum | `GLOBAL` 或 `TENANT` |
| `tenant_id` | `id`/null | TENANT 必填，GLOBAL 必须为 null |
| `trust_revision` | `revision` | scope 内严格递增；任何 root/key/issuer 状态变化都推进 |
| `issued_at` | `time` | 内容生成时间 |
| `not_before` | `time` | 早于该时刻不得使用 |
| `valid_until` | `time` | 硬截止；等号即过期 |
| `max_stale_ms` | `duration_ms` | trust 材料的陈旧预算 |
| `roots` | `TrustRoot[]` | 1..64；无序唯一 `root_id` |
| `root_rotation_proofs` | `RootRotationProof[]` | 0..64；按 root revision 连续，证明从预置根到当前根的受控轮换 |
| `keys` | `SigningKey[]` | 0..4096；无序唯一 `kid` |
| `issuer_trusts` | `IssuerTrust[]` | 0..1024；无序唯一 `issuer` |
| `content_digest` | `digest` | 去除签名和本字段后按 1.3 计算 |
| `content_signatures` | `jws`[] | 当前 root/content key 的有效签名 |

| `TrustRoot` 字段 | 类型 | 约束 |
| --- | --- | --- |
| `root_id` | `id` | 全局唯一；不是 key id |
| `root_revision` | `revision` | 根世代单调递增；轮换不能回退 |
| `root_digest` | `digest` | 按 `omni.foundation.trust-root-pin.v1` 对 `{trust_domain,root_id,usages,public_key_jwk}` 计算；不含 revision，revision 单独单调校验 |
| `usages` | enum[] | 非空唯一：`CONTENT`,`ATTESTATION`,`FENCE_ATTESTATION`,`WORKLOAD`,`ACTOR`,`APPROVAL`,`RESTORE` |
| `public_key_jwk` | object | 仅 `{kty:"OKP",crv:"Ed25519",x:<32-byte base64url>}`；禁止其它成员 |
| `not_before`/`valid_until` | `time` | 绝对有效区间，等号失效 |
| `state` | enum | `ACTIVE`,`RETIRING`,`REVOKED`；`REVOKED` 不得验证新材料 |

| `RootRotationProof` 字段 | 类型 | 约束 |
| --- | --- | --- |
| `old_root_id`/`old_root_revision` | `id`/`revision` | 必须精确匹配已被 pin 或前一 rotation 证明的根 |
| `old_root_digest` | `digest` | 旧根规范摘要 |
| `new_root_id`/`new_root_revision` | `id`/`revision` | `new_root_revision` 必须严格大于旧值 |
| `new_root_digest` | `digest` | 新根规范摘要 |
| `new_root_possession_proof` | `jws` | 新根私钥签署包含 `new_root_digest`/`old_root_digest` 的 domain-separated body，证明持有新私钥 |
| `old_root_signature` | `jws` | 旧根签署同一 rotation body；旧根泄露时该签名不能作为继续信任依据 |
| `rotation_digest` | `digest` | 去除两个证明签名和本字段后的规范摘要 |

| `SigningKey` 字段 | 类型 | 约束 |
| --- | --- | --- |
| `kid` | `id` | 全局唯一；同一 key 不得跨 usage 冒充 |
| `root_id` | `id` | 必须指向本 bundle 的有效 root |
| `issuer` | `uri` | key 所属 issuer；workload/actor key 必须与注册 issuer 精确一致 |
| `usages` | enum[] | 非空唯一，且是 root usages 的子集；`FENCE_ATTESTATION` 必须与 `ATTESTATION` 分开授权；用途必须与 JWS protected header 一致 |
| `public_key_jwk` | object | 同上 Ed25519 公钥结构 |
| `not_before`/`valid_until` | `time` | 绝对有效区间，等号失效 |
| `state` | enum | `ACTIVE`,`RETIRING`,`REVOKED`；`RETIRING` 只能验证已签发且未过期材料 |
| `key_revision` | `revision` | key 元数据 revision；轮换/撤销单调递增 |

| `IssuerTrust` 字段 | 类型 | 约束 |
| --- | --- | --- |
| `issuer` | `uri` | 精确匹配 ActorAssertion/Envelope `iss` |
| `allowed_usages` | enum[] | `ACTOR_ASSERTION`,`WORKLOAD_ENVELOPE`,`APPROVAL_CALLBACK` 的子集 |
| `allowed_actor_kinds` | enum[] | `CALLER_ONLY`,`END_USER` 的子集；空数组表示不允许 actor |
| `audiences` | `uri`[] | 该 issuer 可签发的受众；不得为空 |
| `state` | enum | `ACTIVE`,`DISABLED`,`REVOKED` |
| `not_before`/`valid_until` | `time` | 绝对有效区间 |

root/key 轮换遵循“发布新信任、允许双签、切换、撤销旧 key”的顺序。旧 key 在 `RETIRING` 只能验证签发时间早于撤销/退役生效时间的材料；不能因为旧 JWS 尚未到 `exp` 就接受新签发的旧 key 材料。root 或用于内容/PolicyAttestation/FenceAttestation 的 key 被撤销时，相关材料立即退出可用集合。

### 6.3.1 Bootstrap trust pin 与根轮换

生产 SDK 部署配置必须预置不可变的 bootstrap trust pin：

| `BootstrapTrustPin` 字段 | 类型 | 约束 |
| --- | --- | --- |
| `trust_domain` | `id` | 与 TrustBundle 精确相等 |
| `root_id` | `id` | 受信根 ID |
| `min_root_revision` | `revision` | 可接受的最低根 revision |
| `root_digest` | `digest` | 必须等于预置 root descriptor `{trust_domain,root_id,usages,public_key_jwk}` 的规范摘要；pin 不携带 usages，校验时用响应根的实际 usages 重算 |
| `public_key_jwk` | object | 仅 `{kty:"OKP",crv:"Ed25519",x:<32-byte base64url>}`；pin 自包含，不从响应选择 key |
| `public_key_thumbprint` | string | 预置 Ed25519 公钥的 RFC 7638 thumbprint，必须与 pin 公钥一致 |

Contract 1.0 只支持这一种完整、自包含的 `BootstrapTrustPin`。`root_id`、`public_key_jwk`、`root_digest`、`public_key_thumbprint`、`min_root_revision`、`trust_domain` 六项全部必填，禁止 `kind:"SHA256_DIGEST"`、digest-only pin、响应自选 JWK、缺 thumbprint 或仅给 root digest 的变体。pin 的 `root_digest` 是部署时按该根的实际 `usages` 预先算出的规范摘要；bootstrap 只能使用响应 TrustBundle 中同一 `root_id` 的完整根对象重算摘要、thumbprint 和 revision 后与 pin 比较，不能把响应中的新 JWK 作为信任起点。

bootstrap 必须先以 pin 验证响应，不信任 TLS 通道或响应中的“首次根”：

1. `TrustBundle.trust_domain` 等于 pin；`roots` 中至少存在 pinned `root_id`、revision 不低于 `min_root_revision`、`root_digest` 等于 pin 且 `public_key_thumbprint` 与 pin 公钥一致的根。当前根若不是 pinned 根，必须有从 pinned 根开始、revision 严格递增、签名完整的 `root_rotation_proofs` 链。
2. 初始 TrustBundle 的 `content_signatures` 必须由 pinned 根或经完整 rotation 链授权的当前根验证；SnapshotHead、PolicyAttestation 和内容签名继续沿该链验证。任何未由 pin 或受控 rotation 授权的自签根、测试根、未知根、缺失持有证明的根、root revision 回退均拒绝。
3. 响应中的根/内容必须匹配当前 `trust_revision`、`identity_epoch` 和当前快照；pin 只能来自部署配置、受保护镜像或受信初始化流程，不得由环境变量默认值、远程响应、fixture 或测试 profile 注入。

`BootstrapRequest` 与 `BootstrapResponse` 的线字段固定为：

| `BootstrapRequest` 字段 | 类型 | 约束 |
| --- | --- | --- |
| `schema`/`contract_version` | string const | `omni.foundation.bootstrap-request.v1` / `1.0` |
| `request_id` | `request_id` | 单次 bootstrap 请求 |
| `nonce` | `bytes` | 16..32 随机字节；由 `BOOTSTRAP` NonceStore 原子消费 |
| `workload_id` | `id` | 当前已认证 workload |
| `trust_pin` | object | 完整 BootstrapTrustPin |
| `snapshot_scope` | PolicyScope | 请求的初始快照 scope |

| `BootstrapResponse` 字段 | 类型 | 约束 |
| --- | --- | --- |
| `schema`/`contract_version` | string const | `omni.foundation.bootstrap-response.v1` / `1.0` |
| `request_id`/`request_digest` | `request_id`/`digest` | 服务端回显请求并计算完整请求摘要 |
| `nonce`/`workload_id` | `bytes`/`id` | 回显并绑定已消费 nonce 与 workload |
| `trust_bundle` | TrustBundle | 匹配 pin 的当前信任材料 |
| `snapshot_head` | SnapshotHead | 初始一致性快照位置 |
| `snapshot_content` | SnapshotContent | 完整策略、信任、身份、RegistrationSnapshot 和撤销内容 |
| `policy_attestation` | PolicyAttestation | 本次快照的当前同步证明 |
| `sdk_min_version` | SemVer string | 最低官方 SDK 版本 |
| `issued_at`/`valid_until` | `time` | 响应时间窗；按 effective_now 校验 |
| `response_digest` | `digest` | 去除本字段和 `signatures` 后计算 |
| `signatures` | `jws`[] | pinned root 或 pin 授权轮换链中的 root/content key 签名 |

`BootstrapResponse.trust_bundle` 必须与 `snapshot_content.trust_bundle` 逐字节相同；`policy_attestation` 必须绑定同一 `snapshot_head` 和 `snapshot_content` 摘要，任何分叉均拒绝。

正常轮换必须由旧根签署新根并附新根持有证明，单调推进 `root_revision` 和 `trust_revision`；新根不得仅凭自签进入包。正常轮换只要求从现有 pinned 根开始的完整 rotation proof 链，不要求预先向每个实例部署新 pin；只有旧根泄露、pin 失配或信任链无法证明时才必须带外更新所有目标部署的完整 pin。旧根泄露时禁止使用旧根授权在线轮换，必须带外更新 pin 并推进 `identity_epoch`，使旧根签发的 Envelope、session 和本地快照失效，再通过新的受信路径发布根和快照。生产启动与 bootstrap 必须拒绝 `test_only`/fixture 根和任何未经预置 pin 验证的根。

### 6.4 IdentitySnapshot 与精确身份状态

`IdentitySnapshot` 是该 scope 的签名身份投影。它不替代 primary 上的 session/delegation 撤销事实，也不创建第二套身份。

| 字段 | 类型 | 约束 |
| --- | --- | --- |
| `schema` | string const | `omni.foundation.identity-snapshot.v1` |
| `contract_version` | string const | `1.0` |
| `scope` | `PolicyScope` | 身份投影 scope；CALLER 快照必须携带 tenant/caller |
| `identity_revision` | `revision` | scope 内严格递增；任何实体状态变化推进 |
| `identity_epoch` | `revision` | 恢复、批量失效或 OrgUnit 禁用/恢复等强制失效代际；只增不减，与 revision 独立 |
| `issued_at` | `time` | 内容生成时间 |
| `not_before`/`valid_until` | `time` | 绝对有效区间，等号失效 |
| `max_stale_ms` | `duration_ms` | identity 材料陈旧预算 |
| `clients` | `ClientMappingRecord[]` | 0..4096；无序唯一 `mapping_id` |
| `callers` | `CallerRecord[]` | 0..1024；无序唯一 `caller_id` |
| `users` | `UserRecord[]` | 0..100000；无序唯一 `user_id` |
| `memberships` | `MembershipRecord[]` | 0..100000；无序唯一 `membership_id` |
| `org_units` | `OrgUnitRecord[]` | 0..100000；无序唯一 `(tenant_id,org_unit_id)`；被任何 membership 引用的组织单元不得缺失 |
| `sessions` | `SessionRecord[]` | 0..100000；无序唯一 `session_id` |
| `delegations` | `DelegationRecord[]` | 0..10000；无序唯一 `delegation_id` |
| `content_digest` | `digest` | 去除签名和本字段后按 1.3 计算 |
| `content_signatures` | `jws`[] | 当前 content key 的有效签名 |

身份记录统一携带 `state`、`revision`、`not_before`、`valid_until`；`state` 只允许 `ACTIVE`,`DISABLED`,`REVOKED`。`ClientMappingRecord` 额外带 `client_id`、`mapping_id`、`caller_id`；`CallerRecord` 带 `caller_id`；`UserRecord` 带 `user_id`；`MembershipRecord` 带 `user_id`、`membership_id`、无序唯一 `org_unit_ids`；`OrgUnitRecord` 固定带 `tenant_id`、`org_unit_id`、`state`、`revision`、`not_before`、`valid_until`；`SessionRecord` 带 `session_id`、`session_epoch`、`user_id`、`caller_id`；`DelegationRecord` 带 `delegation_id`、`parent_delegation_id`、`root_delegation_id`、`leaf_delegation_id`、`leaf_grant_digest`、`chain_digest`、`chain_refs`、`remaining_depth`。

`ORG_UNIT_ID` selector 的求值必须同时满足：membership 当前有效、`end_user.org_unit_ids` 包含目标 ID、同一 `tenant_id` 的 `OrgUnitRecord` 存在且 `state=ACTIVE`、并且当前 `effective_now` 位于该记录 `[not_before,valid_until)` 内。组织单元缺失、跨 tenant、被禁用/撤销或过期均不得匹配；不能因为 membership 仍保留旧 `org_unit_id` 字符串就继续授权。

禁用或恢复 org unit 的 `state`/`revision` 变化必须在同一事务严格推进 `identity_revision` 和 `identity_epoch`；不得只修改 `OrgUnitRecord.state` 而让任一 revision/epoch 保持不变。`identity_epoch` 推进会使旧 epoch 的 session/delegation/Envelope 和本地身份快照立即不可继续，这是有意选择的保守失效边界。selector 求值仍必须读取当前签名 `OrgUnitRecord.state`，禁用后的下一次决策立即不匹配。

RoleDefinition/RoleBinding 不是运行时 `ActorContext` 字段，也不由 LocalPEP 从身份快照动态解析；它们只按 6.1.1 编译进 PolicyBundle。`IdentitySnapshot` 中不能出现角色权限投影供 PEP 直接放行。

同一实体同一 revision 只能有一个状态；同 revision 不同内容视为完整性冲突。`identity_epoch` 变化不要求所有 revision 重排，但旧 epoch 的 session、delegation、Envelope 和本地身份快照立即不可用于新决策。未知实体不是“未撤销”；缺失的 session/delegation 记录按不可用处理。

### 6.5 Revocation 日志、游标与 gap

撤销是 append-only 事实，不是从内容中删除条目。每次撤销在每个生效 scope 追加一条记录（全局对象的撤销投影到受影响 scope）并推进该 scope 的 `revocation_cursor`。

| `Revocation` 字段 | 类型 | 约束 |
| --- | --- | --- |
| `schema` | string const | `omni.foundation.revocation.v1` |
| `contract_version` | string const | `1.0` |
| `revocation_id` | `id` | 全局唯一；重放保留原 ID |
| `scope` | `PolicyScope` | 撤销生效的执行 scope；MANIFEST/WORKLOAD/MICROFRONTEND 等全局对象必须投影到每个受影响 tenant/caller scope，`subject_id`/`subject_digest` 仍指向原对象 |
| `subject_type` | enum | `POLICY`,`TRUST_ROOT`,`SIGNING_KEY`,`IDENTITY`,`SESSION`,`DELEGATION`,`CLIENT_MAPPING`,`APPROVAL_GRANT`,`NAMESPACE`,`MANIFEST`,`WORKLOAD`,`MICROFRONTEND` |
| `subject_id` | `id` | 被撤销对象稳定 ID；不拼接 tenant 前缀。`MANIFEST` 为 `manifest-` 加 `manifest_digest` 去掉 `sha256:` 前缀后的 64 位 hex；`MICROFRONTEND` 为 `view-` 加 `artifact_digest` 去掉前缀后的 64 位 hex；`WORKLOAD` 为 `workload_id`；其他类型按各自稳定 ID |
| `subject_digest` | `digest`/null | 摘要寻址对象的规范绑定。`MANIFEST` 必填且等于该 revision 的 `manifest_digest`；`WORKLOAD` 必填且等于目标 `WorkloadRegistrationDescriptor.descriptor_digest`，按 `omni.foundation.workload-registration.v1` 对去除 `descriptor_digest`、`signatures` 的完整对象计算；`MICROFRONTEND` 必填且等于 `artifact_digest`；其他类型必须为 null |
| `subject_revision` | `revision`/null | 撤销到具体 revision；null 表示该对象全代际失效 |
| `subject_epoch` | `revision`/null | session/delegation/fence 相关代际；非相关为 null |
| `reason_code` | enum | `ADMIN_REVOKE`,`SECURITY_INCIDENT`,`KEY_COMPROMISE`,`USER_DISABLED`,`SESSION_LOGOUT`,`EXPIRED_POLICY`,`RECOVERY_QUARANTINE` |
| `effective_at` | `time` | 撤销生效时间；不得晚于记录时间加允许偏差 |
| `recorded_at` | `time` | 主库追加时间 |
| `cursor` | `cursor` | 规范形式 `rev:<scope_key>:<sequence>`；sequence 从 1 连续递增 |
| `previous_cursor` | `cursor`/null | 同 scope 前一条；genesis 为 null |
| `revocation_digest` | `digest` | 去除本字段和 `signatures` 后计算 |
| `signatures` | `jws`[] | 当前 content/attestation 允许的撤销签名 |

WORKLOAD 的 `subject_digest` 只绑定撤销目标的闭合 `WorkloadRegistrationDescriptor`，`state` 不参与摘要。`REVOKED` 只写入 Revocation 与 RegistrationStateRecord 的生命周期状态，RegistrationStateRecord 另以自身 `revision` 表示当前状态版本；撤销日志与 RegistrationSnapshot 必须引用同一描述符并具有相同 `subject_digest`。实现不得自行选择撤销前状态、`REVOKED` 或 RegistrationSnapshot 当前状态作为摘要输入，也不得以 Manifest、Snapshot 或生命周期 revision 替代描述符的 `registration_revision`。

撤销记录的身份为 `(subject_type,subject_id,subject_revision,subject_digest)`。`MANIFEST` 的 `subject_revision` 必须等于 `manifest_revision`；`WORKLOAD` 的 `subject_revision` 必须等于被撤销注册的 `registration_revision`，其 `subject_digest` 按上条不可变注册描述符计算，不得加入 state；`MICROFRONTEND` 的 `subject_revision` 必须等于 view 注册 revision。同 ID 不同 digest/revision 是不同撤销事实，不能互相覆盖。Manifest、workload 和微前端撤销不得删除历史记录、不得改写 Manifest 或 view 内容；它们只追加生命周期事实。`RevocationPage` 必须能承载这些类型，普通快照和 fresh fence 都不得只依赖 `manifest_set_digest` 推断某个 action 的 Manifest/view 未撤销。

同一个全局 Manifest/workload/view 撤销可投影到多个目标 scope；每个投影有自己的 `revocation_id`、`recorded_at` 和 scope 内 `cursor`，但 `subject_type`/`subject_id`/`subject_revision`/`subject_digest` 必须一致。客户端按目标 scope 的撤销游标推进，并可按 subject 身份去重；不得因为另一个 scope 已有同 subject 记录就跳过本 scope 的连续性检查或 gap 处理。

`RevocationPage` 是快照或 replay 返回的连续撤销段：

| 字段 | 类型 | 约束 |
| --- | --- | --- |
| `schema` | string const | `omni.foundation.revocation-page.v1` |
| `contract_version` | string const | `1.0` |
| `scope` | `PolicyScope` | 与所有 entries 一致 |
| `from_cursor` | `cursor` | 本页起点；首条 entry 的 `previous_cursor` 必须等于它 |
| `next_cursor` | `cursor` | 已返回的最后位置；空页等于 `from_cursor` |
| `entries` | `Revocation[]` | 0..1000；连续、无重复、scope 一致 |
| `gap` | boolean | 为 true 时不得把 entries 应用到旧游标之后 |
| `page_digest` | `digest` | 去除本字段和 `signatures` 后计算 |
| `signatures` | `jws`[] | 当前 content/attestation 撤销签名 |

`cursor` 的 scope 部分必须与 `scope.scope_key` 相同，`sequence` 是不带前导零的无符号十进制字符串。客户端保存每个 scope 的 `(highest_cursor,highest_digest)`；收到 `sequence == highest+1` 才推进，`sequence <= highest` 且 digest 相同是幂等重放，digest 不同是完整性冲突。

收到 `sequence > highest+1` 时记录 gap，不推进游标、不使用涉及该 scope 的旧快照，并进入 replay 请求。`previous_cursor` 与本地最高游标不衔接、scope 不匹配、签名无效或 revocation digest 不匹配，均不得通过删除旧内容“修复”。事件到达不能跳过 gap；只有从 Foundation 取得的连续撤销页或完整快照才能补齐。

撤销覆盖某个 revision、Manifest digest、workload 注册或微前端制品时，本地缓存中包含该对象的正决策立即删除。没有收到撤销事件的实例只能在动作 `max_stale_ms` 和 `valid_until` 的最短窗口内继续普通本地类操作；fresh/审批动作每次从 primary 读取当前撤销，不能等待事件。

### 6.6 RegistrationSnapshot、SnapshotHead、SnapshotContent 与下载边界

`RegistrationSnapshot` 是目标 scope 的完整当前注册状态投影。它解决撤销日志分页造成的冷启动历史截断：`RevocationPage` 只承担增量日志和 gap replay，不能单独证明某个 Manifest/workload/view 当前未被撤销。

| `RegistrationSnapshot` 字段 | 类型 | 约束 |
| --- | --- | --- |
| `schema` | string const | `omni.foundation.registration-snapshot.v1` |
| `contract_version` | string const | `1.0` |
| `scope` | PolicyScope | 与 SnapshotContent 和 PolicyBundle 一致 |
| `registration_revision` | revision | 每次注册状态、覆盖集合或撤销投影变化严格加一 |
| `coverage` | object | `{requesting_workload_id,required_subjects_digest,policy_manifest_count,workload_count,portal_view_count}`；绑定当前 PolicyBundle 引用的全部 Manifest、本次请求 workload 以及这些 Manifest 声明的全部 Portal view，形成可独立重算的主体集合 |
| `entries` | `RegistrationStateRecord[]` | 覆盖集合中的每个主体恰好一项；包含仍被引用的 REVOKED tombstone，不得只保留 ACTIVE 项 |
| `snapshot_digest` | `digest` | 去除本字段和 `signatures` 后按 `omni.foundation.registration-snapshot.v1` 计算 |
| `signatures` | `jws`[] | 当前 attestation signing key 签名 |

`RegistrationStateRecord` 固定为 `{subject_type,subject_id,subject_digest,state,revision,not_before,valid_until,descriptor}`。`subject_type` 为 `MANIFEST`,`WORKLOAD`,`MICROFRONTEND`；`state` 为 `ACCEPTED`,`ACTIVE`,`DISABLED`,`REVOKED`；`descriptor` 为对应签名 Manifest、闭合 `WorkloadRegistrationDescriptor` 或 view 描述符，REVOKED tombstone 也保留最后描述符以证明覆盖。WORKLOAD 的 `subject_digest` 必须等于该描述符的 `descriptor_digest`。API 只读取 MANIFEST/WORKLOAD，Portal 读取 MICROFRONTEND。只要任一 accepted/active PolicyBundle、当前请求 workload 或这些 Manifest 的 Portal 清单仍引用某主体，其当前状态或 REVOKED tombstone 就必须保留；只有不再被任何可执行策略或 Portal 清单引用时才允许从投影移除，此时旧 action/view 已无可执行入口。

`coverage.required_subjects_digest` 按 `omni.foundation.registration-coverage.v1` 对排序后的完整 `(subject_type,subject_id,subject_digest)` 集合计算。SDK/Portal 必须根据当前 PolicyBundle 的 `EffectiveActionDescriptor.manifest_digest` 集合、`coverage.requesting_workload_id` 以及 entries 中这些 Manifest 的签名 view 描述符，独立重算所需主体集合、计数和 coverage digest；缺项、额外项、重复项、同一主体不同状态、descriptor/digest 不符、coverage 不符或签名无效均不得 ready。`RevocationPage.entries` 即使有 1000 条上限，也不得裁剪 RegistrationSnapshot 的当前状态覆盖。

`SnapshotHead` 是同一 scope、同一 primary 快照上各组件 head 的结构化绑定。

| 字段 | 类型 | 约束 |
| --- | --- | --- |
| `schema` | string const | `omni.foundation.snapshot-head.v1` |
| `contract_version` | string const | `1.0` |
| `scope` | `PolicyScope` | 目标 scope；所有内容组件按目标 scope 解释，`policy_dependencies` 显式列出参与合成的 GLOBAL/tenant/caller 输入 |
| `snapshot_id` | `id` | 快照身份；不可复用 |
| `identity_revision`/`identity_epoch` | `revision` | 当前身份投影位置 |
| `policy_revision`/`policy_head_revision` | `revision` | 当前内容与 head 位置 |
| `policy_dependencies` | `PolicyDependency[]` | 与 `SnapshotContent.policy_bundle.policy_dependencies` 逐项一致 |
| `policy_composition_digest` | `digest` | 与 `SnapshotContent.policy_bundle.composition_digest` 一致 |
| `trust_revision` | `revision` | 当前信任材料位置 |
| `registration_revision` | `revision` | 当前完整注册状态投影位置 |
| `registration_snapshot_digest` | `digest` | 与 `SnapshotContent.registration_snapshot.snapshot_digest` 一致 |
| `revocation_cursor` | `cursor` | 本快照包含的最后一个撤销事实 |
| `manifest_set_digest` | `digest` | 本次策略可引用的 accepted Manifest 集 |
| `snapshot_digest` | `digest` | 对应 `SnapshotContent` 摘要 |
| `head_digest` | `digest` | 去除本字段和 `head_signatures` 后计算 |
| `head_signatures` | `jws`[] | 当前 attestation signing key 签名 |

`SnapshotContent` 固定包含 `policy_bundle`、`trust_bundle`、`identity_snapshot`、`registration_snapshot` 和 `revocation_page`；按 `omni.foundation.snapshot-content.v1` 计算 `snapshot_digest`。下载响应必须同时给出 `SnapshotHead`、`PolicyAttestation` 和全部内容字节；缺任一者不得视为成功刷新。

普通 API LocalPEP 必须以 `registration_snapshot` 的当前 MANIFEST/WORKLOAD 状态为准：Manifest 非 ACTIVE、workload 非 ACTIVE、对应条目缺失或 coverage 不完整均拒绝，即使 policy bundle 尚未重编译也不能放行。Portal 只根据其中的 MICROFRONTEND 状态决定加载和导航；view 撤销不得改变 API 授权。`revocation_page` 仅用于发现更新、校验连续游标和触发 replay，不再单独承担当前注册状态证明。快照刷新必须同时应用新的 RegistrationSnapshot 和撤销页；刷新前普通本地操作仍受 `max_stale_ms`/`valid_until` 和 identity epoch 限制。fresh 路径使用同一 primary 的精确 `FenceResponse.registration_facts`，只含 Manifest/workload。

首次启动与重启的 readiness 只要求当前完整 RegistrationSnapshot、accepted/ACTIVE 状态和匹配的 PolicyAttestation，不要求 action 级 RegistrationFacts，也不得为启动伪造一次 actor/operation/FenceRequest。RegistrationFacts 只在具体 fresh/审批 action 或 worker 执行时通过 FenceResponse 获取；BootstrapResponse 不扩展该字段。

因此，先撤销 Manifest M、再追加任意数量其他撤销后，无缓存新实例仍可仅凭完整 SnapshotContent 得到 M 的 REVOKED tombstone 并拒绝 M，无需从 genesis 重放。缺少 RegistrationSnapshot、coverage 无法证明或只给单页撤销日志时，冷启动不得 ready。

同一 `snapshot_id` 的字节不可变。重新生成 attestation 不改变 `snapshot_id` 或内容字节，但必须产生新的 `attestation_id` 和 `issued_at`。如果内容 revision 与 digest 不变而 head 的撤销游标前进，必须生成新的 `snapshot_id`、`SnapshotHead` 和 attestation；不能复用旧 head。

快照加载时至少检查：schema/major、目标 scope、`not_before`/`valid_until`、`max_stale_ms`、head 单调性、`policy_dependencies`/`composition_digest` 与 PolicyBundle 一致且不含其他 tenant/caller、RegistrationSnapshot 完整性/coverage/当前状态、撤销游标连续性、content/attestation 签名用途、manifest/action 覆盖、DataScope feature 可用性以及所有已持久化最高水位。任一项失败即不更新本地正缓存，也不得把失败快照标记为 ready。

## 7. 有界声明式策略 AST 与 DataScope

### 7.1 允许的表达式形态

策略只接受 JSON AST。禁止 SQL、Rego、JavaScript、Python、WASM、Shell、模板语言、正则解释器、远程代码、任何形式的字符串拼接执行和用户自定义函数。AST 节点只能是下表闭合对象，不允许编译器扩展未声明字段。

| `PolicyExpr` 字段 | 类型 | 约束 |
| --- | --- | --- |
| `op` | enum | 见 7.2 算子表；区分大小写 |
| `args` | `Operand[]` | 数量由 `op` 固定；不得为空，除非算子明确允许 |

`Operand` 是三选一对象：

| 形态 | 字段 | 约束 |
| --- | --- | --- |
| 子表达式 | `{op,args}` | 递归 `PolicyExpr`；占用节点与深度预算 |
| 属性引用 | `{kind:"ATTR",source,name}` | `source` 枚举见 7.3；`name` 必须在该来源白名单内 |
| 字面量 | `{kind:"LITERAL",type,value}` | `type` 为 `STRING`,`NUMBER`,`BOOLEAN`,`TIME`,`STRING_SET`；`value` 与其类型严格一致 |

`LITERAL` 的 `value`：`STRING` 为 UTF-8 字符串，`NUMBER` 为有限 JSON number，`BOOLEAN` 为 JSON boolean，`TIME` 为第 1 章 `time`，`STRING_SET` 为非空、无序去重的 string[]。数组元素类型不一致或含非字符串时整条规则报错。

`ATTR` 的 `source` 不是自由字符串：`ACTOR`,`DELEGATION`,`RESOURCE_ATTRIBUTE`,`RESOURCE_INSTANCE`,`TENANT`,`CALLER`,`REQUEST`。`REQUEST` 只暴露 Manifest 声明的语义字段，如 `action`、`resource_type`、`operation_digest`；不得暴露 header、body 原文或任意路径。`RESOURCE_INSTANCE` 只暴露签名 `AuthorizationScope.resource` 中的稳定 `digest`，不得暴露业务行号、原始 ID 或可变展示名。

`RESOURCE_ATTRIBUTE.name` 只能引用业务 Manifest 声明且 `ResourceDescriptor.attributes` 存在的字段。资源值只能来自 5.1.1 的 `ResourceFacts` 内存投影，其 `resource_attribute_digest` 必须已由签名 `AuthorizationScope` 绑定；Foundation、SDK 和策略表达式都不得直接查询业务数据库、生成 SQL 或从不可信客户端值自举属性。

`AND`/`OR` 的参数在发布和签名前必须按 canonical JCS 字节排序并去重；同一操作符的嵌套只允许规范化后的结构，不得依赖数组顺序表达语义。规范化由上述闭合 `{op,args}` 结构、排序和去重本身表达，不存在也不要求额外 normalization 标记字段。未排序、重复参数、额外标记或未知字段的 AST 拒绝发布和求值。DataScope 缩权只使用实际 `AND` 节点，禁止引入 `ALL` 别名。

### 7.2 算子、求值与类型规则

| `op` | `args` | 语义与类型 |
| --- | --- | --- |
| `AND` | 2..64 | 全部为 `true` 才为真；短路只用于性能，不改变错误语义 |
| `OR` | 2..64 | 任一为 `true` 即为真 |
| `NOT` | 1 | 布尔取反 |
| `EQ`/`NE` | 2 | 同类型比较；`STRING_SET` 按集合相等，不按顺序 |
| `IN`/`NOT_IN` | 2 | 左侧 `STRING`，右侧 `STRING_SET`；不做跨类型猜测 |
| `LT`/`LE`/`GT`/`GE` | 2 | 仅 `NUMBER` 或 `TIME`；同类型比较 |
| `STARTS_WITH`/`ENDS_WITH` | 2 | 仅 `STRING`；区分大小写，不做 Unicode 折叠 |
| `CONTAINS` | 2 | `STRING` 子串或 `STRING_SET` 成员；不做正则匹配 |
| `EXISTS` | 1 | 属性引用存在且非 null |
| `TIME_BEFORE`/`TIME_AFTER` | 2 | 仅 `TIME`；分别对应严格早于/晚于 |

禁止 `LIKE`、正则、算术、字符串模板、集合推导、排序、聚合、子查询、外部函数、当前时间读取和随机数。需要时间条件时必须由请求上下文提供明确的 `TIME` 值，并写入表达式；求值过程不得自行读取 wall clock，以保证同一输入确定性可复现。

类型不匹配、缺失非可选属性、`null` 参与比较、集合元素类型不一致、未知字段、未知算子或超出预算都产生 `ERROR`。任一适用规则产生 `ERROR` 时，该次决策按 `DENY` 处理；不得忽略错误后继续寻找 allow。

求值采用明确的决策优先级：

| 条件 | 结果 |
| --- | --- |
| 任一条适用 `DENY` 规则匹配 | `DENY`；即使同时有 ALLOW 或 APPROVAL |
| 无 DENY，任一条 `APPROVAL_REQUIRED` 匹配 | `APPROVAL_REQUIRED`；审批要求不是 ALLOW |
| 无 DENY/审批，至少一条 `ALLOW` 匹配且全部适用表达式无错误 | `ALLOW` |
| 无匹配、无规则、求值错误、字段缺失或不支持 | `DENY`（隐式默认） |

`APPROVAL_REQUIRED` 只表示“可以进入审批申请或需要当前 Grant”，不表示已授权。没有当前有效 Grant、没有 fresh fence 或当前授权重检失败，仍然拒绝；CRITICAL 执行还必须有对应 ExecutionPermit 与业务消费记录。审批通过也不能覆盖 `DENY`。

### 7.3 来源白名单与表达式预算

| `source` | 可用名称 | 来源与信任 |
| --- | --- | --- |
| `ACTOR` | `actor_kind`,`user_id`,`membership_id`,`org_unit_ids` | 已验证 ActorContext；不含 evidence |
| `DELEGATION` | `leaf_delegation_id`,`root_delegation_id`,`remaining_depth`,`chain_digest` | 已验证委托链 |
| `TENANT` | `tenant_id` | 当前认证 tenant |
| `CALLER` | `caller_id`,`client_id` | 当前认证 caller/client mapping |
| `REQUEST` | `action`,`resource_type`,`operation_digest`,`request_id` | 规范化请求；`request_id` 只用于日志关联，不用于安全分权 |
| `RESOURCE_ATTRIBUTE` | Manifest 声明的 `name` | 业务资源查询/ACL 后由 `ResourceFacts` 提供、并经 `resource_attribute_digest` 绑定的内存投影 |
| `RESOURCE_INSTANCE` | `digest` | 签名 AuthorizationScope 中的资源实例摘要；不暴露原始实例 ID |

| 预算 | PolicyExpr | DataScope |
| --- | --- | --- |
| 最大节点数 | 256 | 128 |
| 最大嵌套深度 | 16 | 8 |
| 单次 `AND`/`OR` 参数 | 64 | 32 |
| 单个字符串 | 2048 UTF-8 字节 | 2048 UTF-8 字节 |
| 序列化后大小 | 65536 字节 | 32768 字节 |
| 单规则引用属性数 | 64 | 32 |
| 求值指令数 | 4096 | 2048 |
| 单次求值时间 | 10ms | 10ms |

预算在发布校验和运行求值两处执行；运行期任何超限立即 `DENY`，不能截断表达式、跳过规则或返回部分结果。规则数组本身也受 `PolicyBundle` 上限约束。

### 7.4 DataScope

`DataScope` 是策略 AST 的受限子集，不是 SQL 片段，也不是远程过滤服务。

| 字段 | 类型 | 约束 |
| --- | --- | --- |
| `scope_id` | `id` | 策略内唯一；用于诊断与缓存键 |
| `resource_type` | resource type URN | 必须与目标 action 的资源类型一致 |
| `expression` | `PolicyExpr` | 只允许 7.5 的算子/来源子集 |
| `required_features` | string[] | 无序唯一；业务编译器缺一项即拒绝 |
| `attribute_schema_digest` | `digest` | 业务字段映射版本摘要；与当前部署映射不一致即拒绝 |
| `policy_revision` | `revision` | 生成该范围的策略 revision |
| `scope_digest` | `digest` | 去除本字段后按 `omni.foundation.data-scope.v1` 计算 |

DataScope 允许的算子为 `AND`,`OR`,`NOT`,`EQ`,`NE`,`IN`,`NOT_IN`,`LT`,`LE`,`GT`,`GE`,`STARTS_WITH`,`ENDS_WITH`,`CONTAINS`；来源只允许 `TENANT`,`CALLER`,`RESOURCE_ATTRIBUTE`,`RESOURCE_INSTANCE.digest` 和请求中的稳定 `operation_digest`。不得引用用户角色、审批记录、session 原文或未声明字段。

业务必须在分页、计数、聚合、导出、排序和逐条读取之前，把自己的字段映射与算子白名单应用于 DataScope。编译失败、字段不存在、类型不兼容、算子不支持、映射 digest 不符或属性缺失时，拒绝整个查询；不得先查询再过滤、先返回再截断，也不得用客户端提供的值补字段。

列表查询的 `total`、游标分页和聚合必须与同一编译后范围一致；单资源读取必须在同一范围与资源 ACL 的交集内。Foundation 输出中只能是 AST 与声明字段，不能包含 SQL、数据库表名、列名、连接串或业务执行的中间结果。

DataScope 只能收窄本地 PEP 与资源 ACL 的允许集合。任一维度失败都 fail-closed；不得把空结果解释为“无限制”，也不得把编译失败降级为不过滤。

LocalPEP 的输入是签名 `ActorContext` 与签名 `AuthorizationScope`，以及同一已验证 PolicyBundle 中的规则、`EffectiveActionDescriptor`、当前身份状态（含 OrgUnit）、普通快照的完整 RegistrationSnapshot 或 fresh 的精确 RegistrationFacts，以及业务 ACL；`RESOURCE_ATTRIBUTE` 只从 `ActionInvocation.resource_facts` 的受摘要绑定投影读取。EXECUTE 的比较基准是 Envelope/FenceRequest 中的目标签名 scope。APPROVAL_REQUEST 的比较基准是验证目标 scope、目标 EffectiveActionDescriptor 和完整 ApprovalOperation 后按 2.3 派生的申请 scope；该派生不是跨 hop 缩权，也不替换原 Envelope/FenceRequest。PEP 不得从请求参数推导 action/resource、从 role hint 解析角色、把远程 fence 响应当作 allow/deny，或跳过相应比较基准直接调用业务 handler。

## 8. AuthorizationFence.GetCurrent

### 8.1 接口语义

`AuthorizationFence.GetCurrent` 只用于 effective category 为 `FRESH_SENSITIVE` 或 `CRITICAL_APPROVAL` 的 action。它从 Foundation primary 的同一一致性快照读取 fence epoch、现行 PolicyBundle、独立 `FenceAttestation`、TrustBundle、精确身份事实、RegistrationFacts、撤销页、Grant 和可选 Permit，并在响应中返回验证这些事实所需的完整签名材料。

`AuthorizationFence.GetCurrent` 不是远程 allow/deny decision，也不产生可替代本地 PEP 的 decision ticket。响应不得包含 `effect`、`deny_code`、`matched_rule_ids`、远程约束结论或任何等价字段；本地 PEP 必须验证响应材料后，用同一份签名策略、`ActorContext`、AuthorizationScope、业务资源 ACL、DataScope 和操作绑定独立重算。响应缺少当前完整策略内容或验签/绑定失败时 fail-closed。

`FenceResponse` 使用闭合 schema；出现 `effect`、`deny_code`、`matched_rule_ids`、`policy_attestation` 或其他未声明的核心字段时，接收方必须按 `409 integrity_error` 拒绝，不得忽略后继续使用。fence 不要求也不得要求客户端重算完整 `IdentitySnapshot` 摘要；它只验证精确 `identity_facts`、`registration_facts` 和 `FenceAttestation.component_digests`。该响应不能作为普通调用授权票；它只可用于本次 fence 的本地 PEP 输入，以及同一 `CRITICAL_APPROVAL` 操作申请一次 ExecutionPermit 的当前 fence 证明。

### 8.2 FenceRequest

| 字段 | 类型 | 约束 |
| --- | --- | --- |
| `schema` | string const | `omni.foundation.fence-request.v1` |
| `contract_version` | string const | `1.0` |
| `mode` | enum | `EXECUTE` 或 `APPROVAL_REQUEST`；EXECUTE 校验目标 action，APPROVAL_REQUEST 只校验 `EffectiveActionDescriptor.approval_request_action`，不得执行目标 operation |
| `request_id` | `request_id` | 本次 fence 请求唯一；与业务幂等键不同 |
| `nonce` | `bytes` | 16..32 随机字节，至少 128 bit；每次请求和每次重试新生成，由 Foundation NonceStore 原子消费 |
| `workload_id` | `id` | 已认证 Envelope workload；必须与响应回显一致 |
| `actor` | ActorContext | 完整 principal/execution 投影；不得只给摘要 |
| `authorization_scope` | AuthorizationScope | 始终为完整目标签名 scope，不能被派生申请 scope 替换；当前 EffectiveActionDescriptor 必须为 FRESH_SENSITIVE 或 CRITICAL_APPROVAL |
| `approval_operation` | ApprovalOperation/null | APPROVAL_REQUEST 必填且必须绑定目标 scope、principal/execution 和目标 CRITICAL operation；EXECUTE 必须为 null |
| `approval_request_scope_digest` | digest/null | APPROVAL_REQUEST 必填，必须等于 2.3 派生申请 scope 的重算值；EXECUTE 必须为 null |
| `request_binding_digest` | `digest` | 第 5.2 节业务请求绑定摘要；不得只绑定 jti |
| `source` | `FenceSource` | 下表；所有字段必须与已验证材料精确一致 |
| `observed` | `FenceObserved` | 客户端已见 revision/fence 水位；用于检测回滚/缺口 |
| `approval` | object/null | EXECUTE 且 effective CRITICAL_APPROVAL 时必填：`{grant_id,grant_digest,permit_id?,permit_digest?}`；首次签发流程的首次/第二次 fence 不含 Permit，恢复既有 Permit 时四个字段均必填。APPROVAL_REQUEST 和其他类别必须为 null；不消费 Grant |
| `evidence` | `FenceEvidence` | digest 模式必填；原证据复核见 8.5 |
| `extensions` | object | 仅注册 namespace；不得替代核心绑定 |

`APPROVAL_REQUEST` 只允许 effective CRITICAL_APPROVAL 的目标 action，且必须另外提交该 action 的 `approval_request_action` 和完整 `approval_operation`。Foundation 必须按 2.3 从请求中保留的目标签名 scope、目标签名 EffectiveActionDescriptor 和完整 ApprovalOperation 重算完整申请 scope，要求与 `approval_request_scope_digest` 相等，再以该派生 scope 作为本地 PEP 的比较基准、以同一 ResourceFacts 和派生 operation/payload 构造 ActionInvocation。禁止只提交派生 scope 而丢失目标输入、通过 `attenuate` 生成 A→B Envelope，或仅替换 ActionInvocation.action 而沿用目标 scope 做比较。此模式不得返回目标 action 的可执行结论；`EXECUTE` 才要求目标 Grant/Permit，不能用申请模式绕过执行门禁。

| `FenceSource` 字段 | 类型 | 约束 |
| --- | --- | --- |
| `principal_digest`/`execution_context_digest` | `digest` | 必须等于 `actor` 重算值 |
| `client_id`/`mapping_id` | `id` | 当前 client mapping；不得只给 client 显示名 |
| `mapping_revision` | `revision` | 客户端声称看到的 mapping revision；服务端必须核对 |
| `workload_id` | `id` | 当前 Envelope 签名 workload |
| `workload_issuer` | `uri` | 必须等于注册 issuer |
| `workload_key_thumbprint` | `string` | 当前签名 key 的 RFC 7638 thumbprint；服务端解析后复核 |
| `workload_key_revision` | `revision` | 当前 key 状态 revision |
| `actor_issuer` | `uri`/null | 必须等于 `actor.execution.assertion_reference.actor_issuer`；无 assertion reference 时为 null |
| `actor_issuer_key_thumbprint` | `string`/null | 必须等于 assertion reference 中首跳实际验签 key；无 assertion reference 时为 null |
| `assertion_digest` | `digest`/null | 必须等于 assertion reference 与 Envelope 的 assertion digest；无 assertion reference 时为 null |
| `identity_revision`/`identity_epoch` | `revision` | 客户端看到的身份水位；只能等于或低于 primary 当前值 |
| `session` | object/null | `{session_id,session_epoch,session_revision,state}`；无交互会话为 null |
| `delegation` | object/null | `{leaf_delegation_id,root_delegation_id,leaf_grant_digest,chain_digest,chain_refs,remaining_depth,delegation_revision,state}` |
| `user_id` | `id`/null | END_USER 必填；CALLER_ONLY 必须为 null |
| `membership_id` | `id`/null | END_USER 必填；CALLER_ONLY 必须为 null |

| `FenceObserved` 字段 | 类型 | 约束 |
| --- | --- | --- |
| `identity_revision`/`identity_epoch` | `revision` | 已持久化最高值；不得回退 |
| `policy_revision`/`policy_head_revision` | `revision` | 已持久化最高值 |
| `trust_revision` | `revision` | 已持久化最高值 |
| `revocation_cursor` | `cursor` | 已连续覆盖的最高撤销位置 |
| `fence_epoch` | `revision`/null | 客户端已知最高 fence；首次可为 null |
| `fence_state_digest` | `digest`/null | 与 `fence_epoch` 成对；首次可为 null |

`observed` 用于拒绝回滚和缺口，不是客户端“要求放行”的期望值。服务端发现任何 observed 高于 primary 当前值、游标不连续或 scope 不一致，立即拒绝并返回可审计错误；不得把服务端旧值当作最新值。

服务端在签响应前原子消费 `(FENCE,nonce)`，并以完整 FenceRequest 计算 `request_digest`；请求和响应都不携带由客户端自选的 request digest。重试必须使用新 nonce；同一 nonce、同一请求在另一实例/重启后仍拒绝。fence 请求不得附带或触发 Grant 扣减、Permit 签发、审计成功替代或任何业务副作用。

### 8.3 FenceResponse

| 字段 | 类型 | 约束 |
| --- | --- | --- |
| `schema` | string const | `omni.foundation.fence-response.v1` |
| `contract_version` | string const | `1.0` |
| `request_id` | `request_id` | 回显并绑定原请求 |
| `workload_id` | `id` | 回显并绑定原请求 workload |
| `nonce` | `bytes` | 回显原请求 nonce；服务端已原子消费 |
| `request_digest` | `digest` | 服务端对完整 FenceRequest body 重算；不包含响应字段 |
| `issued_at` | `time` | primary 快照读取与签名时间 |
| `valid_until` | `time` | 最多 `issued_at + 5000ms`；响应不得缓存 |
| `snapshot_id` | `id` | 与 `FenceAttestation.snapshot_id`、`snapshot_head.snapshot_id` 一致 |
| `snapshot_head` | SnapshotHead | 同一 primary 快照的完整签名 head |
| `policy_bundle` | PolicyBundle | 当前目标 scope 的完整签名合成策略，不是 revision、摘要或单 scope 碎片 |
| `fence_attestation` | FenceAttestation | 本次 fence 的独立 attestation；绑定 request/nonce/head/epoch/time 和五个组件摘要，不是 `PolicyAttestation` |
| `trust_bundle` | TrustBundle | 验证上述签名所需的当前信任材料 |
| `identity_facts` | object | 下表；同一快照的精确身份状态 |
| `registration_facts` | RegistrationFacts | 下表；仅 action 当前 Manifest 与 workload 的 API 执行注册状态，不包含 Portal view 依赖 |
| `revocation_page` | RevocationPage | 与当前 `SnapshotContent.revocation_page` 完全一致的完整签名页；必须连续并覆盖当前 head，不能只给响应式增量 |
| `approval_grant` | ApprovalGrant/null | EXECUTE 且 effective CRITICAL_APPROVAL 时必须返回完整当前 Grant；APPROVAL_REQUEST 和其他类别必须为 null；不返回审批结论 |
| `execution_permit` | ExecutionPermit/null | 请求 approval 含 Permit 时必须返回对应完整 Permit；首次签发流程的首次/第二次 fence 可为 null；APPROVAL_REQUEST 和 FRESH_SENSITIVE 必须为 null；不表示已发送 |
| `fence_epoch` | `revision` | 当前 fence；必须不低于 observed 与已持久化水位 |
| `fence_state_digest` | `digest` | 与 `fence_epoch` 绑定当前快照内容；同一 epoch 不同 digest 为完整性冲突 |
| `response_digest` | `digest` | 去除本字段和 `signatures` 后计算 |
| `signatures` | `jws`[] | `FENCE_ATTESTATION` 用途的当前 fence signing key 签名；不得与内容或 `PolicyAttestation` 共用 key/kid |

| `identity_facts` 字段 | 类型 | 约束 |
| --- | --- | --- |
| `identity_revision`/`identity_epoch` | `revision` | 必须等于 `snapshot_head` 与当前 IdentitySnapshot 位置 |
| `client` | object | `{client_id,mapping_id,state,mapping_revision}`；state 为 ACTIVE/DISABLED/REVOKED |
| `workload` | object | `{workload_id,issuer,key_thumbprint,key_state,key_revision}` |
| `actor_issuer` | object/null | assertion reference 非 null 时为 `{issuer,key_thumbprint,state,trust_revision}` 并与该引用精确一致；无 assertion reference 时必须为 null |
| `user` | object/null | `{user_id,state,revision}`；END_USER 必填 |
| `membership` | object/null | `{user_id,membership_id,state,revision,org_unit_ids}` |
| `org_units` | `OrgUnitRecord[]` | 0..256；membership 引用的当前组织单元状态，字段与 6.4 `OrgUnitRecord` 相同；缺任一被引用组织单元即拒绝 |
| `session` | object/null | `{session_id,session_epoch,state,revision}` |
| `delegation` | object/null | `{root_delegation_id,leaf_delegation_id,leaf_grant_digest,chain_digest,chain_refs,state,remaining_depth,revision}` |

`actor_issuer`、FenceSource 的 assertion 字段、AsyncContextRecord.assertion_digest 与 `actor.execution.assertion_reference` 必须作为同一闭合条件组校验：reference 为 null 时这些 ActorAssertion 专属字段全部为 null；reference 非 null 时它们全部必填并逐字段相等。不得用固定 digest、其他 client/session 证据或任意 issuer 填充空值。

`FenceAttestation` 是独立字段、独立 domain、独立签名用途的在线证明，不复用 `PolicyAttestation` 的快照组件结构：

| `FenceAttestation` 字段 | 类型 | 约束 |
| --- | --- | --- |
| `schema` | string const | `omni.foundation.fence-attestation.v1` |
| `contract_version` | string const | `1.0` |
| `attestation_id` | `id` | 本次 fence 唯一；不得复用 |
| `snapshot_id` | `id` | 与响应和 `snapshot_head` 一致 |
| `scope` | `PolicyScope` | 目标 bundle scope；不得跨 tenant/caller |
| `issued_at`/`not_before`/`valid_until` | `time` | 本次 fence 时间窗；`not_before` 不得晚于 `issued_at`，`valid_until` 最多为 `issued_at + 5000ms`；`issued_at`/`valid_until` 必须与 `FenceResponse` 对应字段完全相等 |
| `request_id` | `request_id` | 回显并绑定 `FenceRequest.request_id` |
| `workload_id` | `id` | 回显并绑定已认证 workload |
| `nonce` | `bytes` | 回显原请求 nonce；服务端已原子消费 |
| `request_digest` | `digest` | 服务端对完整 `FenceRequest` 重算的摘要；不接受客户端自选值 |
| `head` | `SnapshotHead` | 与响应 `snapshot_head` 逐字节一致，包含 policy dependencies/composition |
| `fence_epoch` | `revision` | 与响应一致；不得低于 observed 或持久化水位 |
| `fence_state_digest` | `digest` | 绑定本次内容、facts、Grant/Permit 与 fence epoch |
| `component_digests` | object | 固定 `{policy_bundle_digest,trust_bundle_digest,identity_facts_digest,revocation_page_digest,registration_facts_digest}`；五项缺一不可、不得为 null |
| `attestation_digest` | `digest` | 去除本字段和 `signatures` 后按 1.3 计算 |
| `signatures` | `jws`[] | `FENCE_ATTESTATION` 用途签名；不得与内容签名或 `PolicyAttestation` 共用 key/kid |

`component_digests.identity_facts_digest` 按 `omni.foundation.fence-identity-facts.v1` 对响应中的完整 `identity_facts` 对象计算；`component_digests.registration_facts_digest` 按 `omni.foundation.registration-facts.v1` 对响应中的完整 `registration_facts` 对象计算。fence 验证只做这两项 exact facts 摘要和 policy/trust/revocation 组件比较，不再要求或允许重算完整 `IdentitySnapshot` 摘要；`PolicyAttestation` 仍只用于后台完整快照，其五组件规则不变。

| `RegistrationFacts` 字段 | 类型 | 约束 |
| --- | --- | --- |
| `manifest` | object | `{publisher_id,module_id,manifest_revision,manifest_digest,state}`；`state` 为 `ACCEPTED`,`ACTIVE`,`DISABLED`,`REVOKED`，必须与当前 action 的 `EffectiveActionDescriptor.manifest_digest` 精确一致 |
| `workload` | object | `{workload_id,state,revision}`；`state` 为 `ACTIVE`,`DISABLED`,`REVOKED`，必须与请求 workload 精确一致 |

`RegistrationFacts` 是 API 执行事实，闭合 schema 不含 `microfrontends`。微前端状态由完整 `RegistrationSnapshot` 的 Portal 投影提供；`MicrofrontendDescriptor.required_actions` 只用于导航过滤，不能反推出 API 执行依赖。Foundation 不返回与本次 action 无关的其他 tenant 或 module 元数据。

`RegistrationFacts` 是当前注册生命周期事实，不是集合摘要。完整 Contract 1.0 读者必须解析 Manifest 的 `ACCEPTED`,`ACTIVE`,`DISABLED`,`REVOKED` 四态和 workload 的 `ACTIVE`,`DISABLED`,`REVOKED` 三态；workload 没有 `ACCEPTED` 状态。API LocalPEP 必须要求 `manifest.state=ACTIVE`、`workload.state=ACTIVE`；Manifest 的 `ACCEPTED`/`DISABLED`/`REVOKED` 与 workload 的 `DISABLED`/`REVOKED` 都是可读取但不可执行的当前事实，不得把 `DISABLED` 映射成 `REVOKED` 或默认成其他状态。Manifest 撤销后即使 `policy_bundle` 仍含该 action，fresh 决策也必须拒绝。`RegistrationFacts` 与 revocation page、policy head 和 fence epoch 来自同一 primary 快照；仅改变 `manifest_set_digest` 不构成当前状态证明。MICROFRONTEND 撤销只改变 Portal 加载和导航，不得改变普通或 fresh API 的授权结果。

本局部切片的语言中立探针分为 `registration_facts_read` 与 `registration_facts_execute`。二者输入均为 `{value,expected_manifest_digest,expected_workload_id,registration_facts_digest}`：三个绑定值分别来自目标 `EffectiveActionDescriptor`、请求 workload 和 `FenceAttestation.component_digests`，不进入 RegistrationFacts 或其摘要。read 校验闭合 schema、完整对象 JCS/domain digest 与跨对象绑定；execute 再要求双方 ACTIVE。成功响应必须给出完整对象的 RFC 8785 canonical bytes 和 exact digest；拒绝响应的 canonical/digest 均为空。schema、未知/缺失状态、额外字段或绑定参数语法错误为 `invalid_request`，格式合法的 digest/跨对象错配为 `integrity_error`，合法非 ACTIVE 状态的执行为 `forbidden`，所有拒绝均无第 13 章五类副作用。

`fence_state_digest` 固定按以下域计算，任何字段为 null 时以 JSON null 参与 JCS：

```text
SHA-256("omni.foundation.fence-state.v1" || 0x00 || JCS({
  snapshot_id,
  snapshot_head_digest: snapshot_head.head_digest,
  policy_bundle_digest: policy_bundle.content_digest,
  trust_bundle_digest: trust_bundle.content_digest,
  identity_facts_digest,
  registration_facts_digest,
  revocation_cursor: snapshot_head.revocation_cursor,
  revocation_page_digest: revocation_page.page_digest,
  grant_digest: approval_grant?.grant_digest ?? null,
  permit_digest: execution_permit?.permit_digest ?? null,
  fence_epoch
}))
```

`identity_facts_digest` 和 `registration_facts_digest` 分别按上述两个 domain 计算。`fence_epoch` 与 `fence_state_digest` 必须同事务生成；撤销、Manifest/workload 注册状态、Grant/Permit 状态、当前 head 或 policy/trust/identity 内容变化时必须同时推进 `fence_epoch` 并改变 state digest。MICROFRONTEND 状态可随共享 RegistrationSnapshot/head 推进 `fence_epoch` 和 state digest，用于让 SDK/Portal 发现版本变化；但 view 状态不属于 `RegistrationFacts`，不得进入 API allow/deny，API 也不得仅因 view 撤销或相应 epoch 变化而拒绝。相同 epoch 的不同 digest 不能解释为“内容刷新”，而是完整性冲突。`FenceAttestation` 签 `fence_state_digest`，因此 state digest 本身不包含 attestation digest，避免循环。

`FenceAttestation.request_digest` 与 `FenceResponse.request_digest` 都是本次 fence 请求摘要，必须逐字节一致；二者不得被 `AttestationRequest` 的摘要替代。

接收方必须先验证闭合 schema 和所有未声明核心字段，再依序：

1. 用 TrustBundle 验证 FenceResponse、FenceAttestation、PolicyBundle、SnapshotHead、RevocationPage 和 Grant/Permit 签名；FenceAttestation/FenceResponse 必须使用 `FENCE_ATTESTATION` 用途且不得与内容或 PolicyAttestation 共用 key/kid。
2. 校验 FenceAttestation 的 `request_id`/`workload_id`/`nonce`/`request_digest` 与本次请求逐项一致，`head`、`fence_epoch`、`fence_state_digest`、`issued_at`/`valid_until` 与响应逐项一致，`not_before` 不晚于 `issued_at`；重算 `fence_state_digest` 必须匹配。
3. 逐项比较 `component_digests`：`policy_bundle.content_digest`、`trust_bundle.content_digest`、`revocation_page.page_digest` 必须匹配；按 `omni.foundation.fence-identity-facts.v1` 和 `omni.foundation.registration-facts.v1` 重算的 exact facts 摘要必须匹配。不得尝试从 `identity_facts` 重算完整 `IdentitySnapshot` 摘要，也不得因缺少该摘要拒绝合法 fence。
4. 校验 `snapshot_id`、`snapshot_head`、FenceAttestation time window、撤销游标连续性和 `observed` 水位；任何缺失、回退、gap 或无法验证的组件 fail-closed。
5. 校验 `policy_bundle.scope`、`fence_attestation.scope`、`snapshot_head.scope` 一致并等于请求目标 scope；`policy_dependencies` 只含 `GLOBAL`、目标 tenant 和目标 caller，且 `snapshot_head.policy_dependencies`/`policy_composition_digest` 与 bundle 逐项一致；`composition_digest`、每条规则的 `source_scope`/`source_revision`/`source_digest` 与依赖一致；不得含其他 tenant/caller 的 role/binding/权限/模板元数据。
6. 校验 `identity_facts` 与请求 ActorContext/AuthorizationScope 精确一致，并验证 session/delegation/user/membership/client/workload/issuer 均在当前状态允许；`ORG_UNIT_ID` 规则还要求 membership 有效且 `org_units` 中对应组织单元为同一 tenant 的 `ACTIVE`。
7. 校验 `registration_facts.manifest.manifest_digest` 等于目标 action 的 `EffectiveActionDescriptor.manifest_digest`，Manifest/workload 均为当前 `ACTIVE`；任一 `REVOKED`/`DISABLED`、缺失或摘要不符即拒绝，不能退化为只看 `manifest_set_digest`。view 状态不属于本步骤。
8. `APPROVAL_REQUEST` 必须令 Grant/Permit 均为 null，按 2.3 重算申请 scope 并用其做本地 PEP；该结果只能创建 Case。`EXECUTE` 的 CRITICAL 首次签发流程中的首次和第二次 fence 要求 Grant 为 ACTIVE、`remaining_uses=1` 且 Permit 为 null。Grant 为 EXHAUSTED 时，只有请求同时携带与当前 Grant 消费后 `grant_digest` 一致、operation/scope/binding 完全相同且未撤销/未过期的既有 Permit 才允许进入既有 Permit 的恢复/发送路径；无匹配 Permit、申请第二 Permit 或 Grant 为 REVOKED/EXPIRED 均拒绝。
9. 校验 `execution_permit`（如出现）的 binding、固定 `permit_use_index=1`、fence state 和签名；`grant_digest` 固定指向 Permit 签发事务提交后的 Grant 版本。未发送复用时必须与当前操作和 Grant 一致；EXHAUSTED 只禁止签发新 Permit，不撤销既有有效 Permit。
10. 用本地 PEP 读取已验签 PolicyBundle、EffectiveActionDescriptor、ActorContext、AuthorizationScope、当前身份事实、RegistrationFacts、`ActionInvocation.resource_facts` 和业务 ACL 独立重算；响应本身没有可传给业务的 ALLOW/DENY。

响应不能用于第二笔业务操作，不能作为 `LOCAL_READ`/`LOCAL_WRITE` 的授权输入，也不能被缓存、转交或当作普通调用凭证。`FRESH_SENSITIVE` 只用它完成本次 `GetCurrent` 的本地重算；`CRITICAL_APPROVAL` 还可在同一操作、同一 scope、同一 fence 状态下把它作为申请一次 ExecutionPermit 的当前证明。

### 8.4 线性化、二次检查与失败语义

Foundation 必须让 fence 读取、撤销事实读取、当前策略/FenceAttestation/trust、身份事实、RegistrationFacts、Grant/Permit 状态和 `fence_epoch` 处于同一 primary 数据库的同一快照读取。API 撤销提交（含 `MANIFEST`/`WORKLOAD`）与 policy head/tombstone、fence epoch/state digest 推进同事务提交；MICROFRONTEND 撤销与共享 RegistrationSnapshot/head、Portal registration revision 和对应撤销流同事务提交，可推进共享 fence epoch/state digest 作为版本与失效信号，但不得写入 API `RegistrationFacts`，也不得改变普通或 fresh API 的 allow/deny。`GetCurrent` 只读，绝不扣减 Grant、签发 Permit 或改写授权状态；读副本、缓存、事件、outbox 位置、审计记录和“撤销消息已发送”都不能替代 primary 读取。

调用方流程：

1. 取得首次 `AuthorizationFence.GetCurrent` 响应，验证完整材料、FenceAttestation、`fence_epoch`/`fence_state_digest`、精确身份事实、RegistrationFacts、Grant 和 head，再由本地 PEP 组合资源 ACL/DataScope 重算。
2. 在不产生外部副作用的前提下准备业务记录、幂等键和操作摘要。
3. 在真正发送请求、提交敏感结果或释放资源之前，以新的 nonce 再做一次 fence；第二次响应必须绑定相同 principal/execution/AuthorizationScope、`operation_digest`、`request_payload_digest`、`resource_attribute_digest`、相同或更新的 `fence_epoch`，且 RegistrationFacts 仍为允许状态，并由本地 PEP 再次独立重算。
4. `FRESH_SENSITIVE` 在第二次成功和本地 PEP allow 后直接进入普通发送/提交路径，不创建审批 Permit。
5. `CRITICAL_APPROVAL` 只能在第二次 fence 成功后，凭该完整响应调用 ExecutionPermit 签发或恢复：首次签发在同一 Foundation 事务内消费一次 Grant、生成唯一 `permit_id`/`use_nonce`、固定 `permit_use_index=1`，并返回 Permit 与消费后的 Grant。响应丢失后的恢复使用新 nonce、request_id 和当前 fence proof，但保持原逻辑幂等身份，返回相同 Permit/Grant，不再次扣次。提前于第二次 fence 签发或绕过第二次 fence均不属于本状态机；初次同步执行不在 Permit 后强制第三次 fence，异步 worker 恢复所需的当前 fence 按 5.6 的恢复路径执行，不改变这里的初次执行顺序。
6. 业务把 Permit 与 operation/outbox 记录在同一业务事务绑定；PermitExecutor 只在 `SEND_STARTED` CAS 成功后推进一个逻辑发送流程，物理传输尝试按 9.4 单独计数和限制。超时或崩溃时，只有 provider 的合同与实际响应均证明按同一 `permit_id` 去重，原 owner 才可在原流程内有界同键重试；非幂等 provider 进入 `outcome_unknown` 且不得自动二次发送。不得为同一操作申请第二个 Permit。同一未发送操作恢复时沿用原 Permit；新的独立 operation 必须拥有自己的 Case/Grant/Permit，不能使用旧 Grant。
7. 第二次 fence 失败、超时、返回旧 epoch/state digest、Grant 失效、Manifest/workload 注册状态变化、来源状态变化或本地 PEP 拒绝时，禁止签发/恢复 Permit和发送/提交；不得使用第一次响应继续。

`AuthorizationFence.GetCurrent` 超时、连接中断、TLS/认证失败、primary 不可达、响应验签失败、snapshot/gap 异常或无法证明当前性，全部 fail-closed。不能回退到本地快照、事件缓存、上一次 `ALLOW` 或普通 `LOCAL_READ`/`LOCAL_WRITE` 路径。

事件只提示“可能有撤销/head 变化”，不能代替本次 fence；即使事件在同一毫秒到达，也必须在发送前完成 primary 二次检查。审计成功不能弥补 fence 失败；fence 成功也不能替代审计或业务幂等。

请求和响应错误一律使用第 10 章 RFC 9457 problem 结构；错误响应不得包含旧 `ALLOW`、`effect`、策略全文、其他 tenant 存在性或可被当作授权依据的 head/revision 片段。未声明的 FenceResponse 核心字段按 `integrity_error` 拒绝，不得降级为忽略。

### 8.5 原证据复核的受限通道

| `FenceEvidence` 字段 | 类型 | 约束 |
| --- | --- | --- |
| `mode` | enum | `DIGEST_ONLY` 或 `RAW_TLS_EPHEMERAL` |
| `assertion_digest` | `digest`/null | `actor.execution.assertion_reference` 非 null 时必填并相等；无 assertion reference 时必须为 null，不能用其他认证证据冒充 |
| `verification_evidence_digest` | `digest` | 请求级独立证据摘要；按 `omni.foundation.verification-evidence.v1` 对 `{mode,raw_format,principal_digest,execution_context_digest,assertion_reference,raw_body_digest,request_id}` 计算，不复用 assertion_digest |
| `raw_format` | enum/null | `JWT`,`OIDC_TOKEN`,`BFF_SESSION`；DIGEST_ONLY 必须为 null |
| `raw_bytes` | `bytes`/null | 仅 RAW_TLS_EPHEMERAL；最多 16384 字节，TLS 终止后仅驻留内存 |

`RAW_TLS_EPHEMERAL` 只允许在双向认证 TLS、Foundation primary 直连和显式启用该能力的部署中使用。原始证据不得进入 access log、trace、metric、错误 detail、审计、outbox、inbox、队列、崩溃转储或重试缓冲；验证完成或请求终止后立即丢弃，Foundation 只保留 `assertion_digest`、必要的 issuer/key 结论和失败原因码。

`raw_body_digest` 只在 `RAW_TLS_EPHEMERAL` 时按 `omni.foundation.http-body.v1` 对原始证据字节计算，DIGEST_ONLY 为 null。CALLER_ONLY、SERVER_SESSION 或没有 ActorAssertion 的其他主体，`assertion_digest` 与 `identity_facts.actor_issuer` 必须为 null；`verification_evidence_digest` 仍按上述完整输入独立绑定 principal/execution、实际认证来源和请求，禁止以固定值或其他 client/session 的 assertion digest 占位。

该通道只用于 `FRESH_SENSITIVE`/`CRITICAL_APPROVAL` 的复核，不改变 token 生命周期，不产生可转交凭证，也不能把原始 User-JWT、access token、cookie 或 API Key 放入 Context Envelope。客户端无法证明 TLS/服务端能力时只能用 `DIGEST_ONLY`，证据不足即拒绝。

## 9. ApprovalCase、Grant 与签名回调

### 9.1 边界与操作绑定

ApprovalCase 是管理态审批的授权申请事实，ApprovalGrant 是独立、可撤销、可消费的授权事实。两者都不承载实时 HITL：终端命令确认、文件修改确认、端侧工具执行确认和 Agent 运行时挂起确认必须由业务状态机处理，不能调用 Foundation 生成 Grant，也不能用管理审批替代当前 fresh 授权。

第 9 章在 Contract 1.0 中冻结，是为了固定 Case、Grant、回调和错误语义，不表示最小 Core 或 SDK 1.0 已可执行 OA。可执行 OA 属于完整 v1：声明 `CRITICAL_APPROVAL` 的 Manifest 必须同时满足 `required_features` 含 `approval-grant-v1`、`required_capabilities` 含 `urn:omni:capability:foundation:approval.grant`、目标 Core 已部署完整 v1 OA 扩展、兼容 Flowable/模板/回调通道可用；任一缺失时 Manifest 不得激活，不能降级为 `FRESH_SENSITIVE`。启用该类 action 时 Flowable 是强制扩展，不是 Core 可随意省略的组件。

所有 Case/Grant 必须绑定同一组不可变输入，称为 Approval operation：

| 绑定字段 | 类型 | 约束 |
| --- | --- | --- |
| `tenant_id`/`caller_id` | `id` | 申请人与执行人不得跨 tenant 或 caller |
| `principal_digest` | `digest` | 申请人/执行人的稳定 principal；自批检查和换 session 均以此为准 |
| `execution_context_digest` | `digest` | 申请时 execution 投影；用于审计和重检，不替代 principal 自批检查 |
| `authorization_scope` | AuthorizationScope | 完整 action/resource/DataScope/字段/审批/deadline/操作绑定 |
| `policy_revision`/`trust_revision`/`identity_revision`/`identity_epoch` | `revision` | 申请时看到的依据，不是执行时有效性证明 |

Approval operation 的 action 必须由当前签名 `EffectiveActionDescriptor` 判定为 `CRITICAL_APPROVAL`；声明类别为 LOCAL_WRITE 但被策略/Hook 提升的 action 同样必须走本路径。任一绑定变化都必须新建 Case；不得通过修改 Case、复用旧批准、替换 payload 或只更新显示名称继续。Approval operation 按 `omni.foundation.approval-operation.v1` 计算摘要，摘要只证明绑定相同，不证明当前仍授权。

### 9.2 ApprovalCase

| 字段 | 类型 | 约束 |
| --- | --- | --- |
| `schema` | string const | `omni.foundation.approval-case.v1` |
| `contract_version` | string const | `1.0` |
| `case_id` | `id` | 全局唯一；不可复用 |
| `approval_operation_digest` | `digest` | 9.1 ApprovalOperation 绑定摘要；Case 生命周期内不可变，不等于业务 `authorization_scope.operation_digest` |
| `binding` | `ApprovalOperation` | 9.1 完整结构化输入 |
| `approval_template_id` | `id` | 已发布模板 |
| `approval_template_revision` | `revision` | 模板版本；不可运行中替换 |
| `required_approvals` | integer | 1 或 2；双人必须来自不同有效主体 |
| `approvals` | `ApprovalDecision[]` | 0..2；无序；只追加批准/拒绝事实 |
| `max_uses` | integer const | 必须为 `1`；Contract 1.0 的 operation-bound Grant 只允许一次执行 |
| `state` | enum | `PENDING`,`PARTIALLY_APPROVED`,`APPROVED`,`REJECTED`,`CANCELLED`,`EXPIRED`,`REVOKED`,`QUARANTINED` |
| `created_at`/`updated_at` | `time` | `updated_at` 单调 |
| `expires_at` | `time` | 不得晚于创建时间加 30 天；等号即过期 |
| `case_revision` | `revision` | 每次状态/决定追加严格加一 |
| `idempotency_key` | string | 16..128 ASCII；与申请人/operation 绑定 |
| `flowable_execution_id` | string/null | 受控执行映射；不得作为授权证明 |
| `case_digest` | `digest` | 去除本字段和 `signatures` 后计算 |
| `signatures` | `jws`[] | Foundation approval key 签名 |

`ApprovalDecision` 固定字段为 `{decision_id,approver_principal_digest,approver_user_id,approver_membership_id,decision,decided_at,identity_revision,reason_code}`。`decision` 只允许 `APPROVE` 或 `REJECT`；审批人自身必须是当前有效主体，且不能是申请人。自批检查比较 `principal_digest`、user 和 membership，不能比较 session 或 ExecutionContext；同一用户换 session、换 delegation 仍不能自批。双人模板中同一 principal、同一 user 或同一 membership 通过多个角色只计一次。

Case 状态只向前推进：`PENDING → PARTIALLY_APPROVED → APPROVED` 或进入终态 `REJECTED/CANCELLED/EXPIRED/REVOKED/QUARANTINED`。乱序或重放回调不得把 `APPROVED` 回退到 `PARTIALLY_APPROVED`，不得复活已过期 Case，也不得删除既有决定。

Case 创建的幂等作用域与 10.4 一致，固定为 `(tenant_id,caller_id,operation_id,idempotency_key)`，其中 `operation_id` 为字符串常量 `APPROVAL_CASE_CREATE`。数据库唯一键、查询和重放判定必须使用完整四元组，禁止先按 `(tenant_id,idempotency_key)` 读取或返回其他 caller 的 Case。同一四元组且完整申请摘要相同返回原 Case；摘要不同返回 `409 idempotency_conflict`。不同 caller 或不同 operation_id 使用相同 key 时互不共享记录，任何错误响应都不得泄露另一 caller 的 Case 存在性。Case 创建前 Foundation 必须以 `FenceRequest.mode=APPROVAL_REQUEST` 调用 GetCurrent，保留目标签名 scope、提交完整 ApprovalOperation 并令 `approval=null`，再按 2.3 派生申请 scope、核对 `approval_request_scope_digest`，以该派生 scope 做本地 PEP。此模式只确认申请人有权提交该 Approval operation，不要求 Grant 已存在，响应的 Grant/Permit 必须为 null；申请权限不等于执行权限。直接执行同一 operation 仍必须使用 `mode=EXECUTE`，并在后续步骤提供当前 Grant 和唯一 Permit。

### 9.3 ApprovalGrant

| 字段 | 类型 | 约束 |
| --- | --- | --- |
| `schema` | string const | `omni.foundation.approval-grant.v1` |
| `contract_version` | string const | `1.0` |
| `grant_id` | `id` | 全局唯一；每次批准生成新 ID |
| `case_id`/`case_revision` | `id`/`revision` | 精确指向产生它的 Case 状态 |
| `binding` | `ApprovalOperation` | 与 Case 及本次执行逐字段一致，不得只比较 operation_digest |
| `approver_principal_digests` | `digest[]` | 1..2，按 JCS 排序去重；包含实际批准主体的稳定 principal |
| `issued_at` | `time` | Grant 签发时间 |
| `not_before` | `time` | 不得早于 `issued_at`；默认等于签发时间 |
| `expires_at` | `time` | 不得晚于 Case `expires_at`；等号即过期 |
| `max_uses` | integer const | 必须为 `1`；不得出现 `>1` 或 `1..100` 的预留范围 |
| `issued_permit_count`/`remaining_uses` | integer | `issued_permit_count` 只能为 `0` 或 `1`；`remaining_uses = 1 - issued_permit_count`，只能为 `1` 或 `0` |
| `state` | enum | `ACTIVE`,`EXHAUSTED`,`REVOKED`,`EXPIRED` |
| `policy_revision`/`trust_revision`/`identity_revision`/`identity_epoch` | `revision` | 签发时依据；执行时重新核对当前值 |
| `approval_revision` | `revision` | 每次消费/撤销严格加一 |
| `revoked_at` | `time`/null | 仅 REVOKED 非 null |
| `revocation_revision` | `revision`/null | 仅 REVOKED 非 null；与 fence 推进同事务 |
| `grant_digest` | `digest` | 去除本字段和 `signatures` 后计算 |
| `signatures` | `jws`[] | 当前 approval signing key 签名 |

Contract 1.0 的 Grant 是 operation-bound：`binding` 已把 `AuthorizationScope.operation_digest` 固定到单一 operation，因此 `max_uses` 恒为 1，每个 Grant/operation 最多签发一个 Permit，`permit_use_index` 恒为 1。不得把 `max_uses` 设为 `>1`、暴露虚假剩余次数或用同一 Grant 覆盖 operation 集合；需要多用/operation 集合的模型必须使用新 major 并定义新的 operation-set 契约，不能在本版本用 `remaining_uses` 伪装多 use。

Grant 必须精确绑定 tenant/caller、执行 principal/execution、AuthorizationScope、有效期和固定的一次 Permit 额度。不能把它转用于另一资源、action、caller、payload 或更宽的资源范围。`max_uses=1` 只表示 Foundation 侧至多消费一次，不承诺第三方 provider exactly-once。Grant 不是 bearer token；即使泄露，缺少当前 fresh 授权、精确 source 状态、ExecutionPermit 和业务消费记录也不能通过。

Grant 签发只由 Foundation 在验证签名回调并完成当前授权重检后执行。Flowable 的完成状态、审批通知、邮件、Portal 按钮、管理员“已批准”标签都不是 Grant。`state=ACTIVE` 表示尚可签发唯一 Permit；`EXHAUSTED` 只表示额度已消费、不能再签发新 Permit，不等于撤销既有 Permit。最终执行仍必须 `CRITICAL_APPROVAL` 调用 `AuthorizationFence.GetCurrent`、由本地 PEP 组合，并在副作用前取得和执行匹配的 ExecutionPermit。`REVOKED`/`EXPIRED` 在任何路径均拒绝；`EXHAUSTED` 只有在当前请求携带 binding、operation、scope 和消费后 `grant_digest` 全部匹配的未撤销/未过期 Permit 时，才允许进入该 Permit 的恢复或发送路径。

### 9.4 Grant、ExecutionPermit 与消费幂等

`AuthorizationFence.GetCurrent` 永不扣减 Grant、生成 Permit 或改变 `remaining_uses`。

首次 Permit 响应丢失时，客户端可能尚不知道服务端生成的 `permit_id`、`permit_digest` 和消费后 `grant_digest`，因而无法直接构造恢复所需的新 EXECUTE fence。为此提供只读发现命令 `POST /v1/foundation/execution-permits:discover`，请求固定为 `{schema,contract_version,request_id,grant_id,principal_digest,authorization_scope,logical_operation_digest,idempotency_key}`；HTTP `Idempotency-Key` 必须与 body 相同。`logical_operation_digest` 使用下述唯一 preimage，Foundation 按当前认证 tenant/caller/workload 重算，不接受客户端自选值。

Foundation 只校验当前 workload、principal/scope、Grant 归属和 PermitIssueRecord 的逻辑操作绑定，不消费 nonce、不扣减 Grant、不签发或修改 Permit，也不产生执行许可：

- 无匹配 Permit 时返回当前 Grant（通常仍为 ACTIVE）与 `execution_permit=null`；客户端可按正常第二次 fence 后的首次签发流程继续。
- 存在匹配 Permit 时返回消费后 Grant 与原 Permit，客户端据此获得 `grant_id/grant_digest/permit_id/permit_digest`，再取得新的 EXECUTE fence，并以原逻辑幂等身份、新 nonce 和新 fence proof 调用恢复，返回原 `ExecutionPermitResponse`。
- Grant 不存在按对象级 404 处理；同键逻辑摘要不符返回 `409 idempotency_conflict`，换键但同 operation 已有 Permit 返回 `409 permit_already_exists`。任何结果都不能绕过 EXECUTE fence 或直接发送。

`ExecutionPermitDiscoveryResponse` 固定为 `{schema,contract_version,approval_grant,execution_permit,logical_operation_digest,idempotency_key,response_digest,signatures}`，使用 approval signing key 签名。它只提供标识发现和当前事实，不包含 fence proof，也不是授权票据；发现响应本身不得替代恢复命令的当前 fence。

审批执行使用独立命令 `POST /v1/foundation/execution-permits` 签发或恢复 Permit，请求固定为：

| `ExecutionPermitRequest` 字段 | 类型 | 约束 |
| --- | --- | --- |
| `schema` | string const | `omni.foundation.execution-permit-request.v1` |
| `contract_version` | string const | `1.0` |
| `grant_id`/`grant_digest` | `id`/`digest` | 当前有效 Grant，必须与 AuthorizationScope 精确绑定；首次签发为 ACTIVE 版本，恢复为既有 Permit 对应的消费后 EXHAUSTED 版本 |
| `principal_digest`/`execution_context_digest` | `digest` | 与 fence proof 和 ApprovalOperation 一致 |
| `authorization_scope` | AuthorizationScope | 完整操作 scope；effective category 必须为 CRITICAL_APPROVAL |
| `logical_operation_digest` | `digest` | 按下段唯一 preimage 计算；服务端必须重算，不接受客户端自选值 |
| `fence_proof` | FenceResponse | 首次签发时为同一操作当前第二次 fence 完整签名响应；恢复时为新的当前 fence 完整响应，均不得只给 response digest |
| `request_id` | `request_id` | Permit 签发请求关联 |
| `nonce` | `bytes` | 16..32 随机字节；每次请求和每次重试新生成，由 `PERMIT_ISSUE` NonceStore 原子消费 |

`logical_operation_digest` 按 `omni.foundation.execution-permit-request.v1` 对唯一对象 `{schema,contract_version,tenant_id,caller_id,workload_id,grant_id,principal_digest,authorization_scope,idempotency_key}` 做 domain-separated JCS/SHA-256。`tenant_id`、`caller_id`、`workload_id` 来自当前已验证外层认证上下文，`grant_id`、`principal_digest`、`authorization_scope` 来自闭合请求体及其签名绑定，`idempotency_key` 来自与 body 一致的 HTTP `Idempotency-Key`；字段名和层级不得由实现自行改写。`grant_digest`、`execution_context_digest`、`fence_proof`、`request_id` 和 `nonce` 是物理验证或消费后状态，不进入逻辑操作摘要。这样同一逻辑 operation 在新 nonce、request_id 和当前 fence proof 下仍可恢复；任一逻辑字段改变才构成冲突。

ExecutionPermit 签发/恢复只以该 `logical_operation_digest` 判断“同一逻辑请求”，完整 HTTP body 的 Request digest 不参与该项判定。API 路由和幂等中间件必须先选择本专用策略，再执行下述 schema/认证/nonce/fence/PermitIssueRecord 流程；通用层不得因为恢复请求的新 nonce、request_id、grant_digest 或 fence_proof 改变而提前返回 `409 idempotency_conflict`。只有逻辑字段或 Idempotency-Key 变化才按冲突处理。

HTTP `Idempotency-Key` 必须稳定绑定申请人、Grant、`operation_digest` 和完整 `authorization_scope`。Foundation 在同一 primary 可串行化事务内：

1. 校验闭合 schema、认证身份并原子消费新 nonce，重算逻辑操作摘要和 `fence_proof` 的当前签名/绑定/时间窗；旧 nonce 直接拒绝。随后重检当前 principal/execution、client mapping、issuer/key、session/delegation、policy、trust、revocation、EffectiveActionDescriptor、Grant/既有 Permit 和 fence state。
2. 按 `(tenant_id,caller_id,grant_id,Idempotency-Key)` 查询 PermitIssueRecord。存在且 `logical_operation_digest` 相同，则返回原 `ExecutionPermitResponse`（含原 Permit 与消费后的 Grant），不得再次扣次；不同则返回 `409 idempotency_conflict`。新 nonce 和新 fence proof 不改变原逻辑幂等身份。
3. 无该键记录但同一 `(tenant_id,caller_id,grant_id,operation_digest)` 已有 Permit 时，返回 `409 permit_already_exists`，不能用换键签第二个 Permit。业务必须使用原 Idempotency-Key 恢复。
4. 仅在没有任何既有 Permit 且 Grant 为 ACTIVE、`remaining_uses=1` 时，原子把 `issued_permit_count` 从 0 置为 1、生成唯一 `permit_id`、至少 128 bit 的 `use_nonce` 和固定为 1 的 `permit_use_index`，把 Grant 更新为 EXHAUSTED 并增加 approval_revision。Permit 的 `grant_digest` 固定指向这个**消费后**的 Grant 版本。
5. 在同一事务保存 Permit、消费后 Grant、PermitIssueRecord 和原始 `ExecutionPermitResponse`，再提交。任一失败整体回滚，不能留下半消费记录。EXHAUSTED 只禁止后续新签发，不自动撤销刚签发且仍有效的 Permit。

`ExecutionPermitResponse` 是独立闭合对象，固定包含 `{schema,contract_version,execution_permit,approval_grant,logical_operation_digest,idempotency_key,response_digest,signatures}`，`signatures` 使用当前 approval signing key。其中 `approval_grant` 必须是消费后的 EXHAUSTED 版本，`execution_permit.grant_digest` 必须等于其 `grant_digest`；恢复响应必须逐字节返回原 Permit 和原消费后 Grant，不得把新 fence proof 写入原 Permit 或改变 permit_digest。当前 fence 只证明恢复时仍允许使用该 Permit，不产生第二个授权对象。

`ExecutionPermit`：

| 字段 | 类型 | 约束 |
| --- | --- | --- |
| `schema` | string const | `omni.foundation.execution-permit.v1` |
| `contract_version` | string const | `1.0` |
| `permit_id` | `id` | 全局唯一，同时作为 provider 幂等键（provider 支持时） |
| `grant_id`/`grant_digest` | `id`/`digest` | 产生该 Permit 的 Grant 精确引用；digest 固定为签发事务提交后的 EXHAUSTED Grant 版本，不是消费前 ACTIVE 版本 |
| `binding` | ApprovalOperation | 与 Grant、fence proof、AuthorizationScope 逐字段一致 |
| `permit_use_index` | integer const | 固定为 `1`；Contract 1.0 不允许其他值 |
| `max_uses` | integer const | 固定为 `1`；与 Grant 及 Case 一致 |
| `use_nonce` | `bytes` | 16..32 随机字节；全局唯一，重复登记拒绝 |
| `issued_at`/`not_before` | `time` | 签发时间；`not_before` 默认等于 `issued_at` |
| `expires_at` | `time` | 不得晚于 Grant 到期，且最多为 `issued_at + 5000ms` |
| `fence_epoch`/`fence_state_digest` | `revision`/`digest` | 绑定签发所依据的当前 fence 状态 |
| `fence_response_digest` | `digest` | 绑定本次 `fence_proof` 的响应摘要 |
| `permit_digest` | `digest` | 去除本字段和 `signatures` 后计算 |
| `signatures` | `jws`[] | 当前 approval signing key 签名 |

ExecutionPermit 不序列化 `scope_digest`。该值只能由 SDK 从 `binding.authorization_scope` 按 `omni.foundation.authorization-scope.v1` 重算，作为本地比较值；闭合 ExecutionPermit 中出现额外 `scope_digest` 字段必须拒绝，不得由业务自报或信任传输副本。

Permit 不是 bearer token，不可转让或复用为普通调用凭证。业务必须通过 `PermitConsumptionStore` 在同一业务事务中完成：

| `PermitConsumption` 字段 | 类型 | 约束 |
| --- | --- | --- |
| `permit_id`/`permit_digest` | `id`/`digest` | 全局唯一；重复 Permit 登记拒绝 |
| `tenant_id`/`caller_id` | `id` | 与 Grant、业务记录一致 |
| `operation_digest` | `digest` | 与 Permit binding 精确一致 |
| `consumption_state` | enum | `REGISTERED`,`SEND_STARTED`,`SENT`,`OUTCOME_UNKNOWN` |
| `business_outcome` | enum/null | `SUCCEEDED`,`FAILED`,`UNKNOWN`；REGISTERED/SEND_STARTED 为 null，SENT 只能是 SUCCEEDED/FAILED，OUTCOME_UNKNOWN 只能是 UNKNOWN |
| `outbox_event_id` | `id` | 与消费登记同事务的 outbox 事件 |
| `send_owner_id` | `id`/null | CAS 进入 SEND_STARTED 时绑定的唯一发送 owner；REGISTERED 为 null |
| `send_attempt_count` | integer | 传输尝试计数，初始为 0；只用于指标和预算，不是 Grant 使用次数 |
| `registered_at`/`send_started_at`/`outcome_recorded_at` | `time`/null | 状态迁移时间；尚无对应状态时为 null |

发送约束：

- 同一未发送操作（未进入 `SEND_STARTED`、未过期、仍能通过当前 fresh 重检且没有撤销）可以沿用原 Permit；不得为它重新申请 Permit 或再次消耗 Grant。业务丢失 Permit 时只能按原幂等键恢复或查询，不能换键重签。
- 一个 Permit 只有一个逻辑发送流程。处于 `REGISTERED` 时，候选执行器可以竞争接管，但必须在同一持久事务中以 CAS 从 `REGISTERED` 迁移到 `SEND_STARTED` 并写入唯一 `send_owner_id`；只有 CAS winner 成为发送 owner，其他候选必须停止且不得发送。进入 `SEND_STARTED` 后 owner 固定，重复 Permit、另一个 Pod、owner 变化和进程重启后的新 owner 均不得接管该逻辑发送流程，只能按原 `permit_id` 查询/对账。
- `SEND_STARTED` 后只能进入 `SENT` 或 `OUTCOME_UNKNOWN`。provider 明确返回成功或明确业务失败都表示该次物理发送已经完成，统一进入 `SENT`，分别把独立 `business_outcome` 记为 `SUCCEEDED` 或 `FAILED`；只有无法判定实际结果时才进入 `OUTCOME_UNKNOWN` 并记 `UNKNOWN`。不得把 SUCCEEDED/FAILED 私增为 `consumption_state`。已 `SENT` 或 `OUTCOME_UNKNOWN` 的同一操作不得申请新 Permit、不得换 `permit_id` 重发；只能按 provider 事实对账。
- “单逻辑发送流程”与“物理传输尝试”分开计量。只有 provider 的合同和本次实际响应都证明其按同一 `permit_id` 去重时，同一 `send_owner_id` 才可在同一 `SEND_STARTED` 流程内做有界同键传输重试；重试必须保持相同 permit、payload、operation 和 owner，并受原 deadline 与固定尝试预算约束，不增加 Grant 消费。无该幂等能力的 provider 禁止自动二次发送，超时立即记为 `OUTCOME_UNKNOWN`。进程重启或 owner 变化后不得直接重试，必须先通过 provider 按 `permit_id` 对账；无法确认时保持 `OUTCOME_UNKNOWN`。`max_uses=1` 不宣称第三方 exactly-once。
- 进程崩溃、outbox 重放和 Permit 过期均不得自动恢复为新的 Permit；宁可作废等待人工/业务对账，也不能消耗额外 Grant use。

Grant 撤销与 `fence_epoch`/`fence_state_digest` 推进同事务提交。撤销后新的 fresh 请求立即看到 `REVOKED`；已签发但未进入 `SEND_STARTED` 的 Permit 不得再发送；已 `SEND_STARTED`/`OUTCOME_UNKNOWN` 的只能对账。撤销不删除历史 Permit、消费记录、Case 或审计。

### 9.5 签名回调与 inbox

| `ApprovalCallback` 字段 | 类型 | 约束 |
| --- | --- | --- |
| `schema` | string const | `omni.foundation.approval-callback.v1` |
| `contract_version` | string const | `1.0` |
| `callback_id` | `id` | 来源内唯一；重放保留原 ID |
| `source` | `uri` | 已注册 Flowable 回调来源 |
| `sequence` | `revision` | 单一 aggregate 内连续递增 |
| `flowable_execution_id` | string | 与 Case 映射精确一致 |
| `task_id` | string | 受控模板任务 ID；不得来自客户端 |
| `case_id`/`case_revision` | `id`/`revision` | 期望的 Case 位置，防止过期覆盖 |
| `command` | enum | `APPROVE`,`REJECT`,`CANCEL`,`EXPIRE` |
| `approver_principal_digest` | `digest` | 实际审批主体的稳定 principal；系统命令可为 Foundation 内部 principal |
| `approver_user_id` | `id`/null | 人工 END_USER 审批必填；系统命令可为 null |
| `approver_membership_id` | `id`/null | 人工审批必填 |
| `occurred_at` | `time` | 流程事实发生时间 |
| `reason_code` | string | 稳定低敏枚举；自由文本不进入授权 |
| `callback_digest` | `digest` | 去除本字段与 `signatures` 后计算 |
| `signatures` | `jws`[] | 当前 approval callback key 签名，禁止 bearer secret |

回调处理器先验签并校验 source/issuer/audience/用途、执行实例映射、Case 和 `case_revision`，再按 `(source,flowable_execution_id,callback_id)` 与 `(source,flowable_execution_id,sequence)` 写入 inbox。重复回调返回同一处理结果，不重复追加决定或 Grant；同 ID 不同 digest、同 sequence 不同事件、乱序回退或跨 Case 复用进入隔离/告警。

每次 `APPROVE` 回调都必须重新读取当前申请人、审批人的 stable principal、membership、编译后策略、session、policy、trust、revocation、operation digest 和 Case 状态；不得读取角色 hint。任何一项不再满足当前规则时，不签发 Grant，并将 Case 标记为拒绝、失效或隔离。申请人自批检查使用 principal/user/membership，换 session 不能绕过。审批后权限撤回的未决 Case 必须失败；已发 Grant 由撤销或当前 fresh 检查拒绝。

回调处理不得记录原始 token、cookie 或 Flowable 认证 secret；只保留签名 key ID、来源、序号、摘要和稳定原因码。回调完成只更新 Foundation Case/Grant 事实，不直接向业务发送“可以执行”。

## 10. HTTP API、错误、幂等与游标

### 10.1 API 面与路径

所有路径以 `/v1` 开头，JSON 使用 `application/json`，错误使用 `application/problem+json`。内部调用携带第 5 章 Context Envelope；管理/BFF 调用使用当前 BFF session 和 workload 身份，不把浏览器 token 直接作为 Foundation 内部 Envelope。响应必须带 `X-Request-Id` 与 `X-Contract-Version`。

| 能力 | Method + Path | 调用方/认证 | 语义 |
| --- | --- | --- | --- |
| capabilities | `GET /v1/foundation/capabilities` | 公开、无 tenant 数据 | 返回 Contract major/minor、feature、算法、上限和错误 schema 版本 |
| bootstrap | `POST /v1/foundation/bootstrap` | 已认证 workload + 预置 trust pin | 返回 TrustBundle/root rotation、初始 SnapshotHead 与内容、attestation、SDK 最低版本；根必须匹配预置 pin |
| Manifest 提交 | `POST /v1/foundation/manifests` | workload + publisher 权限 | 提交不可变 revision；同 digest 幂等 |
| Manifest head | `GET /v1/foundation/manifests/{publisher_id}/{module_id}/head` | workload | 返回 accepted/active/disabled/revoked 位置与 `manifest_digest` |
| Manifest revision | `GET /v1/foundation/manifests/{publisher_id}/{module_id}/revisions/{revision}` | workload | 按 revision 或 `If-None-Match` digest 取不可变内容 |
| Manifest 激活/撤销 | `POST /v1/foundation/manifests/{publisher_id}/{module_id}:activate`、`:revoke` | 管理权限 | CAS 变更生命周期；撤销向每个受影响 scope 追加 `Revocation(MANIFEST)` 投影，并与 policy head/tombstone、fence epoch/state digest 同事务 |
| Workload registration | `POST /v1/foundation/workload-registrations`、`GET /v1/foundation/workload-registrations/{workload_id}` | workload + publisher/Foundation 管理权限 | 接受不可变 `WorkloadRegistrationDescriptor`；读取当前 `RegistrationFacts` 状态。首次 registration revision 分配仍为 UNCOVERED |
| snapshot head | `GET /v1/foundation/sync/head?scope_type=&tenant_id=&caller_id=` | SDK workload | 返回当前 `SnapshotHead`；不返回过期 attestation |
| snapshot 下载 | `GET /v1/foundation/sync/snapshots/{snapshot_id}` | SDK workload | 返回不可变 `SnapshotContent`；校验 scope 与 head |
| snapshot attestation | `POST /v1/foundation/sync/attestations` | SDK workload | 每次请求新签的完整快照 `PolicyAttestation`；body 为完整 AttestationRequest，包含 `snapshot_id,workload_id,request_id,nonce,known_content_digest`，不含 `request_digest`；不用于 fence |
| revocation 页 | `GET /v1/foundation/sync/revocations?cursor=&limit=` | SDK workload | 连续撤销事实；gap 时返回可重放范围，不能跳过 |
| `AuthorizationFence.GetCurrent` | `POST /v1/foundation/fence:get-current` | SDK workload | 第 8 章同一 primary 的完整 PolicyBundle/FenceAttestation/trust/exact identity facts/RegistrationFacts/revocations/Grant/Permit；不缓存、不返回 effect/决策票据 |
| Case 创建/查询 | `POST /v1/foundation/approval-cases`、`GET /v1/foundation/approval-cases/{case_id}` | 业务 SDK/审批管理员 | 创建绑定 operation 的异步 Case |
| Grant 查询 | `GET /v1/foundation/approval-grants/{grant_id}` | 业务 SDK | 返回当前 Grant 状态、`remaining_uses`（只能为 1 或 0）与绑定摘要 |
| Grant 撤销 | `POST /v1/foundation/approval-grants/{grant_id}:revoke` | 管理权限 | 追加撤销并推进 fence |
| ExecutionPermit 签发/恢复 | `POST /v1/foundation/execution-permits` | 业务 SDK | 稳定 Idempotency-Key + logical_operation_digest + 新 nonce/当前 fence proof；首次原子消费并返回 ExecutionPermitResponse（Permit+消费后 Grant），丢响应后按原逻辑幂等身份返回原响应，不再次扣次 |
| ExecutionPermit 标识发现 | `POST /v1/foundation/execution-permits:discover` | 业务 SDK | 只读；按 grant + 原逻辑幂等身份返回当前 Grant 与可选原 Permit，供响应丢失后取得四项恢复引用；不扣次、不签发、不替代新 EXECUTE fence |
| ExecutionPermit 查询 | `GET /v1/foundation/execution-permits/{permit_id}` | 业务 SDK | 只读返回 Permit 与 Foundation 签发事实，不触发发送或二次扣次 |
| 审批回调 | `POST /v1/foundation/approval-callbacks` | Flowable 签名来源 | 验签、inbox 去重、当前授权重检 |
| 审计接入 | `POST /v1/foundation/audit/events` | 业务 workload | 持久追加/异步投影；不替代安全审计落盘 |
| Usage 接入 | `POST /v1/foundation/usage/records` | 业务 workload | 追加计量事实；meter 由业务声明 |
| 审计/Usage 游标 | `GET /v1/foundation/audit/events?cursor=`、`GET /v1/foundation/usage/records?cursor=` | 审计/对账权限 | 按 source/aggregate 连续读取 |
| replay | `POST /v1/foundation/audit/replay-requests` | 审计管理员 | 请求补齐指定 source/sequence 范围；不修改历史 |
| session 撤销 | `POST /v1/foundation/sessions/{session_id}:revoke` | BFF/管理权限 | 推进 session epoch/revision 与 fence |
| delegation 创建/撤销 | `POST /v1/foundation/delegations`、`POST /v1/foundation/delegations/{delegation_id}:revoke` | workload/授权管理 | 只允许子集、缩短有效期和当前撤销 |

`GET /v1/foundation/capabilities` 不得返回任何 tenant、用户、key、策略或数据库细节；其输出不能替代 bootstrap。bootstrap 未完成、snapshot 无有效 attestation、Manifest 当前 digest 未被接受或任何 trust/revocation 验证失败时，实例不得 ready。

上表中的 Case、Grant、ExecutionPermit 和审批回调端点属于完整 v1 OA 扩展；Contract 1.0 冻结其线协议不代表 Core 1.0 已暴露可用端点或可激活 `CRITICAL_APPROVAL`。Core 1.0 必须在 Manifest 审核/激活和 readiness 中按 required feature/capability 拒绝未部署的审批能力，不得以 schema 存在为由放行。

### 10.2 公共请求头、响应头与并发

| Header | 方向 | 约束 |
| --- | --- | --- |
| `X-Request-Id` | 请求/响应 | 客户端可提供 `request_id`；服务端必须回显最终值 |
| `Idempotency-Key` | 请求 | 所有改变状态的命令必填；见 10.4 |
| `If-Match` | 请求 | 管理对象 CAS；值为带引号的当前 revision/digest；不匹配返回 409 |
| `If-None-Match` | 请求 | 不可变内容可返回 304；不得把 304 当成授权成功 |
| `X-Contract-Version` | 响应 | 本文要求的 `1.0` |
| `X-Revision` | 响应 | 当前对象/查询快照 revision；不得从响应缓存推断授权 |
| `Idempotency-Replayed` | 响应 | 原响应重放时为 `true` |
| `Cache-Control` | 响应 | bootstrap、fence、attestation、approval、execution-permit、session/delegation 为 `no-store`；不可变内容可按 digest 缓存 |

管理写入必须使用当前 revision 做 CAS；冲突返回 409，不做最后写入覆盖。`If-Match` 与 `Idempotency-Key` 同时存在时，先校验幂等键和原响应，再校验当前 revision；原响应重放不能被“当前 revision 已变化”改写为成功或失败。

### 10.3 RFC 9457 错误

| 字段 | 类型 | 约束 |
| --- | --- | --- |
| `type` | `uri` | 固定 `urn:omni:error:foundation:<error_code>` |
| `title` | string | 稳定、简短、无敏感细节 |
| `status` | integer | 400..599，必须与 HTTP 状态一致 |
| `detail` | string | 安全的人类可读说明；不得含策略原文、SQL、token、tenant 存在性 |
| `instance` | `uri` | 请求路径或受控关联，禁止含 query secret |
| `contract_version` | string const | `1.0` |
| `error_code` | string | 稳定枚举，见下表；客户端按码而非 title 分支 |
| `request_id` | `request_id` | 与响应头一致 |
| `retryable` | boolean | 仅表示原请求可在相同语义和幂等键下重试 |
| `revision` | `revision`/null | 若错误涉及当前权威对象，给出该对象 revision；否则 null |
| `retry_after_ms` | `duration_ms`/null | 仅 retryable 或限流时给出 |
| `outcome_unknown` | boolean | 仅非幂等副作用结果不确定时为 true |

| `error_code` | HTTP | 语义与 retryable |
| --- | --- | --- |
| `invalid_request` | 400 | schema/字段非法；不可重试 |
| `invalid_urn` | 400 | URN 非 canonical；不可重试 |
| `invalid_cursor` | 400 | 游标畸形/签名失败；不可重试 |
| `cursor_binding_mismatch` | 400 | tenant/filter/authorization 不匹配；不可重试 |
| `context_mismatch` | 400 | hint 与认证事实不一致；不可重试 |
| `unauthenticated` | 401 | 无有效认证；不可重试 |
| `forbidden` | 403 | 仅用于非对象级操作、集合操作或已明确知道存在的管理操作；不可重试 |
| `approval_required` | 403 | 对已确认可见的对象或非对象级操作缺少当前 Grant；不可重试 |
| `grant_invalid` | 403 | Grant 过期、撤销、耗尽或绑定不符；不可重试 |
| `not_found` | 404 | 不存在与无权访问统一响应；不可重试 |
| `cursor_stale` | 410 | 游标对应 revision/授权已不可继续；从新游标重查 |
| `revision_conflict` | 409 | CAS/同 revision 不同 digest；可重读后重试 |
| `idempotency_conflict` | 409 | 同键不同请求摘要；不可重试 |
| `idempotency_in_progress` | 409 | 原请求处理中；可延迟重试 |
| `snapshot_stale` | 409 | `age>=max_stale` 或 `valid_until` 到界；刷新后可重试 |
| `revocation_gap` | 409 | 撤销/事件缺口；补齐前不可重试 |
| `integrity_error` | 409 | 签名、digest、scope 或单调性失败；不可重试 |
| `rate_limited` | 429 | 有界限流；按 `retry_after_ms` 重试 |
| `fence_unavailable` | 503 | primary 不可达/超时；不可用缓存替代 |
| `unavailable` | 503 | 暂时不可用；仅幂等请求可重试 |
| `outcome_unknown` | 503 | 可能已提交但结果未知；不得自动重试新副作用 |
| `internal` | 500 | 未分类内部错误；不得重试非幂等副作用 |

对象级读取、写入、删除和逐条访问必须遵循统一不可区分规则：

- “存在但无权”、“真实不存在”和“其他 tenant 中存在”都返回同一 `404 not_found`，使用同一响应体 schema、同一固定 `detail`、`revision:null`、`retry_after_ms:null`、`outcome_unknown:false`，不得携带资源类型、owner、ACL、角色、策略或其他存在性提示。
- 这类请求必须经过同一 tenant-scoped 查询/授权路径和统一的 not-found 响应处理；不得为“不存在”早退，也不得通过可测的长度差异、不同 header、异常堆栈或显著不同的处理路径形成 oracle。无法证明等价的实现必须按最坏情况统一处理和延迟。
- `403 forbidden` 只用于不绑定具体对象的管理操作、集合级操作，或在调用方已通过独立授权明确知道对象存在的管理场景。对象级审批要求只有在对象可见性已经按同一规则确认后才能返回 `approval_required`；否则统一 404。
- `error_code`、`type`、`title`、`detail`、`retryable` 和 `revision` 都不得区分对象级“无权/不存在/跨 tenant”；内部审计可记录真实原因，但不进入外部响应。

### 10.4 幂等键、摘要与原响应重放

`Idempotency-Key` 为 16..128 个 ASCII 字符，仅允许 `[A-Za-z0-9._~-]`。幂等作用域为 `(tenant_id,caller_id,operation_id,idempotency_key)`；跨 tenant/caller 绝不共享记录。请求摘要按第 1 章 `Request` domain 计算，至少包含规范化 method/path/query、语义 header 白名单、body 原始字节摘要和 action。

本节通用 Request digest 规则不适用于 ExecutionPermit 签发/恢复及其只读 discover。前者唯一使用 9.4 的 `logical_operation_digest`，专用处理器必须先于通用“同键不同 body 摘要”判定；恢复时物理字段变化不得被通用层拒绝。discover 是只读标识查询，不创建幂等写记录、不重放写命令结果、不消费 nonce，重试只能重新读取同一逻辑操作的当前事实，不能触发 Permit 签发或执行。其他 API 继续严格适用以下通用规则。

处理规则：

1. 首次请求在业务事务中写幂等记录、结果引用和源 outbox；记录与副作用状态同事务提交。
2. 同键、同摘要的重试返回原 HTTP status、原响应体、原关键 header，并加 `Idempotency-Replayed: true`；不得重新执行副作用或重新生成 Grant/审核决定。
3. 同键、不同摘要返回 `409 idempotency_conflict`；不得覆盖或删除原记录。
4. 原请求仍在处理时返回 `409 idempotency_in_progress`，可带 `retry_after_ms`；客户端不得改用新键并发执行同一副作用。
5. 幂等记录至少保留最大客户端/跨系统重试窗口加 24 小时；审批、Grant、ExecutionPermit 和恢复相关记录至少保留到对象终态加 30 天。

网络在服务端提交后中断时，服务端不得伪造“未发生”。若无法确定是否已提交，返回 `outcome_unknown:true`；客户端只能使用原幂等键查询/重试，或用对账接口确认，不能换键重发。已确定的错误（如 schema 拒绝）也必须作为该键的终态结果重放。

### 10.5 游标、分页与防 oracle

游标必须是不透明、服务端认证的字符串，建议为加密或 MAC 后的 base64url，长度 16..1024 字节。游标至少绑定：tenant_id、caller_id（如适用）、operation/filter digest、授权上下文摘要、snapshot/head revision、排序键、过期时间和查询版本。禁止把原始 tenant、资源 ID、SQL 偏移或可猜测的行号直接放进游标。

| 规则 | 要求 |
| --- | --- |
| 页大小 | `1..200`；服务端可降低，不得按客户端要求无限放大 |
| 首屏 | 无游标；在单一一致快照上计算总数/页 |
| 后续页 | 必须使用同一 filter、授权摘要和 revision；不得静默切换 head |
| 授权变化 | 返回 `cursor_stale`，要求从首屏重新查询；不得把新旧授权结果拼接 |
| 过期/伪造 | 过期返回 `cursor_stale`；畸形或签名失败返回 `invalid_cursor` |
| 跨 tenant/filter | 返回 `cursor_binding_mismatch`，不得泄露原游标其他上下文 |
| 末页 | `next_cursor` 为 null；不得用空页暗示“无权限”或“无数据” |

`DataScope` 必须在分页和 `total` 之前编译；计数、聚合、导出与逐条读取使用同一范围。无权访问的单个资源、其他 tenant 的单个资源与不存在资源返回同一 `404 not_found` 和同一错误 profile；列表不返回被拒绝条目的数量、存在性或稳定 ID。`403` 只按 10.3 的非对象级/集合/已知管理例外使用。游标不能用于绕过当前授权，也不能缓存为永久查询链接。

### 10.6 结果未知与对账

对产生外部副作用的请求，网络超时、连接重置、代理 502/504 或进程在提交后崩溃都可能属于 `outcome_unknown`。此类响应不是“确定失败”，也不是“可以重试成功”；客户端必须保留原幂等键、operation digest、`permit_id`/最终发送事实或审批绑定，通过查询或对账确认结果。已进入 `SEND_STARTED` 的操作不能通过申请新 Permit 或换幂等键重发。

对账只能根据源系统事实更新业务记录；不得反向修改 Foundation 的策略、撤销、Grant 或审计历史。确认已发生时不得再次产生副作用；确认未发生时才能在同一授权和幂等约束下重试。确认时间超过 `valid_until`、Grant 到期或撤销生效时，保持未知/拒绝，不能复活授权。

## 11. CloudEvents、AuditRecord 与 UsageRecord

### 11.1 CloudEvents 1.0 线格式

审计、Usage 和授权失效提示使用 CloudEvents 1.0 结构化模式。事件只描述已提交事实，不是命令，也不是授权证明。

| 属性 | 类型 | 约束 |
| --- | --- | --- |
| `specversion` | string const | `1.0` |
| `id` | string | 来源内唯一；重放保留原值 |
| `source` | `uri` | 产生事实的服务身份；不得是客户端自报 |
| `type` | string | reverse-DNS 且带主版本，例如 `com.omniagent.foundation.audit.recorded.v1` |
| `subject` | string | 业务对象或记录 ID；不得承载 secret |
| `time` | `time` | 事实发生时间 |
| `datacontenttype` | string const | `application/json` |
| `dataschema` | `uri` | 对应 schema 的绝对 URI；必须与 `type` 主版本一致 |
| `data` | object | `AuditRecord`、`UsageRecord` 或明确的失效提示 |
| `omnitenant` | `id` | tenant 边界；全局事实省略该属性，禁止空字符串或 null |
| `omnicaller` | `id` | caller 边界；不适用时省略该属性 |
| `omniaggregateid` | string | 单 aggregate 身份；与 source 共同确定序列 |
| `omnisequence` | `revision` string | 该 aggregate 内连续序列，从 `"1"` 开始 |
| `omniprevioussequence` | `revision` string | 首条省略；其他必须等于前一条 `omnisequence` |
| `omnisourceposition` | `revision` string | 来源流位置，单调；用于 inbox 游标和对账 |
| `omniproducer` | `id` | 已注册 producer；不等于 workload 私钥身份 |
| `omnisignature` | `jws` | 对去除本属性后的 event JCS body 以 `omni.foundation.cloud-event.v1` 签名；生产审计必须存在 |

`dataschema`、`type` 和 `source` 必须同时验证；不能只凭 `type` 字符串分派处理器。事件 extension 名不得与核心 CloudEvents 属性冲突，未知 critical extension 使事件不可投影。

### 11.2 顺序、至少一次、outbox/inbox 与 gap

每个 `(source,aggregate_id)` 的 `omnisequence` 连续递增；同一来源的不同 aggregate 不保证相对顺序，也不存在跨 tenant 的全局顺序。`omnisourceposition` 用于来源流游标，但仍不能推导跨 aggregate 的业务顺序。

投递语义为 at-least-once：

1. 源事实与 outbox 在同一数据库事务提交；outbox 包含完整事件字节、aggregate 序列和稳定事件 ID。
2. dispatcher 以租约和 fencing 领取；发送成功后在事务内推进位置。租约到期只允许新 owner 接管，旧 owner 的发送结果和游标写入必须被 fence。
3. 接收方按 `(source,id)` 和 `(source,aggregate_id,omnisequence)` 去重；事件数据 digest 一并保存。
4. 重复事件且 digest 相同，幂等忽略；同 ID/同 sequence 不同 digest、`omniprevioussequence` 不衔接、scope 冲突或签名无效，进入隔离/告警，不覆盖已有投影。
5. 投影更新、inbox 记录和 `omnisourceposition` 游标在同一事务提交；重复投递不得产生第二次业务效果。
6. 发现 `omnisequence > expected` 时标记该 aggregate gap，暂停该 aggregate 的后续投影和依赖它的授权失效处理，请求 replay；不得把后续事件当作连续历史。

replay 重新发送原始 `id`、`source`、`omnisequence`、`omnisourceposition` 和同一 `data`；不得生成新事件假装补齐。replay 不绕过签名、inbox 去重或当前 schema 校验。事件丢失、outbox 删除、inbox 游标回退都不能通过“从最新快照重算一切”静默修复，必须有可审计的 replay 结果。

授权失效事件只是提示。收到事件后 SDK 可以提前刷新，但 fresh/审批动作仍从 primary 读取；没有收到事件不会放宽本地动作的 `max_stale`/`valid_until`，也不会阻止持久化最高水位防护。

### 11.3 AuditRecord

| 字段 | 类型 | 约束 |
| --- | --- | --- |
| `schema` | string const | `omni.foundation.audit-record.v1` |
| `contract_version` | string const | `1.0` |
| `audit_id` | `id` | producer 内唯一；与 CloudEvents `id` 一致 |
| `source_id` | `id` | 已注册 producer |
| `source_position` | `revision` | 来源流位置，与事件一致 |
| `aggregate_type` | string | 低基数通用类型，如 `REQUEST`,`APPROVAL`,`SYNC`；无 AI 领域分支 |
| `aggregate_id` | string | 单聚合 ID；不得是拼接权限字符串 |
| `sequence` | `revision` | aggregate 内连续序列 |
| `occurred_at`/`recorded_at` | `time` | 事实发生与源持久化时间 |
| `tenant_id`/`caller_id` | `id`/null | 有 tenant/caller 边界时必填；公开无主体事实可为 null |
| `principal_digest` | `digest`/null | 稳定执行主体；无 actor 为 null，不能伪造用户 |
| `execution_context_digest` | `digest`/null | 当前 session/delegation 投影摘要；无 actor 为 null |
| `request_id`/`trace_id` | `request_id`/string | 关联请求与 W3C trace；不参与授权 |
| `action` | action URN/null | 受保护动作；无 action 的控制面事件可为 null |
| `resource_type` | resource type URN/null | 通用资源类型；实例只给 digest |
| `resource_instance_digest` | `digest`/null | 敏感实例标识的不可逆摘要 |
| `effect` | enum/null | 本地 PEP 产生的 `ALLOW`,`DENY`,`APPROVAL_REQUIRED`；不适用为 null，不能记录远程 fence effect |
| `result` | enum | `SUCCESS`,`DENIED`,`FAILED`,`OUTCOME_UNKNOWN` |
| `reason_code` | string | 稳定低敏原因码，禁止自由文本承载秘密 |
| `policy_revision`/`trust_revision`/`identity_revision` | `revision`/null | 决策依据；不适用为 null |
| `fence_epoch` | `revision`/null | fresh/审批决策的 fence；普通本地事件可为 null |
| `approval_grant_digest` | `digest`/null | 使用 Grant 时绑定；无审批为 null |
| `execution_permit_digest` | `digest`/null | 使用 ExecutionPermit 时绑定；没有为 null |
| `attributes` | object | 允许列表字段；最多 64 项，值只允许 string/number/boolean/time |
| `redaction_profile` | string | 已发布脱敏 profile ID/版本 |
| `record_digest` | `digest` | 去除本字段和 `signatures` 后计算 |
| `signatures` | `jws`[] | 源 producer 签名；生产安全审计必须可验证 |

`audit_id` 与 CloudEvents `id`、`sequence` 与 `omnisequence`、`source_position` 与 `omnisourceposition` 必须一致。审计记录不得包含 prompt、文档正文、模型响应、完整请求体、原始 token、cookie、API Key、provider secret、私钥或可逆资源敏感值；需要关联时只使用 digest。

### 11.4 UsageRecord 与 meter 边界

| 字段 | 类型 | 约束 |
| --- | --- | --- |
| `schema` | string const | `omni.foundation.usage-record.v1` |
| `contract_version` | string const | `1.0` |
| `usage_id` | `id` | producer 内唯一；与 CloudEvents `id` 一致 |
| `source_id`/`source_position` | `id`/`revision` | 来源与流位置 |
| `aggregate_type`/`aggregate_id`/`sequence` | string/string/`revision` | 与 CloudEvents aggregate 一致 |
| `occurred_at`/`recorded_at` | `time` | 实际发生与源记录时间 |
| `tenant_id`/`caller_id` | `id` | 计量归因边界 |
| `principal_digest` | `digest`/null | 稳定执行主体摘要；用于成本归因 |
| `meter` | meter URN | 已注册 namespace；Foundation 不解释业务单位 |
| `unit` | string | 1..64 ASCII；展示单位，不内置 token/GPU/Agent 等语义 |
| `value_type` | enum | `INTEGER` 或 `DECIMAL_STRING` |
| `value` | string | CHARGE/REVERSAL 非负；ADJUSTMENT 非零可正负；禁止指数/NaN/Infinity；按 record_kind 校验下节符号 |
| `dimensions` | object | 键为已声明低基数维度，值 string；最多 16 项，不得含高基数资源/payload |
| `record_kind` | enum | `CHARGE`,`REVERSAL`,`ADJUSTMENT` |
| `corrects_usage_id` | `id`/null | REVERSAL/ADJUSTMENT 必填，CHARGE 必须为 null |
| `correction_reason_code` | string/null | REVERSAL/ADJUSTMENT 必填；稳定低敏枚举，CHARGE 必须为 null |
| `correction_scope` | object/null | 更正范围 `{meter,unit,dimensions_digest}`；REVERSAL/ADJUSTMENT 必填且必须等于原记录范围 |
| `idempotency_key` | string | producer 内稳定；同一 usage 重试不重复计量 |
| `record_digest` | `digest` | 去除本字段和 `signatures` 后计算 |
| `signatures` | `jws`[] | 源 producer 签名 |

meter 的 namespace 必须归 producer/publisher，名称、单位和聚合方式由已接受 Manifest 声明。数值必须用 canonical 十进制字符串并做任意精度比较：`INTEGER` 匹配 `^(0|[1-9][0-9]*)$` 或 `^-(0|[1-9][0-9]*)$`，`DECIMAL_STRING` 匹配 `^(0|[1-9][0-9]*)(\.[0-9]{1,18})?$` 或 `^-(0|[1-9][0-9]*)(\.[0-9]{1,18})?$`，再按 record_kind 收紧。零只能写作 `0`，禁止 `-0`。

record_kind 的符号和投影语义固定为：

| `record_kind` | `value` 约束 | 投影与引用 |
| --- | --- | --- |
| `CHARGE` | 必须 `>= 0`；零值只产生零贡献 | 正向计入；`corrects_usage_id`/`correction_reason_code`/`correction_scope` 必须为 null |
| `REVERSAL` | 必须 `> 0`，表示被冲销的绝对量 | 投影减去 `abs(value)`；`corrects_usage_id` 必须引用同 tenant/caller/source 的原 `CHARGE`，累计 REVERSAL 绝对值不得超过原 CHARGE；更正范围和单位必须与原记录一致，禁止跨 tenant/source |
| `ADJUSTMENT` | 必须非零，可正可负 | 投影按原符号相加；`corrects_usage_id` 必须引用同 tenant/caller/source 的原 CHARGE 或先前 ADJUSTMENT，并携带 reason 和精确 correction_scope；被引用记录的 `source_position` 必须严格小于本次记录，防止后向引用和循环，且不得跨 meter/unit/维度 |

超出原 CHARGE 的冲销不得拆成超量 REVERSAL，只能追加带原因和范围的 ADJUSTMENT。`correction_scope.dimensions_digest` 按 `omni.foundation.usage-dimensions.v1` 对原始记录 `dimensions` 计算。重复更正按 `(source_id,usage_id)` 和 idempotency key 去重；同 ID 不同内容隔离。Foundation 可校验 URN、注册状态、值类型、范围、序列和重复，但不判断“token”“embedding”“GPU 秒”或 Agent 步骤的业务含义，也不据此生成未声明价目。

Usage 更正只追加 `REVERSAL`/`ADJUSTMENT`，不得改写原记录。REVERSAL 只能指向 CHARGE；ADJUSTMENT 可形成 `CHARGE→ADJUSTMENT→ADJUSTMENT` 的追加更正链，每一环都按上述来源、范围和严格递增位置校验。迟到记录保留实际发生时间；同一 `(source_id,usage_id)` 不同内容进入隔离。OTel metric、日志和 span 不是 UsageRecord，不能作为计费事实。

### 11.5 脱敏与保留

审计与 Usage 使用字段允许列表，不依赖事后正则删除。`redaction_profile` 必须可追溯发布版本；新增字段默认不进入记录，只有审核后才允许。tenant/caller/action/result 等低基数标签可用于指标，用户、session、delegation、资源实例、request、trace 和 Envelope digest 不得作为 Prometheus 高基数标签。

安全审计必须在副作用或敏感数据释放前证明源持久化成功；中央投递失败只会增加投影 lag，源 outbox 在容量阈值内积压。不能通过删除审计换可用性。合规删除采用最小化/加密擦除并保留无敏感内容的完整性证明，不修改已导出的账务或审批历史。

## 12. 版本、兼容矩阵与滚动升级

### 12.1 版本类型与兼容规则

`contract_version` 是 `major.minor` 两个无前导零十进制整数，Contract 1.0 即 `"1.0"`。它不包含 patch，不由 Platform、SDK 包版本推导；Platform、Python SDK、TypeScript SDK、Portal Shell 和 Conformance Kit 各自使用 SemVer，独立发布。

| 字段 | 类型 | 语义 |
| --- | --- | --- |
| `contract_version` | string | 线协议 major.minor；本文为 `1.0` |
| `required_features` | string[] | 读者必须实现的功能名；缺一项即拒绝 |
| `min_reader_minor` | integer | 同 major 下最低读者 minor；低版本不得解释 |
| `package_version` | SemVer string | 部署包版本；不进入 wire digest 的兼容判断 |
| `manifest_revision`/策略 revision | `revision` | 内容代际；与协议版本正交 |

同一 major 内只允许兼容新增：新增可选字段、新增由 `required_features` 保护的能力、新增不改变既有语义的错误码或事件类型。禁止删除/重命名字段、改变类型、把可选变必填、改变 digest domain 或 JWS protected header 语义、改变决策优先级、改变错误/事件/审批语义。新增 enum 值必须由 reader feature 保护；未声明的未知 enum 值按 `DENY`/拒绝处理，不能猜测为默认值。

`RegistrationFacts.manifest.state` 的 `DISABLED` 是未冻结 Contract 1.0 初始全集的缺漏修正，不是已发布契约的兼容新增：完整 1.0 读者从初始全集起即支持四态，`min_reader_minor` 保持 0，不新增 feature、不升级 minor，也不建立状态映射或兼容层。该前提以不存在真实已发布的 RegistrationFacts 数据或 GA 消费者为限，因此没有既有 RegistrationFacts 数据迁移；一旦发现该前提不成立，必须停止此修正并重新进行兼容决策。其他 enum 仍按上一段的 feature 规则执行，workload 不因此增加 `ACCEPTED`。

兼容判定顺序：major 不同即拒绝；`reader_minor < min_reader_minor` 拒绝；`required_features` 未全部实现拒绝；未知 critical 扩展拒绝；未知 major 拒绝。未知可选非 critical 扩展可保留但不解释。`minor` 升级不能依赖旧读者忽略安全字段。

### 12.2 初版矩阵

| 组件 | 初版版本 | 支持 Contract | 最小读者 minor | 说明 |
| --- | --- | --- | --- | --- |
| Foundation Platform（Core） | `1.0.0` | `1.0` | `0` | Foundation Core/API/worker 同契约发布；Core 1.0 不含可执行 OA |
| Contract | `1.0` | `1.0` | `0` | 本文冻结版本；wire 主版本 1 |
| Python SDK | `1.0.0` | `1.0` | `0` | 官方生产 PEP；验证、签名、策略和 fence 客户端；不含 v1.x OA 闭环 |
| TypeScript SDK（`sdk-core`/`sdk-node`/`sdk-web`） | `1.0.0` | `1.0` | `0` | 官方生产 PEP/BFF/Node 接入；语义与 Python 对齐 |
| Conformance Kit | `1.0.0` | `1.0` | `0` | JSON Schema/OpenAPI、正负向量和互操作报告 |
| Manifest schema | `omni.foundation.manifest.v1` | `1.0` | `0` | 主版本独立于包 SemVer |
| Policy AST | `1.0` | `1.0` | `0` | 新算子/字段由 feature 保护 |
| Audit/Usage/Event schema | `1.0` | `1.0` | `0` | CloudEvents 1.0，事件主版本独立 |

矩阵不是“全部已实现”的声明；实际 GA 以第 13 章 conformance 和真实平台互操作证据为准。Core 1.0/SDK 1.0 的 GA 只覆盖不含可执行 OA 的最小纵切；`CRITICAL_APPROVAL` 需要完整 v1 OA 扩展、Flowable 与 SDK 审批能力的联合认证，不能由 Contract 1.0 的 OA schema 冻结自动推导。SDK patch 只能修复实现，不能改变线语义；新 minor 的 SDK 可读取旧 minor，但只有目标读者支持 feature 后才可使用新能力。

### 12.3 滚动升级

数据库采用 expand-migrate-contract：先添加兼容表/列/索引和新事件/快照 schema，再部署能读写当前与下一 minor 的控制面，分批回填并验证，最后在旧版本全部下线后删除旧结构。回填 worker 必须有 fencing、批次上限和可重入检查点。

发布顺序固定为：数据库 expand → Foundation 控制面兼容版本 → 官方 SDK 兼容版本 → 业务 Manifest/业务版本 → 数据迁移完成 → contract。每一阶段都必须能读取当前 accepted Manifest 集和策略 head；不能要求所有 SDK 同时升级才允许安全撤销。

同一 major 内允许新旧 SDK 短暂共存，但新 feature 必须由 `required_features` 和 `min_reader_minor` 保护：在全部目标读者达到最低 minor 前，策略/Manifest 不得使用该 feature。不兼容 major 不得共享同一策略 head 或让新旧读者自由解释；应使用并行 namespace/策略流、明确迁移窗口和新旧 accepted Manifest 集。

回滚只能指向仍在 accepted 集、未撤销且与当前 major 兼容的不可变 revision。不得回滚已提交撤销、已推进的 fence/identity epoch、已消费 Grant、已写入审计或更高 head；数据库回滚不能复活旧 allow。策略重新发布必须生成新的 attestation，不能复用升级前的旧签名响应。

紧急安全收紧可以直接撤销 key/策略/session/delegation，不必等待兼容窗口。兼容性不能成为延迟撤销的理由；撤销后回退旧版本必须重新通过当前授权和 conformance。

## 13. Conformance kit 与生产互操作

### 13.1 语言中立产物

| 产物 | 要求 |
| --- | --- |
| JSON Schema 2020-12 | 覆盖本文所有线对象；对象闭合、必填、nullable、enum、长度/数量/深度、format 必须可机器校验 |
| OpenAPI 3.1 | 覆盖第 10 章路径、header、状态码和 RFC 9457 错误；不生成业务资源模型 |
| JCS 向量 | 对象键排序、Unicode、数字边界、非有限数、重复键、非法标量；semantic headers 的多值、重复值、空对象、非法 header 名和请求绑定逐字节一致 |
| Digest preimage 向量 | ActorAssertion body 只排除 signatures，且不得包含 assertion reference/digest、顶层 identity/session/delegation 副本；AssertionExecutionFacts 验签后映射为 ExecutionContext 才加入 reference 并计算 execution digest。RootRotationProof、PolicyHead、SnapshotHead、AuditRecord、UsageRecord 必须排除自身 digest 与签名字段；EffectiveActionDescriptor、ManifestSet、RequestBinding、VerificationEvidence 的 domain、元素、nullable、排序和去重逐字节一致。ExecutionPermitRequest 逻辑摘要精确使用 `{schema,contract_version,tenant_id,caller_id,workload_id,grant_id,principal_digest,authorization_scope,idempotency_key}`，WORKLOAD subject digest 只含不可变注册描述符。自摘要进入 preimage、原始/有效 ActionDescriptor 混用、ManifestSet 任一元素变化而摘要不变、request binding 的 method/URI/body/semantic headers/operation 任一变化而摘要不变均拒绝 |
| JWS 向量 | 合法 Ed25519、`alg:none`、错误 `kid`、内容/PolicyAttestation/FenceAttestation 用途混淆、`b64:false`、detached、未知 `crit` |
| Envelope 向量 | audience/hop/request binding、过期、跨 actor、原始 token 注入、重复 context；合法 payload 不含 `scope_digest`，携带该额外字段拒绝，接收方只能从签名 scope 重算 |
| Policy/DataScope 向量 | deny 优先、审批非 allow、缺失字段、未知算子、预算边界、分页前编译；合法排序去重 `{op:"AND",args:[...]}` 与 `AND[parent,extra]` 可求值，额外 normalization 标记、`ALL`、OR/NOT 包裹父级、未排序或重复参数均拒绝 |
| Policy 合成向量 | GLOBAL/tenant `DENY` + caller `ALLOW` 必须拒绝；目标 caller 不得出现其他 tenant 的 role/binding/permission/action/template/source；tenant A 的 RBAC 变化不得改变 tenant B 的 `rbac_input_digest`/`composition_digest`；缺少依赖、额外依赖、`composition_digest` 不匹配、同一 compiler `rbac-to-policy.v1` 但 owner/revision 不同均必须产生可区分的签名材料 |
| Identity/RBAC 向量 | PrincipalContext 与 AssertionExecutionFacts 必须包含各自 schema/contract_version，Python/TypeScript 对完整 PrincipalContext 生成同一 canonical bytes/digest，同一 principal 两个 session 的 `principal_digest` 相同、`execution_context_digest` 不同；完整 ExecutionContext preimage 包含 schema/contract_version/assertion_reference/extensions，任一注册扩展或 issuer/key/assertion digest 改变都会改变 execution digest。ActorAssertion 只含 issuer 与 AssertionExecutionFacts，验签后由实际 JWS key 和重算 assertion digest 唯一生成 reference；顶层 issuer、实际签名 key、reference issuer/key/digest 任一不一致，或 execution_facts 与构造后 execution 的 identity/session/delegation 不一致均在 PEP/Fence 前拒绝。actor issuer 不同于两个 workload issuer 时，下游仍能仅凭签名 reference 唯一构造 FenceSource，替换 issuer/thumbprint/digest 或从 hint/issuer 列表猜测均拒绝；CALLER_ONLY/SERVER_SESSION 以 null assertion reference/digest/actor_issuer 完成 fresh/async，null reference 与非空值组合、固定占位 digest 均拒绝；未签 role hint 不改变结果；role binding 编译规则逐字节稳定；禁用 OrgUnit、membership 不变时 `ORG_UNIT_ID` 必须拒绝并推进 identity revision/epoch且 `principal_digest` 不变；`org_units` 缺失、跨 tenant 或过期均拒绝 |
| ResourceFacts 向量 | `owner_id` 实际为 u1 时 allow、u2 时 deny；篡改 `attributes` 但保留旧 `resource_attribute_digest`、替换 `resource_id`/`version`、补入未声明键均拒绝；敏感值不得出现在日志/审计/事件/trace |
| AuthorizationScope 向量 | ActionInvocation 只描述真实 action/resource/ResourceFacts/operation/payload，expected_scope 只能来自签名 Envelope 或 SDK 派生，业务自报比较基准拒绝；action A 包络不得被 B 调用；collection→instance、instance→collection、实例替换、DataScope/字段扩大、deadline 延长、depth 增加均拒绝；实例粒度变化只能重新完成首跳授权 |
| Fence 向量 | 响应缺完整 PolicyBundle/FenceAttestation/trust/exact identity facts/RegistrationFacts 时拒绝；带 `effect`/`deny_code`/`matched_rule_ids`/`policy_attestation` 等字段按完整性错误拒绝；同一响应用于第二操作拒绝 |
| FenceAttestation 向量 | 合法 fence 不得因无法重算完整 `identity_snapshot_digest` 被误拒；policy/trust/revocation/identity facts/registration facts 任一组件摘要不匹配必须拒绝；篡改 `identity_facts` 或 `registration_facts` 但保留旧组件摘要必须拒绝；request/nonce/head/epoch/time 任一不匹配拒绝 |
| Registration 向量 | 局部 RegistrationFacts 切片必须覆盖 Manifest 四态 read、仅双方 ACTIVE execute、workload 无 ACCEPTED、未知/缺失状态、额外字段、exact digest、EffectiveActionDescriptor/request workload 绑定、绑定参数语法、错误分类与拒绝无副作用；完整路径另覆盖撤销 Manifest 但不重编译策略时 fresh action 必须拒绝；Manifest/workload 非 ACTIVE 拒绝；先撤销 M 再追加 1000 条以上其他撤销后，无缓存实例仍凭完整 RegistrationSnapshot 拒绝最早和最新撤销；缺 RegistrationSnapshot/coverage 不得 ready。无业务 actor/operation 时可凭完整快照和 attestation 完成 readiness，不得伪造 fence；具体 fresh 才另取 RegistrationFacts。view 撤销只阻断 Portal，普通与 fresh API 结果不变 |
| Clock/Restart 向量 | 临界 `max_stale` 时 wall 回拨不能增加窗口；`valid_until` 用 effective_now；未来 issued_at、请求注入 monotonic、离线重启直接 ready 均拒绝 |
| Bootstrap/Trust 向量 | 自签/测试/未 pin 根、低于 min revision、缺新根持有证明、root revision 回退、旧根泄露后 pin/identity_epoch 未更新均拒绝；digest-only/`kind:"SHA256_DIGEST"` pin、缺 thumbprint 或响应 JWK/thumbprint/digest 不符必须拒绝。正常轮换仅凭从 pinned 根开始的完整 proof 链即可通过，无需新 pin；旧根泄露仅凭旧根在线轮换拒绝，必须带外换完整 pin 并推进 epoch |
| Attestation/Nonce 向量 | 两实现 AttestationRequest/FenceRequest digest 逐字节一致；客户端自选 digest、额外 issuer/audience/observed head/request_digest、nonce 重用、跨 workload/agent、旧响应、跨实例/重启 nonce 重放均拒绝；仅 Wire 字段的 golden AttestationRequest 可刷新，SDK 本地 digest 只用于核对响应 |
| Effective risk 向量 | LOCAL_WRITE 被规则/Hook 要求审批时，未提升 CRITICAL、未绑定模板/OA 的发布会拒绝；Fence/Approval 使用 declared category 时拒绝。descriptor 已提升后，无论条件是否命中都不得由 SDK 按请求降级为 LOCAL；缺模板/OA 或求值顺序绕过提升均拒绝 |
| Permit 向量 | GetCurrent 不扣次；首次 fence→无副作用准备→第二次 fence→签发/恢复 Permit→同事务登记→CAS→发送的顺序完整；第二次前签发拒绝。EXHAUSTED+匹配有效 Permit 可恢复/发送，EXHAUSTED+无 Permit/第二 Permit/撤销/过期拒绝；Permit 绑定消费后 grant_digest，不携带额外 scope_digest 字段。首个响应全部丢失且客户端不知 permit_id 时，必须先以原 Grant/原幂等键/逻辑 operation 调用只读发现接口取得原 Permit 与消费后 Grant，再以新 nonce/request_id/grant_digest/fence_proof 和原逻辑身份恢复原响应且计数保持 1，通用 body digest 不得提前拒绝；发现接口不得扣次、创建写幂等记录或放行执行，旧 nonce、换键、同键不同 operation/scope 拒绝。一个 Permit 只有一个 send_owner_id 和一个逻辑发送流程：可验证同 permit_id 幂等的 provider 允许同 owner 有界同键传输重试，非幂等 provider 超时零第二次发送，跨 owner/permit/payload 或重启后直接重试均拒绝。provider 成功/明确失败统一进入 SENT 并分别记录 SUCCEEDED/FAILED，超时进入 OUTCOME_UNKNOWN/UNKNOWN，终态后换 Permit 或二次发送拒绝 |
| Async 向量 | 带 `scope_digest` 字段的记录必须 schema 拒绝；worker 从 `authorization_scope` 重算的 scope digest 必须与父 scope/新 Envelope 一致；队列篡改 action/resource/DataScope/字段投影、缺 principal/execution/deadline、原 deadline 过期均拒绝。REGISTERED 同 operation 经 fresh 沿用原 Permit；跨 operation、过期、SEND_STARTED/SENT/OUTCOME_UNKNOWN 后复用或换发拒绝；新 operation 使用旧 Grant 拒绝；FRESH 不创建 Permit |
| Replay 向量 | 同一 jti 在两个实例/重启后、LOCAL_READ 重放、同 jti 异 binding 均拒绝；业务幂等重试必须新 jti + 同 Idempotency-Key；Store 不可用 fail-closed |
| Error 向量 | 同一 resource ID 的“无权/不存在/跨 tenant”状态码、body schema、固定 detail、关键 header 与处理边界一致；`error_code` 不形成 oracle |
| Event 向量 | 重复、乱序、gap、replay、跨 aggregate、同 sequence 不同 digest |
| Approval 向量 | 无任何 Case/Grant 时有申请权限者以 APPROVAL_REQUEST 创建 PENDING Case，无申请权限拒绝；FenceRequest 必须保留目标签名 scope 并携带完整 ApprovalOperation，验签后按 2.3 派生 B scope 作为 LocalPEP 比较基准。只给派生值导致目标输入丢失、用 A→B 跨 hop attenuate、跳过 action/resource/operation/payload/ResourceFacts 检查、篡改派生字段、申请模式直接执行目标 operation、伪造空/历史 Grant 均拒绝。Case 幂等唯一键为 `(tenant_id,caller_id,APPROVAL_CASE_CREATE,idempotency_key)`，同 caller/operation/key 同摘要返回原 Case、异摘要冲突，不同 caller 同 key 独立且不得互相泄露。自批（换 session/delegation 仍拒绝）、双人重复、回调重放、绑定变化、Grant 撤销/耗尽/过期 |
| Usage 向量 | 负 CHARGE、零/负 REVERSAL、超额 REVERSAL、跨 tenant/source、REVERSAL 指向 ADJUSTMENT、零 ADJUSTMENT、缺 reason/scope 均拒绝；合法 `CHARGE→ADJUSTMENT→ADJUSTMENT` 更正链可追加且 source_position 严格递增，跨范围、后向引用和循环拒绝 |
| Attestation/Fence 边界向量 | 同 revision 新签名、`age==max_stale`、`effective_now==valid_until`、二次 fence 插入撤销、fence epoch 回退或同 epoch 不同 state digest 拒绝；FenceAttestation 与 PolicyAttestation 的 schema/domain/key 用途不可互换 |

每个向量必须声明输入、期望接受/拒绝、稳定错误码和不得出现的副作用，并断言拒绝路径没有产生业务写入、Grant 扣次、Permit 签发、审计成功或外部发送。JSON Schema、OpenAPI 与向量由同一版本生成，不允许手写一套与本文分叉的“参考实现 schema”。正负向量都要覆盖边界等号和一次少/多一个单位。

#### S02 规范机器块与生成片段

以下 JSON 机器块是 Contract 1.0 中 T01 与 S02 已冻结语义的唯一机器输入，包含 RegistrationFacts、Manifest/Resource/Action/API/Hook/Microfrontend/Event/Usage、ManifestSet、NamespaceOwnership 与 ApprovalRequestOperation 的闭合 schema 和语言中立向量。`registration_revision` 首次分配值、生产 TrustBundle/bootstrap、后续 Context/Policy/Trust/Fence/HTTP 全量对象仍未定义。下游产物只能由 `foundation-contract generate` 生成；标记之间的片段禁止手改。JWS golden、签名密钥和 trust view 均为明确的 test_only 材料，不得作为生产密钥、TrustBundle 或 bootstrap。

```foundation-contract
{
  "source_id": "catalog.s02.v1",
  "contract_version": "1.0",
  "kind": "catalog",
  "payload": {
    "source_path": "docs/design/foundation/wire-contract.md",
    "catalog_version": "0.2.0",
    "schema_version": "0.2.0",
    "vector_version": "0.2.0",
    "reader_minor": 0,
    "features": ["approval-grant-v1", "resource-instance-digest-v1"],
    "workload_digest_domain": "omni.foundation.workload-registration.v1",
    "registration_facts_digest_domain": "omni.foundation.registration-facts.v1",
    "manifest_digest_domain": "omni.foundation.manifest.v1",
    "manifest_set_digest_domain": "omni.foundation.manifest-set.v1",
    "effective_action_digest_domain": "omni.foundation.effective-action-descriptor.v1",
    "approval_operation_digest_domain": "omni.foundation.approval-operation.v1",
    "approval_request_operation_digest_domain": "omni.foundation.approval-request-operation.v1",
    "approval_request_payload_digest_domain": "omni.foundation.approval-request-payload.v1",
    "event_schema_digest_domain": "omni.foundation.event-schema.v1",
    "uncovered": [
      "registration_revision 首次分配值、并发和恢复分配规则",
      "生产 TrustBundle/bootstrap 与真实注册签名密钥管理",
      "Principal/Execution/Policy/Trust/Fence/HTTP 全量对象与完整第 10 章 OpenAPI",
      "完整 L2/L3 与其余领域的真实副作用",
      "真实 Foundation/IdP/Postgres/Collector 组件",
      "生产门禁、真实副作用与部署安全"
    ]
  }
}
```

```foundation-contract
{
  "source_id": "schema.registration-facts.v1",
  "contract_version": "1.0",
  "kind": "json-schema",
  "payload": {
    "name": "RegistrationFacts",
    "artifact": "json-schema/registration-facts.json",
    "schema": {
      "$schema": "https://json-schema.org/draft/2020-12/schema",
      "$id": "https://omni.foundation/schemas/registration-facts-v1.json",
      "title": "RegistrationFacts",
      "type": "object",
      "additionalProperties": false,
      "required": ["manifest", "workload"],
      "properties": {
        "manifest": {
          "type": "object",
          "additionalProperties": false,
          "required": ["publisher_id", "module_id", "manifest_revision", "manifest_digest", "state"],
          "properties": {
            "publisher_id": {"type": "string", "pattern": "^(?!.*[\\r\\n])[a-z][a-z0-9_-]{0,127}$"},
            "module_id": {"type": "string", "pattern": "^(?!.*[\\r\\n])[a-z][a-z0-9_-]{0,127}$"},
            "manifest_revision": {"type": "string", "x-revision-max": "18446744073709551615"},
            "manifest_digest": {"type": "string", "pattern": "^(?!.*[\\r\\n])sha256:[0-9a-f]{64}$"},
            "state": {"type": "string", "enum": ["ACCEPTED", "ACTIVE", "DISABLED", "REVOKED"]}
          }
        },
        "workload": {
          "type": "object",
          "additionalProperties": false,
          "required": ["workload_id", "state", "revision"],
          "properties": {
            "workload_id": {"type": "string", "pattern": "^(?!.*[\\r\\n])[a-z][a-z0-9_-]{0,127}$"},
            "state": {"type": "string", "enum": ["ACTIVE", "DISABLED", "REVOKED"]},
            "revision": {"type": "string", "x-revision-max": "18446744073709551615"}
          }
        }
      }
    }
  }
}
```

```foundation-contract
{
  "source_id": "schema.workload-registration-descriptor-preimage.v1",
  "contract_version": "1.0",
  "kind": "json-schema",
  "payload": {
    "name": "WorkloadRegistrationDescriptorPreimage",
    "artifact": "json-schema/workload-registration-descriptor-preimage.json",
    "schema": {
      "$schema": "https://json-schema.org/draft/2020-12/schema",
      "$id": "https://omni.foundation/schemas/workload-registration-descriptor-preimage-v1.json",
      "title": "WorkloadRegistrationDescriptorPreimage",
      "type": "object",
      "additionalProperties": false,
      "required": ["schema", "contract_version", "workload_id", "registration_revision", "manifest_digest", "workload_key_thumbprint"],
      "properties": {
        "schema": {"type": "string", "const": "omni.foundation.workload-registration-descriptor.v1"},
        "contract_version": {"type": "string", "const": "1.0"},
        "workload_id": {"type": "string", "pattern": "^(?!.*[\\r\\n])[a-z][a-z0-9_-]{0,127}$"},
        "registration_revision": {"type": "string", "x-revision-max": "18446744073709551615"},
        "manifest_digest": {"type": "string", "pattern": "^(?!.*[\\r\\n])sha256:[0-9a-f]{64}$"},
        "workload_key_thumbprint": {"type": "string"}
      }
    }
  }
}
```

```foundation-contract
{
  "source_id": "schema.workload-registration-descriptor.v1",
  "contract_version": "1.0",
  "kind": "json-schema",
  "payload": {
    "name": "WorkloadRegistrationDescriptor",
    "artifact": "json-schema/workload-registration-descriptor.json",
    "schema": {
      "$schema": "https://json-schema.org/draft/2020-12/schema",
      "$id": "https://omni.foundation/schemas/workload-registration-descriptor-v1.json",
      "title": "WorkloadRegistrationDescriptor",
      "type": "object",
      "additionalProperties": false,
      "required": ["schema", "contract_version", "workload_id", "registration_revision", "manifest_digest", "workload_key_thumbprint", "descriptor_digest", "signatures"],
      "properties": {
        "schema": {"type": "string", "const": "omni.foundation.workload-registration-descriptor.v1"},
        "contract_version": {"type": "string", "const": "1.0"},
        "workload_id": {"type": "string", "pattern": "^(?!.*[\\r\\n])[a-z][a-z0-9_-]{0,127}$"},
        "registration_revision": {"type": "string", "x-revision-max": "18446744073709551615"},
        "manifest_digest": {"type": "string", "pattern": "^(?!.*[\\r\\n])sha256:[0-9a-f]{64}$"},
        "workload_key_thumbprint": {"type": "string"},
        "descriptor_digest": {"type": "string", "pattern": "^(?!.*[\\r\\n])sha256:[0-9a-f]{64}$"},
        "signatures": {
          "type": "array",
          "minItems": 1,
          "maxItems": 8,
          "items": {"type": "string", "maxLength": 16384, "pattern": "^(?!.*[\\r\\n])[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+$"}
        }
      }
    }
  }
}
```

```foundation-contract
{
  "source_id": "schema.problem.v1",
  "contract_version": "1.0",
  "kind": "json-schema",
  "payload": {
    "name": "Problem",
    "artifact": "json-schema/problem.json",
    "schema": {
      "$schema": "https://json-schema.org/draft/2020-12/schema",
      "$id": "https://omni.foundation/schemas/problem-v1.json",
      "title": "Problem",
      "type": "object",
      "additionalProperties": false,
      "required": ["type", "title", "status", "contract_version", "error_code", "request_id", "retryable", "revision", "outcome_unknown"],
      "properties": {
        "type": {"type": "string", "format": "uri", "pattern": "^(?!.*[\\r\\n])urn:omni:error:foundation:[a-z][a-z0-9_]*$"},
        "title": {"type": "string"},
        "status": {"type": "integer", "minimum": 400, "maximum": 599},
        "detail": {"type": "string"},
        "instance": {
          "anyOf": [
            {"type": "string", "format": "uri", "pattern": "^(?!.*[\\r\\n])[A-Za-z][A-Za-z0-9+.-]*:"},
            {"type": "string", "pattern": "^(?!.*[\\r\\n])/[^?#]*$"}
          ],
          "description": "The field-specific rule permits an absolute URI or a request path without query/fragment."
        },
        "contract_version": {"type": "string", "const": "1.0"},
        "error_code": {
          "type": "string",
          "enum": ["invalid_request", "invalid_urn", "invalid_cursor", "cursor_binding_mismatch", "context_mismatch", "unauthenticated", "forbidden", "approval_required", "grant_invalid", "not_found", "cursor_stale", "revision_conflict", "idempotency_conflict", "idempotency_in_progress", "snapshot_stale", "revocation_gap", "integrity_error", "rate_limited", "fence_unavailable", "unavailable", "outcome_unknown", "internal"]
        },
        "request_id": {
          "anyOf": [
            {"type": "string", "pattern": "^(?!.*[\\r\\n])[0-9a-f]{32}$"},
            {"type": "string", "pattern": "^(?!.*[\\r\\n])[a-z][a-z0-9_-]{0,127}$"}
          ]
        },
        "retryable": {"type": "boolean"},
        "revision": {"anyOf": [{"type": "string", "x-revision-max": "18446744073709551615"}, {"type": "null"}]},
        "retry_after_ms": {"anyOf": [{"type": "integer", "minimum": 0, "maximum": 2147483647}, {"type": "null"}]},
        "outcome_unknown": {"type": "boolean"}
      },
      "allOf": [{
        "if": {"properties": {"error_code": {"const": "not_found"}}, "required": ["error_code"]},
        "then": {
          "required": ["detail", "instance", "retry_after_ms"],
          "properties": {
            "status": {"const": 404},
            "retryable": {"const": false},
            "revision": {"type": "null"},
            "retry_after_ms": {"type": "null"},
            "outcome_unknown": {"const": false}
          }
        }
      }]
    }
  }
}
```

```foundation-contract
{
  "source_id": "schema.common-types.v1",
  "contract_version": "1.0",
  "kind": "json-schema",
  "payload": {
    "name": "CommonTypes",
    "artifact": "json-schema/common-types.json",
    "schema": {
      "$schema": "https://json-schema.org/draft/2020-12/schema",
      "$id": "https://omni.foundation/schemas/common-types-v1.json",
      "title": "CommonTypes",
      "type": "object",
      "additionalProperties": false,
      "required": [
        "id"
      ],
      "properties": {
        "id": {
          "type": "string"
        }
      },
      "$defs": {
        "id": {
          "type": "string",
          "pattern": "^(?!.*[\\r\\n])[a-z][a-z0-9_-]{0,127}$"
        },
        "tenant_id": {
          "type": "string",
          "pattern": "^(?!.*[\\r\\n])[a-z][a-z0-9-]{0,55}$"
        },
        "digest": {
          "type": "string",
          "pattern": "^(?!.*[\\r\\n])sha256:[0-9a-f]{64}$"
        },
        "revision": {
          "type": "string",
          "x-revision-max": "18446744073709551615"
        },
        "time": {
          "type": "string",
          "format": "date-time",
          "pattern": "^(?!.*[\\r\\n])(?!0000)[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\\.[0-9]{3}Z$"
        },
        "semver": {
          "type": "string",
          "pattern": "^(?!.*[\\r\\n])(?:0|[1-9][0-9]*)\\.(?:0|[1-9][0-9]*)\\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*)?(?:\\+[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*)?$"
        },
        "namespace": {
          "type": "string",
          "pattern": "^(?!.*[\\r\\n])(?:[a-z][a-z0-9-]{0,62}(?:\\.[a-z][a-z0-9-]{0,62})*|tenant-[a-z][a-z0-9-]{0,55}:[a-z][a-z0-9-]{0,62}(?:\\.[a-z][a-z0-9-]{0,62})*)$"
        },
        "resource_urn": {
          "type": "string",
          "maxLength": 512,
          "pattern": "^(?!.*[\\r\\n])urn:omni:resource:(?:[a-z][a-z0-9-]{0,62}(?:\\.[a-z][a-z0-9-]{0,62})*|tenant-[a-z][a-z0-9-]{0,55}:[a-z][a-z0-9-]{0,62}(?:\\.[a-z][a-z0-9-]{0,62})*):[a-z][a-z0-9-]{0,62}(?:/[a-z][a-z0-9-]{0,62}){0,7}$"
        },
        "action_urn": {
          "type": "string",
          "maxLength": 512,
          "pattern": "^(?!.*[\\r\\n])urn:omni:action:(?:[a-z][a-z0-9-]{0,62}(?:\\.[a-z][a-z0-9-]{0,62})*|tenant-[a-z][a-z0-9-]{0,55}:[a-z][a-z0-9-]{0,62}(?:\\.[a-z][a-z0-9-]{0,62})*):[a-z][a-z0-9-]{0,62}(?:\\.[a-z][a-z0-9-]{0,62})*$"
        },
        "capability_urn": {
          "type": "string",
          "maxLength": 512,
          "pattern": "^(?!.*[\\r\\n])urn:omni:capability:(?:[a-z][a-z0-9-]{0,62}(?:\\.[a-z][a-z0-9-]{0,62})*|tenant-[a-z][a-z0-9-]{0,55}:[a-z][a-z0-9-]{0,62}(?:\\.[a-z][a-z0-9-]{0,62})*):[a-z][a-z0-9-]{0,62}(?:\\.[a-z][a-z0-9-]{0,62})*$"
        },
        "meter_urn": {
          "type": "string",
          "maxLength": 512,
          "pattern": "^(?!.*[\\r\\n])urn:omni:meter:(?:[a-z][a-z0-9-]{0,62}(?:\\.[a-z][a-z0-9-]{0,62})*|tenant-[a-z][a-z0-9-]{0,55}:[a-z][a-z0-9-]{0,62}(?:\\.[a-z][a-z0-9-]{0,62})*):[a-z][a-z0-9-]{0,62}(?:\\.[a-z][a-z0-9-]{0,62})*$"
        },
        "jws": {
          "type": "string",
          "maxLength": 16384,
          "pattern": "^(?!.*[\\r\\n])[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+$"
        },
        "json": {
          "anyOf": [
            {
              "type": "string",
              "maxLength": 16384
            },
            {
              "type": "number"
            },
            {
              "type": "boolean"
            },
            {
              "type": "null"
            },
            {
              "type": "array",
              "maxItems": 256,
              "items": {
                "anyOf": [
                  {"type": "string", "maxLength": 16384},
                  {"type": "number"},
                  {"type": "boolean"},
                  {"type": "null"}
                ]
              }
            },
            {
              "type": "object",
              "maxProperties": 256,
              "propertyNames": {
                "type": "string",
                "maxLength": 128
              },
              "additionalProperties": {
                "anyOf": [
                  {"type": "string", "maxLength": 16384},
                  {"type": "number"},
                  {"type": "boolean"},
                  {"type": "null"},
                  {"type": "array", "maxItems": 256, "items": {"type": "string", "maxLength": 16384}},
                  {"type": "object", "maxProperties": 256, "propertyNames": {"type": "string", "maxLength": 128}, "additionalProperties": {"anyOf": [{"type": "string", "maxLength": 16384}, {"type": "number"}, {"type": "boolean"}, {"type": "null"}]}, "x-bounded-map": true}
                ]
              },
              "x-bounded-map": true
            }
          ]
        }
      }
    }
  }
}
```

```foundation-contract
{
  "source_id": "schema.workload-descriptor.v1",
  "contract_version": "1.0",
  "kind": "json-schema",
  "payload": {
    "name": "WorkloadDescriptor",
    "artifact": "json-schema/workload-descriptor.json",
    "schema": {
      "$schema": "https://json-schema.org/draft/2020-12/schema",
      "$id": "https://omni.foundation/schemas/workload-descriptor.json",
      "title": "WorkloadDescriptor",
      "type": "object",
      "additionalProperties": false,
      "required": [
        "workload_id",
        "issuer",
        "default_audiences"
      ],
      "properties": {
        "workload_id": {
          "$ref": "schema://CommonTypes#/$defs/id"
        },
        "issuer": {
          "type": "string",
          "pattern": "^(?!.*[\\r\\n])[A-Za-z][A-Za-z0-9+.-]*:[^\\r\\n]+$",
          "format": "uri"
        },
        "default_audiences": {
          "type": "array",
          "items": {
            "type": "string",
            "pattern": "^(?!.*[\\r\\n])[A-Za-z][A-Za-z0-9+.-]*:[^\\r\\n]+$",
            "format": "uri"
          },
          "x-unordered": true,
          "minItems": 1,
          "uniqueItems": true
        },
        "key_thumbprints": {
          "type": "array",
          "items": {
            "type": "string",
            "minLength": 1,
            "maxLength": 256
          },
          "x-unordered": true,
          "uniqueItems": true
        }
      }
    }
  }
}
```

```foundation-contract
{
  "source_id": "schema.environment-binding.v1",
  "contract_version": "1.0",
  "kind": "json-schema",
  "payload": {
    "name": "EnvironmentBinding",
    "artifact": "json-schema/environment-binding.json",
    "schema": {
      "$schema": "https://json-schema.org/draft/2020-12/schema",
      "$id": "https://omni.foundation/schemas/environment-binding.json",
      "title": "EnvironmentBinding",
      "type": "object",
      "additionalProperties": false,
      "required": [
        "environment_id",
        "issuer_allowlist",
        "endpoint_allowlist"
      ],
      "properties": {
        "environment_id": {
          "$ref": "schema://CommonTypes#/$defs/id"
        },
        "issuer_allowlist": {
          "type": "array",
          "items": {
            "type": "string",
            "pattern": "^(?!.*[\\r\\n])[A-Za-z][A-Za-z0-9+.-]*:[^\\r\\n]+$",
            "format": "uri"
          },
          "x-unordered": true,
          "uniqueItems": true
        },
        "endpoint_allowlist": {
          "type": "array",
          "items": {
            "type": "string",
            "pattern": "^(?!.*[\\r\\n])[A-Za-z][A-Za-z0-9+.-]*:[^\\r\\n]+$",
            "format": "uri"
          },
          "x-unordered": true,
          "uniqueItems": true
        },
        "expected_config_digest": {
          "anyOf": [
            {
              "$ref": "schema://CommonTypes#/$defs/digest"
            },
            {
              "type": "null"
            }
          ]
        }
      }
    }
  }
}
```

```foundation-contract
{
  "source_id": "schema.reconciliation-descriptor.v1",
  "contract_version": "1.0",
  "kind": "json-schema",
  "payload": {
    "name": "ReconciliationDescriptor",
    "artifact": "json-schema/reconciliation-descriptor.json",
    "schema": {
      "$schema": "https://json-schema.org/draft/2020-12/schema",
      "$id": "https://omni.foundation/schemas/reconciliation-descriptor.json",
      "title": "ReconciliationDescriptor",
      "type": "object",
      "additionalProperties": false,
      "required": [
        "idempotency_scope",
        "max_clock_skew_ms"
      ],
      "properties": {
        "idempotency_scope": {
          "type": "string",
          "enum": [
            "MODULE",
            "ENVIRONMENT"
          ]
        },
        "max_clock_skew_ms": {
          "type": "integer",
          "minimum": 0,
          "maximum": 9007199254740991
        }
      }
    }
  }
}
```

```foundation-contract
{
  "source_id": "schema.resource-attribute.v1",
  "contract_version": "1.0",
  "kind": "json-schema",
  "payload": {
    "name": "ResourceAttribute",
    "artifact": "json-schema/resource-attribute.json",
    "schema": {
      "$schema": "https://json-schema.org/draft/2020-12/schema",
      "$id": "https://omni.foundation/schemas/resource-attribute.json",
      "title": "ResourceAttribute",
      "type": "object",
      "additionalProperties": false,
      "required": [
        "name",
        "type",
        "required",
        "sensitive"
      ],
      "properties": {
        "name": {
          "type": "string",
          "pattern": "^(?!.*[\\r\\n])[a-z][a-z0-9_]{0,63}$"
        },
        "type": {
          "type": "string",
          "enum": [
            "STRING",
            "NUMBER",
            "BOOLEAN",
            "TIME",
            "STRING_SET"
          ]
        },
        "required": {
          "type": "boolean"
        },
        "sensitive": {
          "type": "boolean"
        }
      }
    }
  }
}
```

```foundation-contract
{
  "source_id": "schema.resource-descriptor.v1",
  "contract_version": "1.0",
  "kind": "json-schema",
  "payload": {
    "name": "ResourceDescriptor",
    "artifact": "json-schema/resource-descriptor.json",
    "schema": {
      "$schema": "https://json-schema.org/draft/2020-12/schema",
      "$id": "https://omni.foundation/schemas/resource-descriptor.json",
      "title": "ResourceDescriptor",
      "type": "object",
      "additionalProperties": false,
      "required": [
        "resource_type",
        "display_name",
        "attributes",
        "data_scope_features"
      ],
      "properties": {
        "resource_type": {
          "$ref": "schema://CommonTypes#/$defs/resource_urn"
        },
        "display_name": {
          "type": "string",
          "minLength": 1,
          "maxLength": 128
        },
        "attributes": {
          "type": "array",
          "items": {
            "$ref": "schema://ResourceAttribute"
          },
          "x-unordered": true,
          "uniqueItems": true
        },
        "data_scope_features": {
          "type": "array",
          "items": {
            "type": "string",
            "pattern": "^(?!.*[\\r\\n])[a-z][a-z0-9_-]{0,127}$"
          },
          "x-unordered": true,
          "uniqueItems": true
        }
      }
    }
  }
}
```

```foundation-contract
{
  "source_id": "schema.action-descriptor.v1",
  "contract_version": "1.0",
  "kind": "json-schema",
  "payload": {
    "name": "ActionDescriptor",
    "artifact": "json-schema/action-descriptor.json",
    "schema": {
      "$schema": "https://json-schema.org/draft/2020-12/schema",
      "$id": "https://omni.foundation/schemas/action-descriptor.json",
      "title": "ActionDescriptor",
      "type": "object",
      "additionalProperties": false,
      "required": [
        "action",
        "resource_type",
        "declared_category",
        "side_effect",
        "max_stale_ms",
        "approval_template_id",
        "approval_template_revision",
        "idempotency_required",
        "request_schema"
      ],
      "properties": {
        "action": {
          "$ref": "schema://CommonTypes#/$defs/action_urn"
        },
        "resource_type": {
          "$ref": "schema://CommonTypes#/$defs/resource_urn"
        },
        "declared_category": {
          "type": "string",
          "enum": [
            "PUBLIC_NONSECURITY",
            "LOCAL_READ",
            "LOCAL_WRITE",
            "FRESH_SENSITIVE",
            "CRITICAL_APPROVAL"
          ]
        },
        "side_effect": {
          "type": "boolean"
        },
        "max_stale_ms": {
          "type": "integer",
          "minimum": 0,
          "maximum": 300000
        },
        "approval_template_id": {
          "anyOf": [
            {
              "$ref": "schema://CommonTypes#/$defs/id"
            },
            {
              "type": "null"
            }
          ]
        },
        "approval_template_revision": {
          "anyOf": [
            {
              "$ref": "schema://CommonTypes#/$defs/revision"
            },
            {
              "type": "null"
            }
          ]
        },
        "idempotency_required": {
          "type": "boolean"
        },
        "request_schema": {
          "$ref": "schema://CommonTypes#/$defs/digest"
        }
      }
    }
  }
}
```

```foundation-contract
{
  "source_id": "schema.effective-action-descriptor.v1",
  "contract_version": "1.0",
  "kind": "json-schema",
  "payload": {
    "name": "EffectiveActionDescriptor",
    "artifact": "json-schema/effective-action-descriptor.json",
    "schema": {
      "$schema": "https://json-schema.org/draft/2020-12/schema",
      "$id": "https://omni.foundation/schemas/effective-action-descriptor.json",
      "title": "EffectiveActionDescriptor",
      "type": "object",
      "additionalProperties": false,
      "required": [
        "schema",
        "contract_version",
        "action",
        "resource_type",
        "declared_category",
        "effective_category",
        "effective_max_stale_ms",
        "approval_template_id",
        "approval_template_revision",
        "oa_capability",
        "approval_request_action",
        "approval_request_field_projection",
        "action_descriptor_digest",
        "manifest_digest",
        "effective_revision"
      ],
      "properties": {
        "schema": {
          "type": "string",
          "const": "omni.foundation.effective-action-descriptor.v1"
        },
        "contract_version": {
          "type": "string",
          "const": "1.0"
        },
        "action": {
          "$ref": "schema://CommonTypes#/$defs/action_urn"
        },
        "resource_type": {
          "$ref": "schema://CommonTypes#/$defs/resource_urn"
        },
        "declared_category": {
          "type": "string",
          "enum": [
            "PUBLIC_NONSECURITY",
            "LOCAL_READ",
            "LOCAL_WRITE",
            "FRESH_SENSITIVE",
            "CRITICAL_APPROVAL"
          ]
        },
        "effective_category": {
          "type": "string",
          "enum": [
            "PUBLIC_NONSECURITY",
            "LOCAL_READ",
            "LOCAL_WRITE",
            "FRESH_SENSITIVE",
            "CRITICAL_APPROVAL"
          ]
        },
        "effective_max_stale_ms": {
          "type": "integer",
          "minimum": 0,
          "maximum": 300000
        },
        "approval_template_id": {
          "anyOf": [
            {
              "$ref": "schema://CommonTypes#/$defs/id"
            },
            {
              "type": "null"
            }
          ]
        },
        "approval_template_revision": {
          "anyOf": [
            {
              "$ref": "schema://CommonTypes#/$defs/revision"
            },
            {
              "type": "null"
            }
          ]
        },
        "oa_capability": {
          "anyOf": [
            {
              "$ref": "schema://CommonTypes#/$defs/capability_urn"
            },
            {
              "type": "null"
            }
          ]
        },
        "approval_request_action": {
          "anyOf": [
            {
              "$ref": "schema://CommonTypes#/$defs/action_urn"
            },
            {
              "type": "null"
            }
          ]
        },
        "approval_request_field_projection": {
          "anyOf": [
            {
              "type": "object",
              "additionalProperties": false,
              "required": [
                "fields"
              ],
              "properties": {
                "fields": {
                  "type": "array",
                  "items": {
                    "type": "string",
                    "pattern": "^(?!.*[\\r\\n])[a-z][a-z0-9_]{0,63}$"
                  },
                  "x-unordered": true,
                  "uniqueItems": true
                }
              }
            },
            {
              "type": "null"
            }
          ]
        },
        "action_descriptor_digest": {
          "$ref": "schema://CommonTypes#/$defs/digest"
        },
        "manifest_digest": {
          "$ref": "schema://CommonTypes#/$defs/digest"
        },
        "effective_revision": {
          "$ref": "schema://CommonTypes#/$defs/revision"
        }
      }
    }
  }
}
```

```foundation-contract
{
  "source_id": "schema.api-operation.v1",
  "contract_version": "1.0",
  "kind": "json-schema",
  "payload": {
    "name": "ApiOperation",
    "artifact": "json-schema/api-operation.json",
    "schema": {
      "$schema": "https://json-schema.org/draft/2020-12/schema",
      "$id": "https://omni.foundation/schemas/api-operation.json",
      "title": "ApiOperation",
      "type": "object",
      "additionalProperties": false,
      "required": [
        "operation_id",
        "action"
      ],
      "properties": {
        "operation_id": {
          "$ref": "schema://CommonTypes#/$defs/id"
        },
        "action": {
          "$ref": "schema://CommonTypes#/$defs/action_urn"
        },
        "method": {
          "type": "string",
          "enum": [
            "GET",
            "HEAD",
            "POST",
            "PUT",
            "PATCH",
            "DELETE"
          ]
        },
        "path": {
          "type": "string",
          "minLength": 1,
          "maxLength": 2048
        },
        "mcp_method": {
          "type": "string",
          "minLength": 1,
          "maxLength": 128,
          "pattern": "^(?!.*[\\r\\n])[a-z][a-z0-9]*(?:\\.[a-z][a-z0-9]*)*$"
        },
        "ws_message_type": {
          "$ref": "schema://CommonTypes#/$defs/id"
        }
      }
    }
  }
}
```

```foundation-contract
{
  "source_id": "schema.sdk-requirement.v1",
  "contract_version": "1.0",
  "kind": "json-schema",
  "payload": {
    "name": "SdkRequirement",
    "artifact": "json-schema/sdk-requirement.json",
    "schema": {
      "$schema": "https://json-schema.org/draft/2020-12/schema",
      "$id": "https://omni.foundation/schemas/sdk-requirement.json",
      "title": "SdkRequirement",
      "type": "object",
      "additionalProperties": false,
      "required": [
        "language",
        "package_name",
        "package_version",
        "min_contract_major",
        "min_contract_minor"
      ],
      "properties": {
        "language": {
          "type": "string",
          "enum": [
            "PYTHON",
            "TYPESCRIPT"
          ]
        },
        "package_name": {
          "type": "string",
          "pattern": "^(?!.*[\\r\\n])(?:@[a-z0-9_.-]+/)?[a-z0-9][a-z0-9_.-]{0,127}$"
        },
        "package_version": {
          "type": "string",
          "pattern": "^(?!.*[\\r\\n])(?:[<>]=?|=)(?:0|[1-9][0-9]*)\\.(?:0|[1-9][0-9]*)\\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*)?(?:\\+[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*)?(?: +(?:[<>]=?|=)(?:0|[1-9][0-9]*)\\.(?:0|[1-9][0-9]*)\\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*)?(?:\\+[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*)?)*$"
        },
        "min_contract_major": {
          "type": "integer",
          "const": 1
        },
        "min_contract_minor": {
          "type": "integer",
          "minimum": 0,
          "maximum": 65535
        }
      }
    }
  }
}
```

```foundation-contract
{
  "source_id": "schema.api-descriptor.v1",
  "contract_version": "1.0",
  "kind": "json-schema",
  "payload": {
    "name": "ApiDescriptor",
    "artifact": "json-schema/api-descriptor.json",
    "schema": {
      "$schema": "https://json-schema.org/draft/2020-12/schema",
      "$id": "https://omni.foundation/schemas/api-descriptor.json",
      "title": "ApiDescriptor",
      "type": "object",
      "additionalProperties": false,
      "required": [
        "api_id",
        "api_version",
        "protocol",
        "base_uri",
        "operations"
      ],
      "properties": {
        "api_id": {
          "$ref": "schema://CommonTypes#/$defs/id"
        },
        "api_version": {
          "type": "string",
          "pattern": "^(?!.*[\\r\\n])(?:0|[1-9][0-9]*)\\.(?:0|[1-9][0-9]*)\\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*)?(?:\\+[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*)?$"
        },
        "protocol": {
          "type": "string",
          "enum": [
            "HTTP",
            "MCP",
            "WEBSOCKET"
          ]
        },
        "base_uri": {
          "type": "string",
          "pattern": "^(?!.*[\\r\\n])[A-Za-z][A-Za-z0-9+.-]*:[^\\r\\n]+$",
          "format": "uri"
        },
        "operations": {
          "type": "array",
          "items": {
            "$ref": "schema://ApiOperation"
          },
          "x-unordered": true,
          "minItems": 1,
          "uniqueItems": true
        }
      }
    }
  }
}
```

```foundation-contract
{
  "source_id": "schema.hook-descriptor.v1",
  "contract_version": "1.0",
  "kind": "json-schema",
  "payload": {
    "name": "HookDescriptor",
    "artifact": "json-schema/hook-descriptor.json",
    "schema": {
      "$schema": "https://json-schema.org/draft/2020-12/schema",
      "$id": "https://omni.foundation/schemas/hook-descriptor.json",
      "title": "HookDescriptor",
      "type": "object",
      "additionalProperties": false,
      "required": [
        "hook_id",
        "point",
        "actions",
        "approval_template_id",
        "approval_template_revision",
        "expression",
        "output_schema"
      ],
      "properties": {
        "hook_id": {
          "$ref": "schema://CommonTypes#/$defs/id"
        },
        "point": {
          "type": "string",
          "enum": [
            "PRE_DECISION",
            "POST_DECISION",
            "FIELD_PROJECTION",
            "REQUIRE_APPROVAL"
          ]
        },
        "actions": {
          "type": "array",
          "items": {
            "$ref": "schema://CommonTypes#/$defs/action_urn"
          },
          "x-unordered": true,
          "minItems": 1,
          "uniqueItems": true
        },
        "approval_template_id": {
          "anyOf": [
            {
              "$ref": "schema://CommonTypes#/$defs/id"
            },
            {
              "type": "null"
            }
          ]
        },
        "approval_template_revision": {
          "anyOf": [
            {
              "$ref": "schema://CommonTypes#/$defs/revision"
            },
            {
              "type": "null"
            }
          ]
        },
        "expression": {
          "type": "object",
          "additionalProperties": false,
          "description": "S02 supports only the literal TRUE expression; full PolicyExpr is UNCOVERED until S05.",
          "required": [
            "operator"
          ],
          "properties": {
            "operator": {
              "type": "string",
              "const": "TRUE"
            }
          }
        },
        "output_schema": {
          "type": "object",
          "additionalProperties": false,
          "required": [
            "fields"
          ],
          "properties": {
            "fields": {
              "type": "array",
              "items": {
                "type": "string",
                "pattern": "^(?!.*[\\r\\n])[a-z][a-z0-9_]{0,63}$"
              },
              "x-unordered": true,
              "uniqueItems": true
            }
          }
        }
      }
    }
  }
}
```

```foundation-contract
{
  "source_id": "schema.microfrontend-csp.v1",
  "contract_version": "1.0",
  "kind": "json-schema",
  "payload": {
    "name": "MicrofrontendCSP",
    "artifact": "json-schema/microfrontend-csp.json",
    "schema": {
      "$schema": "https://json-schema.org/draft/2020-12/schema",
      "$id": "https://omni.foundation/schemas/microfrontend-csp.json",
      "title": "MicrofrontendCSP",
      "type": "object",
      "additionalProperties": false,
      "required": [
        "script_src",
        "style_src",
        "connect_src",
        "img_src"
      ],
      "properties": {
        "script_src": {
          "type": "array",
          "items": {
            "type": "string",
            "minLength": 1,
            "maxLength": 512
          },
          "x-unordered": true,
          "uniqueItems": true
        },
        "style_src": {
          "type": "array",
          "items": {
            "type": "string",
            "minLength": 1,
            "maxLength": 512
          },
          "x-unordered": true,
          "uniqueItems": true
        },
        "connect_src": {
          "type": "array",
          "items": {
            "type": "string",
            "minLength": 1,
            "maxLength": 512
          },
          "x-unordered": true,
          "uniqueItems": true
        },
        "img_src": {
          "type": "array",
          "items": {
            "type": "string",
            "minLength": 1,
            "maxLength": 512
          },
          "x-unordered": true,
          "uniqueItems": true
        }
      }
    }
  }
}
```

```foundation-contract
{
  "source_id": "schema.microfrontend-descriptor.v1",
  "contract_version": "1.0",
  "kind": "json-schema",
  "payload": {
    "name": "MicrofrontendDescriptor",
    "artifact": "json-schema/microfrontend-descriptor.json",
    "schema": {
      "$schema": "https://json-schema.org/draft/2020-12/schema",
      "$id": "https://omni.foundation/schemas/microfrontend-descriptor.json",
      "title": "MicrofrontendDescriptor",
      "type": "object",
      "additionalProperties": false,
      "required": [
        "view_id",
        "entry_uri",
        "artifact_digest",
        "artifact_signatures",
        "required_actions",
        "shell_api_range",
        "csp"
      ],
      "properties": {
        "view_id": {
          "$ref": "schema://CommonTypes#/$defs/id"
        },
        "entry_uri": {
          "type": "string",
          "pattern": "^(?!.*[\\r\\n])[A-Za-z][A-Za-z0-9+.-]*:[^\\r\\n]+$",
          "format": "uri"
        },
        "artifact_digest": {
          "$ref": "schema://CommonTypes#/$defs/digest"
        },
        "artifact_signatures": {
          "type": "array",
          "items": {
            "$ref": "schema://CommonTypes#/$defs/jws"
          },
          "x-unordered": true,
          "minItems": 1,
          "maxItems": 8,
          "uniqueItems": true
        },
        "required_actions": {
          "type": "array",
          "items": {
            "$ref": "schema://CommonTypes#/$defs/action_urn"
          },
          "x-unordered": true,
          "uniqueItems": true
        },
        "shell_api_range": {
          "type": "string",
          "pattern": "^(?!.*[\\r\\n])(?:[<>]=?|=)(?:0|[1-9][0-9]*)\\.(?:0|[1-9][0-9]*)\\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*)?(?:\\+[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*)?(?: +(?:[<>]=?|=)(?:0|[1-9][0-9]*)\\.(?:0|[1-9][0-9]*)\\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*)?(?:\\+[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*)?)*$"
        },
        "csp": {
          "$ref": "schema://MicrofrontendCSP"
        }
      }
    }
  }
}
```

```foundation-contract
{
  "source_id": "schema.data-schema.v1",
  "contract_version": "1.0",
  "kind": "json-schema",
  "payload": {
    "name": "DataSchema",
    "artifact": "json-schema/data-schema.json",
    "schema": {
      "$schema": "https://json-schema.org/draft/2020-12/schema",
      "$id": "https://omni.foundation/schemas/data-schema.json",
      "title": "DataSchema",
      "type": "object",
      "additionalProperties": false,
      "required": [
        "schema",
        "schema_digest"
      ],
      "properties": {
        "schema": {
          "anyOf": [
            {
              "type": "object",
              "additionalProperties": false,
              "required": ["type"],
              "properties": {
                "type": {
                  "type": "string",
                  "enum": [
                    "string",
                    "number",
                    "integer",
                    "boolean",
                    "null"
                  ]
                },
                "description": {
                  "type": "string",
                  "minLength": 1,
                  "maxLength": 512
                },
                "minimum": {
                  "type": "number"
                },
                "maximum": {
                  "type": "number"
                },
                "minLength": {
                  "type": "integer",
                  "minimum": 0,
                  "maximum": 100000
                },
                "maxLength": {
                  "type": "integer",
                  "minimum": 0,
                  "maximum": 100000
                }
              }
            },
            {
              "type": "object",
              "additionalProperties": false,
              "required": [
                "type",
                "properties",
                "additionalProperties"
              ],
              "properties": {
                "type": {
                  "const": "object"
                },
                "description": {
                  "type": "string",
                  "minLength": 1,
                  "maxLength": 512
                },
                "additionalProperties": {
                  "const": false
                },
                "required": {
                  "type": "array",
                  "items": {
                    "type": "string",
                    "pattern": "^(?!.*[\\r\\n])[a-z][a-z0-9_]{0,63}$"
                  },
                  "x-unordered": true,
                  "uniqueItems": true
                },
                "properties": {
                  "type": "object",
                  "minProperties": 1,
                  "maxProperties": 128,
                  "propertyNames": {
                    "type": "string",
                    "pattern": "^(?!.*[\\r\\n])[a-z][a-z0-9_]{0,63}$"
                  },
                  "additionalProperties": {
                    "anyOf": [
                      {"type": "string", "maxLength": 100000},
                      {"type": "number"},
                      {"type": "integer"},
                      {"type": "boolean"},
                      {"type": "null"},
                      {"type": "array", "maxItems": 256, "items": {"anyOf": [{"type": "string", "maxLength": 100000}, {"type": "number"}, {"type": "integer"}, {"type": "boolean"}, {"type": "null"}]}},
                      {"type": "object", "additionalProperties": false, "required": ["type"], "properties": {"type": {"type": "string", "enum": ["string", "number", "integer", "boolean", "null"]}, "description": {"type": "string", "minLength": 1, "maxLength": 512}, "minimum": {"type": "number"}, "maximum": {"type": "number"}, "minLength": {"type": "integer", "minimum": 0, "maximum": 100000}, "maxLength": {"type": "integer", "minimum": 0, "maximum": 100000}}}
                    ]
                  },
                  "x-bounded-map": true
                }
              }
            }
          ]
        },
        "schema_digest": {
          "$ref": "schema://CommonTypes#/$defs/digest"
        }
      },
      "$defs": {
        "ScalarSchema": {
          "anyOf": [
            {
              "type": "object",
              "additionalProperties": false,
              "required": ["type"],
              "properties": {
                "type": {
                  "type": "string",
                  "enum": [
                    "string",
                    "number",
                    "integer",
                    "boolean",
                    "null"
                  ]
                },
                "description": {
                  "type": "string",
                  "minLength": 1,
                  "maxLength": 512
                },
                "minimum": {
                  "type": "number"
                },
                "maximum": {
                  "type": "number"
                },
                "minLength": {
                  "type": "integer",
                  "minimum": 0,
                  "maximum": 100000
                },
                "maxLength": {
                  "type": "integer",
                  "minimum": 0,
                  "maximum": 100000
                }
              }
            },
            {
              "type": "object",
              "additionalProperties": false,
              "required": [
                "type",
                "properties",
                "additionalProperties"
              ],
              "properties": {
                "type": {
                  "const": "object"
                },
                "description": {
                  "type": "string",
                  "minLength": 1,
                  "maxLength": 512
                },
                "additionalProperties": {
                  "const": false
                },
                "required": {
                  "type": "array",
                  "items": {
                    "type": "string",
                    "pattern": "^(?!.*[\\r\\n])[a-z][a-z0-9_]{0,63}$"
                  },
                  "x-unordered": true,
                  "uniqueItems": true
                },
                "properties": {
                  "type": "object",
                  "minProperties": 1,
                  "maxProperties": 128,
                  "propertyNames": {
                    "type": "string",
                    "pattern": "^(?!.*[\\r\\n])[a-z][a-z0-9_]{0,63}$"
                  },
                  "additionalProperties": {
                    "anyOf": [
                      {"type": "string", "maxLength": 100000},
                      {"type": "number"},
                      {"type": "integer"},
                      {"type": "boolean"},
                      {"type": "null"},
                      {"type": "array", "maxItems": 256, "items": {"anyOf": [{"type": "string", "maxLength": 100000}, {"type": "number"}, {"type": "integer"}, {"type": "boolean"}, {"type": "null"}]}},
                      {"type": "object", "additionalProperties": false, "required": ["type"], "properties": {"type": {"type": "string", "enum": ["string", "number", "integer", "boolean", "null"]}, "description": {"type": "string", "minLength": 1, "maxLength": 512}, "minimum": {"type": "number"}, "maximum": {"type": "number"}, "minLength": {"type": "integer", "minimum": 0, "maximum": 100000}, "maxLength": {"type": "integer", "minimum": 0, "maximum": 100000}}}
                    ]
                  },
                  "x-bounded-map": true
                }
              }
            }
          ]
        }
      }
    }
  }
}
```

```foundation-contract
{
  "source_id": "schema.event-schema.v1",
  "contract_version": "1.0",
  "kind": "json-schema",
  "payload": {
    "name": "EventSchema",
    "artifact": "json-schema/event-schema.json",
    "schema": {
      "$schema": "https://json-schema.org/draft/2020-12/schema",
      "$id": "https://omni.foundation/schemas/event-schema.json",
      "title": "EventSchema",
      "$ref": "schema://DataSchema#/properties/schema"
    }
  }
}
```

```foundation-contract
{
  "source_id": "schema.event-descriptor.v1",
  "contract_version": "1.0",
  "kind": "json-schema",
  "payload": {
    "name": "EventDescriptor",
    "artifact": "json-schema/event-descriptor.json",
    "schema": {
      "$schema": "https://json-schema.org/draft/2020-12/schema",
      "$id": "https://omni.foundation/schemas/event-descriptor.json",
      "title": "EventDescriptor",
      "type": "object",
      "additionalProperties": false,
      "required": [
        "event_type",
        "data_schema",
        "aggregate_type"
      ],
      "properties": {
        "event_type": {
          "type": "string",
          "pattern": "^(?!.*[\\r\\n])[a-z0-9]+(?:\\.[a-z0-9-]+)+\\.[a-z][a-z0-9-]{0,63}$"
        },
        "data_schema": {
          "$ref": "schema://DataSchema"
        },
        "aggregate_type": {
          "type": "string",
          "pattern": "^(?!.*[\\r\\n])[a-z][a-z0-9_-]{0,127}$"
        }
      }
    }
  }
}
```

```foundation-contract
{
  "source_id": "schema.usage-meter-descriptor.v1",
  "contract_version": "1.0",
  "kind": "json-schema",
  "payload": {
    "name": "UsageMeterDescriptor",
    "artifact": "json-schema/usage-meter-descriptor.json",
    "schema": {
      "$schema": "https://json-schema.org/draft/2020-12/schema",
      "$id": "https://omni.foundation/schemas/usage-meter-descriptor.json",
      "title": "UsageMeterDescriptor",
      "type": "object",
      "additionalProperties": false,
      "required": [
        "meter",
        "unit",
        "value_type",
        "aggregation",
        "correction_policy",
        "dimensions"
      ],
      "properties": {
        "meter": {
          "$ref": "schema://CommonTypes#/$defs/meter_urn"
        },
        "unit": {
          "type": "string",
          "pattern": "^(?!.*[\\r\\n])[a-z][a-z0-9_.-]{0,31}$"
        },
        "value_type": {
          "type": "string",
          "enum": [
            "INTEGER",
            "DECIMAL_STRING"
          ]
        },
        "aggregation": {
          "type": "string",
          "enum": [
            "SUM",
            "MAX",
            "LAST"
          ]
        },
        "correction_policy": {
          "type": "string",
          "const": "REVERSAL_ADJUSTMENT_V1"
        },
        "dimensions": {
          "type": "array",
          "items": {
            "type": "string",
            "pattern": "^(?!.*[\\r\\n])[a-z][a-z0-9_]{0,63}$"
          },
          "x-unordered": true,
          "uniqueItems": true
        }
      }
    }
  }
}
```

```foundation-contract
{
  "source_id": "schema.namespace-ownership.v1",
  "contract_version": "1.0",
  "kind": "json-schema",
  "payload": {
    "name": "NamespaceOwnership",
    "artifact": "json-schema/namespace-ownership.json",
    "schema": {
      "$schema": "https://json-schema.org/draft/2020-12/schema",
      "$id": "https://omni.foundation/schemas/namespace-ownership.json",
      "title": "NamespaceOwnership",
      "type": "object",
      "additionalProperties": false,
      "required": [
        "namespace",
        "scope",
        "owner_publisher_id",
        "allowed_prefixes",
        "valid_until",
        "delegation_revision"
      ],
      "properties": {
        "namespace": {
          "$ref": "schema://CommonTypes#/$defs/namespace"
        },
        "scope": {
          "type": "string",
          "enum": [
            "GLOBAL",
            "TENANT"
          ]
        },
        "tenant_id": {
          "$ref": "schema://CommonTypes#/$defs/tenant_id"
        },
        "owner_publisher_id": {
          "$ref": "schema://CommonTypes#/$defs/id"
        },
        "delegation_id": {
          "$ref": "schema://CommonTypes#/$defs/id"
        },
        "allowed_prefixes": {
          "type": "array",
          "items": {
            "$ref": "schema://CommonTypes#/$defs/namespace"
          },
          "x-unordered": true,
          "uniqueItems": true
        },
        "valid_until": {
          "$ref": "schema://CommonTypes#/$defs/time"
        },
        "delegation_revision": {
          "$ref": "schema://CommonTypes#/$defs/revision"
        }
      },
      "allOf": [
        {
          "if": {"properties": {"scope": {"const": "GLOBAL"}}, "required": ["scope"]},
          "then": {"not": {"required": ["tenant_id"]}}
        },
        {
          "if": {"properties": {"scope": {"const": "TENANT"}}, "required": ["scope"]},
          "then": {"required": ["tenant_id"]}
        }
      ]
    }
  }
}
```

```foundation-contract
{
  "source_id": "schema.manifest-set.v1",
  "contract_version": "1.0",
  "kind": "json-schema",
  "payload": {
    "name": "ManifestSet",
    "artifact": "json-schema/manifest-set.json",
    "schema": {
      "$schema": "https://json-schema.org/draft/2020-12/schema",
      "$id": "https://omni.foundation/schemas/manifest-set.json",
      "title": "ManifestSet",
      "type": "object",
      "additionalProperties": false,
      "required": [
        "schema",
        "contract_version",
        "entries"
      ],
      "properties": {
        "schema": {
          "type": "string",
          "const": "omni.foundation.manifest-set.v1"
        },
        "contract_version": {
          "type": "string",
          "const": "1.0"
        },
        "entries": {
          "type": "array",
          "items": {
            "type": "object",
            "additionalProperties": false,
            "required": [
              "publisher_id",
              "module_id",
              "manifest_revision",
              "manifest_digest",
              "action"
            ],
            "properties": {
              "publisher_id": {
                "$ref": "schema://CommonTypes#/$defs/id"
              },
              "module_id": {
                "$ref": "schema://CommonTypes#/$defs/id"
              },
              "manifest_revision": {
                "$ref": "schema://CommonTypes#/$defs/revision"
              },
              "manifest_digest": {
                "$ref": "schema://CommonTypes#/$defs/digest"
              },
              "action": {
                "$ref": "schema://CommonTypes#/$defs/action_urn"
              }
            }
          },
          "x-unordered": true,
          "x-deduplicate-before-digest": true
        }
      }
    }
  }
}
```

```foundation-contract
{
  "source_id": "schema.approval-request-operation.v1",
  "contract_version": "1.0",
  "kind": "json-schema",
  "payload": {
    "name": "ApprovalRequestOperation",
    "artifact": "json-schema/approval-request-operation.json",
    "schema": {
      "$schema": "https://json-schema.org/draft/2020-12/schema",
      "$id": "https://omni.foundation/schemas/approval-request-operation.json",
      "title": "ApprovalRequestOperation",
      "type": "object",
      "additionalProperties": false,
      "required": [
        "target_scope_digest",
        "approval_request_action",
        "approval_operation_digest"
      ],
      "properties": {
        "target_scope_digest": {
          "$ref": "schema://CommonTypes#/$defs/digest"
        },
        "approval_request_action": {
          "$ref": "schema://CommonTypes#/$defs/action_urn"
        },
        "approval_operation_digest": {
          "$ref": "schema://CommonTypes#/$defs/digest"
        }
      }
    }
  }
}
```

```foundation-contract
{
  "source_id": "schema.manifest.v1",
  "contract_version": "1.0",
  "kind": "json-schema",
  "payload": {
    "name": "Manifest",
    "artifact": "json-schema/manifest.json",
    "schema": {
      "$schema": "https://json-schema.org/draft/2020-12/schema",
      "$id": "https://omni.foundation/schemas/manifest.json",
      "title": "Manifest",
      "type": "object",
      "additionalProperties": false,
      "required": [
        "schema",
        "contract_version",
        "required_features",
        "min_reader_minor",
        "publisher_id",
        "module_id",
        "module_namespace",
        "module_version",
        "manifest_revision",
        "created_at",
        "workload",
        "apis",
        "sdk_requirements",
        "required_capabilities",
        "resources",
        "actions",
        "hooks",
        "microfrontends",
        "events",
        "usage_meters",
        "reconciliation",
        "extensions",
        "manifest_digest",
        "signatures"
      ],
      "properties": {
        "schema": {
          "type": "string",
          "const": "omni.foundation.manifest.v1"
        },
        "contract_version": {
          "type": "string",
          "const": "1.0"
        },
        "required_features": {
          "type": "array",
          "items": {
            "type": "string",
            "pattern": "^(?!.*[\\r\\n])[a-z][a-z0-9-]{0,127}$"
          },
          "x-unordered": true,
          "uniqueItems": true
        },
        "min_reader_minor": {
          "type": "integer",
          "minimum": 0,
          "maximum": 65535
        },
        "publisher_id": {
          "$ref": "schema://CommonTypes#/$defs/id"
        },
        "module_id": {
          "$ref": "schema://CommonTypes#/$defs/id"
        },
        "module_namespace": {
          "type": "string",
          "pattern": "^(?!.*[\\r\\n])[a-z][a-z0-9-]{0,62}(?:\\.[a-z][a-z0-9-]{0,62})+$"
        },
        "module_version": {
          "type": "string",
          "pattern": "^(?!.*[\\r\\n])(?:0|[1-9][0-9]*)\\.(?:0|[1-9][0-9]*)\\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*)?(?:\\+[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*)?$"
        },
        "manifest_revision": {
          "$ref": "schema://CommonTypes#/$defs/revision"
        },
        "created_at": {
          "$ref": "schema://CommonTypes#/$defs/time"
        },
        "workload": {
          "$ref": "schema://WorkloadDescriptor"
        },
        "apis": {
          "type": "array",
          "items": {
            "$ref": "schema://ApiDescriptor"
          },
          "x-unordered": true,
          "minItems": 1,
          "uniqueItems": true
        },
        "sdk_requirements": {
          "type": "array",
          "items": {
            "$ref": "schema://SdkRequirement"
          },
          "x-unordered": true,
          "minItems": 1,
          "uniqueItems": true
        },
        "required_capabilities": {
          "type": "array",
          "items": {
            "$ref": "schema://CommonTypes#/$defs/capability_urn"
          },
          "x-unordered": true,
          "uniqueItems": true
        },
        "resources": {
          "type": "array",
          "items": {
            "$ref": "schema://ResourceDescriptor"
          },
          "x-unordered": true,
          "minItems": 1,
          "uniqueItems": true
        },
        "actions": {
          "type": "array",
          "items": {
            "$ref": "schema://ActionDescriptor"
          },
          "x-unordered": true,
          "minItems": 1,
          "uniqueItems": true
        },
        "hooks": {
          "type": "array",
          "items": {
            "$ref": "schema://HookDescriptor"
          },
          "x-unordered": true,
          "uniqueItems": true
        },
        "microfrontends": {
          "type": "array",
          "items": {
            "$ref": "schema://MicrofrontendDescriptor"
          },
          "x-unordered": true,
          "uniqueItems": true
        },
        "events": {
          "type": "array",
          "items": {
            "$ref": "schema://EventDescriptor"
          },
          "x-unordered": true,
          "uniqueItems": true
        },
        "usage_meters": {
          "type": "array",
          "items": {
            "$ref": "schema://UsageMeterDescriptor"
          },
          "x-unordered": true,
          "uniqueItems": true
        },
        "environment_bindings": {
          "type": "array",
          "items": {
            "$ref": "schema://EnvironmentBinding"
          },
          "x-unordered": true,
          "uniqueItems": true
        },
        "reconciliation": {
          "$ref": "schema://ReconciliationDescriptor"
        },
        "extensions": {
          "type": "object",
          "maxProperties": 128,
          "propertyNames": {
            "type": "string",
            "pattern": "^(?!.*[\\r\\n])(?:[a-z][a-z0-9-]{0,62}(?:\\.[a-z][a-z0-9-]{0,62})*|tenant-[a-z][a-z0-9-]{0,55}:[a-z][a-z0-9-]{0,62}(?:\\.[a-z][a-z0-9-]{0,62})*)$"
          },
          "additionalProperties": {
            "$ref": "schema://CommonTypes#/$defs/json"
          },
          "x-bounded-map": true
        },
        "manifest_digest": {
          "$ref": "schema://CommonTypes#/$defs/digest"
        },
        "signatures": {
          "type": "array",
          "items": {
            "$ref": "schema://CommonTypes#/$defs/jws"
          },
          "x-unordered": true,
          "minItems": 1,
          "maxItems": 8,
          "uniqueItems": true
        }
      }
    }
  }
}
```
```foundation-contract
{
  "source_id": "problem-mapping.v1",
  "contract_version": "1.0",
  "kind": "problem-mapping",
  "payload": {
    "errors": [
      {"error_code": "invalid_request", "status": 400, "retryable": false},
      {"error_code": "invalid_urn", "status": 400, "retryable": false},
      {"error_code": "invalid_cursor", "status": 400, "retryable": false},
      {"error_code": "cursor_binding_mismatch", "status": 400, "retryable": false},
      {"error_code": "context_mismatch", "status": 400, "retryable": false},
      {"error_code": "unauthenticated", "status": 401, "retryable": false},
      {"error_code": "forbidden", "status": 403, "retryable": false},
      {"error_code": "approval_required", "status": 403, "retryable": false},
      {"error_code": "grant_invalid", "status": 403, "retryable": false},
      {"error_code": "not_found", "status": 404, "retryable": false},
      {"error_code": "cursor_stale", "status": 410, "retryable": false},
      {"error_code": "revision_conflict", "status": 409, "retryable": true},
      {"error_code": "idempotency_conflict", "status": 409, "retryable": false},
      {"error_code": "idempotency_in_progress", "status": 409, "retryable": true},
      {"error_code": "snapshot_stale", "status": 409, "retryable": true},
      {"error_code": "revocation_gap", "status": 409, "retryable": false},
      {"error_code": "integrity_error", "status": 409, "retryable": false},
      {"error_code": "rate_limited", "status": 429, "retryable": true},
      {"error_code": "fence_unavailable", "status": 503, "retryable": true},
      {"error_code": "unavailable", "status": 503, "retryable": "idempotent"},
      {"error_code": "outcome_unknown", "status": 503, "retryable": false},
      {"error_code": "internal", "status": 500, "retryable": "idempotent"}
    ]
  }
}
```

```foundation-contract
{
  "source_id": "vectors.workload-registration.v1",
  "contract_version": "1.0",
  "kind": "vectors",
  "payload": {
    "artifact": "vectors/workload-registration.json",
    "forbidden_side_effects": ["business_write", "grant_consumption", "permit_issuance", "success_audit", "external_send"],
    "values": {
      "golden": {"contract_version":"1.0","manifest_digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","registration_revision":"1","schema":"omni.foundation.workload-registration-descriptor.v1","workload_id":"wl_example","workload_key_thumbprint":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
      "full-one": {"contract_version":"1.0","manifest_digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","registration_revision":"1","schema":"omni.foundation.workload-registration-descriptor.v1","workload_id":"wl_example","workload_key_thumbprint":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","descriptor_digest":"sha256:8f9c3bb64035388ae75df0ba9b1c8ff5a8663f4415bb709487495f35d30daeae","signatures":["AA.AA.AA"]},
      "full-eight": {"contract_version":"1.0","manifest_digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","registration_revision":"1","schema":"omni.foundation.workload-registration-descriptor.v1","workload_id":"wl_example","workload_key_thumbprint":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","descriptor_digest":"sha256:8f9c3bb64035388ae75df0ba9b1c8ff5a8663f4415bb709487495f35d30daeae","signatures":["AA.AA.AA","MQ.AA.AA","Mg.AA.AA","Mw.AA.AA","NA.AA.AA","NQ.AA.AA","Ng.AA.AA","Nw.AA.AA"]}
    },
    "vectors": [
      {
        "vector_id": "workload.golden.preimage",
        "operation": "descriptor",
        "form": "preimage",
        "input": {"value_ref": "golden"},
        "expected": {"accepted": true, "error_code": null, "canonical_raw_text": "{\"contract_version\":\"1.0\",\"manifest_digest\":\"sha256:1111111111111111111111111111111111111111111111111111111111111111\",\"registration_revision\":\"1\",\"schema\":\"omni.foundation.workload-registration-descriptor.v1\",\"workload_id\":\"wl_example\",\"workload_key_thumbprint\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}", "digest": "sha256:8f9c3bb64035388ae75df0ba9b1c8ff5a8663f4415bb709487495f35d30daeae"},
        "provenance": "wire-contract.md:243-249 normative Workload golden"
      },
      {
        "vector_id": "workload.golden.full-one-compact-shape",
        "operation": "descriptor",
        "form": "full",
        "input": {"value_ref": "full-one"},
        "expected": {"accepted": true, "error_code": null, "digest": "sha256:8f9c3bb64035388ae75df0ba9b1c8ff5a8663f4415bb709487495f35d30daeae"},
        "provenance": "wire-contract.md:228-249,373; Compact shape fixture only",
        "signature_semantics": "UNCOVERED"
      },
      {
        "vector_id": "workload.full-eight-compact-shapes",
        "operation": "descriptor",
        "form": "full",
        "input": {"value_ref": "full-eight"},
        "expected": {"accepted": true, "error_code": null, "digest": "sha256:8f9c3bb64035388ae75df0ba9b1c8ff5a8663f4415bb709487495f35d30daeae"},
        "provenance": "wire-contract.md:373 maximum signature count; no JWS validity assertion",
        "signature_semantics": "UNCOVERED"
      },
      {
        "vector_id": "workload.revision.zero-is-valid-scalar",
        "operation": "descriptor",
        "form": "preimage",
        "input": {"value_ref": "golden", "mutations": [{"op": "set", "path": ["registration_revision"], "value": "0"}]},
        "expected": {"accepted": true, "error_code": null},
        "provenance": "wire-contract.md:21-24; first assigned revision remains UNCOVERED"
      },
      {
        "vector_id": "workload.revision.uint64-max",
        "operation": "descriptor",
        "form": "preimage",
        "input": {"value_ref": "golden", "mutations": [{"op": "set", "path": ["registration_revision"], "value": "18446744073709551615"}]},
        "expected": {"accepted": true, "error_code": null},
        "provenance": "wire-contract.md:23 inclusive upper bound"
      },
      {
        "vector_id": "workload.revision.uint64-overflow",
        "operation": "descriptor",
        "form": "preimage",
        "input": {"value_ref": "golden", "mutations": [{"op": "set", "path": ["registration_revision"], "value": "18446744073709551616"}]},
        "expected": {"accepted": false, "error_code": "invalid_request"},
        "provenance": "wire-contract.md:23 one above upper bound"
      },
      {
        "vector_id": "workload.revision.leading-zero",
        "operation": "descriptor",
        "form": "preimage",
        "input": {"value_ref": "golden", "mutations": [{"op": "set", "path": ["registration_revision"], "value": "01"}]},
        "expected": {"accepted": false, "error_code": "invalid_request"},
        "provenance": "wire-contract.md:23"
      },
      {
        "vector_id": "workload.revision.negative",
        "operation": "descriptor",
        "form": "preimage",
        "input": {"value_ref": "golden", "mutations": [{"op": "set", "path": ["registration_revision"], "value": "-1"}]},
        "expected": {"accepted": false, "error_code": "invalid_request"},
        "provenance": "wire-contract.md:23 unsigned decimal revision"
      },
      {
        "vector_id": "workload.revision.number-not-string",
        "operation": "descriptor",
        "form": "preimage",
        "input": {"value_ref": "golden", "mutations": [{"op": "set", "path": ["registration_revision"], "value": 1}]},
        "expected": {"accepted": false, "error_code": "invalid_request"},
        "provenance": "wire-contract.md:23,74"
      },
      {
        "vector_id": "workload.unknown-state-field",
        "operation": "descriptor",
        "form": "preimage",
        "input": {"value_ref": "golden", "mutations": [{"op": "set", "path": ["state"], "value": "ACTIVE"}]},
        "expected": {"accepted": false, "error_code": "invalid_request"},
        "provenance": "wire-contract.md:228-251 closed preimage; state is never silently ignored"
      },
      {
        "vector_id": "workload.missing-required-field",
        "operation": "descriptor",
        "form": "preimage",
        "input": {"value_ref": "golden", "mutations": [{"op": "delete", "path": ["workload_id"]}]},
        "expected": {"accepted": false, "error_code": "invalid_request"},
        "provenance": "wire-contract.md:228-239"
      },
      {
        "vector_id": "workload.null-is-not-omitted",
        "operation": "descriptor",
        "form": "preimage",
        "input": {"value_ref": "golden", "mutations": [{"op": "set", "path": ["workload_id"], "value": null}]},
        "expected": {"accepted": false, "error_code": "invalid_request"},
        "provenance": "wire-contract.md:33"
      },
      {
        "vector_id": "workload.preimage-rejects-derived-digest",
        "operation": "descriptor",
        "form": "preimage",
        "input": {"value_ref": "full-one"},
        "expected": {"accepted": false, "error_code": "invalid_request"},
        "provenance": "wire-contract.md:243 omitted derived fields are forbidden in the closed preimage"
      },
      {
        "vector_id": "workload.full-requires-signatures",
        "operation": "descriptor",
        "form": "full",
        "input": {"value_ref": "full-one", "mutations": [{"op": "delete", "path": ["signatures"]}]},
        "expected": {"accepted": false, "error_code": "invalid_request"},
        "provenance": "wire-contract.md:228-239"
      },
      {
        "vector_id": "workload.signatures.zero",
        "operation": "descriptor",
        "form": "full",
        "input": {"value_ref": "full-one", "mutations": [{"op": "set", "path": ["signatures"], "value": []}]},
        "expected": {"accepted": false, "error_code": "invalid_request"},
        "provenance": "wire-contract.md:373 one below minimum"
      },
      {
        "vector_id": "workload.signatures.nine",
        "operation": "descriptor",
        "form": "full",
        "input": {"value_ref": "full-one", "mutations": [{"op": "set", "path": ["signatures"], "value": ["AA.AA.AA","MQ.AA.AA","Mg.AA.AA","Mw.AA.AA","NA.AA.AA","NQ.AA.AA","Ng.AA.AA","Nw.AA.AA","OA.AA.AA"]}]},
        "expected": {"accepted": false, "error_code": "invalid_request"},
        "provenance": "wire-contract.md:373 one above maximum"
      },
      {
        "vector_id": "workload.signature.not-compact",
        "operation": "descriptor",
        "form": "full",
        "input": {"value_ref": "full-one", "mutations": [{"op": "set", "path": ["signatures", 0], "value": "not-a-jws"}]},
        "expected": {"accepted": false, "error_code": "invalid_request"},
        "provenance": "wire-contract.md:31 generic Compact shape only"
      },
      {
        "vector_id": "workload.signature.max-ascii-bytes",
        "operation": "descriptor",
        "form": "full",
        "input": {"value_ref": "full-one", "mutations": [{"op": "compact_signature", "path": ["signatures", 0], "segments": [2, 8190, 8190]}]},
        "expected": {"accepted": true, "error_code": null},
        "provenance": "wire-contract.md:373 exactly 16384 ASCII bytes",
        "signature_semantics": "UNCOVERED"
      },
      {
        "vector_id": "workload.signature.over-max-ascii-bytes",
        "operation": "descriptor",
        "form": "full",
        "input": {"value_ref": "full-one", "mutations": [{"op": "compact_signature", "path": ["signatures", 0], "segments": [3, 8190, 8190]}]},
        "expected": {"accepted": false, "error_code": "invalid_request"},
        "provenance": "wire-contract.md:373 exactly 16385 ASCII bytes"
      },
      {
        "vector_id": "workload.raw.duplicate-key-before-schema",
        "operation": "descriptor",
        "form": "preimage",
        "input": {"raw_text": "{\"schema\":\"omni.foundation.workload-registration-descriptor.v1\",\"schema\":\"duplicate\"}"},
        "expected": {"accepted": false, "error_code": "invalid_request"},
        "provenance": "wire-contract.md:78 raw duplicate-key gate precedes ordinary parsing and digest"
      },
      {
        "vector_id": "workload.digest.known-answer",
        "operation": "digest",
        "input": {"value_ref": "golden"},
        "expected": {"accepted": true, "error_code": null, "canonical_raw_text": "{\"contract_version\":\"1.0\",\"manifest_digest\":\"sha256:1111111111111111111111111111111111111111111111111111111111111111\",\"registration_revision\":\"1\",\"schema\":\"omni.foundation.workload-registration-descriptor.v1\",\"workload_id\":\"wl_example\",\"workload_key_thumbprint\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}", "digest": "sha256:8f9c3bb64035388ae75df0ba9b1c8ff5a8663f4415bb709487495f35d30daeae"},
        "provenance": "wire-contract.md:142,243-249 normative domain and digest"
      },
      {
        "vector_id": "workload.digest.wrong-domain",
        "operation": "digest",
        "domain": "omni.foundation.workload-registration.v2",
        "input": {"value_ref": "golden"},
        "expected": {"accepted": false, "error_code": "integrity_error"},
        "provenance": "wire-contract.md:82-86,142 fixed domain"
      },
      {
        "vector_id": "workload.digest.missing-domain-nul",
        "operation": "digest_without_separator",
        "input": {"value_ref": "golden"},
        "expected": {"accepted": false, "error_code": "integrity_error", "digest_not_equal": "sha256:8f9c3bb64035388ae75df0ba9b1c8ff5a8663f4415bb709487495f35d30daeae"},
        "provenance": "wire-contract.md:84 independent negative oracle omits the required 0x00"
      },
      {
        "vector_id": "workload.digest.full-object-is-not-preimage",
        "operation": "digest",
        "input": {"value_ref": "full-one"},
        "expected": {"accepted": false, "error_code": "invalid_request"},
        "provenance": "wire-contract.md:142,243 derived digest and signatures cannot enter the preimage"
      },
      {
        "vector_id": "workload.digest.revision-minus-one-changes-digest",
        "operation": "digest",
        "input": {"value_ref": "golden", "mutations": [{"op": "set", "path": ["registration_revision"], "value": "0"}]},
        "expected": {"accepted": true, "error_code": null, "digest_not_equal": "sha256:8f9c3bb64035388ae75df0ba9b1c8ff5a8663f4415bb709487495f35d30daeae"},
        "provenance": "wire-contract.md:249 revision change must change the digest; no new golden is invented"
      },
      {
        "vector_id": "workload.digest.revision-plus-one-changes-digest",
        "operation": "digest",
        "input": {"value_ref": "golden", "mutations": [{"op": "set", "path": ["registration_revision"], "value": "2"}]},
        "expected": {"accepted": true, "error_code": null, "digest_not_equal": "sha256:8f9c3bb64035388ae75df0ba9b1c8ff5a8663f4415bb709487495f35d30daeae"},
        "provenance": "wire-contract.md:249 revision change must change the digest; no new golden is invented"
      },
      {
        "vector_id": "workload.digest.manifest-change-changes-digest",
        "operation": "digest",
        "input": {"value_ref": "golden", "mutations": [{"op": "set", "path": ["manifest_digest"], "value": "sha256:1111111111111111111111111111111111111111111111111111111111111112"}]},
        "expected": {"accepted": true, "error_code": null, "digest_not_equal": "sha256:8f9c3bb64035388ae75df0ba9b1c8ff5a8663f4415bb709487495f35d30daeae"},
        "provenance": "wire-contract.md:249 Manifest digest change must change the digest"
      },
      {
        "vector_id": "workload.digest.key-change-changes-digest",
        "operation": "digest",
        "input": {"value_ref": "golden", "mutations": [{"op": "set", "path": ["workload_key_thumbprint"], "value": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB"}]},
        "expected": {"accepted": true, "error_code": null, "digest_not_equal": "sha256:8f9c3bb64035388ae75df0ba9b1c8ff5a8663f4415bb709487495f35d30daeae"},
        "provenance": "wire-contract.md:249 key thumbprint change must change the digest"
      }
    ]
  }
}
```

```foundation-contract
{
  "source_id": "vectors.registration-facts.v1",
  "contract_version": "1.0",
  "kind": "vectors",
  "payload": {
    "artifact": "vectors/registration-facts.json",
    "forbidden_side_effects": [
      "business_write",
      "grant_consumption",
      "permit_issuance",
      "success_audit",
      "external_send"
    ],
    "values": {
      "active": {
        "manifest": {
          "publisher_id": "pub_example",
          "module_id": "mod_example",
          "manifest_revision": "9",
          "manifest_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "state": "ACTIVE"
        },
        "workload": {
          "workload_id": "wl_example",
          "state": "ACTIVE",
          "revision": "3"
        }
      },
      "manifest-accepted": {
        "manifest": {
          "publisher_id": "pub_example",
          "module_id": "mod_example",
          "manifest_revision": "8",
          "manifest_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "state": "ACCEPTED"
        },
        "workload": {
          "workload_id": "wl_example",
          "state": "ACTIVE",
          "revision": "3"
        }
      },
      "manifest-disabled": {
        "manifest": {
          "publisher_id": "pub_example",
          "module_id": "mod_example",
          "manifest_revision": "10",
          "manifest_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "state": "DISABLED"
        },
        "workload": {
          "workload_id": "wl_example",
          "state": "ACTIVE",
          "revision": "3"
        }
      },
      "manifest-revoked": {
        "manifest": {
          "publisher_id": "pub_example",
          "module_id": "mod_example",
          "manifest_revision": "11",
          "manifest_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "state": "REVOKED"
        },
        "workload": {
          "workload_id": "wl_example",
          "state": "ACTIVE",
          "revision": "3"
        }
      },
      "workload-disabled": {
        "manifest": {
          "publisher_id": "pub_example",
          "module_id": "mod_example",
          "manifest_revision": "9",
          "manifest_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "state": "ACTIVE"
        },
        "workload": {
          "workload_id": "wl_example",
          "state": "DISABLED",
          "revision": "4"
        }
      },
      "workload-revoked": {
        "manifest": {
          "publisher_id": "pub_example",
          "module_id": "mod_example",
          "manifest_revision": "9",
          "manifest_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "state": "ACTIVE"
        },
        "workload": {
          "workload_id": "wl_example",
          "state": "REVOKED",
          "revision": "5"
        }
      }
    },
    "vectors": [
      {
        "vector_id": "registration.read.manifest.accepted",
        "operation": "registration_facts_read",
        "input": {
          "value_ref": "manifest-accepted",
          "expected_manifest_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "expected_workload_id": "wl_example",
          "registration_facts_digest": "sha256:79bd9ebcfd1ca1cc4fb0661e384dcb69a8302035154b131f50ad483f745c3509"
        },
        "expected": {
          "accepted": true,
          "error_code": null,
          "canonical_hex": "7b226d616e6966657374223a7b226d616e69666573745f646967657374223a227368613235363a61616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161222c226d616e69666573745f7265766973696f6e223a2238222c226d6f64756c655f6964223a226d6f645f6578616d706c65222c227075626c69736865725f6964223a227075625f6578616d706c65222c227374617465223a224143434550544544227d2c22776f726b6c6f6164223a7b227265766973696f6e223a2233222c227374617465223a22414354495645222c22776f726b6c6f61645f6964223a22776c5f6578616d706c65227d7d",
          "digest": "sha256:79bd9ebcfd1ca1cc4fb0661e384dcb69a8302035154b131f50ad483f745c3509"
        },
        "provenance": "wire-contract.md 1.3,8.3; manifest ACCEPTED is a readable Contract 1.0 initial-set state"
      },
      {
        "vector_id": "registration.read.manifest.active",
        "operation": "registration_facts_read",
        "input": {
          "value_ref": "active",
          "expected_manifest_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "expected_workload_id": "wl_example",
          "registration_facts_digest": "sha256:f0fa2290f842a1c8678b77ef78a5f16e8a6a41fd9b43ae0bed7fe8af0a7e6784"
        },
        "expected": {
          "accepted": true,
          "error_code": null,
          "canonical_hex": "7b226d616e6966657374223a7b226d616e69666573745f646967657374223a227368613235363a61616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161222c226d616e69666573745f7265766973696f6e223a2239222c226d6f64756c655f6964223a226d6f645f6578616d706c65222c227075626c69736865725f6964223a227075625f6578616d706c65222c227374617465223a22414354495645227d2c22776f726b6c6f6164223a7b227265766973696f6e223a2233222c227374617465223a22414354495645222c22776f726b6c6f61645f6964223a22776c5f6578616d706c65227d7d",
          "digest": "sha256:f0fa2290f842a1c8678b77ef78a5f16e8a6a41fd9b43ae0bed7fe8af0a7e6784"
        },
        "provenance": "wire-contract.md 1.3,8.3; manifest ACTIVE is a readable Contract 1.0 initial-set state"
      },
      {
        "vector_id": "registration.read.manifest.disabled",
        "operation": "registration_facts_read",
        "input": {
          "value_ref": "manifest-disabled",
          "expected_manifest_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "expected_workload_id": "wl_example",
          "registration_facts_digest": "sha256:95bb1d0b48ffe364d190dbf1db1da7d9bd1ff3cd894133d665ead241e23c2c0b"
        },
        "expected": {
          "accepted": true,
          "error_code": null,
          "canonical_hex": "7b226d616e6966657374223a7b226d616e69666573745f646967657374223a227368613235363a61616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161222c226d616e69666573745f7265766973696f6e223a223130222c226d6f64756c655f6964223a226d6f645f6578616d706c65222c227075626c69736865725f6964223a227075625f6578616d706c65222c227374617465223a2244495341424c4544227d2c22776f726b6c6f6164223a7b227265766973696f6e223a2233222c227374617465223a22414354495645222c22776f726b6c6f61645f6964223a22776c5f6578616d706c65227d7d",
          "digest": "sha256:95bb1d0b48ffe364d190dbf1db1da7d9bd1ff3cd894133d665ead241e23c2c0b"
        },
        "provenance": "wire-contract.md 1.3,8.3; manifest DISABLED is a readable Contract 1.0 initial-set state"
      },
      {
        "vector_id": "registration.read.manifest.revoked",
        "operation": "registration_facts_read",
        "input": {
          "value_ref": "manifest-revoked",
          "expected_manifest_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "expected_workload_id": "wl_example",
          "registration_facts_digest": "sha256:f80dc9b260496a00d26a2b052c92483cf530d840decb1bcfb4faeafa120af633"
        },
        "expected": {
          "accepted": true,
          "error_code": null,
          "canonical_hex": "7b226d616e6966657374223a7b226d616e69666573745f646967657374223a227368613235363a61616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161222c226d616e69666573745f7265766973696f6e223a223131222c226d6f64756c655f6964223a226d6f645f6578616d706c65222c227075626c69736865725f6964223a227075625f6578616d706c65222c227374617465223a225245564f4b4544227d2c22776f726b6c6f6164223a7b227265766973696f6e223a2233222c227374617465223a22414354495645222c22776f726b6c6f61645f6964223a22776c5f6578616d706c65227d7d",
          "digest": "sha256:f80dc9b260496a00d26a2b052c92483cf530d840decb1bcfb4faeafa120af633"
        },
        "provenance": "wire-contract.md 1.3,8.3; manifest REVOKED is a readable Contract 1.0 initial-set state"
      },
      {
        "vector_id": "registration.execute.manifest.accepted",
        "operation": "registration_facts_execute",
        "input": {
          "value_ref": "manifest-accepted",
          "expected_manifest_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "expected_workload_id": "wl_example",
          "registration_facts_digest": "sha256:79bd9ebcfd1ca1cc4fb0661e384dcb69a8302035154b131f50ad483f745c3509"
        },
        "expected": {
          "accepted": false,
          "error_code": "forbidden"
        },
        "provenance": "wire-contract.md 8.3; readable ACCEPTED facts fail execution without side effects"
      },
      {
        "vector_id": "registration.execute.manifest.active",
        "operation": "registration_facts_execute",
        "input": {
          "value_ref": "active",
          "expected_manifest_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "expected_workload_id": "wl_example",
          "registration_facts_digest": "sha256:f0fa2290f842a1c8678b77ef78a5f16e8a6a41fd9b43ae0bed7fe8af0a7e6784"
        },
        "expected": {
          "accepted": true,
          "error_code": null,
          "canonical_hex": "7b226d616e6966657374223a7b226d616e69666573745f646967657374223a227368613235363a61616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161222c226d616e69666573745f7265766973696f6e223a2239222c226d6f64756c655f6964223a226d6f645f6578616d706c65222c227075626c69736865725f6964223a227075625f6578616d706c65222c227374617465223a22414354495645227d2c22776f726b6c6f6164223a7b227265766973696f6e223a2233222c227374617465223a22414354495645222c22776f726b6c6f61645f6964223a22776c5f6578616d706c65227d7d",
          "digest": "sha256:f0fa2290f842a1c8678b77ef78a5f16e8a6a41fd9b43ae0bed7fe8af0a7e6784"
        },
        "provenance": "wire-contract.md 8.3; only ACTIVE manifest and workload pass execution"
      },
      {
        "vector_id": "registration.execute.manifest.disabled",
        "operation": "registration_facts_execute",
        "input": {
          "value_ref": "manifest-disabled",
          "expected_manifest_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "expected_workload_id": "wl_example",
          "registration_facts_digest": "sha256:95bb1d0b48ffe364d190dbf1db1da7d9bd1ff3cd894133d665ead241e23c2c0b"
        },
        "expected": {
          "accepted": false,
          "error_code": "forbidden"
        },
        "provenance": "wire-contract.md 8.3; readable DISABLED facts fail execution without side effects"
      },
      {
        "vector_id": "registration.execute.manifest.revoked",
        "operation": "registration_facts_execute",
        "input": {
          "value_ref": "manifest-revoked",
          "expected_manifest_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "expected_workload_id": "wl_example",
          "registration_facts_digest": "sha256:f80dc9b260496a00d26a2b052c92483cf530d840decb1bcfb4faeafa120af633"
        },
        "expected": {
          "accepted": false,
          "error_code": "forbidden"
        },
        "provenance": "wire-contract.md 8.3; readable REVOKED facts fail execution without side effects"
      },
      {
        "vector_id": "registration.read.workload.disabled",
        "operation": "registration_facts_read",
        "input": {
          "value_ref": "workload-disabled",
          "expected_manifest_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "expected_workload_id": "wl_example",
          "registration_facts_digest": "sha256:a6b25b82836bade7679705a12d75110d3faec5e076ad7d197a61fc633d80b875"
        },
        "expected": {
          "accepted": true,
          "error_code": null,
          "canonical_hex": "7b226d616e6966657374223a7b226d616e69666573745f646967657374223a227368613235363a61616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161222c226d616e69666573745f7265766973696f6e223a2239222c226d6f64756c655f6964223a226d6f645f6578616d706c65222c227075626c69736865725f6964223a227075625f6578616d706c65222c227374617465223a22414354495645227d2c22776f726b6c6f6164223a7b227265766973696f6e223a2234222c227374617465223a2244495341424c4544222c22776f726b6c6f61645f6964223a22776c5f6578616d706c65227d7d",
          "digest": "sha256:a6b25b82836bade7679705a12d75110d3faec5e076ad7d197a61fc633d80b875"
        },
        "provenance": "wire-contract.md 8.3; existing workload DISABLED read semantics are preserved"
      },
      {
        "vector_id": "registration.execute.workload.disabled",
        "operation": "registration_facts_execute",
        "input": {
          "value_ref": "workload-disabled",
          "expected_manifest_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "expected_workload_id": "wl_example",
          "registration_facts_digest": "sha256:a6b25b82836bade7679705a12d75110d3faec5e076ad7d197a61fc633d80b875"
        },
        "expected": {
          "accepted": false,
          "error_code": "forbidden"
        },
        "provenance": "wire-contract.md 8.3; workload DISABLED is readable but execution is forbidden"
      },
      {
        "vector_id": "registration.read.workload.revoked",
        "operation": "registration_facts_read",
        "input": {
          "value_ref": "workload-revoked",
          "expected_manifest_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "expected_workload_id": "wl_example",
          "registration_facts_digest": "sha256:05bd08c6f7e42da651653b353e5e99340ec213602d8a67fb739b4847c95fb827"
        },
        "expected": {
          "accepted": true,
          "error_code": null,
          "canonical_hex": "7b226d616e6966657374223a7b226d616e69666573745f646967657374223a227368613235363a61616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161222c226d616e69666573745f7265766973696f6e223a2239222c226d6f64756c655f6964223a226d6f645f6578616d706c65222c227075626c69736865725f6964223a227075625f6578616d706c65222c227374617465223a22414354495645227d2c22776f726b6c6f6164223a7b227265766973696f6e223a2235222c227374617465223a225245564f4b4544222c22776f726b6c6f61645f6964223a22776c5f6578616d706c65227d7d",
          "digest": "sha256:05bd08c6f7e42da651653b353e5e99340ec213602d8a67fb739b4847c95fb827"
        },
        "provenance": "wire-contract.md 8.3; existing workload REVOKED read semantics are preserved"
      },
      {
        "vector_id": "registration.execute.workload.revoked",
        "operation": "registration_facts_execute",
        "input": {
          "value_ref": "workload-revoked",
          "expected_manifest_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "expected_workload_id": "wl_example",
          "registration_facts_digest": "sha256:05bd08c6f7e42da651653b353e5e99340ec213602d8a67fb739b4847c95fb827"
        },
        "expected": {
          "accepted": false,
          "error_code": "forbidden"
        },
        "provenance": "wire-contract.md 8.3; workload REVOKED is readable but execution is forbidden"
      },
      {
        "vector_id": "registration.read.workload.accepted-unknown",
        "operation": "registration_facts_read",
        "input": {
          "value_ref": "active",
          "mutations": [
            {
              "op": "set",
              "path": [
                "workload",
                "state"
              ],
              "value": "ACCEPTED"
            }
          ],
          "expected_manifest_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "expected_workload_id": "wl_example",
          "registration_facts_digest": "sha256:f0fa2290f842a1c8678b77ef78a5f16e8a6a41fd9b43ae0bed7fe8af0a7e6784"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 8.3; workload has no ACCEPTED state and no default may be inferred"
      },
      {
        "vector_id": "registration.read.manifest.unknown-state",
        "operation": "registration_facts_read",
        "input": {
          "value_ref": "active",
          "mutations": [
            {
              "op": "set",
              "path": [
                "manifest",
                "state"
              ],
              "value": "PENDING"
            }
          ],
          "expected_manifest_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "expected_workload_id": "wl_example",
          "registration_facts_digest": "sha256:f0fa2290f842a1c8678b77ef78a5f16e8a6a41fd9b43ae0bed7fe8af0a7e6784"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 8.3,11; unknown enum values fail closed"
      },
      {
        "vector_id": "registration.read.manifest.missing-state",
        "operation": "registration_facts_read",
        "input": {
          "value_ref": "active",
          "mutations": [
            {
              "op": "delete",
              "path": [
                "manifest",
                "state"
              ]
            }
          ],
          "expected_manifest_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "expected_workload_id": "wl_example",
          "registration_facts_digest": "sha256:f0fa2290f842a1c8678b77ef78a5f16e8a6a41fd9b43ae0bed7fe8af0a7e6784"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 8.3; missing state has no ACCEPTED or ACTIVE default"
      },
      {
        "vector_id": "registration.read.workload.missing-state",
        "operation": "registration_facts_read",
        "input": {
          "value_ref": "active",
          "mutations": [
            {
              "op": "delete",
              "path": [
                "workload",
                "state"
              ]
            }
          ],
          "expected_manifest_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "expected_workload_id": "wl_example",
          "registration_facts_digest": "sha256:f0fa2290f842a1c8678b77ef78a5f16e8a6a41fd9b43ae0bed7fe8af0a7e6784"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 8.3; missing workload state fails closed"
      },
      {
        "vector_id": "registration.read.extra-microfrontends",
        "operation": "registration_facts_read",
        "input": {
          "value_ref": "active",
          "mutations": [
            {
              "op": "set",
              "path": [
                "microfrontends"
              ],
              "value": []
            }
          ],
          "expected_manifest_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "expected_workload_id": "wl_example",
          "registration_facts_digest": "sha256:f0fa2290f842a1c8678b77ef78a5f16e8a6a41fd9b43ae0bed7fe8af0a7e6784"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 8.3; Portal view facts cannot enter API RegistrationFacts"
      },
      {
        "vector_id": "registration.read.manifest.extra-field",
        "operation": "registration_facts_read",
        "input": {
          "value_ref": "active",
          "mutations": [
            {
              "op": "set",
              "path": [
                "manifest",
                "effect"
              ],
              "value": "ALLOW"
            }
          ],
          "expected_manifest_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "expected_workload_id": "wl_example",
          "registration_facts_digest": "sha256:f0fa2290f842a1c8678b77ef78a5f16e8a6a41fd9b43ae0bed7fe8af0a7e6784"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 8.3; nested objects are closed and remote effect is not a RegistrationFact"
      },
      {
        "vector_id": "registration.read.digest-mismatch",
        "operation": "registration_facts_read",
        "input": {
          "value_ref": "active",
          "expected_manifest_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "expected_workload_id": "wl_example",
          "registration_facts_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000"
        },
        "expected": {
          "accepted": false,
          "error_code": "integrity_error"
        },
        "provenance": "wire-contract.md 1.3,8.3; FenceAttestation exact component must match complete closed facts"
      },
      {
        "vector_id": "registration.read.manifest-binding-mismatch",
        "operation": "registration_facts_read",
        "input": {
          "value_ref": "active",
          "expected_manifest_digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
          "expected_workload_id": "wl_example",
          "registration_facts_digest": "sha256:f0fa2290f842a1c8678b77ef78a5f16e8a6a41fd9b43ae0bed7fe8af0a7e6784"
        },
        "expected": {
          "accepted": false,
          "error_code": "integrity_error"
        },
        "provenance": "wire-contract.md 8.3 step 7; EffectiveActionDescriptor binding is explicit and excluded from facts digest"
      },
      {
        "vector_id": "registration.read.workload-binding-mismatch",
        "operation": "registration_facts_read",
        "input": {
          "value_ref": "active",
          "expected_manifest_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "expected_workload_id": "wl_other",
          "registration_facts_digest": "sha256:f0fa2290f842a1c8678b77ef78a5f16e8a6a41fd9b43ae0bed7fe8af0a7e6784"
        },
        "expected": {
          "accepted": false,
          "error_code": "integrity_error"
        },
        "provenance": "wire-contract.md 8.3 step 7; request workload binding is explicit and excluded from facts digest"
      },
      {
        "vector_id": "registration.execute.digest-mismatch",
        "operation": "registration_facts_execute",
        "input": {
          "value_ref": "active",
          "expected_manifest_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "expected_workload_id": "wl_example",
          "registration_facts_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000"
        },
        "expected": {
          "accepted": false,
          "error_code": "integrity_error"
        },
        "provenance": "wire-contract.md 8.3; execution cannot bypass exact digest verification"
      },
      {
        "vector_id": "registration.read.manifest-binding-digest-syntax",
        "operation": "registration_facts_read",
        "input": {
          "value_ref": "active",
          "expected_manifest_digest": "sha256:ABC",
          "expected_workload_id": "wl_example",
          "registration_facts_digest": "sha256:f0fa2290f842a1c8678b77ef78a5f16e8a6a41fd9b43ae0bed7fe8af0a7e6784"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 1.2,8.3; malformed binding input is invalid before comparison"
      },
      {
        "vector_id": "registration.read.facts-digest-syntax",
        "operation": "registration_facts_read",
        "input": {
          "value_ref": "active",
          "expected_manifest_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "expected_workload_id": "wl_example",
          "registration_facts_digest": "not-a-digest"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 1.2,8.3; malformed exact digest input is invalid before comparison"
      },
      {
        "vector_id": "registration.read.workload-binding-id-syntax",
        "operation": "registration_facts_read",
        "input": {
          "value_ref": "active",
          "expected_manifest_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "expected_workload_id": "Wl_Example",
          "registration_facts_digest": "sha256:f0fa2290f842a1c8678b77ef78a5f16e8a6a41fd9b43ae0bed7fe8af0a7e6784"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 1.2,8.3; malformed workload binding id is invalid before comparison"
      }
    ]
  }
}
```

```foundation-contract
{
  "source_id": "vectors.workload-registration-jws.v1",
  "contract_version": "1.0",
  "kind": "vectors",
  "payload": {
    "artifact": "vectors/workload-registration-jws.json",
    "test_only": true,
    "values": {
      "golden": {
        "contract_version": "1.0",
        "manifest_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        "registration_revision": "1",
        "schema": "omni.foundation.workload-registration-descriptor.v1",
        "workload_id": "wl_example",
        "workload_key_thumbprint": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
      },
      "full-jws-one": {
        "contract_version": "1.0",
        "manifest_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        "registration_revision": "1",
        "schema": "omni.foundation.workload-registration-descriptor.v1",
        "workload_id": "wl_example",
        "workload_key_thumbprint": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "descriptor_digest": "sha256:8f9c3bb64035388ae75df0ba9b1c8ff5a8663f4415bb709487495f35d30daeae",
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ"
        ]
      },
      "full-jws-eight": {
        "contract_version": "1.0",
        "manifest_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        "registration_revision": "1",
        "schema": "omni.foundation.workload-registration-descriptor.v1",
        "workload_id": "wl_example",
        "workload_key_thumbprint": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "descriptor_digest": "sha256:8f9c3bb64035388ae75df0ba9b1c8ff5a8663f4415bb709487495f35d30daeae",
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ",
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMiIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.phA77EtzF9j_mL05heussFqNbf2ErMpFLxzJbR4p78zvwYL6knJ0R9L_XjP5icDc9cI_cWBl2eor9yoiroYYCw",
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMyIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.iQRwqY2bMvWdlVqPBLtebzHetbmaOO4DHSAWf5L-xQe6b3fdnur_D3iBqPGYzCe-ETCJNGSUNC1pdfVsPgnLCw",
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtNCIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.qNLekm2oR-6XGqcUNQPl8XjkQCB5SEVuAoPteqb_UTA5FNCxNGFSt85n5Jsl1SKsioAC4_t3mhHxA9JBD4AEBQ",
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtNSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.0mM07B2kLFSNoMOwHp4x5JV7-AqEJE9nl5PjiV1IgQ7tQcWrMxHDdAVej7-nmGD5zIwXo-ntW5bCdqg7BMqYAA",
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtNiIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.dVVyUREfjmQLKnd0tEoJc4P2En5ugInsPBk4Dh_1CZpwMX8gBcPc4eJ2MAkhI5dEtgPplYilH627LxljwjTiAw",
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtNyIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.AxqGZ_LdNk7ZptRIux4vJr3ipunyhzh4Jb8lINiKL-kHBFPvt0GZPT6dtsmWZ4CfX9RL2Uo2Bpe5O0o4_8JABQ",
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtOCIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.38qzR1Flo_Xv7oEgf4DKKpGrZMMCuiTfk_sOBzxiSCYcmgnQYcEF4-N-zi-clTlfOD3Go9AvpyWNClUxxr3qDw"
        ]
      },
      "full-alternate-typ": {
        "contract_version": "1.0",
        "manifest_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        "registration_revision": "1",
        "schema": "omni.foundation.workload-registration-descriptor.v1",
        "workload_id": "wl_example",
        "workload_key_thumbprint": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "descriptor_digest": "sha256:8f9c3bb64035388ae75df0ba9b1c8ff5a8663f4415bb709487495f35d30daeae",
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6ImFwcGxpY2F0aW9uL2pvc2UifQ.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.Do4mgCghK1o9PAdXAntZ2rnQi39de5FJVqC74ALS-tcWnf4oeUPULzVTyrDBwD9ylSD_lrL9upxKMijmUPQrAw"
        ]
      },
      "full-registered-crit": {
        "contract_version": "1.0",
        "manifest_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        "registration_revision": "1",
        "schema": "omni.foundation.workload-registration-descriptor.v1",
        "workload_id": "wl_example",
        "workload_key_thumbprint": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "descriptor_digest": "sha256:8f9c3bb64035388ae75df0ba9b1c8ff5a8663f4415bb709487495f35d30daeae",
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImI2NCI6dHJ1ZSwiY29udHJhY3RfdmVyc2lvbiI6IjEuMCIsImNyaXQiOlsiYjY0Il0sImRpZ2VzdF9kb21haW4iOiJvbW5pLmZvdW5kYXRpb24ud29ya2xvYWQtcmVnaXN0cmF0aW9uLnYxIiwia2lkIjoiZm91bmRhdGlvbi1yZWdpc3RyYXRpb24tdGVzdC0xIiwidHlwIjoib21uaS13b3JrbG9hZC1yZWdpc3RyYXRpb24tZGVzY3JpcHRvcitqd3MifQ.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.CS7kglAHp7Y1F3B7W2WvtjBb9GsaY6pVqSOaWnGB3GfH4Mbg3CFu8sANcdtixwf7bsz2PSk3Y813RX1yNWN8CQ"
        ]
      },
      "trust-active": {
        "test_only": true,
        "profile": "fc01b-independent-test-only-trust-view-v1",
        "warning": "SigningKey-shaped verification fixture only; not a production TrustBundle or bootstrap.",
        "keys": [
          {
            "test_only": true,
            "kid": "foundation-registration-test-1",
            "root_id": "foundation-registration-test-root",
            "issuer": "https://test-only.foundation.invalid/",
            "usages": [
              "CONTENT"
            ],
            "public_key_jwk": {
              "kty": "OKP",
              "crv": "Ed25519",
              "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
            },
            "not_before": "2000-01-01T00:00:00.000Z",
            "valid_until": "2100-01-01T00:00:00.000Z",
            "state": "ACTIVE",
            "key_revision": "1"
          },
          {
            "test_only": true,
            "kid": "foundation-registration-test-2",
            "root_id": "foundation-registration-test-root",
            "issuer": "https://test-only.foundation.invalid/",
            "usages": [
              "CONTENT"
            ],
            "public_key_jwk": {
              "kty": "OKP",
              "crv": "Ed25519",
              "x": "dfwkiZUoPtvScvY6b8pWmewTFmnmdx15Qc9qpQ3-awc"
            },
            "not_before": "2000-01-01T00:00:00.000Z",
            "valid_until": "2100-01-01T00:00:00.000Z",
            "state": "ACTIVE",
            "key_revision": "1"
          },
          {
            "test_only": true,
            "kid": "foundation-registration-test-3",
            "root_id": "foundation-registration-test-root",
            "issuer": "https://test-only.foundation.invalid/",
            "usages": [
              "CONTENT"
            ],
            "public_key_jwk": {
              "kty": "OKP",
              "crv": "Ed25519",
              "x": "EIE1_mi0rFkI1MBW3D0xk6-D3LoA2orm1PQ7dRl2XlU"
            },
            "not_before": "2000-01-01T00:00:00.000Z",
            "valid_until": "2100-01-01T00:00:00.000Z",
            "state": "ACTIVE",
            "key_revision": "1"
          },
          {
            "test_only": true,
            "kid": "foundation-registration-test-4",
            "root_id": "foundation-registration-test-root",
            "issuer": "https://test-only.foundation.invalid/",
            "usages": [
              "CONTENT"
            ],
            "public_key_jwk": {
              "kty": "OKP",
              "crv": "Ed25519",
              "x": "hjfI9Lej_HfkRKfBJmT4dLtxR9U6e30yvJF6slBY7kY"
            },
            "not_before": "2000-01-01T00:00:00.000Z",
            "valid_until": "2100-01-01T00:00:00.000Z",
            "state": "ACTIVE",
            "key_revision": "1"
          },
          {
            "test_only": true,
            "kid": "foundation-registration-test-5",
            "root_id": "foundation-registration-test-root",
            "issuer": "https://test-only.foundation.invalid/",
            "usages": [
              "CONTENT"
            ],
            "public_key_jwk": {
              "kty": "OKP",
              "crv": "Ed25519",
              "x": "gsxBoORLineMl2lsFLWSQ7sQ1VGSI_E3wck5RQafAlk"
            },
            "not_before": "2000-01-01T00:00:00.000Z",
            "valid_until": "2100-01-01T00:00:00.000Z",
            "state": "ACTIVE",
            "key_revision": "1"
          },
          {
            "test_only": true,
            "kid": "foundation-registration-test-6",
            "root_id": "foundation-registration-test-root",
            "issuer": "https://test-only.foundation.invalid/",
            "usages": [
              "CONTENT"
            ],
            "public_key_jwk": {
              "kty": "OKP",
              "crv": "Ed25519",
              "x": "aOvTqqVVMlY_A6xqFWNPvFO8wTj6_6llUXbZPpwdAL0"
            },
            "not_before": "2000-01-01T00:00:00.000Z",
            "valid_until": "2100-01-01T00:00:00.000Z",
            "state": "ACTIVE",
            "key_revision": "1"
          },
          {
            "test_only": true,
            "kid": "foundation-registration-test-7",
            "root_id": "foundation-registration-test-root",
            "issuer": "https://test-only.foundation.invalid/",
            "usages": [
              "CONTENT"
            ],
            "public_key_jwk": {
              "kty": "OKP",
              "crv": "Ed25519",
              "x": "HKXiKl5KMucEiEl6gc8aSIVmqTKXzGoCnv1gYpvFGEA"
            },
            "not_before": "2000-01-01T00:00:00.000Z",
            "valid_until": "2100-01-01T00:00:00.000Z",
            "state": "ACTIVE",
            "key_revision": "1"
          },
          {
            "test_only": true,
            "kid": "foundation-registration-test-8",
            "root_id": "foundation-registration-test-root",
            "issuer": "https://test-only.foundation.invalid/",
            "usages": [
              "CONTENT"
            ],
            "public_key_jwk": {
              "kty": "OKP",
              "crv": "Ed25519",
              "x": "DoNTKpLVusKGxaZn4vwNgtS24h9LmCI9IeLnYprLHOk"
            },
            "not_before": "2000-01-01T00:00:00.000Z",
            "valid_until": "2100-01-01T00:00:00.000Z",
            "state": "ACTIVE",
            "key_revision": "1"
          }
        ]
      },
      "signed-payload-non-canonical": {
        "contract_version": "1.0",
        "manifest_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        "registration_revision": "1",
        "schema": "omni.foundation.workload-registration-descriptor.v1",
        "workload_id": "wl_example",
        "workload_key_thumbprint": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "descriptor_digest": "sha256:8f9c3bb64035388ae75df0ba9b1c8ff5a8663f4415bb709487495f35d30daeae",
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJzY2hlbWEiOiJvbW5pLmZvdW5kYXRpb24ud29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IudjEiLCJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwicmVnaXN0cmF0aW9uX3JldmlzaW9uIjoiMSIsIm1hbmlmZXN0X2RpZ2VzdCI6InNoYTI1NjoxMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.2rYDDKrcif50PNIV5ldfHwo00FhLI0BnrujFfW2-9db0mx0UqBQnKtvnMPqbNf0Qyw1mGhTrl6kGQBZtIJxiCA"
        ]
      },
      "signed-payload-duplicate-key": {
        "contract_version": "1.0",
        "manifest_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        "registration_revision": "1",
        "schema": "omni.foundation.workload-registration-descriptor.v1",
        "workload_id": "wl_example",
        "workload_key_thumbprint": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "descriptor_digest": "sha256:8f9c3bb64035388ae75df0ba9b1c8ff5a8663f4415bb709487495f35d30daeae",
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJ3b3JrbG9hZF9pZCI6IndsX2V4YW1wbGUiLCJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.tn8wcJCiXp6yWuWjXKOhDsR8c3dIHolrM1XQDuQN41aZEluw0YF67VHrOy_3LsYBLtCZ149TaUj-rfwOOutCBA"
        ]
      },
      "signed-payload-extra-field": {
        "contract_version": "1.0",
        "manifest_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        "registration_revision": "1",
        "schema": "omni.foundation.workload-registration-descriptor.v1",
        "workload_id": "wl_example",
        "workload_key_thumbprint": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "descriptor_digest": "sha256:8f9c3bb64035388ae75df0ba9b1c8ff5a8663f4415bb709487495f35d30daeae",
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIiwiZXh0cmFfZmllbGQiOiJ1bmV4cGVjdGVkIn0.lpTDO7JxyZ9bWUbniu5u-cpE0AMHrfHLc3iltcVmX2iENAvE6UTN7P8ydNXEBOfRD9KHcT1bfQs6AKR4xxo5Dw"
        ]
      },
      "signed-payload-missing-field": {
        "contract_version": "1.0",
        "manifest_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        "registration_revision": "1",
        "schema": "omni.foundation.workload-registration-descriptor.v1",
        "workload_id": "wl_example",
        "workload_key_thumbprint": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "descriptor_digest": "sha256:8f9c3bb64035388ae75df0ba9b1c8ff5a8663f4415bb709487495f35d30daeae",
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.apAteWSZlJW9u6BckhAuWFsfdrqHwwUP-bgJ4lwJ8o5cSWlDBI_ZLXXn0WAg9aSfYlaitgBLvUZr4ZFLe4LUBA"
        ]
      },
      "signed-payload-numeric-registration-revision": {
        "contract_version": "1.0",
        "manifest_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        "registration_revision": "1",
        "schema": "omni.foundation.workload-registration-descriptor.v1",
        "workload_id": "wl_example",
        "workload_key_thumbprint": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "descriptor_digest": "sha256:8f9c3bb64035388ae75df0ba9b1c8ff5a8663f4415bb709487495f35d30daeae",
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOjEsInNjaGVtYSI6Im9tbmkuZm91bmRhdGlvbi53b3JrbG9hZC1yZWdpc3RyYXRpb24tZGVzY3JpcHRvci52MSIsIndvcmtsb2FkX2lkIjoid2xfZXhhbXBsZSIsIndvcmtsb2FkX2tleV90aHVtYnByaW50IjoiQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQSJ9.es65AywGjeX_qztaAqcUr3mhC9wvyYpmNr1VGNzAUaDZEJcTwVoq5F7QZEurN-0BPeUqwdewy45pAVLnPWkaAw"
        ]
      },
      "replacement-schema": {
        "contract_version": "1.0",
        "manifest_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        "registration_revision": "1",
        "schema": "omni.foundation.workload-registration-descriptor.v2",
        "workload_id": "wl_example",
        "workload_key_thumbprint": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "descriptor_digest": "sha256:bded8a048e34db55f844fe303bb96fc97b6fdd57f5b46c2a999d92fcc1f95a60",
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ"
        ]
      },
      "replacement-contract-version": {
        "contract_version": "1.1",
        "manifest_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        "registration_revision": "1",
        "schema": "omni.foundation.workload-registration-descriptor.v1",
        "workload_id": "wl_example",
        "workload_key_thumbprint": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "descriptor_digest": "sha256:4d0fb25884433487e0d22b1829535ef98f9af51ed0f25ede7ffb61adf1b72419",
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ"
        ]
      },
      "replacement-workload-id": {
        "contract_version": "1.0",
        "manifest_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        "registration_revision": "1",
        "schema": "omni.foundation.workload-registration-descriptor.v1",
        "workload_id": "wl_other",
        "workload_key_thumbprint": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "descriptor_digest": "sha256:a4a9e5ca9892d94e89bca1bb877e92d588323d7b71b6bedab7a8537c43efe61d",
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ"
        ]
      },
      "replacement-registration-revision": {
        "contract_version": "1.0",
        "manifest_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        "registration_revision": "2",
        "schema": "omni.foundation.workload-registration-descriptor.v1",
        "workload_id": "wl_example",
        "workload_key_thumbprint": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "descriptor_digest": "sha256:80cee55e8e4136cbe0265df4d8ff0798c341b7dfa198f12a88250fb0d3aaa45e",
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ"
        ]
      },
      "replacement-manifest-digest": {
        "contract_version": "1.0",
        "manifest_digest": "sha256:2222222222222222222222222222222222222222222222222222222222222222",
        "registration_revision": "1",
        "schema": "omni.foundation.workload-registration-descriptor.v1",
        "workload_id": "wl_example",
        "workload_key_thumbprint": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "descriptor_digest": "sha256:19caca3684706c468fe8ec0ddeb047c7159b941c05ee52b030ece4b5ad99929d",
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ"
        ]
      },
      "replacement-workload-key-thumbprint": {
        "contract_version": "1.0",
        "manifest_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        "registration_revision": "1",
        "schema": "omni.foundation.workload-registration-descriptor.v1",
        "workload_id": "wl_example",
        "workload_key_thumbprint": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
        "descriptor_digest": "sha256:b981402670d85a4c44e2a35d41080af00d6dcedcac9d05a5b702cca2de70ad2e",
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ"
        ]
      }
    },
    "forbidden_side_effects": [
      "business_write",
      "grant_consumption",
      "permit_issuance",
      "success_audit",
      "external_send"
    ],
    "vectors": [
      {
        "vector_id": "workload.jws.golden.sign-one",
        "operation": "workload_jws_sign",
        "input": {
          "value_ref": "golden",
          "test_only_private_jwk": {
            "kty": "OKP",
            "crv": "Ed25519",
            "d": "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A",
            "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
          },
          "kid": "foundation-registration-test-1",
          "typ": "omni-workload-registration-descriptor+jws"
        },
        "expected": {
          "accepted": true,
          "error_code": null,
          "canonical_hex": "7b22636f6e74726163745f76657273696f6e223a22312e30222c226d616e69666573745f646967657374223a227368613235363a31313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131222c22726567697374726174696f6e5f7265766973696f6e223a2231222c22736368656d61223a226f6d6e692e666f756e646174696f6e2e776f726b6c6f61642d726567697374726174696f6e2d64657363726970746f722e7631222c22776f726b6c6f61645f6964223a22776c5f6578616d706c65222c22776f726b6c6f61645f6b65795f7468756d627072696e74223a2241414141414141414141414141414141414141414141414141414141414141414141414141414141414141227d",
          "digest": "sha256:8f9c3bb64035388ae75df0ba9b1c8ff5a8663f4415bb709487495f35d30daeae",
          "jws": [
            "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ"
          ]
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.signing.private-jwk-public-mismatch",
        "operation": "workload_jws_sign",
        "input": {
          "value_ref": "golden",
          "test_only_private_jwk": {
            "kty": "OKP",
            "crv": "Ed25519",
            "d": "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A",
            "x": "dfwkiZUoPtvScvY6b8pWmewTFmnmdx15Qc9qpQ3-awc"
          },
          "kid": "foundation-registration-test-1",
          "typ": "omni-workload-registration-descriptor+jws"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "RFC 8037 Ed25519 public-key derivation and independent trust-active key 2 x; original d with a different 32-byte public x must be rejected as invalid_request before signing; no implementation-generated answer"
      },
      {
        "vector_id": "workload.jws.reject.signing.over-max-ascii",
        "operation": "workload_jws_sign",
        "input": {
          "value_ref": "golden",
          "test_only_private_jwk": {
            "kty": "OKP",
            "crv": "Ed25519",
            "d": "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A",
            "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
          },
          "kid": "foundation-registration-test-1",
          "typ": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent RFC 7515 Compact/JCS length calculation: a 20000-character typ produces 27362 ASCII characters, exceeding the schema signatures maxLength 16384; expected invalid_request before return; no implementation-generated answer"
      },
      {
        "vector_id": "workload.jws.golden.verify-one",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z"
        },
        "expected": {
          "accepted": true,
          "error_code": null,
          "canonical_hex": "7b22636f6e74726163745f76657273696f6e223a22312e30222c226d616e69666573745f646967657374223a227368613235363a31313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131222c22726567697374726174696f6e5f7265766973696f6e223a2231222c22736368656d61223a226f6d6e692e666f756e646174696f6e2e776f726b6c6f61642d726567697374726174696f6e2d64657363726970746f722e7631222c22776f726b6c6f61645f6964223a22776c5f6578616d706c65222c22776f726b6c6f61645f6b65795f7468756d627072696e74223a2241414141414141414141414141414141414141414141414141414141414141414141414141414141414141227d",
          "digest": "sha256:8f9c3bb64035388ae75df0ba9b1c8ff5a8663f4415bb709487495f35d30daeae",
          "jws": [
            "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ"
          ],
          "verified_kids": [
            "foundation-registration-test-1"
          ]
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.golden.verify-eight",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-eight",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z"
        },
        "expected": {
          "accepted": true,
          "error_code": null,
          "canonical_hex": "7b22636f6e74726163745f76657273696f6e223a22312e30222c226d616e69666573745f646967657374223a227368613235363a31313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131222c22726567697374726174696f6e5f7265766973696f6e223a2231222c22736368656d61223a226f6d6e692e666f756e646174696f6e2e776f726b6c6f61642d726567697374726174696f6e2d64657363726970746f722e7631222c22776f726b6c6f61645f6964223a22776c5f6578616d706c65222c22776f726b6c6f61645f6b65795f7468756d627072696e74223a2241414141414141414141414141414141414141414141414141414141414141414141414141414141414141227d",
          "digest": "sha256:8f9c3bb64035388ae75df0ba9b1c8ff5a8663f4415bb709487495f35d30daeae",
          "jws": [
            "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ",
            "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMiIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.phA77EtzF9j_mL05heussFqNbf2ErMpFLxzJbR4p78zvwYL6knJ0R9L_XjP5icDc9cI_cWBl2eor9yoiroYYCw",
            "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMyIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.iQRwqY2bMvWdlVqPBLtebzHetbmaOO4DHSAWf5L-xQe6b3fdnur_D3iBqPGYzCe-ETCJNGSUNC1pdfVsPgnLCw",
            "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtNCIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.qNLekm2oR-6XGqcUNQPl8XjkQCB5SEVuAoPteqb_UTA5FNCxNGFSt85n5Jsl1SKsioAC4_t3mhHxA9JBD4AEBQ",
            "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtNSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.0mM07B2kLFSNoMOwHp4x5JV7-AqEJE9nl5PjiV1IgQ7tQcWrMxHDdAVej7-nmGD5zIwXo-ntW5bCdqg7BMqYAA",
            "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtNiIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.dVVyUREfjmQLKnd0tEoJc4P2En5ugInsPBk4Dh_1CZpwMX8gBcPc4eJ2MAkhI5dEtgPplYilH627LxljwjTiAw",
            "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtNyIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.AxqGZ_LdNk7ZptRIux4vJr3ipunyhzh4Jb8lINiKL-kHBFPvt0GZPT6dtsmWZ4CfX9RL2Uo2Bpe5O0o4_8JABQ",
            "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtOCIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.38qzR1Flo_Xv7oEgf4DKKpGrZMMCuiTfk_sOBzxiSCYcmgnQYcEF4-N-zi-clTlfOD3Go9AvpyWNClUxxr3qDw"
          ],
          "verified_kids": [
            "foundation-registration-test-1",
            "foundation-registration-test-2",
            "foundation-registration-test-3",
            "foundation-registration-test-4",
            "foundation-registration-test-5",
            "foundation-registration-test-6",
            "foundation-registration-test-7",
            "foundation-registration-test-8"
          ]
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.golden.verify-alternate-typ",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-alternate-typ",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z"
        },
        "expected": {
          "accepted": true,
          "error_code": null,
          "canonical_hex": "7b22636f6e74726163745f76657273696f6e223a22312e30222c226d616e69666573745f646967657374223a227368613235363a31313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131222c22726567697374726174696f6e5f7265766973696f6e223a2231222c22736368656d61223a226f6d6e692e666f756e646174696f6e2e776f726b6c6f61642d726567697374726174696f6e2d64657363726970746f722e7631222c22776f726b6c6f61645f6964223a22776c5f6578616d706c65222c22776f726b6c6f61645f6b65795f7468756d627072696e74223a2241414141414141414141414141414141414141414141414141414141414141414141414141414141414141227d",
          "digest": "sha256:8f9c3bb64035388ae75df0ba9b1c8ff5a8663f4415bb709487495f35d30daeae",
          "jws": [
            "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6ImFwcGxpY2F0aW9uL2pvc2UifQ.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.Do4mgCghK1o9PAdXAntZ2rnQi39de5FJVqC74ALS-tcWnf4oeUPULzVTyrDBwD9ylSD_lrL9upxKMijmUPQrAw"
          ],
          "verified_kids": [
            "foundation-registration-test-1"
          ]
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.golden.verify-registered-crit-b64-true",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-registered-crit",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z"
        },
        "expected": {
          "accepted": true,
          "error_code": null,
          "canonical_hex": "7b22636f6e74726163745f76657273696f6e223a22312e30222c226d616e69666573745f646967657374223a227368613235363a31313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131222c22726567697374726174696f6e5f7265766973696f6e223a2231222c22736368656d61223a226f6d6e692e666f756e646174696f6e2e776f726b6c6f61642d726567697374726174696f6e2d64657363726970746f722e7631222c22776f726b6c6f61645f6964223a22776c5f6578616d706c65222c22776f726b6c6f61645f6b65795f7468756d627072696e74223a2241414141414141414141414141414141414141414141414141414141414141414141414141414141414141227d",
          "digest": "sha256:8f9c3bb64035388ae75df0ba9b1c8ff5a8663f4415bb709487495f35d30daeae",
          "jws": [
            "eyJhbGciOiJFZERTQSIsImI2NCI6dHJ1ZSwiY29udHJhY3RfdmVyc2lvbiI6IjEuMCIsImNyaXQiOlsiYjY0Il0sImRpZ2VzdF9kb21haW4iOiJvbW5pLmZvdW5kYXRpb24ud29ya2xvYWQtcmVnaXN0cmF0aW9uLnYxIiwia2lkIjoiZm91bmRhdGlvbi1yZWdpc3RyYXRpb24tdGVzdC0xIiwidHlwIjoib21uaS13b3JrbG9hZC1yZWdpc3RyYXRpb24tZGVzY3JpcHRvcitqd3MifQ.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.CS7kglAHp7Y1F3B7W2WvtjBb9GsaY6pVqSOaWnGB3GfH4Mbg3CFu8sANcdtixwf7bsz2PSk3Y813RX1yNWN8CQ"
          ],
          "verified_kids": [
            "foundation-registration-test-1"
          ]
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.golden.not-before-inclusive",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "trust_mutations": [
            {
              "op": "set",
              "path": [
                "keys",
                0,
                "not_before"
              ],
              "value": "2026-01-01T00:00:00.000Z"
            }
          ]
        },
        "expected": {
          "accepted": true,
          "error_code": null,
          "canonical_hex": "7b22636f6e74726163745f76657273696f6e223a22312e30222c226d616e69666573745f646967657374223a227368613235363a31313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131222c22726567697374726174696f6e5f7265766973696f6e223a2231222c22736368656d61223a226f6d6e692e666f756e646174696f6e2e776f726b6c6f61642d726567697374726174696f6e2d64657363726970746f722e7631222c22776f726b6c6f61645f6964223a22776c5f6578616d706c65222c22776f726b6c6f61645f6b65795f7468756d627072696e74223a2241414141414141414141414141414141414141414141414141414141414141414141414141414141414141227d",
          "digest": "sha256:8f9c3bb64035388ae75df0ba9b1c8ff5a8663f4415bb709487495f35d30daeae",
          "jws": [
            "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ"
          ],
          "verified_kids": [
            "foundation-registration-test-1"
          ]
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.header.duplicate-key",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "mutations": [
            {
              "op": "set",
              "path": [
                "signatures",
                0
              ],
              "value": "eyJhbGciOiJFZERTQSIsImFsZyI6IkVkRFNBIiwiY29udHJhY3RfdmVyc2lvbiI6IjEuMCIsImRpZ2VzdF9kb21haW4iOiJvbW5pLmZvdW5kYXRpb24ud29ya2xvYWQtcmVnaXN0cmF0aW9uLnYxIiwia2lkIjoiZm91bmRhdGlvbi1yZWdpc3RyYXRpb24tdGVzdC0xIiwidHlwIjoib21uaS13b3JrbG9hZC1yZWdpc3RyYXRpb24tZGVzY3JpcHRvcitqd3MifQ.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.header.alg-none",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "mutations": [
            {
              "op": "set",
              "path": [
                "signatures",
                0
              ],
              "value": "eyJhbGciOiJub25lIiwiY29udHJhY3RfdmVyc2lvbiI6IjEuMCIsImRpZ2VzdF9kb21haW4iOiJvbW5pLmZvdW5kYXRpb24ud29ya2xvYWQtcmVnaXN0cmF0aW9uLnYxIiwia2lkIjoiZm91bmRhdGlvbi1yZWdpc3RyYXRpb24tdGVzdC0xIiwidHlwIjoib21uaS13b3JrbG9hZC1yZWdpc3RyYXRpb24tZGVzY3JpcHRvcitqd3MifQ.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.header.alg-rs256",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "mutations": [
            {
              "op": "set",
              "path": [
                "signatures",
                0
              ],
              "value": "eyJhbGciOiJSUzI1NiIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.header.alg-es256",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "mutations": [
            {
              "op": "set",
              "path": [
                "signatures",
                0
              ],
              "value": "eyJhbGciOiJFUzI1NiIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.header.alg-hs256",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "mutations": [
            {
              "op": "set",
              "path": [
                "signatures",
                0
              ],
              "value": "eyJhbGciOiJIUzI1NiIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.header.jku",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "mutations": [
            {
              "op": "set",
              "path": [
                "signatures",
                0
              ],
              "value": "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImprdSI6Imh0dHBzOi8vcmVtb3RlLnRlc3Qtb25seS5pbnZhbGlkL2tleXMuanNvbiIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.header.x5u",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "mutations": [
            {
              "op": "set",
              "path": [
                "signatures",
                0
              ],
              "value": "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIiwieDV1IjoiaHR0cHM6Ly9yZW1vdGUudGVzdC1vbmx5LmludmFsaWQvY2VydC5wZW0ifQ.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.header.jwk",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "mutations": [
            {
              "op": "set",
              "path": [
                "signatures",
                0
              ],
              "value": "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImp3ayI6eyJjcnYiOiJFZDI1NTE5Iiwia3R5IjoiT0tQIiwieCI6IjExcVlBWUt4Q3JmVlNfN1R5V1FIT2c3aGN2UGFwaU1scndJYWFQY0hVUm8ifSwia2lkIjoiZm91bmRhdGlvbi1yZWdpc3RyYXRpb24tdGVzdC0xIiwidHlwIjoib21uaS13b3JrbG9hZC1yZWdpc3RyYXRpb24tZGVzY3JpcHRvcitqd3MifQ.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.header.unknown-member",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "mutations": [
            {
              "op": "set",
              "path": [
                "signatures",
                0
              ],
              "value": "eyJhbGciOiJFZERTQSIsImF0dGVzdGF0aW9uX2lkIjoiYXR0ZXN0YXRpb25fdGVzdCIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.header.unknown-crit",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "mutations": [
            {
              "op": "set",
              "path": [
                "signatures",
                0
              ],
              "value": "eyJhbGciOiJFZERTQSIsImI2NCI6dHJ1ZSwiY29udHJhY3RfdmVyc2lvbiI6IjEuMCIsImNyaXQiOlsiYjY0IiwidW5rbm93biJdLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIiwidW5rbm93biI6dHJ1ZX0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.header.b64-false",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "mutations": [
            {
              "op": "set",
              "path": [
                "signatures",
                0
              ],
              "value": "eyJhbGciOiJFZERTQSIsImI2NCI6ZmFsc2UsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJjcml0IjpbImI2NCJdLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.header.wrong-contract-version",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "mutations": [
            {
              "op": "set",
              "path": [
                "signatures",
                0
              ],
              "value": "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjEiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.header.wrong-digest-domain",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "mutations": [
            {
              "op": "set",
              "path": [
                "signatures",
                0
              ],
              "value": "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLmZlbmNlLWF0dGVzdGF0aW9uLnYxIiwia2lkIjoiZm91bmRhdGlvbi1yZWdpc3RyYXRpb24tdGVzdC0xIiwidHlwIjoib21uaS13b3JrbG9hZC1yZWdpc3RyYXRpb24tZGVzY3JpcHRvcitqd3MifQ.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.header.typ-empty",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "mutations": [
            {
              "op": "set",
              "path": [
                "signatures",
                0
              ],
              "value": "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6IiJ9.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.header.missing-alg",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "mutations": [
            {
              "op": "set",
              "path": [
                "signatures",
                0
              ],
              "value": "eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwiZGlnZXN0X2RvbWFpbiI6Im9tbmkuZm91bmRhdGlvbi53b3JrbG9hZC1yZWdpc3RyYXRpb24udjEiLCJraWQiOiJmb3VuZGF0aW9uLXJlZ2lzdHJhdGlvbi10ZXN0LTEiLCJ0eXAiOiJvbW5pLXdvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yK2p3cyJ9.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.header.missing-kid",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "mutations": [
            {
              "op": "set",
              "path": [
                "signatures",
                0
              ],
              "value": "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.header.missing-typ",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "mutations": [
            {
              "op": "set",
              "path": [
                "signatures",
                0
              ],
              "value": "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSJ9.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.header.missing-contract-version",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "mutations": [
            {
              "op": "set",
              "path": [
                "signatures",
                0
              ],
              "value": "eyJhbGciOiJFZERTQSIsImRpZ2VzdF9kb21haW4iOiJvbW5pLmZvdW5kYXRpb24ud29ya2xvYWQtcmVnaXN0cmF0aW9uLnYxIiwia2lkIjoiZm91bmRhdGlvbi1yZWdpc3RyYXRpb24tdGVzdC0xIiwidHlwIjoib21uaS13b3JrbG9hZC1yZWdpc3RyYXRpb24tZGVzY3JpcHRvcitqd3MifQ.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.header.missing-digest-domain",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "mutations": [
            {
              "op": "set",
              "path": [
                "signatures",
                0
              ],
              "value": "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJraWQiOiJmb3VuZGF0aW9uLXJlZ2lzdHJhdGlvbi10ZXN0LTEiLCJ0eXAiOiJvbW5pLXdvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yK2p3cyJ9.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.trust.unknown-kid",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "mutations": [
            {
              "op": "set",
              "path": [
                "signatures",
                0
              ],
              "value": "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtdW5rbm93biIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "unauthenticated"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.compact.detached",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "mutations": [
            {
              "op": "set",
              "path": [
                "signatures",
                0
              ],
              "value": "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0..kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.compact.noncompact-json",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "mutations": [
            {
              "op": "set",
              "path": [
                "signatures",
                0
              ],
              "value": "{\"protected\":\"eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0\",\"payload\":\"eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0\",\"signature\":\"kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ\"}"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.compact.four-segment",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "mutations": [
            {
              "op": "set",
              "path": [
                "signatures",
                0
              ],
              "value": "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ.AA"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.compact.base64-padding",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "mutations": [
            {
              "op": "set",
              "path": [
                "signatures",
                0
              ],
              "value": "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ="
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.compact.non-ascii",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "mutations": [
            {
              "op": "set",
              "path": [
                "signatures",
                0
              ],
              "value": "éyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.compact.payload-nonzero-pad-bits",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "mutations": [
            {
              "op": "set",
              "path": [
                "signatures",
                0
              ],
              "value": "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn1.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.compact.signature-nonzero-pad-bits",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "mutations": [
            {
              "op": "set",
              "path": [
                "signatures",
                0
              ],
              "value": "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BR"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.trust.remote-url",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "trust_mutations": [
            {
              "op": "set",
              "path": [
                "remote_url"
              ],
              "value": "https://remote.test-only.invalid/trust.json"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.trust.wrong-crv",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "trust_mutations": [
            {
              "op": "set",
              "path": [
                "keys",
                0,
                "public_key_jwk",
                "crv"
              ],
              "value": "Ed448"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.trust.attestation-usage",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "trust_mutations": [
            {
              "op": "set",
              "path": [
                "keys",
                0,
                "usages"
              ],
              "value": [
                "ATTESTATION"
              ]
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "unauthenticated"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.trust.mixed-content-attestation-usage",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "trust_mutations": [
            {
              "op": "set",
              "path": [
                "keys",
                0,
                "usages"
              ],
              "value": [
                "CONTENT",
                "ATTESTATION"
              ]
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "unauthenticated"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.trust.issuer-mismatch",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://wrong.test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z"
        },
        "expected": {
          "accepted": false,
          "error_code": "unauthenticated"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.trust.before-not-before",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "trust_mutations": [
            {
              "op": "set",
              "path": [
                "keys",
                0,
                "not_before"
              ],
              "value": "2027-01-01T00:00:00.000Z"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "unauthenticated"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.trust.valid-until-exclusive",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "trust_mutations": [
            {
              "op": "set",
              "path": [
                "keys",
                0,
                "valid_until"
              ],
              "value": "2026-01-01T00:00:00.000Z"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "unauthenticated"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.trust.after-valid-until",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "trust_mutations": [
            {
              "op": "set",
              "path": [
                "keys",
                0,
                "valid_until"
              ],
              "value": "2020-01-01T00:00:00.000Z"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "unauthenticated"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.trust.time-x-separator",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "trust_mutations": [
            {
              "op": "set",
              "path": [
                "keys",
                0,
                "not_before"
              ],
              "value": "2026-01-01X00:00:00.000Z"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.trust.time-space-separator",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "trust_mutations": [
            {
              "op": "set",
              "path": [
                "keys",
                0,
                "not_before"
              ],
              "value": "2026-01-01 00:00:00.000Z"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.trust.time-missing-milliseconds",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "trust_mutations": [
            {
              "op": "set",
              "path": [
                "keys",
                0,
                "not_before"
              ],
              "value": "2026-01-01T00:00:00Z"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.trust.time-numeric-offset",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "trust_mutations": [
            {
              "op": "set",
              "path": [
                "keys",
                0,
                "not_before"
              ],
              "value": "2026-01-01T00:00:00.000+00:00"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.trust.time-leap-second",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "trust_mutations": [
            {
              "op": "set",
              "path": [
                "keys",
                0,
                "not_before"
              ],
              "value": "2016-12-31T23:59:60.000Z"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.trust.time-hour-24",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "trust_mutations": [
            {
              "op": "set",
              "path": [
                "keys",
                0,
                "not_before"
              ],
              "value": "2026-01-01T24:00:00.000Z"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.trust.state-retiring",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "trust_mutations": [
            {
              "op": "set",
              "path": [
                "keys",
                0,
                "state"
              ],
              "value": "RETIRING"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "unauthenticated"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.trust.state-revoked",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "trust_mutations": [
            {
              "op": "set",
              "path": [
                "keys",
                0,
                "state"
              ],
              "value": "REVOKED"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "unauthenticated"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.trust.state-disabled",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "trust_mutations": [
            {
              "op": "set",
              "path": [
                "keys",
                0,
                "state"
              ],
              "value": "DISABLED"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "unauthenticated"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.trust.wrong-public-key",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "trust_mutations": [
            {
              "op": "set",
              "path": [
                "keys",
                0,
                "public_key_jwk",
                "x"
              ],
              "value": "dfwkiZUoPtvScvY6b8pWmewTFmnmdx15Qc9qpQ3-awc"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "integrity_error"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.payload.non-canonical",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "signed-payload-non-canonical",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.payload.duplicate-key",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "signed-payload-duplicate-key",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.payload.extra-field",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "signed-payload-extra-field",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.payload.missing-field",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "signed-payload-missing-field",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.payload.numeric-registration-revision",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "signed-payload-numeric-registration-revision",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.signature.invalid",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "mutations": [
            {
              "op": "set",
              "path": [
                "signatures",
                0
              ],
              "value": "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.k_6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "integrity_error"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.signature.payload-tampered",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "mutations": [
            {
              "op": "set",
              "path": [
                "signatures",
                0
              ],
              "value": "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxmIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "integrity_error"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.descriptor.replace-schema",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "replacement-schema",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.descriptor.replace-contract-version",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "replacement-contract-version",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.descriptor.replace-workload-id",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "replacement-workload-id",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z"
        },
        "expected": {
          "accepted": false,
          "error_code": "integrity_error"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.descriptor.replace-registration-revision",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "replacement-registration-revision",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z"
        },
        "expected": {
          "accepted": false,
          "error_code": "integrity_error"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.descriptor.replace-manifest-digest",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "replacement-manifest-digest",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z"
        },
        "expected": {
          "accepted": false,
          "error_code": "integrity_error"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.descriptor.replace-workload-key-thumbprint",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "replacement-workload-key-thumbprint",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z"
        },
        "expected": {
          "accepted": false,
          "error_code": "integrity_error"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.descriptor.numeric-registration-revision",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "mutations": [
            {
              "op": "set",
              "path": [
                "registration_revision"
              ],
              "value": 1
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.descriptor.extra-field",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "mutations": [
            {
              "op": "set",
              "path": [
                "state"
              ],
              "value": "ACTIVE"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.descriptor.digest-wrong-binding",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "mutations": [
            {
              "op": "set",
              "path": [
                "descriptor_digest"
              ],
              "value": "sha256:0000000000000000000000000000000000000000000000000000000000000000"
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "integrity_error"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.signature.zero",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "mutations": [
            {
              "op": "set",
              "path": [
                "signatures"
              ],
              "value": []
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.signature.nine",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-eight",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "mutations": [
            {
              "op": "set",
              "path": [
                "signatures"
              ],
              "value": [
                "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ",
                "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMiIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.phA77EtzF9j_mL05heussFqNbf2ErMpFLxzJbR4p78zvwYL6knJ0R9L_XjP5icDc9cI_cWBl2eor9yoiroYYCw",
                "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMyIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.iQRwqY2bMvWdlVqPBLtebzHetbmaOO4DHSAWf5L-xQe6b3fdnur_D3iBqPGYzCe-ETCJNGSUNC1pdfVsPgnLCw",
                "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtNCIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.qNLekm2oR-6XGqcUNQPl8XjkQCB5SEVuAoPteqb_UTA5FNCxNGFSt85n5Jsl1SKsioAC4_t3mhHxA9JBD4AEBQ",
                "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtNSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.0mM07B2kLFSNoMOwHp4x5JV7-AqEJE9nl5PjiV1IgQ7tQcWrMxHDdAVej7-nmGD5zIwXo-ntW5bCdqg7BMqYAA",
                "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtNiIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.dVVyUREfjmQLKnd0tEoJc4P2En5ugInsPBk4Dh_1CZpwMX8gBcPc4eJ2MAkhI5dEtgPplYilH627LxljwjTiAw",
                "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtNyIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.AxqGZ_LdNk7ZptRIux4vJr3ipunyhzh4Jb8lINiKL-kHBFPvt0GZPT6dtsmWZ4CfX9RL2Uo2Bpe5O0o4_8JABQ",
                "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtOCIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.38qzR1Flo_Xv7oEgf4DKKpGrZMMCuiTfk_sOBzxiSCYcmgnQYcEF4-N-zi-clTlfOD3Go9AvpyWNClUxxr3qDw",
                "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ"
              ]
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.signature.duplicate-kid-same-jws",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "mutations": [
            {
              "op": "set",
              "path": [
                "signatures"
              ],
              "value": [
                "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ",
                "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ"
              ]
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.signature.duplicate-kid-different-jws",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-one",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "mutations": [
            {
              "op": "set",
              "path": [
                "signatures"
              ],
              "value": [
                "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ",
                "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6ImFwcGxpY2F0aW9uL2pvc2UifQ.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.Do4mgCghK1o9PAdXAntZ2rnQi39de5FJVqC74ALS-tcWnf4oeUPULzVTyrDBwD9ylSD_lrL9upxKMijmUPQrAw"
              ]
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.signature.seven-valid-one-invalid",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-eight",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "mutations": [
            {
              "op": "set",
              "path": [
                "signatures"
              ],
              "value": [
                "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ",
                "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMiIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.phA77EtzF9j_mL05heussFqNbf2ErMpFLxzJbR4p78zvwYL6knJ0R9L_XjP5icDc9cI_cWBl2eor9yoiroYYCw",
                "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMyIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.iQRwqY2bMvWdlVqPBLtebzHetbmaOO4DHSAWf5L-xQe6b3fdnur_D3iBqPGYzCe-ETCJNGSUNC1pdfVsPgnLCw",
                "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtNCIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.qNLekm2oR-6XGqcUNQPl8XjkQCB5SEVuAoPteqb_UTA5FNCxNGFSt85n5Jsl1SKsioAC4_t3mhHxA9JBD4AEBQ",
                "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtNSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.0mM07B2kLFSNoMOwHp4x5JV7-AqEJE9nl5PjiV1IgQ7tQcWrMxHDdAVej7-nmGD5zIwXo-ntW5bCdqg7BMqYAA",
                "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtNiIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.dVVyUREfjmQLKnd0tEoJc4P2En5ugInsPBk4Dh_1CZpwMX8gBcPc4eJ2MAkhI5dEtgPplYilH627LxljwjTiAw",
                "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtNyIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.AxqGZ_LdNk7ZptRIux4vJr3ipunyhzh4Jb8lINiKL-kHBFPvt0GZPT6dtsmWZ4CfX9RL2Uo2Bpe5O0o4_8JABQ",
                "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtOCIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.3sqzR1Flo_Xv7oEgf4DKKpGrZMMCuiTfk_sOBzxiSCYcmgnQYcEF4-N-zi-clTlfOD3Go9AvpyWNClUxxr3qDw"
              ]
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "integrity_error"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      },
      {
        "vector_id": "workload.jws.reject.signature.seven-valid-one-unknown-kid",
        "operation": "workload_jws_verify",
        "input": {
          "value_ref": "full-jws-eight",
          "test_only_trust_ref": "trust-active",
          "issuer": "https://test-only.foundation.invalid/",
          "effective_now": "2026-01-01T00:00:00.000Z",
          "mutations": [
            {
              "op": "set",
              "path": [
                "signatures"
              ],
              "value": [
                "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ",
                "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMiIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.phA77EtzF9j_mL05heussFqNbf2ErMpFLxzJbR4p78zvwYL6knJ0R9L_XjP5icDc9cI_cWBl2eor9yoiroYYCw",
                "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMyIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.iQRwqY2bMvWdlVqPBLtebzHetbmaOO4DHSAWf5L-xQe6b3fdnur_D3iBqPGYzCe-ETCJNGSUNC1pdfVsPgnLCw",
                "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtNCIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.qNLekm2oR-6XGqcUNQPl8XjkQCB5SEVuAoPteqb_UTA5FNCxNGFSt85n5Jsl1SKsioAC4_t3mhHxA9JBD4AEBQ",
                "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtNSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.0mM07B2kLFSNoMOwHp4x5JV7-AqEJE9nl5PjiV1IgQ7tQcWrMxHDdAVej7-nmGD5zIwXo-ntW5bCdqg7BMqYAA",
                "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtNiIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.dVVyUREfjmQLKnd0tEoJc4P2En5ugInsPBk4Dh_1CZpwMX8gBcPc4eJ2MAkhI5dEtgPplYilH627LxljwjTiAw",
                "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtNyIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.AxqGZ_LdNk7ZptRIux4vJr3ipunyhzh4Jb8lINiKL-kHBFPvt0GZPT6dtsmWZ4CfX9RL2Uo2Bpe5O0o4_8JABQ",
                "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtdW5rbm93biIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.38qzR1Flo_Xv7oEgf4DKKpGrZMMCuiTfk_sOBzxiSCYcmgnQYcEF4-N-zi-clTlfOD3Go9AvpyWNClUxxr3qDw"
              ]
            }
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "unauthenticated"
        },
        "provenance": "independent test_only Node.js v22.22.0/OpenSSL 3.5.4 generation; PyNaCl 1.5.0/libsodium cross-verification; RFC 8037 A.3/A.4/A.5 PASS; candidate SHA-256 6a4f2721628dd27357d4d4171520676d05911a8974d23f8718ad8046dfcdfd6c; trust view SHA-256 bb8f6a97b6458884ee7da84309c5c80e518eb88818c098f429cdd61be3f88865; negative material SHA-256 abbb1c70c10051c8498d0aaf7fe06f723843a53a01bf7116453dc1bd785e2638; production TrustBundle/bootstrap UNCOVERED"
      }
    ]
  }
}
```

```foundation-contract
{
  "source_id": "vectors.manifest.v1",
  "contract_version": "1.0",
  "kind": "vectors",
  "payload": {
    "artifact": "vectors/manifest.json",
    "forbidden_side_effects": [
      "business_write",
      "grant_consumption",
      "permit_issuance",
      "success_audit",
      "external_send"
    ],
    "values": {
      "manifest": {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [
          "approval-grant-v1",
          "resource-instance-digest-v1"
        ],
        "min_reader_minor": 0,
        "publisher_id": "pub_acme",
        "module_id": "docs",
        "module_namespace": "com.acme.docs",
        "module_version": "1.0.0",
        "manifest_revision": "7",
        "created_at": "2026-11-23T10:00:00.000Z",
        "workload": {
          "workload_id": "wl_docs",
          "issuer": "https://issuer.example.com",
          "default_audiences": [
            "https://api.example.com"
          ],
          "key_thumbprints": [
            "thumb_example"
          ]
        },
        "apis": [
          {
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "HTTP",
            "base_uri": "https://docs.example.com",
            "operations": [
              {
                "operation_id": "read_document",
                "action": "urn:omni:action:acme.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}"
              }
            ]
          }
        ],
        "sdk_requirements": [
          {
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0
          }
        ],
        "required_capabilities": [
          "urn:omni:capability:foundation:approval.grant"
        ],
        "resources": [
          {
            "resource_type": "urn:omni:resource:acme.docs:document",
            "display_name": "Document",
            "attributes": [
              {
                "name": "document_id",
                "type": "STRING",
                "required": true,
                "sensitive": false
              }
            ],
            "data_scope_features": [
              "document_id"
            ]
          }
        ],
        "actions": [
          {
            "action": "urn:omni:action:acme.docs:read",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
          },
          {
            "action": "urn:omni:action:acme.docs:create",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "action": "urn:omni:action:acme.docs:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
          },
          {
            "action": "urn:omni:action:acme.docs:request-approval",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "FRESH_SENSITIVE",
            "side_effect": false,
            "max_stale_ms": 0,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
          }
        ],
        "hooks": [],
        "microfrontends": [
          {
            "view_id": "documents-view",
            "entry_uri": "https://app.example.com/view",
            "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "artifact_signatures": [
              "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
            ],
            "required_actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "shell_api_range": ">=1.0.0 <2.0.0",
            "csp": {
              "script_src": [
                "https://app.example.com"
              ],
              "style_src": [
                "https://app.example.com"
              ],
              "connect_src": [
                "https://api.example.com"
              ],
              "img_src": [
                "https://app.example.com"
              ]
            }
          }
        ],
        "events": [
          {
            "event_type": "com.acme.docs.created",
            "data_schema": {
              "schema": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                  "document_id"
                ],
                "properties": {
                  "document_id": {
                    "type": "string",
                    "minLength": 1
                  }
                }
              },
              "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
            },
            "aggregate_type": "document"
          }
        ],
        "usage_meters": [
          {
            "meter": "urn:omni:meter:acme.docs:document.reads",
            "unit": "count",
            "value_type": "INTEGER",
            "aggregation": "SUM",
            "correction_policy": "REVERSAL_ADJUSTMENT_V1",
            "dimensions": []
          }
        ],
        "environment_bindings": [
          {
            "environment_id": "prod",
            "issuer_allowlist": [
              "https://issuer.example.com"
            ],
            "endpoint_allowlist": [
              "https://api.example.com"
            ],
            "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
          }
        ],
        "reconciliation": {
          "idempotency_scope": "MODULE",
          "max_clock_skew_ms": 30000
        },
        "extensions": {},
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
        ],
        "manifest_digest": "sha256:f18c0a30ff4bfe4ee3260c6cb5bab4bbcae43c60451bbb58933052a2f321d12c"
      },
      "actions-reordered": {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [
          "resource-instance-digest-v1",
          "approval-grant-v1"
        ],
        "min_reader_minor": 0,
        "publisher_id": "pub_acme",
        "module_id": "docs",
        "module_namespace": "com.acme.docs",
        "module_version": "1.0.0",
        "manifest_revision": "7",
        "created_at": "2026-11-23T10:00:00.000Z",
        "workload": {
          "workload_id": "wl_docs",
          "issuer": "https://issuer.example.com",
          "default_audiences": [
            "https://api.example.com"
          ],
          "key_thumbprints": [
            "thumb_example"
          ]
        },
        "apis": [
          {
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "HTTP",
            "base_uri": "https://docs.example.com",
            "operations": [
              {
                "operation_id": "read_document",
                "action": "urn:omni:action:acme.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}"
              }
            ]
          }
        ],
        "sdk_requirements": [
          {
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0
          }
        ],
        "required_capabilities": [
          "urn:omni:capability:foundation:approval.grant"
        ],
        "resources": [
          {
            "resource_type": "urn:omni:resource:acme.docs:document",
            "display_name": "Document",
            "attributes": [
              {
                "name": "document_id",
                "type": "STRING",
                "required": true,
                "sensitive": false
              }
            ],
            "data_scope_features": [
              "document_id"
            ]
          }
        ],
        "actions": [
          {
            "action": "urn:omni:action:acme.docs:request-approval",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "FRESH_SENSITIVE",
            "side_effect": false,
            "max_stale_ms": 0,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
          },
          {
            "action": "urn:omni:action:acme.docs:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
          },
          {
            "action": "urn:omni:action:acme.docs:create",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "action": "urn:omni:action:acme.docs:read",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
          }
        ],
        "hooks": [],
        "microfrontends": [
          {
            "view_id": "documents-view",
            "entry_uri": "https://app.example.com/view",
            "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "artifact_signatures": [
              "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
            ],
            "required_actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "shell_api_range": ">=1.0.0 <2.0.0",
            "csp": {
              "script_src": [
                "https://app.example.com"
              ],
              "style_src": [
                "https://app.example.com"
              ],
              "connect_src": [
                "https://api.example.com"
              ],
              "img_src": [
                "https://app.example.com"
              ]
            }
          }
        ],
        "events": [
          {
            "event_type": "com.acme.docs.created",
            "data_schema": {
              "schema": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                  "document_id"
                ],
                "properties": {
                  "document_id": {
                    "type": "string",
                    "minLength": 1
                  }
                }
              },
              "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
            },
            "aggregate_type": "document"
          }
        ],
        "usage_meters": [
          {
            "meter": "urn:omni:meter:acme.docs:document.reads",
            "unit": "count",
            "value_type": "INTEGER",
            "aggregation": "SUM",
            "correction_policy": "REVERSAL_ADJUSTMENT_V1",
            "dimensions": []
          }
        ],
        "environment_bindings": [
          {
            "environment_id": "prod",
            "issuer_allowlist": [
              "https://issuer.example.com"
            ],
            "endpoint_allowlist": [
              "https://api.example.com"
            ],
            "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
          }
        ],
        "reconciliation": {
          "idempotency_scope": "MODULE",
          "max_clock_skew_ms": 30000
        },
        "extensions": {},
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
        ],
        "manifest_digest": "sha256:f18c0a30ff4bfe4ee3260c6cb5bab4bbcae43c60451bbb58933052a2f321d12c"
      },
      "critical-effective": {
        "schema": "omni.foundation.effective-action-descriptor.v1",
        "contract_version": "1.0",
        "action": "urn:omni:action:acme.docs:delete",
        "resource_type": "urn:omni:resource:acme.docs:document",
        "declared_category": "LOCAL_WRITE",
        "effective_category": "CRITICAL_APPROVAL",
        "effective_max_stale_ms": 0,
        "approval_template_id": "delete-template",
        "approval_template_revision": "3",
        "oa_capability": "urn:omni:capability:foundation:approval.grant",
        "approval_request_action": "urn:omni:action:acme.docs:request-approval",
        "approval_request_field_projection": {
          "fields": [
            "document_id"
          ]
        },
        "manifest_digest": "sha256:f18c0a30ff4bfe4ee3260c6cb5bab4bbcae43c60451bbb58933052a2f321d12c",
        "effective_revision": "2",
        "action_descriptor_digest": "sha256:96e992920c663ca20fd774874d7d76bc5268fac2f6429a0f3e690ef75c492eb0"
      },
      "request-effective": {
        "schema": "omni.foundation.effective-action-descriptor.v1",
        "contract_version": "1.0",
        "action": "urn:omni:action:acme.docs:request-approval",
        "resource_type": "urn:omni:resource:acme.docs:document",
        "declared_category": "FRESH_SENSITIVE",
        "effective_category": "FRESH_SENSITIVE",
        "effective_max_stale_ms": 0,
        "approval_template_id": null,
        "approval_template_revision": null,
        "oa_capability": null,
        "approval_request_action": null,
        "approval_request_field_projection": null,
        "manifest_digest": "sha256:f18c0a30ff4bfe4ee3260c6cb5bab4bbcae43c60451bbb58933052a2f321d12c",
        "effective_revision": "1",
        "action_descriptor_digest": "sha256:fad422b8a7fc6c98d2cca2b5f45bf902ddf564933d171160d371ae40c6bb936b"
      },
      "normal-effective": {
        "schema": "omni.foundation.effective-action-descriptor.v1",
        "contract_version": "1.0",
        "action": "urn:omni:action:acme.docs:read",
        "resource_type": "urn:omni:resource:acme.docs:document",
        "declared_category": "LOCAL_READ",
        "effective_category": "LOCAL_READ",
        "effective_max_stale_ms": 300000,
        "approval_template_id": null,
        "approval_template_revision": null,
        "oa_capability": null,
        "approval_request_action": null,
        "approval_request_field_projection": null,
        "manifest_digest": "sha256:f18c0a30ff4bfe4ee3260c6cb5bab4bbcae43c60451bbb58933052a2f321d12c",
        "effective_revision": "1",
        "action_descriptor_digest": "sha256:964a961ba2861eb5a2c32f6420cf1efb4a9eb5dc6de81dad2bf3479d35257579"
      },
      "manifest-set": {
        "schema": "omni.foundation.manifest-set.v1",
        "contract_version": "1.0",
        "entries": [
          {
            "publisher_id": "pub_acme",
            "module_id": "docs",
            "manifest_revision": "7",
            "manifest_digest": "sha256:f18c0a30ff4bfe4ee3260c6cb5bab4bbcae43c60451bbb58933052a2f321d12c",
            "action": "urn:omni:action:acme.docs:read"
          },
          {
            "publisher_id": "pub_acme",
            "module_id": "docs",
            "manifest_revision": "7",
            "manifest_digest": "sha256:f18c0a30ff4bfe4ee3260c6cb5bab4bbcae43c60451bbb58933052a2f321d12c",
            "action": "urn:omni:action:acme.docs:create"
          }
        ]
      },
      "ownership-global": {
        "namespace": "acme.docs",
        "scope": "GLOBAL",
        "owner_publisher_id": "pub_acme",
        "allowed_prefixes": [],
        "valid_until": "2027-01-01T00:00:00.000Z",
        "delegation_revision": "1"
      },
      "ownership-module": {
        "namespace": "com.acme.docs",
        "scope": "GLOBAL",
        "owner_publisher_id": "pub_acme",
        "allowed_prefixes": [],
        "valid_until": "2027-01-01T00:00:00.000Z",
        "delegation_revision": "1"
      },
      "ownership-tenant": {
        "namespace": "tenant-acme:docs",
        "scope": "TENANT",
        "tenant_id": "acme",
        "owner_publisher_id": "pub_acme",
        "delegation_id": "delegation-docs",
        "allowed_prefixes": [
          "tenant-acme:docs"
        ],
        "valid_until": "2027-01-01T00:00:00.000Z",
        "delegation_revision": "2"
      },
      "ownership-delegated-module": {
        "namespace": "com.acme",
        "scope": "GLOBAL",
        "owner_publisher_id": "pub_acme",
        "allowed_prefixes": [
          "com.acme.docs"
        ],
        "valid_until": "2027-01-01T00:00:00.000Z",
        "delegation_revision": "2"
      },
      "value-11": {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [
          "approval-grant-v1",
          "resource-instance-digest-v1"
        ],
        "min_reader_minor": 0,
        "publisher_id": "pub_acme",
        "module_id": "docs",
        "module_namespace": "com.acme.docs",
        "module_version": "1.0.0",
        "manifest_revision": "7",
        "created_at": "2026-11-23T10:00:00.000Z",
        "workload": {
          "workload_id": "wl_docs",
          "issuer": "https://issuer.example.com",
          "default_audiences": [
            "https://api.example.com"
          ],
          "key_thumbprints": [
            "thumb_example"
          ]
        },
        "apis": [
          {
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "HTTP",
            "base_uri": "https://docs.example.com",
            "operations": [
              {
                "operation_id": "read_document",
                "action": "urn:omni:action:acme.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}"
              }
            ]
          }
        ],
        "sdk_requirements": [
          {
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0
          }
        ],
        "required_capabilities": [
          "urn:omni:capability:foundation:approval.grant"
        ],
        "resources": [
          {
            "resource_type": "urn:omni:resource:acme.docs:document",
            "display_name": "Document",
            "attributes": [
              {
                "name": "document_id",
                "type": "STRING",
                "required": true,
                "sensitive": false
              }
            ],
            "data_scope_features": [
              "document_id"
            ]
          }
        ],
        "actions": [
          {
            "action": "urn:omni:action:acme.docs:read",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
          },
          {
            "action": "urn:omni:action:acme.docs:create",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "action": "urn:omni:action:acme.docs:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
          },
          {
            "action": "urn:omni:action:acme.docs:request-approval",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "FRESH_SENSITIVE",
            "side_effect": false,
            "max_stale_ms": 0,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
          }
        ],
        "hooks": [],
        "microfrontends": [
          {
            "view_id": "documents-view",
            "entry_uri": "https://app.example.com/view",
            "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "artifact_signatures": [
              "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
            ],
            "required_actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "shell_api_range": ">=1.0.0 <2.0.0",
            "csp": {
              "script_src": [
                "https://app.example.com"
              ],
              "style_src": [
                "https://app.example.com"
              ],
              "connect_src": [
                "https://api.example.com"
              ],
              "img_src": [
                "https://app.example.com"
              ]
            }
          }
        ],
        "events": [
          {
            "event_type": "com.acme.docs.created",
            "data_schema": {
              "schema": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                  "document_id"
                ],
                "properties": {
                  "document_id": {
                    "type": "string",
                    "minLength": 1
                  }
                }
              },
              "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
            },
            "aggregate_type": "document"
          }
        ],
        "usage_meters": [
          {
            "meter": "urn:omni:meter:acme.docs:document.reads",
            "unit": "count",
            "value_type": "INTEGER",
            "aggregation": "SUM",
            "correction_policy": "REVERSAL_ADJUSTMENT_V1",
            "dimensions": []
          }
        ],
        "environment_bindings": [
          {
            "environment_id": "prod",
            "issuer_allowlist": [
              "https://issuer.example.com"
            ],
            "endpoint_allowlist": [
              "https://api.example.com"
            ],
            "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
          }
        ],
        "reconciliation": {
          "idempotency_scope": "MODULE",
          "max_clock_skew_ms": 30000
        },
        "extensions": {},
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
        ],
        "manifest_digest": "sha256:f18c0a30ff4bfe4ee3260c6cb5bab4bbcae43c60451bbb58933052a2f321d12c",
        "unknown": true
      },
      "value-12": {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [
          "approval-grant-v1",
          "resource-instance-digest-v1"
        ],
        "min_reader_minor": 0,
        "publisher_id": "pub_acme",
        "module_id": "docs",
        "module_namespace": "com.acme.docs",
        "module_version": "1.0.0",
        "manifest_revision": "7",
        "created_at": "2026-11-23T10:00:00.000Z",
        "workload": {
          "workload_id": "wl_docs",
          "issuer": "https://issuer.example.com",
          "default_audiences": [
            "https://api.example.com"
          ],
          "key_thumbprints": [
            "thumb_example"
          ]
        },
        "apis": [
          {
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "HTTP",
            "base_uri": "https://docs.example.com",
            "operations": [
              {
                "operation_id": "read_document",
                "action": "urn:omni:action:acme.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}"
              }
            ]
          }
        ],
        "sdk_requirements": [
          {
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0
          }
        ],
        "required_capabilities": [
          "urn:omni:capability:foundation:approval.grant"
        ],
        "resources": [
          {
            "resource_type": "urn:omni:resource:acme.docs:document",
            "display_name": "Document",
            "attributes": [
              {
                "name": "document_id",
                "type": "STRING",
                "required": true,
                "sensitive": false
              }
            ],
            "data_scope_features": [
              "document_id"
            ]
          }
        ],
        "actions": [
          {
            "action": "urn:omni:action:acme.docs:read",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
            "unknown": true
          },
          {
            "action": "urn:omni:action:acme.docs:create",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "action": "urn:omni:action:acme.docs:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
          },
          {
            "action": "urn:omni:action:acme.docs:request-approval",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "FRESH_SENSITIVE",
            "side_effect": false,
            "max_stale_ms": 0,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
          }
        ],
        "hooks": [],
        "microfrontends": [
          {
            "view_id": "documents-view",
            "entry_uri": "https://app.example.com/view",
            "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "artifact_signatures": [
              "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
            ],
            "required_actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "shell_api_range": ">=1.0.0 <2.0.0",
            "csp": {
              "script_src": [
                "https://app.example.com"
              ],
              "style_src": [
                "https://app.example.com"
              ],
              "connect_src": [
                "https://api.example.com"
              ],
              "img_src": [
                "https://app.example.com"
              ]
            }
          }
        ],
        "events": [
          {
            "event_type": "com.acme.docs.created",
            "data_schema": {
              "schema": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                  "document_id"
                ],
                "properties": {
                  "document_id": {
                    "type": "string",
                    "minLength": 1
                  }
                }
              },
              "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
            },
            "aggregate_type": "document"
          }
        ],
        "usage_meters": [
          {
            "meter": "urn:omni:meter:acme.docs:document.reads",
            "unit": "count",
            "value_type": "INTEGER",
            "aggregation": "SUM",
            "correction_policy": "REVERSAL_ADJUSTMENT_V1",
            "dimensions": []
          }
        ],
        "environment_bindings": [
          {
            "environment_id": "prod",
            "issuer_allowlist": [
              "https://issuer.example.com"
            ],
            "endpoint_allowlist": [
              "https://api.example.com"
            ],
            "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
          }
        ],
        "reconciliation": {
          "idempotency_scope": "MODULE",
          "max_clock_skew_ms": 30000
        },
        "extensions": {},
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
        ],
        "manifest_digest": "sha256:5280fb39aaab4d891dc626b149f95d15736ff8cc35311902b8aea1888bba35c1"
      },
      "value-13": {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [
          "approval-grant-v1",
          "resource-instance-digest-v1"
        ],
        "min_reader_minor": 0,
        "publisher_id": "pub_acme",
        "module_id": "docs",
        "module_namespace": "com.acme.docs",
        "module_version": "1.0.0",
        "manifest_revision": "7",
        "created_at": "2026-11-23T10:00:00.000Z",
        "workload": {
          "workload_id": "wl_docs",
          "issuer": "https://issuer.example.com",
          "default_audiences": [
            "https://api.example.com"
          ],
          "key_thumbprints": [
            "thumb_example"
          ]
        },
        "apis": [
          {
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "HTTP",
            "base_uri": "https://docs.example.com",
            "operations": [
              {
                "operation_id": "read_document",
                "action": "urn:omni:action:acme.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}"
              }
            ]
          }
        ],
        "sdk_requirements": [
          {
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0
          }
        ],
        "required_capabilities": [
          "urn:omni:capability:foundation:approval.grant"
        ],
        "resources": [
          {
            "resource_type": "urn:omni:resource:acme.docs:document",
            "display_name": "Document",
            "attributes": [
              {
                "name": "document_id",
                "type": "STRING",
                "required": true,
                "sensitive": false
              }
            ],
            "data_scope_features": [
              "document_id"
            ]
          }
        ],
        "actions": [
          {
            "action": "urn:omni:action:acme.docs:read",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
          },
          {
            "action": "urn:omni:action:acme.docs:create",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60001,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "action": "urn:omni:action:acme.docs:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
          },
          {
            "action": "urn:omni:action:acme.docs:request-approval",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "FRESH_SENSITIVE",
            "side_effect": false,
            "max_stale_ms": 0,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
          }
        ],
        "hooks": [],
        "microfrontends": [
          {
            "view_id": "documents-view",
            "entry_uri": "https://app.example.com/view",
            "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "artifact_signatures": [
              "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
            ],
            "required_actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "shell_api_range": ">=1.0.0 <2.0.0",
            "csp": {
              "script_src": [
                "https://app.example.com"
              ],
              "style_src": [
                "https://app.example.com"
              ],
              "connect_src": [
                "https://api.example.com"
              ],
              "img_src": [
                "https://app.example.com"
              ]
            }
          }
        ],
        "events": [
          {
            "event_type": "com.acme.docs.created",
            "data_schema": {
              "schema": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                  "document_id"
                ],
                "properties": {
                  "document_id": {
                    "type": "string",
                    "minLength": 1
                  }
                }
              },
              "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
            },
            "aggregate_type": "document"
          }
        ],
        "usage_meters": [
          {
            "meter": "urn:omni:meter:acme.docs:document.reads",
            "unit": "count",
            "value_type": "INTEGER",
            "aggregation": "SUM",
            "correction_policy": "REVERSAL_ADJUSTMENT_V1",
            "dimensions": []
          }
        ],
        "environment_bindings": [
          {
            "environment_id": "prod",
            "issuer_allowlist": [
              "https://issuer.example.com"
            ],
            "endpoint_allowlist": [
              "https://api.example.com"
            ],
            "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
          }
        ],
        "reconciliation": {
          "idempotency_scope": "MODULE",
          "max_clock_skew_ms": 30000
        },
        "extensions": {},
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
        ],
        "manifest_digest": "sha256:e90162203ac60cad6b7047163b899ebd6bc967a0b34c00b4c617fea998b868ef"
      },
      "value-14": {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [
          "approval-grant-v1",
          "resource-instance-digest-v1"
        ],
        "min_reader_minor": 0,
        "publisher_id": "pub_acme",
        "module_id": "docs",
        "module_namespace": "com.acme.docs",
        "module_version": "1.0.0",
        "manifest_revision": "7",
        "created_at": "2026-11-23T10:00:00.000Z",
        "workload": {
          "workload_id": "wl_docs",
          "issuer": "https://issuer.example.com",
          "default_audiences": [
            "https://api.example.com"
          ],
          "key_thumbprints": [
            "thumb_example"
          ]
        },
        "apis": [
          {
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "HTTP",
            "base_uri": "https://docs.example.com",
            "operations": [
              {
                "operation_id": "read_document",
                "action": "urn:omni:action:acme.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}"
              }
            ]
          }
        ],
        "sdk_requirements": [
          {
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0
          }
        ],
        "required_capabilities": [
          "urn:omni:capability:foundation:approval.grant"
        ],
        "resources": [
          {
            "resource_type": "urn:omni:resource:acme.docs:document",
            "display_name": "Document",
            "attributes": [
              {
                "name": "document_id",
                "type": "STRING",
                "required": true,
                "sensitive": false
              }
            ],
            "data_scope_features": [
              "document_id"
            ]
          }
        ],
        "actions": [
          {
            "action": "urn:omni:action:acme.docs:read",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
          },
          {
            "action": "urn:omni:action:acme.docs:create",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "action": "urn:omni:action:acme.docs:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
          },
          {
            "action": "urn:omni:action:acme.docs:request-approval",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "FRESH_SENSITIVE",
            "side_effect": false,
            "max_stale_ms": 0,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
          }
        ],
        "hooks": [],
        "microfrontends": [
          {
            "view_id": "documents-view",
            "entry_uri": "https://app.example.com/view",
            "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "artifact_signatures": [
              "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
            ],
            "required_actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "shell_api_range": ">=1.0.0 <2.0.0",
            "csp": {
              "script_src": [
                "https://app.example.com"
              ],
              "style_src": [
                "https://app.example.com"
              ],
              "connect_src": [
                "https://api.example.com"
              ],
              "img_src": [
                "https://app.example.com"
              ]
            }
          }
        ],
        "events": [
          {
            "event_type": "com.acme.docs.created",
            "data_schema": {
              "schema": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                  "document_id"
                ],
                "properties": {
                  "document_id": {
                    "type": "string",
                    "minLength": 1
                  }
                }
              },
              "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
            },
            "aggregate_type": "document"
          }
        ],
        "usage_meters": [
          {
            "meter": "urn:omni:meter:acme.docs:document.reads",
            "unit": "count",
            "value_type": "INTEGER",
            "aggregation": "SUM",
            "correction_policy": "REVERSAL_ADJUSTMENT_V1",
            "dimensions": []
          }
        ],
        "environment_bindings": [
          {
            "environment_id": "prod",
            "issuer_allowlist": [
              "https://issuer.example.com"
            ],
            "endpoint_allowlist": [
              "https://api.example.com"
            ],
            "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
          }
        ],
        "reconciliation": {
          "idempotency_scope": "MODULE",
          "max_clock_skew_ms": 30000
        },
        "extensions": {},
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
        ],
        "manifest_digest": "sha256:dba31b76fb176a34fee5f845d2b0dbf903f76bd2652030cc5c321ed2ca974180"
      },
      "value-15": {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [
          "approval-grant-v1",
          "resource-instance-digest-v1"
        ],
        "min_reader_minor": 0,
        "publisher_id": "pub_acme",
        "module_id": "docs",
        "module_namespace": "com.acme.docs",
        "module_version": "1.0.0",
        "manifest_revision": "7",
        "created_at": "2026-11-23T10:00:00.000Z",
        "workload": {
          "workload_id": "wl_docs",
          "issuer": "https://issuer.example.com",
          "default_audiences": [
            "https://api.example.com"
          ],
          "key_thumbprints": [
            "thumb_example"
          ]
        },
        "apis": [
          {
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "MCP",
            "base_uri": "https://docs.example.com",
            "operations": [
              {
                "operation_id": "read_document",
                "action": "urn:omni:action:acme.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}"
              }
            ]
          }
        ],
        "sdk_requirements": [
          {
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0
          }
        ],
        "required_capabilities": [
          "urn:omni:capability:foundation:approval.grant"
        ],
        "resources": [
          {
            "resource_type": "urn:omni:resource:acme.docs:document",
            "display_name": "Document",
            "attributes": [
              {
                "name": "document_id",
                "type": "STRING",
                "required": true,
                "sensitive": false
              }
            ],
            "data_scope_features": [
              "document_id"
            ]
          }
        ],
        "actions": [
          {
            "action": "urn:omni:action:acme.docs:read",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
          },
          {
            "action": "urn:omni:action:acme.docs:create",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "action": "urn:omni:action:acme.docs:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
          },
          {
            "action": "urn:omni:action:acme.docs:request-approval",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "FRESH_SENSITIVE",
            "side_effect": false,
            "max_stale_ms": 0,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
          }
        ],
        "hooks": [],
        "microfrontends": [
          {
            "view_id": "documents-view",
            "entry_uri": "https://app.example.com/view",
            "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "artifact_signatures": [
              "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
            ],
            "required_actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "shell_api_range": ">=1.0.0 <2.0.0",
            "csp": {
              "script_src": [
                "https://app.example.com"
              ],
              "style_src": [
                "https://app.example.com"
              ],
              "connect_src": [
                "https://api.example.com"
              ],
              "img_src": [
                "https://app.example.com"
              ]
            }
          }
        ],
        "events": [
          {
            "event_type": "com.acme.docs.created",
            "data_schema": {
              "schema": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                  "document_id"
                ],
                "properties": {
                  "document_id": {
                    "type": "string",
                    "minLength": 1
                  }
                }
              },
              "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
            },
            "aggregate_type": "document"
          }
        ],
        "usage_meters": [
          {
            "meter": "urn:omni:meter:acme.docs:document.reads",
            "unit": "count",
            "value_type": "INTEGER",
            "aggregation": "SUM",
            "correction_policy": "REVERSAL_ADJUSTMENT_V1",
            "dimensions": []
          }
        ],
        "environment_bindings": [
          {
            "environment_id": "prod",
            "issuer_allowlist": [
              "https://issuer.example.com"
            ],
            "endpoint_allowlist": [
              "https://api.example.com"
            ],
            "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
          }
        ],
        "reconciliation": {
          "idempotency_scope": "MODULE",
          "max_clock_skew_ms": 30000
        },
        "extensions": {},
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
        ],
        "manifest_digest": "sha256:afbe991eb3c6fe7363d657dbc6a53a59d0d4f5ae214be68ad920ed1feb8507b0"
      },
      "value-16": {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [
          "approval-grant-v1",
          "resource-instance-digest-v1"
        ],
        "min_reader_minor": 0,
        "publisher_id": "pub_acme",
        "module_id": "docs",
        "module_namespace": "com.acme.docs",
        "module_version": "1.0.0",
        "manifest_revision": "7",
        "created_at": "2026-11-23T10:00:00.000Z",
        "workload": {
          "workload_id": "wl_docs",
          "issuer": "https://issuer.example.com",
          "default_audiences": [
            "https://api.example.com"
          ],
          "key_thumbprints": [
            "thumb_example"
          ]
        },
        "apis": [
          {
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "HTTP",
            "base_uri": "https://docs.example.com",
            "operations": [
              {
                "operation_id": "read_document",
                "action": "urn:omni:action:acme.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}"
              }
            ]
          }
        ],
        "sdk_requirements": [
          {
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0
          }
        ],
        "required_capabilities": [
          "urn:omni:capability:foundation:approval.grant"
        ],
        "resources": [
          {
            "resource_type": "urn:omni:resource:acme.docs:document",
            "display_name": "Document",
            "attributes": [
              {
                "name": "document_id",
                "type": "STRING",
                "required": true,
                "sensitive": false
              }
            ],
            "data_scope_features": [
              "document_id"
            ]
          }
        ],
        "actions": [
          {
            "action": "urn:omni:action:acme.docs:read",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
          },
          {
            "action": "urn:omni:action:acme.docs:create",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "action": "urn:omni:action:acme.docs:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
          },
          {
            "action": "urn:omni:action:acme.docs:request-approval",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "FRESH_SENSITIVE",
            "side_effect": false,
            "max_stale_ms": 0,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
          }
        ],
        "hooks": [],
        "microfrontends": [
          {
            "view_id": "documents-view",
            "entry_uri": "https://app.example.com/view",
            "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "artifact_signatures": [
              "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
            ],
            "required_actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "shell_api_range": ">=1.0.0 <2.0.0",
            "csp": {
              "script_src": [
                "'unsafe-eval'"
              ],
              "style_src": [
                "https://app.example.com"
              ],
              "connect_src": [
                "https://api.example.com"
              ],
              "img_src": [
                "https://app.example.com"
              ]
            }
          }
        ],
        "events": [
          {
            "event_type": "com.acme.docs.created",
            "data_schema": {
              "schema": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                  "document_id"
                ],
                "properties": {
                  "document_id": {
                    "type": "string",
                    "minLength": 1
                  }
                }
              },
              "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
            },
            "aggregate_type": "document"
          }
        ],
        "usage_meters": [
          {
            "meter": "urn:omni:meter:acme.docs:document.reads",
            "unit": "count",
            "value_type": "INTEGER",
            "aggregation": "SUM",
            "correction_policy": "REVERSAL_ADJUSTMENT_V1",
            "dimensions": []
          }
        ],
        "environment_bindings": [
          {
            "environment_id": "prod",
            "issuer_allowlist": [
              "https://issuer.example.com"
            ],
            "endpoint_allowlist": [
              "https://api.example.com"
            ],
            "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
          }
        ],
        "reconciliation": {
          "idempotency_scope": "MODULE",
          "max_clock_skew_ms": 30000
        },
        "extensions": {},
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
        ],
        "manifest_digest": "sha256:6d49b9eeb1ee2bdee3fcabb4b714e6c3a222451650cda222d3520e4a0b7bab58"
      },
      "value-17": {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [
          "approval-grant-v1",
          "resource-instance-digest-v1"
        ],
        "min_reader_minor": 0,
        "publisher_id": "pub_acme",
        "module_id": "docs",
        "module_namespace": "com.acme.docs",
        "module_version": "1.0.0",
        "manifest_revision": "7",
        "created_at": "2026-11-23T10:00:00.000Z",
        "workload": {
          "workload_id": "wl_docs",
          "issuer": "https://issuer.example.com",
          "default_audiences": [
            "https://api.example.com"
          ],
          "key_thumbprints": [
            "thumb_example"
          ]
        },
        "apis": [
          {
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "HTTP",
            "base_uri": "https://docs.example.com",
            "operations": [
              {
                "operation_id": "read_document",
                "action": "urn:omni:action:acme.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}"
              }
            ]
          }
        ],
        "sdk_requirements": [
          {
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0
          }
        ],
        "required_capabilities": [
          "urn:omni:capability:foundation:approval.grant"
        ],
        "resources": [
          {
            "resource_type": "urn:omni:resource:acme.docs:document",
            "display_name": "Document",
            "attributes": [
              {
                "name": "document_id",
                "type": "STRING",
                "required": true,
                "sensitive": false
              }
            ],
            "data_scope_features": [
              "document_id"
            ]
          }
        ],
        "actions": [
          {
            "action": "urn:omni:action:acme.docs:read",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
          },
          {
            "action": "urn:omni:action:acme.docs:create",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "action": "urn:omni:action:acme.docs:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
          },
          {
            "action": "urn:omni:action:acme.docs:request-approval",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "FRESH_SENSITIVE",
            "side_effect": false,
            "max_stale_ms": 0,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
          }
        ],
        "hooks": [],
        "microfrontends": [
          {
            "view_id": "documents-view",
            "entry_uri": "https://app.example.com/view",
            "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "artifact_signatures": [
              "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
            ],
            "required_actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "shell_api_range": ">=1.0.0 <2.0.0",
            "csp": {
              "script_src": [
                "https://app.example.com"
              ],
              "style_src": [
                "https://app.example.com"
              ],
              "connect_src": [
                "https://api.example.com"
              ],
              "img_src": [
                "https://app.example.com"
              ]
            }
          }
        ],
        "events": [
          {
            "event_type": "com.acme.docs.created",
            "data_schema": {
              "schema": {
                "$ref": "https://attacker.example/schema.json"
              },
              "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
            },
            "aggregate_type": "document"
          }
        ],
        "usage_meters": [
          {
            "meter": "urn:omni:meter:acme.docs:document.reads",
            "unit": "count",
            "value_type": "INTEGER",
            "aggregation": "SUM",
            "correction_policy": "REVERSAL_ADJUSTMENT_V1",
            "dimensions": []
          }
        ],
        "environment_bindings": [
          {
            "environment_id": "prod",
            "issuer_allowlist": [
              "https://issuer.example.com"
            ],
            "endpoint_allowlist": [
              "https://api.example.com"
            ],
            "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
          }
        ],
        "reconciliation": {
          "idempotency_scope": "MODULE",
          "max_clock_skew_ms": 30000
        },
        "extensions": {},
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
        ],
        "manifest_digest": "sha256:abdd4d64a14156f45b328cf9890eaaf6d490ef62723beb793744c392a40f6dad"
      },
      "value-18": {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [
          "approval-grant-v1",
          "resource-instance-digest-v1"
        ],
        "min_reader_minor": 0,
        "publisher_id": "pub_acme",
        "module_id": "docs",
        "module_namespace": "com.acme.docs",
        "module_version": "1.0.0",
        "manifest_revision": "7",
        "created_at": "2026-11-23T10:00:00.000Z",
        "workload": {
          "workload_id": "wl_docs",
          "issuer": "https://issuer.example.com",
          "default_audiences": [
            "https://api.example.com"
          ],
          "key_thumbprints": [
            "thumb_example"
          ]
        },
        "apis": [
          {
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "HTTP",
            "base_uri": "https://docs.example.com",
            "operations": [
              {
                "operation_id": "read_document",
                "action": "urn:omni:action:acme.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}"
              }
            ]
          }
        ],
        "sdk_requirements": [
          {
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0
          }
        ],
        "required_capabilities": [
          "urn:omni:capability:foundation:approval.grant"
        ],
        "resources": [
          {
            "resource_type": "urn:omni:resource:acme.docs:document",
            "display_name": "Document",
            "attributes": [
              {
                "name": "document_id",
                "type": "STRING",
                "required": true,
                "sensitive": false
              }
            ],
            "data_scope_features": [
              "document_id"
            ]
          }
        ],
        "actions": [
          {
            "action": "urn:omni:action:acme.docs:read",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
          },
          {
            "action": "urn:omni:action:acme.docs:create",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "action": "urn:omni:action:acme.docs:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
          },
          {
            "action": "urn:omni:action:acme.docs:request-approval",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "FRESH_SENSITIVE",
            "side_effect": false,
            "max_stale_ms": 0,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
          }
        ],
        "hooks": [],
        "microfrontends": [
          {
            "view_id": "documents-view",
            "entry_uri": "https://app.example.com/view",
            "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "artifact_signatures": [
              "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
            ],
            "required_actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "shell_api_range": ">=1.0.0 <2.0.0",
            "csp": {
              "script_src": [
                "https://app.example.com"
              ],
              "style_src": [
                "https://app.example.com"
              ],
              "connect_src": [
                "https://api.example.com"
              ],
              "img_src": [
                "https://app.example.com"
              ]
            }
          }
        ],
        "events": [
          {
            "event_type": "com.acme.docs.created",
            "data_schema": {
              "schema": {},
              "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
            },
            "aggregate_type": "document"
          }
        ],
        "usage_meters": [
          {
            "meter": "urn:omni:meter:acme.docs:document.reads",
            "unit": "count",
            "value_type": "INTEGER",
            "aggregation": "SUM",
            "correction_policy": "REVERSAL_ADJUSTMENT_V1",
            "dimensions": []
          }
        ],
        "environment_bindings": [
          {
            "environment_id": "prod",
            "issuer_allowlist": [
              "https://issuer.example.com"
            ],
            "endpoint_allowlist": [
              "https://api.example.com"
            ],
            "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
          }
        ],
        "reconciliation": {
          "idempotency_scope": "MODULE",
          "max_clock_skew_ms": 30000
        },
        "extensions": {},
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
        ],
        "manifest_digest": "sha256:f18c0a30ff4bfe4ee3260c6cb5bab4bbcae43c60451bbb58933052a2f321d12c"
      },
      "value-19": {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [
          "approval-grant-v1",
          "resource-instance-digest-v1"
        ],
        "min_reader_minor": 0,
        "publisher_id": "pub_acme",
        "module_id": "docs",
        "module_namespace": "com.acme.docs",
        "module_version": "1.0.0",
        "manifest_revision": "7",
        "created_at": "2026-11-23T10:00:00.000Z",
        "workload": {
          "workload_id": "wl_docs",
          "issuer": "https://issuer.example.com",
          "default_audiences": [
            "https://api.example.com"
          ],
          "key_thumbprints": [
            "thumb_example"
          ]
        },
        "apis": [
          {
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "HTTP",
            "base_uri": "https://docs.example.com",
            "operations": [
              {
                "operation_id": "read_document",
                "action": "urn:omni:action:acme.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}"
              }
            ]
          }
        ],
        "sdk_requirements": [
          {
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0
          }
        ],
        "required_capabilities": [
          "urn:omni:capability:foundation:approval.grant"
        ],
        "resources": [
          {
            "resource_type": "urn:omni:resource:acme.docs:document",
            "display_name": "Document",
            "attributes": [
              {
                "name": "document_id",
                "type": "STRING",
                "required": true,
                "sensitive": false
              }
            ],
            "data_scope_features": [
              "document_id"
            ]
          }
        ],
        "actions": [
          {
            "action": "urn:omni:action:acme.docs:read",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
          },
          {
            "action": "urn:omni:action:acme.docs:create",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "action": "urn:omni:action:acme.docs:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
          },
          {
            "action": "urn:omni:action:acme.docs:request-approval",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "FRESH_SENSITIVE",
            "side_effect": false,
            "max_stale_ms": 0,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
          }
        ],
        "hooks": [],
        "microfrontends": [
          {
            "view_id": "documents-view",
            "entry_uri": "https://app.example.com/view",
            "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "artifact_signatures": [
              "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
            ],
            "required_actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "shell_api_range": ">=1.0.0 <2.0.0",
            "csp": {
              "script_src": [
                "https://app.example.com"
              ],
              "style_src": [
                "https://app.example.com"
              ],
              "connect_src": [
                "https://api.example.com"
              ],
              "img_src": [
                "https://app.example.com"
              ]
            }
          }
        ],
        "events": [
          {
            "event_type": "com.acme.docs.created",
            "data_schema": {
              "schema": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                  "document_id"
                ],
                "properties": {
                  "document_id": {
                    "type": "string",
                    "minLength": 1
                  }
                }
              },
              "schema_digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            },
            "aggregate_type": "document"
          }
        ],
        "usage_meters": [
          {
            "meter": "urn:omni:meter:acme.docs:document.reads",
            "unit": "count",
            "value_type": "INTEGER",
            "aggregation": "SUM",
            "correction_policy": "REVERSAL_ADJUSTMENT_V1",
            "dimensions": []
          }
        ],
        "environment_bindings": [
          {
            "environment_id": "prod",
            "issuer_allowlist": [
              "https://issuer.example.com"
            ],
            "endpoint_allowlist": [
              "https://api.example.com"
            ],
            "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
          }
        ],
        "reconciliation": {
          "idempotency_scope": "MODULE",
          "max_clock_skew_ms": 30000
        },
        "extensions": {},
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
        ],
        "manifest_digest": "sha256:8f35e2de66768c17f830ee2c09f1717b57aea438d05bd9517bc06cfff7fb4ac5"
      },
      "value-20": {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [
          "approval-grant-v1",
          "resource-instance-digest-v1"
        ],
        "min_reader_minor": 0,
        "publisher_id": "pub_acme",
        "module_id": "docs",
        "module_namespace": "com.acme.docs",
        "module_version": "1.0.0",
        "manifest_revision": "7",
        "created_at": "2026-11-23T10:00:00.000Z",
        "workload": {
          "workload_id": "wl_docs",
          "issuer": "https://issuer.example.com",
          "default_audiences": [
            "https://api.example.com"
          ],
          "key_thumbprints": [
            "thumb_example"
          ]
        },
        "apis": [
          {
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "HTTP",
            "base_uri": "https://docs.example.com",
            "operations": [
              {
                "operation_id": "read_document",
                "action": "urn:omni:action:acme.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}"
              }
            ]
          }
        ],
        "sdk_requirements": [
          {
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0
          }
        ],
        "required_capabilities": [
          "urn:omni:capability:foundation:approval.grant"
        ],
        "resources": [
          {
            "resource_type": "urn:omni:resource:acme.docs:document",
            "display_name": "Document",
            "attributes": [
              {
                "name": "document_id",
                "type": "STRING",
                "required": true,
                "sensitive": false
              }
            ],
            "data_scope_features": [
              "document_id"
            ]
          }
        ],
        "actions": [
          {
            "action": "urn:omni:action:acme.docs:read",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
          },
          {
            "action": "urn:omni:action:acme.docs:create",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "action": "urn:omni:action:acme.docs:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
          },
          {
            "action": "urn:omni:action:acme.docs:request-approval",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "FRESH_SENSITIVE",
            "side_effect": false,
            "max_stale_ms": 0,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
          }
        ],
        "hooks": [
          {
            "hook_id": "need-approval",
            "point": "REQUIRE_APPROVAL",
            "actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "approval_template_id": null,
            "approval_template_revision": null,
            "expression": {
              "operator": "TRUE"
            },
            "output_schema": {
              "fields": []
            }
          }
        ],
        "microfrontends": [
          {
            "view_id": "documents-view",
            "entry_uri": "https://app.example.com/view",
            "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "artifact_signatures": [
              "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
            ],
            "required_actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "shell_api_range": ">=1.0.0 <2.0.0",
            "csp": {
              "script_src": [
                "https://app.example.com"
              ],
              "style_src": [
                "https://app.example.com"
              ],
              "connect_src": [
                "https://api.example.com"
              ],
              "img_src": [
                "https://app.example.com"
              ]
            }
          }
        ],
        "events": [
          {
            "event_type": "com.acme.docs.created",
            "data_schema": {
              "schema": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                  "document_id"
                ],
                "properties": {
                  "document_id": {
                    "type": "string",
                    "minLength": 1
                  }
                }
              },
              "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
            },
            "aggregate_type": "document"
          }
        ],
        "usage_meters": [
          {
            "meter": "urn:omni:meter:acme.docs:document.reads",
            "unit": "count",
            "value_type": "INTEGER",
            "aggregation": "SUM",
            "correction_policy": "REVERSAL_ADJUSTMENT_V1",
            "dimensions": []
          }
        ],
        "environment_bindings": [
          {
            "environment_id": "prod",
            "issuer_allowlist": [
              "https://issuer.example.com"
            ],
            "endpoint_allowlist": [
              "https://api.example.com"
            ],
            "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
          }
        ],
        "reconciliation": {
          "idempotency_scope": "MODULE",
          "max_clock_skew_ms": 30000
        },
        "extensions": {},
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
        ],
        "manifest_digest": "sha256:b623d407a088cae6d2da710f9f4be8cc5767f7b6e787bb659f8f731a96cf2f74"
      },
      "value-21": {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [
          "approval-grant-v1",
          "resource-instance-digest-v1"
        ],
        "min_reader_minor": 0,
        "publisher_id": "pub_acme",
        "module_id": "docs",
        "module_namespace": "com.acme.docs",
        "module_version": "1.0.0",
        "manifest_revision": "7",
        "created_at": "2026-11-23T10:00:00.000Z",
        "workload": {
          "workload_id": "wl_docs",
          "issuer": "https://issuer.example.com",
          "default_audiences": [
            "https://api.example.com"
          ],
          "key_thumbprints": [
            "thumb_example"
          ]
        },
        "apis": [
          {
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "HTTP",
            "base_uri": "https://docs.example.com",
            "operations": [
              {
                "operation_id": "read_document",
                "action": "urn:omni:action:acme.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}"
              }
            ]
          }
        ],
        "sdk_requirements": [
          {
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0
          }
        ],
        "required_capabilities": [
          "urn:omni:capability:foundation:approval.grant"
        ],
        "resources": [
          {
            "resource_type": "urn:omni:resource:acme.docs:document",
            "display_name": "Document",
            "attributes": [
              {
                "name": "document_id",
                "type": "STRING",
                "required": true,
                "sensitive": false
              }
            ],
            "data_scope_features": [
              "document_id"
            ]
          }
        ],
        "actions": [
          {
            "action": "urn:omni:action:acme.docs:read",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
          },
          {
            "action": "urn:omni:action:acme.docs:create",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "action": "urn:omni:action:acme.docs:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
          },
          {
            "action": "urn:omni:action:acme.docs:request-approval",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "FRESH_SENSITIVE",
            "side_effect": false,
            "max_stale_ms": 0,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
          }
        ],
        "hooks": [],
        "microfrontends": [
          {
            "view_id": "documents-view",
            "entry_uri": "https://app.example.com/view",
            "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "artifact_signatures": [
              "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
            ],
            "required_actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "shell_api_range": ">=1.0.0 <2.0.0",
            "csp": {
              "script_src": [
                "https://app.example.com"
              ],
              "style_src": [
                "https://app.example.com"
              ],
              "connect_src": [
                "https://api.example.com"
              ],
              "img_src": [
                "https://app.example.com"
              ]
            }
          }
        ],
        "events": [
          {
            "event_type": "com.acme.docs.created",
            "data_schema": {
              "schema": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                  "document_id"
                ],
                "properties": {
                  "document_id": {
                    "type": "string",
                    "minLength": 1
                  }
                }
              },
              "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
            },
            "aggregate_type": "document"
          }
        ],
        "usage_meters": [
          {
            "meter": "urn:omni:meter:acme.docs:document.reads",
            "unit": "count",
            "value_type": "INTEGER",
            "aggregation": "SUM",
            "correction_policy": "REVERSAL_ADJUSTMENT_V1",
            "dimensions": []
          }
        ],
        "environment_bindings": [
          {
            "environment_id": "prod",
            "issuer_allowlist": [
              "https://issuer.example.com"
            ],
            "endpoint_allowlist": [
              "https://api.example.com"
            ],
            "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
          }
        ],
        "reconciliation": {
          "idempotency_scope": "MODULE",
          "max_clock_skew_ms": 30000
        },
        "extensions": {
          "acme.docs": {
            "feature": true
          }
        },
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
        ],
        "manifest_digest": "sha256:f18c0a30ff4bfe4ee3260c6cb5bab4bbcae43c60451bbb58933052a2f321d12c"
      },
      "value-22": {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [
          "approval-grant-v1",
          "resource-instance-digest-v1"
        ],
        "min_reader_minor": 0,
        "publisher_id": "pub_acme",
        "module_id": "docs",
        "module_namespace": "com.acme.docs",
        "module_version": "1.0.0",
        "manifest_revision": "7",
        "created_at": "2026-11-23T10:00:00.000Z",
        "workload": {
          "workload_id": "wl_docs",
          "issuer": "https://issuer.example.com",
          "default_audiences": [
            "https://api.example.com"
          ],
          "key_thumbprints": [
            "thumb_example"
          ]
        },
        "apis": [
          {
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "HTTP",
            "base_uri": "https://docs.example.com",
            "operations": [
              {
                "operation_id": "read_document",
                "action": "urn:omni:action:acme.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}"
              }
            ]
          }
        ],
        "sdk_requirements": [
          {
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0
          }
        ],
        "required_capabilities": [
          "urn:omni:capability:foundation:approval.grant"
        ],
        "resources": [
          {
            "resource_type": "urn:omni:resource:acme.docs:document",
            "display_name": "Document",
            "attributes": [
              {
                "name": "document_id",
                "type": "STRING",
                "required": true,
                "sensitive": false
              }
            ],
            "data_scope_features": [
              "document_id"
            ]
          }
        ],
        "actions": [
          {
            "action": "urn:omni:action:acme.docs:read",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
          },
          {
            "action": "urn:omni:action:acme.docs:create",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "action": "urn:omni:action:acme.docs:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
          },
          {
            "action": "urn:omni:action:acme.docs:request-approval",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "FRESH_SENSITIVE",
            "side_effect": false,
            "max_stale_ms": 0,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
          }
        ],
        "hooks": [],
        "microfrontends": [
          {
            "view_id": "documents-view",
            "entry_uri": "https://app.example.com/view",
            "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "artifact_signatures": [
              "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
            ],
            "required_actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "shell_api_range": ">=1.0.0 <2.0.0",
            "csp": {
              "script_src": [
                "https://app.example.com"
              ],
              "style_src": [
                "https://app.example.com"
              ],
              "connect_src": [
                "https://api.example.com"
              ],
              "img_src": [
                "https://app.example.com"
              ]
            }
          }
        ],
        "events": [
          {
            "event_type": "com.acme.docs.created",
            "data_schema": {
              "schema": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                  "document_id"
                ],
                "properties": {
                  "document_id": {
                    "type": "string",
                    "minLength": 1
                  }
                }
              },
              "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
            },
            "aggregate_type": "document"
          }
        ],
        "usage_meters": [
          {
            "meter": "urn:omni:meter:acme.docs:document.reads",
            "unit": "count",
            "value_type": "INTEGER",
            "aggregation": "SUM",
            "correction_policy": "REVERSAL_ADJUSTMENT_V1",
            "dimensions": []
          }
        ],
        "environment_bindings": [
          {
            "environment_id": "prod",
            "issuer_allowlist": [
              "https://issuer.example.com"
            ],
            "endpoint_allowlist": [
              "https://api.example.com"
            ],
            "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
          }
        ],
        "reconciliation": {
          "idempotency_scope": "MODULE",
          "max_clock_skew_ms": 30000
        },
        "extensions": {},
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
        ],
        "manifest_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000"
      },
      "value-23": {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [
          "approval-grant-v1",
          "resource-instance-digest-v1"
        ],
        "min_reader_minor": 0,
        "publisher_id": "pub_acme",
        "module_id": "docs",
        "module_namespace": "com.acme.docs",
        "module_version": "1.0.0",
        "manifest_revision": "7",
        "created_at": "2026-11-23T10:00:00.000Z",
        "workload": {
          "workload_id": "wl_docs",
          "issuer": "https://issuer.example.com",
          "default_audiences": [
            "https://api.example.com"
          ]
        },
        "apis": [
          {
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "HTTP",
            "base_uri": "https://docs.example.com",
            "operations": [
              {
                "operation_id": "read_document",
                "action": "urn:omni:action:acme.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}"
              }
            ]
          }
        ],
        "sdk_requirements": [
          {
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0
          }
        ],
        "required_capabilities": [
          "urn:omni:capability:foundation:approval.grant"
        ],
        "resources": [
          {
            "resource_type": "urn:omni:resource:acme.docs:document",
            "display_name": "Document",
            "attributes": [
              {
                "name": "document_id",
                "type": "STRING",
                "required": true,
                "sensitive": false
              }
            ],
            "data_scope_features": [
              "document_id"
            ]
          }
        ],
        "actions": [
          {
            "action": "urn:omni:action:acme.docs:read",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
          },
          {
            "action": "urn:omni:action:acme.docs:create",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "action": "urn:omni:action:acme.docs:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
          },
          {
            "action": "urn:omni:action:acme.docs:request-approval",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "FRESH_SENSITIVE",
            "side_effect": false,
            "max_stale_ms": 0,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
          }
        ],
        "hooks": [],
        "microfrontends": [
          {
            "view_id": "documents-view",
            "entry_uri": "https://app.example.com/view",
            "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "artifact_signatures": [
              "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
            ],
            "required_actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "shell_api_range": ">=1.0.0 <2.0.0",
            "csp": {
              "script_src": [
                "https://app.example.com"
              ],
              "style_src": [
                "https://app.example.com"
              ],
              "connect_src": [
                "https://api.example.com"
              ],
              "img_src": [
                "https://app.example.com"
              ]
            }
          }
        ],
        "events": [
          {
            "event_type": "com.acme.docs.created",
            "data_schema": {
              "schema": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                  "document_id"
                ],
                "properties": {
                  "document_id": {
                    "type": "string",
                    "minLength": 1
                  }
                }
              },
              "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
            },
            "aggregate_type": "document"
          }
        ],
        "usage_meters": [
          {
            "meter": "urn:omni:meter:acme.docs:document.reads",
            "unit": "count",
            "value_type": "INTEGER",
            "aggregation": "SUM",
            "correction_policy": "REVERSAL_ADJUSTMENT_V1",
            "dimensions": []
          }
        ],
        "environment_bindings": [
          {
            "environment_id": "prod",
            "issuer_allowlist": [
              "https://issuer.example.com"
            ],
            "endpoint_allowlist": [
              "https://api.example.com"
            ],
            "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
          }
        ],
        "reconciliation": {
          "idempotency_scope": "MODULE",
          "max_clock_skew_ms": 30000
        },
        "extensions": {},
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
        ],
        "manifest_digest": "sha256:677b00c5f531af5435f85cc93a40f826fabe32b8b0be8001b4516ac5fa029c69"
      },
      "value-24": {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [
          "approval-grant-v1",
          "resource-instance-digest-v1"
        ],
        "min_reader_minor": 0,
        "publisher_id": "pub_acme",
        "module_id": "docs",
        "module_namespace": "com.acme.docs",
        "module_version": "1.0.0",
        "manifest_revision": "7",
        "created_at": "2026-11-23T10:00:00.000Z",
        "workload": {
          "workload_id": "wl_docs",
          "issuer": "https://issuer.example.com",
          "default_audiences": [
            "https://api.example.com"
          ],
          "key_thumbprints": [
            "thumb_a",
            "thumb_a"
          ]
        },
        "apis": [
          {
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "HTTP",
            "base_uri": "https://docs.example.com",
            "operations": [
              {
                "operation_id": "read_document",
                "action": "urn:omni:action:acme.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}"
              }
            ]
          }
        ],
        "sdk_requirements": [
          {
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0
          }
        ],
        "required_capabilities": [
          "urn:omni:capability:foundation:approval.grant"
        ],
        "resources": [
          {
            "resource_type": "urn:omni:resource:acme.docs:document",
            "display_name": "Document",
            "attributes": [
              {
                "name": "document_id",
                "type": "STRING",
                "required": true,
                "sensitive": false
              }
            ],
            "data_scope_features": [
              "document_id"
            ]
          }
        ],
        "actions": [
          {
            "action": "urn:omni:action:acme.docs:read",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
          },
          {
            "action": "urn:omni:action:acme.docs:create",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "action": "urn:omni:action:acme.docs:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
          },
          {
            "action": "urn:omni:action:acme.docs:request-approval",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "FRESH_SENSITIVE",
            "side_effect": false,
            "max_stale_ms": 0,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
          }
        ],
        "hooks": [],
        "microfrontends": [
          {
            "view_id": "documents-view",
            "entry_uri": "https://app.example.com/view",
            "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "artifact_signatures": [
              "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
            ],
            "required_actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "shell_api_range": ">=1.0.0 <2.0.0",
            "csp": {
              "script_src": [
                "https://app.example.com"
              ],
              "style_src": [
                "https://app.example.com"
              ],
              "connect_src": [
                "https://api.example.com"
              ],
              "img_src": [
                "https://app.example.com"
              ]
            }
          }
        ],
        "events": [
          {
            "event_type": "com.acme.docs.created",
            "data_schema": {
              "schema": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                  "document_id"
                ],
                "properties": {
                  "document_id": {
                    "type": "string",
                    "minLength": 1
                  }
                }
              },
              "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
            },
            "aggregate_type": "document"
          }
        ],
        "usage_meters": [
          {
            "meter": "urn:omni:meter:acme.docs:document.reads",
            "unit": "count",
            "value_type": "INTEGER",
            "aggregation": "SUM",
            "correction_policy": "REVERSAL_ADJUSTMENT_V1",
            "dimensions": []
          }
        ],
        "environment_bindings": [
          {
            "environment_id": "prod",
            "issuer_allowlist": [
              "https://issuer.example.com"
            ],
            "endpoint_allowlist": [
              "https://api.example.com"
            ],
            "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
          }
        ],
        "reconciliation": {
          "idempotency_scope": "MODULE",
          "max_clock_skew_ms": 30000
        },
        "extensions": {},
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
        ],
        "manifest_digest": "sha256:dbed000d7adbecbfb313becb34c32834344c54ca15e4c6b367acb6a457cd54eb"
      },
      "value-25": {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [
          "approval-grant-v1",
          "resource-instance-digest-v1"
        ],
        "min_reader_minor": 0,
        "publisher_id": "pub_acme",
        "module_id": "docs",
        "module_namespace": "com.acme.docs",
        "module_version": "1.0.0",
        "manifest_revision": "7",
        "created_at": "2026-11-23T18:00:00.000+08:00",
        "workload": {
          "workload_id": "wl_docs",
          "issuer": "https://issuer.example.com",
          "default_audiences": [
            "https://api.example.com"
          ],
          "key_thumbprints": [
            "thumb_example"
          ]
        },
        "apis": [
          {
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "HTTP",
            "base_uri": "https://docs.example.com",
            "operations": [
              {
                "operation_id": "read_document",
                "action": "urn:omni:action:acme.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}"
              }
            ]
          }
        ],
        "sdk_requirements": [
          {
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0
          }
        ],
        "required_capabilities": [
          "urn:omni:capability:foundation:approval.grant"
        ],
        "resources": [
          {
            "resource_type": "urn:omni:resource:acme.docs:document",
            "display_name": "Document",
            "attributes": [
              {
                "name": "document_id",
                "type": "STRING",
                "required": true,
                "sensitive": false
              }
            ],
            "data_scope_features": [
              "document_id"
            ]
          }
        ],
        "actions": [
          {
            "action": "urn:omni:action:acme.docs:read",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
          },
          {
            "action": "urn:omni:action:acme.docs:create",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "action": "urn:omni:action:acme.docs:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
          },
          {
            "action": "urn:omni:action:acme.docs:request-approval",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "FRESH_SENSITIVE",
            "side_effect": false,
            "max_stale_ms": 0,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
          }
        ],
        "hooks": [],
        "microfrontends": [
          {
            "view_id": "documents-view",
            "entry_uri": "https://app.example.com/view",
            "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "artifact_signatures": [
              "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
            ],
            "required_actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "shell_api_range": ">=1.0.0 <2.0.0",
            "csp": {
              "script_src": [
                "https://app.example.com"
              ],
              "style_src": [
                "https://app.example.com"
              ],
              "connect_src": [
                "https://api.example.com"
              ],
              "img_src": [
                "https://app.example.com"
              ]
            }
          }
        ],
        "events": [
          {
            "event_type": "com.acme.docs.created",
            "data_schema": {
              "schema": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                  "document_id"
                ],
                "properties": {
                  "document_id": {
                    "type": "string",
                    "minLength": 1
                  }
                }
              },
              "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
            },
            "aggregate_type": "document"
          }
        ],
        "usage_meters": [
          {
            "meter": "urn:omni:meter:acme.docs:document.reads",
            "unit": "count",
            "value_type": "INTEGER",
            "aggregation": "SUM",
            "correction_policy": "REVERSAL_ADJUSTMENT_V1",
            "dimensions": []
          }
        ],
        "environment_bindings": [
          {
            "environment_id": "prod",
            "issuer_allowlist": [
              "https://issuer.example.com"
            ],
            "endpoint_allowlist": [
              "https://api.example.com"
            ],
            "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
          }
        ],
        "reconciliation": {
          "idempotency_scope": "MODULE",
          "max_clock_skew_ms": 30000
        },
        "extensions": {},
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
        ],
        "manifest_digest": "sha256:7b4b19f1e89c12fcf8bc37453acf6b5a5e269c6e08769e3487a074913f923d20"
      },
      "value-26": {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [
          "approval-grant-v1",
          "resource-instance-digest-v1"
        ],
        "min_reader_minor": 0,
        "publisher_id": "pub_acme",
        "module_id": "docs",
        "module_namespace": "com.acme.docs",
        "module_version": "1.0.0",
        "manifest_revision": "7",
        "created_at": "2026-11-23T10:00:00Z",
        "workload": {
          "workload_id": "wl_docs",
          "issuer": "https://issuer.example.com",
          "default_audiences": [
            "https://api.example.com"
          ],
          "key_thumbprints": [
            "thumb_example"
          ]
        },
        "apis": [
          {
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "HTTP",
            "base_uri": "https://docs.example.com",
            "operations": [
              {
                "operation_id": "read_document",
                "action": "urn:omni:action:acme.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}"
              }
            ]
          }
        ],
        "sdk_requirements": [
          {
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0
          }
        ],
        "required_capabilities": [
          "urn:omni:capability:foundation:approval.grant"
        ],
        "resources": [
          {
            "resource_type": "urn:omni:resource:acme.docs:document",
            "display_name": "Document",
            "attributes": [
              {
                "name": "document_id",
                "type": "STRING",
                "required": true,
                "sensitive": false
              }
            ],
            "data_scope_features": [
              "document_id"
            ]
          }
        ],
        "actions": [
          {
            "action": "urn:omni:action:acme.docs:read",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
          },
          {
            "action": "urn:omni:action:acme.docs:create",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "action": "urn:omni:action:acme.docs:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
          },
          {
            "action": "urn:omni:action:acme.docs:request-approval",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "FRESH_SENSITIVE",
            "side_effect": false,
            "max_stale_ms": 0,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
          }
        ],
        "hooks": [],
        "microfrontends": [
          {
            "view_id": "documents-view",
            "entry_uri": "https://app.example.com/view",
            "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "artifact_signatures": [
              "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
            ],
            "required_actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "shell_api_range": ">=1.0.0 <2.0.0",
            "csp": {
              "script_src": [
                "https://app.example.com"
              ],
              "style_src": [
                "https://app.example.com"
              ],
              "connect_src": [
                "https://api.example.com"
              ],
              "img_src": [
                "https://app.example.com"
              ]
            }
          }
        ],
        "events": [
          {
            "event_type": "com.acme.docs.created",
            "data_schema": {
              "schema": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                  "document_id"
                ],
                "properties": {
                  "document_id": {
                    "type": "string",
                    "minLength": 1
                  }
                }
              },
              "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
            },
            "aggregate_type": "document"
          }
        ],
        "usage_meters": [
          {
            "meter": "urn:omni:meter:acme.docs:document.reads",
            "unit": "count",
            "value_type": "INTEGER",
            "aggregation": "SUM",
            "correction_policy": "REVERSAL_ADJUSTMENT_V1",
            "dimensions": []
          }
        ],
        "environment_bindings": [
          {
            "environment_id": "prod",
            "issuer_allowlist": [
              "https://issuer.example.com"
            ],
            "endpoint_allowlist": [
              "https://api.example.com"
            ],
            "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
          }
        ],
        "reconciliation": {
          "idempotency_scope": "MODULE",
          "max_clock_skew_ms": 30000
        },
        "extensions": {},
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
        ],
        "manifest_digest": "sha256:0b486c67672cb1bb6a66527ad54c86244efc78bff6ea03df10807c848cf23ad8"
      },
      "value-27": {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [
          "approval-grant-v1",
          "resource-instance-digest-v1"
        ],
        "min_reader_minor": 0,
        "publisher_id": "pub_acme",
        "module_id": "docs",
        "module_namespace": "com.acme.docs",
        "module_version": "1.0.0",
        "manifest_revision": "7",
        "created_at": "2026-11-23T10:00:00.0000Z",
        "workload": {
          "workload_id": "wl_docs",
          "issuer": "https://issuer.example.com",
          "default_audiences": [
            "https://api.example.com"
          ],
          "key_thumbprints": [
            "thumb_example"
          ]
        },
        "apis": [
          {
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "HTTP",
            "base_uri": "https://docs.example.com",
            "operations": [
              {
                "operation_id": "read_document",
                "action": "urn:omni:action:acme.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}"
              }
            ]
          }
        ],
        "sdk_requirements": [
          {
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0
          }
        ],
        "required_capabilities": [
          "urn:omni:capability:foundation:approval.grant"
        ],
        "resources": [
          {
            "resource_type": "urn:omni:resource:acme.docs:document",
            "display_name": "Document",
            "attributes": [
              {
                "name": "document_id",
                "type": "STRING",
                "required": true,
                "sensitive": false
              }
            ],
            "data_scope_features": [
              "document_id"
            ]
          }
        ],
        "actions": [
          {
            "action": "urn:omni:action:acme.docs:read",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
          },
          {
            "action": "urn:omni:action:acme.docs:create",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "action": "urn:omni:action:acme.docs:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
          },
          {
            "action": "urn:omni:action:acme.docs:request-approval",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "FRESH_SENSITIVE",
            "side_effect": false,
            "max_stale_ms": 0,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
          }
        ],
        "hooks": [],
        "microfrontends": [
          {
            "view_id": "documents-view",
            "entry_uri": "https://app.example.com/view",
            "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "artifact_signatures": [
              "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
            ],
            "required_actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "shell_api_range": ">=1.0.0 <2.0.0",
            "csp": {
              "script_src": [
                "https://app.example.com"
              ],
              "style_src": [
                "https://app.example.com"
              ],
              "connect_src": [
                "https://api.example.com"
              ],
              "img_src": [
                "https://app.example.com"
              ]
            }
          }
        ],
        "events": [
          {
            "event_type": "com.acme.docs.created",
            "data_schema": {
              "schema": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                  "document_id"
                ],
                "properties": {
                  "document_id": {
                    "type": "string",
                    "minLength": 1
                  }
                }
              },
              "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
            },
            "aggregate_type": "document"
          }
        ],
        "usage_meters": [
          {
            "meter": "urn:omni:meter:acme.docs:document.reads",
            "unit": "count",
            "value_type": "INTEGER",
            "aggregation": "SUM",
            "correction_policy": "REVERSAL_ADJUSTMENT_V1",
            "dimensions": []
          }
        ],
        "environment_bindings": [
          {
            "environment_id": "prod",
            "issuer_allowlist": [
              "https://issuer.example.com"
            ],
            "endpoint_allowlist": [
              "https://api.example.com"
            ],
            "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
          }
        ],
        "reconciliation": {
          "idempotency_scope": "MODULE",
          "max_clock_skew_ms": 30000
        },
        "extensions": {},
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
        ],
        "manifest_digest": "sha256:786bbd2173fe6a4ee2ec98270b70f49cef0b073b22dede440c70a7979844ed27"
      },
      "value-28": {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [
          "approval-grant-v1",
          "resource-instance-digest-v1"
        ],
        "min_reader_minor": 0,
        "publisher_id": "pub_acme",
        "module_id": "docs",
        "module_namespace": "com.acme.docs",
        "module_version": "1.0.0",
        "manifest_revision": "7",
        "created_at": "0000-01-01T00:00:00.000Z",
        "workload": {
          "workload_id": "wl_docs",
          "issuer": "https://issuer.example.com",
          "default_audiences": [
            "https://api.example.com"
          ],
          "key_thumbprints": [
            "thumb_example"
          ]
        },
        "apis": [
          {
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "HTTP",
            "base_uri": "https://docs.example.com",
            "operations": [
              {
                "operation_id": "read_document",
                "action": "urn:omni:action:acme.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}"
              }
            ]
          }
        ],
        "sdk_requirements": [
          {
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0
          }
        ],
        "required_capabilities": [
          "urn:omni:capability:foundation:approval.grant"
        ],
        "resources": [
          {
            "resource_type": "urn:omni:resource:acme.docs:document",
            "display_name": "Document",
            "attributes": [
              {
                "name": "document_id",
                "type": "STRING",
                "required": true,
                "sensitive": false
              }
            ],
            "data_scope_features": [
              "document_id"
            ]
          }
        ],
        "actions": [
          {
            "action": "urn:omni:action:acme.docs:read",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
          },
          {
            "action": "urn:omni:action:acme.docs:create",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "action": "urn:omni:action:acme.docs:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
          },
          {
            "action": "urn:omni:action:acme.docs:request-approval",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "FRESH_SENSITIVE",
            "side_effect": false,
            "max_stale_ms": 0,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
          }
        ],
        "hooks": [],
        "microfrontends": [
          {
            "view_id": "documents-view",
            "entry_uri": "https://app.example.com/view",
            "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "artifact_signatures": [
              "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
            ],
            "required_actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "shell_api_range": ">=1.0.0 <2.0.0",
            "csp": {
              "script_src": [
                "https://app.example.com"
              ],
              "style_src": [
                "https://app.example.com"
              ],
              "connect_src": [
                "https://api.example.com"
              ],
              "img_src": [
                "https://app.example.com"
              ]
            }
          }
        ],
        "events": [
          {
            "event_type": "com.acme.docs.created",
            "data_schema": {
              "schema": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                  "document_id"
                ],
                "properties": {
                  "document_id": {
                    "type": "string",
                    "minLength": 1
                  }
                }
              },
              "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
            },
            "aggregate_type": "document"
          }
        ],
        "usage_meters": [
          {
            "meter": "urn:omni:meter:acme.docs:document.reads",
            "unit": "count",
            "value_type": "INTEGER",
            "aggregation": "SUM",
            "correction_policy": "REVERSAL_ADJUSTMENT_V1",
            "dimensions": []
          }
        ],
        "environment_bindings": [
          {
            "environment_id": "prod",
            "issuer_allowlist": [
              "https://issuer.example.com"
            ],
            "endpoint_allowlist": [
              "https://api.example.com"
            ],
            "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
          }
        ],
        "reconciliation": {
          "idempotency_scope": "MODULE",
          "max_clock_skew_ms": 30000
        },
        "extensions": {},
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
        ],
        "manifest_digest": "sha256:8d5e7ef55fc9df621ab831fc5ad3fe032ba315153524637711ee3e9f2aeb9d1e"
      },
      "value-29": {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [
          "approval-grant-v1",
          "resource-instance-digest-v1"
        ],
        "min_reader_minor": 0,
        "publisher_id": "pub_acme",
        "module_id": "docs",
        "module_namespace": "com.acme.docs",
        "module_version": "1.0.0",
        "manifest_revision": "7",
        "created_at": "2026-11-23T10:00:00.000Z",
        "workload": {
          "workload_id": "wl_docs",
          "issuer": "https://issuer.example.com",
          "default_audiences": [
            "https://api.example.com"
          ],
          "key_thumbprints": [
            "thumb_example"
          ]
        },
        "apis": [
          {
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "HTTP",
            "base_uri": "https://docs.example.com",
            "operations": [
              {
                "operation_id": "read_document",
                "action": "urn:omni:action:acme.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}"
              }
            ]
          }
        ],
        "sdk_requirements": [
          {
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0
          }
        ],
        "required_capabilities": [
          "urn:omni:capability:foundation:approval.grant"
        ],
        "resources": [
          {
            "resource_type": "urn:omni:resource:acme.docs:document",
            "display_name": "Document",
            "attributes": [
              {
                "name": "document_id",
                "type": "STRING",
                "required": true,
                "sensitive": false
              }
            ],
            "data_scope_features": [
              "document_id"
            ]
          }
        ],
        "actions": [
          {
            "action": "urn:omni:action:acme.docs:read",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
          },
          {
            "action": "urn:omni:action:acme.docs:create",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "action": "urn:omni:action:acme.docs:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
          },
          {
            "action": "urn:omni:action:acme.docs:request-approval",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "FRESH_SENSITIVE",
            "side_effect": false,
            "max_stale_ms": 0,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
          }
        ],
        "hooks": [],
        "microfrontends": [
          {
            "view_id": "documents-view",
            "entry_uri": "https://app.example.com/view",
            "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "artifact_signatures": [
              "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
            ],
            "required_actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "shell_api_range": ">=1.0.0 <2.0.0",
            "csp": {
              "script_src": [
                "https://app.example.com"
              ],
              "style_src": [
                "https://app.example.com"
              ],
              "connect_src": [
                "https://api.example.com"
              ],
              "img_src": [
                "https://app.example.com"
              ]
            }
          }
        ],
        "events": [
          {
            "event_type": "com.acme.docs.created",
            "data_schema": {
              "schema": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                  "document_id"
                ],
                "properties": {
                  "document_id": {
                    "type": "string",
                    "minLength": 1
                  }
                }
              },
              "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
            },
            "aggregate_type": "document"
          }
        ],
        "usage_meters": [
          {
            "meter": "urn:omni:meter:acme.docs:document.reads",
            "unit": "count",
            "value_type": "INTEGER",
            "aggregation": "SUM",
            "correction_policy": "REVERSAL_ADJUSTMENT_V1",
            "dimensions": []
          }
        ],
        "environment_bindings": [
          {
            "environment_id": "prod",
            "issuer_allowlist": [
              "https://issuer.example.com"
            ],
            "endpoint_allowlist": [
              "https://api.example.com"
            ],
            "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
          }
        ],
        "reconciliation": {
          "idempotency_scope": "MODULE",
          "max_clock_skew_ms": 30000
        },
        "extensions": {},
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImI2NCI6dHJ1ZSwiY29udHJhY3RfdmVyc2lvbiI6IjEuMCIsImNyaXQiOlsiYjY0Il0sImRpZ2VzdF9kb21haW4iOiJvbW5pLmZvdW5kYXRpb24ubWFuaWZlc3QudjEiLCJraWQiOiJwdWJsaXNoZXJfc2lnbmF0dXJlIiwidHlwIjoib21uaS1tYW5pZmVzdCtqd3QifQ.e30.AA"
        ],
        "manifest_digest": "sha256:f18c0a30ff4bfe4ee3260c6cb5bab4bbcae43c60451bbb58933052a2f321d12c"
      },
      "value-30": {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [
          "approval-grant-v1",
          "resource-instance-digest-v1"
        ],
        "min_reader_minor": 0,
        "publisher_id": "pub_acme",
        "module_id": "docs",
        "module_namespace": "com.acme.docs",
        "module_version": "1.0.0",
        "manifest_revision": "7",
        "created_at": "2026-11-23T10:00:00.000Z",
        "workload": {
          "workload_id": "wl_docs",
          "issuer": "https://issuer.example.com",
          "default_audiences": [
            "https://api.example.com"
          ],
          "key_thumbprints": [
            "thumb_example"
          ]
        },
        "apis": [
          {
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "HTTP",
            "base_uri": "https://docs.example.com",
            "operations": [
              {
                "operation_id": "read_document",
                "action": "urn:omni:action:acme.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}"
              }
            ]
          }
        ],
        "sdk_requirements": [
          {
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0
          }
        ],
        "required_capabilities": [
          "urn:omni:capability:foundation:approval.grant"
        ],
        "resources": [
          {
            "resource_type": "urn:omni:resource:acme.docs:document",
            "display_name": "Document",
            "attributes": [
              {
                "name": "document_id",
                "type": "STRING",
                "required": true,
                "sensitive": false
              }
            ],
            "data_scope_features": [
              "document_id"
            ]
          }
        ],
        "actions": [
          {
            "action": "urn:omni:action:acme.docs:read",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
          },
          {
            "action": "urn:omni:action:acme.docs:create",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "action": "urn:omni:action:acme.docs:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
          },
          {
            "action": "urn:omni:action:acme.docs:request-approval",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "FRESH_SENSITIVE",
            "side_effect": false,
            "max_stale_ms": 0,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
          }
        ],
        "hooks": [],
        "microfrontends": [
          {
            "view_id": "documents-view",
            "entry_uri": "https://app.example.com/view",
            "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "artifact_signatures": [
              "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
            ],
            "required_actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "shell_api_range": ">=1.0.0 <2.0.0",
            "csp": {
              "script_src": [
                "https://app.example.com"
              ],
              "style_src": [
                "https://app.example.com"
              ],
              "connect_src": [
                "https://api.example.com"
              ],
              "img_src": [
                "https://app.example.com"
              ]
            }
          }
        ],
        "events": [
          {
            "event_type": "com.acme.docs.created",
            "data_schema": {
              "schema": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                  "document_id"
                ],
                "properties": {
                  "document_id": {
                    "type": "string",
                    "minLength": 1
                  }
                }
              },
              "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
            },
            "aggregate_type": "document"
          }
        ],
        "usage_meters": [
          {
            "meter": "urn:omni:meter:acme.docs:document.reads",
            "unit": "count",
            "value_type": "INTEGER",
            "aggregation": "SUM",
            "correction_policy": "REVERSAL_ADJUSTMENT_V1",
            "dimensions": []
          }
        ],
        "environment_bindings": [
          {
            "environment_id": "prod",
            "issuer_allowlist": [
              "https://issuer.example.com"
            ],
            "endpoint_allowlist": [
              "https://api.example.com"
            ],
            "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
          }
        ],
        "reconciliation": {
          "idempotency_scope": "MODULE",
          "max_clock_skew_ms": 30000
        },
        "extensions": {},
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImI2NCI6ZmFsc2UsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJjcml0IjpbImI2NCJdLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
        ],
        "manifest_digest": "sha256:f18c0a30ff4bfe4ee3260c6cb5bab4bbcae43c60451bbb58933052a2f321d12c"
      },
      "value-31": {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [
          "approval-grant-v1",
          "resource-instance-digest-v1"
        ],
        "min_reader_minor": 0,
        "publisher_id": "pub_acme",
        "module_id": "docs",
        "module_namespace": "com.acme.docs",
        "module_version": "1.0.0",
        "manifest_revision": "7",
        "created_at": "2026-11-23T10:00:00.000Z",
        "workload": {
          "workload_id": "wl_docs",
          "issuer": "https://issuer.example.com",
          "default_audiences": [
            "https://api.example.com"
          ],
          "key_thumbprints": [
            "thumb_example"
          ]
        },
        "apis": [
          {
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "HTTP",
            "base_uri": "https://docs.example.com",
            "operations": [
              {
                "operation_id": "read_document",
                "action": "urn:omni:action:acme.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}"
              }
            ]
          }
        ],
        "sdk_requirements": [
          {
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0
          }
        ],
        "required_capabilities": [
          "urn:omni:capability:foundation:approval.grant"
        ],
        "resources": [
          {
            "resource_type": "urn:omni:resource:acme.docs:document",
            "display_name": "Document",
            "attributes": [
              {
                "name": "document_id",
                "type": "STRING",
                "required": true,
                "sensitive": false
              }
            ],
            "data_scope_features": [
              "document_id"
            ]
          }
        ],
        "actions": [
          {
            "action": "urn:omni:action:acme.docs:read",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
          },
          {
            "action": "urn:omni:action:acme.docs:create",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "action": "urn:omni:action:acme.docs:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
          },
          {
            "action": "urn:omni:action:acme.docs:request-approval",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "FRESH_SENSITIVE",
            "side_effect": false,
            "max_stale_ms": 0,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
          }
        ],
        "hooks": [],
        "microfrontends": [
          {
            "view_id": "documents-view",
            "entry_uri": "https://app.example.com/view",
            "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "artifact_signatures": [
              "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
            ],
            "required_actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "shell_api_range": ">=1.0.0 <2.0.0",
            "csp": {
              "script_src": [
                "https://app.example.com"
              ],
              "style_src": [
                "https://app.example.com"
              ],
              "connect_src": [
                "https://api.example.com"
              ],
              "img_src": [
                "https://app.example.com"
              ]
            }
          }
        ],
        "events": [
          {
            "event_type": "com.acme.docs.created",
            "data_schema": {
              "schema": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                  "document_id"
                ],
                "properties": {
                  "document_id": {
                    "type": "string",
                    "minLength": 1
                  }
                }
              },
              "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
            },
            "aggregate_type": "document"
          }
        ],
        "usage_meters": [
          {
            "meter": "urn:omni:meter:acme.docs:document.reads",
            "unit": "count",
            "value_type": "INTEGER",
            "aggregation": "SUM",
            "correction_policy": "REVERSAL_ADJUSTMENT_V1",
            "dimensions": []
          }
        ],
        "environment_bindings": [
          {
            "environment_id": "prod",
            "issuer_allowlist": [
              "https://issuer.example.com"
            ],
            "endpoint_allowlist": [
              "https://api.example.com"
            ],
            "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
          }
        ],
        "reconciliation": {
          "idempotency_scope": "MODULE",
          "max_clock_skew_ms": 30000
        },
        "extensions": {},
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJjcml0IjpbInVua25vd24iXSwiZGlnZXN0X2RvbWFpbiI6Im9tbmkuZm91bmRhdGlvbi5tYW5pZmVzdC52MSIsImtpZCI6InB1Ymxpc2hlcl9zaWduYXR1cmUiLCJ0eXAiOiJvbW5pLW1hbmlmZXN0K2p3dCIsInVua25vd24iOnRydWV9.e30.AA"
        ],
        "manifest_digest": "sha256:f18c0a30ff4bfe4ee3260c6cb5bab4bbcae43c60451bbb58933052a2f321d12c"
      },
      "value-32": {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [
          "approval-grant-v1",
          "resource-instance-digest-v1"
        ],
        "min_reader_minor": 0,
        "publisher_id": "pub_acme",
        "module_id": "docs",
        "module_namespace": "com.acme.docs",
        "module_version": "1.0.0",
        "manifest_revision": "7",
        "created_at": "2026-11-23T10:00:00.000Z",
        "workload": {
          "workload_id": "wl_docs",
          "issuer": "https://issuer.example.com",
          "default_audiences": [
            "https://api.example.com"
          ],
          "key_thumbprints": [
            "thumb_example"
          ]
        },
        "apis": [
          {
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "HTTP",
            "base_uri": "https://docs.example.com",
            "operations": [
              {
                "operation_id": "read_document",
                "action": "urn:omni:action:acme.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}"
              }
            ]
          }
        ],
        "sdk_requirements": [
          {
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0
          }
        ],
        "required_capabilities": [
          "urn:omni:capability:foundation:approval.grant"
        ],
        "resources": [
          {
            "resource_type": "urn:omni:resource:acme.docs:document",
            "display_name": "Document",
            "attributes": [
              {
                "name": "document_id",
                "type": "STRING",
                "required": true,
                "sensitive": false
              }
            ],
            "data_scope_features": [
              "document_id"
            ]
          }
        ],
        "actions": [
          {
            "action": "urn:omni:action:acme.docs:read",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
          },
          {
            "action": "urn:omni:action:acme.docs:create",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "action": "urn:omni:action:acme.docs:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
          },
          {
            "action": "urn:omni:action:acme.docs:request-approval",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "FRESH_SENSITIVE",
            "side_effect": false,
            "max_stale_ms": 0,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
          }
        ],
        "hooks": [],
        "microfrontends": [
          {
            "view_id": "documents-view",
            "entry_uri": "https://app.example.com/view",
            "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "artifact_signatures": [
              "eyJhbGciOiJFZERTQSIsImI2NCI6dHJ1ZSwiY29udHJhY3RfdmVyc2lvbiI6IjEuMCIsImNyaXQiOlsiYjY0Il0sImRpZ2VzdF9kb21haW4iOiJvbW5pLmZvdW5kYXRpb24ubWljcm9mcm9udGVuZC1hcnRpZmFjdC52MSIsImtpZCI6InZpZXdfc2lnbmF0dXJlIiwidHlwIjoib21uaS1taWNyb2Zyb250ZW5kLWFydGlmYWN0K2p3dCJ9.e30.AA"
            ],
            "required_actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "shell_api_range": ">=1.0.0 <2.0.0",
            "csp": {
              "script_src": [
                "https://app.example.com"
              ],
              "style_src": [
                "https://app.example.com"
              ],
              "connect_src": [
                "https://api.example.com"
              ],
              "img_src": [
                "https://app.example.com"
              ]
            }
          }
        ],
        "events": [
          {
            "event_type": "com.acme.docs.created",
            "data_schema": {
              "schema": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                  "document_id"
                ],
                "properties": {
                  "document_id": {
                    "type": "string",
                    "minLength": 1
                  }
                }
              },
              "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
            },
            "aggregate_type": "document"
          }
        ],
        "usage_meters": [
          {
            "meter": "urn:omni:meter:acme.docs:document.reads",
            "unit": "count",
            "value_type": "INTEGER",
            "aggregation": "SUM",
            "correction_policy": "REVERSAL_ADJUSTMENT_V1",
            "dimensions": []
          }
        ],
        "environment_bindings": [
          {
            "environment_id": "prod",
            "issuer_allowlist": [
              "https://issuer.example.com"
            ],
            "endpoint_allowlist": [
              "https://api.example.com"
            ],
            "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
          }
        ],
        "reconciliation": {
          "idempotency_scope": "MODULE",
          "max_clock_skew_ms": 30000
        },
        "extensions": {},
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
        ],
        "manifest_digest": "sha256:f66d42b2ee7123932c4c5fc37c5858b0c7495a3b59915f41c30b0b8436b95a2a"
      },
      "value-33": {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [
          "approval-grant-v1",
          "resource-instance-digest-v1"
        ],
        "min_reader_minor": 0,
        "publisher_id": "pub_acme",
        "module_id": "docs",
        "module_namespace": "com.acme.docs",
        "module_version": "1.0.0",
        "manifest_revision": "7",
        "created_at": "2026-11-23T10:00:00.000Z",
        "workload": {
          "workload_id": "wl_docs",
          "issuer": "https://issuer.example.com",
          "default_audiences": [
            "https://api.example.com"
          ],
          "key_thumbprints": [
            "thumb_example"
          ]
        },
        "apis": [
          {
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "HTTP",
            "base_uri": "https://docs.example.com",
            "operations": [
              {
                "operation_id": "read_document",
                "action": "urn:omni:action:acme.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}"
              }
            ]
          }
        ],
        "sdk_requirements": [
          {
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0
          }
        ],
        "required_capabilities": [
          "urn:omni:capability:foundation:approval.grant"
        ],
        "resources": [
          {
            "resource_type": "urn:omni:resource:acme.docs:document",
            "display_name": "Document",
            "attributes": [
              {
                "name": "document_id",
                "type": "STRING",
                "required": true,
                "sensitive": false
              }
            ],
            "data_scope_features": [
              "document_id"
            ]
          }
        ],
        "actions": [
          {
            "action": "urn:omni:action:acme.docs:read",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
          },
          {
            "action": "urn:omni:action:acme.docs:create",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "action": "urn:omni:action:acme.docs:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
          },
          {
            "action": "urn:omni:action:acme.docs:request-approval",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "FRESH_SENSITIVE",
            "side_effect": false,
            "max_stale_ms": 0,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
          }
        ],
        "hooks": [],
        "microfrontends": [
          {
            "view_id": "documents-view",
            "entry_uri": "https://app.example.com/view",
            "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "artifact_signatures": [
              "eyJhbGciOiJFZERTQSIsImI2NCI6ZmFsc2UsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJjcml0IjpbImI2NCJdLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
            ],
            "required_actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "shell_api_range": ">=1.0.0 <2.0.0",
            "csp": {
              "script_src": [
                "https://app.example.com"
              ],
              "style_src": [
                "https://app.example.com"
              ],
              "connect_src": [
                "https://api.example.com"
              ],
              "img_src": [
                "https://app.example.com"
              ]
            }
          }
        ],
        "events": [
          {
            "event_type": "com.acme.docs.created",
            "data_schema": {
              "schema": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                  "document_id"
                ],
                "properties": {
                  "document_id": {
                    "type": "string",
                    "minLength": 1
                  }
                }
              },
              "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
            },
            "aggregate_type": "document"
          }
        ],
        "usage_meters": [
          {
            "meter": "urn:omni:meter:acme.docs:document.reads",
            "unit": "count",
            "value_type": "INTEGER",
            "aggregation": "SUM",
            "correction_policy": "REVERSAL_ADJUSTMENT_V1",
            "dimensions": []
          }
        ],
        "environment_bindings": [
          {
            "environment_id": "prod",
            "issuer_allowlist": [
              "https://issuer.example.com"
            ],
            "endpoint_allowlist": [
              "https://api.example.com"
            ],
            "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
          }
        ],
        "reconciliation": {
          "idempotency_scope": "MODULE",
          "max_clock_skew_ms": 30000
        },
        "extensions": {},
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
        ],
        "manifest_digest": "sha256:08cc9217e5cd63725154a80499bd73cefcc544e0a989cdd63a1d2fabfb50b56d"
      },
      "value-34": {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [
          "approval-grant-v1",
          "resource-instance-digest-v1"
        ],
        "min_reader_minor": 0,
        "publisher_id": "pub_acme",
        "module_id": "docs",
        "module_namespace": "com.acme.docs",
        "module_version": "1.0.0",
        "manifest_revision": "7",
        "created_at": "2026-11-23T10:00:00.000Z",
        "workload": {
          "workload_id": "wl_docs",
          "issuer": "https://issuer.example.com",
          "default_audiences": [
            "https://api.example.com"
          ],
          "key_thumbprints": [
            "thumb_example"
          ]
        },
        "apis": [
          {
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "HTTP",
            "base_uri": "https://docs.example.com",
            "operations": [
              {
                "operation_id": "read_document",
                "action": "urn:omni:action:acme.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}"
              }
            ]
          }
        ],
        "sdk_requirements": [
          {
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0
          }
        ],
        "required_capabilities": [
          "urn:omni:capability:foundation:approval.grant"
        ],
        "resources": [
          {
            "resource_type": "urn:omni:resource:acme.docs:document",
            "display_name": "Document",
            "attributes": [
              {
                "name": "document_id",
                "type": "STRING",
                "required": true,
                "sensitive": false
              }
            ],
            "data_scope_features": [
              "document_id"
            ]
          }
        ],
        "actions": [
          {
            "action": "urn:omni:action:acme.docs:read",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
          },
          {
            "action": "urn:omni:action:acme.docs:create",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "action": "urn:omni:action:acme.docs:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
          },
          {
            "action": "urn:omni:action:acme.docs:request-approval",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "FRESH_SENSITIVE",
            "side_effect": false,
            "max_stale_ms": 0,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
          }
        ],
        "hooks": [],
        "microfrontends": [
          {
            "view_id": "documents-view",
            "entry_uri": "https://app.example.com/view",
            "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "artifact_signatures": [
              "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJjcml0IjpbInVua25vd24iXSwiZGlnZXN0X2RvbWFpbiI6Im9tbmkuZm91bmRhdGlvbi5taWNyb2Zyb250ZW5kLWFydGlmYWN0LnYxIiwia2lkIjoidmlld19zaWduYXR1cmUiLCJ0eXAiOiJvbW5pLW1pY3JvZnJvbnRlbmQtYXJ0aWZhY3Qrand0IiwidW5rbm93biI6dHJ1ZX0.e30.AA"
            ],
            "required_actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "shell_api_range": ">=1.0.0 <2.0.0",
            "csp": {
              "script_src": [
                "https://app.example.com"
              ],
              "style_src": [
                "https://app.example.com"
              ],
              "connect_src": [
                "https://api.example.com"
              ],
              "img_src": [
                "https://app.example.com"
              ]
            }
          }
        ],
        "events": [
          {
            "event_type": "com.acme.docs.created",
            "data_schema": {
              "schema": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                  "document_id"
                ],
                "properties": {
                  "document_id": {
                    "type": "string",
                    "minLength": 1
                  }
                }
              },
              "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
            },
            "aggregate_type": "document"
          }
        ],
        "usage_meters": [
          {
            "meter": "urn:omni:meter:acme.docs:document.reads",
            "unit": "count",
            "value_type": "INTEGER",
            "aggregation": "SUM",
            "correction_policy": "REVERSAL_ADJUSTMENT_V1",
            "dimensions": []
          }
        ],
        "environment_bindings": [
          {
            "environment_id": "prod",
            "issuer_allowlist": [
              "https://issuer.example.com"
            ],
            "endpoint_allowlist": [
              "https://api.example.com"
            ],
            "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
          }
        ],
        "reconciliation": {
          "idempotency_scope": "MODULE",
          "max_clock_skew_ms": 30000
        },
        "extensions": {},
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
        ],
        "manifest_digest": "sha256:15c1aac558b41a1ed23a03012dc46a50c88a0dbceba1bb0e4376fab1abf7025a"
      },
      "value-35": {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [
          "approval-grant-v1",
          "resource-instance-digest-v1"
        ],
        "min_reader_minor": 0,
        "publisher_id": "pub_acme",
        "module_id": "docs",
        "module_namespace": "com.acme.docs",
        "module_version": "1.0.0",
        "manifest_revision": "7",
        "created_at": "2026-11-23T10:00:00.000Z",
        "workload": {
          "workload_id": "wl_docs",
          "issuer": "https://issuer.example.com",
          "default_audiences": [
            "https://api.example.com"
          ],
          "key_thumbprints": [
            "thumb_example"
          ]
        },
        "apis": [
          {
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "HTTP",
            "base_uri": "https://docs.example.com",
            "operations": [
              {
                "operation_id": "read_document",
                "action": "urn:omni:action:acme.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}"
              }
            ]
          }
        ],
        "sdk_requirements": [
          {
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0
          }
        ],
        "required_capabilities": [
          "urn:omni:capability:foundation:approval.grant"
        ],
        "resources": [
          {
            "resource_type": "urn:omni:resource:acme.docs:document",
            "display_name": "Document",
            "attributes": [
              {
                "name": "document_id",
                "type": "STRING",
                "required": true,
                "sensitive": false
              }
            ],
            "data_scope_features": [
              "document_id"
            ]
          }
        ],
        "actions": [
          {
            "action": "urn:omni:action:acme.docs:read",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
          },
          {
            "action": "urn:omni:action:acme.docs:create",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "action": "urn:omni:action:acme.docs:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
          },
          {
            "action": "urn:omni:action:acme.docs:request-approval",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "FRESH_SENSITIVE",
            "side_effect": false,
            "max_stale_ms": 0,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
          }
        ],
        "hooks": [],
        "microfrontends": [
          {
            "view_id": "documents-view",
            "entry_uri": "https://app.example.com/view",
            "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "artifact_signatures": [
              "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
            ],
            "required_actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "shell_api_range": ">=1.0.0 <2.0.0",
            "csp": {
              "script_src": [
                "https://app.example.com"
              ],
              "style_src": [
                "https://app.example.com"
              ],
              "connect_src": [
                "https://api.example.com"
              ],
              "img_src": [
                "https://app.example.com"
              ]
            }
          }
        ],
        "events": [
          {
            "event_type": "com.other.docs.created",
            "data_schema": {
              "schema": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                  "document_id"
                ],
                "properties": {
                  "document_id": {
                    "type": "string",
                    "minLength": 1
                  }
                }
              },
              "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
            },
            "aggregate_type": "document"
          }
        ],
        "usage_meters": [
          {
            "meter": "urn:omni:meter:acme.docs:document.reads",
            "unit": "count",
            "value_type": "INTEGER",
            "aggregation": "SUM",
            "correction_policy": "REVERSAL_ADJUSTMENT_V1",
            "dimensions": []
          }
        ],
        "environment_bindings": [
          {
            "environment_id": "prod",
            "issuer_allowlist": [
              "https://issuer.example.com"
            ],
            "endpoint_allowlist": [
              "https://api.example.com"
            ],
            "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
          }
        ],
        "reconciliation": {
          "idempotency_scope": "MODULE",
          "max_clock_skew_ms": 30000
        },
        "extensions": {},
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
        ],
        "manifest_digest": "sha256:b418c4c4c11f2d12aa83dc19b1631ce445d006c34c8b0b0f025fcf3c4bccc3ac"
      },
      "value-36": {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [
          "approval-grant-v1",
          "resource-instance-digest-v1"
        ],
        "min_reader_minor": 0,
        "publisher_id": "pub_acme",
        "module_id": "docs",
        "module_namespace": "com.acme.docs",
        "module_version": "1.0.0",
        "manifest_revision": "7",
        "created_at": "2026-11-23T10:00:00.000Z",
        "workload": {
          "workload_id": "wl_docs",
          "issuer": "https://issuer.example.com",
          "default_audiences": [
            "https://api.example.com"
          ],
          "key_thumbprints": [
            "thumb_example"
          ]
        },
        "apis": [
          {
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "HTTP",
            "base_uri": "https://docs.example.com",
            "operations": [
              {
                "operation_id": "read_document",
                "action": "urn:omni:action:acme.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}"
              }
            ]
          }
        ],
        "sdk_requirements": [
          {
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0
          }
        ],
        "required_capabilities": [
          "urn:omni:capability:foundation:approval.grant"
        ],
        "resources": [
          {
            "resource_type": "urn:omni:resource:acme.docs:document",
            "display_name": "Document",
            "attributes": [
              {
                "name": "document_id",
                "type": "STRING",
                "required": true,
                "sensitive": false
              }
            ],
            "data_scope_features": [
              "document_id"
            ]
          }
        ],
        "actions": [
          {
            "action": "urn:omni:action:acme.docs:read",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
          },
          {
            "action": "urn:omni:action:acme.docs:create",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "action": "urn:omni:action:acme.docs:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
          },
          {
            "action": "urn:omni:action:acme.docs:request-approval",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "FRESH_SENSITIVE",
            "side_effect": false,
            "max_stale_ms": 0,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
          }
        ],
        "hooks": [],
        "microfrontends": [
          {
            "view_id": "documents-view",
            "entry_uri": "https://app.example.com/view",
            "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "artifact_signatures": [
              "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
            ],
            "required_actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "shell_api_range": ">=1.0.0 <2.0.0",
            "csp": {
              "script_src": [
                "https://app.example.com"
              ],
              "style_src": [
                "https://app.example.com"
              ],
              "connect_src": [
                "https://api.example.com"
              ],
              "img_src": [
                "https://app.example.com"
              ]
            }
          }
        ],
        "events": [
          {
            "event_type": "com.acme.docs.created",
            "data_schema": {
              "schema": {
                "type": "object",
                "properties": {
                  "document_id": {
                    "type": "string"
                  }
                }
              },
              "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
            },
            "aggregate_type": "document"
          }
        ],
        "usage_meters": [
          {
            "meter": "urn:omni:meter:acme.docs:document.reads",
            "unit": "count",
            "value_type": "INTEGER",
            "aggregation": "SUM",
            "correction_policy": "REVERSAL_ADJUSTMENT_V1",
            "dimensions": []
          }
        ],
        "environment_bindings": [
          {
            "environment_id": "prod",
            "issuer_allowlist": [
              "https://issuer.example.com"
            ],
            "endpoint_allowlist": [
              "https://api.example.com"
            ],
            "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
          }
        ],
        "reconciliation": {
          "idempotency_scope": "MODULE",
          "max_clock_skew_ms": 30000
        },
        "extensions": {},
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
        ],
        "manifest_digest": "sha256:dd53d6454c910f5dd06ba847eda1fc6305f2c170eedd809b720f25a8e9405ca5"
      },
      "value-37": {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [
          "approval-grant-v1",
          "resource-instance-digest-v1"
        ],
        "min_reader_minor": 0,
        "publisher_id": "pub_acme",
        "module_id": "docs",
        "module_namespace": "com.acme.docs",
        "module_version": "1.0.0",
        "manifest_revision": "7",
        "created_at": "2026-11-23T10:00:00.000Z",
        "workload": {
          "workload_id": "wl_docs",
          "issuer": "https://issuer.example.com",
          "default_audiences": [
            "https://api.example.com"
          ],
          "key_thumbprints": [
            "thumb_example"
          ]
        },
        "apis": [
          {
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "HTTP",
            "base_uri": "https://docs.example.com",
            "operations": [
              {
                "operation_id": "read_document",
                "action": "urn:omni:action:acme.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}"
              }
            ]
          }
        ],
        "sdk_requirements": [
          {
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0
          }
        ],
        "required_capabilities": [
          "urn:omni:capability:foundation:approval.grant"
        ],
        "resources": [
          {
            "resource_type": "urn:omni:resource:acme.docs:document",
            "display_name": "Document",
            "attributes": [
              {
                "name": "document_id",
                "type": "STRING",
                "required": true,
                "sensitive": false
              }
            ],
            "data_scope_features": [
              "document_id"
            ]
          }
        ],
        "actions": [
          {
            "action": "urn:omni:action:acme.docs:read",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
          },
          {
            "action": "urn:omni:action:acme.docs:create",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "action": "urn:omni:action:acme.docs:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
          },
          {
            "action": "urn:omni:action:acme.docs:request-approval",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "FRESH_SENSITIVE",
            "side_effect": false,
            "max_stale_ms": 0,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
          }
        ],
        "hooks": [],
        "microfrontends": [
          {
            "view_id": "documents-view",
            "entry_uri": "https://app.example.com/view",
            "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "artifact_signatures": [
              "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
            ],
            "required_actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "shell_api_range": ">=1.0.0 <2.0.0",
            "csp": {
              "script_src": [
                "https://app.example.com"
              ],
              "style_src": [
                "https://app.example.com"
              ],
              "connect_src": [
                "https://api.example.com"
              ],
              "img_src": [
                "https://app.example.com"
              ]
            }
          }
        ],
        "events": [
          {
            "event_type": "com.acme.docs.created",
            "data_schema": {
              "schema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                  "document_id": {
                    "type": "string"
                  }
                },
                "required": [
                  "missing_field"
                ]
              },
              "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
            },
            "aggregate_type": "document"
          }
        ],
        "usage_meters": [
          {
            "meter": "urn:omni:meter:acme.docs:document.reads",
            "unit": "count",
            "value_type": "INTEGER",
            "aggregation": "SUM",
            "correction_policy": "REVERSAL_ADJUSTMENT_V1",
            "dimensions": []
          }
        ],
        "environment_bindings": [
          {
            "environment_id": "prod",
            "issuer_allowlist": [
              "https://issuer.example.com"
            ],
            "endpoint_allowlist": [
              "https://api.example.com"
            ],
            "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
          }
        ],
        "reconciliation": {
          "idempotency_scope": "MODULE",
          "max_clock_skew_ms": 30000
        },
        "extensions": {},
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
        ],
        "manifest_digest": "sha256:388a8f4d3c2c04dbab276b5af58a0591e316b749c1608598208cfc17f92eb450"
      },
      "value-38": {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [
          "approval-grant-v1",
          "resource-instance-digest-v1"
        ],
        "min_reader_minor": 0,
        "publisher_id": "pub_acme",
        "module_id": "docs",
        "module_namespace": "com.acme.docs",
        "module_version": "1.0.0",
        "manifest_revision": "7",
        "created_at": "2026-11-23T10:00:00.000Z",
        "workload": {
          "workload_id": "wl_docs",
          "issuer": "https://issuer.example.com",
          "default_audiences": [
            "https://api.example.com"
          ],
          "key_thumbprints": [
            "thumb_example"
          ]
        },
        "apis": [
          {
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "HTTP",
            "base_uri": "https://docs.example.com",
            "operations": [
              {
                "operation_id": "read_document",
                "action": "urn:omni:action:acme.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}"
              }
            ]
          }
        ],
        "sdk_requirements": [
          {
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0
          }
        ],
        "required_capabilities": [
          "urn:omni:capability:foundation:approval.grant"
        ],
        "resources": [
          {
            "resource_type": "urn:omni:resource:acme.docs:document",
            "display_name": "Document",
            "attributes": [
              {
                "name": "document_id",
                "type": "STRING",
                "required": true,
                "sensitive": false
              }
            ],
            "data_scope_features": [
              "unknown_field"
            ]
          }
        ],
        "actions": [
          {
            "action": "urn:omni:action:acme.docs:read",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
          },
          {
            "action": "urn:omni:action:acme.docs:create",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "action": "urn:omni:action:acme.docs:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
          },
          {
            "action": "urn:omni:action:acme.docs:request-approval",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "FRESH_SENSITIVE",
            "side_effect": false,
            "max_stale_ms": 0,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
          }
        ],
        "hooks": [],
        "microfrontends": [
          {
            "view_id": "documents-view",
            "entry_uri": "https://app.example.com/view",
            "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "artifact_signatures": [
              "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
            ],
            "required_actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "shell_api_range": ">=1.0.0 <2.0.0",
            "csp": {
              "script_src": [
                "https://app.example.com"
              ],
              "style_src": [
                "https://app.example.com"
              ],
              "connect_src": [
                "https://api.example.com"
              ],
              "img_src": [
                "https://app.example.com"
              ]
            }
          }
        ],
        "events": [
          {
            "event_type": "com.acme.docs.created",
            "data_schema": {
              "schema": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                  "document_id"
                ],
                "properties": {
                  "document_id": {
                    "type": "string",
                    "minLength": 1
                  }
                }
              },
              "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
            },
            "aggregate_type": "document"
          }
        ],
        "usage_meters": [
          {
            "meter": "urn:omni:meter:acme.docs:document.reads",
            "unit": "count",
            "value_type": "INTEGER",
            "aggregation": "SUM",
            "correction_policy": "REVERSAL_ADJUSTMENT_V1",
            "dimensions": []
          }
        ],
        "environment_bindings": [
          {
            "environment_id": "prod",
            "issuer_allowlist": [
              "https://issuer.example.com"
            ],
            "endpoint_allowlist": [
              "https://api.example.com"
            ],
            "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
          }
        ],
        "reconciliation": {
          "idempotency_scope": "MODULE",
          "max_clock_skew_ms": 30000
        },
        "extensions": {},
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
        ],
        "manifest_digest": "sha256:55cf4eac4dd8e5513803e8b9e24a48615559d105fdf7bb37b088967a2de45b0a"
      },
      "value-39": {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [
          "approval-grant-v1",
          "resource-instance-digest-v1"
        ],
        "min_reader_minor": 0,
        "publisher_id": "pub_acme",
        "module_id": "docs",
        "module_namespace": "com.acme.docs",
        "module_version": "1.0.0",
        "manifest_revision": "7",
        "created_at": "2026-11-23T10:00:00.000Z",
        "workload": {
          "workload_id": "wl_docs",
          "issuer": "https://issuer.example.com",
          "default_audiences": [
            "https://api.example.com"
          ],
          "key_thumbprints": [
            "thumb_example"
          ]
        },
        "apis": [
          {
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "HTTP",
            "base_uri": "https://docs.example.com",
            "operations": [
              {
                "operation_id": "read_document",
                "action": "urn:omni:action:acme.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}"
              }
            ]
          }
        ],
        "sdk_requirements": [
          {
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0
          }
        ],
        "required_capabilities": [
          "urn:omni:capability:foundation:approval.grant"
        ],
        "resources": [
          {
            "resource_type": "urn:omni:resource:acme.docs:document",
            "display_name": "Document",
            "attributes": [
              {
                "name": "document_id",
                "type": "STRING",
                "required": true,
                "sensitive": false
              }
            ],
            "data_scope_features": [
              "document_id"
            ]
          }
        ],
        "actions": [
          {
            "action": "urn:omni:action:acme.docs:read",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
          },
          {
            "action": "urn:omni:action:acme.docs:create",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "action": "urn:omni:action:acme.docs:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
          },
          {
            "action": "urn:omni:action:acme.docs:request-approval",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "FRESH_SENSITIVE",
            "side_effect": false,
            "max_stale_ms": 0,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
          }
        ],
        "hooks": [
          {
            "hook_id": "approval-a",
            "point": "REQUIRE_APPROVAL",
            "actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "approval_template_id": "template-a",
            "approval_template_revision": "1",
            "expression": {
              "operator": "TRUE"
            },
            "output_schema": {
              "fields": []
            }
          },
          {
            "hook_id": "approval-b",
            "point": "REQUIRE_APPROVAL",
            "actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "approval_template_id": "template-b",
            "approval_template_revision": "1",
            "expression": {
              "operator": "TRUE"
            },
            "output_schema": {
              "fields": []
            }
          }
        ],
        "microfrontends": [
          {
            "view_id": "documents-view",
            "entry_uri": "https://app.example.com/view",
            "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "artifact_signatures": [
              "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
            ],
            "required_actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "shell_api_range": ">=1.0.0 <2.0.0",
            "csp": {
              "script_src": [
                "https://app.example.com"
              ],
              "style_src": [
                "https://app.example.com"
              ],
              "connect_src": [
                "https://api.example.com"
              ],
              "img_src": [
                "https://app.example.com"
              ]
            }
          }
        ],
        "events": [
          {
            "event_type": "com.acme.docs.created",
            "data_schema": {
              "schema": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                  "document_id"
                ],
                "properties": {
                  "document_id": {
                    "type": "string",
                    "minLength": 1
                  }
                }
              },
              "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
            },
            "aggregate_type": "document"
          }
        ],
        "usage_meters": [
          {
            "meter": "urn:omni:meter:acme.docs:document.reads",
            "unit": "count",
            "value_type": "INTEGER",
            "aggregation": "SUM",
            "correction_policy": "REVERSAL_ADJUSTMENT_V1",
            "dimensions": []
          }
        ],
        "environment_bindings": [
          {
            "environment_id": "prod",
            "issuer_allowlist": [
              "https://issuer.example.com"
            ],
            "endpoint_allowlist": [
              "https://api.example.com"
            ],
            "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
          }
        ],
        "reconciliation": {
          "idempotency_scope": "MODULE",
          "max_clock_skew_ms": 30000
        },
        "extensions": {},
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
        ],
        "manifest_digest": "sha256:f289806dc9d4005c6f1e02bff8468176da657c39414505ff403da9d8685b92ad"
      },
      "value-40": {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [
          "approval-grant-v1",
          "resource-instance-digest-v1"
        ],
        "min_reader_minor": 0,
        "publisher_id": "pub_acme",
        "module_id": "docs",
        "module_namespace": "com.acme.docs",
        "module_version": "1.0.0",
        "manifest_revision": "7",
        "created_at": "2026-11-23T10:00:00.000Z",
        "workload": {
          "workload_id": "wl_docs",
          "issuer": "https://issuer.example.com",
          "default_audiences": [
            "https://api.example.com"
          ],
          "key_thumbprints": [
            "thumb_example"
          ]
        },
        "apis": [
          {
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "HTTP",
            "base_uri": "https://docs.example.com",
            "operations": [
              {
                "operation_id": "read_document",
                "action": "urn:omni:action:acme.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}"
              }
            ]
          }
        ],
        "sdk_requirements": [
          {
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0
          }
        ],
        "required_capabilities": [
          "urn:omni:capability:foundation:approval.grant"
        ],
        "resources": [
          {
            "resource_type": "urn:omni:resource:acme.docs:document",
            "display_name": "Document",
            "attributes": [
              {
                "name": "document_id",
                "type": "STRING",
                "required": true,
                "sensitive": false
              }
            ],
            "data_scope_features": [
              "document_id"
            ]
          }
        ],
        "actions": [
          {
            "action": "urn:omni:action:acme.docs:read",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
          },
          {
            "action": "urn:omni:action:acme.docs:create",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "action": "urn:omni:action:acme.docs:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
          },
          {
            "action": "urn:omni:action:foundation:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
          }
        ],
        "hooks": [],
        "microfrontends": [
          {
            "view_id": "documents-view",
            "entry_uri": "https://app.example.com/view",
            "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "artifact_signatures": [
              "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
            ],
            "required_actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "shell_api_range": ">=1.0.0 <2.0.0",
            "csp": {
              "script_src": [
                "https://app.example.com"
              ],
              "style_src": [
                "https://app.example.com"
              ],
              "connect_src": [
                "https://api.example.com"
              ],
              "img_src": [
                "https://app.example.com"
              ]
            }
          }
        ],
        "events": [
          {
            "event_type": "com.acme.docs.created",
            "data_schema": {
              "schema": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                  "document_id"
                ],
                "properties": {
                  "document_id": {
                    "type": "string",
                    "minLength": 1
                  }
                }
              },
              "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
            },
            "aggregate_type": "document"
          }
        ],
        "usage_meters": [
          {
            "meter": "urn:omni:meter:acme.docs:document.reads",
            "unit": "count",
            "value_type": "INTEGER",
            "aggregation": "SUM",
            "correction_policy": "REVERSAL_ADJUSTMENT_V1",
            "dimensions": []
          }
        ],
        "environment_bindings": [
          {
            "environment_id": "prod",
            "issuer_allowlist": [
              "https://issuer.example.com"
            ],
            "endpoint_allowlist": [
              "https://api.example.com"
            ],
            "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
          }
        ],
        "reconciliation": {
          "idempotency_scope": "MODULE",
          "max_clock_skew_ms": 30000
        },
        "extensions": {},
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
        ],
        "manifest_digest": "sha256:bf5ea2f44874e0c9f7c349f241dc4158b7251b094ecc6d9b5145c683bd4eb56b"
      },
      "value-41": {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [
          "approval-grant-v1",
          "resource-instance-digest-v1"
        ],
        "min_reader_minor": 0,
        "publisher_id": "pub_acme",
        "module_id": "docs",
        "module_namespace": "com.acme.docs",
        "module_version": "1.0.0",
        "manifest_revision": "7",
        "created_at": "2026-11-23T10:00:00.000Z",
        "workload": {
          "workload_id": "wl_docs",
          "issuer": "https://issuer.example.com",
          "default_audiences": [
            "https://api.example.com"
          ],
          "key_thumbprints": [
            "thumb_example"
          ]
        },
        "apis": [
          {
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "HTTP",
            "base_uri": "https://docs.example.com",
            "operations": [
              {
                "operation_id": "read_document",
                "action": "urn:omni:action:acme.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}"
              }
            ]
          }
        ],
        "sdk_requirements": [
          {
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0
          }
        ],
        "required_capabilities": [
          "urn:omni:capability:foundation:approval.grant"
        ],
        "resources": [
          {
            "resource_type": "urn:omni:resource:acme.docs:document",
            "display_name": "Document",
            "attributes": [
              {
                "name": "document_id",
                "type": "STRING",
                "required": true,
                "sensitive": false
              }
            ],
            "data_scope_features": [
              "document_id"
            ]
          }
        ],
        "actions": [
          {
            "action": "urn:omni:action:acme.docs:read",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
          },
          {
            "action": "urn:omni:action:acme.docs:create",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "action": "urn:omni:action:acme.docs:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
          },
          {
            "action": "urn:omni:action:foundation:manage",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
          }
        ],
        "hooks": [],
        "microfrontends": [
          {
            "view_id": "documents-view",
            "entry_uri": "https://app.example.com/view",
            "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "artifact_signatures": [
              "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
            ],
            "required_actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "shell_api_range": ">=1.0.0 <2.0.0",
            "csp": {
              "script_src": [
                "https://app.example.com"
              ],
              "style_src": [
                "https://app.example.com"
              ],
              "connect_src": [
                "https://api.example.com"
              ],
              "img_src": [
                "https://app.example.com"
              ]
            }
          }
        ],
        "events": [
          {
            "event_type": "com.acme.docs.created",
            "data_schema": {
              "schema": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                  "document_id"
                ],
                "properties": {
                  "document_id": {
                    "type": "string",
                    "minLength": 1
                  }
                }
              },
              "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
            },
            "aggregate_type": "document"
          }
        ],
        "usage_meters": [
          {
            "meter": "urn:omni:meter:acme.docs:document.reads",
            "unit": "count",
            "value_type": "INTEGER",
            "aggregation": "SUM",
            "correction_policy": "REVERSAL_ADJUSTMENT_V1",
            "dimensions": []
          }
        ],
        "environment_bindings": [
          {
            "environment_id": "prod",
            "issuer_allowlist": [
              "https://issuer.example.com"
            ],
            "endpoint_allowlist": [
              "https://api.example.com"
            ],
            "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
          }
        ],
        "reconciliation": {
          "idempotency_scope": "MODULE",
          "max_clock_skew_ms": 30000
        },
        "extensions": {},
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
        ],
        "manifest_digest": "sha256:d828c9291c71e098872dadb7229b2d5d948057d6ac962af8927e8c2640b4ec86"
      },
      "value-42": {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [
          "approval-grant-v1",
          "resource-instance-digest-v1"
        ],
        "min_reader_minor": 0,
        "publisher_id": "pub_acme",
        "module_id": "docs",
        "module_namespace": "com.acme.docs",
        "module_version": "1.0.0",
        "manifest_revision": "7",
        "created_at": "2026-11-23T10:00:00.000Z",
        "workload": {
          "workload_id": "wl_docs",
          "issuer": "https://issuer.example.com",
          "default_audiences": [
            "https://api.example.com"
          ],
          "key_thumbprints": [
            "thumb_example"
          ]
        },
        "apis": [
          {
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "HTTP",
            "base_uri": "https://docs.example.com",
            "operations": [
              {
                "operation_id": "read_document",
                "action": "urn:omni:action:acme.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}"
              }
            ]
          }
        ],
        "sdk_requirements": [
          {
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0
          }
        ],
        "required_capabilities": [
          "urn:omni:capability:foundation:approval.grant"
        ],
        "resources": [
          {
            "resource_type": "urn:omni:resource:acme.docs:document",
            "display_name": "Document",
            "attributes": [
              {
                "name": "document_id",
                "type": "STRING",
                "required": true,
                "sensitive": false
              }
            ],
            "data_scope_features": [
              "document_id"
            ]
          }
        ],
        "actions": [
          {
            "action": "urn:omni:action:acme.docs:read",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
          },
          {
            "action": "urn:omni:action:acme.docs:create",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "action": "urn:omni:action:acme.docs:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
          },
          {
            "action": "urn:omni:action:foundation:execute",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "PUBLIC_NONSECURITY",
            "side_effect": false,
            "max_stale_ms": 0,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
          }
        ],
        "hooks": [],
        "microfrontends": [
          {
            "view_id": "documents-view",
            "entry_uri": "https://app.example.com/view",
            "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "artifact_signatures": [
              "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
            ],
            "required_actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "shell_api_range": ">=1.0.0 <2.0.0",
            "csp": {
              "script_src": [
                "https://app.example.com"
              ],
              "style_src": [
                "https://app.example.com"
              ],
              "connect_src": [
                "https://api.example.com"
              ],
              "img_src": [
                "https://app.example.com"
              ]
            }
          }
        ],
        "events": [
          {
            "event_type": "com.acme.docs.created",
            "data_schema": {
              "schema": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                  "document_id"
                ],
                "properties": {
                  "document_id": {
                    "type": "string",
                    "minLength": 1
                  }
                }
              },
              "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
            },
            "aggregate_type": "document"
          }
        ],
        "usage_meters": [
          {
            "meter": "urn:omni:meter:acme.docs:document.reads",
            "unit": "count",
            "value_type": "INTEGER",
            "aggregation": "SUM",
            "correction_policy": "REVERSAL_ADJUSTMENT_V1",
            "dimensions": []
          }
        ],
        "environment_bindings": [
          {
            "environment_id": "prod",
            "issuer_allowlist": [
              "https://issuer.example.com"
            ],
            "endpoint_allowlist": [
              "https://api.example.com"
            ],
            "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
          }
        ],
        "reconciliation": {
          "idempotency_scope": "MODULE",
          "max_clock_skew_ms": 30000
        },
        "extensions": {},
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
        ],
        "manifest_digest": "sha256:260e0dd9649514485159de655080329f6e83d7f0273ce44f6657d68ff7ddec0c"
      },
      "value-43": {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [
          "approval-grant-v1",
          "resource-instance-digest-v1"
        ],
        "min_reader_minor": 0,
        "publisher_id": "pub_acme",
        "module_id": "docs",
        "module_namespace": "com.acme.docs",
        "module_version": "1.0.0",
        "manifest_revision": "7",
        "created_at": "2026-11-23T10:00:00.000Z",
        "workload": {
          "workload_id": "wl_docs",
          "issuer": "https://issuer.example.com",
          "default_audiences": [
            "https://api.example.com"
          ],
          "key_thumbprints": [
            "thumb_example"
          ]
        },
        "apis": [
          {
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "HTTP",
            "base_uri": "https://docs.example.com",
            "operations": [
              {
                "operation_id": "read_document",
                "action": "urn:omni:action:acme.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}"
              }
            ]
          }
        ],
        "sdk_requirements": [
          {
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0
          }
        ],
        "required_capabilities": [
          "urn:omni:capability:foundation:approval.grant"
        ],
        "resources": [
          {
            "resource_type": "urn:omni:resource:acme.docs:document",
            "display_name": "Document",
            "attributes": [
              {
                "name": "document_id",
                "type": "STRING",
                "required": true,
                "sensitive": false
              }
            ],
            "data_scope_features": [
              "document_id"
            ]
          }
        ],
        "actions": [
          {
            "action": "urn:omni:action:acme.docs:read",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
          },
          {
            "action": "urn:omni:action:acme.docs:create",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "action": "urn:omni:action:acme.docs:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
          },
          {
            "action": "urn:omni:action:acme.docs:request-approval",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "FRESH_SENSITIVE",
            "side_effect": false,
            "max_stale_ms": 0,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
          }
        ],
        "hooks": [],
        "microfrontends": [
          {
            "view_id": "documents-view",
            "entry_uri": "https://app.example.com/view",
            "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "artifact_signatures": [
              "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
            ],
            "required_actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "shell_api_range": ">=1.0.0 <2.0.0",
            "csp": {
              "script_src": [
                "https://app.example.com"
              ],
              "style_src": [
                "https://app.example.com"
              ],
              "connect_src": [
                "https://api.example.com"
              ],
              "img_src": [
                "https://app.example.com"
              ]
            }
          }
        ],
        "events": [
          {
            "event_type": "com.acme.docs.created",
            "data_schema": {
              "schema": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                  "document_id"
                ],
                "properties": {
                  "document_id": {
                    "type": "string",
                    "minLength": 1
                  }
                }
              },
              "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
            },
            "aggregate_type": "document"
          }
        ],
        "usage_meters": [
          {
            "meter": "urn:omni:meter:acme.docs:document.reads",
            "unit": "count",
            "value_type": "INTEGER",
            "aggregation": "SUM",
            "correction_policy": "REVERSAL_ADJUSTMENT_V1",
            "dimensions": []
          }
        ],
        "environment_bindings": [
          {
            "environment_id": "prod",
            "issuer_allowlist": [
              "https://issuer.example.com"
            ],
            "endpoint_allowlist": [
              "https://api.example.com"
            ],
            "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
          }
        ],
        "reconciliation": {
          "idempotency_scope": "MODULE",
          "max_clock_skew_ms": 30000
        },
        "extensions": {},
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA",
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AQ"
        ],
        "manifest_digest": "sha256:f18c0a30ff4bfe4ee3260c6cb5bab4bbcae43c60451bbb58933052a2f321d12c"
      },
      "value-44": {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [
          "approval-grant-v1",
          "resource-instance-digest-v1"
        ],
        "min_reader_minor": 0,
        "publisher_id": "pub_acme",
        "module_id": "docs",
        "module_namespace": "com.acme.docs",
        "module_version": "1.0.0",
        "manifest_revision": "7",
        "created_at": "2026-11-23T10:00:00.000Z",
        "workload": {
          "workload_id": "wl_docs",
          "issuer": "https://issuer.example.com",
          "default_audiences": [
            "https://api.example.com"
          ],
          "key_thumbprints": [
            "thumb_example"
          ]
        },
        "apis": [
          {
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "HTTP",
            "base_uri": "https://docs.example.com",
            "operations": [
              {
                "operation_id": "read_document",
                "action": "urn:omni:action:acme.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}"
              }
            ]
          }
        ],
        "sdk_requirements": [
          {
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0
          }
        ],
        "required_capabilities": [
          "urn:omni:capability:foundation:approval.grant"
        ],
        "resources": [
          {
            "resource_type": "urn:omni:resource:acme.docs:document",
            "display_name": "Document",
            "attributes": [
              {
                "name": "document_id",
                "type": "STRING",
                "required": true,
                "sensitive": false
              }
            ],
            "data_scope_features": [
              "document_id"
            ]
          }
        ],
        "actions": [
          {
            "action": "urn:omni:action:acme.docs:read",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
          },
          {
            "action": "urn:omni:action:acme.docs:create",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "action": "urn:omni:action:acme.docs:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
          },
          {
            "action": "urn:omni:action:acme.docs:request-approval",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "FRESH_SENSITIVE",
            "side_effect": false,
            "max_stale_ms": 0,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
          }
        ],
        "hooks": [],
        "microfrontends": [
          {
            "view_id": "documents-view",
            "entry_uri": "https://app.example.com/view",
            "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "artifact_signatures": [
              "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA",
              "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AQ"
            ],
            "required_actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "shell_api_range": ">=1.0.0 <2.0.0",
            "csp": {
              "script_src": [
                "https://app.example.com"
              ],
              "style_src": [
                "https://app.example.com"
              ],
              "connect_src": [
                "https://api.example.com"
              ],
              "img_src": [
                "https://app.example.com"
              ]
            }
          }
        ],
        "events": [
          {
            "event_type": "com.acme.docs.created",
            "data_schema": {
              "schema": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                  "document_id"
                ],
                "properties": {
                  "document_id": {
                    "type": "string",
                    "minLength": 1
                  }
                }
              },
              "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
            },
            "aggregate_type": "document"
          }
        ],
        "usage_meters": [
          {
            "meter": "urn:omni:meter:acme.docs:document.reads",
            "unit": "count",
            "value_type": "INTEGER",
            "aggregation": "SUM",
            "correction_policy": "REVERSAL_ADJUSTMENT_V1",
            "dimensions": []
          }
        ],
        "environment_bindings": [
          {
            "environment_id": "prod",
            "issuer_allowlist": [
              "https://issuer.example.com"
            ],
            "endpoint_allowlist": [
              "https://api.example.com"
            ],
            "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
          }
        ],
        "reconciliation": {
          "idempotency_scope": "MODULE",
          "max_clock_skew_ms": 30000
        },
        "extensions": {},
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
        ],
        "manifest_digest": "sha256:e09aaa912e1411f62b312d084020cceac39175970abcf06cfd5dd3cea9979fa9"
      },
      "value-45": {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [
          "approval-grant-v1",
          "resource-instance-digest-v1"
        ],
        "min_reader_minor": 0,
        "publisher_id": "pub_acme",
        "module_id": "docs",
        "module_namespace": "com.acme.docs",
        "module_version": "1.0.0",
        "manifest_revision": "8",
        "created_at": "2026-11-23T10:00:00.000Z",
        "workload": {
          "workload_id": "wl_docs",
          "issuer": "https://issuer.example.com",
          "default_audiences": [
            "https://api.example.com"
          ],
          "key_thumbprints": [
            "thumb_example"
          ]
        },
        "apis": [
          {
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "HTTP",
            "base_uri": "https://docs.example.com",
            "operations": [
              {
                "operation_id": "read_document",
                "action": "urn:omni:action:acme.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}"
              }
            ]
          }
        ],
        "sdk_requirements": [
          {
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0
          }
        ],
        "required_capabilities": [
          "urn:omni:capability:foundation:approval.grant"
        ],
        "resources": [
          {
            "resource_type": "urn:omni:resource:acme.docs:document",
            "display_name": "Document",
            "attributes": [
              {
                "name": "document_id",
                "type": "STRING",
                "required": true,
                "sensitive": false
              }
            ],
            "data_scope_features": [
              "document_id"
            ]
          }
        ],
        "actions": [
          {
            "action": "urn:omni:action:acme.docs:read",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
          },
          {
            "action": "urn:omni:action:acme.docs:create",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "action": "urn:omni:action:acme.docs:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
          },
          {
            "action": "urn:omni:action:acme.docs:request-approval",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "FRESH_SENSITIVE",
            "side_effect": false,
            "max_stale_ms": 0,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
          }
        ],
        "hooks": [],
        "microfrontends": [
          {
            "view_id": "documents-view",
            "entry_uri": "https://app.example.com/view",
            "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "artifact_signatures": [
              "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
            ],
            "required_actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "shell_api_range": ">=1.0.0 <2.0.0",
            "csp": {
              "script_src": [
                "https://app.example.com"
              ],
              "style_src": [
                "https://app.example.com"
              ],
              "connect_src": [
                "https://api.example.com"
              ],
              "img_src": [
                "https://app.example.com"
              ]
            }
          }
        ],
        "events": [
          {
            "event_type": "com.acme.docs.created",
            "data_schema": {
              "schema": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                  "document_id"
                ],
                "properties": {
                  "document_id": {
                    "type": "string",
                    "minLength": 1
                  }
                }
              },
              "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
            },
            "aggregate_type": "document"
          }
        ],
        "usage_meters": [
          {
            "meter": "urn:omni:meter:acme.docs:document.reads",
            "unit": "count",
            "value_type": "INTEGER",
            "aggregation": "SUM",
            "correction_policy": "REVERSAL_ADJUSTMENT_V1",
            "dimensions": []
          }
        ],
        "environment_bindings": [
          {
            "environment_id": "prod",
            "issuer_allowlist": [
              "https://issuer.example.com"
            ],
            "endpoint_allowlist": [
              "https://api.example.com"
            ],
            "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
          }
        ],
        "reconciliation": {
          "idempotency_scope": "MODULE",
          "max_clock_skew_ms": 30000
        },
        "extensions": {},
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
        ],
        "manifest_digest": "sha256:2a9047ed2945ae73fd2e7921c816e467201a10e91959112ab1613a593f22f97f"
      },
      "value-46": {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [
          "approval-grant-v1",
          "resource-instance-digest-v1"
        ],
        "min_reader_minor": 0,
        "publisher_id": "pub_acme",
        "module_id": "docs",
        "module_namespace": "com.acme.docs",
        "module_version": "1.0.0",
        "manifest_revision": "6",
        "created_at": "2026-11-23T10:00:00.000Z",
        "workload": {
          "workload_id": "wl_docs",
          "issuer": "https://issuer.example.com",
          "default_audiences": [
            "https://api.example.com"
          ],
          "key_thumbprints": [
            "thumb_example"
          ]
        },
        "apis": [
          {
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "HTTP",
            "base_uri": "https://docs.example.com",
            "operations": [
              {
                "operation_id": "read_document",
                "action": "urn:omni:action:acme.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}"
              }
            ]
          }
        ],
        "sdk_requirements": [
          {
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0
          }
        ],
        "required_capabilities": [
          "urn:omni:capability:foundation:approval.grant"
        ],
        "resources": [
          {
            "resource_type": "urn:omni:resource:acme.docs:document",
            "display_name": "Document",
            "attributes": [
              {
                "name": "document_id",
                "type": "STRING",
                "required": true,
                "sensitive": false
              }
            ],
            "data_scope_features": [
              "document_id"
            ]
          }
        ],
        "actions": [
          {
            "action": "urn:omni:action:acme.docs:read",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
          },
          {
            "action": "urn:omni:action:acme.docs:create",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "action": "urn:omni:action:acme.docs:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
          },
          {
            "action": "urn:omni:action:acme.docs:request-approval",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "FRESH_SENSITIVE",
            "side_effect": false,
            "max_stale_ms": 0,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
          }
        ],
        "hooks": [],
        "microfrontends": [
          {
            "view_id": "documents-view",
            "entry_uri": "https://app.example.com/view",
            "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "artifact_signatures": [
              "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
            ],
            "required_actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "shell_api_range": ">=1.0.0 <2.0.0",
            "csp": {
              "script_src": [
                "https://app.example.com"
              ],
              "style_src": [
                "https://app.example.com"
              ],
              "connect_src": [
                "https://api.example.com"
              ],
              "img_src": [
                "https://app.example.com"
              ]
            }
          }
        ],
        "events": [
          {
            "event_type": "com.acme.docs.created",
            "data_schema": {
              "schema": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                  "document_id"
                ],
                "properties": {
                  "document_id": {
                    "type": "string",
                    "minLength": 1
                  }
                }
              },
              "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
            },
            "aggregate_type": "document"
          }
        ],
        "usage_meters": [
          {
            "meter": "urn:omni:meter:acme.docs:document.reads",
            "unit": "count",
            "value_type": "INTEGER",
            "aggregation": "SUM",
            "correction_policy": "REVERSAL_ADJUSTMENT_V1",
            "dimensions": []
          }
        ],
        "environment_bindings": [
          {
            "environment_id": "prod",
            "issuer_allowlist": [
              "https://issuer.example.com"
            ],
            "endpoint_allowlist": [
              "https://api.example.com"
            ],
            "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
          }
        ],
        "reconciliation": {
          "idempotency_scope": "MODULE",
          "max_clock_skew_ms": 30000
        },
        "extensions": {},
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
        ],
        "manifest_digest": "sha256:1976a11b21ad1c59b603be3794fe46f01a2a85e53db91bb2b973a0e0384eba1d"
      },
      "value-47": {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [
          "approval-grant-v1",
          "resource-instance-digest-v1"
        ],
        "min_reader_minor": 1,
        "publisher_id": "pub_acme",
        "module_id": "docs",
        "module_namespace": "com.acme.docs",
        "module_version": "1.0.0",
        "manifest_revision": "7",
        "created_at": "2026-11-23T10:00:00.000Z",
        "workload": {
          "workload_id": "wl_docs",
          "issuer": "https://issuer.example.com",
          "default_audiences": [
            "https://api.example.com"
          ],
          "key_thumbprints": [
            "thumb_example"
          ]
        },
        "apis": [
          {
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "HTTP",
            "base_uri": "https://docs.example.com",
            "operations": [
              {
                "operation_id": "read_document",
                "action": "urn:omni:action:acme.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}"
              }
            ]
          }
        ],
        "sdk_requirements": [
          {
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0
          }
        ],
        "required_capabilities": [
          "urn:omni:capability:foundation:approval.grant"
        ],
        "resources": [
          {
            "resource_type": "urn:omni:resource:acme.docs:document",
            "display_name": "Document",
            "attributes": [
              {
                "name": "document_id",
                "type": "STRING",
                "required": true,
                "sensitive": false
              }
            ],
            "data_scope_features": [
              "document_id"
            ]
          }
        ],
        "actions": [
          {
            "action": "urn:omni:action:acme.docs:read",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
          },
          {
            "action": "urn:omni:action:acme.docs:create",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "action": "urn:omni:action:acme.docs:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
          },
          {
            "action": "urn:omni:action:acme.docs:request-approval",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "FRESH_SENSITIVE",
            "side_effect": false,
            "max_stale_ms": 0,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
          }
        ],
        "hooks": [],
        "microfrontends": [
          {
            "view_id": "documents-view",
            "entry_uri": "https://app.example.com/view",
            "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "artifact_signatures": [
              "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
            ],
            "required_actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "shell_api_range": ">=1.0.0 <2.0.0",
            "csp": {
              "script_src": [
                "https://app.example.com"
              ],
              "style_src": [
                "https://app.example.com"
              ],
              "connect_src": [
                "https://api.example.com"
              ],
              "img_src": [
                "https://app.example.com"
              ]
            }
          }
        ],
        "events": [
          {
            "event_type": "com.acme.docs.created",
            "data_schema": {
              "schema": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                  "document_id"
                ],
                "properties": {
                  "document_id": {
                    "type": "string",
                    "minLength": 1
                  }
                }
              },
              "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
            },
            "aggregate_type": "document"
          }
        ],
        "usage_meters": [
          {
            "meter": "urn:omni:meter:acme.docs:document.reads",
            "unit": "count",
            "value_type": "INTEGER",
            "aggregation": "SUM",
            "correction_policy": "REVERSAL_ADJUSTMENT_V1",
            "dimensions": []
          }
        ],
        "environment_bindings": [
          {
            "environment_id": "prod",
            "issuer_allowlist": [
              "https://issuer.example.com"
            ],
            "endpoint_allowlist": [
              "https://api.example.com"
            ],
            "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
          }
        ],
        "reconciliation": {
          "idempotency_scope": "MODULE",
          "max_clock_skew_ms": 30000
        },
        "extensions": {},
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
        ],
        "manifest_digest": "sha256:3cafbf4176d95ae57c559a9782363c4e940e7ee29201d59ec981a046d57bf2d6"
      },
      "value-48": {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [
          "approval-grant-v1",
          "resource-instance-digest-v1",
          "future-manifest-feature-v1"
        ],
        "min_reader_minor": 0,
        "publisher_id": "pub_acme",
        "module_id": "docs",
        "module_namespace": "com.acme.docs",
        "module_version": "1.0.0",
        "manifest_revision": "7",
        "created_at": "2026-11-23T10:00:00.000Z",
        "workload": {
          "workload_id": "wl_docs",
          "issuer": "https://issuer.example.com",
          "default_audiences": [
            "https://api.example.com"
          ],
          "key_thumbprints": [
            "thumb_example"
          ]
        },
        "apis": [
          {
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "HTTP",
            "base_uri": "https://docs.example.com",
            "operations": [
              {
                "operation_id": "read_document",
                "action": "urn:omni:action:acme.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}"
              }
            ]
          }
        ],
        "sdk_requirements": [
          {
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0
          }
        ],
        "required_capabilities": [
          "urn:omni:capability:foundation:approval.grant"
        ],
        "resources": [
          {
            "resource_type": "urn:omni:resource:acme.docs:document",
            "display_name": "Document",
            "attributes": [
              {
                "name": "document_id",
                "type": "STRING",
                "required": true,
                "sensitive": false
              }
            ],
            "data_scope_features": [
              "document_id"
            ]
          }
        ],
        "actions": [
          {
            "action": "urn:omni:action:acme.docs:read",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
          },
          {
            "action": "urn:omni:action:acme.docs:create",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "action": "urn:omni:action:acme.docs:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
          },
          {
            "action": "urn:omni:action:acme.docs:request-approval",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "FRESH_SENSITIVE",
            "side_effect": false,
            "max_stale_ms": 0,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
          }
        ],
        "hooks": [],
        "microfrontends": [
          {
            "view_id": "documents-view",
            "entry_uri": "https://app.example.com/view",
            "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "artifact_signatures": [
              "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
            ],
            "required_actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "shell_api_range": ">=1.0.0 <2.0.0",
            "csp": {
              "script_src": [
                "https://app.example.com"
              ],
              "style_src": [
                "https://app.example.com"
              ],
              "connect_src": [
                "https://api.example.com"
              ],
              "img_src": [
                "https://app.example.com"
              ]
            }
          }
        ],
        "events": [
          {
            "event_type": "com.acme.docs.created",
            "data_schema": {
              "schema": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                  "document_id"
                ],
                "properties": {
                  "document_id": {
                    "type": "string",
                    "minLength": 1
                  }
                }
              },
              "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
            },
            "aggregate_type": "document"
          }
        ],
        "usage_meters": [
          {
            "meter": "urn:omni:meter:acme.docs:document.reads",
            "unit": "count",
            "value_type": "INTEGER",
            "aggregation": "SUM",
            "correction_policy": "REVERSAL_ADJUSTMENT_V1",
            "dimensions": []
          }
        ],
        "environment_bindings": [
          {
            "environment_id": "prod",
            "issuer_allowlist": [
              "https://issuer.example.com"
            ],
            "endpoint_allowlist": [
              "https://api.example.com"
            ],
            "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
          }
        ],
        "reconciliation": {
          "idempotency_scope": "MODULE",
          "max_clock_skew_ms": 30000
        },
        "extensions": {},
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
        ],
        "manifest_digest": "sha256:becc09d1ac1f0dc466b422e78203cefc2789d4b739db3b3f85daf9c292819b64"
      },
      "value-49": {
        "schema": "omni.foundation.manifest-set.v1",
        "contract_version": "1.0",
        "entries": [
          {
            "publisher_id": "pub_acme",
            "module_id": "docs",
            "manifest_revision": "7",
            "manifest_digest": "sha256:f18c0a30ff4bfe4ee3260c6cb5bab4bbcae43c60451bbb58933052a2f321d12c",
            "action": "urn:omni:action:acme.docs:create"
          },
          {
            "publisher_id": "pub_acme",
            "module_id": "docs",
            "manifest_revision": "7",
            "manifest_digest": "sha256:f18c0a30ff4bfe4ee3260c6cb5bab4bbcae43c60451bbb58933052a2f321d12c",
            "action": "urn:omni:action:acme.docs:read"
          }
        ]
      },
      "value-50": {
        "schema": "omni.foundation.manifest-set.v1",
        "contract_version": "1.0",
        "entries": [
          {
            "publisher_id": "pub_acme",
            "module_id": "docs",
            "manifest_revision": "7",
            "manifest_digest": "sha256:f18c0a30ff4bfe4ee3260c6cb5bab4bbcae43c60451bbb58933052a2f321d12c",
            "action": "urn:omni:action:acme.docs:read"
          },
          {
            "publisher_id": "pub_acme",
            "module_id": "docs",
            "manifest_revision": "7",
            "manifest_digest": "sha256:f18c0a30ff4bfe4ee3260c6cb5bab4bbcae43c60451bbb58933052a2f321d12c",
            "action": "urn:omni:action:acme.docs:create"
          },
          {
            "publisher_id": "pub_acme",
            "module_id": "docs",
            "manifest_revision": "7",
            "manifest_digest": "sha256:f18c0a30ff4bfe4ee3260c6cb5bab4bbcae43c60451bbb58933052a2f321d12c",
            "action": "urn:omni:action:acme.docs:read"
          }
        ]
      },
      "value-51": {
        "schema": "omni.foundation.manifest-set.v1",
        "contract_version": "1.0",
        "entries": [
          {
            "publisher_id": "pub_acme",
            "module_id": "docs",
            "manifest_revision": "7",
            "manifest_digest": "sha256:f18c0a30ff4bfe4ee3260c6cb5bab4bbcae43c60451bbb58933052a2f321d12c",
            "action": "urn:omni:action:acme.docs:read"
          },
          {
            "publisher_id": "pub_acme",
            "module_id": "docs",
            "manifest_revision": "7",
            "manifest_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
            "action": "urn:omni:action:acme.docs:create"
          }
        ]
      },
      "value-52": {
        "schema": "omni.foundation.effective-action-descriptor.v1",
        "contract_version": "1.0",
        "action": "urn:omni:action:acme.docs:delete",
        "resource_type": "urn:omni:resource:acme.docs:document",
        "declared_category": "LOCAL_WRITE",
        "effective_category": "CRITICAL_APPROVAL",
        "effective_max_stale_ms": 0,
        "approval_template_id": "delete-template",
        "approval_template_revision": "3",
        "oa_capability": "urn:omni:capability:foundation:approval.grant",
        "approval_request_action": "urn:omni:action:acme.docs:request-approval",
        "approval_request_field_projection": {
          "fields": [
            "document_id"
          ]
        },
        "manifest_digest": "sha256:3bfbc410e274f17d1c2e2ee64a0998fd5b8e69bf16678900146e15519f884289",
        "effective_revision": "2",
        "action_descriptor_digest": "sha256:cbbaf031580404f9d49829b9055ba0154bf9014ac8e919597f286f80d3819f19"
      },
      "manifest-53": {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [
          "approval-grant-v1",
          "resource-instance-digest-v1"
        ],
        "min_reader_minor": 0,
        "publisher_id": "pub_acme",
        "module_id": "docs",
        "module_namespace": "com.acme.docs",
        "module_version": "1.0.0",
        "manifest_revision": "7",
        "created_at": "2026-11-23T10:00:00.000Z",
        "workload": {
          "workload_id": "wl_docs",
          "issuer": "https://issuer.example.com",
          "default_audiences": [
            "https://api.example.com"
          ],
          "key_thumbprints": [
            "thumb_example"
          ]
        },
        "apis": [
          {
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "HTTP",
            "base_uri": "https://docs.example.com",
            "operations": [
              {
                "operation_id": "read_document",
                "action": "urn:omni:action:acme.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}"
              }
            ]
          }
        ],
        "sdk_requirements": [
          {
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0
          }
        ],
        "required_capabilities": [
          "urn:omni:capability:foundation:approval.grant"
        ],
        "resources": [
          {
            "resource_type": "urn:omni:resource:acme.docs:document",
            "display_name": "Document",
            "attributes": [
              {
                "name": "document_id",
                "type": "STRING",
                "required": true,
                "sensitive": false
              }
            ],
            "data_scope_features": [
              "document_id"
            ]
          }
        ],
        "actions": [
          {
            "action": "urn:omni:action:acme.docs:read",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_READ",
            "side_effect": false,
            "max_stale_ms": 300000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
          },
          {
            "action": "urn:omni:action:acme.docs:create",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          },
          {
            "action": "urn:omni:action:acme.docs:delete",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "LOCAL_WRITE",
            "side_effect": true,
            "max_stale_ms": 60000,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": true,
            "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
          },
          {
            "action": "urn:omni:action:acme.docs:request-approval",
            "resource_type": "urn:omni:resource:acme.docs:document",
            "declared_category": "FRESH_SENSITIVE",
            "side_effect": false,
            "max_stale_ms": 0,
            "approval_template_id": null,
            "approval_template_revision": null,
            "idempotency_required": false,
            "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
          }
        ],
        "hooks": [
          {
            "hook_id": "delete-approval",
            "point": "REQUIRE_APPROVAL",
            "actions": [
              "urn:omni:action:acme.docs:delete"
            ],
            "approval_template_id": "delete-template",
            "approval_template_revision": "3",
            "expression": {
              "operator": "TRUE"
            },
            "output_schema": {
              "fields": []
            }
          }
        ],
        "microfrontends": [
          {
            "view_id": "documents-view",
            "entry_uri": "https://app.example.com/view",
            "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "artifact_signatures": [
              "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
            ],
            "required_actions": [
              "urn:omni:action:acme.docs:read"
            ],
            "shell_api_range": ">=1.0.0 <2.0.0",
            "csp": {
              "script_src": [
                "https://app.example.com"
              ],
              "style_src": [
                "https://app.example.com"
              ],
              "connect_src": [
                "https://api.example.com"
              ],
              "img_src": [
                "https://app.example.com"
              ]
            }
          }
        ],
        "events": [
          {
            "event_type": "com.acme.docs.created",
            "data_schema": {
              "schema": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                  "document_id"
                ],
                "properties": {
                  "document_id": {
                    "type": "string",
                    "minLength": 1
                  }
                }
              },
              "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
            },
            "aggregate_type": "document"
          }
        ],
        "usage_meters": [
          {
            "meter": "urn:omni:meter:acme.docs:document.reads",
            "unit": "count",
            "value_type": "INTEGER",
            "aggregation": "SUM",
            "correction_policy": "REVERSAL_ADJUSTMENT_V1",
            "dimensions": []
          }
        ],
        "environment_bindings": [
          {
            "environment_id": "prod",
            "issuer_allowlist": [
              "https://issuer.example.com"
            ],
            "endpoint_allowlist": [
              "https://api.example.com"
            ],
            "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
          }
        ],
        "reconciliation": {
          "idempotency_scope": "MODULE",
          "max_clock_skew_ms": 30000
        },
        "extensions": {},
        "signatures": [
          "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
        ],
        "manifest_digest": "sha256:3bfbc410e274f17d1c2e2ee64a0998fd5b8e69bf16678900146e15519f884289"
      },
      "approval-request-effective-54": {
        "schema": "omni.foundation.effective-action-descriptor.v1",
        "contract_version": "1.0",
        "action": "urn:omni:action:acme.docs:request-approval",
        "resource_type": "urn:omni:resource:acme.docs:document",
        "declared_category": "FRESH_SENSITIVE",
        "effective_category": "FRESH_SENSITIVE",
        "effective_max_stale_ms": 0,
        "approval_template_id": null,
        "approval_template_revision": null,
        "oa_capability": null,
        "approval_request_action": null,
        "approval_request_field_projection": null,
        "manifest_digest": "sha256:3bfbc410e274f17d1c2e2ee64a0998fd5b8e69bf16678900146e15519f884289",
        "effective_revision": "1",
        "action_descriptor_digest": "sha256:ef735432d89fbd917b269184efc4887341886be3c813eb4e5031dfb3ce0c6e46"
      },
      "value-55": {
        "schema": "omni.foundation.effective-action-descriptor.v1",
        "contract_version": "1.0",
        "action": "urn:omni:action:acme.docs:delete",
        "resource_type": "urn:omni:resource:acme.docs:document",
        "declared_category": "LOCAL_WRITE",
        "effective_category": "CRITICAL_APPROVAL",
        "effective_max_stale_ms": 0,
        "approval_template_id": "delete-template",
        "approval_template_revision": "3",
        "oa_capability": "urn:omni:capability:foundation:approval.grant",
        "approval_request_action": "urn:omni:action:acme.docs:request-approval",
        "approval_request_field_projection": {
          "fields": [
            "document_id"
          ]
        },
        "manifest_digest": "sha256:f18c0a30ff4bfe4ee3260c6cb5bab4bbcae43c60451bbb58933052a2f321d12c",
        "effective_revision": "2",
        "action_descriptor_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000"
      },
      "value-56": {
        "schema": "omni.foundation.effective-action-descriptor.v1",
        "contract_version": "1.0",
        "action": "urn:omni:action:acme.docs:read",
        "resource_type": "urn:omni:resource:acme.docs:document",
        "declared_category": "LOCAL_WRITE",
        "effective_category": "LOCAL_READ",
        "effective_max_stale_ms": 300000,
        "approval_template_id": null,
        "approval_template_revision": null,
        "oa_capability": null,
        "approval_request_action": null,
        "approval_request_field_projection": null,
        "manifest_digest": "sha256:f18c0a30ff4bfe4ee3260c6cb5bab4bbcae43c60451bbb58933052a2f321d12c",
        "effective_revision": "1",
        "action_descriptor_digest": "sha256:d0119d24b74c1148d5ff1c720cc0f280c5fd11f940278625a77f8404edde8dfa"
      },
      "value-57": {
        "schema": "omni.foundation.effective-action-descriptor.v1",
        "contract_version": "1.0",
        "action": "urn:omni:action:acme.docs:read",
        "resource_type": "urn:omni:resource:acme.docs:document",
        "declared_category": "LOCAL_READ",
        "effective_category": "PUBLIC_NONSECURITY",
        "effective_max_stale_ms": 300000,
        "approval_template_id": null,
        "approval_template_revision": null,
        "oa_capability": null,
        "approval_request_action": null,
        "approval_request_field_projection": null,
        "manifest_digest": "sha256:f18c0a30ff4bfe4ee3260c6cb5bab4bbcae43c60451bbb58933052a2f321d12c",
        "effective_revision": "1",
        "action_descriptor_digest": "sha256:80b210b4e633a9c38cb6baf7b93e9bf05d70916e33ced82afdfb4e2165dccdef"
      },
      "value-58": {
        "schema": "omni.foundation.effective-action-descriptor.v1",
        "contract_version": "1.0",
        "action": "urn:omni:action:acme.docs:delete",
        "resource_type": "urn:omni:resource:acme.docs:document",
        "declared_category": "LOCAL_WRITE",
        "effective_category": "CRITICAL_APPROVAL",
        "effective_max_stale_ms": 0,
        "approval_template_id": "delete-template",
        "approval_template_revision": "3",
        "oa_capability": "urn:omni:capability:foundation:approval.grant",
        "approval_request_action": "urn:omni:action:acme.docs:delete",
        "approval_request_field_projection": {
          "fields": [
            "document_id"
          ]
        },
        "manifest_digest": "sha256:f18c0a30ff4bfe4ee3260c6cb5bab4bbcae43c60451bbb58933052a2f321d12c",
        "effective_revision": "2",
        "action_descriptor_digest": "sha256:447f93c98eec250ae8ac8eed4135b63e96f6f42cc71c108d018e19b66df8fc89"
      },
      "value-59": {
        "schema": "omni.foundation.effective-action-descriptor.v1",
        "contract_version": "1.0",
        "action": "urn:omni:action:acme.docs:delete",
        "resource_type": "urn:omni:resource:acme.docs:document",
        "declared_category": "LOCAL_WRITE",
        "effective_category": "CRITICAL_APPROVAL",
        "effective_max_stale_ms": 0,
        "approval_template_id": "delete-template",
        "approval_template_revision": "3",
        "oa_capability": "urn:omni:capability:foundation:approval.grant",
        "approval_request_action": "urn:omni:action:acme.docs:request-approval",
        "approval_request_field_projection": null,
        "manifest_digest": "sha256:f18c0a30ff4bfe4ee3260c6cb5bab4bbcae43c60451bbb58933052a2f321d12c",
        "effective_revision": "2",
        "action_descriptor_digest": "sha256:140c740e1a108553782f562b21b30c29a095a4082f08e19cfa596514afecb87d"
      },
      "approval-request-effective-60": {
        "schema": "omni.foundation.effective-action-descriptor.v1",
        "contract_version": "1.0",
        "action": "urn:omni:action:acme.docs:request-approval",
        "resource_type": "urn:omni:resource:acme.docs:document",
        "declared_category": "LOCAL_READ",
        "effective_category": "LOCAL_READ",
        "effective_max_stale_ms": 300000,
        "approval_template_id": null,
        "approval_template_revision": null,
        "oa_capability": null,
        "approval_request_action": null,
        "approval_request_field_projection": null,
        "manifest_digest": "sha256:f18c0a30ff4bfe4ee3260c6cb5bab4bbcae43c60451bbb58933052a2f321d12c",
        "effective_revision": "1",
        "action_descriptor_digest": "sha256:23d420334ec21fdddfaa46a508ea20766608e272dd804469adceafafcddadbd2"
      }
    },
    "vectors": [
      {
        "vector_id": "manifest.accept.base",
        "operation": "manifest_validate",
        "input": {
          "value_ref": "manifest"
        },
        "expected": {
          "accepted": true,
          "error_code": null,
          "canonical_hex": "7b22616374696f6e73223a5b7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a637265617465222c22617070726f76616c5f74656d706c6174655f6964223a6e756c6c2c22617070726f76616c5f74656d706c6174655f7265766973696f6e223a6e756c6c2c226465636c617265645f63617465676f7279223a224c4f43414c5f5752495445222c226964656d706f74656e63795f7265717569726564223a747275652c226d61785f7374616c655f6d73223a36303030302c22726571756573745f736368656d61223a227368613235363a32323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232222c227265736f757263655f74797065223a2275726e3a6f6d6e693a7265736f757263653a61636d652e646f63733a646f63756d656e74222c22736964655f656666656374223a747275657d2c7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a64656c657465222c22617070726f76616c5f74656d706c6174655f6964223a6e756c6c2c22617070726f76616c5f74656d706c6174655f7265766973696f6e223a6e756c6c2c226465636c617265645f63617465676f7279223a224c4f43414c5f5752495445222c226964656d706f74656e63795f7265717569726564223a747275652c226d61785f7374616c655f6d73223a36303030302c22726571756573745f736368656d61223a227368613235363a33333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333222c227265736f757263655f74797065223a2275726e3a6f6d6e693a7265736f757263653a61636d652e646f63733a646f63756d656e74222c22736964655f656666656374223a747275657d2c7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a72656164222c22617070726f76616c5f74656d706c6174655f6964223a6e756c6c2c22617070726f76616c5f74656d706c6174655f7265766973696f6e223a6e756c6c2c226465636c617265645f63617465676f7279223a224c4f43414c5f52454144222c226964656d706f74656e63795f7265717569726564223a66616c73652c226d61785f7374616c655f6d73223a3330303030302c22726571756573745f736368656d61223a227368613235363a31313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131222c227265736f757263655f74797065223a2275726e3a6f6d6e693a7265736f757263653a61636d652e646f63733a646f63756d656e74222c22736964655f656666656374223a66616c73657d2c7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a726571756573742d617070726f76616c222c22617070726f76616c5f74656d706c6174655f6964223a6e756c6c2c22617070726f76616c5f74656d706c6174655f7265766973696f6e223a6e756c6c2c226465636c617265645f63617465676f7279223a2246524553485f53454e534954495645222c226964656d706f74656e63795f7265717569726564223a66616c73652c226d61785f7374616c655f6d73223a302c22726571756573745f736368656d61223a227368613235363a34343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434222c227265736f757263655f74797065223a2275726e3a6f6d6e693a7265736f757263653a61636d652e646f63733a646f63756d656e74222c22736964655f656666656374223a66616c73657d5d2c2261706973223a5b7b226170695f6964223a22646f63756d656e7473222c226170695f76657273696f6e223a22312e302e30222c22626173655f757269223a2268747470733a2f2f646f63732e6578616d706c652e636f6d222c226f7065726174696f6e73223a5b7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a72656164222c226d6574686f64223a22474554222c226f7065726174696f6e5f6964223a22726561645f646f63756d656e74222c2270617468223a222f646f63756d656e74732f7b646f63756d656e745f69647d227d5d2c2270726f746f636f6c223a2248545450227d5d2c22636f6e74726163745f76657273696f6e223a22312e30222c22637265617465645f6174223a22323032362d31312d32335431303a30303a30302e3030305a222c22656e7669726f6e6d656e745f62696e64696e6773223a5b7b22656e64706f696e745f616c6c6f776c697374223a5b2268747470733a2f2f6170692e6578616d706c652e636f6d225d2c22656e7669726f6e6d656e745f6964223a2270726f64222c2265787065637465645f636f6e6669675f646967657374223a227368613235363a35353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535222c226973737565725f616c6c6f776c697374223a5b2268747470733a2f2f6973737565722e6578616d706c652e636f6d225d7d5d2c226576656e7473223a5b7b226167677265676174655f74797065223a22646f63756d656e74222c22646174615f736368656d61223a7b22736368656d61223a7b226164646974696f6e616c50726f70657274696573223a66616c73652c2270726f70657274696573223a7b22646f63756d656e745f6964223a7b226d696e4c656e677468223a312c2274797065223a22737472696e67227d7d2c227265717569726564223a5b22646f63756d656e745f6964225d2c2274797065223a226f626a656374227d2c22736368656d615f646967657374223a227368613235363a64356239646666316464633563383161663965343965633032313038396664646163333733323836376536333136636332303061633934643137633830623864227d2c226576656e745f74797065223a22636f6d2e61636d652e646f63732e63726561746564227d5d2c22657874656e73696f6e73223a7b7d2c22686f6f6b73223a5b5d2c226d616e69666573745f7265766973696f6e223a2237222c226d6963726f66726f6e74656e6473223a5b7b2261727469666163745f646967657374223a227368613235363a36363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636222c2261727469666163745f7369676e617475726573223a5b2265794a68624763694f694a465a45525451534973496d4e76626e527959574e3058335a6c636e4e70623234694f6949784c6a41694c434a6b6157646c633352665a47397459576c75496a6f69623231756153356d623356755a474630615739754c6d317059334a765a6e4a76626e526c626d517459584a3061575a6859335175646a45694c434a72615751694f694a326157563358334e705a323568644856795a534973496e523563434936496d3974626d6b7462576c6a636d396d636d3975644756755a433168636e52705a6d466a644374716433516966512e6533302e4141225d2c22637370223a7b22636f6e6e6563745f737263223a5b2268747470733a2f2f6170692e6578616d706c652e636f6d225d2c22696d675f737263223a5b2268747470733a2f2f6170702e6578616d706c652e636f6d225d2c227363726970745f737263223a5b2268747470733a2f2f6170702e6578616d706c652e636f6d225d2c227374796c655f737263223a5b2268747470733a2f2f6170702e6578616d706c652e636f6d225d7d2c22656e7472795f757269223a2268747470733a2f2f6170702e6578616d706c652e636f6d2f76696577222c2272657175697265645f616374696f6e73223a5b2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a72656164225d2c227368656c6c5f6170695f72616e6765223a223e3d312e302e30203c322e302e30222c22766965775f6964223a22646f63756d656e74732d76696577227d5d2c226d696e5f7265616465725f6d696e6f72223a302c226d6f64756c655f6964223a22646f6373222c226d6f64756c655f6e616d657370616365223a22636f6d2e61636d652e646f6373222c226d6f64756c655f76657273696f6e223a22312e302e30222c227075626c69736865725f6964223a227075625f61636d65222c227265636f6e63696c696174696f6e223a7b226964656d706f74656e63795f73636f7065223a224d4f44554c45222c226d61785f636c6f636b5f736b65775f6d73223a33303030307d2c2272657175697265645f6361706162696c6974696573223a5b2275726e3a6f6d6e693a6361706162696c6974793a666f756e646174696f6e3a617070726f76616c2e6772616e74225d2c2272657175697265645f6665617475726573223a5b22617070726f76616c2d6772616e742d7631222c227265736f757263652d696e7374616e63652d6469676573742d7631225d2c227265736f7572636573223a5b7b2261747472696275746573223a5b7b226e616d65223a22646f63756d656e745f6964222c227265717569726564223a747275652c2273656e736974697665223a66616c73652c2274797065223a22535452494e47227d5d2c22646174615f73636f70655f6665617475726573223a5b22646f63756d656e745f6964225d2c22646973706c61795f6e616d65223a22446f63756d656e74222c227265736f757263655f74797065223a2275726e3a6f6d6e693a7265736f757263653a61636d652e646f63733a646f63756d656e74227d5d2c22736368656d61223a226f6d6e692e666f756e646174696f6e2e6d616e69666573742e7631222c2273646b5f726571756972656d656e7473223a5b7b226c616e6775616765223a22505954484f4e222c226d696e5f636f6e74726163745f6d616a6f72223a312c226d696e5f636f6e74726163745f6d696e6f72223a302c227061636b6167655f6e616d65223a22666f756e646174696f6e2d73646b222c227061636b6167655f76657273696f6e223a223e3d312e302e30203c322e302e30227d5d2c2275736167655f6d6574657273223a5b7b226167677265676174696f6e223a2253554d222c22636f7272656374696f6e5f706f6c696379223a22524556455253414c5f41444a5553544d454e545f5631222c2264696d656e73696f6e73223a5b5d2c226d65746572223a2275726e3a6f6d6e693a6d657465723a61636d652e646f63733a646f63756d656e742e7265616473222c22756e6974223a22636f756e74222c2276616c75655f74797065223a22494e5445474552227d5d2c22776f726b6c6f6164223a7b2264656661756c745f61756469656e636573223a5b2268747470733a2f2f6170692e6578616d706c652e636f6d225d2c22697373756572223a2268747470733a2f2f6973737565722e6578616d706c652e636f6d222c226b65795f7468756d627072696e7473223a5b227468756d625f6578616d706c65225d2c22776f726b6c6f61645f6964223a22776c5f646f6373227d7d",
          "digest": "sha256:f18c0a30ff4bfe4ee3260c6cb5bab4bbcae43c60451bbb58933052a2f321d12c"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.accept.created-at-milliseconds",
        "operation": "manifest_validate",
        "input": {
          "value_ref": "manifest"
        },
        "expected": {
          "accepted": true,
          "error_code": null,
          "canonical_hex": "7b22616374696f6e73223a5b7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a637265617465222c22617070726f76616c5f74656d706c6174655f6964223a6e756c6c2c22617070726f76616c5f74656d706c6174655f7265766973696f6e223a6e756c6c2c226465636c617265645f63617465676f7279223a224c4f43414c5f5752495445222c226964656d706f74656e63795f7265717569726564223a747275652c226d61785f7374616c655f6d73223a36303030302c22726571756573745f736368656d61223a227368613235363a32323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232222c227265736f757263655f74797065223a2275726e3a6f6d6e693a7265736f757263653a61636d652e646f63733a646f63756d656e74222c22736964655f656666656374223a747275657d2c7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a64656c657465222c22617070726f76616c5f74656d706c6174655f6964223a6e756c6c2c22617070726f76616c5f74656d706c6174655f7265766973696f6e223a6e756c6c2c226465636c617265645f63617465676f7279223a224c4f43414c5f5752495445222c226964656d706f74656e63795f7265717569726564223a747275652c226d61785f7374616c655f6d73223a36303030302c22726571756573745f736368656d61223a227368613235363a33333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333222c227265736f757263655f74797065223a2275726e3a6f6d6e693a7265736f757263653a61636d652e646f63733a646f63756d656e74222c22736964655f656666656374223a747275657d2c7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a72656164222c22617070726f76616c5f74656d706c6174655f6964223a6e756c6c2c22617070726f76616c5f74656d706c6174655f7265766973696f6e223a6e756c6c2c226465636c617265645f63617465676f7279223a224c4f43414c5f52454144222c226964656d706f74656e63795f7265717569726564223a66616c73652c226d61785f7374616c655f6d73223a3330303030302c22726571756573745f736368656d61223a227368613235363a31313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131222c227265736f757263655f74797065223a2275726e3a6f6d6e693a7265736f757263653a61636d652e646f63733a646f63756d656e74222c22736964655f656666656374223a66616c73657d2c7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a726571756573742d617070726f76616c222c22617070726f76616c5f74656d706c6174655f6964223a6e756c6c2c22617070726f76616c5f74656d706c6174655f7265766973696f6e223a6e756c6c2c226465636c617265645f63617465676f7279223a2246524553485f53454e534954495645222c226964656d706f74656e63795f7265717569726564223a66616c73652c226d61785f7374616c655f6d73223a302c22726571756573745f736368656d61223a227368613235363a34343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434222c227265736f757263655f74797065223a2275726e3a6f6d6e693a7265736f757263653a61636d652e646f63733a646f63756d656e74222c22736964655f656666656374223a66616c73657d5d2c2261706973223a5b7b226170695f6964223a22646f63756d656e7473222c226170695f76657273696f6e223a22312e302e30222c22626173655f757269223a2268747470733a2f2f646f63732e6578616d706c652e636f6d222c226f7065726174696f6e73223a5b7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a72656164222c226d6574686f64223a22474554222c226f7065726174696f6e5f6964223a22726561645f646f63756d656e74222c2270617468223a222f646f63756d656e74732f7b646f63756d656e745f69647d227d5d2c2270726f746f636f6c223a2248545450227d5d2c22636f6e74726163745f76657273696f6e223a22312e30222c22637265617465645f6174223a22323032362d31312d32335431303a30303a30302e3030305a222c22656e7669726f6e6d656e745f62696e64696e6773223a5b7b22656e64706f696e745f616c6c6f776c697374223a5b2268747470733a2f2f6170692e6578616d706c652e636f6d225d2c22656e7669726f6e6d656e745f6964223a2270726f64222c2265787065637465645f636f6e6669675f646967657374223a227368613235363a35353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535222c226973737565725f616c6c6f776c697374223a5b2268747470733a2f2f6973737565722e6578616d706c652e636f6d225d7d5d2c226576656e7473223a5b7b226167677265676174655f74797065223a22646f63756d656e74222c22646174615f736368656d61223a7b22736368656d61223a7b226164646974696f6e616c50726f70657274696573223a66616c73652c2270726f70657274696573223a7b22646f63756d656e745f6964223a7b226d696e4c656e677468223a312c2274797065223a22737472696e67227d7d2c227265717569726564223a5b22646f63756d656e745f6964225d2c2274797065223a226f626a656374227d2c22736368656d615f646967657374223a227368613235363a64356239646666316464633563383161663965343965633032313038396664646163333733323836376536333136636332303061633934643137633830623864227d2c226576656e745f74797065223a22636f6d2e61636d652e646f63732e63726561746564227d5d2c22657874656e73696f6e73223a7b7d2c22686f6f6b73223a5b5d2c226d616e69666573745f7265766973696f6e223a2237222c226d6963726f66726f6e74656e6473223a5b7b2261727469666163745f646967657374223a227368613235363a36363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636222c2261727469666163745f7369676e617475726573223a5b2265794a68624763694f694a465a45525451534973496d4e76626e527959574e3058335a6c636e4e70623234694f6949784c6a41694c434a6b6157646c633352665a47397459576c75496a6f69623231756153356d623356755a474630615739754c6d317059334a765a6e4a76626e526c626d517459584a3061575a6859335175646a45694c434a72615751694f694a326157563358334e705a323568644856795a534973496e523563434936496d3974626d6b7462576c6a636d396d636d3975644756755a433168636e52705a6d466a644374716433516966512e6533302e4141225d2c22637370223a7b22636f6e6e6563745f737263223a5b2268747470733a2f2f6170692e6578616d706c652e636f6d225d2c22696d675f737263223a5b2268747470733a2f2f6170702e6578616d706c652e636f6d225d2c227363726970745f737263223a5b2268747470733a2f2f6170702e6578616d706c652e636f6d225d2c227374796c655f737263223a5b2268747470733a2f2f6170702e6578616d706c652e636f6d225d7d2c22656e7472795f757269223a2268747470733a2f2f6170702e6578616d706c652e636f6d2f76696577222c2272657175697265645f616374696f6e73223a5b2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a72656164225d2c227368656c6c5f6170695f72616e6765223a223e3d312e302e30203c322e302e30222c22766965775f6964223a22646f63756d656e74732d76696577227d5d2c226d696e5f7265616465725f6d696e6f72223a302c226d6f64756c655f6964223a22646f6373222c226d6f64756c655f6e616d657370616365223a22636f6d2e61636d652e646f6373222c226d6f64756c655f76657273696f6e223a22312e302e30222c227075626c69736865725f6964223a227075625f61636d65222c227265636f6e63696c696174696f6e223a7b226964656d706f74656e63795f73636f7065223a224d4f44554c45222c226d61785f636c6f636b5f736b65775f6d73223a33303030307d2c2272657175697265645f6361706162696c6974696573223a5b2275726e3a6f6d6e693a6361706162696c6974793a666f756e646174696f6e3a617070726f76616c2e6772616e74225d2c2272657175697265645f6665617475726573223a5b22617070726f76616c2d6772616e742d7631222c227265736f757263652d696e7374616e63652d6469676573742d7631225d2c227265736f7572636573223a5b7b2261747472696275746573223a5b7b226e616d65223a22646f63756d656e745f6964222c227265717569726564223a747275652c2273656e736974697665223a66616c73652c2274797065223a22535452494e47227d5d2c22646174615f73636f70655f6665617475726573223a5b22646f63756d656e745f6964225d2c22646973706c61795f6e616d65223a22446f63756d656e74222c227265736f757263655f74797065223a2275726e3a6f6d6e693a7265736f757263653a61636d652e646f63733a646f63756d656e74227d5d2c22736368656d61223a226f6d6e692e666f756e646174696f6e2e6d616e69666573742e7631222c2273646b5f726571756972656d656e7473223a5b7b226c616e6775616765223a22505954484f4e222c226d696e5f636f6e74726163745f6d616a6f72223a312c226d696e5f636f6e74726163745f6d696e6f72223a302c227061636b6167655f6e616d65223a22666f756e646174696f6e2d73646b222c227061636b6167655f76657273696f6e223a223e3d312e302e30203c322e302e30227d5d2c2275736167655f6d6574657273223a5b7b226167677265676174696f6e223a2253554d222c22636f7272656374696f6e5f706f6c696379223a22524556455253414c5f41444a5553544d454e545f5631222c2264696d656e73696f6e73223a5b5d2c226d65746572223a2275726e3a6f6d6e693a6d657465723a61636d652e646f63733a646f63756d656e742e7265616473222c22756e6974223a22636f756e74222c2276616c75655f74797065223a22494e5445474552227d5d2c22776f726b6c6f6164223a7b2264656661756c745f61756469656e636573223a5b2268747470733a2f2f6170692e6578616d706c652e636f6d225d2c22697373756572223a2268747470733a2f2f6973737565722e6578616d706c652e636f6d222c226b65795f7468756d627072696e7473223a5b227468756d625f6578616d706c65225d2c22776f726b6c6f61645f6964223a22776c5f646f6373227d7d",
          "digest": "sha256:f18c0a30ff4bfe4ee3260c6cb5bab4bbcae43c60451bbb58933052a2f321d12c"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.accept.unordered-input",
        "operation": "manifest_validate",
        "input": {
          "value_ref": "actions-reordered"
        },
        "expected": {
          "accepted": true,
          "error_code": null,
          "canonical_hex": "7b22616374696f6e73223a5b7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a637265617465222c22617070726f76616c5f74656d706c6174655f6964223a6e756c6c2c22617070726f76616c5f74656d706c6174655f7265766973696f6e223a6e756c6c2c226465636c617265645f63617465676f7279223a224c4f43414c5f5752495445222c226964656d706f74656e63795f7265717569726564223a747275652c226d61785f7374616c655f6d73223a36303030302c22726571756573745f736368656d61223a227368613235363a32323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232222c227265736f757263655f74797065223a2275726e3a6f6d6e693a7265736f757263653a61636d652e646f63733a646f63756d656e74222c22736964655f656666656374223a747275657d2c7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a64656c657465222c22617070726f76616c5f74656d706c6174655f6964223a6e756c6c2c22617070726f76616c5f74656d706c6174655f7265766973696f6e223a6e756c6c2c226465636c617265645f63617465676f7279223a224c4f43414c5f5752495445222c226964656d706f74656e63795f7265717569726564223a747275652c226d61785f7374616c655f6d73223a36303030302c22726571756573745f736368656d61223a227368613235363a33333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333222c227265736f757263655f74797065223a2275726e3a6f6d6e693a7265736f757263653a61636d652e646f63733a646f63756d656e74222c22736964655f656666656374223a747275657d2c7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a72656164222c22617070726f76616c5f74656d706c6174655f6964223a6e756c6c2c22617070726f76616c5f74656d706c6174655f7265766973696f6e223a6e756c6c2c226465636c617265645f63617465676f7279223a224c4f43414c5f52454144222c226964656d706f74656e63795f7265717569726564223a66616c73652c226d61785f7374616c655f6d73223a3330303030302c22726571756573745f736368656d61223a227368613235363a31313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131222c227265736f757263655f74797065223a2275726e3a6f6d6e693a7265736f757263653a61636d652e646f63733a646f63756d656e74222c22736964655f656666656374223a66616c73657d2c7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a726571756573742d617070726f76616c222c22617070726f76616c5f74656d706c6174655f6964223a6e756c6c2c22617070726f76616c5f74656d706c6174655f7265766973696f6e223a6e756c6c2c226465636c617265645f63617465676f7279223a2246524553485f53454e534954495645222c226964656d706f74656e63795f7265717569726564223a66616c73652c226d61785f7374616c655f6d73223a302c22726571756573745f736368656d61223a227368613235363a34343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434222c227265736f757263655f74797065223a2275726e3a6f6d6e693a7265736f757263653a61636d652e646f63733a646f63756d656e74222c22736964655f656666656374223a66616c73657d5d2c2261706973223a5b7b226170695f6964223a22646f63756d656e7473222c226170695f76657273696f6e223a22312e302e30222c22626173655f757269223a2268747470733a2f2f646f63732e6578616d706c652e636f6d222c226f7065726174696f6e73223a5b7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a72656164222c226d6574686f64223a22474554222c226f7065726174696f6e5f6964223a22726561645f646f63756d656e74222c2270617468223a222f646f63756d656e74732f7b646f63756d656e745f69647d227d5d2c2270726f746f636f6c223a2248545450227d5d2c22636f6e74726163745f76657273696f6e223a22312e30222c22637265617465645f6174223a22323032362d31312d32335431303a30303a30302e3030305a222c22656e7669726f6e6d656e745f62696e64696e6773223a5b7b22656e64706f696e745f616c6c6f776c697374223a5b2268747470733a2f2f6170692e6578616d706c652e636f6d225d2c22656e7669726f6e6d656e745f6964223a2270726f64222c2265787065637465645f636f6e6669675f646967657374223a227368613235363a35353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535222c226973737565725f616c6c6f776c697374223a5b2268747470733a2f2f6973737565722e6578616d706c652e636f6d225d7d5d2c226576656e7473223a5b7b226167677265676174655f74797065223a22646f63756d656e74222c22646174615f736368656d61223a7b22736368656d61223a7b226164646974696f6e616c50726f70657274696573223a66616c73652c2270726f70657274696573223a7b22646f63756d656e745f6964223a7b226d696e4c656e677468223a312c2274797065223a22737472696e67227d7d2c227265717569726564223a5b22646f63756d656e745f6964225d2c2274797065223a226f626a656374227d2c22736368656d615f646967657374223a227368613235363a64356239646666316464633563383161663965343965633032313038396664646163333733323836376536333136636332303061633934643137633830623864227d2c226576656e745f74797065223a22636f6d2e61636d652e646f63732e63726561746564227d5d2c22657874656e73696f6e73223a7b7d2c22686f6f6b73223a5b5d2c226d616e69666573745f7265766973696f6e223a2237222c226d6963726f66726f6e74656e6473223a5b7b2261727469666163745f646967657374223a227368613235363a36363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636222c2261727469666163745f7369676e617475726573223a5b2265794a68624763694f694a465a45525451534973496d4e76626e527959574e3058335a6c636e4e70623234694f6949784c6a41694c434a6b6157646c633352665a47397459576c75496a6f69623231756153356d623356755a474630615739754c6d317059334a765a6e4a76626e526c626d517459584a3061575a6859335175646a45694c434a72615751694f694a326157563358334e705a323568644856795a534973496e523563434936496d3974626d6b7462576c6a636d396d636d3975644756755a433168636e52705a6d466a644374716433516966512e6533302e4141225d2c22637370223a7b22636f6e6e6563745f737263223a5b2268747470733a2f2f6170692e6578616d706c652e636f6d225d2c22696d675f737263223a5b2268747470733a2f2f6170702e6578616d706c652e636f6d225d2c227363726970745f737263223a5b2268747470733a2f2f6170702e6578616d706c652e636f6d225d2c227374796c655f737263223a5b2268747470733a2f2f6170702e6578616d706c652e636f6d225d7d2c22656e7472795f757269223a2268747470733a2f2f6170702e6578616d706c652e636f6d2f76696577222c2272657175697265645f616374696f6e73223a5b2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a72656164225d2c227368656c6c5f6170695f72616e6765223a223e3d312e302e30203c322e302e30222c22766965775f6964223a22646f63756d656e74732d76696577227d5d2c226d696e5f7265616465725f6d696e6f72223a302c226d6f64756c655f6964223a22646f6373222c226d6f64756c655f6e616d657370616365223a22636f6d2e61636d652e646f6373222c226d6f64756c655f76657273696f6e223a22312e302e30222c227075626c69736865725f6964223a227075625f61636d65222c227265636f6e63696c696174696f6e223a7b226964656d706f74656e63795f73636f7065223a224d4f44554c45222c226d61785f636c6f636b5f736b65775f6d73223a33303030307d2c2272657175697265645f6361706162696c6974696573223a5b2275726e3a6f6d6e693a6361706162696c6974793a666f756e646174696f6e3a617070726f76616c2e6772616e74225d2c2272657175697265645f6665617475726573223a5b22617070726f76616c2d6772616e742d7631222c227265736f757263652d696e7374616e63652d6469676573742d7631225d2c227265736f7572636573223a5b7b2261747472696275746573223a5b7b226e616d65223a22646f63756d656e745f6964222c227265717569726564223a747275652c2273656e736974697665223a66616c73652c2274797065223a22535452494e47227d5d2c22646174615f73636f70655f6665617475726573223a5b22646f63756d656e745f6964225d2c22646973706c61795f6e616d65223a22446f63756d656e74222c227265736f757263655f74797065223a2275726e3a6f6d6e693a7265736f757263653a61636d652e646f63733a646f63756d656e74227d5d2c22736368656d61223a226f6d6e692e666f756e646174696f6e2e6d616e69666573742e7631222c2273646b5f726571756972656d656e7473223a5b7b226c616e6775616765223a22505954484f4e222c226d696e5f636f6e74726163745f6d616a6f72223a312c226d696e5f636f6e74726163745f6d696e6f72223a302c227061636b6167655f6e616d65223a22666f756e646174696f6e2d73646b222c227061636b6167655f76657273696f6e223a223e3d312e302e30203c322e302e30227d5d2c2275736167655f6d6574657273223a5b7b226167677265676174696f6e223a2253554d222c22636f7272656374696f6e5f706f6c696379223a22524556455253414c5f41444a5553544d454e545f5631222c2264696d656e73696f6e73223a5b5d2c226d65746572223a2275726e3a6f6d6e693a6d657465723a61636d652e646f63733a646f63756d656e742e7265616473222c22756e6974223a22636f756e74222c2276616c75655f74797065223a22494e5445474552227d5d2c22776f726b6c6f6164223a7b2264656661756c745f61756469656e636573223a5b2268747470733a2f2f6170692e6578616d706c652e636f6d225d2c22697373756572223a2268747470733a2f2f6973737565722e6578616d706c652e636f6d222c226b65795f7468756d627072696e7473223a5b227468756d625f6578616d706c65225d2c22776f726b6c6f61645f6964223a22776c5f646f6373227d7d",
          "digest": "sha256:f18c0a30ff4bfe4ee3260c6cb5bab4bbcae43c60451bbb58933052a2f321d12c"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.accept.owned-namespaces",
        "operation": "manifest_validate",
        "input": {
          "registered_extension_namespaces": [],
          "namespace_ownerships": [
            {
              "namespace": "acme.docs",
              "scope": "GLOBAL",
              "owner_publisher_id": "pub_acme",
              "allowed_prefixes": [],
              "valid_until": "2027-01-01T00:00:00.000Z",
              "delegation_revision": "1"
            },
            {
              "namespace": "com.acme.docs",
              "scope": "GLOBAL",
              "owner_publisher_id": "pub_acme",
              "allowed_prefixes": [],
              "valid_until": "2027-01-01T00:00:00.000Z",
              "delegation_revision": "1"
            }
          ],
          "effective_now": "2026-11-23T10:00:00.000Z",
          "value_ref": "manifest"
        },
        "expected": {
          "accepted": true,
          "error_code": null,
          "canonical_hex": "7b22616374696f6e73223a5b7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a637265617465222c22617070726f76616c5f74656d706c6174655f6964223a6e756c6c2c22617070726f76616c5f74656d706c6174655f7265766973696f6e223a6e756c6c2c226465636c617265645f63617465676f7279223a224c4f43414c5f5752495445222c226964656d706f74656e63795f7265717569726564223a747275652c226d61785f7374616c655f6d73223a36303030302c22726571756573745f736368656d61223a227368613235363a32323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232222c227265736f757263655f74797065223a2275726e3a6f6d6e693a7265736f757263653a61636d652e646f63733a646f63756d656e74222c22736964655f656666656374223a747275657d2c7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a64656c657465222c22617070726f76616c5f74656d706c6174655f6964223a6e756c6c2c22617070726f76616c5f74656d706c6174655f7265766973696f6e223a6e756c6c2c226465636c617265645f63617465676f7279223a224c4f43414c5f5752495445222c226964656d706f74656e63795f7265717569726564223a747275652c226d61785f7374616c655f6d73223a36303030302c22726571756573745f736368656d61223a227368613235363a33333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333222c227265736f757263655f74797065223a2275726e3a6f6d6e693a7265736f757263653a61636d652e646f63733a646f63756d656e74222c22736964655f656666656374223a747275657d2c7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a72656164222c22617070726f76616c5f74656d706c6174655f6964223a6e756c6c2c22617070726f76616c5f74656d706c6174655f7265766973696f6e223a6e756c6c2c226465636c617265645f63617465676f7279223a224c4f43414c5f52454144222c226964656d706f74656e63795f7265717569726564223a66616c73652c226d61785f7374616c655f6d73223a3330303030302c22726571756573745f736368656d61223a227368613235363a31313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131222c227265736f757263655f74797065223a2275726e3a6f6d6e693a7265736f757263653a61636d652e646f63733a646f63756d656e74222c22736964655f656666656374223a66616c73657d2c7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a726571756573742d617070726f76616c222c22617070726f76616c5f74656d706c6174655f6964223a6e756c6c2c22617070726f76616c5f74656d706c6174655f7265766973696f6e223a6e756c6c2c226465636c617265645f63617465676f7279223a2246524553485f53454e534954495645222c226964656d706f74656e63795f7265717569726564223a66616c73652c226d61785f7374616c655f6d73223a302c22726571756573745f736368656d61223a227368613235363a34343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434222c227265736f757263655f74797065223a2275726e3a6f6d6e693a7265736f757263653a61636d652e646f63733a646f63756d656e74222c22736964655f656666656374223a66616c73657d5d2c2261706973223a5b7b226170695f6964223a22646f63756d656e7473222c226170695f76657273696f6e223a22312e302e30222c22626173655f757269223a2268747470733a2f2f646f63732e6578616d706c652e636f6d222c226f7065726174696f6e73223a5b7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a72656164222c226d6574686f64223a22474554222c226f7065726174696f6e5f6964223a22726561645f646f63756d656e74222c2270617468223a222f646f63756d656e74732f7b646f63756d656e745f69647d227d5d2c2270726f746f636f6c223a2248545450227d5d2c22636f6e74726163745f76657273696f6e223a22312e30222c22637265617465645f6174223a22323032362d31312d32335431303a30303a30302e3030305a222c22656e7669726f6e6d656e745f62696e64696e6773223a5b7b22656e64706f696e745f616c6c6f776c697374223a5b2268747470733a2f2f6170692e6578616d706c652e636f6d225d2c22656e7669726f6e6d656e745f6964223a2270726f64222c2265787065637465645f636f6e6669675f646967657374223a227368613235363a35353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535222c226973737565725f616c6c6f776c697374223a5b2268747470733a2f2f6973737565722e6578616d706c652e636f6d225d7d5d2c226576656e7473223a5b7b226167677265676174655f74797065223a22646f63756d656e74222c22646174615f736368656d61223a7b22736368656d61223a7b226164646974696f6e616c50726f70657274696573223a66616c73652c2270726f70657274696573223a7b22646f63756d656e745f6964223a7b226d696e4c656e677468223a312c2274797065223a22737472696e67227d7d2c227265717569726564223a5b22646f63756d656e745f6964225d2c2274797065223a226f626a656374227d2c22736368656d615f646967657374223a227368613235363a64356239646666316464633563383161663965343965633032313038396664646163333733323836376536333136636332303061633934643137633830623864227d2c226576656e745f74797065223a22636f6d2e61636d652e646f63732e63726561746564227d5d2c22657874656e73696f6e73223a7b7d2c22686f6f6b73223a5b5d2c226d616e69666573745f7265766973696f6e223a2237222c226d6963726f66726f6e74656e6473223a5b7b2261727469666163745f646967657374223a227368613235363a36363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636222c2261727469666163745f7369676e617475726573223a5b2265794a68624763694f694a465a45525451534973496d4e76626e527959574e3058335a6c636e4e70623234694f6949784c6a41694c434a6b6157646c633352665a47397459576c75496a6f69623231756153356d623356755a474630615739754c6d317059334a765a6e4a76626e526c626d517459584a3061575a6859335175646a45694c434a72615751694f694a326157563358334e705a323568644856795a534973496e523563434936496d3974626d6b7462576c6a636d396d636d3975644756755a433168636e52705a6d466a644374716433516966512e6533302e4141225d2c22637370223a7b22636f6e6e6563745f737263223a5b2268747470733a2f2f6170692e6578616d706c652e636f6d225d2c22696d675f737263223a5b2268747470733a2f2f6170702e6578616d706c652e636f6d225d2c227363726970745f737263223a5b2268747470733a2f2f6170702e6578616d706c652e636f6d225d2c227374796c655f737263223a5b2268747470733a2f2f6170702e6578616d706c652e636f6d225d7d2c22656e7472795f757269223a2268747470733a2f2f6170702e6578616d706c652e636f6d2f76696577222c2272657175697265645f616374696f6e73223a5b2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a72656164225d2c227368656c6c5f6170695f72616e6765223a223e3d312e302e30203c322e302e30222c22766965775f6964223a22646f63756d656e74732d76696577227d5d2c226d696e5f7265616465725f6d696e6f72223a302c226d6f64756c655f6964223a22646f6373222c226d6f64756c655f6e616d657370616365223a22636f6d2e61636d652e646f6373222c226d6f64756c655f76657273696f6e223a22312e302e30222c227075626c69736865725f6964223a227075625f61636d65222c227265636f6e63696c696174696f6e223a7b226964656d706f74656e63795f73636f7065223a224d4f44554c45222c226d61785f636c6f636b5f736b65775f6d73223a33303030307d2c2272657175697265645f6361706162696c6974696573223a5b2275726e3a6f6d6e693a6361706162696c6974793a666f756e646174696f6e3a617070726f76616c2e6772616e74225d2c2272657175697265645f6665617475726573223a5b22617070726f76616c2d6772616e742d7631222c227265736f757263652d696e7374616e63652d6469676573742d7631225d2c227265736f7572636573223a5b7b2261747472696275746573223a5b7b226e616d65223a22646f63756d656e745f6964222c227265717569726564223a747275652c2273656e736974697665223a66616c73652c2274797065223a22535452494e47227d5d2c22646174615f73636f70655f6665617475726573223a5b22646f63756d656e745f6964225d2c22646973706c61795f6e616d65223a22446f63756d656e74222c227265736f757263655f74797065223a2275726e3a6f6d6e693a7265736f757263653a61636d652e646f63733a646f63756d656e74227d5d2c22736368656d61223a226f6d6e692e666f756e646174696f6e2e6d616e69666573742e7631222c2273646b5f726571756972656d656e7473223a5b7b226c616e6775616765223a22505954484f4e222c226d696e5f636f6e74726163745f6d616a6f72223a312c226d696e5f636f6e74726163745f6d696e6f72223a302c227061636b6167655f6e616d65223a22666f756e646174696f6e2d73646b222c227061636b6167655f76657273696f6e223a223e3d312e302e30203c322e302e30227d5d2c2275736167655f6d6574657273223a5b7b226167677265676174696f6e223a2253554d222c22636f7272656374696f6e5f706f6c696379223a22524556455253414c5f41444a5553544d454e545f5631222c2264696d656e73696f6e73223a5b5d2c226d65746572223a2275726e3a6f6d6e693a6d657465723a61636d652e646f63733a646f63756d656e742e7265616473222c22756e6974223a22636f756e74222c2276616c75655f74797065223a22494e5445474552227d5d2c22776f726b6c6f6164223a7b2264656661756c745f61756469656e636573223a5b2268747470733a2f2f6170692e6578616d706c652e636f6d225d2c22697373756572223a2268747470733a2f2f6973737565722e6578616d706c652e636f6d222c226b65795f7468756d627072696e7473223a5b227468756d625f6578616d706c65225d2c22776f726b6c6f61645f6964223a22776c5f646f6373227d7d",
          "digest": "sha256:f18c0a30ff4bfe4ee3260c6cb5bab4bbcae43c60451bbb58933052a2f321d12c"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.reject.module-namespace-not-owned",
        "operation": "manifest_validate",
        "input": {
          "registered_extension_namespaces": [],
          "namespace_ownerships": [
            {
              "namespace": "acme.docs",
              "scope": "GLOBAL",
              "owner_publisher_id": "pub_acme",
              "allowed_prefixes": [],
              "valid_until": "2027-01-01T00:00:00.000Z",
              "delegation_revision": "1"
            },
            {
              "namespace": "com.acme.docs",
              "scope": "GLOBAL",
              "owner_publisher_id": "pub_other",
              "allowed_prefixes": [],
              "valid_until": "2027-01-01T00:00:00.000Z",
              "delegation_revision": "1"
            }
          ],
          "effective_now": "2026-11-23T10:00:00.000Z",
          "value_ref": "manifest"
        },
        "expected": {
          "accepted": false,
          "error_code": "forbidden"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.reject.unknown-root-field",
        "operation": "manifest_validate",
        "input": {
          "value_ref": "value-11"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.reject.unknown-action-field",
        "operation": "manifest_validate",
        "input": {
          "value_ref": "value-12"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.reject.local-write-stale",
        "operation": "manifest_validate",
        "input": {
          "value_ref": "value-13"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.reject.local-write-idempotency",
        "operation": "manifest_validate",
        "input": {
          "value_ref": "value-14"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.reject.protocol-mixed",
        "operation": "manifest_validate",
        "input": {
          "value_ref": "value-15"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.reject.csp-unsafe",
        "operation": "manifest_validate",
        "input": {
          "value_ref": "value-16"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.reject.event-remote-ref",
        "operation": "manifest_validate",
        "input": {
          "value_ref": "value-17"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.reject.event-schema-empty-node",
        "operation": "manifest_validate",
        "input": {
          "value_ref": "value-18"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.reject.event-schema-digest",
        "operation": "manifest_validate",
        "input": {
          "value_ref": "value-19"
        },
        "expected": {
          "accepted": false,
          "error_code": "integrity_error"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.reject.hook-missing-path",
        "operation": "manifest_validate",
        "input": {
          "value_ref": "value-20"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.reject.unregistered-extension",
        "operation": "manifest_validate",
        "input": {
          "value_ref": "value-21"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.reject.digest-mismatch",
        "operation": "manifest_validate",
        "input": {
          "value_ref": "value-22"
        },
        "expected": {
          "accepted": false,
          "error_code": "integrity_error"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.reject.namespace-not-owned",
        "operation": "manifest_validate",
        "input": {
          "registered_extension_namespaces": [],
          "namespace_ownerships": [
            {
              "namespace": "other.docs",
              "scope": "GLOBAL",
              "owner_publisher_id": "pub_other",
              "allowed_prefixes": [],
              "valid_until": "2027-01-01T00:00:00.000Z",
              "delegation_revision": "1"
            }
          ],
          "effective_now": "2026-11-23T10:00:00.000Z",
          "value_ref": "manifest"
        },
        "expected": {
          "accepted": false,
          "error_code": "forbidden"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.accept.optional-key-thumbprints",
        "operation": "manifest_validate",
        "input": {
          "value_ref": "value-23"
        },
        "expected": {
          "accepted": true,
          "error_code": null,
          "canonical_hex": "7b22616374696f6e73223a5b7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a637265617465222c22617070726f76616c5f74656d706c6174655f6964223a6e756c6c2c22617070726f76616c5f74656d706c6174655f7265766973696f6e223a6e756c6c2c226465636c617265645f63617465676f7279223a224c4f43414c5f5752495445222c226964656d706f74656e63795f7265717569726564223a747275652c226d61785f7374616c655f6d73223a36303030302c22726571756573745f736368656d61223a227368613235363a32323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232222c227265736f757263655f74797065223a2275726e3a6f6d6e693a7265736f757263653a61636d652e646f63733a646f63756d656e74222c22736964655f656666656374223a747275657d2c7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a64656c657465222c22617070726f76616c5f74656d706c6174655f6964223a6e756c6c2c22617070726f76616c5f74656d706c6174655f7265766973696f6e223a6e756c6c2c226465636c617265645f63617465676f7279223a224c4f43414c5f5752495445222c226964656d706f74656e63795f7265717569726564223a747275652c226d61785f7374616c655f6d73223a36303030302c22726571756573745f736368656d61223a227368613235363a33333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333222c227265736f757263655f74797065223a2275726e3a6f6d6e693a7265736f757263653a61636d652e646f63733a646f63756d656e74222c22736964655f656666656374223a747275657d2c7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a72656164222c22617070726f76616c5f74656d706c6174655f6964223a6e756c6c2c22617070726f76616c5f74656d706c6174655f7265766973696f6e223a6e756c6c2c226465636c617265645f63617465676f7279223a224c4f43414c5f52454144222c226964656d706f74656e63795f7265717569726564223a66616c73652c226d61785f7374616c655f6d73223a3330303030302c22726571756573745f736368656d61223a227368613235363a31313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131222c227265736f757263655f74797065223a2275726e3a6f6d6e693a7265736f757263653a61636d652e646f63733a646f63756d656e74222c22736964655f656666656374223a66616c73657d2c7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a726571756573742d617070726f76616c222c22617070726f76616c5f74656d706c6174655f6964223a6e756c6c2c22617070726f76616c5f74656d706c6174655f7265766973696f6e223a6e756c6c2c226465636c617265645f63617465676f7279223a2246524553485f53454e534954495645222c226964656d706f74656e63795f7265717569726564223a66616c73652c226d61785f7374616c655f6d73223a302c22726571756573745f736368656d61223a227368613235363a34343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434222c227265736f757263655f74797065223a2275726e3a6f6d6e693a7265736f757263653a61636d652e646f63733a646f63756d656e74222c22736964655f656666656374223a66616c73657d5d2c2261706973223a5b7b226170695f6964223a22646f63756d656e7473222c226170695f76657273696f6e223a22312e302e30222c22626173655f757269223a2268747470733a2f2f646f63732e6578616d706c652e636f6d222c226f7065726174696f6e73223a5b7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a72656164222c226d6574686f64223a22474554222c226f7065726174696f6e5f6964223a22726561645f646f63756d656e74222c2270617468223a222f646f63756d656e74732f7b646f63756d656e745f69647d227d5d2c2270726f746f636f6c223a2248545450227d5d2c22636f6e74726163745f76657273696f6e223a22312e30222c22637265617465645f6174223a22323032362d31312d32335431303a30303a30302e3030305a222c22656e7669726f6e6d656e745f62696e64696e6773223a5b7b22656e64706f696e745f616c6c6f776c697374223a5b2268747470733a2f2f6170692e6578616d706c652e636f6d225d2c22656e7669726f6e6d656e745f6964223a2270726f64222c2265787065637465645f636f6e6669675f646967657374223a227368613235363a35353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535222c226973737565725f616c6c6f776c697374223a5b2268747470733a2f2f6973737565722e6578616d706c652e636f6d225d7d5d2c226576656e7473223a5b7b226167677265676174655f74797065223a22646f63756d656e74222c22646174615f736368656d61223a7b22736368656d61223a7b226164646974696f6e616c50726f70657274696573223a66616c73652c2270726f70657274696573223a7b22646f63756d656e745f6964223a7b226d696e4c656e677468223a312c2274797065223a22737472696e67227d7d2c227265717569726564223a5b22646f63756d656e745f6964225d2c2274797065223a226f626a656374227d2c22736368656d615f646967657374223a227368613235363a64356239646666316464633563383161663965343965633032313038396664646163333733323836376536333136636332303061633934643137633830623864227d2c226576656e745f74797065223a22636f6d2e61636d652e646f63732e63726561746564227d5d2c22657874656e73696f6e73223a7b7d2c22686f6f6b73223a5b5d2c226d616e69666573745f7265766973696f6e223a2237222c226d6963726f66726f6e74656e6473223a5b7b2261727469666163745f646967657374223a227368613235363a36363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636222c2261727469666163745f7369676e617475726573223a5b2265794a68624763694f694a465a45525451534973496d4e76626e527959574e3058335a6c636e4e70623234694f6949784c6a41694c434a6b6157646c633352665a47397459576c75496a6f69623231756153356d623356755a474630615739754c6d317059334a765a6e4a76626e526c626d517459584a3061575a6859335175646a45694c434a72615751694f694a326157563358334e705a323568644856795a534973496e523563434936496d3974626d6b7462576c6a636d396d636d3975644756755a433168636e52705a6d466a644374716433516966512e6533302e4141225d2c22637370223a7b22636f6e6e6563745f737263223a5b2268747470733a2f2f6170692e6578616d706c652e636f6d225d2c22696d675f737263223a5b2268747470733a2f2f6170702e6578616d706c652e636f6d225d2c227363726970745f737263223a5b2268747470733a2f2f6170702e6578616d706c652e636f6d225d2c227374796c655f737263223a5b2268747470733a2f2f6170702e6578616d706c652e636f6d225d7d2c22656e7472795f757269223a2268747470733a2f2f6170702e6578616d706c652e636f6d2f76696577222c2272657175697265645f616374696f6e73223a5b2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a72656164225d2c227368656c6c5f6170695f72616e6765223a223e3d312e302e30203c322e302e30222c22766965775f6964223a22646f63756d656e74732d76696577227d5d2c226d696e5f7265616465725f6d696e6f72223a302c226d6f64756c655f6964223a22646f6373222c226d6f64756c655f6e616d657370616365223a22636f6d2e61636d652e646f6373222c226d6f64756c655f76657273696f6e223a22312e302e30222c227075626c69736865725f6964223a227075625f61636d65222c227265636f6e63696c696174696f6e223a7b226964656d706f74656e63795f73636f7065223a224d4f44554c45222c226d61785f636c6f636b5f736b65775f6d73223a33303030307d2c2272657175697265645f6361706162696c6974696573223a5b2275726e3a6f6d6e693a6361706162696c6974793a666f756e646174696f6e3a617070726f76616c2e6772616e74225d2c2272657175697265645f6665617475726573223a5b22617070726f76616c2d6772616e742d7631222c227265736f757263652d696e7374616e63652d6469676573742d7631225d2c227265736f7572636573223a5b7b2261747472696275746573223a5b7b226e616d65223a22646f63756d656e745f6964222c227265717569726564223a747275652c2273656e736974697665223a66616c73652c2274797065223a22535452494e47227d5d2c22646174615f73636f70655f6665617475726573223a5b22646f63756d656e745f6964225d2c22646973706c61795f6e616d65223a22446f63756d656e74222c227265736f757263655f74797065223a2275726e3a6f6d6e693a7265736f757263653a61636d652e646f63733a646f63756d656e74227d5d2c22736368656d61223a226f6d6e692e666f756e646174696f6e2e6d616e69666573742e7631222c2273646b5f726571756972656d656e7473223a5b7b226c616e6775616765223a22505954484f4e222c226d696e5f636f6e74726163745f6d616a6f72223a312c226d696e5f636f6e74726163745f6d696e6f72223a302c227061636b6167655f6e616d65223a22666f756e646174696f6e2d73646b222c227061636b6167655f76657273696f6e223a223e3d312e302e30203c322e302e30227d5d2c2275736167655f6d6574657273223a5b7b226167677265676174696f6e223a2253554d222c22636f7272656374696f6e5f706f6c696379223a22524556455253414c5f41444a5553544d454e545f5631222c2264696d656e73696f6e73223a5b5d2c226d65746572223a2275726e3a6f6d6e693a6d657465723a61636d652e646f63733a646f63756d656e742e7265616473222c22756e6974223a22636f756e74222c2276616c75655f74797065223a22494e5445474552227d5d2c22776f726b6c6f6164223a7b2264656661756c745f61756469656e636573223a5b2268747470733a2f2f6170692e6578616d706c652e636f6d225d2c22697373756572223a2268747470733a2f2f6973737565722e6578616d706c652e636f6d222c22776f726b6c6f61645f6964223a22776c5f646f6373227d7d",
          "digest": "sha256:677b00c5f531af5435f85cc93a40f826fabe32b8b0be8001b4516ac5fa029c69"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.reject.duplicate-key-thumbprints",
        "operation": "manifest_validate",
        "input": {
          "value_ref": "value-24"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.reject.created-at-non-utc",
        "operation": "manifest_validate",
        "input": {
          "value_ref": "value-25"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.reject.created-at-no-milliseconds",
        "operation": "manifest_validate",
        "input": {
          "value_ref": "value-26"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.reject.created-at-four-milliseconds",
        "operation": "manifest_validate",
        "input": {
          "value_ref": "value-27"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.reject.created-at-year-zero",
        "operation": "manifest_validate",
        "input": {
          "value_ref": "value-28"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.accept.registered-crit-b64",
        "operation": "manifest_validate",
        "input": {
          "value_ref": "value-29"
        },
        "expected": {
          "accepted": true,
          "error_code": null,
          "canonical_hex": "7b22616374696f6e73223a5b7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a637265617465222c22617070726f76616c5f74656d706c6174655f6964223a6e756c6c2c22617070726f76616c5f74656d706c6174655f7265766973696f6e223a6e756c6c2c226465636c617265645f63617465676f7279223a224c4f43414c5f5752495445222c226964656d706f74656e63795f7265717569726564223a747275652c226d61785f7374616c655f6d73223a36303030302c22726571756573745f736368656d61223a227368613235363a32323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232222c227265736f757263655f74797065223a2275726e3a6f6d6e693a7265736f757263653a61636d652e646f63733a646f63756d656e74222c22736964655f656666656374223a747275657d2c7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a64656c657465222c22617070726f76616c5f74656d706c6174655f6964223a6e756c6c2c22617070726f76616c5f74656d706c6174655f7265766973696f6e223a6e756c6c2c226465636c617265645f63617465676f7279223a224c4f43414c5f5752495445222c226964656d706f74656e63795f7265717569726564223a747275652c226d61785f7374616c655f6d73223a36303030302c22726571756573745f736368656d61223a227368613235363a33333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333222c227265736f757263655f74797065223a2275726e3a6f6d6e693a7265736f757263653a61636d652e646f63733a646f63756d656e74222c22736964655f656666656374223a747275657d2c7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a72656164222c22617070726f76616c5f74656d706c6174655f6964223a6e756c6c2c22617070726f76616c5f74656d706c6174655f7265766973696f6e223a6e756c6c2c226465636c617265645f63617465676f7279223a224c4f43414c5f52454144222c226964656d706f74656e63795f7265717569726564223a66616c73652c226d61785f7374616c655f6d73223a3330303030302c22726571756573745f736368656d61223a227368613235363a31313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131222c227265736f757263655f74797065223a2275726e3a6f6d6e693a7265736f757263653a61636d652e646f63733a646f63756d656e74222c22736964655f656666656374223a66616c73657d2c7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a726571756573742d617070726f76616c222c22617070726f76616c5f74656d706c6174655f6964223a6e756c6c2c22617070726f76616c5f74656d706c6174655f7265766973696f6e223a6e756c6c2c226465636c617265645f63617465676f7279223a2246524553485f53454e534954495645222c226964656d706f74656e63795f7265717569726564223a66616c73652c226d61785f7374616c655f6d73223a302c22726571756573745f736368656d61223a227368613235363a34343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434222c227265736f757263655f74797065223a2275726e3a6f6d6e693a7265736f757263653a61636d652e646f63733a646f63756d656e74222c22736964655f656666656374223a66616c73657d5d2c2261706973223a5b7b226170695f6964223a22646f63756d656e7473222c226170695f76657273696f6e223a22312e302e30222c22626173655f757269223a2268747470733a2f2f646f63732e6578616d706c652e636f6d222c226f7065726174696f6e73223a5b7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a72656164222c226d6574686f64223a22474554222c226f7065726174696f6e5f6964223a22726561645f646f63756d656e74222c2270617468223a222f646f63756d656e74732f7b646f63756d656e745f69647d227d5d2c2270726f746f636f6c223a2248545450227d5d2c22636f6e74726163745f76657273696f6e223a22312e30222c22637265617465645f6174223a22323032362d31312d32335431303a30303a30302e3030305a222c22656e7669726f6e6d656e745f62696e64696e6773223a5b7b22656e64706f696e745f616c6c6f776c697374223a5b2268747470733a2f2f6170692e6578616d706c652e636f6d225d2c22656e7669726f6e6d656e745f6964223a2270726f64222c2265787065637465645f636f6e6669675f646967657374223a227368613235363a35353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535222c226973737565725f616c6c6f776c697374223a5b2268747470733a2f2f6973737565722e6578616d706c652e636f6d225d7d5d2c226576656e7473223a5b7b226167677265676174655f74797065223a22646f63756d656e74222c22646174615f736368656d61223a7b22736368656d61223a7b226164646974696f6e616c50726f70657274696573223a66616c73652c2270726f70657274696573223a7b22646f63756d656e745f6964223a7b226d696e4c656e677468223a312c2274797065223a22737472696e67227d7d2c227265717569726564223a5b22646f63756d656e745f6964225d2c2274797065223a226f626a656374227d2c22736368656d615f646967657374223a227368613235363a64356239646666316464633563383161663965343965633032313038396664646163333733323836376536333136636332303061633934643137633830623864227d2c226576656e745f74797065223a22636f6d2e61636d652e646f63732e63726561746564227d5d2c22657874656e73696f6e73223a7b7d2c22686f6f6b73223a5b5d2c226d616e69666573745f7265766973696f6e223a2237222c226d6963726f66726f6e74656e6473223a5b7b2261727469666163745f646967657374223a227368613235363a36363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636222c2261727469666163745f7369676e617475726573223a5b2265794a68624763694f694a465a45525451534973496d4e76626e527959574e3058335a6c636e4e70623234694f6949784c6a41694c434a6b6157646c633352665a47397459576c75496a6f69623231756153356d623356755a474630615739754c6d317059334a765a6e4a76626e526c626d517459584a3061575a6859335175646a45694c434a72615751694f694a326157563358334e705a323568644856795a534973496e523563434936496d3974626d6b7462576c6a636d396d636d3975644756755a433168636e52705a6d466a644374716433516966512e6533302e4141225d2c22637370223a7b22636f6e6e6563745f737263223a5b2268747470733a2f2f6170692e6578616d706c652e636f6d225d2c22696d675f737263223a5b2268747470733a2f2f6170702e6578616d706c652e636f6d225d2c227363726970745f737263223a5b2268747470733a2f2f6170702e6578616d706c652e636f6d225d2c227374796c655f737263223a5b2268747470733a2f2f6170702e6578616d706c652e636f6d225d7d2c22656e7472795f757269223a2268747470733a2f2f6170702e6578616d706c652e636f6d2f76696577222c2272657175697265645f616374696f6e73223a5b2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a72656164225d2c227368656c6c5f6170695f72616e6765223a223e3d312e302e30203c322e302e30222c22766965775f6964223a22646f63756d656e74732d76696577227d5d2c226d696e5f7265616465725f6d696e6f72223a302c226d6f64756c655f6964223a22646f6373222c226d6f64756c655f6e616d657370616365223a22636f6d2e61636d652e646f6373222c226d6f64756c655f76657273696f6e223a22312e302e30222c227075626c69736865725f6964223a227075625f61636d65222c227265636f6e63696c696174696f6e223a7b226964656d706f74656e63795f73636f7065223a224d4f44554c45222c226d61785f636c6f636b5f736b65775f6d73223a33303030307d2c2272657175697265645f6361706162696c6974696573223a5b2275726e3a6f6d6e693a6361706162696c6974793a666f756e646174696f6e3a617070726f76616c2e6772616e74225d2c2272657175697265645f6665617475726573223a5b22617070726f76616c2d6772616e742d7631222c227265736f757263652d696e7374616e63652d6469676573742d7631225d2c227265736f7572636573223a5b7b2261747472696275746573223a5b7b226e616d65223a22646f63756d656e745f6964222c227265717569726564223a747275652c2273656e736974697665223a66616c73652c2274797065223a22535452494e47227d5d2c22646174615f73636f70655f6665617475726573223a5b22646f63756d656e745f6964225d2c22646973706c61795f6e616d65223a22446f63756d656e74222c227265736f757263655f74797065223a2275726e3a6f6d6e693a7265736f757263653a61636d652e646f63733a646f63756d656e74227d5d2c22736368656d61223a226f6d6e692e666f756e646174696f6e2e6d616e69666573742e7631222c2273646b5f726571756972656d656e7473223a5b7b226c616e6775616765223a22505954484f4e222c226d696e5f636f6e74726163745f6d616a6f72223a312c226d696e5f636f6e74726163745f6d696e6f72223a302c227061636b6167655f6e616d65223a22666f756e646174696f6e2d73646b222c227061636b6167655f76657273696f6e223a223e3d312e302e30203c322e302e30227d5d2c2275736167655f6d6574657273223a5b7b226167677265676174696f6e223a2253554d222c22636f7272656374696f6e5f706f6c696379223a22524556455253414c5f41444a5553544d454e545f5631222c2264696d656e73696f6e73223a5b5d2c226d65746572223a2275726e3a6f6d6e693a6d657465723a61636d652e646f63733a646f63756d656e742e7265616473222c22756e6974223a22636f756e74222c2276616c75655f74797065223a22494e5445474552227d5d2c22776f726b6c6f6164223a7b2264656661756c745f61756469656e636573223a5b2268747470733a2f2f6170692e6578616d706c652e636f6d225d2c22697373756572223a2268747470733a2f2f6973737565722e6578616d706c652e636f6d222c226b65795f7468756d627072696e7473223a5b227468756d625f6578616d706c65225d2c22776f726b6c6f61645f6964223a22776c5f646f6373227d7d",
          "digest": "sha256:f18c0a30ff4bfe4ee3260c6cb5bab4bbcae43c60451bbb58933052a2f321d12c"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.reject.b64-false",
        "operation": "manifest_validate",
        "input": {
          "value_ref": "value-30"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.reject.unknown-crit",
        "operation": "manifest_validate",
        "input": {
          "value_ref": "value-31"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "microfrontend.accept.registered-crit-b64",
        "operation": "manifest_validate",
        "input": {
          "value_ref": "value-32"
        },
        "expected": {
          "accepted": true,
          "error_code": null,
          "canonical_hex": "7b22616374696f6e73223a5b7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a637265617465222c22617070726f76616c5f74656d706c6174655f6964223a6e756c6c2c22617070726f76616c5f74656d706c6174655f7265766973696f6e223a6e756c6c2c226465636c617265645f63617465676f7279223a224c4f43414c5f5752495445222c226964656d706f74656e63795f7265717569726564223a747275652c226d61785f7374616c655f6d73223a36303030302c22726571756573745f736368656d61223a227368613235363a32323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232222c227265736f757263655f74797065223a2275726e3a6f6d6e693a7265736f757263653a61636d652e646f63733a646f63756d656e74222c22736964655f656666656374223a747275657d2c7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a64656c657465222c22617070726f76616c5f74656d706c6174655f6964223a6e756c6c2c22617070726f76616c5f74656d706c6174655f7265766973696f6e223a6e756c6c2c226465636c617265645f63617465676f7279223a224c4f43414c5f5752495445222c226964656d706f74656e63795f7265717569726564223a747275652c226d61785f7374616c655f6d73223a36303030302c22726571756573745f736368656d61223a227368613235363a33333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333222c227265736f757263655f74797065223a2275726e3a6f6d6e693a7265736f757263653a61636d652e646f63733a646f63756d656e74222c22736964655f656666656374223a747275657d2c7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a72656164222c22617070726f76616c5f74656d706c6174655f6964223a6e756c6c2c22617070726f76616c5f74656d706c6174655f7265766973696f6e223a6e756c6c2c226465636c617265645f63617465676f7279223a224c4f43414c5f52454144222c226964656d706f74656e63795f7265717569726564223a66616c73652c226d61785f7374616c655f6d73223a3330303030302c22726571756573745f736368656d61223a227368613235363a31313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131313131222c227265736f757263655f74797065223a2275726e3a6f6d6e693a7265736f757263653a61636d652e646f63733a646f63756d656e74222c22736964655f656666656374223a66616c73657d2c7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a726571756573742d617070726f76616c222c22617070726f76616c5f74656d706c6174655f6964223a6e756c6c2c22617070726f76616c5f74656d706c6174655f7265766973696f6e223a6e756c6c2c226465636c617265645f63617465676f7279223a2246524553485f53454e534954495645222c226964656d706f74656e63795f7265717569726564223a66616c73652c226d61785f7374616c655f6d73223a302c22726571756573745f736368656d61223a227368613235363a34343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434343434222c227265736f757263655f74797065223a2275726e3a6f6d6e693a7265736f757263653a61636d652e646f63733a646f63756d656e74222c22736964655f656666656374223a66616c73657d5d2c2261706973223a5b7b226170695f6964223a22646f63756d656e7473222c226170695f76657273696f6e223a22312e302e30222c22626173655f757269223a2268747470733a2f2f646f63732e6578616d706c652e636f6d222c226f7065726174696f6e73223a5b7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a72656164222c226d6574686f64223a22474554222c226f7065726174696f6e5f6964223a22726561645f646f63756d656e74222c2270617468223a222f646f63756d656e74732f7b646f63756d656e745f69647d227d5d2c2270726f746f636f6c223a2248545450227d5d2c22636f6e74726163745f76657273696f6e223a22312e30222c22637265617465645f6174223a22323032362d31312d32335431303a30303a30302e3030305a222c22656e7669726f6e6d656e745f62696e64696e6773223a5b7b22656e64706f696e745f616c6c6f776c697374223a5b2268747470733a2f2f6170692e6578616d706c652e636f6d225d2c22656e7669726f6e6d656e745f6964223a2270726f64222c2265787065637465645f636f6e6669675f646967657374223a227368613235363a35353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535353535222c226973737565725f616c6c6f776c697374223a5b2268747470733a2f2f6973737565722e6578616d706c652e636f6d225d7d5d2c226576656e7473223a5b7b226167677265676174655f74797065223a22646f63756d656e74222c22646174615f736368656d61223a7b22736368656d61223a7b226164646974696f6e616c50726f70657274696573223a66616c73652c2270726f70657274696573223a7b22646f63756d656e745f6964223a7b226d696e4c656e677468223a312c2274797065223a22737472696e67227d7d2c227265717569726564223a5b22646f63756d656e745f6964225d2c2274797065223a226f626a656374227d2c22736368656d615f646967657374223a227368613235363a64356239646666316464633563383161663965343965633032313038396664646163333733323836376536333136636332303061633934643137633830623864227d2c226576656e745f74797065223a22636f6d2e61636d652e646f63732e63726561746564227d5d2c22657874656e73696f6e73223a7b7d2c22686f6f6b73223a5b5d2c226d616e69666573745f7265766973696f6e223a2237222c226d6963726f66726f6e74656e6473223a5b7b2261727469666163745f646967657374223a227368613235363a36363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636222c2261727469666163745f7369676e617475726573223a5b2265794a68624763694f694a465a45525451534973496d49324e43493664484a315a5377695932397564484a6859335266646d567963326c7662694936496a45754d434973496d4e79615851694f6c7369596a5930496c3073496d52705a32567a6446396b62323168615734694f694a76625735704c6d5a766457356b595852706232347562576c6a636d396d636d3975644756755a433168636e52705a6d466a644335324d534973496d74705a434936496e5a705a58646663326c6e626d463064584a6c4969776964486c77496a6f69623231756153317461574e7962325a79623235305a57356b4c57467964476c6d59574e304b32703364434a392e6533302e4141225d2c22637370223a7b22636f6e6e6563745f737263223a5b2268747470733a2f2f6170692e6578616d706c652e636f6d225d2c22696d675f737263223a5b2268747470733a2f2f6170702e6578616d706c652e636f6d225d2c227363726970745f737263223a5b2268747470733a2f2f6170702e6578616d706c652e636f6d225d2c227374796c655f737263223a5b2268747470733a2f2f6170702e6578616d706c652e636f6d225d7d2c22656e7472795f757269223a2268747470733a2f2f6170702e6578616d706c652e636f6d2f76696577222c2272657175697265645f616374696f6e73223a5b2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a72656164225d2c227368656c6c5f6170695f72616e6765223a223e3d312e302e30203c322e302e30222c22766965775f6964223a22646f63756d656e74732d76696577227d5d2c226d696e5f7265616465725f6d696e6f72223a302c226d6f64756c655f6964223a22646f6373222c226d6f64756c655f6e616d657370616365223a22636f6d2e61636d652e646f6373222c226d6f64756c655f76657273696f6e223a22312e302e30222c227075626c69736865725f6964223a227075625f61636d65222c227265636f6e63696c696174696f6e223a7b226964656d706f74656e63795f73636f7065223a224d4f44554c45222c226d61785f636c6f636b5f736b65775f6d73223a33303030307d2c2272657175697265645f6361706162696c6974696573223a5b2275726e3a6f6d6e693a6361706162696c6974793a666f756e646174696f6e3a617070726f76616c2e6772616e74225d2c2272657175697265645f6665617475726573223a5b22617070726f76616c2d6772616e742d7631222c227265736f757263652d696e7374616e63652d6469676573742d7631225d2c227265736f7572636573223a5b7b2261747472696275746573223a5b7b226e616d65223a22646f63756d656e745f6964222c227265717569726564223a747275652c2273656e736974697665223a66616c73652c2274797065223a22535452494e47227d5d2c22646174615f73636f70655f6665617475726573223a5b22646f63756d656e745f6964225d2c22646973706c61795f6e616d65223a22446f63756d656e74222c227265736f757263655f74797065223a2275726e3a6f6d6e693a7265736f757263653a61636d652e646f63733a646f63756d656e74227d5d2c22736368656d61223a226f6d6e692e666f756e646174696f6e2e6d616e69666573742e7631222c2273646b5f726571756972656d656e7473223a5b7b226c616e6775616765223a22505954484f4e222c226d696e5f636f6e74726163745f6d616a6f72223a312c226d696e5f636f6e74726163745f6d696e6f72223a302c227061636b6167655f6e616d65223a22666f756e646174696f6e2d73646b222c227061636b6167655f76657273696f6e223a223e3d312e302e30203c322e302e30227d5d2c2275736167655f6d6574657273223a5b7b226167677265676174696f6e223a2253554d222c22636f7272656374696f6e5f706f6c696379223a22524556455253414c5f41444a5553544d454e545f5631222c2264696d656e73696f6e73223a5b5d2c226d65746572223a2275726e3a6f6d6e693a6d657465723a61636d652e646f63733a646f63756d656e742e7265616473222c22756e6974223a22636f756e74222c2276616c75655f74797065223a22494e5445474552227d5d2c22776f726b6c6f6164223a7b2264656661756c745f61756469656e636573223a5b2268747470733a2f2f6170692e6578616d706c652e636f6d225d2c22697373756572223a2268747470733a2f2f6973737565722e6578616d706c652e636f6d222c226b65795f7468756d627072696e7473223a5b227468756d625f6578616d706c65225d2c22776f726b6c6f61645f6964223a22776c5f646f6373227d7d",
          "digest": "sha256:f66d42b2ee7123932c4c5fc37c5858b0c7495a3b59915f41c30b0b8436b95a2a"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "microfrontend.reject.b64-false",
        "operation": "manifest_validate",
        "input": {
          "value_ref": "value-33"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "microfrontend.reject.unknown-crit",
        "operation": "manifest_validate",
        "input": {
          "value_ref": "value-34"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.reject.foreign-event-namespace",
        "operation": "manifest_validate",
        "input": {
          "value_ref": "value-35"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.reject.event-schema-open-object",
        "operation": "manifest_validate",
        "input": {
          "value_ref": "value-36"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.reject.event-schema-required-missing",
        "operation": "manifest_validate",
        "input": {
          "value_ref": "value-37"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.reject.data-scope-unknown-feature",
        "operation": "manifest_validate",
        "input": {
          "value_ref": "value-38"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.reject.conflicting-approval-hooks",
        "operation": "manifest_validate",
        "input": {
          "value_ref": "value-39"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.reject.foundation-delete-risk",
        "operation": "manifest_validate",
        "input": {
          "value_ref": "value-40"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.reject.foundation-manage-risk",
        "operation": "manifest_validate",
        "input": {
          "value_ref": "value-41"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.reject.foundation-execute-risk",
        "operation": "manifest_validate",
        "input": {
          "value_ref": "value-42"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.reject.duplicate-signature-kid",
        "operation": "manifest_validate",
        "input": {
          "value_ref": "value-43"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.reject.microfrontend-duplicate-signature-kid",
        "operation": "manifest_validate",
        "input": {
          "value_ref": "value-44"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.submission.accept",
        "operation": "manifest_submission",
        "input": {
          "existing": [],
          "value_ref": "manifest"
        },
        "expected": {
          "accepted": true,
          "error_code": null,
          "status": "ACCEPTED"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.submission.idempotent",
        "operation": "manifest_submission",
        "input": {
          "existing": [
            {
              "schema": "omni.foundation.manifest.v1",
              "contract_version": "1.0",
              "required_features": [
                "approval-grant-v1",
                "resource-instance-digest-v1"
              ],
              "min_reader_minor": 0,
              "publisher_id": "pub_acme",
              "module_id": "docs",
              "module_namespace": "com.acme.docs",
              "module_version": "1.0.0",
              "manifest_revision": "7",
              "created_at": "2026-11-23T10:00:00.000Z",
              "workload": {
                "workload_id": "wl_docs",
                "issuer": "https://issuer.example.com",
                "default_audiences": [
                  "https://api.example.com"
                ],
                "key_thumbprints": [
                  "thumb_example"
                ]
              },
              "apis": [
                {
                  "api_id": "documents",
                  "api_version": "1.0.0",
                  "protocol": "HTTP",
                  "base_uri": "https://docs.example.com",
                  "operations": [
                    {
                      "operation_id": "read_document",
                      "action": "urn:omni:action:acme.docs:read",
                      "method": "GET",
                      "path": "/documents/{document_id}"
                    }
                  ]
                }
              ],
              "sdk_requirements": [
                {
                  "language": "PYTHON",
                  "package_name": "foundation-sdk",
                  "package_version": ">=1.0.0 <2.0.0",
                  "min_contract_major": 1,
                  "min_contract_minor": 0
                }
              ],
              "required_capabilities": [
                "urn:omni:capability:foundation:approval.grant"
              ],
              "resources": [
                {
                  "resource_type": "urn:omni:resource:acme.docs:document",
                  "display_name": "Document",
                  "attributes": [
                    {
                      "name": "document_id",
                      "type": "STRING",
                      "required": true,
                      "sensitive": false
                    }
                  ],
                  "data_scope_features": [
                    "document_id"
                  ]
                }
              ],
              "actions": [
                {
                  "action": "urn:omni:action:acme.docs:read",
                  "resource_type": "urn:omni:resource:acme.docs:document",
                  "declared_category": "LOCAL_READ",
                  "side_effect": false,
                  "max_stale_ms": 300000,
                  "approval_template_id": null,
                  "approval_template_revision": null,
                  "idempotency_required": false,
                  "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
                },
                {
                  "action": "urn:omni:action:acme.docs:create",
                  "resource_type": "urn:omni:resource:acme.docs:document",
                  "declared_category": "LOCAL_WRITE",
                  "side_effect": true,
                  "max_stale_ms": 60000,
                  "approval_template_id": null,
                  "approval_template_revision": null,
                  "idempotency_required": true,
                  "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
                },
                {
                  "action": "urn:omni:action:acme.docs:delete",
                  "resource_type": "urn:omni:resource:acme.docs:document",
                  "declared_category": "LOCAL_WRITE",
                  "side_effect": true,
                  "max_stale_ms": 60000,
                  "approval_template_id": null,
                  "approval_template_revision": null,
                  "idempotency_required": true,
                  "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
                },
                {
                  "action": "urn:omni:action:acme.docs:request-approval",
                  "resource_type": "urn:omni:resource:acme.docs:document",
                  "declared_category": "FRESH_SENSITIVE",
                  "side_effect": false,
                  "max_stale_ms": 0,
                  "approval_template_id": null,
                  "approval_template_revision": null,
                  "idempotency_required": false,
                  "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
                }
              ],
              "hooks": [],
              "microfrontends": [
                {
                  "view_id": "documents-view",
                  "entry_uri": "https://app.example.com/view",
                  "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
                  "artifact_signatures": [
                    "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
                  ],
                  "required_actions": [
                    "urn:omni:action:acme.docs:read"
                  ],
                  "shell_api_range": ">=1.0.0 <2.0.0",
                  "csp": {
                    "script_src": [
                      "https://app.example.com"
                    ],
                    "style_src": [
                      "https://app.example.com"
                    ],
                    "connect_src": [
                      "https://api.example.com"
                    ],
                    "img_src": [
                      "https://app.example.com"
                    ]
                  }
                }
              ],
              "events": [
                {
                  "event_type": "com.acme.docs.created",
                  "data_schema": {
                    "schema": {
                      "type": "object",
                      "additionalProperties": false,
                      "required": [
                        "document_id"
                      ],
                      "properties": {
                        "document_id": {
                          "type": "string",
                          "minLength": 1
                        }
                      }
                    },
                    "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
                  },
                  "aggregate_type": "document"
                }
              ],
              "usage_meters": [
                {
                  "meter": "urn:omni:meter:acme.docs:document.reads",
                  "unit": "count",
                  "value_type": "INTEGER",
                  "aggregation": "SUM",
                  "correction_policy": "REVERSAL_ADJUSTMENT_V1",
                  "dimensions": []
                }
              ],
              "environment_bindings": [
                {
                  "environment_id": "prod",
                  "issuer_allowlist": [
                    "https://issuer.example.com"
                  ],
                  "endpoint_allowlist": [
                    "https://api.example.com"
                  ],
                  "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
                }
              ],
              "reconciliation": {
                "idempotency_scope": "MODULE",
                "max_clock_skew_ms": 30000
              },
              "extensions": {},
              "signatures": [
                "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
              ],
              "manifest_digest": "sha256:f18c0a30ff4bfe4ee3260c6cb5bab4bbcae43c60451bbb58933052a2f321d12c"
            }
          ],
          "value_ref": "manifest"
        },
        "expected": {
          "accepted": true,
          "error_code": null,
          "status": "IDEMPOTENT"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.submission.new-revision",
        "operation": "manifest_submission",
        "input": {
          "existing": [
            {
              "schema": "omni.foundation.manifest.v1",
              "contract_version": "1.0",
              "required_features": [
                "approval-grant-v1",
                "resource-instance-digest-v1"
              ],
              "min_reader_minor": 0,
              "publisher_id": "pub_acme",
              "module_id": "docs",
              "module_namespace": "com.acme.docs",
              "module_version": "1.0.0",
              "manifest_revision": "7",
              "created_at": "2026-11-23T10:00:00.000Z",
              "workload": {
                "workload_id": "wl_docs",
                "issuer": "https://issuer.example.com",
                "default_audiences": [
                  "https://api.example.com"
                ],
                "key_thumbprints": [
                  "thumb_example"
                ]
              },
              "apis": [
                {
                  "api_id": "documents",
                  "api_version": "1.0.0",
                  "protocol": "HTTP",
                  "base_uri": "https://docs.example.com",
                  "operations": [
                    {
                      "operation_id": "read_document",
                      "action": "urn:omni:action:acme.docs:read",
                      "method": "GET",
                      "path": "/documents/{document_id}"
                    }
                  ]
                }
              ],
              "sdk_requirements": [
                {
                  "language": "PYTHON",
                  "package_name": "foundation-sdk",
                  "package_version": ">=1.0.0 <2.0.0",
                  "min_contract_major": 1,
                  "min_contract_minor": 0
                }
              ],
              "required_capabilities": [
                "urn:omni:capability:foundation:approval.grant"
              ],
              "resources": [
                {
                  "resource_type": "urn:omni:resource:acme.docs:document",
                  "display_name": "Document",
                  "attributes": [
                    {
                      "name": "document_id",
                      "type": "STRING",
                      "required": true,
                      "sensitive": false
                    }
                  ],
                  "data_scope_features": [
                    "document_id"
                  ]
                }
              ],
              "actions": [
                {
                  "action": "urn:omni:action:acme.docs:read",
                  "resource_type": "urn:omni:resource:acme.docs:document",
                  "declared_category": "LOCAL_READ",
                  "side_effect": false,
                  "max_stale_ms": 300000,
                  "approval_template_id": null,
                  "approval_template_revision": null,
                  "idempotency_required": false,
                  "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
                },
                {
                  "action": "urn:omni:action:acme.docs:create",
                  "resource_type": "urn:omni:resource:acme.docs:document",
                  "declared_category": "LOCAL_WRITE",
                  "side_effect": true,
                  "max_stale_ms": 60000,
                  "approval_template_id": null,
                  "approval_template_revision": null,
                  "idempotency_required": true,
                  "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
                },
                {
                  "action": "urn:omni:action:acme.docs:delete",
                  "resource_type": "urn:omni:resource:acme.docs:document",
                  "declared_category": "LOCAL_WRITE",
                  "side_effect": true,
                  "max_stale_ms": 60000,
                  "approval_template_id": null,
                  "approval_template_revision": null,
                  "idempotency_required": true,
                  "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
                },
                {
                  "action": "urn:omni:action:acme.docs:request-approval",
                  "resource_type": "urn:omni:resource:acme.docs:document",
                  "declared_category": "FRESH_SENSITIVE",
                  "side_effect": false,
                  "max_stale_ms": 0,
                  "approval_template_id": null,
                  "approval_template_revision": null,
                  "idempotency_required": false,
                  "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
                }
              ],
              "hooks": [],
              "microfrontends": [
                {
                  "view_id": "documents-view",
                  "entry_uri": "https://app.example.com/view",
                  "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
                  "artifact_signatures": [
                    "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
                  ],
                  "required_actions": [
                    "urn:omni:action:acme.docs:read"
                  ],
                  "shell_api_range": ">=1.0.0 <2.0.0",
                  "csp": {
                    "script_src": [
                      "https://app.example.com"
                    ],
                    "style_src": [
                      "https://app.example.com"
                    ],
                    "connect_src": [
                      "https://api.example.com"
                    ],
                    "img_src": [
                      "https://app.example.com"
                    ]
                  }
                }
              ],
              "events": [
                {
                  "event_type": "com.acme.docs.created",
                  "data_schema": {
                    "schema": {
                      "type": "object",
                      "additionalProperties": false,
                      "required": [
                        "document_id"
                      ],
                      "properties": {
                        "document_id": {
                          "type": "string",
                          "minLength": 1
                        }
                      }
                    },
                    "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
                  },
                  "aggregate_type": "document"
                }
              ],
              "usage_meters": [
                {
                  "meter": "urn:omni:meter:acme.docs:document.reads",
                  "unit": "count",
                  "value_type": "INTEGER",
                  "aggregation": "SUM",
                  "correction_policy": "REVERSAL_ADJUSTMENT_V1",
                  "dimensions": []
                }
              ],
              "environment_bindings": [
                {
                  "environment_id": "prod",
                  "issuer_allowlist": [
                    "https://issuer.example.com"
                  ],
                  "endpoint_allowlist": [
                    "https://api.example.com"
                  ],
                  "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
                }
              ],
              "reconciliation": {
                "idempotency_scope": "MODULE",
                "max_clock_skew_ms": 30000
              },
              "extensions": {},
              "signatures": [
                "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
              ],
              "manifest_digest": "sha256:f18c0a30ff4bfe4ee3260c6cb5bab4bbcae43c60451bbb58933052a2f321d12c"
            }
          ],
          "value_ref": "value-45"
        },
        "expected": {
          "accepted": true,
          "error_code": null,
          "status": "ACCEPTED"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.submission.revision-conflict",
        "operation": "manifest_submission",
        "input": {
          "existing": [
            {
              "schema": "omni.foundation.manifest.v1",
              "contract_version": "1.0",
              "required_features": [
                "approval-grant-v1",
                "resource-instance-digest-v1"
              ],
              "min_reader_minor": 0,
              "publisher_id": "pub_acme",
              "module_id": "docs",
              "module_namespace": "com.acme.docs",
              "module_version": "1.0.1",
              "manifest_revision": "7",
              "created_at": "2026-11-23T10:00:00.000Z",
              "workload": {
                "workload_id": "wl_docs",
                "issuer": "https://issuer.example.com",
                "default_audiences": [
                  "https://api.example.com"
                ],
                "key_thumbprints": [
                  "thumb_example"
                ]
              },
              "apis": [
                {
                  "api_id": "documents",
                  "api_version": "1.0.0",
                  "protocol": "HTTP",
                  "base_uri": "https://docs.example.com",
                  "operations": [
                    {
                      "operation_id": "read_document",
                      "action": "urn:omni:action:acme.docs:read",
                      "method": "GET",
                      "path": "/documents/{document_id}"
                    }
                  ]
                }
              ],
              "sdk_requirements": [
                {
                  "language": "PYTHON",
                  "package_name": "foundation-sdk",
                  "package_version": ">=1.0.0 <2.0.0",
                  "min_contract_major": 1,
                  "min_contract_minor": 0
                }
              ],
              "required_capabilities": [
                "urn:omni:capability:foundation:approval.grant"
              ],
              "resources": [
                {
                  "resource_type": "urn:omni:resource:acme.docs:document",
                  "display_name": "Document",
                  "attributes": [
                    {
                      "name": "document_id",
                      "type": "STRING",
                      "required": true,
                      "sensitive": false
                    }
                  ],
                  "data_scope_features": [
                    "document_id"
                  ]
                }
              ],
              "actions": [
                {
                  "action": "urn:omni:action:acme.docs:read",
                  "resource_type": "urn:omni:resource:acme.docs:document",
                  "declared_category": "LOCAL_READ",
                  "side_effect": false,
                  "max_stale_ms": 300000,
                  "approval_template_id": null,
                  "approval_template_revision": null,
                  "idempotency_required": false,
                  "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
                },
                {
                  "action": "urn:omni:action:acme.docs:create",
                  "resource_type": "urn:omni:resource:acme.docs:document",
                  "declared_category": "LOCAL_WRITE",
                  "side_effect": true,
                  "max_stale_ms": 60000,
                  "approval_template_id": null,
                  "approval_template_revision": null,
                  "idempotency_required": true,
                  "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
                },
                {
                  "action": "urn:omni:action:acme.docs:delete",
                  "resource_type": "urn:omni:resource:acme.docs:document",
                  "declared_category": "LOCAL_WRITE",
                  "side_effect": true,
                  "max_stale_ms": 60000,
                  "approval_template_id": null,
                  "approval_template_revision": null,
                  "idempotency_required": true,
                  "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
                },
                {
                  "action": "urn:omni:action:acme.docs:request-approval",
                  "resource_type": "urn:omni:resource:acme.docs:document",
                  "declared_category": "FRESH_SENSITIVE",
                  "side_effect": false,
                  "max_stale_ms": 0,
                  "approval_template_id": null,
                  "approval_template_revision": null,
                  "idempotency_required": false,
                  "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
                }
              ],
              "hooks": [],
              "microfrontends": [
                {
                  "view_id": "documents-view",
                  "entry_uri": "https://app.example.com/view",
                  "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
                  "artifact_signatures": [
                    "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
                  ],
                  "required_actions": [
                    "urn:omni:action:acme.docs:read"
                  ],
                  "shell_api_range": ">=1.0.0 <2.0.0",
                  "csp": {
                    "script_src": [
                      "https://app.example.com"
                    ],
                    "style_src": [
                      "https://app.example.com"
                    ],
                    "connect_src": [
                      "https://api.example.com"
                    ],
                    "img_src": [
                      "https://app.example.com"
                    ]
                  }
                }
              ],
              "events": [
                {
                  "event_type": "com.acme.docs.created",
                  "data_schema": {
                    "schema": {
                      "type": "object",
                      "additionalProperties": false,
                      "required": [
                        "document_id"
                      ],
                      "properties": {
                        "document_id": {
                          "type": "string",
                          "minLength": 1
                        }
                      }
                    },
                    "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
                  },
                  "aggregate_type": "document"
                }
              ],
              "usage_meters": [
                {
                  "meter": "urn:omni:meter:acme.docs:document.reads",
                  "unit": "count",
                  "value_type": "INTEGER",
                  "aggregation": "SUM",
                  "correction_policy": "REVERSAL_ADJUSTMENT_V1",
                  "dimensions": []
                }
              ],
              "environment_bindings": [
                {
                  "environment_id": "prod",
                  "issuer_allowlist": [
                    "https://issuer.example.com"
                  ],
                  "endpoint_allowlist": [
                    "https://api.example.com"
                  ],
                  "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
                }
              ],
              "reconciliation": {
                "idempotency_scope": "MODULE",
                "max_clock_skew_ms": 30000
              },
              "extensions": {},
              "signatures": [
                "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
              ],
              "manifest_digest": "sha256:8d30693ed7d5245f903155b27d9a8f77b048a6850d6b3c22d5d846d1b4342e74"
            }
          ],
          "value_ref": "manifest"
        },
        "expected": {
          "accepted": false,
          "error_code": "revision_conflict"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.submission.revision-conflict-after-idempotent",
        "operation": "manifest_submission",
        "input": {
          "existing": [
            {
              "schema": "omni.foundation.manifest.v1",
              "contract_version": "1.0",
              "required_features": [
                "approval-grant-v1",
                "resource-instance-digest-v1"
              ],
              "min_reader_minor": 0,
              "publisher_id": "pub_acme",
              "module_id": "docs",
              "module_namespace": "com.acme.docs",
              "module_version": "1.0.0",
              "manifest_revision": "7",
              "created_at": "2026-11-23T10:00:00.000Z",
              "workload": {
                "workload_id": "wl_docs",
                "issuer": "https://issuer.example.com",
                "default_audiences": [
                  "https://api.example.com"
                ],
                "key_thumbprints": [
                  "thumb_example"
                ]
              },
              "apis": [
                {
                  "api_id": "documents",
                  "api_version": "1.0.0",
                  "protocol": "HTTP",
                  "base_uri": "https://docs.example.com",
                  "operations": [
                    {
                      "operation_id": "read_document",
                      "action": "urn:omni:action:acme.docs:read",
                      "method": "GET",
                      "path": "/documents/{document_id}"
                    }
                  ]
                }
              ],
              "sdk_requirements": [
                {
                  "language": "PYTHON",
                  "package_name": "foundation-sdk",
                  "package_version": ">=1.0.0 <2.0.0",
                  "min_contract_major": 1,
                  "min_contract_minor": 0
                }
              ],
              "required_capabilities": [
                "urn:omni:capability:foundation:approval.grant"
              ],
              "resources": [
                {
                  "resource_type": "urn:omni:resource:acme.docs:document",
                  "display_name": "Document",
                  "attributes": [
                    {
                      "name": "document_id",
                      "type": "STRING",
                      "required": true,
                      "sensitive": false
                    }
                  ],
                  "data_scope_features": [
                    "document_id"
                  ]
                }
              ],
              "actions": [
                {
                  "action": "urn:omni:action:acme.docs:read",
                  "resource_type": "urn:omni:resource:acme.docs:document",
                  "declared_category": "LOCAL_READ",
                  "side_effect": false,
                  "max_stale_ms": 300000,
                  "approval_template_id": null,
                  "approval_template_revision": null,
                  "idempotency_required": false,
                  "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
                },
                {
                  "action": "urn:omni:action:acme.docs:create",
                  "resource_type": "urn:omni:resource:acme.docs:document",
                  "declared_category": "LOCAL_WRITE",
                  "side_effect": true,
                  "max_stale_ms": 60000,
                  "approval_template_id": null,
                  "approval_template_revision": null,
                  "idempotency_required": true,
                  "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
                },
                {
                  "action": "urn:omni:action:acme.docs:delete",
                  "resource_type": "urn:omni:resource:acme.docs:document",
                  "declared_category": "LOCAL_WRITE",
                  "side_effect": true,
                  "max_stale_ms": 60000,
                  "approval_template_id": null,
                  "approval_template_revision": null,
                  "idempotency_required": true,
                  "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
                },
                {
                  "action": "urn:omni:action:acme.docs:request-approval",
                  "resource_type": "urn:omni:resource:acme.docs:document",
                  "declared_category": "FRESH_SENSITIVE",
                  "side_effect": false,
                  "max_stale_ms": 0,
                  "approval_template_id": null,
                  "approval_template_revision": null,
                  "idempotency_required": false,
                  "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
                }
              ],
              "hooks": [],
              "microfrontends": [
                {
                  "view_id": "documents-view",
                  "entry_uri": "https://app.example.com/view",
                  "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
                  "artifact_signatures": [
                    "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
                  ],
                  "required_actions": [
                    "urn:omni:action:acme.docs:read"
                  ],
                  "shell_api_range": ">=1.0.0 <2.0.0",
                  "csp": {
                    "script_src": [
                      "https://app.example.com"
                    ],
                    "style_src": [
                      "https://app.example.com"
                    ],
                    "connect_src": [
                      "https://api.example.com"
                    ],
                    "img_src": [
                      "https://app.example.com"
                    ]
                  }
                }
              ],
              "events": [
                {
                  "event_type": "com.acme.docs.created",
                  "data_schema": {
                    "schema": {
                      "type": "object",
                      "additionalProperties": false,
                      "required": [
                        "document_id"
                      ],
                      "properties": {
                        "document_id": {
                          "type": "string",
                          "minLength": 1
                        }
                      }
                    },
                    "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
                  },
                  "aggregate_type": "document"
                }
              ],
              "usage_meters": [
                {
                  "meter": "urn:omni:meter:acme.docs:document.reads",
                  "unit": "count",
                  "value_type": "INTEGER",
                  "aggregation": "SUM",
                  "correction_policy": "REVERSAL_ADJUSTMENT_V1",
                  "dimensions": []
                }
              ],
              "environment_bindings": [
                {
                  "environment_id": "prod",
                  "issuer_allowlist": [
                    "https://issuer.example.com"
                  ],
                  "endpoint_allowlist": [
                    "https://api.example.com"
                  ],
                  "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
                }
              ],
              "reconciliation": {
                "idempotency_scope": "MODULE",
                "max_clock_skew_ms": 30000
              },
              "extensions": {},
              "signatures": [
                "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
              ],
              "manifest_digest": "sha256:f18c0a30ff4bfe4ee3260c6cb5bab4bbcae43c60451bbb58933052a2f321d12c"
            },
            {
              "schema": "omni.foundation.manifest.v1",
              "contract_version": "1.0",
              "required_features": [
                "approval-grant-v1",
                "resource-instance-digest-v1"
              ],
              "min_reader_minor": 0,
              "publisher_id": "pub_acme",
              "module_id": "docs",
              "module_namespace": "com.acme.docs",
              "module_version": "1.0.1",
              "manifest_revision": "7",
              "created_at": "2026-11-23T10:00:00.000Z",
              "workload": {
                "workload_id": "wl_docs",
                "issuer": "https://issuer.example.com",
                "default_audiences": [
                  "https://api.example.com"
                ],
                "key_thumbprints": [
                  "thumb_example"
                ]
              },
              "apis": [
                {
                  "api_id": "documents",
                  "api_version": "1.0.0",
                  "protocol": "HTTP",
                  "base_uri": "https://docs.example.com",
                  "operations": [
                    {
                      "operation_id": "read_document",
                      "action": "urn:omni:action:acme.docs:read",
                      "method": "GET",
                      "path": "/documents/{document_id}"
                    }
                  ]
                }
              ],
              "sdk_requirements": [
                {
                  "language": "PYTHON",
                  "package_name": "foundation-sdk",
                  "package_version": ">=1.0.0 <2.0.0",
                  "min_contract_major": 1,
                  "min_contract_minor": 0
                }
              ],
              "required_capabilities": [
                "urn:omni:capability:foundation:approval.grant"
              ],
              "resources": [
                {
                  "resource_type": "urn:omni:resource:acme.docs:document",
                  "display_name": "Document",
                  "attributes": [
                    {
                      "name": "document_id",
                      "type": "STRING",
                      "required": true,
                      "sensitive": false
                    }
                  ],
                  "data_scope_features": [
                    "document_id"
                  ]
                }
              ],
              "actions": [
                {
                  "action": "urn:omni:action:acme.docs:read",
                  "resource_type": "urn:omni:resource:acme.docs:document",
                  "declared_category": "LOCAL_READ",
                  "side_effect": false,
                  "max_stale_ms": 300000,
                  "approval_template_id": null,
                  "approval_template_revision": null,
                  "idempotency_required": false,
                  "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
                },
                {
                  "action": "urn:omni:action:acme.docs:create",
                  "resource_type": "urn:omni:resource:acme.docs:document",
                  "declared_category": "LOCAL_WRITE",
                  "side_effect": true,
                  "max_stale_ms": 60000,
                  "approval_template_id": null,
                  "approval_template_revision": null,
                  "idempotency_required": true,
                  "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
                },
                {
                  "action": "urn:omni:action:acme.docs:delete",
                  "resource_type": "urn:omni:resource:acme.docs:document",
                  "declared_category": "LOCAL_WRITE",
                  "side_effect": true,
                  "max_stale_ms": 60000,
                  "approval_template_id": null,
                  "approval_template_revision": null,
                  "idempotency_required": true,
                  "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
                },
                {
                  "action": "urn:omni:action:acme.docs:request-approval",
                  "resource_type": "urn:omni:resource:acme.docs:document",
                  "declared_category": "FRESH_SENSITIVE",
                  "side_effect": false,
                  "max_stale_ms": 0,
                  "approval_template_id": null,
                  "approval_template_revision": null,
                  "idempotency_required": false,
                  "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
                }
              ],
              "hooks": [],
              "microfrontends": [
                {
                  "view_id": "documents-view",
                  "entry_uri": "https://app.example.com/view",
                  "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
                  "artifact_signatures": [
                    "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
                  ],
                  "required_actions": [
                    "urn:omni:action:acme.docs:read"
                  ],
                  "shell_api_range": ">=1.0.0 <2.0.0",
                  "csp": {
                    "script_src": [
                      "https://app.example.com"
                    ],
                    "style_src": [
                      "https://app.example.com"
                    ],
                    "connect_src": [
                      "https://api.example.com"
                    ],
                    "img_src": [
                      "https://app.example.com"
                    ]
                  }
                }
              ],
              "events": [
                {
                  "event_type": "com.acme.docs.created",
                  "data_schema": {
                    "schema": {
                      "type": "object",
                      "additionalProperties": false,
                      "required": [
                        "document_id"
                      ],
                      "properties": {
                        "document_id": {
                          "type": "string",
                          "minLength": 1
                        }
                      }
                    },
                    "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
                  },
                  "aggregate_type": "document"
                }
              ],
              "usage_meters": [
                {
                  "meter": "urn:omni:meter:acme.docs:document.reads",
                  "unit": "count",
                  "value_type": "INTEGER",
                  "aggregation": "SUM",
                  "correction_policy": "REVERSAL_ADJUSTMENT_V1",
                  "dimensions": []
                }
              ],
              "environment_bindings": [
                {
                  "environment_id": "prod",
                  "issuer_allowlist": [
                    "https://issuer.example.com"
                  ],
                  "endpoint_allowlist": [
                    "https://api.example.com"
                  ],
                  "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
                }
              ],
              "reconciliation": {
                "idempotency_scope": "MODULE",
                "max_clock_skew_ms": 30000
              },
              "extensions": {},
              "signatures": [
                "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
              ],
              "manifest_digest": "sha256:8d30693ed7d5245f903155b27d9a8f77b048a6850d6b3c22d5d846d1b4342e74"
            }
          ],
          "value_ref": "manifest"
        },
        "expected": {
          "accepted": false,
          "error_code": "revision_conflict"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.submission.lower-revision",
        "operation": "manifest_submission",
        "input": {
          "existing": [
            {
              "schema": "omni.foundation.manifest.v1",
              "contract_version": "1.0",
              "required_features": [
                "approval-grant-v1",
                "resource-instance-digest-v1"
              ],
              "min_reader_minor": 0,
              "publisher_id": "pub_acme",
              "module_id": "docs",
              "module_namespace": "com.acme.docs",
              "module_version": "1.0.0",
              "manifest_revision": "7",
              "created_at": "2026-11-23T10:00:00.000Z",
              "workload": {
                "workload_id": "wl_docs",
                "issuer": "https://issuer.example.com",
                "default_audiences": [
                  "https://api.example.com"
                ],
                "key_thumbprints": [
                  "thumb_example"
                ]
              },
              "apis": [
                {
                  "api_id": "documents",
                  "api_version": "1.0.0",
                  "protocol": "HTTP",
                  "base_uri": "https://docs.example.com",
                  "operations": [
                    {
                      "operation_id": "read_document",
                      "action": "urn:omni:action:acme.docs:read",
                      "method": "GET",
                      "path": "/documents/{document_id}"
                    }
                  ]
                }
              ],
              "sdk_requirements": [
                {
                  "language": "PYTHON",
                  "package_name": "foundation-sdk",
                  "package_version": ">=1.0.0 <2.0.0",
                  "min_contract_major": 1,
                  "min_contract_minor": 0
                }
              ],
              "required_capabilities": [
                "urn:omni:capability:foundation:approval.grant"
              ],
              "resources": [
                {
                  "resource_type": "urn:omni:resource:acme.docs:document",
                  "display_name": "Document",
                  "attributes": [
                    {
                      "name": "document_id",
                      "type": "STRING",
                      "required": true,
                      "sensitive": false
                    }
                  ],
                  "data_scope_features": [
                    "document_id"
                  ]
                }
              ],
              "actions": [
                {
                  "action": "urn:omni:action:acme.docs:read",
                  "resource_type": "urn:omni:resource:acme.docs:document",
                  "declared_category": "LOCAL_READ",
                  "side_effect": false,
                  "max_stale_ms": 300000,
                  "approval_template_id": null,
                  "approval_template_revision": null,
                  "idempotency_required": false,
                  "request_schema": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
                },
                {
                  "action": "urn:omni:action:acme.docs:create",
                  "resource_type": "urn:omni:resource:acme.docs:document",
                  "declared_category": "LOCAL_WRITE",
                  "side_effect": true,
                  "max_stale_ms": 60000,
                  "approval_template_id": null,
                  "approval_template_revision": null,
                  "idempotency_required": true,
                  "request_schema": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
                },
                {
                  "action": "urn:omni:action:acme.docs:delete",
                  "resource_type": "urn:omni:resource:acme.docs:document",
                  "declared_category": "LOCAL_WRITE",
                  "side_effect": true,
                  "max_stale_ms": 60000,
                  "approval_template_id": null,
                  "approval_template_revision": null,
                  "idempotency_required": true,
                  "request_schema": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
                },
                {
                  "action": "urn:omni:action:acme.docs:request-approval",
                  "resource_type": "urn:omni:resource:acme.docs:document",
                  "declared_category": "FRESH_SENSITIVE",
                  "side_effect": false,
                  "max_stale_ms": 0,
                  "approval_template_id": null,
                  "approval_template_revision": null,
                  "idempotency_required": false,
                  "request_schema": "sha256:4444444444444444444444444444444444444444444444444444444444444444"
                }
              ],
              "hooks": [],
              "microfrontends": [
                {
                  "view_id": "documents-view",
                  "entry_uri": "https://app.example.com/view",
                  "artifact_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
                  "artifact_signatures": [
                    "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1pY3JvZnJvbnRlbmQtYXJ0aWZhY3QudjEiLCJraWQiOiJ2aWV3X3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWljcm9mcm9udGVuZC1hcnRpZmFjdCtqd3QifQ.e30.AA"
                  ],
                  "required_actions": [
                    "urn:omni:action:acme.docs:read"
                  ],
                  "shell_api_range": ">=1.0.0 <2.0.0",
                  "csp": {
                    "script_src": [
                      "https://app.example.com"
                    ],
                    "style_src": [
                      "https://app.example.com"
                    ],
                    "connect_src": [
                      "https://api.example.com"
                    ],
                    "img_src": [
                      "https://app.example.com"
                    ]
                  }
                }
              ],
              "events": [
                {
                  "event_type": "com.acme.docs.created",
                  "data_schema": {
                    "schema": {
                      "type": "object",
                      "additionalProperties": false,
                      "required": [
                        "document_id"
                      ],
                      "properties": {
                        "document_id": {
                          "type": "string",
                          "minLength": 1
                        }
                      }
                    },
                    "schema_digest": "sha256:d5b9dff1ddc5c81af9e49ec021089fddac3732867e6316cc200ac94d17c80b8d"
                  },
                  "aggregate_type": "document"
                }
              ],
              "usage_meters": [
                {
                  "meter": "urn:omni:meter:acme.docs:document.reads",
                  "unit": "count",
                  "value_type": "INTEGER",
                  "aggregation": "SUM",
                  "correction_policy": "REVERSAL_ADJUSTMENT_V1",
                  "dimensions": []
                }
              ],
              "environment_bindings": [
                {
                  "environment_id": "prod",
                  "issuer_allowlist": [
                    "https://issuer.example.com"
                  ],
                  "endpoint_allowlist": [
                    "https://api.example.com"
                  ],
                  "expected_config_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
                }
              ],
              "reconciliation": {
                "idempotency_scope": "MODULE",
                "max_clock_skew_ms": 30000
              },
              "extensions": {},
              "signatures": [
                "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLm1hbmlmZXN0LnYxIiwia2lkIjoicHVibGlzaGVyX3NpZ25hdHVyZSIsInR5cCI6Im9tbmktbWFuaWZlc3Qrand0In0.e30.AA"
              ],
              "manifest_digest": "sha256:f18c0a30ff4bfe4ee3260c6cb5bab4bbcae43c60451bbb58933052a2f321d12c"
            }
          ],
          "value_ref": "value-46"
        },
        "expected": {
          "accepted": false,
          "error_code": "revision_conflict"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.submission.min-reader-too-high",
        "operation": "manifest_submission",
        "input": {
          "existing": [],
          "value_ref": "value-47"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest.submission.unknown-feature",
        "operation": "manifest_submission",
        "input": {
          "existing": [],
          "value_ref": "value-48"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest-set.accept",
        "operation": "manifest_set_validate",
        "input": {
          "value_ref": "manifest-set"
        },
        "expected": {
          "accepted": true,
          "error_code": null,
          "canonical_hex": "5b7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a637265617465222c226d616e69666573745f646967657374223a227368613235363a66313863306133306666346266653465653332363063366362356261623462626361653433633630343531626262353839333330353261326633323164313263222c226d616e69666573745f7265766973696f6e223a2237222c226d6f64756c655f6964223a22646f6373222c227075626c69736865725f6964223a227075625f61636d65227d2c7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a72656164222c226d616e69666573745f646967657374223a227368613235363a66313863306133306666346266653465653332363063366362356261623462626361653433633630343531626262353839333330353261326633323164313263222c226d616e69666573745f7265766973696f6e223a2237222c226d6f64756c655f6964223a22646f6373222c227075626c69736865725f6964223a227075625f61636d65227d5d",
          "digest": "sha256:c281947f6749fdbf699b3298703ead482e667261e29b8365966a97dc97460ef5"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest-set.reorder",
        "operation": "manifest_set_validate",
        "input": {
          "value_ref": "value-49"
        },
        "expected": {
          "accepted": true,
          "error_code": null,
          "canonical_hex": "5b7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a637265617465222c226d616e69666573745f646967657374223a227368613235363a66313863306133306666346266653465653332363063366362356261623462626361653433633630343531626262353839333330353261326633323164313263222c226d616e69666573745f7265766973696f6e223a2237222c226d6f64756c655f6964223a22646f6373222c227075626c69736865725f6964223a227075625f61636d65227d2c7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a72656164222c226d616e69666573745f646967657374223a227368613235363a66313863306133306666346266653465653332363063366362356261623462626361653433633630343531626262353839333330353261326633323164313263222c226d616e69666573745f7265766973696f6e223a2237222c226d6f64756c655f6964223a22646f6373222c227075626c69736865725f6964223a227075625f61636d65227d5d",
          "digest": "sha256:c281947f6749fdbf699b3298703ead482e667261e29b8365966a97dc97460ef5"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest-set.dedupe",
        "operation": "manifest_set_validate",
        "input": {
          "value_ref": "value-50"
        },
        "expected": {
          "accepted": true,
          "error_code": null,
          "canonical_hex": "5b7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a637265617465222c226d616e69666573745f646967657374223a227368613235363a66313863306133306666346266653465653332363063366362356261623462626361653433633630343531626262353839333330353261326633323164313263222c226d616e69666573745f7265766973696f6e223a2237222c226d6f64756c655f6964223a22646f6373222c227075626c69736865725f6964223a227075625f61636d65227d2c7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a72656164222c226d616e69666573745f646967657374223a227368613235363a66313863306133306666346266653465653332363063366362356261623462626361653433633630343531626262353839333330353261326633323164313263222c226d616e69666573745f7265766973696f6e223a2237222c226d6f64756c655f6964223a22646f6373222c227075626c69736865725f6964223a227075625f61636d65227d5d",
          "digest": "sha256:c281947f6749fdbf699b3298703ead482e667261e29b8365966a97dc97460ef5"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "manifest-set.revision-conflict",
        "operation": "manifest_set_validate",
        "input": {
          "value_ref": "value-51"
        },
        "expected": {
          "accepted": false,
          "error_code": "revision_conflict"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "effective-action.accept.critical",
        "operation": "effective_action_validate",
        "input": {
          "policy_approval_required": true,
          "hook_approval_required": false,
          "value_ref": "critical-effective",
          "manifest_ref": "manifest",
          "approval_request_effective_ref": "request-effective"
        },
        "expected": {
          "accepted": true,
          "error_code": null,
          "canonical_hex": "7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a64656c657465222c22617070726f76616c5f726571756573745f616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a726571756573742d617070726f76616c222c22617070726f76616c5f726571756573745f6669656c645f70726f6a656374696f6e223a7b226669656c6473223a5b22646f63756d656e745f6964225d7d2c22617070726f76616c5f74656d706c6174655f6964223a2264656c6574652d74656d706c617465222c22617070726f76616c5f74656d706c6174655f7265766973696f6e223a2233222c22636f6e74726163745f76657273696f6e223a22312e30222c226465636c617265645f63617465676f7279223a224c4f43414c5f5752495445222c226566666563746976655f63617465676f7279223a22435249544943414c5f415050524f56414c222c226566666563746976655f6d61785f7374616c655f6d73223a302c226566666563746976655f7265766973696f6e223a2232222c226d616e69666573745f646967657374223a227368613235363a66313863306133306666346266653465653332363063366362356261623462626361653433633630343531626262353839333330353261326633323164313263222c226f615f6361706162696c697479223a2275726e3a6f6d6e693a6361706162696c6974793a666f756e646174696f6e3a617070726f76616c2e6772616e74222c227265736f757263655f74797065223a2275726e3a6f6d6e693a7265736f757263653a61636d652e646f63733a646f63756d656e74222c22736368656d61223a226f6d6e692e666f756e646174696f6e2e6566666563746976652d616374696f6e2d64657363726970746f722e7631227d",
          "digest": "sha256:96e992920c663ca20fd774874d7d76bc5268fac2f6429a0f3e690ef75c492eb0"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "effective-action.accept.hook-promotion",
        "operation": "effective_action_validate",
        "input": {
          "policy_approval_required": false,
          "hook_approval_required": false,
          "value_ref": "value-52",
          "manifest_ref": "manifest-53",
          "approval_request_effective_ref": "approval-request-effective-54"
        },
        "expected": {
          "accepted": true,
          "error_code": null,
          "canonical_hex": "7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a64656c657465222c22617070726f76616c5f726571756573745f616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a726571756573742d617070726f76616c222c22617070726f76616c5f726571756573745f6669656c645f70726f6a656374696f6e223a7b226669656c6473223a5b22646f63756d656e745f6964225d7d2c22617070726f76616c5f74656d706c6174655f6964223a2264656c6574652d74656d706c617465222c22617070726f76616c5f74656d706c6174655f7265766973696f6e223a2233222c22636f6e74726163745f76657273696f6e223a22312e30222c226465636c617265645f63617465676f7279223a224c4f43414c5f5752495445222c226566666563746976655f63617465676f7279223a22435249544943414c5f415050524f56414c222c226566666563746976655f6d61785f7374616c655f6d73223a302c226566666563746976655f7265766973696f6e223a2232222c226d616e69666573745f646967657374223a227368613235363a33626662633431306532373466313764316332653265653634613039393866643562386536396266313636373839303031343665313535313966383834323839222c226f615f6361706162696c697479223a2275726e3a6f6d6e693a6361706162696c6974793a666f756e646174696f6e3a617070726f76616c2e6772616e74222c227265736f757263655f74797065223a2275726e3a6f6d6e693a7265736f757263653a61636d652e646f63733a646f63756d656e74222c22736368656d61223a226f6d6e692e666f756e646174696f6e2e6566666563746976652d616374696f6e2d64657363726970746f722e7631227d",
          "digest": "sha256:cbbaf031580404f9d49829b9055ba0154bf9014ac8e919597f286f80d3819f19"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "effective-action.accept.local-read",
        "operation": "effective_action_validate",
        "input": {
          "value_ref": "normal-effective",
          "manifest_ref": "manifest"
        },
        "expected": {
          "accepted": true,
          "error_code": null,
          "canonical_hex": "7b22616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a72656164222c22617070726f76616c5f726571756573745f616374696f6e223a6e756c6c2c22617070726f76616c5f726571756573745f6669656c645f70726f6a656374696f6e223a6e756c6c2c22617070726f76616c5f74656d706c6174655f6964223a6e756c6c2c22617070726f76616c5f74656d706c6174655f7265766973696f6e223a6e756c6c2c22636f6e74726163745f76657273696f6e223a22312e30222c226465636c617265645f63617465676f7279223a224c4f43414c5f52454144222c226566666563746976655f63617465676f7279223a224c4f43414c5f52454144222c226566666563746976655f6d61785f7374616c655f6d73223a3330303030302c226566666563746976655f7265766973696f6e223a2231222c226d616e69666573745f646967657374223a227368613235363a66313863306133306666346266653465653332363063366362356261623462626361653433633630343531626262353839333330353261326633323164313263222c226f615f6361706162696c697479223a6e756c6c2c227265736f757263655f74797065223a2275726e3a6f6d6e693a7265736f757263653a61636d652e646f63733a646f63756d656e74222c22736368656d61223a226f6d6e692e666f756e646174696f6e2e6566666563746976652d616374696f6e2d64657363726970746f722e7631227d",
          "digest": "sha256:964a961ba2861eb5a2c32f6420cf1efb4a9eb5dc6de81dad2bf3479d35257579"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "effective-action.reject.digest-wrong",
        "operation": "effective_action_validate",
        "input": {
          "policy_approval_required": true,
          "value_ref": "value-55",
          "manifest_ref": "manifest",
          "approval_request_effective_ref": "request-effective"
        },
        "expected": {
          "accepted": false,
          "error_code": "integrity_error"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "effective-action.reject.declared-mismatch",
        "operation": "effective_action_validate",
        "input": {
          "value_ref": "value-56",
          "manifest_ref": "manifest"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "effective-action.reject.downgrade",
        "operation": "effective_action_validate",
        "input": {
          "value_ref": "value-57",
          "manifest_ref": "manifest"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "effective-action.reject.promotion-required",
        "operation": "effective_action_validate",
        "input": {
          "policy_approval_required": true,
          "value_ref": "normal-effective",
          "manifest_ref": "manifest"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "effective-action.reject.recursive-approval",
        "operation": "effective_action_validate",
        "input": {
          "hook_approval_required": true,
          "value_ref": "value-58",
          "manifest_ref": "manifest",
          "approval_request_effective_ref": "request-effective"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "effective-action.reject.missing-approval-path",
        "operation": "effective_action_validate",
        "input": {
          "policy_approval_required": true,
          "value_ref": "value-59",
          "manifest_ref": "manifest",
          "approval_request_effective_ref": "request-effective"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "effective-action.reject.request-not-fresh",
        "operation": "effective_action_validate",
        "input": {
          "policy_approval_required": true,
          "value_ref": "critical-effective",
          "manifest_ref": "manifest",
          "approval_request_effective_ref": "approval-request-effective-60"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "effective-action.reject.missing-request-descriptor",
        "operation": "effective_action_validate",
        "input": {
          "policy_approval_required": true,
          "value_ref": "critical-effective",
          "manifest_ref": "manifest"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "approval-request.accept.derived",
        "operation": "approval_request_derive",
        "input": {
          "target_scope_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "approval_request_action": "urn:omni:action:acme.docs:request-approval",
          "approval_operation": {
            "tenant_id": "tenant_acme",
            "caller_id": "caller_docs",
            "principal_digest": "sha256:7777777777777777777777777777777777777777777777777777777777777777",
            "execution_context_digest": "sha256:8888888888888888888888888888888888888888888888888888888888888888",
            "authorization_scope_digest": "sha256:9999999999999999999999999999999999999999999999999999999999999999",
            "policy_revision": "11",
            "trust_revision": "12",
            "identity_revision": "13",
            "identity_epoch": "14"
          },
          "target_field_projection": [
            "document_id",
            "owner_id"
          ],
          "approval_request_field_projection": [
            "document_id"
          ]
        },
        "expected": {
          "accepted": true,
          "error_code": null,
          "canonical_hex": "7b22617070726f76616c5f6f7065726174696f6e5f646967657374223a227368613235363a35383465363530373763636532333262306566636661613862663663633963636434316635666338336230313932353034303130393235636135643739366634222c22617070726f76616c5f726571756573745f616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a726571756573742d617070726f76616c222c227461726765745f73636f70655f646967657374223a227368613235363a61616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161227d",
          "digest": "sha256:e579abe964d8659d9452e60de1e576b5dfe4975702eddb2a516e802443a0cb57",
          "operation_digest": "sha256:e579abe964d8659d9452e60de1e576b5dfe4975702eddb2a516e802443a0cb57",
          "payload_digest": "sha256:85e56e2fc0054f4db5ea3abbb351c1a71e420e47811c39202f8e4263cd8111a6"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "approval-request.accept.unrestricted-target",
        "operation": "approval_request_derive",
        "input": {
          "target_scope_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "approval_request_action": "urn:omni:action:acme.docs:request-approval",
          "approval_operation": {
            "tenant_id": "tenant_acme",
            "caller_id": "caller_docs",
            "principal_digest": "sha256:7777777777777777777777777777777777777777777777777777777777777777",
            "execution_context_digest": "sha256:8888888888888888888888888888888888888888888888888888888888888888",
            "authorization_scope_digest": "sha256:9999999999999999999999999999999999999999999999999999999999999999",
            "policy_revision": "11",
            "trust_revision": "12",
            "identity_revision": "13",
            "identity_epoch": "14"
          },
          "target_field_projection": null,
          "approval_request_field_projection": [
            "document_id"
          ]
        },
        "expected": {
          "accepted": true,
          "error_code": null,
          "canonical_hex": "7b22617070726f76616c5f6f7065726174696f6e5f646967657374223a227368613235363a35383465363530373763636532333262306566636661613862663663633963636434316635666338336230313932353034303130393235636135643739366634222c22617070726f76616c5f726571756573745f616374696f6e223a2275726e3a6f6d6e693a616374696f6e3a61636d652e646f63733a726571756573742d617070726f76616c222c227461726765745f73636f70655f646967657374223a227368613235363a61616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161227d",
          "digest": "sha256:e579abe964d8659d9452e60de1e576b5dfe4975702eddb2a516e802443a0cb57",
          "operation_digest": "sha256:e579abe964d8659d9452e60de1e576b5dfe4975702eddb2a516e802443a0cb57",
          "payload_digest": "sha256:85e56e2fc0054f4db5ea3abbb351c1a71e420e47811c39202f8e4263cd8111a6"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "approval-request.reject.empty-target-projection",
        "operation": "approval_request_derive",
        "input": {
          "target_scope_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "approval_request_action": "urn:omni:action:acme.docs:request-approval",
          "approval_operation": {
            "tenant_id": "tenant_acme",
            "caller_id": "caller_docs",
            "principal_digest": "sha256:7777777777777777777777777777777777777777777777777777777777777777",
            "execution_context_digest": "sha256:8888888888888888888888888888888888888888888888888888888888888888",
            "authorization_scope_digest": "sha256:9999999999999999999999999999999999999999999999999999999999999999",
            "policy_revision": "11",
            "trust_revision": "12",
            "identity_revision": "13",
            "identity_epoch": "14"
          },
          "target_field_projection": [],
          "approval_request_field_projection": [
            "document_id"
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "forbidden"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "approval-request.reject.field-escalation",
        "operation": "approval_request_derive",
        "input": {
          "target_scope_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "approval_request_action": "urn:omni:action:acme.docs:request-approval",
          "approval_operation": {
            "tenant_id": "tenant_acme",
            "caller_id": "caller_docs",
            "principal_digest": "sha256:7777777777777777777777777777777777777777777777777777777777777777",
            "execution_context_digest": "sha256:8888888888888888888888888888888888888888888888888888888888888888",
            "authorization_scope_digest": "sha256:9999999999999999999999999999999999999999999999999999999999999999",
            "policy_revision": "11",
            "trust_revision": "12",
            "identity_revision": "13",
            "identity_epoch": "14"
          },
          "target_field_projection": [
            "document_id"
          ],
          "approval_request_field_projection": [
            "owner_id"
          ]
        },
        "expected": {
          "accepted": false,
          "error_code": "forbidden"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "approval-request.reject.uppercase-action",
        "operation": "approval_request_derive",
        "input": {
          "target_scope_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "approval_request_action": "urn:omni:action:acme.docs:Request-approval",
          "approval_operation": {
            "tenant_id": "tenant_acme",
            "caller_id": "caller_docs",
            "principal_digest": "sha256:7777777777777777777777777777777777777777777777777777777777777777",
            "execution_context_digest": "sha256:8888888888888888888888888888888888888888888888888888888888888888",
            "authorization_scope_digest": "sha256:9999999999999999999999999999999999999999999999999999999999999999",
            "policy_revision": "11",
            "trust_revision": "12",
            "identity_revision": "13",
            "identity_epoch": "14"
          },
          "target_field_projection": [],
          "approval_request_field_projection": []
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_urn"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "urn.accept.resource",
        "operation": "urn_validate",
        "input": {
          "kind": "resource",
          "value": "urn:omni:resource:acme.docs:document"
        },
        "expected": {
          "accepted": true,
          "error_code": null
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "urn.accept.action",
        "operation": "urn_validate",
        "input": {
          "kind": "action",
          "value": "urn:omni:action:acme.docs:read"
        },
        "expected": {
          "accepted": true,
          "error_code": null
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "urn.accept.capability",
        "operation": "urn_validate",
        "input": {
          "kind": "capability",
          "value": "urn:omni:capability:foundation:approval.grant"
        },
        "expected": {
          "accepted": true,
          "error_code": null
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "urn.accept.meter",
        "operation": "urn_validate",
        "input": {
          "kind": "meter",
          "value": "urn:omni:meter:acme.docs:document.reads"
        },
        "expected": {
          "accepted": true,
          "error_code": null
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "urn.reject.0",
        "operation": "urn_validate",
        "input": {
          "kind": "resource",
          "value": "urn:omni:resource:Acme.docs:document"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_urn"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "urn.reject.1",
        "operation": "urn_validate",
        "input": {
          "kind": "resource",
          "value": "urn:omni:resource:acme.docs:döcument"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_urn"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "urn.reject.2",
        "operation": "urn_validate",
        "input": {
          "kind": "resource",
          "value": "urn:omni:resource:acme.docs:a/a/a/a/a/a/a/a/a"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_urn"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "urn.reject.3",
        "operation": "urn_validate",
        "input": {
          "kind": "action",
          "value": "urn:omni:action:acme.docs:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_urn"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "urn.reject.4",
        "operation": "urn_validate",
        "input": {
          "kind": "action",
          "value": "urn:omni:action:acme..docs:read"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_urn"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "urn.reject.5",
        "operation": "urn_validate",
        "input": {
          "kind": "resource",
          "value": "urn:omni:resource:xn--acme.docs:document"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_urn"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "namespace.accept.global",
        "operation": "namespace_validate",
        "input": {
          "ownership": {
            "namespace": "acme.docs",
            "scope": "GLOBAL",
            "owner_publisher_id": "pub_acme",
            "allowed_prefixes": [],
            "valid_until": "2027-01-01T00:00:00.000Z",
            "delegation_revision": "1"
          },
          "kind": "action",
          "value": "urn:omni:action:acme.docs:read",
          "effective_now": "2026-11-23T10:00:00.000Z"
        },
        "expected": {
          "accepted": true,
          "error_code": null
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "namespace.accept.delegated-module-namespace",
        "operation": "namespace_validate",
        "input": {
          "ownership": {
            "namespace": "com.acme",
            "scope": "GLOBAL",
            "owner_publisher_id": "pub_acme",
            "allowed_prefixes": [
              "com.acme.docs"
            ],
            "valid_until": "2027-01-01T00:00:00.000Z",
            "delegation_revision": "2"
          },
          "kind": "namespace",
          "value": "com.acme.docs",
          "effective_now": "2026-11-23T10:00:00.000Z"
        },
        "expected": {
          "accepted": true,
          "error_code": null
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "namespace.accept.effective-now-milliseconds",
        "operation": "namespace_validate",
        "input": {
          "ownership": {
            "namespace": "acme.docs",
            "scope": "GLOBAL",
            "owner_publisher_id": "pub_acme",
            "allowed_prefixes": [],
            "valid_until": "2027-01-01T00:00:00.000Z",
            "delegation_revision": "1"
          },
          "kind": "action",
          "value": "urn:omni:action:acme.docs:read",
          "effective_now": "2026-11-23T10:00:00.000Z"
        },
        "expected": {
          "accepted": true,
          "error_code": null
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "namespace.accept.delegated-tenant",
        "operation": "namespace_validate",
        "input": {
          "ownership": {
            "namespace": "tenant-acme:docs",
            "scope": "TENANT",
            "tenant_id": "acme",
            "owner_publisher_id": "pub_acme",
            "delegation_id": "delegation-docs",
            "allowed_prefixes": [
              "tenant-acme:docs"
            ],
            "valid_until": "2027-01-01T00:00:00.000Z",
            "delegation_revision": "2"
          },
          "kind": "resource",
          "value": "urn:omni:resource:tenant-acme:docs:document",
          "effective_now": "2026-11-23T10:00:00.000Z"
        },
        "expected": {
          "accepted": true,
          "error_code": null
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "namespace.reject.prefix-lookalike",
        "operation": "namespace_validate",
        "input": {
          "ownership": {
            "namespace": "acme.docs",
            "scope": "GLOBAL",
            "owner_publisher_id": "pub_acme",
            "allowed_prefixes": [],
            "valid_until": "2027-01-01T00:00:00.000Z",
            "delegation_revision": "1"
          },
          "kind": "resource",
          "value": "urn:omni:resource:acme.docsx:document",
          "effective_now": "2026-11-23T10:00:00.000Z"
        },
        "expected": {
          "accepted": false,
          "error_code": "forbidden"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "namespace.reject.cross-tenant",
        "operation": "namespace_validate",
        "input": {
          "ownership": {
            "namespace": "tenant-acme:docs",
            "scope": "TENANT",
            "tenant_id": "acme",
            "owner_publisher_id": "pub_acme",
            "delegation_id": "delegation-docs",
            "allowed_prefixes": [
              "tenant-acme:docs"
            ],
            "valid_until": "2027-01-01T00:00:00.000Z",
            "delegation_revision": "2"
          },
          "kind": "resource",
          "value": "urn:omni:resource:tenant-other:docs:document",
          "effective_now": "2026-11-23T10:00:00.000Z"
        },
        "expected": {
          "accepted": false,
          "error_code": "forbidden"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "namespace.reject.prefix-outside",
        "operation": "namespace_validate",
        "input": {
          "ownership": {
            "namespace": "acme.docs",
            "scope": "GLOBAL",
            "owner_publisher_id": "pub_acme",
            "allowed_prefixes": [
              "acme"
            ],
            "valid_until": "2027-01-01T00:00:00.000Z",
            "delegation_revision": "1"
          },
          "kind": "action",
          "value": "urn:omni:action:acme.docs:read",
          "effective_now": "2026-11-23T10:00:00.000Z"
        },
        "expected": {
          "accepted": false,
          "error_code": "forbidden"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "namespace.reject.expired",
        "operation": "namespace_validate",
        "input": {
          "ownership": {
            "namespace": "acme.docs",
            "scope": "GLOBAL",
            "owner_publisher_id": "pub_acme",
            "allowed_prefixes": [],
            "valid_until": "2026-11-22T00:00:00.000Z",
            "delegation_revision": "1"
          },
          "kind": "action",
          "value": "urn:omni:action:acme.docs:read",
          "effective_now": "2026-11-23T10:00:00.000Z"
        },
        "expected": {
          "accepted": false,
          "error_code": "forbidden"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "namespace.reject.tenant-id",
        "operation": "namespace_validate",
        "input": {
          "ownership": {
            "namespace": "tenant-acme:docs",
            "scope": "TENANT",
            "tenant_id": "other",
            "owner_publisher_id": "pub_acme",
            "delegation_id": "delegation-docs",
            "allowed_prefixes": [
              "tenant-acme:docs"
            ],
            "valid_until": "2027-01-01T00:00:00.000Z",
            "delegation_revision": "2"
          },
          "kind": "resource",
          "value": "urn:omni:resource:tenant-acme:docs:document",
          "effective_now": "2026-11-23T10:00:00.000Z"
        },
        "expected": {
          "accepted": false,
          "error_code": "forbidden"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "namespace.reject.valid-until-non-utc",
        "operation": "namespace_validate",
        "input": {
          "ownership": {
            "namespace": "acme.docs",
            "scope": "GLOBAL",
            "owner_publisher_id": "pub_acme",
            "allowed_prefixes": [],
            "valid_until": "2027-01-01T00:00:00.000+08:00",
            "delegation_revision": "1"
          },
          "kind": "action",
          "value": "urn:omni:action:acme.docs:read",
          "effective_now": "2026-11-23T10:00:00.000Z"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "namespace.reject.effective-now-naive",
        "operation": "namespace_validate",
        "input": {
          "ownership": {
            "namespace": "acme.docs",
            "scope": "GLOBAL",
            "owner_publisher_id": "pub_acme",
            "allowed_prefixes": [],
            "valid_until": "2027-01-01T00:00:00.000Z",
            "delegation_revision": "1"
          },
          "kind": "action",
          "value": "urn:omni:action:acme.docs:read",
          "effective_now": "2026-11-23T10:00:00"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "namespace.reject.effective-now-no-milliseconds",
        "operation": "namespace_validate",
        "input": {
          "ownership": {
            "namespace": "acme.docs",
            "scope": "GLOBAL",
            "owner_publisher_id": "pub_acme",
            "allowed_prefixes": [],
            "valid_until": "2027-01-01T00:00:00.000Z",
            "delegation_revision": "1"
          },
          "kind": "action",
          "value": "urn:omni:action:acme.docs:read",
          "effective_now": "2026-11-23T10:00:00Z"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_request"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "urn.reject.tenant-prefix-overlong",
        "operation": "urn_validate",
        "input": {
          "kind": "resource",
          "value": "urn:omni:resource:tenant-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:docs:document"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_urn"
        },
        "provenance": "wire-contract.md 2-3"
      },
      {
        "vector_id": "urn.reject.tenant-namespace-tail",
        "operation": "urn_validate",
        "input": {
          "kind": "resource",
          "value": "urn:omni:resource:tenant-acme:docs_bad:document"
        },
        "expected": {
          "accepted": false,
          "error_code": "invalid_urn"
        },
        "provenance": "wire-contract.md 2-3"
      }
    ]
  }
}
```
```foundation-contract
{
  "source_id": "vectors.jcs.v1",
  "contract_version": "1.0",
  "kind": "vectors",
  "payload": {
    "artifact": "vectors/jcs.json",
    "values": {},
    "forbidden_side_effects": ["business_write", "grant_consumption", "permit_issuance", "success_audit", "external_send"],
    "vectors": [
      {
        "vector_id": "jcs.rfc8785.unicode-and-control-keys",
        "operation": "jcs",
        "input": {"raw_text": "{\"€\":\"Euro\",\"\\r\":\"CR\",\"ª\":\"f\",\"1\":\"one\",\"༳\":\"Tibetan\",\"𐀀\":\"surrogate\"}"},
        "expected": {"accepted": true, "error_code": null, "canonical_hex": "7b225c72223a224352222c2231223a226f6e65222c22c2aa223a2266222c22e0bcb3223a225469626574616e222c22e282ac223a224575726f222c22f0908080223a22737572726f67617465227d"},
        "provenance": "RFC 8785 public test data; expected bytes fixed independently"
      },
      {
        "vector_id": "jcs.utf16-order-before-codepoint-order",
        "operation": "jcs",
        "input": {"value": {"\ue000":"private","😀":"emoji"}},
        "expected": {"accepted": true, "error_code": null, "canonical_hex": "7b22f09f9880223a22656d6f6a69222c22ee8080223a2270726976617465227d"},
        "provenance": "RFC 8785 UTF-16 code-unit ordering; U+10000 sorts before U+E000"
      },
      {
        "vector_id": "jcs.ecmascript.rounding",
        "operation": "jcs",
        "input": {"raw_text": "{\"n\":333333333.33333329}"},
        "expected": {"accepted": true, "error_code": null, "canonical_hex": "7b226e223a3333333333333333332e333333333333337d"},
        "provenance": "RFC 8785 number test data; ECMAScript shortest round trip"
      },
      {
        "vector_id": "jcs.ecmascript.positive-exponent",
        "operation": "jcs",
        "input": {"raw_text": "{\"n\":1E30}"},
        "expected": {"accepted": true, "error_code": null, "canonical_hex": "7b226e223a31652b33307d"},
        "provenance": "RFC 8785 number test data"
      },
      {
        "vector_id": "jcs.ecmascript.trailing-zero",
        "operation": "jcs",
        "input": {"raw_text": "{\"n\":4.50}"},
        "expected": {"accepted": true, "error_code": null, "canonical_hex": "7b226e223a342e357d"},
        "provenance": "RFC 8785 number test data"
      },
      {
        "vector_id": "jcs.ecmascript.small-decimal",
        "operation": "jcs",
        "input": {"raw_text": "{\"n\":2e-3}"},
        "expected": {"accepted": true, "error_code": null, "canonical_hex": "7b226e223a302e3030327d"},
        "provenance": "RFC 8785 number test data"
      },
      {
        "vector_id": "jcs.ecmascript.small-exponent",
        "operation": "jcs",
        "input": {"raw_text": "{\"n\":1e-27}"},
        "expected": {"accepted": true, "error_code": null, "canonical_hex": "7b226e223a31652d32377d"},
        "provenance": "RFC 8785 number test data"
      },
      {
        "vector_id": "jcs.ecmascript.negative-zero",
        "operation": "jcs",
        "input": {"raw_text": "{\"n\":-0}"},
        "expected": {"accepted": true, "error_code": null, "canonical_hex": "7b226e223a307d"},
        "provenance": "RFC 8785 ECMAScript number serialization"
      },
      {
        "vector_id": "jcs.ecmascript.exponent-thresholds",
        "operation": "jcs",
        "input": {"raw_text": "{\"a\":1e-7,\"b\":1e-6,\"c\":1e20,\"d\":1e21}"},
        "expected": {"accepted": true, "error_code": null, "canonical_hex": "7b2261223a31652d372c2262223a302e3030303030312c2263223a3130303030303030303030303030303030303030302c2264223a31652b32317d"},
        "provenance": "RFC 8785 ECMAScript fixed/exponential notation boundaries"
      },
      {
        "vector_id": "jcs.reject.top-level-duplicate",
        "operation": "jcs",
        "input": {"raw_text": "{\"a\":1,\"a\":2}"},
        "expected": {"accepted": false, "error_code": "invalid_request"},
        "provenance": "wire-contract.md:78 raw duplicate information must not be lost"
      },
      {
        "vector_id": "jcs.reject.nested-duplicate",
        "operation": "jcs",
        "input": {"raw_text": "{\"outer\":{\"a\":1,\"a\":2}}"},
        "expected": {"accepted": false, "error_code": "invalid_request"},
        "provenance": "wire-contract.md:78 nested objects use the same raw gate"
      },
      {
        "vector_id": "jcs.reject.nan",
        "operation": "jcs",
        "input": {"raw_text": "NaN"},
        "expected": {"accepted": false, "error_code": "invalid_request"},
        "provenance": "wire-contract.md:30,78 non-finite number"
      },
      {
        "vector_id": "jcs.reject.infinity",
        "operation": "jcs",
        "input": {"raw_text": "Infinity"},
        "expected": {"accepted": false, "error_code": "invalid_request"},
        "provenance": "wire-contract.md:30,78 non-finite number"
      },
      {
        "vector_id": "jcs.reject.overflow-to-infinity",
        "operation": "jcs",
        "input": {"raw_text": "1e999"},
        "expected": {"accepted": false, "error_code": "invalid_request"},
        "provenance": "wire-contract.md:78 parser overflow must not become Infinity"
      },
      {
        "vector_id": "jcs.reject.lone-surrogate",
        "operation": "jcs",
        "input": {"raw_text": "{\"\\ud800\":1}"},
        "expected": {"accepted": false, "error_code": "invalid_request"},
        "provenance": "wire-contract.md:78 non-Unicode scalar sequence"
      },
      {
        "vector_id": "jcs.reject.invalid-utf8",
        "operation": "jcs",
        "input": {"raw_base64": "/w=="},
        "expected": {"accepted": false, "error_code": "invalid_request"},
        "provenance": "wire-contract.md:21,78 invalid UTF-8 byte 0xff"
      }
    ]
  }
}
```

```foundation-contract
{
  "source_id": "vectors.compatibility.v1",
  "contract_version": "1.0",
  "kind": "vectors",
  "payload": {
    "artifact": "vectors/compatibility.json",
    "values": {},
    "forbidden_side_effects": ["business_write", "grant_consumption", "permit_issuance", "success_audit", "external_send"],
    "vectors": [
      {
        "vector_id": "compatibility.minor-equality-and-exact-features",
        "operation": "compatibility",
        "input": {"contract_version": "1.0", "reader_major": 1, "reader_minor": 1, "min_reader_minor": 1, "required_features": ["approval-grant-v1"], "reader_features": ["approval-grant-v1"]},
        "expected": {"accepted": true, "error_code": null},
        "provenance": "wire-contract.md:185-186,2028 inclusive minor boundary and complete features"
      },
      {
        "vector_id": "compatibility.extra-reader-feature",
        "operation": "compatibility",
        "input": {"contract_version": "1.0", "reader_major": 1, "reader_minor": 2, "min_reader_minor": 1, "required_features": ["approval-grant-v1"], "reader_features": ["resource-instance-digest-v1", "approval-grant-v1"]},
        "expected": {"accepted": true, "error_code": null},
        "provenance": "wire-contract.md:2028 feature order and additional reader capabilities do not weaken acceptance"
      },
      {
        "vector_id": "compatibility.major-plus-one-precedes-other-failures",
        "operation": "compatibility",
        "input": {"contract_version": "1.0", "reader_major": 2, "reader_minor": 0, "min_reader_minor": 1, "required_features": ["approval-grant-v1"], "reader_features": []},
        "expected": {"accepted": false, "error_code": "invalid_request", "reason": "major"},
        "provenance": "wire-contract.md:2028 major -> minor -> feature order"
      },
      {
        "vector_id": "compatibility.major-minus-one",
        "operation": "compatibility",
        "input": {"contract_version": "1.0", "reader_major": 0, "reader_minor": 99, "min_reader_minor": 1, "required_features": [], "reader_features": []},
        "expected": {"accepted": false, "error_code": "invalid_request", "reason": "major"},
        "provenance": "wire-contract.md:2028 one major below"
      },
      {
        "vector_id": "compatibility.minor-one-below-precedes-feature",
        "operation": "compatibility",
        "input": {"contract_version": "1.0", "reader_major": 1, "reader_minor": 0, "min_reader_minor": 1, "required_features": ["approval-grant-v1"], "reader_features": []},
        "expected": {"accepted": false, "error_code": "invalid_request", "reason": "minor"},
        "provenance": "wire-contract.md:2028 one minor below and feature check must not win"
      },
      {
        "vector_id": "compatibility.one-feature-missing",
        "operation": "compatibility",
        "input": {"contract_version": "1.0", "reader_major": 1, "reader_minor": 1, "min_reader_minor": 1, "required_features": ["approval-grant-v1"], "reader_features": []},
        "expected": {"accepted": false, "error_code": "invalid_request", "reason": "feature"},
        "provenance": "wire-contract.md:2028 required feature missing; no new public error code"
      },
      {
        "vector_id": "compatibility.maximum-min-reader-minor",
        "operation": "compatibility",
        "input": {"contract_version": "1.0", "reader_major": 1, "reader_minor": 65535, "min_reader_minor": 65535, "required_features": [], "reader_features": []},
        "expected": {"accepted": true, "error_code": null},
        "provenance": "wire-contract.md:186 inclusive upper bound"
      },
      {
        "vector_id": "compatibility.min-reader-minor-overflow",
        "operation": "compatibility",
        "input": {"contract_version": "1.0", "reader_major": 1, "reader_minor": 65535, "min_reader_minor": 65536, "required_features": [], "reader_features": []},
        "expected": {"accepted": false, "error_code": "invalid_request"},
        "provenance": "wire-contract.md:186 one above upper bound"
      },
      {
        "vector_id": "compatibility.uppercase-required-feature",
        "operation": "compatibility",
        "input": {"contract_version": "1.0", "reader_major": 1, "reader_minor": 1, "min_reader_minor": 1, "required_features": ["Approval-Grant-V1"], "reader_features": ["Approval-Grant-V1"]},
        "expected": {"accepted": false, "error_code": "invalid_request"},
        "provenance": "wire-contract.md:185 lowercase feature constraint; no additional grammar is invented"
      },
      {
        "vector_id": "compatibility.uppercase-reader-feature",
        "operation": "compatibility",
        "input": {"contract_version": "1.0", "reader_major": 1, "reader_minor": 1, "min_reader_minor": 1, "required_features": ["approval-grant-v1"], "reader_features": ["Approval-Grant-V1"]},
        "expected": {"accepted": false, "error_code": "invalid_request"},
        "provenance": "wire-contract.md:185 lowercase feature constraint applies to reader capabilities too"
      },
      {
        "vector_id": "compatibility.duplicate-required-feature",
        "operation": "compatibility",
        "input": {"contract_version": "1.0", "reader_major": 1, "reader_minor": 1, "min_reader_minor": 1, "required_features": ["approval-grant-v1", "approval-grant-v1"], "reader_features": ["approval-grant-v1"]},
        "expected": {"accepted": false, "error_code": "invalid_request"},
        "provenance": "wire-contract.md:185 required_features is an unordered unique set"
      }
    ]
  }
}
```

```foundation-contract
{
  "source_id": "vectors.problem.v1",
  "contract_version": "1.0",
  "kind": "vectors",
  "payload": {
    "artifact": "vectors/problem.json",
    "values": {},
    "forbidden_side_effects": ["business_write", "grant_consumption", "permit_issuance", "success_audit", "external_send"],
    "vectors": [
      {
        "vector_id": "problem.invalid-request",
        "operation": "problem",
        "input": {"cause": "invalid_request", "request_id": "req_example", "instance": "/v1/foundation/manifests/m1", "object_level": false, "idempotent": false},
        "expected": {"accepted": true, "error_code": null, "status": 400},
        "provenance": "wire-contract.md:1753,1801-1820 stable invalid_request mapping"
      },
      {
        "vector_id": "problem.integrity-error",
        "operation": "problem",
        "input": {"cause": "integrity_error", "request_id": "req_example", "instance": "/v1/foundation/manifests/m1", "object_level": false, "idempotent": false},
        "expected": {"accepted": true, "error_code": null, "status": 409},
        "provenance": "wire-contract.md:1836 stable integrity_error mapping"
      },
      {
        "vector_id": "problem.object-not-found",
        "operation": "problem",
        "input": {"cause": "not_found", "request_id": "req_example", "instance": "/v1/foundation/manifests/m1", "object_level": true, "idempotent": false},
        "expected": {"accepted": true, "error_code": null, "status": 404},
        "provenance": "wire-contract.md:1843-1848 and sdk-design.md:672-680"
      },
      {
        "vector_id": "problem.object-forbidden-is-indistinguishable",
        "operation": "problem",
        "input": {"cause": "forbidden", "request_id": "req_example", "instance": "/v1/foundation/manifests/m1", "object_level": true, "idempotent": false},
        "expected": {"accepted": true, "error_code": null, "status": 404, "equivalent_to": "problem.object-not-found"},
        "provenance": "wire-contract.md:1845 existing but unauthorized has the same full response"
      },
      {
        "vector_id": "problem.cross-tenant-is-indistinguishable",
        "operation": "problem",
        "input": {"cause": "cross_tenant", "request_id": "req_example", "instance": "/v1/foundation/manifests/m1", "object_level": true, "idempotent": false},
        "expected": {"accepted": true, "error_code": null, "status": 404, "equivalent_to": "problem.object-not-found"},
        "provenance": "wire-contract.md:1845 cross-tenant existence cannot leak through body or headers"
      },
      {
        "vector_id": "problem.invalid-instance-empty-string",
        "operation": "problem",
        "input": {"cause": "invalid_request", "request_id": "req_example", "instance": "", "object_level": false, "idempotent": false},
        "expected": {"accepted": false, "error_code": "invalid_request", "status": null},
        "provenance": "wire-contract.md:2206-2218 instance only permits an absolute URI or request path"
      },
      {
        "vector_id": "problem.invalid-instance-false",
        "operation": "problem",
        "input": {"cause": "invalid_request", "request_id": "req_example", "instance": false, "object_level": false, "idempotent": false},
        "expected": {"accepted": false, "error_code": "invalid_request", "status": null},
        "provenance": "wire-contract.md:2206-2218 instance must be a string URI or path"
      },
      {
        "vector_id": "problem.invalid-instance-zero",
        "operation": "problem",
        "input": {"cause": "invalid_request", "request_id": "req_example", "instance": 0, "object_level": false, "idempotent": false},
        "expected": {"accepted": false, "error_code": "invalid_request", "status": null},
        "provenance": "wire-contract.md:2206-2218 zero must not be replaced by a default URN"
      },
      {
        "vector_id": "problem.invalid-instance-array",
        "operation": "problem",
        "input": {"cause": "invalid_request", "request_id": "req_example", "instance": [], "object_level": false, "idempotent": false},
        "expected": {"accepted": false, "error_code": "invalid_request", "status": null},
        "provenance": "wire-contract.md:2206-2218 arrays are not valid instance values"
      },
      {
        "vector_id": "problem.invalid-instance-object",
        "operation": "problem",
        "input": {"cause": "invalid_request", "request_id": "req_example", "instance": {}, "object_level": false, "idempotent": false},
        "expected": {"accepted": false, "error_code": "invalid_request", "status": null},
        "provenance": "wire-contract.md:2206-2218 objects are not valid instance values"
      },
      {
        "vector_id": "problem.object-not-found-invalid-instance-empty-string",
        "operation": "problem",
        "input": {"cause": "not_found", "request_id": "req_example", "instance": "", "object_level": true, "idempotent": false},
        "expected": {"accepted": false, "error_code": "invalid_request", "status": null},
        "provenance": "wire-contract.md:1843-1848,2206-2218 object-level default applies only when instance is absent"
      },
      {
        "vector_id": "problem.object-not-found-invalid-instance-false",
        "operation": "problem",
        "input": {"cause": "not_found", "request_id": "req_example", "instance": false, "object_level": true, "idempotent": false},
        "expected": {"accepted": false, "error_code": "invalid_request", "status": null},
        "provenance": "wire-contract.md:1843-1848,2206-2218 object-level false is not an absent instance"
      },
      {
        "vector_id": "problem.object-not-found-invalid-instance-zero",
        "operation": "problem",
        "input": {"cause": "not_found", "request_id": "req_example", "instance": 0, "object_level": true, "idempotent": false},
        "expected": {"accepted": false, "error_code": "invalid_request", "status": null},
        "provenance": "wire-contract.md:1843-1848,2206-2218 object-level zero is not an absent instance"
      },
      {
        "vector_id": "problem.object-not-found-invalid-instance-array",
        "operation": "problem",
        "input": {"cause": "not_found", "request_id": "req_example", "instance": [], "object_level": true, "idempotent": false},
        "expected": {"accepted": false, "error_code": "invalid_request", "status": null},
        "provenance": "wire-contract.md:1843-1848,2206-2218 object-level arrays are invalid instance values"
      },
      {
        "vector_id": "problem.object-not-found-invalid-instance-object",
        "operation": "problem",
        "input": {"cause": "not_found", "request_id": "req_example", "instance": {}, "object_level": true, "idempotent": false},
        "expected": {"accepted": false, "error_code": "invalid_request", "status": null},
        "provenance": "wire-contract.md:1843-1848,2206-2218 object-level objects are invalid instance values"
      }
    ]
  }
}
```

<!-- BEGIN GENERATED: foundation-contract -->

| 下游产物 | 版本化机器源 |
| --- | --- |
| `json-schema/action-descriptor.json` | `schema.action-descriptor.v1` / Contract `1.0` |
| `json-schema/api-descriptor.json` | `schema.api-descriptor.v1` / Contract `1.0` |
| `json-schema/api-operation.json` | `schema.api-operation.v1` / Contract `1.0` |
| `json-schema/approval-request-operation.json` | `schema.approval-request-operation.v1` / Contract `1.0` |
| `json-schema/common-types.json` | `schema.common-types.v1` / Contract `1.0` |
| `json-schema/data-schema.json` | `schema.data-schema.v1` / Contract `1.0` |
| `json-schema/effective-action-descriptor.json` | `schema.effective-action-descriptor.v1` / Contract `1.0` |
| `json-schema/environment-binding.json` | `schema.environment-binding.v1` / Contract `1.0` |
| `json-schema/event-descriptor.json` | `schema.event-descriptor.v1` / Contract `1.0` |
| `json-schema/event-schema.json` | `schema.event-schema.v1` / Contract `1.0` |
| `json-schema/hook-descriptor.json` | `schema.hook-descriptor.v1` / Contract `1.0` |
| `json-schema/manifest-set.json` | `schema.manifest-set.v1` / Contract `1.0` |
| `json-schema/manifest.json` | `schema.manifest.v1` / Contract `1.0` |
| `json-schema/microfrontend-csp.json` | `schema.microfrontend-csp.v1` / Contract `1.0` |
| `json-schema/microfrontend-descriptor.json` | `schema.microfrontend-descriptor.v1` / Contract `1.0` |
| `json-schema/namespace-ownership.json` | `schema.namespace-ownership.v1` / Contract `1.0` |
| `json-schema/problem.json` | `schema.problem.v1` / Contract `1.0` |
| `json-schema/reconciliation-descriptor.json` | `schema.reconciliation-descriptor.v1` / Contract `1.0` |
| `json-schema/registration-facts.json` | `schema.registration-facts.v1` / Contract `1.0` |
| `json-schema/resource-attribute.json` | `schema.resource-attribute.v1` / Contract `1.0` |
| `json-schema/resource-descriptor.json` | `schema.resource-descriptor.v1` / Contract `1.0` |
| `json-schema/sdk-requirement.json` | `schema.sdk-requirement.v1` / Contract `1.0` |
| `json-schema/usage-meter-descriptor.json` | `schema.usage-meter-descriptor.v1` / Contract `1.0` |
| `json-schema/workload-descriptor.json` | `schema.workload-descriptor.v1` / Contract `1.0` |
| `json-schema/workload-registration-descriptor-preimage.json` | `schema.workload-registration-descriptor-preimage.v1` / Contract `1.0` |
| `json-schema/workload-registration-descriptor.json` | `schema.workload-registration-descriptor.v1` / Contract `1.0` |
| `openapi/foundation.json` | `catalog.s02.v1` / Contract `1.0` |
| `vectors/compatibility.json` | `vectors.compatibility.v1` / Contract `1.0` |
| `vectors/jcs.json` | `vectors.jcs.v1` / Contract `1.0` |
| `vectors/manifest.json` | `vectors.manifest.v1` / Contract `1.0` |
| `vectors/problem.json` | `vectors.problem.v1` / Contract `1.0` |
| `vectors/registration-facts.json` | `vectors.registration-facts.v1` / Contract `1.0` |
| `vectors/workload-registration-jws.json` | `vectors.workload-registration-jws.v1` / Contract `1.0` |
| `vectors/workload-registration.json` | `vectors.workload-registration.v1` / Contract `1.0` |

catalog/schema/vector/generator SemVer：`0.2.0` / `0.2.0` / `0.2.0` / `0.2.0`。OpenAPI 覆盖本片 Manifest 提交/读取、revision 与 Workload registration 路径及共享 components；第 10 章其余路径仍为 UNCOVERED。

本纵切不覆盖：registration_revision 首次分配值、并发和恢复分配规则；生产 TrustBundle/bootstrap 与真实注册签名密钥管理；Principal/Execution/Policy/Trust/Fence/HTTP 全量对象与完整第 10 章 OpenAPI；完整 L2/L3 与其余领域的真实副作用；真实 Foundation/IdP/Postgres/Collector 组件；生产门禁、真实副作用与部署安全。

<!-- END GENERATED: foundation-contract -->

### 13.2 测试根与 fixture 隔离

conformance fixture 使用独立测试 root、测试 signing key 和 `test_only` 包装。测试材料不得进入生产 TrustBundle、生产镜像、默认配置、生产 capabilities 或任何生产 trust store；生产启动和 bootstrap 必须拒绝测试 root/key 标识及带 fixture profile 的 SDK 实例。

测试 fixture 只能用于单元、集成和 conformance，不构成 standalone 部署、可选 SDK、生产 adapter、影子 IAM 或运行时切换。通过 fixture 测试不能作为真实平台互操作证明；生产进程不得因未配置 Foundation 而回退到 fixture/本地策略。

### 13.3 真实平台互操作

官方 Python/TypeScript SDK 必须分别对真实 Foundation Core 执行 bootstrap、Manifest 接受、快照/attestation 刷新、fresh fence、LOCAL_READ 的 ReplayGuard 消费、审计/Usage 和错误向量；审批 Case/Grant/Permit/回调互操作在 SDK 与 Core 声明 OA 能力并纳入发布矩阵后必须执行。SDK 1.0/Core 1.0 GA 不因 OA 契约冻结而要求可执行 OA，但声明 `CRITICAL_APPROVAL` 的业务必须等待该联合证据。mock/fixture 只能减少单元测试成本，不能作为 GA 或生产接入证据。

互操作至少覆盖：当前 minor 与上一 minor、未知 `required_features` 拒绝、未知 critical 扩展拒绝、major 不兼容拒绝、同 major 兼容新增接受、方案/错误/event/approval schema 一致、跨 SDK tenant 隔离、FenceAttestation 与 PolicyAttestation 验签路径分离、Policy 合成不泄漏其他 tenant 元数据。Foundation 侧也必须运行对应 reader 测试，不能只验证 SDK 自报。

没有官方 SDK 的语言不得作为 Foundation 受纳管业务的生产接入语言，不得自造生产客户端、包装出第二套 PEP 或使用临时 adapter 上线；必须改用受支持语言或等待官方 SDK。业务可以在开发期使用官方 SDK 的测试 profile，但生产必须使用真实 Foundation、已接受 Manifest 和有效信任材料。

conformance 报告至少记录 kit 版本、Foundation 实现 digest、SDK 包版本、Contract 版本、测试 profile、通过/失败向量和运行时间。报告不替代签名、审计或生产 readiness；任一 critical 向量失败即不得 GA。

## 14. 未实施与待实测清单

### 14.1 尚未实施或未形成交付证据

| 项目 | 关闭条件 |
| --- | --- |
| 可执行 JSON Schema/OpenAPI 与 CI 生成 | 由本文生成、版本化发布、所有对象闭合且无 unrestricted object |
| Conformance kit 与正负向量 | JCS/JWS/SemanticHeaders/Principal/Execution/RBAC/PolicyComposition/ResourceFacts/AuthorizationScope/Envelope/Policy/Error/Event/Approval/Permit/Replay/Fence/FenceAttestation/Registration/Usage 向量可自动运行 |
| 测试根隔离与生产启动拒绝 | fixture/test root 在 production 配置、镜像和 bootstrap 中不可用 |
| Bootstrap pin 与根轮换 | 唯一完整自包含 pin（root_id/public_key_jwk/root_digest/thumbprint/min revision/trust_domain）生效；digest-only、缺 thumbprint、测试根、自签根、缺持有证明和无带外 pin 更新的紧急轮换全部拒绝 |
| Python/TypeScript 官方 SDK 真实互操作 | 两个 SDK 对真实 Foundation 完成全部 GA profile |
| Foundation primary 快照/fence 与二次检查 | 响应内嵌完整当前策略/FenceAttestation/trust/exact identity facts/RegistrationFacts；撤销提交后零新 allow；旧响应不可用于第二操作；未知核心字段拒绝 |
| Policy 合成与 RBAC 编译 | GLOBAL/tenant/caller 合成只含目标 tenant/caller、DENY 优先、无跨 tenant 元数据；`policy_dependencies`/`composition_digest`/per-source rule 摘要可重算；compiler owner/revision/version 与恢复检查点一致 |
| Principal/Execution 与身份事实 | stable principal 跨 session 不变、execution digest 变化可验证；OrgUnit 状态进入 IdentitySnapshot/Fence facts，禁用后 `ORG_UNIT_ID` 不再匹配；RoleBinding 编译可复现且不读取 role hint |
| ReplayStore/NonceStore | 所有受保护请求（含 LOCAL_READ）跨实例/重启原子去重；业务幂等重试新 jti + 同 Idempotency-Key；NonceStore 跨实例/恢复正确 |
| 撤销游标/gap/replay与注册投影 | MANIFEST/WORKLOAD/MICROFRONTEND 撤销可表达；完整 RegistrationSnapshot 覆盖所有被引用当前状态及 tombstone，1000+ 撤销后冷启动不复活旧对象；view 撤销只影响 Portal；事件丢失、乱序和缺口下不扩大授权 |
| ResourceFacts 与条件求值 | `RESOURCE_ATTRIBUTE` 只读取签名摘要绑定的内存投影；篡改属性/资源 ID/version 保留旧 digest 拒绝；敏感值不进入日志/审计/事件 |
| FenceAttestation 与完整快照分离 | fence 使用独立 schema/domain/签名用途和五组件摘要，不要求重算完整 IdentitySnapshot；后台快照使用 PolicyAttestation 五组件（含 RegistrationSnapshot） |
| Policy/DataScope 编译器与预算执行 | 未知字段/算子、超限、分页前编译全部 fail-closed |
| ApprovalCase/Grant/Permit/回调 inbox | 无 Grant 的 APPROVAL_REQUEST 可创建 Case但不能执行；重放、乱序、自批、绑定变化、撤销、EXHAUSTED+匹配 Permit、消费后 grant_digest、第二次 fence 后签发、丢响应幂等恢复、未发送 reuse、已发送禁止新 Permit 重发均正确 |
| 审计/Usage outbox/inbox 与投影 | at-least-once、聚合序列、gap/replay 和更正可重建 |
| Usage 符号与更正 | negative CHARGE、超额/跨 tenant REVERSAL、无 reason/scope ADJUSTMENT 均拒绝，投影与原始引用可重算 |
| 滚动升级/回滚工具与恢复检查点 | expand-migrate-contract 可演练，恢复不复活旧 allow |

### 14.2 待实测

| 测试域 | 必须验证的边界 |
| --- | --- |
| 时间与 freshness | `age==max_stale`、`effective_now==valid_until`、未来时间、wall 回拨、monotonic 注入、离线重启必须在线重 attestation |
| 签名与编码 | 重复键、非规范 JCS、semantic headers 多值/重复/空/非法名、错误 kid/usage、FenceAttestation 与 PolicyAttestation 用途分离、测试 key、key 轮换/撤销 |
| Bootstrap pin | 完整自包含 pin 成功；digest-only/`SHA256_DIGEST`、缺 JWK/thumbprint、响应 JWK/root_digest 不匹配、低于 min revision 均拒绝 |
| Manifest/版本 | unknown feature、`min_reader_minor`、major 不兼容、同 revision 不同 digest |
| fence 线性化 | primary 撤销与 fence 并发、Manifest 撤销与 policy head/fence epoch 同事务、二次检查插入撤销、同 epoch 不同 state digest、read replica/缓存不可替代、未知核心字段拒绝 |
| 身份与组织 | 禁用/恢复 OrgUnit、membership 不变、`ORG_UNIT_ID` 立即拒绝；OrgUnit 的 identity revision/epoch 严格推进；缺失/跨 tenant/过期事实拒绝 |
| 策略合成 | GLOBAL/tenant DENY + caller ALLOW 拒绝；其他 tenant 元数据泄漏检查；依赖/composition/source digest 篡改拒绝；compiler revision 可区分 |
| ResourceFacts | u1/u2 owner allow/deny；属性/资源 ID/version 篡改与旧 digest 拒绝；集合级属性与逐行 DataScope 边界 |
| 审批/Permit | 首次申请无 Grant 可创建 PENDING Case但不能执行；回调重放/乱序、自批换 session、双人重复、Grant 绑定、GetCurrent 不扣次、EXHAUSTED+匹配 Permit、消费后 digest、第二次 fence 后签发、丢响应新 nonce/proof 幂等恢复、未发送 reuse、SEND_STARTED 后拒绝新 Permit |
| 重放/jti | 两实例/重启重复、LOCAL_READ 重复、同 jti 异 binding、新 jti 同 Idempotency-Key、Store 不可用 fail-closed |
| 异步记录 | 带 `scope_digest` 字段 schema 拒绝；worker 从 `authorization_scope` 重算摘要并与父 scope/新 Envelope 一致；队列篡改和过期 deadline 拒绝 |
| 幂等/结果未知 | 同键同体重放、同键异体 409、提交后断连、对账不产生第二次副作用 |
| 游标/oracle | 授权变化、filter 变化、过期游标、无权与不存在不可区分、分页/计数一致 |
| 事件 | 重复、乱序、gap、replay、同 sequence 不同 digest、跨 aggregate 不排序 |
| DataScope | 字段/算子不支持、映射 digest 变化、分页/总数/导出一致、空结果不放大 |
| 恢复/灾备 | PITR 丢失撤销、epoch 提升、Nonce/Replay 水位恢复、Grant/Permit/attestation/outbox 对账、compiler owner/revision/composition 恢复、quarantine |
| 容量/DoS | 快照/策略/事件大小、规则深度、签名并发、慢消费者、背压和配额 |
| 互操作 | 两 SDK 当前/上一 minor、真实 Foundation、错误码和事件 schema 一致 |

未通过上述实测前，只能声明契约冻结和测试计划，不得声明生产可用。任何未实施项不得以关闭验签、放宽 freshness、接受 fixture、回退本地 allow 或增加第二事实源绕过。
