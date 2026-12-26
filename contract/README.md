# Foundation Contract

本包从 `docs/design/foundation/wire-contract.md` 的精确顶层 `foundation-contract` 机器块生成闭合 JSON Schema 2020-12、OpenAPI 3.1 components/paths、catalog 和语言中立向量，并把机器身份与非语义 prose provenance 分开。当前交付包含 S01–S08 领域对象，其中 S08 提供完整第 10 章 OpenAPI、显式 CloudEvent 上下文、精确 Usage/兼容语义与 80 条向量。S05-06 累计十八项 public operation；它不是生产 HTTP 服务、真实 Foundation Core、完整 Policy 实现或 SDK GA。

## 安装与生成

在仓库根目录执行：

```bash
uv sync --project contract --frozen
uv run --project contract --frozen foundation-contract generate \
  --source docs/design/foundation/wire-contract.md \
  --output contract/generated \
  --provenance-output contract/provenance/wire-source.json
uv run --project contract --frozen foundation-contract generate \
  --source docs/design/foundation/wire-contract.md \
  --output contract/generated \
  --provenance-output contract/provenance/wire-source.json \
  --check
uv run --project contract --frozen foundation-contract validate \
  --catalog contract/generated/catalog.json \
  --source docs/design/foundation/wire-contract.md \
  --provenance contract/provenance/wire-source.json
uv run --project contract --frozen pytest contract/tests
```

Wire Markdown 的 125 个显式机器块是 machine identity 的唯一输入。`wire_identity.py` 以严格 UTF-8、精确 fence、闭合 JSON、RFC 8785 和按 `source_id` UTF-8 字节排序构造 `omni.foundation.machine-manifest.v1`，再以 `omni.foundation.catalog-machine-identity.v1` 域摘要；prose、块位置、原始文件字节、generation profile 与 artifact hashes 均不进入该身份。`contract/provenance/wire-source.json` 独立记录源路径、原始文件 SHA-256、prose projection digest、块行号/摘要和最终 `omni.foundation.wire-provenance.v1` 摘要，不进入 catalog 或语义生成树。生成器不改写 Wire；`--check` 分别报告 semantic artifact drift 与 provenance drift，纯 prose 或 format-only 变异只报告 provenance drift。禁止手改 `contract/generated` 或 sidecar 绕过生成器。`schema://Name#/fragment` 是 Wire 构造块内的机械引用；生成器把引用定义合并到消费 schema 的本地 `$defs`，生成物不残留该自定义引用，所有独立 JSON Schema 的 `#/$defs/...` 都可在其自身 canonical absolute `$id` 下解析。OpenAPI component 副本移除 `$id`，递归引用机械改写为 `#/components/schemas/<name>/$defs/...`，由文档根解析；全部 components 必须通过 Draft 2020-12 metaschema 和 OpenAPI 校验，不得含非空 fragment `$id`。

`generation-profile.json` 是随包发布的冻结 ABI/version 输入：它包含 30 条 OpenAPI operation（含状态码、header、条件 GET 与幂等规则）、Problem 状态映射、`FORBIDDEN_SIDE_EFFECTS`、`MAX_REVISION`、`POLICY_WORK_UNITS_FORMULA`、digest domain、S06/S07/S08 向量 operation/绑定/错误规则，以及 Contract `1.0`、catalog/schema/vector `0.10.0`、Contract generator `0.8.0`、Python/TypeScript generator `0.6.0`。catalog 以独立 `generation_profile` 记录其 schema/version/canonical digest；profile 不进入 machine identity。缺失、未知或篡改 profile 均 fail-closed。

本变更写集禁止修改 `docs/design/foundation/wire-contract.md`。Wire 中原有 `BEGIN/END GENERATED` 片段只作为 prose projection 被固定标记替换，不进入 machine identity，生成器也不回写 Wire；当前版本、operation 规则与生成物清单以 `generation-profile.json`、catalog 和 provenance sidecar 为准。

## 制品打包与资源定位

`contract/generated` 始终是唯一受版本控制的语义生成源。源码 checkout 运行时按已加载包的位置解析该生成源；构建 wheel 时由 Hatchling 将同一棵 `generated/` 树映射到安装后的 `foundation_contract/generated/`，不向源码包目录提交第二份副本。sdist 保留生成源根目录 `generated/`，从 sdist 正常构建的 wheel 使用同一映射携带资源。`foundation_contract/generation-profile.json` 随模块打包；仓库内的 `contract/provenance/wire-source.json` 只用于审阅与独立校验，不进入 catalog/SDK 运行时制品或发布包，也不改变现有发布策略。

正常安装后的 wheel 与 sdist 只从已安装的 `foundation_contract/generated/` 读取 catalog、JSON Schema 及其他生成制品，不依赖进程 cwd、仓库源码或 `PYTHONPATH`；源码 checkout 与安装制品的解析路径明确分开，不存在跳回旧外部布局的兼容回退。`contract/tests/test_archives.py` 会构建并逐文件审计 wheel/sdist、再从 sdist 构建 wheel，并把真实 wheel 与 sdist 正常安装到仓库外的独立环境，验证五个消费模块的默认资源解析与 `execute_policy_operation` 公共入口。

## S05-04 Policy operation runtime

`PolicyOperationRegistry` 是 18 个目标 operation 的唯一机器权威。每条记录包含 request/result schema、`implemented_in_stage`、`effective_now`、`proof_kind`、预算 profile、ordered predicates、allowed errors、required cases、surface 与 UNCOVERED 边界。`PolicyOperationRequest` 和 `PolicyOperationResult` 的 18 个闭合分支、Python/TypeScript 线类型及 catalog inventory 均由该 registry 生成。

每个 operation 的 `predicate_ids` 必须是 global `error_precedence` 的严格有序子序列；generator 同时校验 rank、适用 predicate 与顺序，改变顺序会使生成失败。Python Contract raw parser 在 schema/canonicalization 前拒绝解析后 IEEE-754 double 非有限或绝对值超过 `9007199254740991` 的 JSON number（不按 token 是否为整数判断，例如 `9007199254740991.5` 解析为 `9007199254740992` 必须拒绝）。

S05-02 从 catalog 的 `policy_operation_registry.stage_allowlists["S05-02"]` 精确派生六个 callable operation：`data_scope_compile`、`data_scope_digest`、`data_scope_validate`、`hook_expression_validate`、`policy_expr_validate`、`policy_scope_validate`；S05-03 新增 `policy_source_digest`、`policy_composition_digest`、`policy_rbac_inputs_digest` 与 `policy_rbac_compile`；S05-04 从 `stage_allowlists["S05-04"]` 精确派生累计十四个 callable operation，新增 policy_fragment_digest、policy_bundle_compile、policy_bundle_self_validate、policy_bundle_provenance_validate；S05-05 从 `stage_allowlists["S05-05"]` 精确派生累计十八个 callable operation，新增 `authorization_data_scope_validate`、`delegation_constraints_validate`、`policy_decision` 与 `policy_head_validate`，此后 `future_operation_count=0`。`foundation_contract.execute_policy_operation(raw_bytes)` 是唯一的 Policy public dispatcher；operation 同名函数均为模块私有，不从 package root 导出。未知 operation、旧 `policy_bundle_validate` 与 `run_policy_operation` 均无 route、stub、wrapper 或 alias，也不存在第 19 个路由。raw 拒绝路径无法可靠确定 operation identity，或 identity 不在 inventory 时，结果为 `operation="unknown"` 的 result 侧哨兵：仅 `invalid_request`、结果字段全空、`matched_rule_ids=[]`、固定五项 `suppressed_effects`，不 route、不执行语义；`unknown` 由 generator 物化为 `PolicyOperationResult.$defs/UnknownResult`，不出现在 request、inventory、registry 或 stage allowlist 中，不新增 feature、不升级 minor。

S05-03 的四个 operation 使用同一 raw-byte dispatcher、同一 `S05_OPERATION_BUDGET_V1` 与同一错误优先级。`policy_source_digest` 的闭合 request 为 `{operation,source_kind,scope,role_definition,role_binding,permission,direct_rule,resource_attribute_type_map}`：`ROLE_BINDING` 要求 role/binding/permission 非 null 且 `direct_rule` 为 null，`DIRECT` 反之；role/binding/`direct_rule.source_scope` 必须与 request scope 同 scope（否则 `integrity_error`），binding 必须引用同 revision 的 role 且 permission 必须是 role 的成员，preimage 为 `{permission,role_binding,role_definition,scope}` 或 `{direct_rule,scope}`，domain 为 `omni.foundation.policy-source.v1`。`policy_composition_digest` 要求 `policy_dependencies` 按 GLOBAL→TENANT→CALLER 严格排序且只含目标 scope 可用的依赖（乱序/重复为 `invalid_request`，其他 tenant/caller 为 `integrity_error`），preimage 为 `{policy_dependencies,rbac_compiler_owner,rbac_compiler_revision,rbac_compiler_version,scope}`，domain 为 `omni.foundation.policy-composition.v1`。`policy_rbac_inputs_digest` 把 1..3 个 `{scope,role_definitions,role_bindings}` 按 scope 秩排序后以 `omni.foundation.policy-rbac-inputs.v1` 摘要，非 ACTIVE 的历史项保留在 digest 中，ACTIVE binding 的 stale revision 整次拒绝。`policy_rbac_compile` 是唯一带 `effective_now` 的 S05-03 operation：缺失为 `invalid_request`；只编译 ACTIVE 且时间有效（`not_before <= effective_now < expires_at`，等号即过期）的 binding 与 role，每个 binding × permission 生成恰好一条 `ALLOW` 规则（`rule_id = "rb-" + SHA-256("omni.foundation.rbac-rule-id.v1" || 0x00 || JCS({scope_key,role_binding_id,role_binding_revision,role_id,role_definition_revision,permission_id}))`，`source_digest` 与 standalone source digest 共用同一 preimage），输出 `{effective_actions,policy_revision,rules,scope}` 以 `omni.foundation.policy-fragment.v1` 摘要。四个 operation 的 work units 均按 `json_nodes + policy_expr_nodes + 2*rule_count + 2*effective_action_count + relation_edge_count` 计算，任一聚合或局部预算超限返回 `invalid_request`、结果全空、零副作用。

`data_scope_validate` 的 request 固定为闭合的 `{operation,value,resource_attribute_type_map}`。type map 始终必填且 key 集必须精确等于 `value.expression` 实际引用到的 `RESOURCE_ATTRIBUTE.name`；无资源属性时写 `{}`。成功返回 canonical DataScope 和 `digest=value.scope_digest`；拒绝返回全空 canonical/digest/派生 proof/decision、空 `matched_rule_ids`、固定五项 `suppressed_effects`，实际 `side_effects=[]`。accepted 的 `suppressed_effects` 为空。

所有入口只接收原始 UTF-8 bytes。重复 object member、leading UTF-8 BOM、非法 UTF-8/Unicode、NaN/Infinity，以及解析后 double 非有限或绝对值超过 RFC 8785 safe integer `9007199254740991` 的普通、小数或指数数字，都在 schema/canonicalization 前返回 `invalid_request`。拒绝结果的 `operation` 由三端相同的 raw-prefix 单调单遍扫描确定：取首个顶层 `operation` 成员的 string 值；BOM、非法 UTF-8、非 string 值或无法按 JSON 语法跳过的前置值均视为不可确定并使用 `unknown` 哨兵。不构造 last-wins object，所有 public 结果直接满足 generated `PolicyOperationResult`。PolicyExpr 限制为 256 nodes / depth 16 / fanout 64 / 64 属性引用 / 65,536 canonical bytes / 4,096 instructions / 10 ms；DataScope 限制为 128 nodes / depth 8 / fanout 32 / 32 属性引用 / 32,768 canonical bytes / 2,048 instructions / 10 ms。公共调用的 50 ms aggregate deadline 使用真实 monotonic clock，覆盖 raw parse、generated schema、语义执行和成功返回前最终检查。`AND`/`OR` 的每个参数先递归规范化，再以规范化副本的完整 canonical JCS bytes 作为排序与唯一性依据；调用方必须已按该键升序且唯一。接收方验证并拒绝未排序、重复、额外标记、未知或非法结构，不自动重排或去重。`STRING_SET` 是无序集合，规范化时按完整元素 canonical bytes 排序，但重复仍拒绝。

`policy_expr_validate` 与 `hook_expression_validate` 没有 resource attribute type map，因此 `RESOURCE_ATTRIBUTE.name` 在这两个 operation 中只作受限未绑定操作数：按算子的 generated signature table 逐槽位枚举兼容签名，仅当恰好一个签名兼容时接受（`IN(unbound,unbound)` 唯一对应 STRING/STRING_SET，接受；`CONTAINS(unbound,STRING)` 在 STRING/STRING_SET 之间二义，拒绝；多个 UNBOUND 同样按唯一签名判定，不使用"恰好一个未绑定"启发式），普通来源或两个明确类型之间仍执行严格类型匹配。`data_scope_validate/digest/compile` 不做这种通配，必须用精确 type map 解析实际资源属性。`required_features`/`available_features` 的成员校验只读取 generated `catalog.features`，未登记名称在任何 source/type-map/digest 关系工作之前返回 `invalid_request`。

S05-04 的四个 operation 使用同一 raw-byte dispatcher、聚合预算与错误优先级。`policy_fragment_digest` 对规范化后的 `{scope,policy_revision,rules,effective_actions}`（无序数组排序、rule 以 `(source_scope.scope_key,rule_id)` 唯一、effective action 以 action 唯一、descriptor digest 重算）以 `omni.foundation.policy-fragment.v1` 摘要。`policy_bundle_compile` 接收完整 PolicyCompileInput（含 `effective_now`），要求 fragments、policy_dependencies 与 rbac_inputs 按位置一一对应且 fragment digest、dependency revision、per-scope rbac_input_digest（`omni.foundation.rbac-input.v1`）精确一致，每个 descriptor 在合并前重算自身 digest，合并时同一 action 取最高 effective category 与最严格 max_stale，`manifest_set_digest` 从 rules 与 effective actions 的 action→Manifest 映射精确重算，bundle 窗口必须等于 input_windows 交集，输出 bundle 的 `content_digest` 以 `omni.foundation.policy-bundle.v1` 对去除 `content_digest/content_signatures` 的完整 bundle 计算，并作为结果 digest。`policy_bundle_self_validate` 只接收 bundle：在 descriptor digest 复算前，`effective_actions` 的逐字节相同重复为 `invalid_request`，同一 action identity 的不同 canonical body 继续为 `integrity_error`；随后重算 composition/manifest-set/content digest 与内部关系，成功结果固定 `proof_kind="SELF_ONLY"`、`provenance_proof=null`、digest 为 content digest，不输出 provenance、ALLOW、Grant、Permit 或执行证明；closed request 携带任何 provenance context 字段为 `invalid_request`。`policy_bundle_provenance_validate` 接收完整 PolicyBundleValidationContext（含 `effective_now`）：先执行 self 校验，再校验 available_features 覆盖、fragment/dependency/RBAC input 三元组、bundle rules/effective actions 与 fragments 精确相等、type map 精确覆盖、每条 DIRECT/ROLE_BINDING 规则的来源 digest、外部 manifest_actions 精确映射与时间窗；成功结果 `proof_kind="PROVENANCE"` 并携带完整 `PolicyProvenanceProof`（`canonical_hex` 覆盖 proof 去 `proof_digest`，`digest` 等于以 `omni.foundation.policy-provenance-proof.v1` 域重算的 `proof_digest`），proof 不含 decision/effect/Grant/Permit。`effective_now` 只属于 compile 与 provenance validate：缺失为 `invalid_request`，不在 `[not_before, valid_until)` 内（等号即过期）为 `snapshot_stale`；双缺陷按 scope/digest/relation 先于 time 的固定顺序判定。S05-04 的四个 operation 与 self/provenance 校验把 generated catalog.features 作为 feature 名称的唯一权威：请求内任何 feature 数组（rule/bundle 的 required_features、available_features）出现 catalog 之外的名称都在 scope/digest 等语义求值之前以 invalid_request 拒绝，bundle.required_features 必须精确等于规则与 effective actions 实际推导的并集，provenance context 的 available_features 必须属于 catalog 且覆盖 bundle required features。当前 catalog 登记 approval-grant-v1、policy-ast-v1、policy-rbac-v1、resource-attributes-v1、resource-instance-digest-v1 五项。规则 `required_features` 还必须与按规则语义推导的集合精确相等：`ROLE_BINDING` 规则推导出 `policy-rbac-v1`，`conditions` 或 `data_scope` 不为 null 时再加入 `policy-ast-v1`；三端 S05-03 编译器与 S05-04 闭合检查现共用同一规则来源推导，`ROLE_BINDING` 从 `conditions` 与 `data_scope.expression` 中的 `RESOURCE_ATTRIBUTE`/`RESOURCE_INSTANCE` 推导相应来源 feature，并与 marker 和 DataScope `required_features` 合并、去重、排序，因此 `policy_rbac_compile` 产出的规则可以通过 S05-04 fragment/bundle operation 的闭合检查；`DIRECT` 规则不推导这两个 marker，声明任一项即破坏闭合。

92 条 Policy vectors 仍由 `vectors/policy.json` 以 `inventory_only=true` 冻结，`runnable_operations=[]`；S05-02 的 85 条可执行 case 位于 `conformance/policy/oracle/cases/datascope-validate.json` 与 `ast-datascope.json`，S05-03 的 85 条可执行 case 位于 `cases/rbac-provenance.json`（28 accepted / 57 rejected），S05-04 的 85 条可执行 case 位于 `cases/fragment-bundle.json`（45）与 `cases/bundle-self-provenance.json`（40）（合计 16 accepted / 69 rejected，含 fragment/bundle/self/provenance 正反例、self/provenance 类型互斥、旧 alias 拒绝、feature 闭合、missing/stale effective_now、双缺陷优先级、四项 operation 的 request-bytes/deadline limit+1 与 runtime fault），S05-05 的 59 条可执行 case 位于 `cases/decision-head.json`（`policy_decision` 31、`delegation_constraints_validate` 12、`policy_head_validate` 8、`authorization_data_scope_validate` 8），均不计入历史 inventory。

测试继续执行 6 个 raw JSON 基础 case、6 个错误优先级 case、4 个完整 raw 请求的 plus-one 预算 case，并执行 S05-02 的 85 条 stage-owned case（DataScope validate、AST/DataScope、raw identity/`unknown` 哨兵、number/BOM、UNBOUND 签名、instruction 预算与 feature 优先级）、S05-03 的 85 条 stage-owned case（source/composition/inputs digest、RBAC compile、scope/revision/relation 拒绝、inactive history、time window、aggregate budget 与双缺陷优先级）与 S05-04 的 85 条 stage-owned case（fragment digest、bundle compile、self/provenance typed proof、完整 proof 深比较、feature/time/alias 拒绝与 aggregate budget）。S05-05 累计执行 314 条 stage-owned case（255 + 59），S05-06 不新增 case 并原样重跑同一批 314 条，fixture 索引为 534 条并由 `fixture-index.schema.json` 钉 `minItems=maxItems=534`，预算 case 仍为 16 条且本阶段不新增 budget fixture。case fixture hash 绑定实际送入三端 dispatcher 的顶层 request bytes；accepted request 通过 generated request schema，accepted/rejected expected 分别通过对应 generated result schema。预算 case 从 bytes 重算 1,048,576-byte、8,192-node、16,384-work-unit 和 50-ms 边界；node plus-one 的 work 为 8,201，work plus-one 为 16,385。真实 Policy service、业务查询、持久状态、审计、Grant/Permit 和网络副作用仍为 UNCOVERED。

## S05-05 Policy operation runtime

S05-05 在同一 raw-byte dispatcher、聚合预算与错误优先级上新增四个 operation；`stage_allowlists["S05-05"]` 与 callable dispatcher 都精确等于累计十八项；Wire 机器块 registry 的 `current_stage` 仍为 `S05-01`，`public_router_allowlist` 为空数组。catalog `policy_operation_inventory` 中这四项的 `uncovered` 为空，其余 14 个 operation 的占位串不变。四个 operation 的 predicate 顺序都是全局 `error_precedence` 的严格有序子序列：rank 1 `RAW_JSON_DUPLICATES`、rank 2 `UNKNOWN_OPERATION`、rank 3 `REQUEST_SCHEMA`、rank 4 `REQUIRED_TIME`、rank 5 `AGGREGATE_BUDGET`、rank 6 `CROSS_SCOPE_SOURCE`、rank 7 `DIGEST_PREIMAGE`、rank 8 `OBJECT_RELATION`、rank 9 `REVISION_MONOTONICITY`、rank 10 `MATERIAL_TIME_WINDOW`、rank 11 `AUTHORIZATION_WIDENING`、rank 12 `RUNTIME_EVALUATION_ERROR`、rank 13 `RUNTIME_INTERNAL_FAILURE`。

- `authorization_data_scope_validate`：纯 schema、缺字段、字段类型或请求形状错误先落在更早的 `invalid_request`；`effective_action` 自摘要、action/resource_type 三方一致、selector/实例绑定、DataScope 配对与摘要、field projection 配对及 `fields ⊆ declared_fields` 等跨对象关系失败为 rank 6 `integrity_error`，不返回 `context_mismatch`；`effective_freshness_class` 低于 `effective_action.effective_category`，或 `effective_action.effective_category == CRITICAL_APPROVAL` 而 `value.approval_required == false` 为 rank 11 `AUTHORIZATION_WIDENING` → `forbidden`（rejected、零副作用）。registry 中的 `CROSS_SCOPE_SOURCE` 与 `AUTHORIZATION_WIDENING` 均可达，`forbidden` 不是死分支；该 operation 与既有 ContextEnvelope 同类输入的错误码差异是新 operation 的 registry 语义，不是兼容层。既有 `attenuate_authorization_scope` 不修改，新 operation 与它的语义差异记录在设计 supersession 中。
- `delegation_constraints_validate`（D1-A）：比较范围 key 集是四个参与表达式的属性引用名并集——`data_scope.expression`、`parent_data_scope.expression`（存在时）、`resource_constraints`（非 null 时）、`parent_resource_constraints`（非 null 时）。引用但未在 `resource_attribute_type_map` 声明为 rank 3–5 `invalid_request`；声明但未被任何参与表达式引用（extra）为 rank 6 `integrity_error`，且必须先于 rank 7 与 rank 8，落地位置紧接 missing 与 data_scope/data_scope_digest 配对检查之后、DataScope 关系校验之前，三端与参考求值器使用同一顺序。时间窗字段 `not_before` 与 `expires_at` 可选、`effective_now` 必填：`effective_now` 严格早于 `not_before` 或等于/晚于 `expires_at` 为 rank 10 `snapshot_stale`，`not_before > expires_at` 为 `invalid_request`，两字段同时缺省则不触发时间谓词。`resource_constraints` 按 §5.1.2 DataScope 式 AND-root 结构收窄：父为 null 时子为任意合法表达式；父非 null 时子必须与父规范相等，或子根为 `AND` 且恰含一个与父规范相等的成员、其余参数为合法谓词；禁止 OR 包裹与否定父级；AND-root 分支下子 DataScope 除 `scope_id` 与 `scope_digest` 外的非表达式字段必须与父相等。`parent_resource_constraints` 缺失或为 null 时同样参与判定。其余情况为 rank 11 `forbidden`。
- `policy_decision`：bundle、rule 与 DataScope 声明的每个 feature 名必须属于 catalog `features`（否则 `invalid_request`），并对每条规则的 conditions 与非 null `data_scope.expression` 重新派生所需 feature，要求 `declared ⊇ derived`，缺项为 rank 8 `integrity_error`（声明多于派生合法，不使用等值闭包）；每条非 null `rule.data_scope.policy_revision` 必须等于 `bundle.policy_revision`，否则 rank 9 `revision_conflict`；多条命中 ALLOW 的 `field_projection` 取交集（`null` 表示不限制，交集为空为 `{"fields": []}` 而不是 DENY error），`data_scopes` 按集合语义规范化后按 canonical bytes 排序去重。`authorization_baseline` 存在时，按 action、resource_type、data_scope、field_projection 与有效期五维逐条比较命中 ALLOW 的有效授权，任一维扩大为 rank 11 `forbidden`（rejected、零副作用）；无 ALLOW 命中视为空集，不触发 rank 11。
- `policy_head_validate`：`previous=null` 时不施加 head 转移约束并继续执行全部独立校验；`value.head_revision == previous.head_revision` 时按各自 schema 规范化后做完整 canonical equality，全部字段相等视为幂等重放并继续独立校验，任一字段不同为 rank 9 `revision_conflict`；`value.head_revision == previous.head_revision + 1` 允许并继续 scope、policy revision、content digest、checkpoint、compiler、dependencies、revocation cursor 等既有单调与绑定校验；回退或跳级为 rank 9 `revision_conflict`。
- D2-C work units：`policy_head_validate` 的 `rule_count = len(bundle.rules)`（bundle 存在，否则 0）、`effective_action_count = len(bundle.effective_actions)`（bundle 存在，否则 0）、`relation_edge_count = len(value.policy_dependencies) + (previous 存在时) len(previous.policy_dependencies) + (checkpoint 存在时) len(checkpoint.policy_dependencies)`；`bundle.policy_dependencies` 不单独计入。`authorization_data_scope_validate` 与 `delegation_constraints_validate` 的三项均为 0。本阶段不新增 budget fixture。
- D3-B 求值预算：instruction 或 duration 超限时立即停止继续求值，不得返回部分 ALLOW；但必须以超限前已收集的匹配完成 rank 11 判定——存在 ALLOW 命中且其有效授权相对 `authorization_baseline` 扩大时为 rank 11 `forbidden`（rejected、零副作用），否则为 rank 12 `RUNTIME_EVALUATION_ERROR`（`DENY`、accepted_decision）。rank 11 不得因预算超限被跳过；duration 超限在完整求值后才发现时，匹配已完整，rank 11 按完整匹配判定。Wire §7.3「运行期任何超限立即 `DENY`，不能截断表达式、跳过规则或返回部分结果」的解释边界是：不得产生部分 ALLOW、不得为给出 allow 而截断表达式；rank 11 使用已收集匹配判定不属于「跳过规则以返回部分结果」。

S05-05 的必选 case 集按 operation 为 `delegation_constraints_validate` 13 条、`policy_decision` 32 条、`authorization_data_scope_validate` 7 条与 `policy_head_validate` 8 条。oracle 的 `injected_runtime_fault` 注入点位于 rank 11 求值之后，fault 可以是结构化对象以表达「扩大结果」；Contract、Python SDK 与 TypeScript 的公开入口均不读取共享、模块级或全局故障状态。Contract 与 Python SDK 通过不随 wheel/sdist 发布的 `conformance/policy/oracle/test_only_policy_fault.py` 按调用传入故障，并使用仅接收显式回调的无共享状态内部 dispatcher seam；TypeScript 在 `sdks/typescript/src/policy.ts` 的 `createPolicyOperationDispatcher` 上保留 rank-11 之后的显式注入点且不从 `index.ts` 导出，既有字符串 fault 仍走不进入 npm 包的 `sdks/typescript/src/test-only-policy-fault.ts`。

## S05-06 最终闭合门禁

S05-06 不新增 operation、不改 Wire、不改任何生成物：它把三端 `CURRENT_STAGE` 推进到 `S05-06`，`stage_allowlists["S05-06"]`、三端 callable dispatcher 与 conformance manifest 的 `callable_allowlist` 都精确等于同一组十八项，`future_operation_count=0`；catalog 顶层 `policy_operation_stage_allowlist` 保持为空数组，`policy_operation_inventory` 的 18 项均带 `implemented_in_stage`，Wire 机器块 registry 的 `current_stage` 仍为 `S05-01`、`public_router_allowlist` 为空数组。S05-06 拥有 0 条新 case，复用并原样重跑 S05-02 至 S05-05 累计的 314 条 stage-owned case；`conformance/policy/oracle/case-manifest.json` 的 `stage` 推进到 `S05-06`，runner 的阶段映射同步新增 `S05-06`。

制品级 oracle 在隔离安装后执行同一批 case：Python wheel、Python sdist 与 TS tarball 各自在独立环境中运行 296 条公开请求 case，并与 case 的 `expected` 逐条比对（accepted、error_code、canonical 摘要、digest、proof、decision、matched rule ids 与 suppressed effects）。其余 18 条 case 依赖 harness 注入控制（deadline 时钟、命名 runtime fault、预算测量），这些控制项按设计不进入公开请求，发布制品无法复现，因此仍只由源码级 oracle 覆盖，并在隔离报告中逐条登记。

## S04 对象与 schema

生成 catalog 当前包含 109 个 schema、13 个向量文件和 123 个 artifacts（连同 catalog 共 124 个生成文件）。S04 在 T01/S02/S03 基线上新增：

- ContextEnvelope、AuthorizationScope、ResourceFacts、ActionInvocation；
- RequestBinding、SemanticHeaders、HTTPBody；
- ReplayRecord、NonceRecord、AsyncContextRecord；
- FieldProjection 与 S03 ActorContext 直接复用。

既有 S03 身份与 S02 对象保持：

- Manifest、ManifestSet；
- WorkloadDescriptor、EnvironmentBinding、ReconciliationDescriptor；
- ResourceDescriptor、ResourceAttribute；
- ActionDescriptor、EffectiveActionDescriptor；
- ApiDescriptor、ApiOperation、SdkRequirement；
- HookDescriptor、MicrofrontendDescriptor、MicrofrontendCSP；
- EventDescriptor、DataSchema、EventSchema、UsageMeterDescriptor；
- NamespaceOwnership、ApprovalRequestOperation；
- CommonTypes 与既有 Problem。

具体文件见 `contract/generated/json-schema/`。所有核心对象使用 `additionalProperties:false`；扩展和事件属性映射只在具备 `propertyNames`、尺寸上限和闭合值 schema 时声明为 bounded map。S02 只在调用方提供权威 ownership facts 时检查对应 namespace 所有权；S03 不假设存在注册事实源。

S03 身份 extensions 与 S04 Context 对象的 extensions 只检查 namespace 语法、bounded JSON 和凭证材料拒绝；本片没有 namespace 注册事实源，因此 registered namespace enforcement 明确为 UNCOVERED。ContextEnvelope 与 AsyncContextRecord 的闭合 schema 明确拒绝 `scope_digest`、顶层重复身份字段和原始凭证。

OpenAPI 继续包含既有最小路径：Manifest 提交、Manifest revision 读取、Workload registration 提交和 RegistrationFacts 状态读取。S03 身份、S04 Context 与 S05 Policy request/result 均作为共享 components 发布，没有虚构 Policy HTTP 路径；真实 handler 仍由后续切片实现。

## 可调用 API

Policy 唯一公共入口为 `foundation_contract.execute_policy_operation(raw_bytes)`。成功结果返回 JCS `canonical_hex` 与 schema 规定的 digest（digest 仅在 DataScope validate/digest/compile 与 S05-03/S05-04 的 digest/proof 类 operation 非空）；拒绝结果没有部分 canonical/digest，固定返回五项 suppressed effects 且不执行 parser 之后的任何业务副作用。该入口覆盖上述累计十八项；decision、head 与授权约束已在本阶段实现，真实 Policy service、持久 State、PEP 与业务 SQL/query executor 仍不属于本片。

`foundation_contract.manifest` 提供纯函数：

- `validate_manifest(value, registered_extension_namespaces=..., namespace_ownerships=..., effective_now=...)`：校验闭合结构、reader feature 兼容、固定 UTC 时间、module namespace、引用、内置 action 最低风险、category/freshness/idempotency、Hook/审批路径、EventSchema、CSP、扩展、JWS protected header 与 namespace 所有权；提供 ownership 时，resource/action/meter 和 `module_namespace` 都必须由 owner 为当前 publisher 的有效记录覆盖。
- `manifest_digest(value)`：按 `omni.foundation.manifest.v1` 对去除 `manifest_digest`/`signatures` 的 body 计算摘要。
- `check_manifest_submission(candidate, existing)`：先扫描全部同 revision 冲突，再判断幂等；同 revision 同 digest 返回 `IDEMPOTENT`，同 revision 不同 digest 或低于该 module 最大 revision 抛出 `revision_conflict`。
- `validate_manifest_set(value)`：对成员去重、排序并返回确定性 canonical bytes/digest；同 revision 不同 digest 抛出 `revision_conflict`。
- `validate_effective_action(value, manifest=..., policy_approval_required=..., hook_approval_required=..., approval_request_effective=...)`：强制 effective risk 不降低、Hook/策略审批要求提升到 `CRITICAL_APPROVAL`，并校验独立申请 action、模板、OA capability 和字段投影。
- `effective_action_digest(value)`：对去除自身 `action_descriptor_digest` 的完整 effective descriptor 计算摘要；不得用原始 ActionDescriptor 摘要代替。
- `derive_approval_request(...)`：按固定 domain 派生 ApprovalRequest operation digest 与完整 ApprovalOperation payload digest；目标 projection `null` 表示未限制，`{fields:[]}` 只允许空申请投影，非空目标要求申请为其子集。
- `validate_urn(kind, value)`：校验 resource/action/capability/meter URN 的严格小写 ASCII 字节、512 字节上限、1..63 段、resource-name 八层上限，以及 `tenant-` 加 tenant-id 的首段总长不超过 63 字节。
- `validate_namespace_ownership(...)`：候选 `kind` 支持 resource/action/capability/meter 以及 `namespace`；裸 namespace 不做 URN 补全。统一校验 owner/allowed-prefix 段边界、GLOBAL/TENANT、tenant 隔离、到期和 delegation revision；Manifest 还校验 owner publisher 与 publisher 一致。

`foundation_contract.identity_context` 提供身份领域纯函数：

- `principal_context_material(value)` / `principal_context_digest(value)`：按 schema 校验完整 PrincipalContext，对无序唯一 `org_unit_ids` 规范化后计算 bytes/digest；同一 principal 的 session、delegation 与角色变化不进入该 digest。
- `execution_context_material(value)` / `execution_context_digest(value)`：对完整 ExecutionContext（含 `session`、`delegation`、`assertion_reference`、identity revision/epoch 与 extensions）计算 digest；不允许挑字段子集或写入自身 digest。
- `external_subject_material(value)` / `external_subject_digest(value)`：仅对 `{issuer,subject}` 计算，不接收或保存 token、cookie、bearer 等原始凭证。
- `field_projection_material(value)` / `field_projection_digest(value)`：对无序唯一 `{fields}` 计算；空数组表示 no fields。字段名限制为 `^(?!.*[\r\n])[a-z][a-z0-9_]{0,63}$`，最多 256 项，DelegationGrant 必须与投影同时绑定 digest。
- `sign_actor_assertion(...)` / `actor_assertion_material(...)` / `verify_actor_assertion(...)`：测试签名与验签入口；JWS 只复用通用 JCS/Ed25519 helper。验签先闭合 schema、精确 audience/时间窗与单签名约束，再绑定原始 canonical body，并由实际验签 key 生成 RFC 7638 thumbprint 与唯一 ActorAssertionReference；随后构造完整 ExecutionContext/ActorContext。
- `validate_actor_context(value)`：重算 principal/execution digest，并拒绝 END_USER 缺 session、CALLER_ONLY 携带 user/session/delegation 等条件组错误。
- `sign_delegation_grant(...)` / `delegation_grant_digest(value)` / `delegation_chain_digest(digests)` / `validate_delegation_chain(...)`：proof trust lookup 返回经权威材料验证的 key、signer principal 与实际 signer workload；非根 grant 的每个 proof signer workload 必须等于父 `delegate_workload_id`。同时校验 audience、tenant/caller、current state 引用、root→leaf 链、时间、深度、action/resource/field projection 衰减和撤销；不创建运行时第二授权事实源。

`foundation_contract.context_envelope` 提供 S04 上下文与传输绑定纯函数/测试 adapter：

- `validate_resource_facts(value, resource_descriptor=...)` / `resource_facts_digest(...)`：按 ResourceDescriptor 校验 attribute 名称、required 与类型，返回完整 `{resource_id,version,attributes}` canonical bytes/digest；`STRING_SET` 摘要前排序，NUMBER 必须有限。
- `validate_authorization_scope(value, effective_action=..., resource_descriptor=..., declared_fields=..., expected_resource_instance_digest=...)` / `authorization_scope_digest(...)`：绑定 action/resource/selector/freshness/approval/deadline/operation/payload/ResourceFacts digest 和 field projection；拒绝 unknown field、collection/instance 替换、instance 摘要替换与 DataScope 提前实现。
- `attenuate_authorization_scope(parent, child, ...)`：只允许 field projection、freshness、approval 与 deadline 的机械缩窄，并要求 `parent_scope_digest` 等于父完整 scope 摘要；action/resource/operation/payload/facts/selector 必须逐字段相等。
- `validate_action_invocation(value, expected_scope=VerifiedAuthorizationScope, ...)`：实际调用对象不携带 `expected_scope` 或 ResourceFacts 自报 digest；比较基准只能由成功验签的 Envelope 或受信派生器生成，并以私有不透明 provenance snapshot 密封。裸 dict、普通对象、自报 scope/digest、缺失或伪造 seal 均使 ActionInvocation 校验失败。函数重算 facts digest，要求 action/resource/operation/payload 精确匹配，field projection 只能是签名值子集。
- `HTTPBody.create(raw_bytes, content_type=...)`、`normalize_semantic_headers(...)`、`build_request_binding(...)`、`verify_request_binding(...)`、`request_binding_digest(...)`：绑定规范化 method/URI/query 顺序、raw body bytes、semantic header 值序和 operation。`HTTPBody` raw bytes 私有，仅在同一次受控 build/verify 内使用，不提供公共 raw getter；`content_type` 在上限 256 字符、byte length 上限 16777216。凭证扫描按结构路径做精确豁免，只允许明确的 `authorization_scope` 与 `token_id_digest` 结构位置通过；extension 或 semantic header 使用同名键不获得豁免。header 名与扩展键仍先按 camel/kebab/snake 边界 tokenize，access/auth/token/secret/credential 等认证语义即使不含 Bearer 值也拒绝。同时拒绝 query 重名、空 query、重复 content-type、body/header/content-type 或实际请求篡改。
- `verify_context_envelope(compact_jws, trust_view=..., ...)`：保护 header 必须为 `typ:"omni-context-envelope+jws"` 与 `context_envelope_digest_domain`；先通过注入 trust view 解析 workload key 并完成 Ed25519 验签，再校验 signed canonical payload、ActorContext、assertion digest、identity revision、Scope、RequestBinding、audience、deadline、hop/parent 与 traceparent，返回带原始 JWS ASCII digest 的 `VerifiedContext`。返回的 `.scope` 是只能由可信验证路径构造的 `VerifiedAuthorizationScope`；Python 仅用模块私有 `WeakKeyDictionary` 注册 verified 对象身份，registry 中只存私有 canonical bytes；实例不保存 security snapshot，反射、替换公开字段或 re-copy 都不能伪造 provenance。`iat/nbf/exp` 保持 schema 的 NumericDate 上界；合法 schema 输入超出语言可表示时间时统一抛 `invalid_request`，不得泄漏未分类异常。`sign_context_envelope(...)` 只用于 test fixture。后续 hop 的 `parent_envelope_digest` 是 raw parent JWS ASCII 的普通 SHA-256，不带额外 domain。`aud` 只限定接收 workload，不能决定 tenant/caller；共享 audience 的 multi-tenant mapping 仍为 UNCOVERED 注册事实源。
- `ReplayGuard.consume(VerifiedContext)`、`InMemoryReplayStore`：keyspace 为 `(iss,aud,jti)`；LOCAL_READ消费 jti，重复/异 binding/持久记录重放拒绝；PUBLIC 豁免没有调用方布尔开关，只能由已验证 scope、已验证 EffectiveActionDescriptor 以及无 session/delegation/assertion 的 CALLER_ONLY ActorContext 共同派生；LOCAL_READ 始终消费 jti。adapter 仅用于测试。
- `InMemoryNonceStore.consume(...)`：独立 keyspace `(purpose,nonce)`，要求 128..256 bit canonical base64url nonce；不可用、过期或重放 fail-closed。该 adapter 不与 ReplayStore 共享状态。
- `sign_async_context_record(...)` / `async_context_record_digest(...)` / `verify_async_context_record(..., trust_view=...)` / `restore_async_context_record(..., current_actor=...)`：JWS payload 必须逐字节等于去除自身 digest/signatures 的 canonical record body，并真实完成 Ed25519 验签与 `record_digest` 重算；纯 verify 只验证签名、结构和记录自身的时间/匹配关系，restore/admission 还强制 current actor，且 session/delegation/assertion reference 必须双向 presence 相等：原值 null 时 current 必须 null，原值非 null 时必须完整 canonical 对象相等；session/delegation 不得做字段子集或仅语义等价比较。拒绝持久 `scope_digest`、凭证、过期 record、错误 workload/kid、tenant/session/delegation/assertion 的替换或单边 presence。

稳定错误分类：非法结构、非法 URI、非 UTC time、reader/feature 不兼容、categories/freshness、协议混填、CSP、EventSchema、未知扩展、签名 header/重复 kid 和字段投影越界为 `invalid_request`；URN 构造为 `invalid_urn`；digest 绑定失败为 `integrity_error`；同 revision 冲突、revision 回退为 `revision_conflict`；namespace 越权、跨 tenant 或过期事实为 `forbidden`。纯验证不执行写、发消息、签 Grant/Permit 或产生成功审计。

`WorkloadDescriptor.key_thumbprints` 可省略；出现时仍要求字符串数组且元素唯一。`NamespaceOwnership.tenant_id` 与 `delegation_id` 均为可选字段：`GLOBAL` 禁止出现 `tenant_id`，`TENANT` 必须出现，未委托时直接省略 `delegation_id`，不得写 `null`。Manifest 的 `module_namespace` 必填，事件类型只能使用该反向域名的严格段后缀。所有 `time` 和 `effective_now` 固定为 `YYYY-MM-DDTHH:mm:ss.sssZ`，恰好三位小数且使用字面 `Z`。Manifest 与微前端签名只做 Compact protected header 结构、`crit:["b64"] + b64:true` 注册扩展、allowlist 字段和重复 `kid` 拒绝；生产 TrustBundle 查找与加密验签仍为 UNCOVERED。

`EventSchema` 使用递归闭合的 `SchemaNode`：properties 中每个值必须是 Schema 节点对象，节点 type 只能是 `string`、`number`、`integer`、`boolean`、`null`、`array` 或 `object`；数组必须带递归 `items`，对象必须带闭合 properties 和 `additionalProperties:false`，raw scalar/array 作为属性定义会被拒绝。`event_type` 每段固定为 `[a-z][a-z0-9-]{0,62}`，并按段验证其动态 `module_namespace` 前缀和至少一个后缀段。

固定 digest domain 由 generated catalog 提供，调用方不能替换：Manifest、ManifestSet、EffectiveActionDescriptor、ApprovalOperation、ApprovalRequest operation/payload、EventSchema，S03 的 PrincipalContext、ExecutionContext、ActorContext、ActorAssertion、ExternalSubject、FieldProjection、DelegationGrant/Chain，以及 S04 的 ContextEnvelope、AuthorizationScope、ResourceFacts、RequestBinding、SemanticHeaders、HTTPBody 与 AsyncContextRecord 分别使用 Wire 第 1.3 章/第 5 章既定 domain。除 HTTPBody 对 raw bytes 使用 `SHA-256(UTF-8(domain) || 0x00 || raw_body)` 外，JCS 对象统一为 `SHA-256(UTF-8(domain) || 0x00 || JCS(value))`。

兼容元数据仍为 Contract `1.0`、`min_reader_minor=0`，feature 集为 `approval-grant-v1`、`policy-ast-v1`、`policy-rbac-v1`、`resource-attributes-v1` 与 `resource-instance-digest-v1`；generated `catalog.features` 是 feature 名称的唯一权威，SDK 不得维护私有 feature allowlist。B2 破坏性切换将 catalog/schema/vector 推进到 `0.10.0`、Contract generator 推进到 `0.8.0`、Python/TypeScript generator 推进到 `0.6.0`；generated `catalog.machine_identity` 只绑定显式 Wire 机器块，`generation_profile` 独立绑定工具链，schema/vector/OpenAPI 均使用 `x-machine-identity` 与 `x-generation-profile`。旧 `catalog_digest`、`x-catalog-digest`、`CATALOG_DIGEST`、`source.sha256` 与旧整文身份被直接移除，无别名、双字段、隐式 legacy fallback 或通用兼容读取。以下 S05-02/S05-04 等段落保留各阶段历史事实，不表示旧字段仍可使用。

## 向量与回归

`contract/generated/vectors/` 当前 13 个向量制品包含十二份共 619 条运行向量（166 accepted / 453 rejected；含 S07 46 条与 S08 80 条），另冻结一份 92 条 inventory-only Policy vectors（32/60）。T01、RegistrationFacts、S02–S08 的既有操作名和期望保持；Policy inventory 只用于追踪，不进入运行器。

下游 runner 的输入和输出形状固定如下；`value_ref` 已由生成器展开为 `value`，跨语言实现不需要读取 Wire 的引用语法：

| operation | input | accepted 结果 |
| --- | --- | --- |
| `manifest_validate` | `value` 及可选 `registered_extension_namespaces`、`namespace_ownerships`、`effective_now` | `canonical_hex` 与 `digest` |
| `manifest_submission` | `value`、`existing` | `status=ACCEPTED/IDEMPOTENT` |
| `manifest_set_validate` | `value` | 排序去重 entries 的 `canonical_hex` 与 `digest` |
| `effective_action_validate` | `value`、`manifest`、两个 promotion flags、可选 `approval_request_effective` | minus-self-field `canonical_hex` 与 `digest` |
| `approval_request_derive` | target scope/action、完整 ApprovalOperation、两个 field projection | operation `canonical_hex`/`digest`、`operation_digest`、`payload_digest` |
| `urn_validate` | `kind`、`value` | 仅 accepted；输出 canonical 等于输入 |
| `namespace_validate` | ownership、kind、candidate URN、`effective_now` | 仅 accepted |
| `principal_context_digest` | 完整 PrincipalContext | canonical bytes 与 `principal_digest` |
| `execution_context_digest` | 完整 ExecutionContext | canonical bytes 与 `execution_context_digest` |
| `external_subject_digest` | `{issuer,subject}` | canonical bytes 与 subject digest |
| `field_projection_digest` | `{fields}` | canonical bytes 与 field projection digest |
| `actor_context_validate` | 完整 ActorContext | minimum projection canonical bytes 与 digest |
| `actor_assertion_digest` | 完整签名 ActorAssertion | 去除 signatures 的 canonical bytes 与 digest |
| `actor_assertion_verify` | assertion、test-only key fixture、expected issuer/audience、effective time | assertion digest、实际 key reference、完整 execution/actor context digest |
| `delegation_validate` | signed grants、test-only proof keys、expected audience、current state references、principal bindings、effective time、revoked IDs | chain canonical bytes/digest、chain refs 和 remaining depth |
| `authorization_scope_validate` | 完整 scope、effective action、ResourceDescriptor、declared fields、可选实际 instance digest | scope canonical bytes 与 `scope_digest` |
| `resource_facts_validate` | ResourceFacts、ResourceDescriptor | canonical bytes 与完整 facts digest |
| `action_invocation_validate` | actual invocation、由验签 Envelope/受信派生器生成的 `VerifiedAuthorizationScope` seal、effective action、ResourceDescriptor、declared fields | 已验证 scope canonical bytes 与 digest |
| `semantic_headers_digest` | lowercase name → string[] | headers canonical bytes 与 digest |
| `http_body_digest` | `raw_base64` 与可选 content-type | raw-body domain digest |
| `request_binding_build` / `request_binding_validate` | method、URI、raw body、semantic headers、operation；validate 另有 binding | RequestBinding canonical bytes 与 digest |
| `raw_envelope_digest` | 原始 compact JWS ASCII | 无额外 domain 的原始 JWS digest |
| `context_envelope_validate` | compact JWS、test-only workload trust、effective action、ResourceDescriptor、declared fields、issuer/workload/audience/time | 内部构造 `VerifiedAuthorizationScope`；向量输出 scope digest、request binding digest、jti、verified kid 与 raw JWS digest；NumericDate 转换溢出为 `invalid_request` |
| `scope_attenuate` | parent/child scope、同 action/resource facts | child canonical bytes 与 digest |
| `replay_consume` | compact JWS、test-only workload trust、effective action、expected audience/time、initial records | 仅 accepted；可选 jti；PUBLIC 豁免由已验证事实派生 |
| `nonce_consume` | purpose、nonce、valid_until、effective time、initial records | 仅 accepted |
| `async_context_validate` | signed record、test-only workload trust、effective action/resource、declared fields、original workload、effective time | 纯记录验证；输出 signed record body canonical bytes、`record_digest` 与 verified kid，不执行 current actor admission |
| `async_context_restore` | 同 validate，并强制 current actor | 先纯验证，再要求 principal/epoch/revision 前进；session/delegation/assertion presence 双向一致，非 null session/delegation 必须完整 canonical 相等；拒绝单边 null、漏字段或替换 |

`approval_request_derive` 的 `canonical_hex` 是固定三字段 `ApprovalRequestOperation` 的 JCS 字节；payload canonical bytes 由完整 ApprovalOperation 重算，向量用 `payload_digest` 给出答案。拒绝向量不得返回任何 canonical/digest/status 字段。`manifest.reject.event-schema-empty-node` 明确覆盖空 JSON Schema 节点 `{}`，Contract 要求每个事件 schema 节点声明 `type`。`HookDescriptor.expression` 在 S02 只接受 `{operator:"TRUE"}`，不是完整 PolicyExpr；完整表达式归 S05。

每个 Machine vector 都带相同的 `forbidden_side_effects` 列表。Contract 测试直接调用上述实现并独立重算 accepted canonical bytes/digests；拒绝向量不得携带伪造派生输出。identity-context 向量制品显式标注 `test_only`，其 key/trust fixture 不构成生产 TrustBundle。S04 Envelope 与 Async record 向量使用真实 Ed25519 test-only key/trust fixture，执行签名 payload、protected header、原始 JWS bytes 与 record body 的验签；fixture 标记 `test_only:true`，生产 trust 明确为 `UNVERIFIED/UNCOVERED`，workload/key 当前状态与持久恢复仍不在本 Contract 片验证。Python/TypeScript/conformance 必须执行同一 catalog 操作后，S04 才可声明跨语言绿色。


## S06 Trust / Identity / Registration / Snapshot

S06 在 Wire 第 6.2–6.6 章追加 17 个闭合 `json-schema` 机器块与 `vectors.snapshot.v1` 向量块，由生成器产出 `contract/generated/json-schema/` 下 17 个新对象与 `vectors/snapshot.json`（当前 98 条，24 accepted / 74 rejected，`test_only: true`、`production_trust_bundle: UNCOVERED`）。catalog 因此从 67 个 schema、10 个向量文件、78 个制品扩为 **84 个 schema、11 个向量文件、96 个制品**；`contract_version` 仍为 `1.0`，`catalog_version`/`schema_version`/`vector_version` 仍为 `0.8.0`，`min_reader_minor` 仍为 `0`。

复核返修补齐了 `snapshot_load` 对外部 TrustBundle 的同源性验证、attestation head 与 PolicyBundle/Manifest descriptor 校验、`revocation_validate` 的 CONTENT JWS 验签，以及 `apply_revocation_page` 跨本地最高位置的 digest 冲突检查；e48/I05 后当前 S06 向量为 98 条（24 accepted / 74 rejected），总运行向量为 493 条（122 accepted / 371 rejected）。

新增对象：`TrustBundle`、`TrustRoot`、`RootRotationProof`、`SigningKey`、`IssuerTrust`、`BootstrapTrustPin`、`BootstrapRequest`、`BootstrapResponse`、`IdentitySnapshot`（七类身份记录位于 `$defs`）、`Revocation`、`RevocationPage`、`RegistrationSnapshot`、`RegistrationStateRecord`、`SnapshotHead`、`SnapshotContent`、`AttestationRequest`、`PolicyAttestation`。digest 域沿用 Wire 1.3 表；`omni.foundation.org-unit-record.v1` 已在 Wire 1.3 权威域表正式登记，仅用于 `identity_org_unit_match` 对匹配到的完整 `OrgUnitRecord` 计算摘要，不作为线对象自身 digest，也不得替换其他对象域。

用户决定 A/A 的 B-02/I-02 同步：`RevocationPage.from_cursor` 是首条返回 entry 自身 cursor（inclusive start），genesis 页从 sequence 1 开始，首条 `previous_cursor` 按序列规则为 null 或前一条 cursor，空页 `next_cursor=from_cursor`；`identity_org_unit_match` 使用 1.3 已登记的 `omni.foundation.org-unit-record.v1` 对匹配到的完整 `OrgUnitRecord` 计算摘要，不作为线对象自身 digest，也不得替换其他对象域。

`contract/src/foundation_contract/snapshot.py` 提供 16 个 operation 的语义实现与统一派发 `execute_snapshot_operation`：闭合结构校验、domain-separated digest、Ed25519 Compact JWS 验签（content/ATTESTATION 用途、attestation `attestation_id` 与 rotation proof `rotation_digest` header 绑定）、自包含 bootstrap pin 校验与 pin→rotation→当前根授权链、OrgUnit 选择器（ACTIVE + 同 tenant + 窗口内）、撤销 tombstone/游标连续/gap/幂等重放及固定 5000ms `effective_at` 窗口、RegistrationSnapshot 主体集合与覆盖重算、SnapshotHead↔SnapshotContent 绑定、PolicyAttestation 请求绑定与新鲜度（`max_stale_ms`/`valid_until`/未来 `issued_at`/同 revision 刷新必须产生新 `attestation_id` 且 `issued_at` 前进）、以及 `snapshot_load` 冷启动（完整 RegistrationSnapshot 下允许 `gap: true` 尾页）与暖启动（`gap: true`、游标不连续或回退持久化水位 → 拒绝）语义。真实 bootstrap、fresh 在线 attestation、生产 KMS 与 root 保护仍为 UNCOVERED。

## S07 Fence / Approval / Permit

S07 在 Wire 第 8/9 章登记 17 个闭合对象：`FenceRequest`、`FenceSource`、`FenceObserved`、`FenceResponse`、`FenceAttestation`、`FenceEvidence`、`ApprovalOperation`、`ApprovalCase`、`ApprovalDecision`、`ApprovalGrant`、`ExecutionPermitRequest`、`ExecutionPermit`、`ExecutionPermitResponse`、`ExecutionPermitDiscoveryResponse`、`PermitIssueRecord`、`PermitConsumption` 与 `ApprovalCallback`。`execute_fence_approval_operation` 是 test/参考状态机入口，要求敏感输出显式注入 signer；向量本身只提供输入、接受/拒绝与零副作用断言，不持有生产密钥。

实现覆盖 Application scope 从目标签名 scope 派生而不替换目标、Case 四元组幂等、自批与重复审批拒绝、回调重放、Grant 一次消费、Permit 以固定 `logical_operation_digest` 恢复、只读 discover、消费状态 CAS、唯一发送 owner 与结果未知/重试边界。签发、恢复和发送都会复核当前 fence、Grant 状态与时间窗、Permit 有效期及撤销；`record_permit_outcome` 现在要求显式 `owner_id`，只有同一 owner 可在幂等 provider 上做最多三次发送尝试；每次 attempt 都按 `effective_now` 重验当前 Permit、Grant、fence 与撤销状态，attempt 不写 `outcome_recorded_at`，终态后调用零副作用拒绝。恢复与发送在相同 fence epoch 必须匹配原 Permit 的 `fence_state_digest`，仅允许契约明确的更高 epoch。真实 primary 事务、Flowable 回调验证、生产 signer/KMS、provider 幂等合同和持久恢复仍为 UNCOVERED。

## 未覆盖边界

- `registration_revision` 的首次分配值、并发与恢复分配规则仍是 UNCOVERED；示例中的显式 revision 只证明语法与摘要，不选择首值。
- ContextEnvelope 与 AsyncContextRecord 的生产 TrustBundle bootstrap/key 当前状态、真实 workload issuer 解析与持久恢复仍为 UNCOVERED；本片使用注入 test-only trust view 完成真实 Ed25519 验签。
- S07 交付 Contract SDK 级 Fence/Approval/Permit 状态机与语言中立向量；真实 Policy/Trust/Fence 服务、Flowable、审批持久化和票证签发仍为 UNCOVERED。
- S05-06 累计覆盖十八项操作（六项有界 AST/DataScope、四项 RBAC source/provenance 摘要、四项 fragment/bundle/typed validation proof 与四项 authorization/delegation/decision/head）。Policy service、持久 State、真实 PEP 与业务 SQL/query executor 不属于本片。
- `SERVER_SESSION` 作为独立 principal 形态、真实 Trust/Fence、HTTP/MCP/WebSocket 服务、Event/Audit/Usage 全量对象和真实组件不属于本片。
- ReplayStore/NonceStore 仅为进程内测试 adapter；跨实例/重启持久化、原子数据库边界、灾备水位与恢复证明仍为 UNCOVERED。
- 真实 Foundation/IdP/Postgres/Collector、真实副作用、完整 L2/L3、生产门禁与 Core/SDK GA 均未覆盖；测试 schema/vector 不能当作生产实现或互操作证据。

## S08 HTTP / Event / Audit / Usage

The generated catalog includes IdempotencyRecord, CursorBinding, CloudEvent, EventData, AuditRecord, UsageRecord, CorrectionScope and UsageDimensions. foundation-contract also emits the complete Chapter 10 OpenAPI path/header/status surface and vectors/http-events.json. Run foundation-contract generate (with `--provenance-output`) after editing a machine block; never edit generated artifacts or the provenance sidecar by hand.

The module foundation_contract.http_events implements original-response idempotency replay, Permit logical-digest priority, authenticated cursor binding, event inbox ordering/gap isolation, audit allowlists, decimal Usage corrections and compatibility checks. It is a pure contract model; it does not provide a production HTTP service or collector.
