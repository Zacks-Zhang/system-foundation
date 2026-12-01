# S05 RBAC 数组有序性与规范化设计

## 状态与范围

本文是 S05-CANON-B01 的 test-only 设计切片，基于 Wire Contract 1.0 基线和 origin/main `20a6cd4fd96d4f69ae731358bdf2115dd7c6ba14`。机器可读真源是 `conformance/policy/semantic_oracle/array-order.json`，其闭合结构由 `array-order.schema.json` 约束。本文与 manifest 使用同一套 26 条路径分类：10 条 `ORDERED_PRESERVE`，16 条 `UNORDERED_SORT`。

本切片不实现生产 RBAC compiler、normalizer、dispatcher、PolicyBundle 发布、Decision 或服务集成。它也不把冻结 PR #12 的实现当作规范；PR #12 只提供 B01 失败证据：`RolePermission.actions` 与 `resource_types` 被排序后，两个不同声明顺序折叠成相同规则和摘要。

## 权威规则

Wire Contract 规定：数组顺序只有在字段说明明确写明“无序”时才可规范化排序；去重必须基于完整元素值。由此得到本设计的唯一默认：

1. `ORDERED_PRESERVE` 是缺省分类。
2. `UNORDERED_SORT` 必须有精确 Contract 原文和 source ref。
3. 字段名、现有实现、类型为 set、业务直觉或“通常不影响结果”都不能作为排序依据。
4. ordered 数组必须保留每个元素和位置。唯一性、长度、元素 grammar 和关系约束单独校验。
5. unordered 数组先按完整元素的 RFC 8785 canonical JSON UTF-8 字节排序；只有字段明确允许集合语义时才基于完整元素去重。
6. 带主键的集合按完整元素排序后单独校验主键唯一。重复 identity 不得被静默覆盖或保留下一个。

这条规则防止两种不可逆损失：把声明顺序参与 exact source provenance 的数组排序，以及把实际无序集合的无序输入误当成不同来源。

## PR #12/B01 失败边界

B01 的正确结论是输入、来源摘要和输出字段都必须保真，而不是“授权匹配恰好相同，所以数组可以排序”。具体边界为：

- `RoleDefinition.permissions` 保持声明顺序；调换 permission 会改变 normalized source、逐 permission `source_digest` 和 `rbac_input_digest`。
- 每个 `RolePermission.actions` 保持声明顺序；不得排序，也不得因 action 集可用于匹配而折叠。
- 每个 `RolePermission.resource_types` 保持声明顺序；规则投影必须逐元素复制同一顺序。
- `PolicyRule.actions`、`PolicyRule.resource_types` 同样按默认 ordered 处理，确保来源数组经过编译层后没有被篡改。
- `PolicyRule` 容器本身在 fragment/bundle 中是 unordered set。容器排序不能递归重排规则内部的 ordered 数组。
- `source_digest` 应从规范化 source object 计算。不得从已排序的规则投影反推或声称“精确来源”。

因此，规则容器重复执行的顺序与 permission 声明顺序是两个不同问题。前者可规范化，后者必须保真。

## 完整路径矩阵

下表与 manifest 一一对应。source ref 均指向 `docs/design/foundation/wire-contract.md` 的现行行段。

| path_id | 所属对象 | Contract 依据 | 分类 | 约束与动作 |
| --- | --- | --- | --- | --- |
| `rbac_compile.role_definitions` | RbacCompileInput | 115–116 | UNORDERED_SORT | JCS 字节排序；拒绝重复 `role_id` |
| `rbac_compile.role_bindings` | RbacCompileInput | 115–116 | UNORDERED_SORT | JCS 字节排序；拒绝重复 `role_binding_id` |
| `role_definition.permissions` | RoleDefinition | 945 | ORDERED_PRESERVE | 1..1024；顺序不变；拒绝重复 `permission_id` |
| `role_permission.actions` | RolePermission | 951、972 | ORDERED_PRESERVE | 非空唯一；元素 grammar 校验；不得排序 |
| `role_permission.resource_types` | RolePermission | 952、972 | ORDERED_PRESERVE | 非空唯一；元素 grammar 校验；不得排序 |
| `role_permission.field_projection.fields` | RolePermission | 605 | UNORDERED_SORT | 0..256；字符串集合排序去重 |
| `policy_expr.and_or.args` | PolicyExpr | 1341 | UNORDERED_SORT | `AND`/`OR`；2..64；JCS 排序去重 |
| `policy_expr.ordered.args` | PolicyExpr | 1325、1343–1360 | ORDERED_PRESERVE | unary/比较类按位置解释；保留顺序 |
| `policy_expr.string_set.value` | PolicyExpr LITERAL | 1335 | UNORDERED_SORT | 仅 `STRING_SET`；非空字符串集合排序去重 |
| `data_scope.required_features` | DataScope | 1407 | UNORDERED_SORT | 唯一小写 feature；排序去重 |
| `policy_rule.module_ids` | PolicyRule | 916 | ORDERED_PRESERVE | Contract 未声明无序；保留重复与顺序，后续按字段约束校验 |
| `policy_rule.actions` | PolicyRule | 917、972 | ORDERED_PRESERVE | 非空唯一；复制 permission 顺序 |
| `policy_rule.resource_types` | PolicyRule | 918、972 | ORDERED_PRESERVE | 非空唯一；复制 permission 顺序 |
| `policy_rule.field_projection.fields` | PolicyRule | 605、921 | UNORDERED_SORT | 字段集合排序去重 |
| `policy_rule.required_features` | PolicyRule | 933 | ORDERED_PRESERVE | Contract 未声明无序；不得仿照 bundle 级字段排序 |
| `policy_fragment.rules` | PolicyFragment | 899 | UNORDERED_SORT | 0..4096；完整元素排序去重；再拒绝重复 `(source_scope.scope_key,rule_id)` |
| `policy_fragment.effective_actions` | PolicyFragment | 899 | UNORDERED_SORT | 0..4096；完整元素排序去重；每个 action 最多一项 |
| `effective_action.approval_request_field_projection.fields` | EffectiveActionDescriptor | 326 | UNORDERED_SORT | 字段集合排序去重；不改变 descriptor 其他字段 |
| `policy_bundle.policy_dependencies` | PolicyBundle | 881 | ORDERED_PRESERVE | 严格 GLOBAL→TENANT→CALLER；1..3；拒绝重复 scope |
| `policy_bundle.rules` | PolicyBundle | 883 | UNORDERED_SORT | 0..4096；完整元素排序去重；再拒绝重复 `(source_scope.scope_key,rule_id)` |
| `policy_bundle.effective_actions` | PolicyBundle | 884、899 | UNORDERED_SORT | 0..4096；完整元素排序去重；每个 action 最多一项 |
| `policy_bundle.required_features` | PolicyBundle | 885 | UNORDERED_SORT | 唯一 feature 排序去重 |
| `policy_bundle.content_signatures` | PolicyBundle | 888 | ORDERED_PRESERVE | 非空；保留顺序与 multiplicity |
| `policy_rbac_inputs.entries` | PolicyRbacInputs | 116 | UNORDERED_SORT | scope precedence 排序；1..3；拒绝重复 scope |
| `policy_rbac_input.role_definitions` | PolicyRbacInput | 115–116 | UNORDERED_SORT | JCS 字节排序；拒绝重复 `role_id` |
| `policy_rbac_input.role_bindings` | PolicyRbacInput | 115–116 | UNORDERED_SORT | JCS 字节排序；拒绝重复 `role_binding_id` |

`PolicyScope` 和 `RoleBinding` 的标量对象不含数组。它们引用的嵌套表达式、字段投影和 DataScope 由表中相应路径处理，不得因为父对象没有直接数组而跳过递归检查。

### PolicyExpr 的上下文分类

`PolicyExpr.args` 不能只按字段名配置一个全局分类：

- `AND`/`OR` 的 operands 是无序集合，排序去重。
- `NOT`/`EXISTS` 只有一个位置。
- 比较与匹配算子有左侧、右侧等位置语义，必须保留顺序。
- 嵌套子表达式递归应用同一规则。
- `STRING_SET` literal 的 `value` 是无序字符串集合，而其它 literal 的 `value` 不是数组。

manifest 的 selector 因此允许同一 owner 内按父对象属性选择规则。validator 若遇到没有 selector 命中的数组，必须失败，不能落回默认分类。

## 统一规范化流水线

生产实现接入时只能实现一个纯函数边界，三端共享同一 manifest：

1. **Strict decode**：拒绝重复 JSON 对象成员、非标常量、非有限数、非 Unicode scalar 和超界数值。不得让 parser 先 last-wins 再摘要。
2. **Closed object validation**：按父对象闭合字段、类型、grammar、预算和关系校验。`PolicyScope` 与 `RoleBinding` 本身无数组，但继续递归到 permission、PolicyExpr 和 DataScope。
3. **Array classification**：以 `semantic_owner + 当前字段 + selector` 查找恰好一条 manifest rule。零条或多条均失败。
4. **Ordered normalization**：保持原列表和元素位置；执行非空、长度、grammar、唯一性或 relation 校验。禁止用 sort 来“修复”输入。
5. **Unordered normalization before digest**：按完整元素 JCS UTF-8 字节排序，并按该路径的 canonical action 去重或拒绝重复 identity。主键重复错误优先于摘要。
6. **Canonical boundary**：产生将进入签名、持久化或摘要的 canonical object。已签名 unordered 容器若未按上述规则排序，receiver 立即拒绝；不得在验证后静默修复。
7. **Output projection**：容器级排序与成员级 copying 分开执行。排序 `rules` 时只移动完整 rule 元素，不进入 rule 内修改 `actions/resource_types`。
8. **Digest**：只对声明的 digest projection 以固定 domain 加 NUL 加 JCS 计算。

封闭解码与规范化是两个阶段。解码错误和 unknown path 都必须在产生 canonical bytes、digest 或副作用前拒绝。

## Digest 与来源边界

| 对象/边界 | 输入 | 允许的容器级规范化 | 必须保留的顺序 |
| --- | --- | --- | --- |
| RBAC input | 单个 scope 的 `{role_definitions,role_bindings}` | 两个顶层集合排序；按主键拒绝重复 | 每个 role 的 permissions；permission 的 actions/resource_types；PolicyExpr 位置参数 |
| Policy source | scope 加精确 role/binding/permission 或 direct rule body | 只应用对象自身已声明无序的嵌套字段 | permission 数组及 action/resource type 声明顺序 |
| Policy fragment | `{scope,policy_revision,rules,effective_actions}` | `rules/effective_actions` 排序去重 | 每个 rule 的 ordered 成员及 ordered feature 数组 |
| Policy bundle | 完整 bundle body（去掉摘要/签名槽） | rules/effective_actions/required_features 按其分类处理 | policy_dependencies、signatures、每个 rule 的 ordered 成员 |
| EffectiveActionDescriptor | descriptor body（去掉自身 digest） | 只有 approval request fields 排序去重 | descriptor 标量、所有来源与审批引用 |

`source_digest` 的 preimage 必须是规范化 source object。顺序变化若属于 ordered 输入，必须改变 source digest。fragment/bundle digest 的 preimage 是其自身闭合对象；容器排序不得反向改变或替代 source digest。

输出规则 `actions`/`resource_types` 从 permission 逐元素复制。这里不把 `source_digest` 重算成“已排序输出摘要”，也不让 projection digest 冒充输入证明。需要精确来源时验证 source digest 与关联 identity/revision；需要规则集身份时验证 fragment 或 bundle digest。两类摘要回答不同问题。

## 新增字段与未知路径

后续变更必须遵守以下 fail-closed 流程：

1. Wire Contract 先明确数组语义及约束；未写“无序”即自动属于 ordered，但实现仍必须新增精确 manifest 条目，不能依赖运行时缺省。
2. 新条目必须包含唯一 `path_id/json_path`、semantic owner、selector、分类、canonical action、sort key、非空 source refs、digest domains、min/max/unique 约束、验证规则和 output rule。
3. schema 变化必须更新 Wire 锚点、manifest inventory anchor，并在同一 PR 更新设计与测试命令。
4. parser、normalizer、validator、dispatcher、Python/TypeScript 类型生成和 fixture 生成器都必须读取同一 manifest。不得手抄第二、第三份字段列表。
5. 任何未知 owner/path、未命中 selector、重复 manifest path、重复实际匹配、空 source ref、未知分类、ordered 却配置 sort、unordered 却无 sort key、计数不符或获得额外 normalization marker 都必须失败。
6. 已发布 schema 的新增数组若尚未完成分类，发布和验签保持拒绝；不能以兼容层或“未知数组忽略”绕过。

manifest 的 `source_sha256` 固定当前 Wire 原文，`inventory_sha256` 固定全部规则，每一步测试还冻结 manifest 与 schema 文件摘要。合法新增必须显式改变这些锚点并接受 diff 审查。

## 后续测试矩阵

本切片只生成矩阵说明，不实现生产 normalizer。后续三端实现至少执行：

| 类别 | 断言 |
| --- | --- |
| ordered permutation | 分别交换 `permissions`、RolePermission 的 `actions`、`resource_types`；source/rule 字段/相关 digest 必须变化；rule 容器顺序仍规范 |
| unordered permutation | 对 rules、effective_actions、field sets、features、AND/OR、STRING_SET 和 RBAC scope entries 做排列；normalized bytes 与 digest 不变 |
| duplicate | ordered unique 字段拒绝；unordered set 去重；带 identity 的集合拒绝 identity 重复，不得 last-wins |
| selector | 同一递归路径中 AND/OR 与比较算子得到不同分类；STRING_SET 与其它 literal 得到不同分类 |
| unknown/missing | 增加未知数组、删除 manifest 路径、重复 path、重复匹配、未知分类和空 source ref 均失败 |
| length/budget | permissions、AND/OR、DataScope、fragment/bundle 与字段投影边界分别执行 min/max 和 +1 拒绝 |
| digest separation | ordered 输入重排改变 source digest；仅 unordered 容器重排不改变对应 digest；不存在“排序后来源相同”的误证 |
| anchors | Wire、manifest、schema 与 inventory 任一项漂移均使 focused test 失败，要求显式更新 |

permutation 测试必须比较完整 normalized object 和至少一个相关 domain digest，不只检查授权布尔结果。只比较 allow/deny 无法发现来源证明折叠。

## 变更流程与文档影响

数组语义变化的最小 PR 顺序是：更新 Wire 原文与行锚点；更新 manifest 和 schema；更新设计矩阵；更新生成器/三端消费器；新增 permutation、duplicate、unknown 与长度边界向量；运行 focused/full checks。任何生产代码变更都必须在后续独立切片完成，不能从本 test-only manifest 自动获得生产准入。

本切片没有用户可见安装、配置、API、CLI、制品或发布变化，因此根 README 与 CHANGELOG 无需修改。相关命令与边界写入 `conformance/README.md` 和 `conformance/policy/semantic_oracle/README.md`。

## UNCOVERED

本切片未实现或验证：生产 normalizer/compiler、dispatcher、PolicyBundle 发布/签名、PolicyHead/revision conflict、Decision 与 LocalPEP、多 scope 运行时合成、Manifest promotion、持久化、HTTP/真实服务、真实身份与租户、L2/L3、生产 RBAC 准入、性能和安全证明、FC-ALL/FS-00/FP-00/OP261 完成。通过只证明 manifest/schema/validator 对所列 26 条数组路径的 test-only 契约闭合。
