# S05 RBAC 数组有序性与规范化设计

## 状态与范围

本文是 S05-CANON-B01 的 test-only 设计切片，基于 Wire Contract 1.0 基线和 origin/main `20a6cd4fd96d4f69ae731358bdf2115dd7c6ba14`。语义真源是 `conformance/policy/semantic_oracle/array-order.json`，其闭合结构由 `array-order.schema.json` 约束；它只绑定 machine identity、分类/约束、digest projection membership 与 inventory digest。`array-order-provenance.json` 独立保存原始 Wire 文件摘要、baseline commit、最小 prose 行号、quote、quote SHA-256 与 provenance digest，不进入语义 manifest。本文与 manifest 使用同一套 26 条路径分类：4 条 `ORDERED_PRESERVE`，22 条 `UNORDERED_SORT`。

本切片不实现生产 RBAC compiler、normalizer、dispatcher、PolicyBundle 发布、Decision 或服务集成。它也不把冻结 PR #12 的实现当作规范；PR #12 只提供 B01 的历史证据：当时 Wire 尚未写明 `RolePermission.actions` 与 `resource_types` 无序，排序后两个不同声明顺序折叠成相同规则和摘要。FC-ALL-F1 起 Wire 机器块把这组数组登记为 `x-unordered`，本 manifest 按机器块对齐。

## 权威规则

Wire Contract 规定：数组顺序只有在字段说明明确写明“无序”时才可规范化排序；去重必须基于完整元素值。由此得到本设计的唯一默认：

1. `ORDERED_PRESERVE` 是缺省分类。
2. `UNORDERED_SORT` 必须有精确 Contract 原文和 source ref。
3. 字段名、现有实现、类型为 set、业务直觉或“通常不影响结果”都不能作为排序依据。
4. ordered 数组必须保留每个元素和位置。唯一性、长度、元素 grammar 和关系约束单独校验。
5. unordered 数组先按完整元素的 RFC 8785 canonical JSON UTF-8 字节排序；只有字段明确允许集合语义时才基于完整元素去重。
6. 带主键的集合按完整元素排序后单独校验主键唯一。重复 identity 不得被静默覆盖或保留下一个。
7. 声明 `REQUIRE_CANONICAL_ORDER_REJECT_DUPLICATE_VALUES` 的路径（当前只有 `policy_expr.and_or.args`）要求输入在发布和签名前已经按完整元素排序且唯一。normalizer 只验证：不排序、不去重、不改写元素；未排序或重复即以 `invalid_request` 拒绝。

这条规则防止两种不可逆损失：把声明顺序参与 exact source provenance 的数组排序，以及把实际无序集合的无序输入误当成不同来源。

## PR #12/B01 失败边界

B01 的正确结论是输入、来源摘要和输出字段都必须保真，而不是“授权匹配恰好相同，所以数组可以排序”。具体边界为：

- `RoleDefinition.permissions` 保持声明顺序；调换 permission 会改变 normalized source、逐 permission `source_digest` 和 `rbac_input_digest`。
- 每个 `RolePermission.actions` 按 Wire 机器块 `x-unordered` 声明按完整元素排序并拒绝重复值；声明顺序不参与 source/input 摘要。
- 每个 `RolePermission.resource_types` 同样按 `x-unordered` 声明排序并拒绝重复值；规则投影复制同一规范集合。
- `PolicyRule.actions`、`PolicyRule.resource_types` 同样按 `x-unordered` 声明排序并拒绝重复值；`PolicyRule.module_ids`、`PolicyRule.required_features` 按 `x-unordered` 声明排序并拒绝重复值，不做静默去重。来源数组经过编译层后以规范顺序进入摘要。
- `PolicyRule` 容器本身在 fragment/bundle 中是 unordered set。容器排序不能递归重排规则内部的 ordered 数组。
- `source_digest` 应从规范化 source object 计算。不得从已排序的规则投影反推或声称“精确来源”。

因此，规则容器重复执行的顺序与 permission 声明顺序是两个不同问题。前者可规范化，后者必须保真。

## 完整路径矩阵

下表是独立 reviewed tuple 的人审镜像。focused test 解析表格并与 frozen review inventory、语义 manifest 逐字段比较；只比较 path_id 或计数不构成通过。`source_lines` 显示 provenance sidecar 中的精确最小行号；完整 quote 与 quote SHA-256 固定在 `array-order-provenance.json` 并由独立测试按 machine identity 与当前 Wire 校验。

<!-- reviewed-array-matrix:start -->
| path_id | owner | json_path | classification | canonical_action | sort_key | constraints | selector | digest_domains | guard | output_rule | source_lines |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `"rbac_compile.role_definitions"` | `"PolicyRbacCompileInput"` | `"$.RbacCompileInput.role_definitions"` | `"UNORDERED_SORT"` | `"SORT_AND_REJECT_DUPLICATE_IDENTITY"` | `"RFC8785_UTF8_BYTES"` | `{"min_items":0,"max_items":4096,"unique":true,"unique_by":"role_id"}` | `{"kind":"NONE","property":null,"values":[]}` | `["omni.foundation.rbac-input.v1","omni.foundation.policy-rbac-inputs.v1","omni.foundation.policy-fragment.v1","omni.foundation.policy-bundle.v1","omni.foundation.policy-composition.v1"]` | `"REJECT_DUPLICATE_ROLE_ID"` | `"CANONICALIZE_CONTAINER_NOT_MEMBERS"` | `["115"]` |
| `"rbac_compile.role_bindings"` | `"PolicyRbacCompileInput"` | `"$.RbacCompileInput.role_bindings"` | `"UNORDERED_SORT"` | `"SORT_AND_REJECT_DUPLICATE_IDENTITY"` | `"RFC8785_UTF8_BYTES"` | `{"min_items":0,"max_items":4096,"unique":true,"unique_by":"role_binding_id"}` | `{"kind":"NONE","property":null,"values":[]}` | `["omni.foundation.rbac-input.v1","omni.foundation.policy-rbac-inputs.v1","omni.foundation.policy-fragment.v1","omni.foundation.policy-bundle.v1","omni.foundation.policy-composition.v1"]` | `"REJECT_DUPLICATE_ROLE_BINDING_ID"` | `"CANONICALIZE_CONTAINER_NOT_MEMBERS"` | `["115"]` |
| `"role_definition.permissions"` | `"RoleDefinition"` | `"$.RoleDefinition.permissions"` | `"ORDERED_PRESERVE"` | `"PRESERVE_ORDER_REJECT_DUPLICATE_IDENTITY"` | `null` | `{"min_items":1,"max_items":1024,"unique":true,"unique_by":"permission_id"}` | `{"kind":"NONE","property":null,"values":[]}` | `["omni.foundation.policy-source.v1","omni.foundation.rbac-input.v1","omni.foundation.policy-rbac-inputs.v1","omni.foundation.policy-fragment.v1","omni.foundation.policy-bundle.v1","omni.foundation.policy-composition.v1"]` | `"REJECT_DUPLICATE_PERMISSION_ID"` | `"DO_NOT_COPY_ACROSS_LAYERS"` | `["946"]` |
| `"role_permission.actions"` | `"RolePermission"` | `"$.RoleDefinition.permissions[*].actions"` | `"UNORDERED_SORT"` | `"SORT_AND_REJECT_DUPLICATE_VALUES"` | `"RFC8785_UTF8_BYTES"` | `{"min_items":1,"max_items":256,"unique":true,"unique_by":null}` | `{"kind":"NONE","property":null,"values":[]}` | `["omni.foundation.policy-source.v1","omni.foundation.rbac-input.v1","omni.foundation.policy-rbac-inputs.v1","omni.foundation.policy-fragment.v1","omni.foundation.policy-bundle.v1","omni.foundation.policy-composition.v1"]` | `"REJECT_DUPLICATE_ACTION"` | `"CANONICALIZE_CONTAINER_NOT_MEMBERS"` | `["952","973"]` |
| `"role_permission.resource_types"` | `"RolePermission"` | `"$.RoleDefinition.permissions[*].resource_types"` | `"UNORDERED_SORT"` | `"SORT_AND_REJECT_DUPLICATE_VALUES"` | `"RFC8785_UTF8_BYTES"` | `{"min_items":1,"max_items":256,"unique":true,"unique_by":null}` | `{"kind":"NONE","property":null,"values":[]}` | `["omni.foundation.policy-source.v1","omni.foundation.rbac-input.v1","omni.foundation.policy-rbac-inputs.v1","omni.foundation.policy-fragment.v1","omni.foundation.policy-bundle.v1","omni.foundation.policy-composition.v1"]` | `"REJECT_DUPLICATE_RESOURCE_TYPE"` | `"CANONICALIZE_CONTAINER_NOT_MEMBERS"` | `["953","973"]` |
| `"role_permission.field_projection.fields"` | `"RolePermission"` | `"$.RoleDefinition.permissions[*].field_projection.fields"` | `"UNORDERED_SORT"` | `"SORT_AND_REJECT_DUPLICATE_VALUES"` | `"RFC8785_UTF8_BYTES"` | `{"min_items":0,"max_items":256,"unique":true,"unique_by":null}` | `{"kind":"NONE","property":null,"values":[]}` | `["omni.foundation.field-projection.v1","omni.foundation.policy-source.v1","omni.foundation.rbac-input.v1","omni.foundation.policy-rbac-inputs.v1","omni.foundation.policy-fragment.v1","omni.foundation.policy-bundle.v1","omni.foundation.policy-composition.v1"]` | `"UNORDERED_FIELD_SET"` | `"CANONICALIZE_CONTAINER_NOT_MEMBERS"` | `["606"]` |
| `"policy_expr.and_or.args"` | `"PolicyExpr"` | `"$.PolicyExpr[op=AND&#124;OR].args"` | `"UNORDERED_SORT"` | `"REQUIRE_CANONICAL_ORDER_REJECT_DUPLICATE_VALUES"` | `"RFC8785_UTF8_BYTES"` | `{"min_items":2,"max_items":64,"unique":true,"unique_by":null}` | `{"kind":"PROPERTY_IN","property":"op","values":["AND","OR"]}` | `["omni.foundation.data-scope.v1","omni.foundation.policy-source.v1","omni.foundation.rbac-input.v1","omni.foundation.policy-rbac-inputs.v1","omni.foundation.policy-fragment.v1","omni.foundation.policy-bundle.v1","omni.foundation.policy-composition.v1"]` | `"ORDER_INSENSITIVE_BOOLEAN_OPERANDS"` | `"CANONICALIZE_CONTAINER_NOT_MEMBERS"` | `["3485"]` |
| `"policy_expr.ordered.args"` | `"PolicyExpr"` | `"$.PolicyExpr[op=NOT&#124;EXISTS&#124;EQ&#124;NE&#124;IN&#124;NOT_IN&#124;LT&#124;LE&#124;GT&#124;GE&#124;STARTS_WITH&#124;ENDS_WITH&#124;CONTAINS&#124;TIME_BEFORE&#124;TIME_AFTER].args"` | `"ORDERED_PRESERVE"` | `"PRESERVE_ORDER"` | `null` | `{"min_items":1,"max_items":64,"unique":false,"unique_by":null}` | `{"kind":"PROPERTY_IN","property":"op","values":["NOT","EXISTS","EQ","NE","IN","NOT_IN","LT","LE","GT","GE","STARTS_WITH","ENDS_WITH","CONTAINS","TIME_BEFORE","TIME_AFTER"]}` | `["omni.foundation.data-scope.v1","omni.foundation.policy-source.v1","omni.foundation.rbac-input.v1","omni.foundation.policy-rbac-inputs.v1","omni.foundation.policy-fragment.v1","omni.foundation.policy-bundle.v1","omni.foundation.policy-composition.v1"]` | `"POSITIONAL_EXPRESSION_ARGS"` | `"COPY_SOURCE_ORDER"` | `["3469","3494"]` |
| `"policy_expr.string_set.value"` | `"PolicyExpr"` | `"$.PolicyExpr.Operand[kind=LITERAL,type=STRING_SET].value"` | `"UNORDERED_SORT"` | `"SORT_AND_REJECT_DUPLICATE_VALUES"` | `"RFC8785_UTF8_BYTES"` | `{"min_items":1,"max_items":null,"unique":true,"unique_by":null}` | `{"kind":"PARENT_PROPERTY_IN","property":"type","values":["STRING_SET"]}` | `["omni.foundation.data-scope.v1","omni.foundation.policy-source.v1","omni.foundation.rbac-input.v1","omni.foundation.policy-rbac-inputs.v1","omni.foundation.policy-fragment.v1","omni.foundation.policy-bundle.v1","omni.foundation.policy-composition.v1"]` | `"ORDER_INSENSITIVE_STRING_SET"` | `"CANONICALIZE_CONTAINER_NOT_MEMBERS"` | `["3479"]` |
| `"data_scope.required_features"` | `"DataScope"` | `"$.DataScope.required_features"` | `"UNORDERED_SORT"` | `"SORT_AND_REJECT_DUPLICATE_VALUES"` | `"RFC8785_UTF8_BYTES"` | `{"min_items":0,"max_items":null,"unique":true,"unique_by":null}` | `{"kind":"NONE","property":null,"values":[]}` | `["omni.foundation.data-scope.v1","omni.foundation.policy-source.v1","omni.foundation.rbac-input.v1","omni.foundation.policy-rbac-inputs.v1","omni.foundation.policy-fragment.v1","omni.foundation.policy-bundle.v1","omni.foundation.policy-composition.v1"]` | `"UNORDERED_FEATURE_SET"` | `"CANONICALIZE_CONTAINER_NOT_MEMBERS"` | `["3551"]` |
| `"policy_rule.module_ids"` | `"PolicyRule"` | `"$.PolicyRule.module_ids"` | `"UNORDERED_SORT"` | `"SORT_AND_REJECT_DUPLICATE_VALUES"` | `"RFC8785_UTF8_BYTES"` | `{"min_items":0,"max_items":64,"unique":true,"unique_by":null}` | `{"kind":"NONE","property":null,"values":[]}` | `["omni.foundation.policy-source.v1","omni.foundation.policy-fragment.v1","omni.foundation.policy-bundle.v1","omni.foundation.policy-composition.v1"]` | `"UNORDERED_MODULE_SET"` | `"CANONICALIZE_CONTAINER_NOT_MEMBERS"` | `["917"]` |
| `"policy_rule.actions"` | `"PolicyRule"` | `"$.PolicyRule.actions"` | `"UNORDERED_SORT"` | `"SORT_AND_REJECT_DUPLICATE_VALUES"` | `"RFC8785_UTF8_BYTES"` | `{"min_items":1,"max_items":256,"unique":true,"unique_by":null}` | `{"kind":"NONE","property":null,"values":[]}` | `["omni.foundation.policy-source.v1","omni.foundation.policy-fragment.v1","omni.foundation.policy-bundle.v1","omni.foundation.policy-composition.v1"]` | `"REJECT_DUPLICATE_ACTION"` | `"CANONICALIZE_CONTAINER_NOT_MEMBERS"` | `["918","973"]` |
| `"policy_rule.resource_types"` | `"PolicyRule"` | `"$.PolicyRule.resource_types"` | `"UNORDERED_SORT"` | `"SORT_AND_REJECT_DUPLICATE_VALUES"` | `"RFC8785_UTF8_BYTES"` | `{"min_items":1,"max_items":256,"unique":true,"unique_by":null}` | `{"kind":"NONE","property":null,"values":[]}` | `["omni.foundation.policy-source.v1","omni.foundation.policy-fragment.v1","omni.foundation.policy-bundle.v1","omni.foundation.policy-composition.v1"]` | `"REJECT_DUPLICATE_RESOURCE_TYPE"` | `"CANONICALIZE_CONTAINER_NOT_MEMBERS"` | `["919","973"]` |
| `"policy_rule.field_projection.fields"` | `"PolicyRule"` | `"$.PolicyRule.field_projection.fields"` | `"UNORDERED_SORT"` | `"SORT_AND_REJECT_DUPLICATE_VALUES"` | `"RFC8785_UTF8_BYTES"` | `{"min_items":0,"max_items":256,"unique":true,"unique_by":null}` | `{"kind":"NONE","property":null,"values":[]}` | `["omni.foundation.field-projection.v1","omni.foundation.policy-source.v1","omni.foundation.policy-fragment.v1","omni.foundation.policy-bundle.v1","omni.foundation.policy-composition.v1"]` | `"UNORDERED_FIELD_SET"` | `"CANONICALIZE_CONTAINER_NOT_MEMBERS"` | `["606","922"]` |
| `"policy_rule.required_features"` | `"PolicyRule"` | `"$.PolicyRule.required_features"` | `"UNORDERED_SORT"` | `"SORT_AND_REJECT_DUPLICATE_VALUES"` | `"RFC8785_UTF8_BYTES"` | `{"min_items":0,"max_items":null,"unique":true,"unique_by":null}` | `{"kind":"NONE","property":null,"values":[]}` | `["omni.foundation.policy-source.v1","omni.foundation.policy-fragment.v1","omni.foundation.policy-bundle.v1","omni.foundation.policy-composition.v1"]` | `"UNORDERED_FEATURE_SET"` | `"CANONICALIZE_CONTAINER_NOT_MEMBERS"` | `["934"]` |
| `"policy_fragment.rules"` | `"PolicyFragment"` | `"$.PolicyFragment.rules"` | `"UNORDERED_SORT"` | `"SORT_AND_DEDUPE"` | `"RFC8785_UTF8_BYTES"` | `{"min_items":0,"max_items":4096,"unique":true,"unique_by":"source_scope.scope_key,rule_id"}` | `{"kind":"NONE","property":null,"values":[]}` | `["omni.foundation.policy-fragment.v1","omni.foundation.policy-bundle.v1","omni.foundation.policy-composition.v1"]` | `"UNIQUE_POLICY_RULE_IDENTITY"` | `"CANONICALIZE_CONTAINER_NOT_MEMBERS"` | `["900"]` |
| `"policy_fragment.effective_actions"` | `"PolicyFragment"` | `"$.PolicyFragment.effective_actions"` | `"UNORDERED_SORT"` | `"SORT_AND_DEDUPE"` | `"RFC8785_UTF8_BYTES"` | `{"min_items":0,"max_items":4096,"unique":true,"unique_by":"action"}` | `{"kind":"NONE","property":null,"values":[]}` | `["omni.foundation.policy-fragment.v1","omni.foundation.policy-bundle.v1","omni.foundation.policy-composition.v1"]` | `"UNIQUE_EFFECTIVE_ACTION"` | `"CANONICALIZE_CONTAINER_NOT_MEMBERS"` | `["900"]` |
| `"effective_action.approval_request_field_projection.fields"` | `"EffectiveActionDescriptor"` | `"$.EffectiveActionDescriptor.approval_request_field_projection.fields"` | `"UNORDERED_SORT"` | `"SORT_AND_REJECT_DUPLICATE_VALUES"` | `"RFC8785_UTF8_BYTES"` | `{"min_items":0,"max_items":null,"unique":true,"unique_by":null}` | `{"kind":"NONE","property":null,"values":[]}` | `["omni.foundation.field-projection.v1","omni.foundation.effective-action-descriptor.v1","omni.foundation.policy-fragment.v1","omni.foundation.policy-bundle.v1","omni.foundation.policy-composition.v1"]` | `"UNORDERED_FIELD_SET"` | `"CANONICALIZE_CONTAINER_NOT_MEMBERS"` | `["327"]` |
| `"policy_bundle.policy_dependencies"` | `"PolicyBundle"` | `"$.PolicyBundle.policy_dependencies"` | `"ORDERED_PRESERVE"` | `"PRESERVE_ORDER_REJECT_DUPLICATE_IDENTITY"` | `null` | `{"min_items":1,"max_items":3,"unique":true,"unique_by":"scope.scope_key"}` | `{"kind":"NONE","property":null,"values":[]}` | `["omni.foundation.policy-bundle.v1","omni.foundation.policy-composition.v1"]` | `"SCOPE_PRECEDENCE"` | `"COPY_SOURCE_ORDER"` | `["882"]` |
| `"policy_bundle.rules"` | `"PolicyBundle"` | `"$.PolicyBundle.rules"` | `"UNORDERED_SORT"` | `"SORT_AND_DEDUPE"` | `"RFC8785_UTF8_BYTES"` | `{"min_items":0,"max_items":4096,"unique":true,"unique_by":"source_scope.scope_key,rule_id"}` | `{"kind":"NONE","property":null,"values":[]}` | `["omni.foundation.policy-bundle.v1"]` | `"UNIQUE_POLICY_RULE_IDENTITY"` | `"CANONICALIZE_CONTAINER_NOT_MEMBERS"` | `["884"]` |
| `"policy_bundle.effective_actions"` | `"PolicyBundle"` | `"$.PolicyBundle.effective_actions"` | `"UNORDERED_SORT"` | `"SORT_AND_DEDUPE"` | `"RFC8785_UTF8_BYTES"` | `{"min_items":0,"max_items":4096,"unique":true,"unique_by":"action"}` | `{"kind":"NONE","property":null,"values":[]}` | `["omni.foundation.policy-bundle.v1"]` | `"UNIQUE_EFFECTIVE_ACTION"` | `"CANONICALIZE_CONTAINER_NOT_MEMBERS"` | `["885","900"]` |
| `"policy_bundle.required_features"` | `"PolicyBundle"` | `"$.PolicyBundle.required_features"` | `"UNORDERED_SORT"` | `"SORT_AND_REJECT_DUPLICATE_VALUES"` | `"RFC8785_UTF8_BYTES"` | `{"min_items":0,"max_items":null,"unique":true,"unique_by":null}` | `{"kind":"NONE","property":null,"values":[]}` | `["omni.foundation.policy-bundle.v1"]` | `"UNORDERED_FEATURE_SET"` | `"CANONICALIZE_CONTAINER_NOT_MEMBERS"` | `["886"]` |
| `"policy_bundle.content_signatures"` | `"PolicyBundle"` | `"$.PolicyBundle.content_signatures"` | `"ORDERED_PRESERVE"` | `"PRESERVE_ORDER_REJECT_DUPLICATE_VALUES"` | `null` | `{"min_items":1,"max_items":16,"unique":true,"unique_by":null}` | `{"kind":"NONE","property":null,"values":[]}` | `[]` | `"REJECT_DUPLICATE_SIGNATURE"` | `"COPY_SOURCE_ORDER"` | `["889"]` |
| `"policy_rbac_inputs.entries"` | `"PolicyRbacInputs"` | `"$.PolicyRbacInputs"` | `"UNORDERED_SORT"` | `"SORT_BY_SCOPE_PRECEDENCE_REJECT_DUPLICATE_SCOPE"` | `"SCOPE_PRECEDENCE"` | `{"min_items":1,"max_items":3,"unique":true,"unique_by":"scope.scope_key"}` | `{"kind":"NONE","property":null,"values":[]}` | `["omni.foundation.policy-rbac-inputs.v1","omni.foundation.policy-bundle.v1"]` | `"SCOPE_ENTRY_UNIQUENESS"` | `"CANONICALIZE_CONTAINER_NOT_MEMBERS"` | `["116"]` |
| `"policy_rbac_input.role_definitions"` | `"PolicyRbacInput"` | `"$.PolicyRbacInput.role_definitions"` | `"UNORDERED_SORT"` | `"SORT_AND_REJECT_DUPLICATE_IDENTITY"` | `"RFC8785_UTF8_BYTES"` | `{"min_items":0,"max_items":4096,"unique":true,"unique_by":"role_id"}` | `{"kind":"NONE","property":null,"values":[]}` | `["omni.foundation.rbac-input.v1","omni.foundation.policy-rbac-inputs.v1","omni.foundation.policy-fragment.v1","omni.foundation.policy-bundle.v1","omni.foundation.policy-composition.v1"]` | `"REJECT_DUPLICATE_ROLE_ID"` | `"CANONICALIZE_CONTAINER_NOT_MEMBERS"` | `["115"]` |
| `"policy_rbac_input.role_bindings"` | `"PolicyRbacInput"` | `"$.PolicyRbacInput.role_bindings"` | `"UNORDERED_SORT"` | `"SORT_AND_REJECT_DUPLICATE_IDENTITY"` | `"RFC8785_UTF8_BYTES"` | `{"min_items":0,"max_items":4096,"unique":true,"unique_by":"role_binding_id"}` | `{"kind":"NONE","property":null,"values":[]}` | `["omni.foundation.rbac-input.v1","omni.foundation.policy-rbac-inputs.v1","omni.foundation.policy-fragment.v1","omni.foundation.policy-bundle.v1","omni.foundation.policy-composition.v1"]` | `"REJECT_DUPLICATE_ROLE_BINDING_ID"` | `"CANONICALIZE_CONTAINER_NOT_MEMBERS"` | `["115"]` |
<!-- reviewed-array-matrix:end -->

`PolicyRule.module_ids` 与 `PolicyRule.required_features` 按 Wire 机器块 `x-unordered` 声明排序并拒绝重复值。`PolicyBundle.content_signatures` 保持声明顺序、拒绝重复签名且最多 16 个；因 PolicyBundle domain 的 preimage 明确排除签名数组，其 digest projection 为空。

五条值集合路径（`policy_expr.string_set.value`、`role_permission.field_projection.fields`、`policy_rule.field_projection.fields`、`data_scope.required_features`、`effective_action.approval_request_field_projection.fields`）声明 `SORT_AND_REJECT_DUPLICATE_VALUES`：合法的无序输入按完整元素 JCS 字节排序后进入摘要，声明顺序不影响任何 digest；重复值在 test-only normalizer 抛出 `OracleError(code="invalid_request")`（message 含 `duplicate_array_value`），不再静默去重。

本次对齐的路径（`content_signatures`、各 `actions`/`resource_types`、`module_ids`、四个 role 容器、`policy_expr.ordered.args` 与无上界的 `effective_action.approval_request_field_projection.fields`）的 `constraints` 与 generated schema 的数组节点一致：`min_items`、`max_items` 等于对应节点的 `minItems`、`maxItems`（缺省即 `0`、无上界）；其中值集合路径的 `unique` 等于 `uniqueItems`（缺省即 `false`）。identity 唯一性（`unique_by` 非空）与 `AND`/`OR` operand 唯一性由关系规则或代码表达，不由完整元素的 `uniqueItems` 表达。

`rbac_compile.role_definitions` 与 `rbac_compile.role_bindings` 的 `semantic_owner` 是 `PolicyRbacCompileInput`，对应 generated request schema `PolicyOperationRequest#/$defs/PolicyRbacCompileInput`。对齐 owner 名称不改写 `json_path`（仍为 `$.RbacCompileInput.*`）、`rbac_input` projection 的 `root_path`（仍为 `$.RbacCompileInput`）或顶层 13 个 owner 的 `coverage_boundary`（仍含 `RbacCompileInput`）。

`policy_rbac_inputs.entries` 保持 `SORT_BY_SCOPE_PRECEDENCE_REJECT_DUPLICATE_SCOPE` 与 `SCOPE_PRECEDENCE`。`SCOPE_PRECEDENCE` 是 `GLOBAL→TENANT→CALLER` 的语义优先级排序，不是通用 `x-unordered` 声明，因此机器块与 `policy-rbac-inputs.json` 的 `inputs` 没有 `x-unordered` 并不构成漂移。

### Digest projection 根与传递闭包

每条 array path 的 `digest_domains` 不是手填提示，而是下表 projection memberships 的精确反投影。`STRUCTURAL` 表示数组位于该 preimage 结构内；`DERIVED` 表示有序或规范化内容通过 source digest、rule copy 或 fragment dependency 进入后续 domain。两种成员关系都会造成摘要敏感性，必须在该 domain 首次计算前完成同一规范化。

<!-- digest-projection-matrix:start -->
| projection_id | domain | root_path | included_path_ids | derived_path_ids |
| --- | --- | --- | --- | --- |
| `"field_projection"` | `"omni.foundation.field-projection.v1"` | `"$.FieldProjection"` | `["role_permission.field_projection.fields","policy_rule.field_projection.fields","effective_action.approval_request_field_projection.fields"]` | `[]` |
| `"data_scope"` | `"omni.foundation.data-scope.v1"` | `"$.DataScope"` | `["policy_expr.and_or.args","policy_expr.ordered.args","policy_expr.string_set.value","data_scope.required_features"]` | `[]` |
| `"policy_source"` | `"omni.foundation.policy-source.v1"` | `"$.PolicySource"` | `["role_definition.permissions","role_permission.actions","role_permission.resource_types","role_permission.field_projection.fields","policy_expr.and_or.args","policy_expr.ordered.args","policy_expr.string_set.value","data_scope.required_features","policy_rule.module_ids","policy_rule.actions","policy_rule.resource_types","policy_rule.field_projection.fields","policy_rule.required_features"]` | `[]` |
| `"rbac_input"` | `"omni.foundation.rbac-input.v1"` | `"$.RbacCompileInput"` | `["rbac_compile.role_definitions","rbac_compile.role_bindings","role_definition.permissions","role_permission.actions","role_permission.resource_types","role_permission.field_projection.fields","policy_expr.and_or.args","policy_expr.ordered.args","policy_expr.string_set.value","data_scope.required_features","policy_rbac_input.role_definitions","policy_rbac_input.role_bindings"]` | `[]` |
| `"policy_rbac_inputs"` | `"omni.foundation.policy-rbac-inputs.v1"` | `"$.PolicyRbacInputs"` | `["policy_rbac_inputs.entries","rbac_compile.role_definitions","rbac_compile.role_bindings","role_definition.permissions","role_permission.actions","role_permission.resource_types","role_permission.field_projection.fields","policy_expr.and_or.args","policy_expr.ordered.args","policy_expr.string_set.value","data_scope.required_features","policy_rbac_input.role_definitions","policy_rbac_input.role_bindings"]` | `[]` |
| `"effective_action_descriptor"` | `"omni.foundation.effective-action-descriptor.v1"` | `"$.EffectiveActionDescriptor"` | `["effective_action.approval_request_field_projection.fields"]` | `[]` |
| `"policy_fragment"` | `"omni.foundation.policy-fragment.v1"` | `"$.PolicyFragment"` | `["policy_rule.module_ids","policy_rule.actions","policy_rule.resource_types","policy_rule.field_projection.fields","policy_rule.required_features","policy_fragment.rules","policy_fragment.effective_actions","effective_action.approval_request_field_projection.fields"]` | `["rbac_compile.role_definitions","rbac_compile.role_bindings","role_definition.permissions","role_permission.actions","role_permission.resource_types","role_permission.field_projection.fields","policy_expr.and_or.args","policy_expr.ordered.args","policy_expr.string_set.value","data_scope.required_features","policy_rbac_input.role_definitions","policy_rbac_input.role_bindings"]` |
| `"policy_bundle"` | `"omni.foundation.policy-bundle.v1"` | `"$.PolicyBundle"` | `["policy_rule.module_ids","policy_rule.actions","policy_rule.resource_types","policy_rule.field_projection.fields","policy_rule.required_features","effective_action.approval_request_field_projection.fields","policy_bundle.policy_dependencies","policy_bundle.rules","policy_bundle.effective_actions","policy_bundle.required_features"]` | `["rbac_compile.role_definitions","rbac_compile.role_bindings","role_definition.permissions","role_permission.actions","role_permission.resource_types","role_permission.field_projection.fields","policy_expr.and_or.args","policy_expr.ordered.args","policy_expr.string_set.value","data_scope.required_features","policy_fragment.rules","policy_fragment.effective_actions","policy_rbac_inputs.entries","policy_rbac_input.role_definitions","policy_rbac_input.role_bindings"]` |
| `"policy_composition"` | `"omni.foundation.policy-composition.v1"` | `"$.PolicyComposition"` | `["policy_bundle.policy_dependencies"]` | `["rbac_compile.role_definitions","rbac_compile.role_bindings","role_definition.permissions","role_permission.actions","role_permission.resource_types","role_permission.field_projection.fields","policy_expr.and_or.args","policy_expr.ordered.args","policy_expr.string_set.value","data_scope.required_features","policy_rule.module_ids","policy_rule.actions","policy_rule.resource_types","policy_rule.field_projection.fields","policy_rule.required_features","policy_fragment.rules","policy_fragment.effective_actions","effective_action.approval_request_field_projection.fields","policy_rbac_input.role_definitions","policy_rbac_input.role_bindings"]` |
<!-- digest-projection-matrix:end -->

PolicyComposition 的直接 preimage 只有 `policy_bundle.policy_dependencies`；每个 dependency 同时绑定 fragment digest 与单 scope RBAC-input digest。因此 composition 的 derived 闭包严格等于 `PolicyFragment` 的 included+derived 与 `rbac_input.included_path_ids` 的并集，并反投影为相应数组的 composition domain。

顶层 `coverage_boundary` 的语义是 13-owner 无序集合，而不是可由 manifest 自身收缩的范围提示。完整集合同时冻结在独立 reviewed inventory 中并参加 inventory anchor；合法重排不改变规范化摘要，缺失、重复、未知或额外 owner 均 fail-closed；同一集合须与 provenance sidecar 精确一致。

后续实现按 domain 缓存的前置条件是：先对 `included_path_ids` 所需路径执行统一分类，再一次性计算对应 digest。field sets、PolicyExpr、STRING_SET 与 DataScope features 同时出现在 role input、source、fragment 与 bundle 的传递闭包中，不能只规范化其中最浅的一层。

### Canonical action、sort key 与 source anchor

`canonical_action`/`sort_key` 是固定许可对，不是两个可独立覆盖的字符串：

| canonical_action | sort_key | 用途 |
| --- | --- | --- |
| `PRESERVE_ORDER` | null | 保留顺序，不做集合归并 |
| `PRESERVE_ORDER_REJECT_DUPLICATE_VALUES` | null | 保留顺序并拒绝重复完整值 |
| `PRESERVE_ORDER_REJECT_DUPLICATE_IDENTITY` | null | 保留顺序并拒绝重复主键 |
| `REQUIRE_CANONICAL_ORDER_REJECT_DUPLICATE_VALUES` | `RFC8785_UTF8_BYTES` | 只验证输入已按完整元素排序且唯一；不排序、不去重、不改写 |
| `SORT_AND_DEDUPE` | `RFC8785_UTF8_BYTES` | 按完整元素规范化集合 |
| `SORT_AND_REJECT_DUPLICATE_VALUES` | `RFC8785_UTF8_BYTES` | 排序并拒绝重复完整值 |
| `SORT_AND_REJECT_DUPLICATE_IDENTITY` | `RFC8785_UTF8_BYTES` | 排序并拒绝重复主键 |
| `SORT_BY_SCOPE_PRECEDENCE_REJECT_DUPLICATE_SCOPE` | `SCOPE_PRECEDENCE` | 仅 `PolicyRbacInputs` 根数组 |

未知 action、未知 sort key、错配 pair 或把 `SCOPE_PRECEDENCE` 用于非 scope 容器都在进入 normalizer 前以结构化错误拒绝。禁止依赖后续字典索引产生 `KeyError`。

重复语义也有跨字段双射：`PRESERVE_ORDER_REJECT_DUPLICATE_VALUES`/`REQUIRE_CANONICAL_ORDER_REJECT_DUPLICATE_VALUES`/`SORT_AND_REJECT_DUPLICATE_VALUES` 必须 `unique=true` 且 `unique_by=null`；`PRESERVE_ORDER_REJECT_DUPLICATE_IDENTITY`/`SORT_AND_REJECT_DUPLICATE_IDENTITY` 必须 `unique=true` 且 `unique_by` 非空。`PolicyBundle.policy_dependencies` 因此使用 identity action 与 `scope.scope_key`，同一 scope 即使 revision/digest 不同也必须拒绝。该 invariant 适用于所有 canonical action，不按单个 path 特判。

`guard` 是封闭集合：schema `$defs.arrayRule.properties.guard.enum` 必须精确等于 manifest 全部 `arrays[].guard` 的集合。未使用的枚举项或缺失的 guard 都使 focused test 失败。

每个 source ref 固定文件、最小连续行范围、required quote 与 quote SHA-256。行范围必须等于 declared range 内包含 quote 的最小连续范围；`1-951` 一类宽范围即使包含正确 quote 也失败。focused test 还固定完整 reviewed source tuple，因此扩大范围、替换 quote、删除 source ref 或删除 quote hash 都必须显式失败。

`PolicyScope` 和 `RoleBinding` 的标量对象不含数组。它们引用的嵌套表达式、字段投影和 DataScope 由表中相应路径处理，不得因为父对象没有直接数组而跳过递归检查。

### PolicyExpr 的上下文分类

`PolicyExpr.args` 不能只按字段名配置一个全局分类：

- `AND`/`OR` 的 operands 是无序集合，排名按每个 operand 的递归规范化副本（嵌套 `STRING_SET` 先排序，嵌套表达式递归规范化）的完整 canonical bytes 计算，输入必须已按该排名排序且唯一；外层 `args` 不自动修复，normalizer 只验证，未排序或重复即拒绝，不做排序、去重或改写；嵌套 `AND`/`OR` 的顺序与唯一性由后续递归 walk 校验（TypeScript SDK）。
- `NOT`/`EXISTS` 只有一个位置。
- 比较与匹配算子有左侧、右侧等位置语义，必须保留顺序。
- 嵌套子表达式递归应用同一规则。
- `STRING_SET` literal 的 `value` 是无序字符串集合（排序并拒绝重复值），而其它 literal 的 `value` 不是数组。

manifest 的 selector 因此允许同一 owner 内按父对象属性选择规则。validator 若遇到没有 selector 命中的数组，必须失败，不能落回默认分类。

## 统一规范化流水线

生产实现接入时只能实现一个纯函数边界，三端共享同一 manifest：

1. **Strict decode**：拒绝重复 JSON 对象成员、非标常量、非有限数、非 Unicode scalar 和超界数值。不得让 parser 先 last-wins 再摘要。
2. **Closed object validation**：按父对象闭合字段、类型、grammar、预算和关系校验。`PolicyScope` 与 `RoleBinding` 本身无数组，但继续递归到 permission、PolicyExpr 和 DataScope。
3. **Array classification**：以 `semantic_owner + 当前字段 + selector` 查找恰好一条 manifest rule。零条或多条均失败。
4. **Ordered normalization**：保持原列表和元素位置；执行非空、长度、grammar、唯一性或 relation 校验。禁止用 sort 来“修复”输入。
5. **Unordered normalization before digest**：按完整元素 JCS UTF-8 字节排序，并按该路径的 canonical action 去重或拒绝重复 identity。主键重复错误优先于摘要。
   声明 `REQUIRE_CANONICAL_ORDER_REJECT_DUPLICATE_VALUES` 的路径是例外：它只验证输入已排序且唯一，不执行排序、去重或改写。RBAC 编译器先规范化各 operand 的副本（嵌套 `STRING_SET` 先排序，嵌套 `AND`/`OR` 先完成同样的顺序与唯一性校验），再按这些副本的完整 canonical 字节验证 `AND`/`OR` 顺序，与生产端 `contract/src/foundation_contract/policy.py`、`sdks/python/src/foundation_sdk/policy.py` 的 `AND`/`OR` 分支一致；`sdks/typescript/src/policy.ts` 采用同一排名规则，但外层 key 使用递归规范化副本，嵌套 `AND`/`OR` 的顺序与唯一性由后续递归 walk 校验。
6. **Canonical boundary**：产生将进入签名、持久化或摘要的 canonical object。已签名 unordered 容器若未按上述规则排序，receiver 立即拒绝；不得在验证后静默修复。
7. **Output projection**：容器级排序与成员级规范化分开执行。排序 `rules` 时只移动完整 rule 元素；rule 内的 `module_ids`、`actions`、`resource_types`、`required_features` 各自在成员规范化阶段按自身 manifest 条目排序。
8. **Digest**：只对声明的 digest projection 以固定 domain 加 NUL 加 JCS 计算。

封闭解码与规范化是两个阶段。解码错误和 unknown path 都必须在产生 canonical bytes、digest 或副作用前拒绝。

## Digest 与来源边界

| 对象/边界 | 输入 | 允许的容器级规范化 | 必须保留的顺序 |
| --- | --- | --- | --- |
| RBAC input | 单个 scope 的 `{role_definitions,role_bindings}` | 两个顶层集合排序并按主键拒绝重复；permission 的 actions/resource_types 排序并拒绝重复 | 每个 role 的 permissions；PolicyExpr 位置参数 |
| Policy source | scope 加精确 role/binding/permission 或 direct rule body | 对象自身已声明无序的嵌套字段，含 permission/rule 的 actions、resource_types 与 rule 的 module_ids、required_features | permission 数组声明顺序 |
| Policy fragment | `{scope,policy_revision,rules,effective_actions}` | `rules/effective_actions` 排序去重；rule 的 module_ids/actions/resource_types/required_features 按各自条目规范化 | 每个 rule 的 ordered 成员（PolicyExpr 位置参数） |
| Policy bundle | 完整 bundle body（去掉摘要/签名槽） | rules/effective_actions/required_features 按其分类处理 | policy_dependencies、signatures、每个 rule 的 ordered 成员 |
| EffectiveActionDescriptor | descriptor body（去掉自身 digest） | 只有 approval request fields 排序并拒绝重复 | descriptor 标量、所有来源与审批引用 |

`PolicyBundle.content_signatures` 不在 `omni.foundation.policy-bundle.v1` 的 content digest preimage 中，因此 manifest 对其记录空 digest projection。它保持声明顺序、拒绝重复签名且最多 16 个，与 generated schema 的 `uniqueItems=true`、`minItems=1`、`maxItems=16` 一致。任何其它空投影、invented domain、删除/增加/替换 membership 都必须失败。

`source_digest` 的 preimage 必须是规范化 source object。顺序变化若属于 ordered 输入，必须改变 source digest。fragment/bundle digest 的 preimage 是其自身闭合对象；容器排序不得反向改变或替代 source digest。

输出规则 `actions`/`resource_types` 从 permission 复制同一无序集合，并以规范顺序写入。这里不把 `source_digest` 重算成“已排序输出摘要”，也不让 projection digest 冒充输入证明。需要精确来源时验证 source digest 与关联 identity/revision；需要规则集身份时验证 fragment 或 bundle digest。两类摘要回答不同问题。

## 新增字段与未知路径

后续变更必须遵守以下 fail-closed 流程：

1. Wire Contract 先明确数组语义及约束；未写“无序”即自动属于 ordered，但实现仍必须新增精确 manifest 条目，不能依赖运行时缺省。
2. 语义 manifest 新条目必须包含唯一 `path_id/json_path`、semantic owner、selector、分类、固定 canonical action/sort key pair、guard、digest projection membership 反投影、min/max/unique 约束、验证规则和 output rule；对应 provenance sidecar 条目单独包含非空 source refs（精确最小行、quote 与 SHA-256），不得回塞进语义 manifest。
3. schema/语义变化必须更新 machine identity/inventory anchor，prose 变化单独更新 provenance sidecar，并在同一 PR 更新设计与测试命令。
4. 生产 parser、normalizer、validator、dispatcher、Python/TypeScript 类型生成和 fixture 生成器只消费 manifest。focused test 中的 reviewed reference inventory 是独立冻结的测试期望，用于防止 manifest 自证，不得被生产代码作为第二份运行列表。
5. 任何未知 owner/path/action/domain、未命中或重复 selector、重复 manifest path、重复实际匹配、空或过宽的 source ref、quote/hash 漂移、未知分类、错配 action/sort pair、错误 scope sort 上下文、projection membership 漂移、计数不符或额外 normalization marker 都必须失败。
6. 已发布 schema 的新增数组若尚未完成分类，发布和验签保持拒绝；不能以兼容层或“未知数组忽略”绕过。
7. schema guard 枚举必须精确等于 manifest 实际使用的 guard 集合；新增 guard 而不在 manifest 使用，或 manifest 使用了枚举外的 guard，均 fail-closed。

语义 manifest 的 `machine_identity` 固定显式 Wire 机器清单的 B2 身份 `sha256:a36bd137eac6e9ec0f1c249a6e38bc86030c9099acacd730666c8dfd34fbc9e3`，`inventory_sha256` 固定全部规则、projection membership 与规范化后的 13-owner boundary 集合；provenance sidecar 独立固定当前 Wire 原始文件 SHA-256 `7844c6563836140a625b80ba031e0502ea06d56237ec1eb9581c56910e6f9bed`、baseline commit 与全部 prose anchors。每一步测试还冻结 manifest、schema 与 provenance sidecar 文件摘要。合法变更必须显式改变对应锚点并接受 diff 审查；纯 prose 修改只允许 provenance 漂移。当前锚点为：manifest 文件 `20f0975c2d0989db7c9bb8e656558a8c043533ec9bb49db32501f18e86c84619`、schema 文件 `97135ac1d0d2e8422a4cd6258fdbb5b54262ff01caa2f5545e700d410f1287fc`、provenance 文件 `fe11b41360bdc1f07b9699916f3760a914aaab2f3fdac0232ad5cc7422d0c474`、inventory `83ce050efef6e18edd0264360d66263e894d6e0942aebaae023b20629a8c325d`、provenance digest `sha256:07bad1fbf27d3657aac3d4bc6a1b2e032d471adc1947bd51bf0edff5f0672109`、frozen reviewed inventory `c6b17b84249daaa02c02d5d049f81baf4e9dff13cac253896c3e07f25af85a0d`。

## 后续测试矩阵

本切片只生成矩阵说明，不实现生产 normalizer。后续三端实现至少执行：

| 类别 | 断言 |
| --- | --- |
| ordered permutation | 分别交换 `permissions` 的元素与 PolicyExpr 位置参数；source/rule 字段/相关 digest 必须变化；rule 容器顺序仍规范 |
| unordered permutation | 对 rules、effective_actions、field sets、features、STRING_SET、RBAC scope entries、RolePermission/PolicyRule 的 actions 与 resource_types、PolicyRule 的 module_ids 做排列；normalized bytes 与 digest 不变 |
| canonical order enforcement | `AND`/`OR` operands 已按每个 operand 的递归规范化副本（嵌套 `STRING_SET` 先排序，嵌套表达式递归规范化）的完整 canonical bytes 排名排序且唯一时原样返回；外层 `args` 不自动修复，打乱顺序的排列或重复 operand 均以 `invalid_request` 拒绝，不得排序、去重或改写；嵌套 `AND`/`OR` 的顺序与唯一性由后续递归 walk 校验（TypeScript SDK） |
| duplicate | ordered unique 字段拒绝；`SORT_AND_DEDUPE` 容器去重；field projections、`STRING_SET`、`DataScope.required_features` 与 approval request fields 拒绝重复完整值；带 identity 的集合拒绝 identity 重复，不得 last-wins；`PolicyRule.module_ids` 与 `PolicyRule.required_features` 拒绝重复完整值，不得静默去重；`content_signatures` 拒绝重复签名 |
| schema alignment | 已对齐路径的 `min_items`/`max_items`/`unique` 等于 generated schema 对应数组节点的 `minItems`/`maxItems`/`uniqueItems`；每个上界在边界值通过、边界 +1 以 `array_above_maximum` 拒绝 |
| selector | 同一递归路径中 AND/OR 与比较算子得到不同分类；STRING_SET 与其它 literal 得到不同分类 |
| unknown/missing | 增加未知数组、删除 manifest 路径、重复 path、重复匹配、未知分类和空 source ref 均失败 |
| length/budget | permissions、AND/OR、DataScope、fragment/bundle 与有上界的字段投影边界分别执行 min/max 和 +1 拒绝 |
| digest separation | ordered 输入重排改变 source digest；可排序的 unordered 数组重排不改变对应 digest；内容不同的来源在排序后仍保持不同 source digest |
| anchors | Wire、manifest、schema 与 inventory 任一项漂移均使 focused test 失败，要求显式更新 |
| nested digest closure | field sets、STRING_SET、DataScope features、permission/rule 的 actions/resource_types 的 unordered 重排在各 affected projection 中稳定；已规范化的 `AND`/`OR` operands 原样进入各 projection；permissions 的 ordered 重排改变相应 source/input/fragment/bundle 摘要 |
| reviewed tuple | path_id、owner、json_path、classification、action、sort_key、constraints、selector、digest domains、guard、output 与 source ref 的任一单字段漂移均失败 |
| canonical pair | 未知 action、未知 sort key、错配 pair 与 scope sort 上下文漂移均以结构化错误失败 |
| source anchoring | quote 内容与哈希、精确最小行范围、source 文件或空 source refs 的漂移均失败 |
| projection membership | 任一 digest domain 的删除、增加、替换，projection root/member 漂移和 invented domain 均失败 |

permutation 测试必须比较完整 normalized object 和至少一个相关 domain digest，不只检查授权布尔结果。只比较 allow/deny 无法发现来源证明折叠。

## 变更流程与文档影响

数组语义变化的最小 PR 顺序是：更新 Wire 原文与行锚点；更新 manifest 和 schema；更新设计矩阵；更新生成器/三端消费器；新增 permutation、duplicate、unknown 与长度边界向量；运行 focused/full checks。任何生产代码变更都必须在后续独立切片完成，不能从本 test-only manifest 自动获得生产准入。

本切片没有用户可见安装、配置、API、CLI 或制品变化；但 FC-ALL-F1 同时改变 Wire 数组语义与 contract digest，按仓库治理要求必须在同一 PR 同步根 README、CONTRIBUTING、CHANGELOG、`contract/README.md`、`conformance/README.md`、`docs/migrations/foundation-contract-1.0.md` 与两个 SDK README。相关命令与边界写入 `conformance/README.md` 和 `conformance/policy/semantic_oracle/README.md`。

test-only 清单向 generated schema 与生产实现既有语义对齐的变更不修改 Wire、generated schema 或生产实现；`AND`/`OR` 顺序判定上的生产分歧已由 OP498 关闭，该修复只修改 TypeScript 生产实现，Contract Python、Python SDK 与本 oracle 的判定逻辑不变。文档同步范围是本文、`conformance/README.md`、`conformance/policy/semantic_oracle/README.md` 与 `CHANGELOG.md`。

## UNCOVERED

本切片未实现或验证：生产 normalizer/compiler、dispatcher、PolicyBundle 发布/签名、PolicyHead/revision conflict、Decision 与 LocalPEP、多 scope 运行时合成、Manifest promotion、持久化、HTTP/真实服务、真实身份与租户、L2/L3、生产 RBAC 准入、性能和安全证明、FC-ALL/FS-00/FP-00/OP261 完成。通过只证明 manifest/schema/validator 对所列 26 条数组路径的 test-only 契约闭合。

`AND`/`OR` operand 顺序判定上的既有生产分歧已由 OP498 关闭：Contract Python 实现、Python SDK、本 oracle 与 TypeScript SDK 现在都按每个 operand 的递归规范化副本（嵌套 `STRING_SET` 先排序，嵌套表达式递归规范化）的完整 canonical operand 字节校验声明顺序与唯一性；Contract Python 实现、Python SDK 与本 oracle 在递归规范化过程中先完成嵌套 `AND`/`OR` 的顺序与唯一性校验，TypeScript SDK 的外层 key 使用递归规范化副本，嵌套 `AND`/`OR` 的顺序与唯一性由后续递归 walk 校验；外层 args 仍不排序、不去重、不改写。跨端回归覆盖 case0–case4 的 `AND` 与 `OR`、递归 subtree 与 normalized duplicate 边界。

`policy_bundle.required_features` 的 test-only 清单漂移已对齐：该条目曾声明 `SORT_AND_DEDUPE`，与 generated schema 的 `uniqueItems=true`、`x-unordered: true` 及 Wire 的「无序唯一」不一致，重复 feature 会被静默去重后接受。现改为 `SORT_AND_REJECT_DUPLICATE_VALUES`：重复值以 `OracleError(code="invalid_request")`（message 含 `duplicate_array_value`）拒绝，唯一值仍按完整元素 JCS 字节排序，声明顺序不影响摘要。本次对齐只修改 test-only 清单，不修改 Wire、generated schema 或生产实现。
