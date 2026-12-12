from __future__ import annotations

import hashlib
import html
import json
from collections.abc import Iterable
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
import rfc8785
from jsonschema import Draft202012Validator, ValidationError

REPOSITORY = Path(__file__).resolve().parents[2]
ORACLE = REPOSITORY / "conformance/policy/semantic_oracle"
MANIFEST_PATH = ORACLE / "array-order.json"
SCHEMA_PATH = ORACLE / "array-order.schema.json"
DESIGN_PATH = REPOSITORY / "docs/design/foundation/s05-rbac-array-order-design.md"
CONFORMANCE_README = REPOSITORY / "conformance/README.md"
ORACLE_README = ORACLE / "README.md"
WIRE_PATH = REPOSITORY / "docs/design/foundation/wire-contract.md"
WIRE_LINES = tuple(WIRE_PATH.read_text(encoding="utf-8").splitlines())

BASELINE_COMMIT = "20a6cd4fd96d4f69ae731358bdf2115dd7c6ba14"
WIRE_SHA256 = "cf308a03461eed97891f97f4adc4d969cc1ffdc28af5a10bdabf562572b113a2"
MANIFEST_SHA256 = "06bbf6c20225469b7b0f8c80c68b5fcb04cb3c3966fb3d10856ca35fa209211a"
SCHEMA_SHA256 = "9afec8f6980230366ea08e6e750bf13341901ba9549a978749a439f9d08a64fa"
INVENTORY_SHA256 = "1c345569ec33980ce8c374f23c963f66cee0a04f406b542873f5b7ddd7a16ddd"

ORDERED = "ORDERED_PRESERVE"
UNORDERED = "UNORDERED_SORT"
# Frozen independent review expectation. Production consumers must use the manifest.
REVIEWED_CONTRACT_JSON = """{
  "arrays": [
    {
      "path_id": "rbac_compile.role_definitions",
      "json_path": "$.RbacCompileInput.role_definitions",
      "semantic_owner": "PolicyRbacCompileInput",
      "classification": "UNORDERED_SORT",
      "canonical_action": "SORT_AND_REJECT_DUPLICATE_IDENTITY",
      "sort_key": "RFC8785_UTF8_BYTES",
      "digest_domains": [
        "omni.foundation.rbac-input.v1",
        "omni.foundation.policy-rbac-inputs.v1",
        "omni.foundation.policy-fragment.v1",
        "omni.foundation.policy-bundle.v1",
        "omni.foundation.policy-composition.v1"
      ],
      "source_refs": [
        {
          "file": "docs/design/foundation/wire-contract.md",
          "lines": "115",
          "quote": "排序后的 `{role_definitions,role_bindings}`",
          "quote_sha256": "3bcda7fe5158e0ed785de2ece8a38da20129084cbd4cf3f48c58346da084fc8a"
        }
      ],
      "selector": {
        "kind": "NONE",
        "property": null,
        "values": []
      },
      "constraints": {
        "min_items": 0,
        "max_items": 4096,
        "unique": true,
        "unique_by": "role_id"
      },
      "validation": "Sort complete role objects by RFC 8785 bytes, then reject duplicate role_id values.",
      "output_rule": "CANONICALIZE_CONTAINER_NOT_MEMBERS",
      "guard": "REJECT_DUPLICATE_ROLE_ID"
    },
    {
      "path_id": "rbac_compile.role_bindings",
      "json_path": "$.RbacCompileInput.role_bindings",
      "semantic_owner": "PolicyRbacCompileInput",
      "classification": "UNORDERED_SORT",
      "canonical_action": "SORT_AND_REJECT_DUPLICATE_IDENTITY",
      "sort_key": "RFC8785_UTF8_BYTES",
      "digest_domains": [
        "omni.foundation.rbac-input.v1",
        "omni.foundation.policy-rbac-inputs.v1",
        "omni.foundation.policy-fragment.v1",
        "omni.foundation.policy-bundle.v1",
        "omni.foundation.policy-composition.v1"
      ],
      "source_refs": [
        {
          "file": "docs/design/foundation/wire-contract.md",
          "lines": "115",
          "quote": "排序后的 `{role_definitions,role_bindings}`",
          "quote_sha256": "3bcda7fe5158e0ed785de2ece8a38da20129084cbd4cf3f48c58346da084fc8a"
        }
      ],
      "selector": {
        "kind": "NONE",
        "property": null,
        "values": []
      },
      "constraints": {
        "min_items": 0,
        "max_items": 4096,
        "unique": true,
        "unique_by": "role_binding_id"
      },
      "validation": "Sort complete binding objects by RFC 8785 bytes, then reject duplicate role_binding_id values.",
      "output_rule": "CANONICALIZE_CONTAINER_NOT_MEMBERS",
      "guard": "REJECT_DUPLICATE_ROLE_BINDING_ID"
    },
    {
      "path_id": "role_definition.permissions",
      "json_path": "$.RoleDefinition.permissions",
      "semantic_owner": "RoleDefinition",
      "classification": "ORDERED_PRESERVE",
      "canonical_action": "PRESERVE_ORDER_REJECT_DUPLICATE_IDENTITY",
      "sort_key": null,
      "digest_domains": [
        "omni.foundation.policy-source.v1",
        "omni.foundation.rbac-input.v1",
        "omni.foundation.policy-rbac-inputs.v1",
        "omni.foundation.policy-fragment.v1",
        "omni.foundation.policy-bundle.v1",
        "omni.foundation.policy-composition.v1"
      ],
      "source_refs": [
        {
          "file": "docs/design/foundation/wire-contract.md",
          "lines": "945",
          "quote": "`permissions` | object[] | 1..1024；每项见下",
          "quote_sha256": "a8013d34857d3e5c0638300d1457447a2b156cae5c31a51468574916bf684420"
        }
      ],
      "selector": {
        "kind": "NONE",
        "property": null,
        "values": []
      },
      "constraints": {
        "min_items": 1,
        "max_items": 1024,
        "unique": true,
        "unique_by": "permission_id"
      },
      "validation": "Preserve declaration order and reject duplicate permission_id values without sorting.",
      "output_rule": "DO_NOT_COPY_ACROSS_LAYERS",
      "guard": "REJECT_DUPLICATE_PERMISSION_ID"
    },
    {
      "path_id": "role_permission.actions",
      "json_path": "$.RoleDefinition.permissions[*].actions",
      "semantic_owner": "RolePermission",
      "classification": "UNORDERED_SORT",
      "canonical_action": "SORT_AND_REJECT_DUPLICATE_VALUES",
      "sort_key": "RFC8785_UTF8_BYTES",
      "digest_domains": [
        "omni.foundation.policy-source.v1",
        "omni.foundation.rbac-input.v1",
        "omni.foundation.policy-rbac-inputs.v1",
        "omni.foundation.policy-fragment.v1",
        "omni.foundation.policy-bundle.v1",
        "omni.foundation.policy-composition.v1"
      ],
      "source_refs": [
        {
          "file": "docs/design/foundation/wire-contract.md",
          "lines": "951",
          "quote": "`actions` | action URN[] | 非空、无序且唯一，重复值拒绝",
          "quote_sha256": "5f2c471974c5ebdd3695a0fafc45de3f9667729e8f34dfd72369c224e068191d"
        },
        {
          "file": "docs/design/foundation/wire-contract.md",
          "lines": "972",
          "quote": "source_digest",
          "quote_sha256": "27ccd6648a09cee25b70ab420cc65771bf663d5ad8a0b241ccd51e2ea39b9f50"
        }
      ],
      "selector": {
        "kind": "NONE",
        "property": null,
        "values": []
      },
      "constraints": {
        "min_items": 1,
        "max_items": 256,
        "unique": true,
        "unique_by": null
      },
      "validation": "Sort action URNs by RFC 8785 bytes before any digest, validate every URN, and reject duplicate values; declaration order never affects a digest.",
      "output_rule": "CANONICALIZE_CONTAINER_NOT_MEMBERS",
      "guard": "REJECT_DUPLICATE_ACTION"
    },
    {
      "path_id": "role_permission.resource_types",
      "json_path": "$.RoleDefinition.permissions[*].resource_types",
      "semantic_owner": "RolePermission",
      "classification": "UNORDERED_SORT",
      "canonical_action": "SORT_AND_REJECT_DUPLICATE_VALUES",
      "sort_key": "RFC8785_UTF8_BYTES",
      "digest_domains": [
        "omni.foundation.policy-source.v1",
        "omni.foundation.rbac-input.v1",
        "omni.foundation.policy-rbac-inputs.v1",
        "omni.foundation.policy-fragment.v1",
        "omni.foundation.policy-bundle.v1",
        "omni.foundation.policy-composition.v1"
      ],
      "source_refs": [
        {
          "file": "docs/design/foundation/wire-contract.md",
          "lines": "952",
          "quote": "`resource_types` | resource type URN[] | 非空、无序且唯一，重复值拒绝",
          "quote_sha256": "737275e033a2c6c73b72ad634087946b72bc5bd179c45b43662933c6c82a6919"
        },
        {
          "file": "docs/design/foundation/wire-contract.md",
          "lines": "972",
          "quote": "source_digest",
          "quote_sha256": "27ccd6648a09cee25b70ab420cc65771bf663d5ad8a0b241ccd51e2ea39b9f50"
        }
      ],
      "selector": {
        "kind": "NONE",
        "property": null,
        "values": []
      },
      "constraints": {
        "min_items": 1,
        "max_items": 256,
        "unique": true,
        "unique_by": null
      },
      "validation": "Sort resource type URNs by RFC 8785 bytes before any digest, validate every URN, and reject duplicate values; declaration order never affects a digest.",
      "output_rule": "CANONICALIZE_CONTAINER_NOT_MEMBERS",
      "guard": "REJECT_DUPLICATE_RESOURCE_TYPE"
    },
    {
      "path_id": "role_permission.field_projection.fields",
      "json_path": "$.RoleDefinition.permissions[*].field_projection.fields",
      "semantic_owner": "RolePermission",
      "classification": "UNORDERED_SORT",
      "canonical_action": "SORT_AND_REJECT_DUPLICATE_VALUES",
      "sort_key": "RFC8785_UTF8_BYTES",
      "digest_domains": [
        "omni.foundation.field-projection.v1",
        "omni.foundation.policy-source.v1",
        "omni.foundation.rbac-input.v1",
        "omni.foundation.policy-rbac-inputs.v1",
        "omni.foundation.policy-fragment.v1",
        "omni.foundation.policy-bundle.v1",
        "omni.foundation.policy-composition.v1"
      ],
      "source_refs": [
        {
          "file": "docs/design/foundation/wire-contract.md",
          "lines": "605",
          "quote": "该数组最多 256 项、无序且唯一",
          "quote_sha256": "3eeecbd9620dc8428157f111adcbb9809ce5b7bf400a58f426967e1f8d50005f"
        }
      ],
      "selector": {
        "kind": "NONE",
        "property": null,
        "values": []
      },
      "constraints": {
        "min_items": 0,
        "max_items": 256,
        "unique": true,
        "unique_by": null
      },
      "validation": "Sort the semantic field set by RFC 8785 bytes and reject duplicate values before signing or digesting.",
      "output_rule": "CANONICALIZE_CONTAINER_NOT_MEMBERS",
      "guard": "UNORDERED_FIELD_SET"
    },
    {
      "path_id": "policy_expr.and_or.args",
      "json_path": "$.PolicyExpr[op=AND|OR].args",
      "semantic_owner": "PolicyExpr",
      "classification": "UNORDERED_SORT",
      "canonical_action": "REQUIRE_CANONICAL_ORDER_REJECT_DUPLICATE_VALUES",
      "sort_key": "RFC8785_UTF8_BYTES",
      "digest_domains": [
        "omni.foundation.data-scope.v1",
        "omni.foundation.policy-source.v1",
        "omni.foundation.rbac-input.v1",
        "omni.foundation.policy-rbac-inputs.v1",
        "omni.foundation.policy-fragment.v1",
        "omni.foundation.policy-bundle.v1",
        "omni.foundation.policy-composition.v1"
      ],
      "source_refs": [
        {
          "file": "docs/design/foundation/wire-contract.md",
          "lines": "1341",
          "quote": "canonical JCS 字节排序并去重",
          "quote_sha256": "1a7b2e068878bd520e720f01aefff0ca345f0234b30177e04218106419eb5fc1"
        }
      ],
      "selector": {
        "kind": "PROPERTY_IN",
        "property": "op",
        "values": [
          "AND",
          "OR"
        ]
      },
      "constraints": {
        "min_items": 2,
        "max_items": 64,
        "unique": true,
        "unique_by": null
      },
      "validation": "AND and OR operands must already be sorted by complete operand JCS bytes and unique; reject unsorted or duplicate operands and never sort, deduplicate, or rewrite them.",
      "output_rule": "CANONICALIZE_CONTAINER_NOT_MEMBERS",
      "guard": "ORDER_INSENSITIVE_BOOLEAN_OPERANDS"
    },
    {
      "path_id": "policy_expr.ordered.args",
      "json_path": "$.PolicyExpr[op=NOT|EXISTS|EQ|NE|IN|NOT_IN|LT|LE|GT|GE|STARTS_WITH|ENDS_WITH|CONTAINS|TIME_BEFORE|TIME_AFTER].args",
      "semantic_owner": "PolicyExpr",
      "classification": "ORDERED_PRESERVE",
      "canonical_action": "PRESERVE_ORDER",
      "sort_key": null,
      "digest_domains": [
        "omni.foundation.data-scope.v1",
        "omni.foundation.policy-source.v1",
        "omni.foundation.rbac-input.v1",
        "omni.foundation.policy-rbac-inputs.v1",
        "omni.foundation.policy-fragment.v1",
        "omni.foundation.policy-bundle.v1",
        "omni.foundation.policy-composition.v1"
      ],
      "source_refs": [
        {
          "file": "docs/design/foundation/wire-contract.md",
          "lines": "1325",
          "quote": "数量由 `op` 固定",
          "quote_sha256": "893797975d570a7d24ae794f10cb6282aaa8e5f6abeb207e483955ffb4f0102f"
        },
        {
          "file": "docs/design/foundation/wire-contract.md",
          "lines": "1350",
          "quote": "EQ",
          "quote_sha256": "18558cfbecef7f60340e1cc4976baa3ab6722350137755039d3fe4ea9b435bee"
        }
      ],
      "selector": {
        "kind": "PROPERTY_IN",
        "property": "op",
        "values": [
          "NOT",
          "EXISTS",
          "EQ",
          "NE",
          "IN",
          "NOT_IN",
          "LT",
          "LE",
          "GT",
          "GE",
          "STARTS_WITH",
          "ENDS_WITH",
          "CONTAINS",
          "TIME_BEFORE",
          "TIME_AFTER"
        ]
      },
      "constraints": {
        "min_items": 1,
        "max_items": 64,
        "unique": false,
        "unique_by": null
      },
      "validation": "Preserve operand positions because unary and comparison operators assign positional meaning to each argument.",
      "output_rule": "COPY_SOURCE_ORDER",
      "guard": "POSITIONAL_EXPRESSION_ARGS"
    },
    {
      "path_id": "policy_expr.string_set.value",
      "json_path": "$.PolicyExpr.Operand[kind=LITERAL,type=STRING_SET].value",
      "semantic_owner": "PolicyExpr",
      "classification": "UNORDERED_SORT",
      "canonical_action": "SORT_AND_REJECT_DUPLICATE_VALUES",
      "sort_key": "RFC8785_UTF8_BYTES",
      "digest_domains": [
        "omni.foundation.data-scope.v1",
        "omni.foundation.policy-source.v1",
        "omni.foundation.rbac-input.v1",
        "omni.foundation.policy-rbac-inputs.v1",
        "omni.foundation.policy-fragment.v1",
        "omni.foundation.policy-bundle.v1",
        "omni.foundation.policy-composition.v1"
      ],
      "source_refs": [
        {
          "file": "docs/design/foundation/wire-contract.md",
          "lines": "1335",
          "quote": "非空、无序去重的 string[]",
          "quote_sha256": "d673c647b4303ec790cad82916859a917ccb5a35f59ecc14207b8082dc4c3671"
        }
      ],
      "selector": {
        "kind": "PARENT_PROPERTY_IN",
        "property": "type",
        "values": [
          "STRING_SET"
        ]
      },
      "constraints": {
        "min_items": 1,
        "max_items": null,
        "unique": true,
        "unique_by": null
      },
      "validation": "Sort only the STRING_SET literal value by RFC 8785 bytes and reject duplicate strings; preserve all other literal types.",
      "output_rule": "CANONICALIZE_CONTAINER_NOT_MEMBERS",
      "guard": "ORDER_INSENSITIVE_STRING_SET"
    },
    {
      "path_id": "data_scope.required_features",
      "json_path": "$.DataScope.required_features",
      "semantic_owner": "DataScope",
      "classification": "UNORDERED_SORT",
      "canonical_action": "SORT_AND_REJECT_DUPLICATE_VALUES",
      "sort_key": "RFC8785_UTF8_BYTES",
      "digest_domains": [
        "omni.foundation.data-scope.v1",
        "omni.foundation.policy-source.v1",
        "omni.foundation.rbac-input.v1",
        "omni.foundation.policy-rbac-inputs.v1",
        "omni.foundation.policy-fragment.v1",
        "omni.foundation.policy-bundle.v1",
        "omni.foundation.policy-composition.v1"
      ],
      "source_refs": [
        {
          "file": "docs/design/foundation/wire-contract.md",
          "lines": "1407",
          "quote": "无序唯一",
          "quote_sha256": "f0c95a664a3d60b28b51443ee197693a946c4b8b1222b111813f67532fa4a0d5"
        }
      ],
      "selector": {
        "kind": "NONE",
        "property": null,
        "values": []
      },
      "constraints": {
        "min_items": 0,
        "max_items": null,
        "unique": true,
        "unique_by": null
      },
      "validation": "Sort feature names by RFC 8785 bytes and reject duplicate values before validating catalog availability or computing scope_digest.",
      "output_rule": "CANONICALIZE_CONTAINER_NOT_MEMBERS",
      "guard": "UNORDERED_FEATURE_SET"
    },
    {
      "path_id": "policy_rule.module_ids",
      "json_path": "$.PolicyRule.module_ids",
      "semantic_owner": "PolicyRule",
      "classification": "UNORDERED_SORT",
      "canonical_action": "SORT_AND_REJECT_DUPLICATE_VALUES",
      "sort_key": "RFC8785_UTF8_BYTES",
      "digest_domains": [
        "omni.foundation.policy-source.v1",
        "omni.foundation.policy-fragment.v1",
        "omni.foundation.policy-bundle.v1",
        "omni.foundation.policy-composition.v1"
      ],
      "source_refs": [
        {
          "file": "docs/design/foundation/wire-contract.md",
          "lines": "916",
          "quote": "`module_ids` | `id`[] | 可选；无序且唯一，重复值拒绝",
          "quote_sha256": "73965881dc489d1440cdbef133b9ab84814940ab4c8bd4bcfaafc542e920dfe6"
        }
      ],
      "selector": {
        "kind": "NONE",
        "property": null,
        "values": []
      },
      "constraints": {
        "min_items": 0,
        "max_items": 64,
        "unique": true,
        "unique_by": null
      },
      "validation": "Sort module ids by RFC 8785 bytes and reject duplicate complete values before any digest; declaration order never affects a digest.",
      "output_rule": "CANONICALIZE_CONTAINER_NOT_MEMBERS",
      "guard": "UNORDERED_MODULE_SET"
    },
    {
      "path_id": "policy_rule.actions",
      "json_path": "$.PolicyRule.actions",
      "semantic_owner": "PolicyRule",
      "classification": "UNORDERED_SORT",
      "canonical_action": "SORT_AND_REJECT_DUPLICATE_VALUES",
      "sort_key": "RFC8785_UTF8_BYTES",
      "digest_domains": [
        "omni.foundation.policy-source.v1",
        "omni.foundation.policy-fragment.v1",
        "omni.foundation.policy-bundle.v1",
        "omni.foundation.policy-composition.v1"
      ],
      "source_refs": [
        {
          "file": "docs/design/foundation/wire-contract.md",
          "lines": "917",
          "quote": "`actions` | action URN[] | 非空、无序且唯一，重复值拒绝",
          "quote_sha256": "5f2c471974c5ebdd3695a0fafc45de3f9667729e8f34dfd72369c224e068191d"
        },
        {
          "file": "docs/design/foundation/wire-contract.md",
          "lines": "972",
          "quote": "生成的规则复制",
          "quote_sha256": "c0504792506e6ec6e4e7ebf5cf722a294684962d434ea0c8971e211aa0c8eed6"
        }
      ],
      "selector": {
        "kind": "NONE",
        "property": null,
        "values": []
      },
      "constraints": {
        "min_items": 1,
        "max_items": 256,
        "unique": true,
        "unique_by": null
      },
      "validation": "Sort the rule action URNs copied from the permission by RFC 8785 bytes, validate every URN, and reject duplicate values; declaration order never affects a digest.",
      "output_rule": "CANONICALIZE_CONTAINER_NOT_MEMBERS",
      "guard": "REJECT_DUPLICATE_ACTION"
    },
    {
      "path_id": "policy_rule.resource_types",
      "json_path": "$.PolicyRule.resource_types",
      "semantic_owner": "PolicyRule",
      "classification": "UNORDERED_SORT",
      "canonical_action": "SORT_AND_REJECT_DUPLICATE_VALUES",
      "sort_key": "RFC8785_UTF8_BYTES",
      "digest_domains": [
        "omni.foundation.policy-source.v1",
        "omni.foundation.policy-fragment.v1",
        "omni.foundation.policy-bundle.v1",
        "omni.foundation.policy-composition.v1"
      ],
      "source_refs": [
        {
          "file": "docs/design/foundation/wire-contract.md",
          "lines": "918",
          "quote": "`resource_types` | resource type URN[] | 非空、无序且唯一，重复值拒绝",
          "quote_sha256": "737275e033a2c6c73b72ad634087946b72bc5bd179c45b43662933c6c82a6919"
        },
        {
          "file": "docs/design/foundation/wire-contract.md",
          "lines": "972",
          "quote": "生成的规则复制",
          "quote_sha256": "c0504792506e6ec6e4e7ebf5cf722a294684962d434ea0c8971e211aa0c8eed6"
        }
      ],
      "selector": {
        "kind": "NONE",
        "property": null,
        "values": []
      },
      "constraints": {
        "min_items": 1,
        "max_items": 256,
        "unique": true,
        "unique_by": null
      },
      "validation": "Sort the rule resource type URNs copied from the permission by RFC 8785 bytes, validate every URN, and reject duplicate values; declaration order never affects a digest.",
      "output_rule": "CANONICALIZE_CONTAINER_NOT_MEMBERS",
      "guard": "REJECT_DUPLICATE_RESOURCE_TYPE"
    },
    {
      "path_id": "policy_rule.field_projection.fields",
      "json_path": "$.PolicyRule.field_projection.fields",
      "semantic_owner": "PolicyRule",
      "classification": "UNORDERED_SORT",
      "canonical_action": "SORT_AND_REJECT_DUPLICATE_VALUES",
      "sort_key": "RFC8785_UTF8_BYTES",
      "digest_domains": [
        "omni.foundation.field-projection.v1",
        "omni.foundation.policy-source.v1",
        "omni.foundation.policy-fragment.v1",
        "omni.foundation.policy-bundle.v1",
        "omni.foundation.policy-composition.v1"
      ],
      "source_refs": [
        {
          "file": "docs/design/foundation/wire-contract.md",
          "lines": "605",
          "quote": "无序且唯一",
          "quote_sha256": "f3512c5be06b9c9676a7285406d171a0a68ec761442a797e6adb01541bcd29dc"
        },
        {
          "file": "docs/design/foundation/wire-contract.md",
          "lines": "921",
          "quote": "field_projection",
          "quote_sha256": "6cb8a7819d1dfb9e319139699ae34912643ab937b1af64b2268ca888f6933550"
        }
      ],
      "selector": {
        "kind": "NONE",
        "property": null,
        "values": []
      },
      "constraints": {
        "min_items": 0,
        "max_items": 256,
        "unique": true,
        "unique_by": null
      },
      "validation": "Sort the projected field set by RFC 8785 bytes and reject duplicate values; never apply the permission or rule container sort here.",
      "output_rule": "CANONICALIZE_CONTAINER_NOT_MEMBERS",
      "guard": "UNORDERED_FIELD_SET"
    },
    {
      "path_id": "policy_rule.required_features",
      "json_path": "$.PolicyRule.required_features",
      "semantic_owner": "PolicyRule",
      "classification": "UNORDERED_SORT",
      "canonical_action": "SORT_AND_REJECT_DUPLICATE_VALUES",
      "sort_key": "RFC8785_UTF8_BYTES",
      "digest_domains": [
        "omni.foundation.policy-source.v1",
        "omni.foundation.policy-fragment.v1",
        "omni.foundation.policy-bundle.v1",
        "omni.foundation.policy-composition.v1"
      ],
      "source_refs": [
        {
          "file": "docs/design/foundation/wire-contract.md",
          "lines": "933",
          "quote": "`required_features` | string[] | 无序且唯一，重复值拒绝",
          "quote_sha256": "90b2cec5e6fcaecb28ce84bf00fa94e0f8afd19d4e0227bd3fb4ad16a7397d8d"
        }
      ],
      "selector": {
        "kind": "NONE",
        "property": null,
        "values": []
      },
      "constraints": {
        "min_items": 0,
        "max_items": null,
        "unique": true,
        "unique_by": null
      },
      "validation": "Sort rule-level required features by RFC 8785 bytes and reject duplicate complete values before any digest; declaration order never affects a digest.",
      "output_rule": "CANONICALIZE_CONTAINER_NOT_MEMBERS",
      "guard": "UNORDERED_FEATURE_SET"
    },
    {
      "path_id": "policy_fragment.rules",
      "json_path": "$.PolicyFragment.rules",
      "semantic_owner": "PolicyFragment",
      "classification": "UNORDERED_SORT",
      "canonical_action": "SORT_AND_DEDUPE",
      "sort_key": "RFC8785_UTF8_BYTES",
      "digest_domains": [
        "omni.foundation.policy-fragment.v1",
        "omni.foundation.policy-bundle.v1",
        "omni.foundation.policy-composition.v1"
      ],
      "source_refs": [
        {
          "file": "docs/design/foundation/wire-contract.md",
          "lines": "899",
          "quote": "rules",
          "quote_sha256": "6c621d1a05138a7888d37d9269a9da8e2e11e4aced2f6cfd24b05ab1b9e61bb0"
        }
      ],
      "selector": {
        "kind": "NONE",
        "property": null,
        "values": []
      },
      "constraints": {
        "min_items": 0,
        "max_items": 4096,
        "unique": true,
        "unique_by": "source_scope.scope_key,rule_id"
      },
      "validation": "Sort complete rules by RFC 8785 bytes and deduplicate before policy-fragment digesting; inner rule arrays retain their own classification.",
      "output_rule": "CANONICALIZE_CONTAINER_NOT_MEMBERS",
      "guard": "UNIQUE_POLICY_RULE_IDENTITY"
    },
    {
      "path_id": "policy_fragment.effective_actions",
      "json_path": "$.PolicyFragment.effective_actions",
      "semantic_owner": "PolicyFragment",
      "classification": "UNORDERED_SORT",
      "canonical_action": "SORT_AND_DEDUPE",
      "sort_key": "RFC8785_UTF8_BYTES",
      "digest_domains": [
        "omni.foundation.policy-fragment.v1",
        "omni.foundation.policy-bundle.v1",
        "omni.foundation.policy-composition.v1"
      ],
      "source_refs": [
        {
          "file": "docs/design/foundation/wire-contract.md",
          "lines": "899",
          "quote": "effective_actions",
          "quote_sha256": "6d15a0c7941578fcd18ef2b684445c62461720d0f17bf7d0a35512bda3675413"
        }
      ],
      "selector": {
        "kind": "NONE",
        "property": null,
        "values": []
      },
      "constraints": {
        "min_items": 0,
        "max_items": 4096,
        "unique": true,
        "unique_by": "action"
      },
      "validation": "Sort complete action descriptors by RFC 8785 bytes and deduplicate before policy-fragment digesting; nested field projections remain independent sets.",
      "output_rule": "CANONICALIZE_CONTAINER_NOT_MEMBERS",
      "guard": "UNIQUE_EFFECTIVE_ACTION"
    },
    {
      "path_id": "effective_action.approval_request_field_projection.fields",
      "json_path": "$.EffectiveActionDescriptor.approval_request_field_projection.fields",
      "semantic_owner": "EffectiveActionDescriptor",
      "classification": "UNORDERED_SORT",
      "canonical_action": "SORT_AND_REJECT_DUPLICATE_VALUES",
      "sort_key": "RFC8785_UTF8_BYTES",
      "digest_domains": [
        "omni.foundation.field-projection.v1",
        "omni.foundation.effective-action-descriptor.v1",
        "omni.foundation.policy-fragment.v1",
        "omni.foundation.policy-bundle.v1",
        "omni.foundation.policy-composition.v1"
      ],
      "source_refs": [
        {
          "file": "docs/design/foundation/wire-contract.md",
          "lines": "326",
          "quote": "无序去重",
          "quote_sha256": "def10ce610636e53049ba606c3e19caf6299f8ca4d1d9053ea1011101462e69a"
        }
      ],
      "selector": {
        "kind": "NONE",
        "property": null,
        "values": []
      },
      "constraints": {
        "min_items": 0,
        "max_items": null,
        "unique": true,
        "unique_by": null
      },
      "validation": "Sort the approval request field projection by RFC 8785 bytes and reject duplicate values; preserve all descriptor scalar and provenance fields unchanged.",
      "output_rule": "CANONICALIZE_CONTAINER_NOT_MEMBERS",
      "guard": "UNORDERED_FIELD_SET"
    },
    {
      "path_id": "policy_bundle.policy_dependencies",
      "json_path": "$.PolicyBundle.policy_dependencies",
      "semantic_owner": "PolicyBundle",
      "classification": "ORDERED_PRESERVE",
      "canonical_action": "PRESERVE_ORDER_REJECT_DUPLICATE_IDENTITY",
      "sort_key": null,
      "digest_domains": [
        "omni.foundation.policy-bundle.v1",
        "omni.foundation.policy-composition.v1"
      ],
      "source_refs": [
        {
          "file": "docs/design/foundation/wire-contract.md",
          "lines": "881",
          "quote": "按 `GLOBAL`→`TENANT`→`CALLER` 排序",
          "quote_sha256": "4a4f257cba469aafcc55147abf86e6320ab91df49bd26c1f7e7a2b4ea6b08978"
        }
      ],
      "selector": {
        "kind": "NONE",
        "property": null,
        "values": []
      },
      "constraints": {
        "min_items": 1,
        "max_items": 3,
        "unique": true,
        "unique_by": "scope.scope_key"
      },
      "validation": "Require GLOBAL -> TENANT -> CALLER order; reject duplicate scope.scope_key identities and extra dependencies without reordering.",
      "output_rule": "COPY_SOURCE_ORDER",
      "guard": "SCOPE_PRECEDENCE"
    },
    {
      "path_id": "policy_bundle.rules",
      "json_path": "$.PolicyBundle.rules",
      "semantic_owner": "PolicyBundle",
      "classification": "UNORDERED_SORT",
      "canonical_action": "SORT_AND_DEDUPE",
      "sort_key": "RFC8785_UTF8_BYTES",
      "digest_domains": [
        "omni.foundation.policy-bundle.v1"
      ],
      "source_refs": [
        {
          "file": "docs/design/foundation/wire-contract.md",
          "lines": "883",
          "quote": "无序",
          "quote_sha256": "f74da603cc4fec13dd25cd2214c4af4c5673fceb2416412839b4c8207deb995e"
        }
      ],
      "selector": {
        "kind": "NONE",
        "property": null,
        "values": []
      },
      "constraints": {
        "min_items": 0,
        "max_items": 4096,
        "unique": true,
        "unique_by": "source_scope.scope_key,rule_id"
      },
      "validation": "Sort complete rules by RFC 8785 bytes and deduplicate before policy-bundle digesting; never reorder their nested actions or resource_types.",
      "output_rule": "CANONICALIZE_CONTAINER_NOT_MEMBERS",
      "guard": "UNIQUE_POLICY_RULE_IDENTITY"
    },
    {
      "path_id": "policy_bundle.effective_actions",
      "json_path": "$.PolicyBundle.effective_actions",
      "semantic_owner": "PolicyBundle",
      "classification": "UNORDERED_SORT",
      "canonical_action": "SORT_AND_DEDUPE",
      "sort_key": "RFC8785_UTF8_BYTES",
      "digest_domains": [
        "omni.foundation.policy-bundle.v1"
      ],
      "source_refs": [
        {
          "file": "docs/design/foundation/wire-contract.md",
          "lines": "884",
          "quote": "effective_actions",
          "quote_sha256": "6d15a0c7941578fcd18ef2b684445c62461720d0f17bf7d0a35512bda3675413"
        },
        {
          "file": "docs/design/foundation/wire-contract.md",
          "lines": "899",
          "quote": "`rules`/`effective_actions` 与 `PolicyBundle` 一样声明为无序集合",
          "quote_sha256": "350e70d7d4af0387982cc7c6df090bbad437a65b18200a02865f4966043aaead"
        }
      ],
      "selector": {
        "kind": "NONE",
        "property": null,
        "values": []
      },
      "constraints": {
        "min_items": 0,
        "max_items": 4096,
        "unique": true,
        "unique_by": "action"
      },
      "validation": "Sort complete effective action descriptors by RFC 8785 bytes and deduplicate before policy-bundle digesting.",
      "output_rule": "CANONICALIZE_CONTAINER_NOT_MEMBERS",
      "guard": "UNIQUE_EFFECTIVE_ACTION"
    },
    {
      "path_id": "policy_bundle.required_features",
      "json_path": "$.PolicyBundle.required_features",
      "semantic_owner": "PolicyBundle",
      "classification": "UNORDERED_SORT",
      "canonical_action": "SORT_AND_REJECT_DUPLICATE_VALUES",
      "sort_key": "RFC8785_UTF8_BYTES",
      "digest_domains": [
        "omni.foundation.policy-bundle.v1"
      ],
      "source_refs": [
        {
          "file": "docs/design/foundation/wire-contract.md",
          "lines": "885",
          "quote": "无序唯一",
          "quote_sha256": "f0c95a664a3d60b28b51443ee197693a946c4b8b1222b111813f67532fa4a0d5"
        }
      ],
      "selector": {
        "kind": "NONE",
        "property": null,
        "values": []
      },
      "constraints": {
        "min_items": 0,
        "max_items": null,
        "unique": true,
        "unique_by": null
      },
      "validation": "Sort feature names by RFC 8785 bytes and reject duplicate values before policy-bundle digesting and feature availability checks.",
      "output_rule": "CANONICALIZE_CONTAINER_NOT_MEMBERS",
      "guard": "UNORDERED_FEATURE_SET"
    },
    {
      "path_id": "policy_bundle.content_signatures",
      "json_path": "$.PolicyBundle.content_signatures",
      "semantic_owner": "PolicyBundle",
      "classification": "ORDERED_PRESERVE",
      "canonical_action": "PRESERVE_ORDER_REJECT_DUPLICATE_VALUES",
      "sort_key": null,
      "digest_domains": [],
      "source_refs": [
        {
          "file": "docs/design/foundation/wire-contract.md",
          "lines": "888",
          "quote": "`content_signatures`",
          "quote_sha256": "30cdc41d159f41319d87e937c3a7d1e67b082aa24e267feabecd1969e7943faa"
        }
      ],
      "selector": {
        "kind": "NONE",
        "property": null,
        "values": []
      },
      "constraints": {
        "min_items": 1,
        "max_items": 16,
        "unique": true,
        "unique_by": null
      },
      "validation": "Preserve declaration order, reject duplicate signatures, and allow at most 16 signatures.",
      "output_rule": "COPY_SOURCE_ORDER",
      "guard": "REJECT_DUPLICATE_SIGNATURE"
    },
    {
      "path_id": "policy_rbac_inputs.entries",
      "json_path": "$.PolicyRbacInputs",
      "semantic_owner": "PolicyRbacInputs",
      "classification": "UNORDERED_SORT",
      "canonical_action": "SORT_BY_SCOPE_PRECEDENCE_REJECT_DUPLICATE_SCOPE",
      "sort_key": "SCOPE_PRECEDENCE",
      "digest_domains": [
        "omni.foundation.policy-rbac-inputs.v1",
        "omni.foundation.policy-bundle.v1"
      ],
      "source_refs": [
        {
          "file": "docs/design/foundation/wire-contract.md",
          "lines": "116",
          "quote": "按 scope 排序",
          "quote_sha256": "debd9acb755705408f039fdcae1dda58b2fab8bcfd0ddb8e37344cc638096199"
        }
      ],
      "selector": {
        "kind": "NONE",
        "property": null,
        "values": []
      },
      "constraints": {
        "min_items": 1,
        "max_items": 3,
        "unique": true,
        "unique_by": "scope.scope_key"
      },
      "validation": "Order entries by GLOBAL→TENANT→CALLER semantic precedence, then reject more than one entry for the same scope; do not use lexical scope_key ordering. SCOPE_PRECEDENCE is a semantic precedence sort, not a generic x-unordered declaration, so the machine block carries no x-unordered marker.",
      "output_rule": "CANONICALIZE_CONTAINER_NOT_MEMBERS",
      "guard": "SCOPE_ENTRY_UNIQUENESS"
    },
    {
      "path_id": "policy_rbac_input.role_definitions",
      "json_path": "$.PolicyRbacInput.role_definitions",
      "semantic_owner": "PolicyRbacInput",
      "classification": "UNORDERED_SORT",
      "canonical_action": "SORT_AND_REJECT_DUPLICATE_IDENTITY",
      "sort_key": "RFC8785_UTF8_BYTES",
      "digest_domains": [
        "omni.foundation.rbac-input.v1",
        "omni.foundation.policy-rbac-inputs.v1",
        "omni.foundation.policy-fragment.v1",
        "omni.foundation.policy-bundle.v1",
        "omni.foundation.policy-composition.v1"
      ],
      "source_refs": [
        {
          "file": "docs/design/foundation/wire-contract.md",
          "lines": "115",
          "quote": "排序后的 `{role_definitions,role_bindings}`",
          "quote_sha256": "3bcda7fe5158e0ed785de2ece8a38da20129084cbd4cf3f48c58346da084fc8a"
        }
      ],
      "selector": {
        "kind": "NONE",
        "property": null,
        "values": []
      },
      "constraints": {
        "min_items": 0,
        "max_items": 4096,
        "unique": true,
        "unique_by": "role_id"
      },
      "validation": "Sort complete role objects by RFC 8785 bytes, then reject duplicate role_id values inside the scope.",
      "output_rule": "CANONICALIZE_CONTAINER_NOT_MEMBERS",
      "guard": "REJECT_DUPLICATE_ROLE_ID"
    },
    {
      "path_id": "policy_rbac_input.role_bindings",
      "json_path": "$.PolicyRbacInput.role_bindings",
      "semantic_owner": "PolicyRbacInput",
      "classification": "UNORDERED_SORT",
      "canonical_action": "SORT_AND_REJECT_DUPLICATE_IDENTITY",
      "sort_key": "RFC8785_UTF8_BYTES",
      "digest_domains": [
        "omni.foundation.rbac-input.v1",
        "omni.foundation.policy-rbac-inputs.v1",
        "omni.foundation.policy-fragment.v1",
        "omni.foundation.policy-bundle.v1",
        "omni.foundation.policy-composition.v1"
      ],
      "source_refs": [
        {
          "file": "docs/design/foundation/wire-contract.md",
          "lines": "115",
          "quote": "排序后的 `{role_definitions,role_bindings}`",
          "quote_sha256": "3bcda7fe5158e0ed785de2ece8a38da20129084cbd4cf3f48c58346da084fc8a"
        }
      ],
      "selector": {
        "kind": "NONE",
        "property": null,
        "values": []
      },
      "constraints": {
        "min_items": 0,
        "max_items": 4096,
        "unique": true,
        "unique_by": "role_binding_id"
      },
      "validation": "Sort complete binding objects by RFC 8785 bytes, then reject duplicate role_binding_id values inside the scope.",
      "output_rule": "CANONICALIZE_CONTAINER_NOT_MEMBERS",
      "guard": "REJECT_DUPLICATE_ROLE_BINDING_ID"
    }
  ],
  "digest_projections": [
    {
      "projection_id": "field_projection",
      "domain": "omni.foundation.field-projection.v1",
      "root_path": "$.FieldProjection",
      "included_path_ids": [
        "role_permission.field_projection.fields",
        "policy_rule.field_projection.fields",
        "effective_action.approval_request_field_projection.fields"
      ],
      "derived_path_ids": []
    },
    {
      "projection_id": "data_scope",
      "domain": "omni.foundation.data-scope.v1",
      "root_path": "$.DataScope",
      "included_path_ids": [
        "policy_expr.and_or.args",
        "policy_expr.ordered.args",
        "policy_expr.string_set.value",
        "data_scope.required_features"
      ],
      "derived_path_ids": []
    },
    {
      "projection_id": "policy_source",
      "domain": "omni.foundation.policy-source.v1",
      "root_path": "$.PolicySource",
      "included_path_ids": [
        "role_definition.permissions",
        "role_permission.actions",
        "role_permission.resource_types",
        "role_permission.field_projection.fields",
        "policy_expr.and_or.args",
        "policy_expr.ordered.args",
        "policy_expr.string_set.value",
        "data_scope.required_features",
        "policy_rule.module_ids",
        "policy_rule.actions",
        "policy_rule.resource_types",
        "policy_rule.field_projection.fields",
        "policy_rule.required_features"
      ],
      "derived_path_ids": []
    },
    {
      "projection_id": "rbac_input",
      "domain": "omni.foundation.rbac-input.v1",
      "root_path": "$.RbacCompileInput",
      "included_path_ids": [
        "rbac_compile.role_definitions",
        "rbac_compile.role_bindings",
        "role_definition.permissions",
        "role_permission.actions",
        "role_permission.resource_types",
        "role_permission.field_projection.fields",
        "policy_expr.and_or.args",
        "policy_expr.ordered.args",
        "policy_expr.string_set.value",
        "data_scope.required_features",
        "policy_rbac_input.role_definitions",
        "policy_rbac_input.role_bindings"
      ],
      "derived_path_ids": []
    },
    {
      "projection_id": "policy_rbac_inputs",
      "domain": "omni.foundation.policy-rbac-inputs.v1",
      "root_path": "$.PolicyRbacInputs",
      "included_path_ids": [
        "policy_rbac_inputs.entries",
        "rbac_compile.role_definitions",
        "rbac_compile.role_bindings",
        "role_definition.permissions",
        "role_permission.actions",
        "role_permission.resource_types",
        "role_permission.field_projection.fields",
        "policy_expr.and_or.args",
        "policy_expr.ordered.args",
        "policy_expr.string_set.value",
        "data_scope.required_features",
        "policy_rbac_input.role_definitions",
        "policy_rbac_input.role_bindings"
      ],
      "derived_path_ids": []
    },
    {
      "projection_id": "effective_action_descriptor",
      "domain": "omni.foundation.effective-action-descriptor.v1",
      "root_path": "$.EffectiveActionDescriptor",
      "included_path_ids": [
        "effective_action.approval_request_field_projection.fields"
      ],
      "derived_path_ids": []
    },
    {
      "projection_id": "policy_fragment",
      "domain": "omni.foundation.policy-fragment.v1",
      "root_path": "$.PolicyFragment",
      "included_path_ids": [
        "policy_rule.module_ids",
        "policy_rule.actions",
        "policy_rule.resource_types",
        "policy_rule.field_projection.fields",
        "policy_rule.required_features",
        "policy_fragment.rules",
        "policy_fragment.effective_actions",
        "effective_action.approval_request_field_projection.fields"
      ],
      "derived_path_ids": [
        "rbac_compile.role_definitions",
        "rbac_compile.role_bindings",
        "role_definition.permissions",
        "role_permission.actions",
        "role_permission.resource_types",
        "role_permission.field_projection.fields",
        "policy_expr.and_or.args",
        "policy_expr.ordered.args",
        "policy_expr.string_set.value",
        "data_scope.required_features",
        "policy_rbac_input.role_definitions",
        "policy_rbac_input.role_bindings"
      ]
    },
    {
      "projection_id": "policy_bundle",
      "domain": "omni.foundation.policy-bundle.v1",
      "root_path": "$.PolicyBundle",
      "included_path_ids": [
        "policy_rule.module_ids",
        "policy_rule.actions",
        "policy_rule.resource_types",
        "policy_rule.field_projection.fields",
        "policy_rule.required_features",
        "effective_action.approval_request_field_projection.fields",
        "policy_bundle.policy_dependencies",
        "policy_bundle.rules",
        "policy_bundle.effective_actions",
        "policy_bundle.required_features"
      ],
      "derived_path_ids": [
        "rbac_compile.role_definitions",
        "rbac_compile.role_bindings",
        "role_definition.permissions",
        "role_permission.actions",
        "role_permission.resource_types",
        "role_permission.field_projection.fields",
        "policy_expr.and_or.args",
        "policy_expr.ordered.args",
        "policy_expr.string_set.value",
        "data_scope.required_features",
        "policy_fragment.rules",
        "policy_fragment.effective_actions",
        "policy_rbac_inputs.entries",
        "policy_rbac_input.role_definitions",
        "policy_rbac_input.role_bindings"
      ]
    },
    {
      "projection_id": "policy_composition",
      "domain": "omni.foundation.policy-composition.v1",
      "root_path": "$.PolicyComposition",
      "included_path_ids": [
        "policy_bundle.policy_dependencies"
      ],
      "derived_path_ids": [
        "rbac_compile.role_definitions",
        "rbac_compile.role_bindings",
        "role_definition.permissions",
        "role_permission.actions",
        "role_permission.resource_types",
        "role_permission.field_projection.fields",
        "policy_expr.and_or.args",
        "policy_expr.ordered.args",
        "policy_expr.string_set.value",
        "data_scope.required_features",
        "policy_rule.module_ids",
        "policy_rule.actions",
        "policy_rule.resource_types",
        "policy_rule.field_projection.fields",
        "policy_rule.required_features",
        "policy_fragment.rules",
        "policy_fragment.effective_actions",
        "effective_action.approval_request_field_projection.fields",
        "policy_rbac_input.role_definitions",
        "policy_rbac_input.role_bindings"
      ]
    }
  ],
  "coverage_boundary": [
    "RbacCompileInput",
    "PolicyRbacInput",
    "PolicyRbacInputs",
    "PolicyScope",
    "RoleDefinition",
    "RolePermission",
    "RoleBinding",
    "PolicyExpr",
    "DataScope",
    "PolicyRule",
    "PolicyFragment",
    "PolicyBundle",
    "EffectiveActionDescriptor"
  ]
}"""
REVIEWED_CONTRACT = json.loads(REVIEWED_CONTRACT_JSON)
REVIEWED_CONTRACT_SHA256 = (
    "a5de1e6087dacdd5081bb4a57ca1564793091a6a44bcb6c678ae0fb08ff69edd"
)
EXPECTED_CLASSIFICATIONS = {
    rule["path_id"]: rule["classification"] for rule in REVIEWED_CONTRACT["arrays"]
}
CANONICAL_ACTION_SORT_KEYS = {
    "PRESERVE_ORDER": None,
    "PRESERVE_ORDER_REJECT_DUPLICATE_VALUES": None,
    "PRESERVE_ORDER_REJECT_DUPLICATE_IDENTITY": None,
    "REQUIRE_CANONICAL_ORDER_REJECT_DUPLICATE_VALUES": "RFC8785_UTF8_BYTES",
    "SORT_AND_DEDUPE": "RFC8785_UTF8_BYTES",
    "SORT_AND_REJECT_DUPLICATE_VALUES": "RFC8785_UTF8_BYTES",
    "SORT_AND_REJECT_DUPLICATE_IDENTITY": "RFC8785_UTF8_BYTES",
    "SORT_BY_SCOPE_PRECEDENCE_REJECT_DUPLICATE_SCOPE": "SCOPE_PRECEDENCE",
}
VALUE_UNIQUE_ACTIONS = {
    "PRESERVE_ORDER_REJECT_DUPLICATE_VALUES",
    "REQUIRE_CANONICAL_ORDER_REJECT_DUPLICATE_VALUES",
    "SORT_AND_REJECT_DUPLICATE_VALUES",
}
IDENTITY_UNIQUE_ACTIONS = {
    "PRESERVE_ORDER_REJECT_DUPLICATE_IDENTITY",
    "SORT_AND_REJECT_DUPLICATE_IDENTITY",
}


class ContractFailure(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


@dataclass(frozen=True)
class Observation:
    semantic_owner: str
    json_path: str
    parent: dict[str, Any]


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


SCHEMA_DOCUMENT = load_json(SCHEMA_PATH)
SCHEMA_VALIDATOR = Draft202012Validator(SCHEMA_DOCUMENT)
SCHEMA_VALIDATOR.check_schema(SCHEMA_DOCUMENT)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def canonical_bytes(value: Any) -> bytes:
    return rfc8785.dumps(value)


def domain_digest(domain: str, value: Any) -> str:
    digest = hashlib.sha256(domain.encode("ascii") + b"\x00" + canonical_bytes(value))
    return "sha256:" + digest.hexdigest()


def inventory_digest(manifest: dict[str, Any]) -> str:
    return hashlib.sha256(
        canonical_bytes(
            {
                "arrays": manifest["arrays"],
                "digest_projections": manifest["digest_projections"],
                "coverage_boundary": sorted(manifest["source"]["coverage_boundary"]),
            }
        )
    ).hexdigest()


def _source_line_text(lines: str) -> str:
    try:
        start_text, separator, end_text = lines.partition("-")
        start = int(start_text)
        end = int(end_text) if separator else start
    except ValueError as error:
        raise ContractFailure(
            "invalid_source_ref", f"invalid source line range: {lines}"
        ) from error
    if start < 1 or end < start:
        raise ContractFailure(
            "invalid_source_ref", f"invalid source line range: {lines}"
        )
    if end > len(WIRE_LINES):
        raise ContractFailure(
            "invalid_source_ref", f"source line range exceeds Wire: {lines}"
        )
    return "\n".join(WIRE_LINES[start - 1 : end])


def _minimal_source_range(lines: str, quote: str) -> str:
    start_text, separator, end_text = lines.partition("-")
    start = int(start_text)
    end = int(end_text) if separator else start
    candidates = [
        (candidate_end - candidate_start, candidate_start, candidate_end)
        for candidate_start in range(start, end + 1)
        for candidate_end in range(candidate_start, end + 1)
        if quote in "\n".join(WIRE_LINES[candidate_start - 1 : candidate_end])
    ]
    if not candidates:
        raise ContractFailure("source_quote_mismatch", lines)
    _, minimal_start, minimal_end = min(candidates)
    return (
        str(minimal_start)
        if minimal_start == minimal_end
        else f"{minimal_start}-{minimal_end}"
    )


def validate_canonical_action_sort_key(rule: dict[str, Any]) -> None:
    action = rule["canonical_action"]
    expected = CANONICAL_ACTION_SORT_KEYS.get(action)
    if action not in CANONICAL_ACTION_SORT_KEYS:
        raise ContractFailure("unknown_canonical_action", str(action))
    if rule["sort_key"] != expected:
        raise ContractFailure(
            "sort_key_mismatch",
            f"{rule['path_id']}: {action} requires {expected}",
        )
    if expected == "SCOPE_PRECEDENCE" and (
        rule["path_id"] != "policy_rbac_inputs.entries"
        or rule["semantic_owner"] != "PolicyRbacInputs"
    ):
        raise ContractFailure("scope_sort_context_mismatch", rule["path_id"])


def validate_duplicate_action_constraint(rule: dict[str, Any]) -> None:
    action = rule["canonical_action"]
    constraints = rule["constraints"]
    unique_by = constraints["unique_by"]
    if action in VALUE_UNIQUE_ACTIONS and (
        not constraints["unique"] or unique_by is not None
    ):
        raise ContractFailure(
            "duplicate_values_constraint_mismatch",
            f"{rule['path_id']}: values-only uniqueness requires unique=true and unique_by=null",
        )
    if action in IDENTITY_UNIQUE_ACTIONS and (
        not constraints["unique"] or not isinstance(unique_by, str) or not unique_by
    ):
        raise ContractFailure(
            "duplicate_identity_constraint_mismatch",
            f"{rule['path_id']}: identity uniqueness requires unique=true and non-empty unique_by",
        )


def validate_manifest(manifest: dict[str, Any], schema: dict[str, Any]) -> None:
    if schema == SCHEMA_DOCUMENT:
        validator = SCHEMA_VALIDATOR
    else:
        Draft202012Validator.check_schema(schema)
        validator = Draft202012Validator(schema)
    validator.validate(manifest)
    if manifest["source"]["sha256"] != sha256_file(WIRE_PATH):
        raise ContractFailure(
            "source_anchor_mismatch", "Wire source hash differs from manifest"
        )
    if manifest["source"]["baseline_commit"] != BASELINE_COMMIT:
        raise ContractFailure("source_anchor_mismatch", "Wire baseline commit differs")
    boundary = set(manifest["source"]["coverage_boundary"])
    reviewed_boundary = set(REVIEWED_CONTRACT["coverage_boundary"])
    if boundary != reviewed_boundary:
        raise ContractFailure(
            "coverage_boundary_mismatch",
            f"missing={sorted(reviewed_boundary - boundary)} extra={sorted(boundary - reviewed_boundary)}",
        )
    rules = manifest["arrays"]
    path_ids = [rule["path_id"] for rule in rules]
    json_paths = [rule["json_path"] for rule in rules]
    if len(path_ids) != len(set(path_ids)):
        raise ContractFailure("duplicate_path", "duplicate path_id")
    if len(json_paths) != len(set(json_paths)):
        raise ContractFailure("duplicate_path", "duplicate json_path")
    if inventory_digest(manifest) != manifest["coverage"]["inventory_sha256"]:
        raise ContractFailure(
            "inventory_anchor_mismatch", "array inventory hash differs"
        )
    if set(path_ids) != set(EXPECTED_CLASSIFICATIONS):
        raise ContractFailure(
            "coverage_mismatch", "manifest path set differs from reviewed inventory"
        )
    for rule in rules:
        if rule["classification"] != EXPECTED_CLASSIFICATIONS[rule["path_id"]]:
            raise ContractFailure("classification_mismatch", rule["path_id"])
        if not rule["source_refs"]:
            raise ContractFailure("missing_source_ref", rule["path_id"])
        for source_ref in rule["source_refs"]:
            if not source_ref["quote"].strip():
                raise ContractFailure("missing_source_ref", rule["path_id"])
            if source_ref["quote"] not in _source_line_text(source_ref["lines"]):
                raise ContractFailure(
                    "source_quote_mismatch",
                    f"{rule['path_id']}: {source_ref['lines']}",
                )
            if source_ref["lines"] != _minimal_source_range(
                source_ref["lines"], source_ref["quote"]
            ):
                raise ContractFailure(
                    "source_range_not_minimal",
                    f"{rule['path_id']}: {source_ref['lines']}",
                )
            quote_sha256 = hashlib.sha256(
                source_ref["quote"].encode("utf-8")
            ).hexdigest()
            if source_ref["quote_sha256"] != quote_sha256:
                raise ContractFailure(
                    "source_quote_anchor_mismatch",
                    f"{rule['path_id']}: {source_ref['lines']}",
                )
        constraints = rule["constraints"]
        maximum = constraints["max_items"]
        if maximum is not None and constraints["min_items"] > maximum:
            raise ContractFailure("invalid_length_bound", rule["path_id"])
        if constraints["unique_by"] is not None and not constraints["unique"]:
            raise ContractFailure("invalid_unique_constraint", rule["path_id"])
        validate_canonical_action_sort_key(rule)
        validate_duplicate_action_constraint(rule)

    path_id_set = set(path_ids)
    projection_ids = [
        projection["projection_id"] for projection in manifest["digest_projections"]
    ]
    projection_domains = [
        projection["domain"] for projection in manifest["digest_projections"]
    ]
    if len(projection_ids) != len(set(projection_ids)):
        raise ContractFailure("duplicate_digest_projection", "projection_id")
    if len(projection_domains) != len(set(projection_domains)):
        raise ContractFailure("duplicate_digest_domain", "projection domain")
    domains_by_path: dict[str, list[str]] = {path_id: [] for path_id in path_ids}
    for projection in manifest["digest_projections"]:
        included = projection["included_path_ids"]
        derived = projection["derived_path_ids"]
        if len(included) != len(set(included)):
            raise ContractFailure(
                "duplicate_digest_member", projection["projection_id"]
            )
        if len(derived) != len(set(derived)):
            raise ContractFailure(
                "duplicate_derived_digest_member", projection["projection_id"]
            )
        if set(included) & set(derived):
            raise ContractFailure(
                "overlapping_digest_member", projection["projection_id"]
            )
        unknown = (set(included) | set(derived)) - path_id_set
        if unknown:
            raise ContractFailure(
                "unknown_digest_member",
                f"{projection['projection_id']}: {sorted(unknown)}",
            )
        for path_id in included + derived:
            domains_by_path[path_id].append(projection["domain"])
    for rule in rules:
        if rule["digest_domains"] != domains_by_path[rule["path_id"]]:
            raise ContractFailure("digest_domain_closure_mismatch", rule["path_id"])

    ordered = sum(rule["classification"] == ORDERED for rule in rules)
    unordered = sum(rule["classification"] == UNORDERED for rule in rules)
    coverage = manifest["coverage"]
    if (
        coverage["total"] != len(rules)
        or coverage["ordered"] != ordered
        or coverage["unordered"] != unordered
        or ordered + unordered != len(rules)
        or coverage["digest_projections"] != len(manifest["digest_projections"])
    ):
        raise ContractFailure(
            "coverage_count_mismatch", "manifest coverage counters differ"
        )
    if manifest["arrays"] != REVIEWED_CONTRACT["arrays"]:
        raise ContractFailure(
            "reviewed_inventory_mismatch",
            "manifest arrays differ from frozen review inventory",
        )
    if manifest["digest_projections"] != REVIEWED_CONTRACT["digest_projections"]:
        raise ContractFailure(
            "digest_projection_mismatch",
            "manifest digest projections differ from frozen review inventory",
        )


def _selector_matches(selector: dict[str, Any], parent: dict[str, Any]) -> bool:
    kind = selector["kind"]
    if kind == "NONE":
        return True
    if kind in {"PROPERTY_IN", "PARENT_PROPERTY_IN"}:
        return parent.get(selector["property"]) in selector["values"]
    raise ContractFailure("unknown_selector", kind)


def select_rule(
    manifest: dict[str, Any],
    observation: Observation,
) -> dict[str, Any]:
    candidates = [
        rule
        for rule in manifest["arrays"]
        if rule["semantic_owner"] == observation.semantic_owner
        and rule["json_path"] == observation.json_path
        and _selector_matches(rule["selector"], observation.parent)
    ]
    if not candidates:
        raise ContractFailure(
            "unknown_array_path",
            f"{observation.semantic_owner}: {observation.json_path}",
        )
    if len(candidates) != 1:
        raise ContractFailure(
            "ambiguous_array_path",
            f"{observation.semantic_owner}: {observation.json_path}",
        )
    return candidates[0]


def validate_observations(
    manifest: dict[str, Any],
    observations: Iterable[Observation],
) -> set[str]:
    seen: set[str] = set()
    for observation in observations:
        rule = select_rule(manifest, observation)
        seen.add(rule["path_id"])
    expected = {rule["path_id"] for rule in REVIEWED_CONTRACT["arrays"]}
    if seen != expected:
        missing = sorted(expected - seen)
        raise ContractFailure("missing_array_path", ", ".join(missing))
    return seen


def _value_at(value: Any, dotted_path: str) -> Any:
    current = value
    for part in dotted_path.split("."):
        if not isinstance(current, dict) or part not in current:
            raise ContractFailure("invalid_unique_constraint", dotted_path)
        current = current[part]
    return current


def _canonical_keys(values: list[Any]) -> list[bytes]:
    return [canonical_bytes(value) for value in values]


def _reject_duplicates(values: list[Any], unique_by: str | None) -> None:
    keys = _canonical_keys(values)
    if unique_by is not None:
        identity_paths = unique_by.split(",")
        keys = [
            canonical_bytes([_value_at(value, path) for path in identity_paths])
            for value in values
        ]
    if len(keys) != len(set(keys)):
        raise ContractFailure("duplicate_array_value", unique_by or "complete element")


def normalize_array(
    manifest: dict[str, Any],
    observation: Observation,
    values: list[Any],
) -> list[Any]:
    rule = select_rule(manifest, observation)
    validate_canonical_action_sort_key(rule)
    validate_duplicate_action_constraint(rule)
    action = rule["canonical_action"]
    constraints = rule["constraints"]
    normalized = list(values)

    if rule["classification"] == ORDERED:
        if action in {
            "PRESERVE_ORDER_REJECT_DUPLICATE_VALUES",
            "PRESERVE_ORDER_REJECT_DUPLICATE_IDENTITY",
        }:
            _reject_duplicates(normalized, constraints["unique_by"])
        return _check_length(rule, normalized)

    if action == "REQUIRE_CANONICAL_ORDER_REJECT_DUPLICATE_VALUES":
        # The caller must publish canonical input. Verify it; never repair it.
        keys = _canonical_keys(normalized)
        if keys != sorted(keys):
            raise ContractFailure("array_not_canonically_sorted", rule["path_id"])
        if len(keys) != len(set(keys)):
            raise ContractFailure("duplicate_array_value", "complete element")
        return _check_length(rule, normalized)

    if rule["sort_key"] == "SCOPE_PRECEDENCE":
        precedence = {"GLOBAL": 0, "TENANT": 1, "CALLER": 2}
        normalized.sort(
            key=lambda item: (
                precedence[_value_at(item, "scope.scope_type")],
                canonical_bytes(item),
            )
        )
    else:
        normalized.sort(key=canonical_bytes)

    if action == "SORT_AND_DEDUPE":
        deduplicated: list[Any] = []
        previous: bytes | None = None
        for value in normalized:
            key = canonical_bytes(value)
            if key != previous:
                deduplicated.append(value)
            previous = key
        normalized = deduplicated
        if constraints["unique_by"] is not None:
            _reject_duplicates(normalized, constraints["unique_by"])
    elif action in {
        "SORT_AND_REJECT_DUPLICATE_VALUES",
        "SORT_AND_REJECT_DUPLICATE_IDENTITY",
        "SORT_BY_SCOPE_PRECEDENCE_REJECT_DUPLICATE_SCOPE",
    }:
        _reject_duplicates(
            normalized,
            "scope.scope_key"
            if action.endswith("DUPLICATE_SCOPE")
            else constraints["unique_by"],
        )
    else:
        raise ContractFailure("unknown_canonical_action", action)
    return _check_length(rule, normalized)


def _check_length(rule: dict[str, Any], values: list[Any]) -> list[Any]:
    constraints = rule["constraints"]
    if len(values) < constraints["min_items"]:
        raise ContractFailure("array_below_minimum", rule["path_id"])
    maximum = constraints["max_items"]
    if maximum is not None and len(values) > maximum:
        raise ContractFailure("array_above_maximum", rule["path_id"])
    return values


def complete_observations(manifest: dict[str, Any]) -> list[Observation]:
    selectors = {
        "policy_expr.and_or.args": {"op": "AND"},
        "policy_expr.ordered.args": {"op": "EQ"},
        "policy_expr.string_set.value": {"kind": "LITERAL", "type": "STRING_SET"},
        "policy_rbac_inputs.entries": {
            "scope": {"scope_type": "GLOBAL", "scope_key": "global"}
        },
    }
    return [
        Observation(
            rule["semantic_owner"],
            rule["json_path"],
            selectors.get(rule["path_id"], {}),
        )
        for rule in REVIEWED_CONTRACT["arrays"]
    ]


def _parse_matrix_value(cell: str) -> Any:
    raw = html.unescape(cell.strip())
    if raw.startswith("`") and raw.endswith("`"):
        raw = raw[1:-1]
    try:
        return json.loads(raw)
    except json.JSONDecodeError as error:
        raise ContractFailure("invalid_design_matrix", cell) from error


def _table_rows(text: str, start_marker: str, end_marker: str) -> list[list[Any]]:
    if text.count(start_marker) != 1 or text.count(end_marker) != 1:
        raise ContractFailure(
            "invalid_design_matrix", "matrix markers must appear once"
        )
    block = text.split(start_marker, 1)[1].split(end_marker, 1)[0]
    table_lines = [line for line in block.splitlines() if line.startswith("|")]
    if len(table_lines) < 3:
        raise ContractFailure("invalid_design_matrix", "missing table rows")
    rows = []
    for line in table_lines[2:]:
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        rows.append([_parse_matrix_value(cell) for cell in cells])
    return rows


def parse_design_matrix(text: str) -> list[dict[str, Any]]:
    rows = _table_rows(
        text,
        "<!-- reviewed-array-matrix:start -->",
        "<!-- reviewed-array-matrix:end -->",
    )
    parsed = []
    for row in rows:
        if len(row) != 12:
            raise ContractFailure(
                "invalid_design_matrix", f"expected 12 cells, got {len(row)}"
            )
        parsed.append(
            {
                "path_id": row[0],
                "semantic_owner": row[1],
                "json_path": row[2],
                "classification": row[3],
                "canonical_action": row[4],
                "sort_key": row[5],
                "constraints": row[6],
                "selector": row[7],
                "digest_domains": row[8],
                "guard": row[9],
                "output_rule": row[10],
                "source_lines": row[11],
            }
        )
    return parsed


def parse_digest_projection_matrix(text: str) -> list[dict[str, Any]]:
    rows = _table_rows(
        text,
        "<!-- digest-projection-matrix:start -->",
        "<!-- digest-projection-matrix:end -->",
    )
    parsed = []
    for row in rows:
        if len(row) != 5:
            raise ContractFailure(
                "invalid_digest_projection_matrix", f"expected 5 cells, got {len(row)}"
            )
        parsed.append(
            {
                "projection_id": row[0],
                "domain": row[1],
                "root_path": row[2],
                "included_path_ids": row[3],
                "derived_path_ids": row[4],
            }
        )
    return parsed


def reanchor(manifest: dict[str, Any]) -> None:
    manifest["coverage"]["inventory_sha256"] = inventory_digest(manifest)


def expect_manifest_rejection(mutator) -> None:
    manifest = deepcopy(load_json(MANIFEST_PATH))
    mutator(manifest)
    reanchor(manifest)
    with pytest.raises((ContractFailure, ValidationError)):
        validate_manifest(manifest, SCHEMA_DOCUMENT)


def test_manifest_schema_coverage_and_source_anchors_are_closed() -> None:
    manifest = load_json(MANIFEST_PATH)
    schema = load_json(SCHEMA_PATH)
    validate_manifest(manifest, schema)
    assert manifest["source"]["sha256"] == WIRE_SHA256
    assert sha256_file(MANIFEST_PATH) == MANIFEST_SHA256
    assert sha256_file(SCHEMA_PATH) == SCHEMA_SHA256
    assert (
        hashlib.sha256(canonical_bytes(REVIEWED_CONTRACT)).hexdigest()
        == REVIEWED_CONTRACT_SHA256
    )
    assert manifest["arrays"] == REVIEWED_CONTRACT["arrays"]
    assert manifest["digest_projections"] == REVIEWED_CONTRACT["digest_projections"]
    assert set(manifest["source"]["coverage_boundary"]) == set(
        REVIEWED_CONTRACT["coverage_boundary"]
    )
    assert manifest["coverage"] == {
        "total": 26,
        "ordered": 4,
        "unordered": 22,
        "digest_projections": 9,
        "inventory_sha256": INVENTORY_SHA256,
    }


def test_exact_rbac_inventory_has_one_clear_classification_per_array() -> None:
    manifest = load_json(MANIFEST_PATH)
    validate_manifest(manifest, load_json(SCHEMA_PATH))
    validate_observations(manifest, complete_observations(manifest))
    assert manifest["arrays"] == REVIEWED_CONTRACT["arrays"]
    assert manifest["digest_projections"] == REVIEWED_CONTRACT["digest_projections"]
    actual = {rule["path_id"]: rule["classification"] for rule in manifest["arrays"]}
    assert actual == EXPECTED_CLASSIFICATIONS

    design_rows = parse_design_matrix(DESIGN_PATH.read_text(encoding="utf-8"))
    projection_rows = parse_digest_projection_matrix(
        DESIGN_PATH.read_text(encoding="utf-8")
    )
    expected_design_rows = [
        {
            "path_id": rule["path_id"],
            "semantic_owner": rule["semantic_owner"],
            "json_path": rule["json_path"],
            "classification": rule["classification"],
            "canonical_action": rule["canonical_action"],
            "sort_key": rule["sort_key"],
            "constraints": rule["constraints"],
            "selector": rule["selector"],
            "digest_domains": rule["digest_domains"],
            "guard": rule["guard"],
            "output_rule": rule["output_rule"],
            "source_lines": [ref["lines"] for ref in rule["source_refs"]],
        }
        for rule in manifest["arrays"]
    ]
    assert design_rows == expected_design_rows
    assert projection_rows == manifest["digest_projections"]


def test_actions_and_resource_types_sort_while_permissions_preserve_order() -> None:
    manifest = load_json(MANIFEST_PATH)
    probes = {
        "role_permission.actions": {
            "semantic_owner": "RolePermission",
            "json_path": "$.RoleDefinition.permissions[*].actions",
            "parent": {},
        },
        "role_permission.resource_types": {
            "semantic_owner": "RolePermission",
            "json_path": "$.RoleDefinition.permissions[*].resource_types",
            "parent": {},
        },
        "policy_rule.actions": {
            "semantic_owner": "PolicyRule",
            "json_path": "$.PolicyRule.actions",
            "parent": {},
        },
        "policy_rule.resource_types": {
            "semantic_owner": "PolicyRule",
            "json_path": "$.PolicyRule.resource_types",
            "parent": {},
        },
    }
    declared = [
        "urn:omni:action:foundation:update",
        "urn:omni:action:foundation:read",
    ]
    sorted_values = sorted(declared, key=canonical_bytes)
    assert sorted_values != declared
    reversed_input = list(reversed(declared))
    for path_id, probe in probes.items():
        rule = next(rule for rule in manifest["arrays"] if rule["path_id"] == path_id)
        assert rule["classification"] == UNORDERED
        assert rule["sort_key"] == "RFC8785_UTF8_BYTES"
        observation = Observation(**probe)
        assert normalize_array(manifest, observation, declared) == sorted_values
        assert normalize_array(manifest, observation, reversed_input) == sorted_values
        with pytest.raises(ContractFailure, match="duplicate_array_value"):
            normalize_array(manifest, observation, [declared[0], declared[0]])

    permissions = next(
        rule
        for rule in manifest["arrays"]
        if rule["path_id"] == "role_definition.permissions"
    )
    assert permissions["classification"] == ORDERED
    permission_observation = Observation(
        permissions["semantic_owner"], permissions["json_path"], {}
    )
    values = [{"permission_id": "z"}, {"permission_id": "a"}]
    reversed_values = list(reversed(values))
    assert normalize_array(manifest, permission_observation, values) == values
    assert (
        normalize_array(manifest, permission_observation, reversed_values)
        == reversed_values
    )
    assert normalize_array(manifest, permission_observation, values) != reversed_values


def test_canonical_action_sort_key_pair_fails_with_structured_error() -> None:
    manifest = load_json(MANIFEST_PATH)
    rule = deepcopy(
        next(
            item
            for item in manifest["arrays"]
            if item["path_id"] == "policy_bundle.required_features"
        )
    )
    rule["sort_key"] = "SCOPE_PRECEDENCE"
    with pytest.raises(ContractFailure, match="sort_key_mismatch"):
        validate_canonical_action_sort_key(rule)

    scope_rule = deepcopy(
        next(
            item
            for item in manifest["arrays"]
            if item["path_id"] == "policy_rbac_inputs.entries"
        )
    )
    scope_rule["semantic_owner"] = "PolicyBundle"
    with pytest.raises(ContractFailure, match="scope_sort_context_mismatch"):
        validate_canonical_action_sort_key(scope_rule)

    unknown_rule = deepcopy(rule)
    unknown_rule["canonical_action"] = "INVENTED_ACTION"
    with pytest.raises(ContractFailure, match="unknown_canonical_action"):
        validate_canonical_action_sort_key(unknown_rule)


def test_duplicate_action_uses_generic_identity_or_value_invariant() -> None:
    manifest = load_json(MANIFEST_PATH)
    rule = next(
        item
        for item in manifest["arrays"]
        if item["path_id"] == "policy_bundle.policy_dependencies"
    )
    assert rule["canonical_action"] == "PRESERVE_ORDER_REJECT_DUPLICATE_IDENTITY"
    assert rule["constraints"]["unique"] is True
    assert rule["constraints"]["unique_by"] == "scope.scope_key"
    observation = Observation(rule["semantic_owner"], rule["json_path"], {})

    dependencies = [
        {
            "scope": {"scope_type": "TENANT", "scope_key": "tenant:a"},
            "revision": 1,
            "digest": "sha256:" + "1" * 64,
            "rbac_input_digest": "sha256:" + "2" * 64,
        },
        {
            "scope": {"scope_type": "TENANT", "scope_key": "tenant:a"},
            "revision": 2,
            "digest": "sha256:" + "3" * 64,
            "rbac_input_digest": "sha256:" + "4" * 64,
        },
    ]
    with pytest.raises(ContractFailure, match="duplicate_array_value"):
        normalize_array(manifest, observation, dependencies)
    with pytest.raises(ContractFailure, match="duplicate_array_value"):
        normalize_array(
            manifest, observation, [dependencies[0], deepcopy(dependencies[0])]
        )

    valid = [
        {
            "scope": {"scope_type": "GLOBAL", "scope_key": "global"},
            "revision": 1,
            "digest": "sha256:" + "5" * 64,
            "rbac_input_digest": "sha256:" + "6" * 64,
        },
        {
            "scope": {"scope_type": "TENANT", "scope_key": "tenant:a"},
            "revision": 1,
            "digest": "sha256:" + "7" * 64,
            "rbac_input_digest": "sha256:" + "8" * 64,
        },
    ]
    assert normalize_array(manifest, observation, valid) == valid

    for action in VALUE_UNIQUE_ACTIONS:
        values_action = deepcopy(rule)
        values_action["canonical_action"] = action
        with pytest.raises(
            ContractFailure, match="duplicate_values_constraint_mismatch"
        ):
            validate_duplicate_action_constraint(values_action)

    for action in IDENTITY_UNIQUE_ACTIONS:
        identity_without_key = deepcopy(rule)
        identity_without_key["canonical_action"] = action
        identity_without_key["constraints"]["unique_by"] = None
        with pytest.raises(
            ContractFailure, match="duplicate_identity_constraint_mismatch"
        ):
            validate_duplicate_action_constraint(identity_without_key)

    def values_with_identity_key(target: dict[str, Any]) -> None:
        next(
            item
            for item in target["arrays"]
            if item["path_id"] == "policy_bundle.policy_dependencies"
        )["canonical_action"] = "PRESERVE_ORDER_REJECT_DUPLICATE_VALUES"

    def identity_without_unique_key(target: dict[str, Any]) -> None:
        next(
            item
            for item in target["arrays"]
            if item["path_id"] == "policy_bundle.policy_dependencies"
        )["constraints"]["unique_by"] = None

    expect_manifest_rejection(values_with_identity_key)
    expect_manifest_rejection(identity_without_unique_key)


def test_policy_expr_and_string_set_selectors_distinguish_order_semantics() -> None:
    manifest = load_json(MANIFEST_PATH)
    and_observation = Observation(
        "PolicyExpr", "$.PolicyExpr[op=AND|OR].args", {"op": "AND"}
    )
    comparison_observation = Observation(
        "PolicyExpr",
        "$.PolicyExpr[op=NOT|EXISTS|EQ|NE|IN|NOT_IN|LT|LE|GT|GE|STARTS_WITH|ENDS_WITH|CONTAINS|TIME_BEFORE|TIME_AFTER].args",
        {"op": "EQ"},
    )
    string_set_observation = Observation(
        "PolicyExpr",
        "$.PolicyExpr.Operand[kind=LITERAL,type=STRING_SET].value",
        {"kind": "LITERAL", "type": "STRING_SET"},
    )
    assert select_rule(manifest, and_observation)["classification"] == UNORDERED
    assert select_rule(manifest, comparison_observation)["classification"] == ORDERED
    assert select_rule(manifest, string_set_observation)["classification"] == UNORDERED
    # AND/OR keeps its unordered classification, but the input must already be canonical.
    assert normalize_array(manifest, and_observation, ["a", "b"]) == ["a", "b"]
    with pytest.raises(ContractFailure, match="array_not_canonically_sorted"):
        normalize_array(manifest, and_observation, ["b", "a"])
    assert normalize_array(manifest, comparison_observation, ["left", "right"]) == [
        "left",
        "right",
    ]
    assert normalize_array(manifest, string_set_observation, ["b", "a"]) == [
        "a",
        "b",
    ]
    with pytest.raises(ContractFailure, match="duplicate_array_value"):
        normalize_array(manifest, string_set_observation, ["b", "a", "a"])


def test_unknown_missing_duplicate_unknown_classification_and_bad_source_fail() -> None:
    manifest = load_json(MANIFEST_PATH)
    schema = load_json(SCHEMA_PATH)

    observations = complete_observations(manifest)
    observations.append(
        Observation(
            "RolePermission",
            "$.RoleDefinition.permissions[*].unexpected",
            {},
        )
    )
    with pytest.raises(ContractFailure, match="unknown_array_path"):
        validate_observations(manifest, observations)

    with pytest.raises(ContractFailure, match="missing_array_path"):
        validate_observations(manifest, complete_observations(manifest)[:-1])

    duplicate_path = json.loads(json.dumps(manifest))
    duplicate_path["arrays"].append(json.loads(json.dumps(duplicate_path["arrays"][0])))
    with pytest.raises(ContractFailure):
        validate_manifest(duplicate_path, schema)

    unknown_classification = json.loads(json.dumps(manifest))
    unknown_classification["arrays"][0]["classification"] = "UNKNOWN"
    with pytest.raises(ValidationError):
        validate_manifest(unknown_classification, schema)

    missing_ref = json.loads(json.dumps(manifest))
    missing_ref["arrays"][0]["source_refs"] = []
    with pytest.raises(ValidationError):
        validate_manifest(missing_ref, schema)

    empty_quote = json.loads(json.dumps(manifest))
    empty_quote["arrays"][0]["source_refs"][0]["quote"] = ""
    with pytest.raises(ValidationError):
        validate_manifest(empty_quote, schema)

    contradictory = json.loads(json.dumps(manifest))
    contradictory_ordered = next(
        rule
        for rule in contradictory["arrays"]
        if rule["path_id"] == "role_definition.permissions"
    )
    assert contradictory_ordered["classification"] == ORDERED
    contradictory_ordered["sort_key"] = "RFC8785_UTF8_BYTES"
    with pytest.raises(ValidationError):
        validate_manifest(contradictory, schema)


def test_reviewer_16_mutation_matrix_rejects_every_case() -> None:
    def rule(manifest: dict[str, Any], path_id: str) -> dict[str, Any]:
        return next(item for item in manifest["arrays"] if item["path_id"] == path_id)

    def delete_path(manifest: dict[str, Any]) -> None:
        manifest["arrays"] = [
            item
            for item in manifest["arrays"]
            if item["path_id"] != "policy_rule.actions"
        ]

    def add_unknown_path(manifest: dict[str, Any]) -> None:
        item = deepcopy(rule(manifest, "policy_rule.actions"))
        item["path_id"] = "policy_rule.invented_array"
        item["json_path"] = "$.PolicyRule.invented_array"
        manifest["arrays"].append(item)

    def duplicate_path(manifest: dict[str, Any]) -> None:
        manifest["arrays"].append(deepcopy(manifest["arrays"][0]))

    def classification_swap(manifest: dict[str, Any]) -> None:
        ordered = rule(manifest, "role_definition.permissions")
        unordered = rule(manifest, "policy_fragment.rules")
        for key in ("classification", "canonical_action", "sort_key"):
            ordered[key], unordered[key] = unordered[key], ordered[key]

    def source_quote_drift(manifest: dict[str, Any]) -> None:
        rule(manifest, "role_permission.actions")["source_refs"][0]["quote"] = (
            "not in Wire"
        )

    def source_range_broadening(manifest: dict[str, Any]) -> None:
        rule(manifest, "role_permission.actions")["source_refs"][0]["lines"] = "1-951"

    def empty_source_ref(manifest: dict[str, Any]) -> None:
        rule(manifest, "role_permission.actions")["source_refs"] = []

    def coverage_count_drift(manifest: dict[str, Any]) -> None:
        manifest["coverage"]["ordered"] += 1

    def unknown_classification(manifest: dict[str, Any]) -> None:
        rule(manifest, "policy_rule.module_ids")["classification"] = "UNKNOWN"

    def unknown_owner(manifest: dict[str, Any]) -> None:
        rule(manifest, "policy_rule.module_ids")["semantic_owner"] = "UnknownOwner"

    def json_path_drift(manifest: dict[str, Any]) -> None:
        rule(manifest, "policy_rule.module_ids")["json_path"] = (
            "$.PolicyRule.made_up_array"
        )

    def semantic_owner_drift(manifest: dict[str, Any]) -> None:
        rule(manifest, "policy_rule.module_ids")["semantic_owner"] = "RoleDefinition"

    def constraint_drift(manifest: dict[str, Any]) -> None:
        rule(manifest, "role_definition.permissions")["constraints"]["max_items"] = 9999

    def digest_domain_drift(manifest: dict[str, Any]) -> None:
        rule(manifest, "role_permission.field_projection.fields")["digest_domains"] = [
            "omni.foundation.invented.v1"
        ]

    mutations = {
        "delete_path": delete_path,
        "add_unknown_path": add_unknown_path,
        "duplicate_path": duplicate_path,
        "classification_swap": classification_swap,
        "sort_key_tamper": lambda manifest: rule(
            manifest, "policy_bundle.required_features"
        ).__setitem__("sort_key", "SCOPE_PRECEDENCE"),
        "source_quote_drift": source_quote_drift,
        "source_range_broadening": source_range_broadening,
        "empty_source_ref": empty_source_ref,
        "coverage_count_drift": coverage_count_drift,
        "unknown_classification": unknown_classification,
        "unknown_owner": unknown_owner,
        "json_path_drift": json_path_drift,
        "semantic_owner_drift": semantic_owner_drift,
        "constraint_drift": constraint_drift,
        "digest_domain_drift": digest_domain_drift,
    }
    for name, mutator in mutations.items():
        try:
            expect_manifest_rejection(mutator)
        except AssertionError as error:
            raise AssertionError(f"mutation accepted: {name}") from error

    manifest = deepcopy(load_json(MANIFEST_PATH))
    conflicting = deepcopy(
        next(
            item
            for item in manifest["arrays"]
            if item["path_id"] == "policy_expr.and_or.args"
        )
    )
    conflicting["path_id"] = "policy_expr.and_or.args.conflict"
    manifest["arrays"].append(conflicting)
    with pytest.raises(ContractFailure, match="ambiguous_array_path"):
        select_rule(
            manifest,
            Observation("PolicyExpr", "$.PolicyExpr[op=AND|OR].args", {"op": "AND"}),
        )
    assert len(mutations) + 1 == 16


def test_every_manifest_field_and_digest_membership_mutation_rejects() -> None:
    manifest = load_json(MANIFEST_PATH)
    known_domains = [
        projection["domain"] for projection in manifest["digest_projections"]
    ]

    def mutate_rule(path_id: str, field_name: str, value: Any):
        def mutate(target: dict[str, Any]) -> None:
            next(item for item in target["arrays"] if item["path_id"] == path_id)[
                field_name
            ] = value

        return mutate

    structural_mutations = [
        mutate_rule("policy_rule.module_ids", "path_id", "policy_rule.renamed"),
        mutate_rule("policy_rule.module_ids", "semantic_owner", "RoleDefinition"),
        mutate_rule("policy_rule.module_ids", "json_path", "$.PolicyRule.invented"),
        mutate_rule("policy_rule.module_ids", "classification", ORDERED),
        mutate_rule("policy_rule.module_ids", "canonical_action", "PRESERVE_ORDER"),
        mutate_rule("policy_rule.module_ids", "sort_key", None),
        mutate_rule("policy_rule.module_ids", "guard", "UNORDERED_FIELD_SET"),
        mutate_rule(
            "policy_rule.module_ids",
            "output_rule",
            "COPY_SOURCE_ORDER",
        ),
    ]
    for mutator in structural_mutations:
        mutated = json.loads(json.dumps(manifest))
        mutator(mutated)
        assert mutated != manifest
        expect_manifest_rejection(mutator)

    def constraint_mutation(field_name: str, value: Any):
        return lambda target: next(
            item
            for item in target["arrays"]
            if item["path_id"] == "role_definition.permissions"
        )["constraints"].__setitem__(field_name, value)

    for mutator in (
        constraint_mutation("min_items", 0),
        constraint_mutation("max_items", 9999),
        constraint_mutation("unique", False),
    ):
        expect_manifest_rejection(mutator)

    expect_manifest_rejection(
        lambda target: next(
            item
            for item in target["arrays"]
            if item["path_id"] == "policy_expr.and_or.args"
        )["selector"].__setitem__("values", ["AND"])
    )

    for source_rule in manifest["arrays"]:
        for source_ref in source_rule["source_refs"]:
            assert source_ref["lines"] == _minimal_source_range(
                source_ref["lines"], source_ref["quote"]
            )
            assert (
                source_ref["quote_sha256"]
                == hashlib.sha256(source_ref["quote"].encode("utf-8")).hexdigest()
            )

    def source_hash_mutation(target: dict[str, Any]) -> None:
        next(
            item
            for item in target["arrays"]
            if item["path_id"] == "role_permission.actions"
        )["source_refs"][0]["quote_sha256"] = "0" * 64

    def source_range_mutation(target: dict[str, Any]) -> None:
        next(
            item
            for item in target["arrays"]
            if item["path_id"] == "role_permission.actions"
        )["source_refs"][0]["lines"] = "1-951"

    expect_manifest_rejection(source_hash_mutation)
    expect_manifest_rejection(source_range_mutation)

    for domain in known_domains:
        containing = next(
            rule for rule in manifest["arrays"] if domain in rule["digest_domains"]
        )
        not_containing = next(
            rule for rule in manifest["arrays"] if domain not in rule["digest_domains"]
        )
        replacement_domain = next(item for item in known_domains if item != domain)

        def delete_domain(
            target: dict[str, Any],
            target_path_id: str = containing["path_id"],
            removed_domain: str = domain,
        ) -> None:
            next(
                item for item in target["arrays"] if item["path_id"] == target_path_id
            )["digest_domains"].remove(removed_domain)

        def add_domain(
            target: dict[str, Any],
            target_path_id: str = not_containing["path_id"],
            added_domain: str = domain,
        ) -> None:
            next(
                item for item in target["arrays"] if item["path_id"] == target_path_id
            )["digest_domains"].append(added_domain)

        def replace_domain(
            target: dict[str, Any],
            target_path_id: str = containing["path_id"],
            old_domain: str = domain,
            new_domain: str = replacement_domain,
        ) -> None:
            domains = next(
                item for item in target["arrays"] if item["path_id"] == target_path_id
            )["digest_domains"]
            domains[domains.index(old_domain)] = new_domain

        expect_manifest_rejection(delete_domain)
        expect_manifest_rejection(add_domain)
        expect_manifest_rejection(replace_domain)

    for projection in manifest["digest_projections"]:
        projection_id = projection["projection_id"]

        def remove_projection_member(
            target: dict[str, Any], target_projection_id: str = projection_id
        ) -> None:
            next(
                item
                for item in target["digest_projections"]
                if item["projection_id"] == target_projection_id
            )["included_path_ids"].pop()

        expect_manifest_rejection(remove_projection_member)
        if projection["derived_path_ids"]:

            def remove_derived_projection_member(
                target: dict[str, Any], target_projection_id: str = projection_id
            ) -> None:
                next(
                    item
                    for item in target["digest_projections"]
                    if item["projection_id"] == target_projection_id
                )["derived_path_ids"].pop()

            expect_manifest_rejection(remove_derived_projection_member)

    expect_manifest_rejection(
        lambda target: target["digest_projections"][0].__setitem__(
            "root_path", "$.InventedRoot"
        )
    )

    known_path_ids = {rule["path_id"] for rule in manifest["arrays"]}
    first_projection = manifest["digest_projections"][0]
    outside_path_id = next(
        path_id
        for path_id in known_path_ids
        if path_id not in first_projection["included_path_ids"]
        and path_id not in first_projection["derived_path_ids"]
    )
    expect_manifest_rejection(
        lambda target: target["digest_projections"][0]["included_path_ids"].append(
            outside_path_id
        )
    )
    expect_manifest_rejection(
        lambda target: target["digest_projections"][0]["derived_path_ids"].append(
            target["digest_projections"][0]["included_path_ids"][0]
        )
    )


def test_coverage_boundary_is_an_exact_reviewed_13_owner_set() -> None:
    manifest = load_json(MANIFEST_PATH)
    expected = set(REVIEWED_CONTRACT["coverage_boundary"])
    assert len(expected) == 13
    assert set(manifest["source"]["coverage_boundary"]) == expected

    def remove_owner(target: dict[str, Any]) -> None:
        target["source"]["coverage_boundary"].pop()

    def duplicate_owner(target: dict[str, Any]) -> None:
        target["source"]["coverage_boundary"].append("PolicyScope")

    def unknown_owner(target: dict[str, Any]) -> None:
        target["source"]["coverage_boundary"][-1] = "InventedOwner"

    expect_manifest_rejection(remove_owner)
    expect_manifest_rejection(duplicate_owner)
    expect_manifest_rejection(unknown_owner)

    reordered = deepcopy(manifest)
    reordered["source"]["coverage_boundary"].reverse()
    reanchor(reordered)
    validate_manifest(reordered, SCHEMA_DOCUMENT)


def test_duplicate_policy_separates_dedupe_from_identity_rejection() -> None:
    manifest = load_json(MANIFEST_PATH)
    fields = next(
        rule
        for rule in manifest["arrays"]
        if rule["path_id"] == "role_permission.field_projection.fields"
    )
    unordered_observation = Observation(
        fields["semantic_owner"], fields["json_path"], {}
    )
    assert normalize_array(manifest, unordered_observation, ["beta", "alpha"]) == [
        "alpha",
        "beta",
    ]
    with pytest.raises(ContractFailure, match="duplicate_array_value"):
        normalize_array(manifest, unordered_observation, ["beta", "alpha", "alpha"])

    bundle_features = next(
        rule
        for rule in manifest["arrays"]
        if rule["path_id"] == "policy_bundle.required_features"
    )
    bundle_observation = Observation(
        bundle_features["semantic_owner"], bundle_features["json_path"], {}
    )
    # The generated schema declares uniqueItems=true: a duplicate is rejected and is
    # never silently deduplicated into an accepted value set.
    with pytest.raises(ContractFailure, match="duplicate_array_value"):
        normalize_array(manifest, bundle_observation, ["beta", "alpha", "beta"])

    bundle_actions = next(
        rule
        for rule in manifest["arrays"]
        if rule["path_id"] == "policy_bundle.effective_actions"
    )
    dedupe_observation = Observation(
        bundle_actions["semantic_owner"], bundle_actions["json_path"], {}
    )
    assert normalize_array(
        manifest,
        dedupe_observation,
        [{"action": "beta"}, {"action": "alpha"}, {"action": "beta"}],
    ) == [{"action": "alpha"}, {"action": "beta"}]

    roles = next(
        rule
        for rule in manifest["arrays"]
        if rule["path_id"] == "rbac_compile.role_definitions"
    )
    role_observation = Observation(roles["semantic_owner"], roles["json_path"], {})
    with pytest.raises(ContractFailure, match="duplicate_array_value"):
        normalize_array(
            manifest,
            role_observation,
            [
                {"role_id": "reader", "role_revision": 2},
                {"role_id": "reader", "role_revision": 1},
            ],
        )

    actions = next(
        rule
        for rule in manifest["arrays"]
        if rule["path_id"] == "role_permission.actions"
    )
    action_observation = Observation(
        actions["semantic_owner"], actions["json_path"], {}
    )
    with pytest.raises(ContractFailure, match="duplicate_array_value"):
        normalize_array(manifest, action_observation, ["urn:read", "urn:read"])


def test_source_provenance_does_not_collapse_after_sorting_rule_container() -> None:
    manifest = load_json(MANIFEST_PATH)

    def normalize_permission(permission: dict[str, Any]) -> dict[str, Any]:
        normalized = deepcopy(permission)
        for path_id in ("role_permission.actions", "role_permission.resource_types"):
            rule = next(
                item for item in manifest["arrays"] if item["path_id"] == path_id
            )
            observation = Observation(rule["semantic_owner"], rule["json_path"], {})
            normalized[path_id.rsplit(".", 1)[-1]] = normalize_array(
                manifest, observation, permission[path_id.rsplit(".", 1)[-1]]
            )
        return normalized

    permission_a = {
        "permission_id": "reader",
        "actions": [
            "urn:omni:action:foundation:update",
            "urn:omni:action:foundation:read",
        ],
        "resource_types": [
            "urn:omni:resource:foundation:order",
            "urn:omni:resource:foundation:document",
        ],
    }
    permission_b = {
        "permission_id": "reader",
        "actions": [
            "urn:omni:action:foundation:delete",
            "urn:omni:action:foundation:read",
        ],
        "resource_types": list(permission_a["resource_types"]),
    }
    domain = "omni.foundation.policy-source.v1"
    permission_reordered = {
        "permission_id": "reader",
        "actions": list(reversed(permission_a["actions"])),
        "resource_types": list(reversed(permission_a["resource_types"])),
    }
    assert permission_reordered != permission_a
    source_digest = domain_digest(
        domain, {"permission": normalize_permission(permission_a)}
    )
    assert domain_digest(
        domain, {"permission": normalize_permission(permission_reordered)}
    ) == source_digest
    other_source_digest = domain_digest(
        domain, {"permission": normalize_permission(permission_b)}
    )
    assert other_source_digest != source_digest

    source_scope = {"scope_key": "global"}
    rule_a = {
        "rule_id": "rb-b",
        "source_scope": source_scope,
        "source_digest": source_digest,
        **normalize_permission(permission_a),
    }
    rule_b = {
        "rule_id": "rb-a",
        "source_scope": source_scope,
        "source_digest": other_source_digest,
        **normalize_permission(permission_b),
    }
    fragment_rule = next(
        rule
        for rule in manifest["arrays"]
        if rule["path_id"] == "policy_fragment.rules"
    )
    fragment_observation = Observation(
        fragment_rule["semantic_owner"], fragment_rule["json_path"], {}
    )
    normalized_a = normalize_array(manifest, fragment_observation, [rule_a, rule_b])
    normalized_b = normalize_array(manifest, fragment_observation, [rule_b, rule_a])
    assert normalized_a == normalized_b
    assert [rule["rule_id"] for rule in normalized_a] == ["rb-a", "rb-b"]
    assert {rule["source_digest"] for rule in normalized_a} == {
        source_digest,
        other_source_digest,
    }
    fragment_domain = "omni.foundation.policy-fragment.v1"
    assert domain_digest(fragment_domain, {"rules": normalized_a}) == domain_digest(
        fragment_domain, {"rules": normalized_b}
    )


def _normalize_rbac_material(
    manifest: dict[str, Any], material: dict[str, Any]
) -> dict[str, Any]:
    normalized = deepcopy(material)

    def apply(path_id: str, parent: dict[str, Any], getter, setter) -> None:
        rule = next(item for item in manifest["arrays"] if item["path_id"] == path_id)
        observation = Observation(rule["semantic_owner"], rule["json_path"], parent)
        setter(normalize_array(manifest, observation, getter()))

    def normalize_expression(expression: dict[str, Any]) -> None:
        for operand in expression["args"]:
            if isinstance(operand, dict) and "op" in operand:
                normalize_expression(operand)
            elif (
                isinstance(operand, dict)
                and operand.get("kind") == "LITERAL"
                and operand.get("type") == "STRING_SET"
            ):
                apply(
                    "policy_expr.string_set.value",
                    operand,
                    lambda operand=operand: operand["value"],
                    lambda value, operand=operand: operand.__setitem__("value", value),
                )
        expression_path = (
            "policy_expr.and_or.args"
            if expression["op"] in {"AND", "OR"}
            else "policy_expr.ordered.args"
        )
        apply(
            expression_path,
            expression,
            lambda expression=expression: expression["args"],
            lambda value, expression=expression: expression.__setitem__("args", value),
        )

    apply(
        "rbac_compile.role_bindings",
        {},
        lambda: normalized["role_bindings"],
        lambda value: normalized.__setitem__("role_bindings", value),
    )
    for role in normalized["role_definitions"]:
        apply(
            "role_definition.permissions",
            {},
            lambda role=role: role["permissions"],
            lambda value, role=role: role.__setitem__("permissions", value),
        )
        for permission in role["permissions"]:
            apply(
                "role_permission.actions",
                {},
                lambda permission=permission: permission["actions"],
                lambda value, permission=permission: permission.__setitem__(
                    "actions", value
                ),
            )
            apply(
                "role_permission.resource_types",
                {},
                lambda permission=permission: permission["resource_types"],
                lambda value, permission=permission: permission.__setitem__(
                    "resource_types", value
                ),
            )
            apply(
                "role_permission.field_projection.fields",
                {},
                lambda permission=permission: permission["field_projection"]["fields"],
                lambda value, permission=permission: permission[
                    "field_projection"
                ].__setitem__("fields", value),
            )
            normalize_expression(permission["conditions"])
            apply(
                "data_scope.required_features",
                {},
                lambda permission=permission: permission["data_scope"][
                    "required_features"
                ],
                lambda value, permission=permission: permission[
                    "data_scope"
                ].__setitem__("required_features", value),
            )
            normalize_expression(permission["data_scope"]["expression"])
    apply(
        "rbac_compile.role_definitions",
        {},
        lambda: normalized["role_definitions"],
        lambda value: normalized.__setitem__("role_definitions", value),
    )
    return normalized


def _digest_sensitive_material() -> dict[str, Any]:
    return {
        "role_definitions": [
            {
                "role_id": f"role-{role_index}",
                "permissions": [
                    {
                        "permission_id": f"permission-{role_index}-{permission_index}",
                        "actions": [
                            f"action-b-{permission_index}",
                            f"action-a-{permission_index}",
                        ],
                        "resource_types": [
                            f"resource-b-{permission_index}",
                            f"resource-a-{permission_index}",
                        ],
                        "field_projection": {"fields": ["zeta", "alpha"]},
                        "conditions": {
                            "op": "AND",
                            "args": [
                                {"op": "EQ", "args": ["left", "right"]},
                                {
                                    "kind": "ATTR",
                                    "source": "TENANT",
                                    "name": "tenant_id",
                                },
                                {
                                    "kind": "LITERAL",
                                    "type": "STRING_SET",
                                    "value": ["set-z", "set-a"],
                                },
                            ],
                        },
                        "data_scope": {
                            "required_features": ["feature-z", "feature-a"],
                            "expression": {
                                "op": "AND",
                                "args": [
                                    {"op": "EQ", "args": ["left", "right"]},
                                    {
                                        "kind": "ATTR",
                                        "source": "TENANT",
                                        "name": "tenant_id",
                                    },
                                    {
                                        "kind": "LITERAL",
                                        "type": "STRING_SET",
                                        "value": ["set-z", "set-a"],
                                    },
                                ],
                            },
                        },
                    }
                    for permission_index in range(2)
                ],
            }
            for role_index in range(2)
        ],
        "role_bindings": [],
    }


def _material_digests(material: dict[str, Any]) -> dict[str, str]:
    role = material["role_definitions"][0]
    permission = role["permissions"][0]
    scope = {"scope_key": "global"}
    role_binding = {"role_binding_id": "binding"}
    source_digest = domain_digest(
        "omni.foundation.policy-source.v1",
        {
            "scope": scope,
            "role_definition": role,
            "role_binding": role_binding,
            "permission": permission,
        },
    )
    rbac_digest = domain_digest(
        "omni.foundation.rbac-input.v1",
        {
            "role_definitions": material["role_definitions"],
            "role_bindings": material["role_bindings"],
        },
    )
    policy_rbac_digest = domain_digest(
        "omni.foundation.policy-rbac-inputs.v1",
        [
            {
                "scope": scope,
                "role_definitions": material["role_definitions"],
                "role_bindings": material["role_bindings"],
            }
        ],
    )
    fragment = {
        "scope": scope,
        "policy_revision": 1,
        "rules": [
            {"rule_id": "rule-0", "source_digest": source_digest, "source": permission}
        ],
        "effective_actions": [],
    }
    fragment_digest = domain_digest("omni.foundation.policy-fragment.v1", fragment)
    bundle = {
        "scope": scope,
        "policy_revision": 1,
        "rules": fragment["rules"],
        "effective_actions": [],
        "required_features": ["feature-z", "feature-a"],
        "rbac_input_digest": policy_rbac_digest,
    }
    bundle_digest = domain_digest("omni.foundation.policy-bundle.v1", bundle)
    composition_digest = domain_digest(
        "omni.foundation.policy-composition.v1",
        {
            "scope": scope,
            "rbac_compiler_owner": "foundation",
            "rbac_compiler_revision": 1,
            "rbac_compiler_version": "rbac-to-policy.v1",
            "policy_dependencies": [
                {
                    "scope": scope,
                    "revision": 1,
                    "digest": fragment_digest,
                    "rbac_input_digest": rbac_digest,
                }
            ],
        },
    )
    return {
        "omni.foundation.field-projection.v1": domain_digest(
            "omni.foundation.field-projection.v1", permission["field_projection"]
        ),
        "omni.foundation.data-scope.v1": domain_digest(
            "omni.foundation.data-scope.v1", permission["data_scope"]
        ),
        "omni.foundation.policy-source.v1": source_digest,
        "omni.foundation.rbac-input.v1": rbac_digest,
        "omni.foundation.policy-rbac-inputs.v1": policy_rbac_digest,
        "omni.foundation.policy-fragment.v1": fragment_digest,
        "omni.foundation.policy-bundle.v1": bundle_digest,
        "omni.foundation.policy-composition.v1": composition_digest,
    }


def test_nested_array_reordering_affects_exact_digest_projection_closure() -> None:
    manifest = load_json(MANIFEST_PATH)
    base = _digest_sensitive_material()
    base_digests = _material_digests(_normalize_rbac_material(manifest, base))
    projections = {
        projection["projection_id"]: projection
        for projection in manifest["digest_projections"]
    }
    expected_composition_derived = set(
        projections["policy_fragment"]["included_path_ids"]
        + projections["policy_fragment"]["derived_path_ids"]
        + projections["rbac_input"]["included_path_ids"]
    )
    composition_derived = set(projections["policy_composition"]["derived_path_ids"])
    assert composition_derived == expected_composition_derived
    for path_id in composition_derived:
        rule = next(item for item in manifest["arrays"] if item["path_id"] == path_id)
        assert "omni.foundation.policy-composition.v1" in rule["digest_domains"]

    def composition_projection(target: dict[str, Any]) -> dict[str, Any]:
        return next(
            projection
            for projection in target["digest_projections"]
            if projection["projection_id"] == "policy_composition"
        )

    expect_manifest_rejection(
        lambda target: composition_projection(target)["derived_path_ids"].pop(0)
    )
    expect_manifest_rejection(
        lambda target: composition_projection(target)["derived_path_ids"].append(
            "policy_bundle.required_features"
        )
    )

    def replace_composition_member(target: dict[str, Any]) -> None:
        members = composition_projection(target)["derived_path_ids"]
        members[-1] = "policy_rbac_inputs.entries"

    expect_manifest_rejection(replace_composition_member)

    unordered_mutations = {
        "role_permission.actions": lambda material: material["role_definitions"][0][
            "permissions"
        ][0]["actions"].reverse(),
        "role_permission.resource_types": lambda material: material["role_definitions"][
            0
        ]["permissions"][0]["resource_types"].reverse(),
        "role_permission.field_projection.fields": lambda material: material[
            "role_definitions"
        ][0]["permissions"][0]["field_projection"]["fields"].reverse(),
        "policy_expr.string_set.value": lambda material: material["role_definitions"][
            0
        ]["permissions"][0]["conditions"]["args"][2]["value"].reverse(),
        "data_scope.required_features": lambda material: material["role_definitions"][
            0
        ]["permissions"][0]["data_scope"]["required_features"].reverse(),
    }
    for path_id, mutate in unordered_mutations.items():
        changed = deepcopy(base)
        mutate(changed)
        rule = next(item for item in manifest["arrays"] if item["path_id"] == path_id)
        affected_domains = set(rule["digest_domains"]) & set(base_digests)
        changed_digests = _material_digests(_normalize_rbac_material(manifest, changed))
        assert {domain: changed_digests[domain] for domain in affected_domains} == {
            domain: base_digests[domain] for domain in affected_domains
        }

    # AND/OR operands must already be canonical. A permutation or a duplicate operand is
    # rejected before any digest exists; the material is never sorted or deduplicated.
    and_or_rule = next(
        item for item in manifest["arrays"] if item["path_id"] == "policy_expr.and_or.args"
    )
    assert and_or_rule["canonical_action"] == "REQUIRE_CANONICAL_ORDER_REJECT_DUPLICATE_VALUES"
    and_or_args = [
        "role_definitions",
        0,
        "permissions",
        0,
        "conditions",
        "args",
    ]

    def condition_args(material: dict[str, Any]) -> list[Any]:
        args = material
        for part in and_or_args:
            args = args[part]
        return args

    normalized_base = _normalize_rbac_material(manifest, base)
    # Non-literal operands are returned as declared; only the nested STRING_SET is sorted.
    assert condition_args(normalized_base)[:2] == condition_args(base)[:2]
    reordered = deepcopy(base)
    condition_args(reordered).reverse()
    with pytest.raises(ContractFailure, match="array_not_canonically_sorted"):
        _normalize_rbac_material(manifest, reordered)
    duplicated = deepcopy(base)
    # Keep the keys non-decreasing so the duplicate check, not the order check, fires.
    condition_args(duplicated).insert(1, deepcopy(condition_args(duplicated)[0]))
    with pytest.raises(ContractFailure, match="duplicate_array_value"):
        _normalize_rbac_material(manifest, duplicated)

    ordered_mutations = {
        "role_definition.permissions": lambda material: material["role_definitions"][0][
            "permissions"
        ].reverse(),
        "policy_expr.ordered.args": lambda material: material["role_definitions"][0][
            "permissions"
        ][0]["conditions"]["args"][0]["args"].reverse(),
    }
    for path_id, mutate in ordered_mutations.items():
        changed = deepcopy(base)
        mutate(changed)
        rule = next(item for item in manifest["arrays"] if item["path_id"] == path_id)
        affected_domains = set(rule["digest_domains"]) & set(base_digests)
        changed_digests = _material_digests(_normalize_rbac_material(manifest, changed))
        assert {domain: changed_digests[domain] for domain in affected_domains} != {
            domain: base_digests[domain] for domain in affected_domains
        }

    rule_body = {
        "rule_id": "rule-0",
        "module_ids": ["module-z", "module-a"],
        "actions": ["action-z", "action-a"],
        "resource_types": ["resource-z", "resource-a"],
        "required_features": ["feature-z", "feature-a"],
    }
    rule_members = (
        ("policy_rule.module_ids", "module_ids"),
        ("policy_rule.actions", "actions"),
        ("policy_rule.resource_types", "resource_types"),
        ("policy_rule.required_features", "required_features"),
    )

    def normalized_rule(body: dict[str, Any]) -> dict[str, Any]:
        normalized = deepcopy(body)
        for path_id, field in rule_members:
            rule = next(
                item for item in manifest["arrays"] if item["path_id"] == path_id
            )
            assert rule["classification"] == UNORDERED
            observation = Observation(rule["semantic_owner"], rule["json_path"], {})
            normalized[field] = normalize_array(manifest, observation, body[field])
        return normalized

    reordered_rule = deepcopy(rule_body)
    for _, field in rule_members:
        reordered_rule[field].reverse()
    canonical_rule = normalized_rule(rule_body)
    assert canonical_rule != rule_body
    assert canonical_rule["module_ids"] == ["module-a", "module-z"]
    assert canonical_rule["required_features"] == ["feature-a", "feature-z"]
    assert normalized_rule(reordered_rule) == canonical_rule
    with pytest.raises(ContractFailure, match="duplicate_array_value"):
        normalized_rule({**rule_body, "actions": ["action-a", "action-a"]})
    with pytest.raises(ContractFailure, match="duplicate_array_value"):
        normalized_rule(
            {**rule_body, "module_ids": ["module-a", "module-z", "module-a"]}
        )
    with pytest.raises(ContractFailure, match="duplicate_array_value"):
        normalized_rule(
            {
                **rule_body,
                "required_features": ["feature-a", "feature-z", "feature-a"],
            }
        )
    for path_id, _ in rule_members:
        rule = next(
            item for item in manifest["arrays"] if item["path_id"] == path_id
        )
        assert set(rule["digest_domains"]) >= {
            "omni.foundation.policy-source.v1",
            "omni.foundation.policy-fragment.v1",
            "omni.foundation.policy-bundle.v1",
        }
    for domain in (
        "omni.foundation.policy-source.v1",
        "omni.foundation.policy-fragment.v1",
        "omni.foundation.policy-bundle.v1",
    ):
        assert domain_digest(domain, canonical_rule) == domain_digest(
            domain, normalized_rule(reordered_rule)
        )

    approval_rule = next(
        item
        for item in manifest["arrays"]
        if item["path_id"]
        == "effective_action.approval_request_field_projection.fields"
    )
    approval_observation = Observation(
        approval_rule["semantic_owner"], approval_rule["json_path"], {}
    )
    approval_fields = normalize_array(manifest, approval_observation, ["zeta", "alpha"])
    assert approval_fields == ["alpha", "zeta"]
    assert set(base_digests) & {"omni.foundation.field-projection.v1"} <= set(
        approval_rule["digest_domains"]
    )


def test_scope_precedence_sort_is_semantic_not_lexical() -> None:
    manifest = load_json(MANIFEST_PATH)
    rule = next(
        rule
        for rule in manifest["arrays"]
        if rule["path_id"] == "policy_rbac_inputs.entries"
    )
    observation = Observation(rule["semantic_owner"], rule["json_path"], {})
    values = [
        {"scope": {"scope_type": "CALLER", "scope_key": "caller:a:b"}, "value": 3},
        {"scope": {"scope_type": "TENANT", "scope_key": "tenant:z"}, "value": 2},
        {"scope": {"scope_type": "GLOBAL", "scope_key": "global"}, "value": 1},
    ]
    normalized = normalize_array(manifest, observation, values)
    assert [item["scope"]["scope_type"] for item in normalized] == [
        "GLOBAL",
        "TENANT",
        "CALLER",
    ]


def test_generated_implementation_matrix_covers_each_array_path() -> None:
    manifest = load_json(MANIFEST_PATH)
    matrix = []
    for rule in manifest["arrays"]:
        matrix.append(
            {
                "path_id": rule["path_id"],
                "classification": rule["classification"],
                "permutation_assertion": (
                    "REORDER_MUST_BE_REJECTED"
                    if rule["canonical_action"]
                    == "REQUIRE_CANONICAL_ORDER_REJECT_DUPLICATE_VALUES"
                    else {
                        ORDERED: "REORDER_MUST_CHANGE_SOURCE_BYTES",
                        UNORDERED: "REORDER_MUST_BE_INVARIANT",
                    }[rule["classification"]]
                ),
                "duplicate_assertion": {
                    "PRESERVE_ORDER": "RETAIN_VALID_DUPLICATES",
                    "PRESERVE_ORDER_REJECT_DUPLICATE_VALUES": "REJECT",
                    "PRESERVE_ORDER_REJECT_DUPLICATE_IDENTITY": "REJECT_IDENTITY",
                    "REQUIRE_CANONICAL_ORDER_REJECT_DUPLICATE_VALUES": "REJECT",
                    "SORT_AND_DEDUPE": "DEDUPE_COMPLETE_ELEMENT",
                    "SORT_AND_REJECT_DUPLICATE_VALUES": "REJECT",
                    "SORT_AND_REJECT_DUPLICATE_IDENTITY": "REJECT_IDENTITY",
                    "SORT_BY_SCOPE_PRECEDENCE_REJECT_DUPLICATE_SCOPE": "REJECT_SCOPE",
                }[rule["canonical_action"]],
                "digest_domains": rule["digest_domains"],
            }
        )
    assert len(matrix) == 26
    assert {item["path_id"] for item in matrix} == set(EXPECTED_CLASSIFICATIONS)
    assert {item["permutation_assertion"] for item in matrix} == {
        "REORDER_MUST_CHANGE_SOURCE_BYTES",
        "REORDER_MUST_BE_INVARIANT",
        "REORDER_MUST_BE_REJECTED",
    }
    assert [
        item["path_id"]
        for item in matrix
        if item["permutation_assertion"] == "REORDER_MUST_BE_REJECTED"
    ] == ["policy_expr.and_or.args"]
    assert [
        item["path_id"]
        for item in matrix
        if item["duplicate_assertion"] == "DEDUPE_COMPLETE_ELEMENT"
    ] == [
        "policy_fragment.rules",
        "policy_fragment.effective_actions",
        "policy_bundle.rules",
        "policy_bundle.effective_actions",
    ]


def test_design_and_readmes_explain_the_same_manifest_and_boundaries() -> None:
    manifest = load_json(MANIFEST_PATH)
    design = DESIGN_PATH.read_text(encoding="utf-8")
    conformance_readme = CONFORMANCE_README.read_text(encoding="utf-8")
    oracle_readme = ORACLE_README.read_text(encoding="utf-8")
    for rule in manifest["arrays"]:
        assert rule["path_id"] in design
    for text in (design, conformance_readme, oracle_readme):
        assert "26" in text
        assert "4" in text
        assert "22" in text
    assert "array-order.json" in design
    assert "array-order.schema.json" in design
    assert "test_rbac_array_order_contract.py" in conformance_readme
    assert "test_rbac_array_order_contract.py" in oracle_readme
    assert "UNCOVERED" in design
    assert "UNCOVERED" in oracle_readme
    root_readme = (REPOSITORY / "README.md").read_text(encoding="utf-8")
    changelog = (REPOSITORY / "CHANGELOG.md").read_text(encoding="utf-8")
    assert not any(rule["path_id"] in root_readme for rule in manifest["arrays"])
    assert not any(rule["path_id"] in changelog for rule in manifest["arrays"])


# ---------------------------------------------------------------------------
# Regressions for the aligned contract: AND/OR canonical order, duplicate rejection,
# generated-schema constraints, PolicyRbacCompileInput ownership, scope precedence
# and guard closure.
# ---------------------------------------------------------------------------

GENERATED_SCHEMA_DIR = REPOSITORY / "contract/generated/json-schema"
VERIFY_ONLY_ACTION = "REQUIRE_CANONICAL_ORDER_REJECT_DUPLICATE_VALUES"
REJECT_VALUES_ACTION = "SORT_AND_REJECT_DUPLICATE_VALUES"
VALUE_SET_PATHS = (
    "policy_expr.string_set.value",
    "role_permission.field_projection.fields",
    "policy_rule.field_projection.fields",
    "data_scope.required_features",
    "effective_action.approval_request_field_projection.fields",
    "policy_bundle.required_features",
)
# Explicit pointer per aligned path. This is deliberately not a repository-wide mapper.
ALIGNED_GENERATED_ARRAYS = {
    "policy_bundle.content_signatures": (
        "policy-bundle.json",
        "/properties/content_signatures",
    ),
    "policy_bundle.required_features": (
        "policy-bundle.json",
        "/properties/required_features",
    ),
    "role_permission.actions": ("role-permission.json", "/properties/actions"),
    "role_permission.resource_types": (
        "role-permission.json",
        "/properties/resource_types",
    ),
    "policy_rule.actions": ("policy-rule.json", "/properties/actions"),
    "policy_rule.resource_types": ("policy-rule.json", "/properties/resource_types"),
    "policy_rule.module_ids": ("policy-rule.json", "/properties/module_ids"),
    "rbac_compile.role_definitions": (
        "policy-operation-request.json",
        "/$defs/PolicyRbacCompileInput/properties/role_definitions",
    ),
    "rbac_compile.role_bindings": (
        "policy-operation-request.json",
        "/$defs/PolicyRbacCompileInput/properties/role_bindings",
    ),
    "policy_rbac_input.role_definitions": (
        "policy-rbac-input.json",
        "/properties/role_definitions",
    ),
    "policy_rbac_input.role_bindings": (
        "policy-rbac-input.json",
        "/properties/role_bindings",
    ),
    "policy_expr.ordered.args": ("policy-expr.json", "/$defs/Expr/properties/args"),
    "effective_action.approval_request_field_projection.fields": (
        "effective-action-descriptor.json",
        "/properties/approval_request_field_projection/anyOf/0/properties/fields",
    ),
}
ALIGNED_MAXIMUMS = (
    ("policy_bundle.content_signatures", 16, None),
    ("role_permission.actions", 256, None),
    ("role_permission.resource_types", 256, None),
    ("policy_rule.actions", 256, None),
    ("policy_rule.resource_types", 256, None),
    ("policy_rule.module_ids", 64, None),
    ("rbac_compile.role_definitions", 4096, "role_id"),
    ("rbac_compile.role_bindings", 4096, "role_binding_id"),
    ("policy_rbac_input.role_definitions", 4096, "role_id"),
    ("policy_rbac_input.role_bindings", 4096, "role_binding_id"),
    ("policy_expr.ordered.args", 64, None),
)


def _rule_of(manifest: dict[str, Any], path_id: str) -> dict[str, Any]:
    return next(rule for rule in manifest["arrays"] if rule["path_id"] == path_id)


def _observe(rule: dict[str, Any], parent: dict[str, Any] | None = None) -> Observation:
    selectors = {
        "policy_expr.and_or.args": {"op": "AND"},
        "policy_expr.ordered.args": {"op": "EQ"},
        "policy_expr.string_set.value": {"kind": "LITERAL", "type": "STRING_SET"},
    }
    chosen = selectors.get(rule["path_id"], {}) if parent is None else parent
    return Observation(rule["semantic_owner"], rule["json_path"], chosen)


def _generated_node(document: dict[str, Any], pointer: str) -> dict[str, Any]:
    node: Any = document
    for part in pointer.strip("/").split("/"):
        node = node[int(part)] if isinstance(node, list) else node[part]
    return node


def test_and_or_operands_require_canonical_order_and_are_returned_unchanged() -> None:
    manifest = load_json(MANIFEST_PATH)
    rule = _rule_of(manifest, "policy_expr.and_or.args")

    def comparison(right: str) -> dict[str, Any]:
        return {
            "op": "EQ",
            "args": [
                {"kind": "LITERAL", "type": "STRING", "value": "left"},
                {"kind": "LITERAL", "type": "STRING", "value": right},
            ],
        }

    operands = sorted([comparison("b"), comparison("c")], key=canonical_bytes)
    assert operands == [comparison("b"), comparison("c")]
    for operator in ("AND", "OR"):
        observation = Observation(rule["semantic_owner"], rule["json_path"], {"op": operator})
        declared = deepcopy(operands)
        normalized = normalize_array(manifest, observation, declared)
        # Same elements in the same positions: nothing is sorted, copied or rewritten.
        assert normalized == operands
        assert all(got is source for got, source in zip(normalized, declared))
        assert declared == operands
        with pytest.raises(ContractFailure) as unsorted:
            normalize_array(manifest, observation, [comparison("c"), comparison("b")])
        assert unsorted.value.code == "array_not_canonically_sorted"
        with pytest.raises(ContractFailure) as duplicated:
            normalize_array(manifest, observation, [operands[0], deepcopy(operands[0])])
        assert duplicated.value.code == "duplicate_array_value"


def test_and_or_rule_pins_the_verify_only_canonical_action() -> None:
    manifest = load_json(MANIFEST_PATH)
    rule = _rule_of(manifest, "policy_expr.and_or.args")
    assert rule["canonical_action"] == VERIFY_ONLY_ACTION
    assert rule["classification"] == UNORDERED
    assert rule["sort_key"] == "RFC8785_UTF8_BYTES"
    assert rule["constraints"] == {
        "min_items": 2,
        "max_items": 64,
        "unique": True,
        "unique_by": None,
    }
    assert rule["selector"] == {
        "kind": "PROPERTY_IN",
        "property": "op",
        "values": ["AND", "OR"],
    }
    assert rule["guard"] == "ORDER_INSENSITIVE_BOOLEAN_OPERANDS"
    assert "must already be sorted" in rule["validation"]
    assert "never sort, deduplicate, or rewrite" in rule["validation"]
    assert CANONICAL_ACTION_SORT_KEYS[VERIFY_ONLY_ACTION] == "RFC8785_UTF8_BYTES"
    assert VERIFY_ONLY_ACTION in VALUE_UNIQUE_ACTIONS
    validate_canonical_action_sort_key(rule)
    validate_duplicate_action_constraint(rule)
    schema = load_json(SCHEMA_PATH)
    actions = schema["$defs"]["arrayRule"]["properties"]["canonical_action"]["enum"]
    assert actions.count(VERIFY_ONLY_ACTION) == 1


@pytest.mark.parametrize("path_id", VALUE_SET_PATHS)
def test_value_set_paths_reject_duplicates_and_keep_digests_order_independent(
    path_id: str,
) -> None:
    manifest = load_json(MANIFEST_PATH)
    rule = _rule_of(manifest, path_id)
    assert rule["canonical_action"] == REJECT_VALUES_ACTION
    assert rule["classification"] == UNORDERED
    assert rule["sort_key"] == "RFC8785_UTF8_BYTES"
    assert rule["constraints"]["unique"] is True
    assert rule["constraints"]["unique_by"] is None
    assert "reject duplicate" in rule["validation"]
    assert "deduplicat" not in rule["validation"].lower()
    observation = _observe(rule)
    declared = ["zeta", "alpha"]
    assert declared != sorted(declared, key=canonical_bytes)
    normalized = normalize_array(manifest, observation, declared)
    assert normalized == ["alpha", "zeta"]
    reversed_digests = {
        domain: domain_digest(
            domain,
            normalize_array(manifest, observation, list(reversed(declared))),
        )
        for domain in rule["digest_domains"]
    }
    assert reversed_digests == {
        domain: domain_digest(domain, normalized) for domain in rule["digest_domains"]
    }
    assert rule["digest_domains"]
    with pytest.raises(ContractFailure) as error:
        normalize_array(manifest, observation, ["alpha", "zeta", "alpha"])
    assert error.value.code == "duplicate_array_value"


def test_manifest_constraints_match_generated_schema_arrays() -> None:
    manifest = load_json(MANIFEST_PATH)
    assert set(ALIGNED_GENERATED_ARRAYS) == {
        path_id for path_id, _, _ in ALIGNED_MAXIMUMS
    } | {
        "effective_action.approval_request_field_projection.fields",
        "policy_bundle.required_features",
    }
    for path_id, (file_name, pointer) in ALIGNED_GENERATED_ARRAYS.items():
        constraints = _rule_of(manifest, path_id)["constraints"]
        node = _generated_node(load_json(GENERATED_SCHEMA_DIR / file_name), pointer)
        assert node["type"] == "array", path_id
        assert constraints["min_items"] == node.get("minItems", 0), path_id
        assert constraints["max_items"] == node.get("maxItems"), path_id
        if constraints["unique_by"] is None:
            # Complete-element uniqueness. Identity uniqueness (non-null unique_by) is a
            # relation rule that the generated schema expresses outside uniqueItems.
            assert constraints["unique"] == node.get("uniqueItems", False), path_id


@pytest.mark.parametrize(("path_id", "limit", "identity"), ALIGNED_MAXIMUMS)
def test_aligned_array_boundaries_accept_limit_and_reject_limit_plus_one(
    path_id: str,
    limit: int,
    identity: str | None,
) -> None:
    manifest = load_json(MANIFEST_PATH)
    rule = _rule_of(manifest, path_id)
    assert rule["constraints"]["max_items"] == limit
    observation = _observe(rule)

    def values(count: int) -> list[Any]:
        if identity is None:
            return [f"item-{index:05d}" for index in range(count)]
        return [{identity: f"item-{index:05d}"} for index in range(count)]

    assert len(normalize_array(manifest, observation, values(limit))) == limit
    with pytest.raises(ContractFailure) as error:
        normalize_array(manifest, observation, values(limit + 1))
    assert error.value.code == "array_above_maximum"


def test_approval_request_fields_have_no_maximum_in_manifest_or_generated_schema() -> None:
    path_id = "effective_action.approval_request_field_projection.fields"
    manifest = load_json(MANIFEST_PATH)
    rule = _rule_of(manifest, path_id)
    assert rule["constraints"]["max_items"] is None
    fields = [f"field_{index:04d}" for index in range(300)]
    assert len(normalize_array(manifest, _observe(rule), fields)) == 300
    file_name, pointer = ALIGNED_GENERATED_ARRAYS[path_id]
    node = _generated_node(load_json(GENERATED_SCHEMA_DIR / file_name), pointer)
    assert "maxItems" not in node


def test_content_signatures_preserve_order_reject_duplicates_and_cap_at_sixteen() -> None:
    manifest = load_json(MANIFEST_PATH)
    rule = _rule_of(manifest, "policy_bundle.content_signatures")
    assert rule["classification"] == ORDERED
    assert rule["canonical_action"] == "PRESERVE_ORDER_REJECT_DUPLICATE_VALUES"
    assert rule["sort_key"] is None
    assert rule["constraints"] == {
        "min_items": 1,
        "max_items": 16,
        "unique": True,
        "unique_by": None,
    }
    assert rule["guard"] == "REJECT_DUPLICATE_SIGNATURE"
    assert "multiplicity" not in rule["validation"].lower()
    observation = _observe(rule)
    declared = [f"header-{index}.payload.signature-{index}" for index in (3, 1, 2)]
    assert declared != sorted(declared)
    normalized = normalize_array(manifest, observation, declared)
    assert normalized == declared
    assert all(got is source for got, source in zip(normalized, declared))
    with pytest.raises(ContractFailure) as duplicated:
        normalize_array(manifest, observation, declared + [declared[0]])
    assert duplicated.value.code == "duplicate_array_value"
    with pytest.raises(ContractFailure) as empty:
        normalize_array(manifest, observation, [])
    assert empty.value.code == "array_below_minimum"


def test_rbac_compile_owners_align_with_generated_request_schema() -> None:
    manifest = load_json(MANIFEST_PATH)
    schema = load_json(SCHEMA_PATH)
    owners = {rule["semantic_owner"] for rule in manifest["arrays"]}
    rbac_compile_paths = ("rbac_compile.role_definitions", "rbac_compile.role_bindings")
    assert {_rule_of(manifest, path_id)["semantic_owner"] for path_id in rbac_compile_paths} == {
        "PolicyRbacCompileInput"
    }
    assert "RbacCompileInput" not in owners
    owner_enum = schema["$defs"]["arrayRule"]["properties"]["semantic_owner"]["enum"]
    assert len(owner_enum) == len(set(owner_enum))
    assert set(owner_enum) == owners
    request_schema = load_json(GENERATED_SCHEMA_DIR / "policy-operation-request.json")
    assert "PolicyRbacCompileInput" in request_schema["$defs"]
    assert "RbacCompileInput" not in request_schema["$defs"]
    # Aligning the owner name must not rewrite paths, projection roots or the boundary.
    assert {_rule_of(manifest, path_id)["json_path"] for path_id in rbac_compile_paths} == {
        "$.RbacCompileInput.role_definitions",
        "$.RbacCompileInput.role_bindings",
    }
    assert "RbacCompileInput" in manifest["source"]["coverage_boundary"]
    rbac_input_projection = next(
        projection
        for projection in manifest["digest_projections"]
        if projection["projection_id"] == "rbac_input"
    )
    assert rbac_input_projection["root_path"] == "$.RbacCompileInput"
    assert {rule["semantic_owner"] for rule in REVIEWED_CONTRACT["arrays"]} == owners
    # The generic selector resolves through the aligned owner and rejects the old name.
    role_rule = _rule_of(manifest, "rbac_compile.role_definitions")
    assert (
        select_rule(
            manifest,
            Observation("PolicyRbacCompileInput", role_rule["json_path"], {}),
        )
        == role_rule
    )
    with pytest.raises(ContractFailure, match="unknown_array_path"):
        select_rule(manifest, Observation("RbacCompileInput", role_rule["json_path"], {}))


def test_scope_precedence_entries_are_not_a_generic_unordered_declaration() -> None:
    manifest = load_json(MANIFEST_PATH)
    rule = _rule_of(manifest, "policy_rbac_inputs.entries")
    assert rule["canonical_action"] == "SORT_BY_SCOPE_PRECEDENCE_REJECT_DUPLICATE_SCOPE"
    assert rule["sort_key"] == "SCOPE_PRECEDENCE"
    assert rule["classification"] == UNORDERED
    assert rule["guard"] == "SCOPE_ENTRY_UNIQUENESS"
    assert "semantic precedence" in rule["validation"]
    assert "not a generic x-unordered declaration" in rule["validation"]
    inputs_schema = load_json(GENERATED_SCHEMA_DIR / "policy-rbac-inputs.json")
    assert "x-unordered" not in inputs_schema["properties"]["inputs"]


def test_schema_guard_enum_equals_manifest_guard_set() -> None:
    manifest = load_json(MANIFEST_PATH)
    schema = load_json(SCHEMA_PATH)
    used = {rule["guard"] for rule in manifest["arrays"]}

    def drift(document: dict[str, Any]) -> tuple[set[str], set[str]]:
        enum = document["$defs"]["arrayRule"]["properties"]["guard"]["enum"]
        assert len(enum) == len(set(enum))
        return set(enum) - used, used - set(enum)

    unused, missing = drift(schema)
    assert (unused, missing) == (set(), set())
    injected = deepcopy(schema)
    injected["$defs"]["arrayRule"]["properties"]["guard"]["enum"].append(
        "PRESERVE_MODULE_LIST"
    )
    assert drift(injected) == ({"PRESERVE_MODULE_LIST"}, set())
