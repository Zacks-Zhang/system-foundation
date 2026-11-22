// Generated from the FC-01A catalog and its referenced schemas. Do not edit.

export const generatedCatalog = {
  "artifact_identities": [
    {
      "contract_version": "1.0",
      "kind": "json-schema",
      "path": "json-schema/problem.json",
      "source_id": "schema.problem.v1"
    },
    {
      "contract_version": "1.0",
      "kind": "json-schema",
      "path": "json-schema/workload-registration-descriptor-preimage.json",
      "source_id": "schema.workload-registration-descriptor-preimage.v1"
    },
    {
      "contract_version": "1.0",
      "kind": "json-schema",
      "path": "json-schema/workload-registration-descriptor.json",
      "source_id": "schema.workload-registration-descriptor.v1"
    },
    {
      "contract_version": "1.0",
      "kind": "openapi",
      "path": "openapi/foundation.json",
      "source_id": "catalog.fc-01a.v1"
    },
    {
      "contract_version": "1.0",
      "kind": "vectors",
      "path": "vectors/compatibility.json",
      "source_id": "vectors.compatibility.v1"
    },
    {
      "contract_version": "1.0",
      "kind": "vectors",
      "path": "vectors/jcs.json",
      "source_id": "vectors.jcs.v1"
    },
    {
      "contract_version": "1.0",
      "kind": "vectors",
      "path": "vectors/problem.json",
      "source_id": "vectors.problem.v1"
    },
    {
      "contract_version": "1.0",
      "kind": "vectors",
      "path": "vectors/workload-registration-jws.json",
      "source_id": "vectors.workload-registration-jws.v1"
    },
    {
      "contract_version": "1.0",
      "kind": "vectors",
      "path": "vectors/workload-registration.json",
      "source_id": "vectors.workload-registration.v1"
    }
  ],
  "artifacts": [
    {
      "contract_version": "1.0",
      "kind": "json-schema",
      "path": "json-schema/problem.json",
      "sha256": "sha256:6d9ddf9bf4c99bd686f8b001a5c5d6940b489dac0cddce04cf28a1bab33c4f6c",
      "source_id": "schema.problem.v1"
    },
    {
      "contract_version": "1.0",
      "kind": "json-schema",
      "path": "json-schema/workload-registration-descriptor-preimage.json",
      "sha256": "sha256:5110560736afa24692b2137d501721a47be656f105ca333accd1c776e26c98db",
      "source_id": "schema.workload-registration-descriptor-preimage.v1"
    },
    {
      "contract_version": "1.0",
      "kind": "json-schema",
      "path": "json-schema/workload-registration-descriptor.json",
      "sha256": "sha256:baf0ff318fb2064a7367131f564cd2b926995a3a9d061cb4b148e07f3e2c63c2",
      "source_id": "schema.workload-registration-descriptor.v1"
    },
    {
      "contract_version": "1.0",
      "kind": "openapi",
      "path": "openapi/foundation.json",
      "sha256": "sha256:d0d00f91383cb9d475fcb875c59a361254cb9dd2c223d24cd36e6593c0be3660",
      "source_id": "catalog.fc-01a.v1"
    },
    {
      "contract_version": "1.0",
      "kind": "vectors",
      "path": "vectors/compatibility.json",
      "sha256": "sha256:42051994a29b38a9e97e38a8eda7bd2bc58d3b0b4a8925db92a7c470405da05f",
      "source_id": "vectors.compatibility.v1"
    },
    {
      "contract_version": "1.0",
      "kind": "vectors",
      "path": "vectors/jcs.json",
      "sha256": "sha256:0b92778556dda5f8ea75424bba11017154e85e1d88c5c24086827ffb778084f5",
      "source_id": "vectors.jcs.v1"
    },
    {
      "contract_version": "1.0",
      "kind": "vectors",
      "path": "vectors/problem.json",
      "sha256": "sha256:0485919bacb97e2a2d85d420fd9c02d2bbc38cf6d96ed4f1c7fa2ea766182f19",
      "source_id": "vectors.problem.v1"
    },
    {
      "contract_version": "1.0",
      "kind": "vectors",
      "path": "vectors/workload-registration-jws.json",
      "sha256": "sha256:9e7bf4c49e3989cec48d83487bede481c11a971d7eaee3691c11d6d023106af7",
      "source_id": "vectors.workload-registration-jws.v1"
    },
    {
      "contract_version": "1.0",
      "kind": "vectors",
      "path": "vectors/workload-registration.json",
      "sha256": "sha256:b03831a42d5faa629fade8afd73c80f1506567db36c513922592332995c663e9",
      "source_id": "vectors.workload-registration.v1"
    }
  ],
  "catalog_digest": "sha256:c5fb6755f176b0a45b2f8e3a077ccf1660f8cd0945225403750885d47f771bf1",
  "catalog_version": "0.1.0",
  "contract_version": "1.0",
  "digest_scope": "catalog identity only; artifact content hashes are excluded to avoid a hash cycle",
  "features": [
    "approval-grant-v1",
    "resource-instance-digest-v1"
  ],
  "generator_version": "0.1.0",
  "problem_errors": [
    {
      "error_code": "invalid_request",
      "retryable": false,
      "status": 400
    },
    {
      "error_code": "invalid_urn",
      "retryable": false,
      "status": 400
    },
    {
      "error_code": "invalid_cursor",
      "retryable": false,
      "status": 400
    },
    {
      "error_code": "cursor_binding_mismatch",
      "retryable": false,
      "status": 400
    },
    {
      "error_code": "context_mismatch",
      "retryable": false,
      "status": 400
    },
    {
      "error_code": "unauthenticated",
      "retryable": false,
      "status": 401
    },
    {
      "error_code": "forbidden",
      "retryable": false,
      "status": 403
    },
    {
      "error_code": "approval_required",
      "retryable": false,
      "status": 403
    },
    {
      "error_code": "grant_invalid",
      "retryable": false,
      "status": 403
    },
    {
      "error_code": "not_found",
      "retryable": false,
      "status": 404
    },
    {
      "error_code": "cursor_stale",
      "retryable": false,
      "status": 410
    },
    {
      "error_code": "revision_conflict",
      "retryable": true,
      "status": 409
    },
    {
      "error_code": "idempotency_conflict",
      "retryable": false,
      "status": 409
    },
    {
      "error_code": "idempotency_in_progress",
      "retryable": true,
      "status": 409
    },
    {
      "error_code": "snapshot_stale",
      "retryable": true,
      "status": 409
    },
    {
      "error_code": "revocation_gap",
      "retryable": false,
      "status": 409
    },
    {
      "error_code": "integrity_error",
      "retryable": false,
      "status": 409
    },
    {
      "error_code": "rate_limited",
      "retryable": true,
      "status": 429
    },
    {
      "error_code": "fence_unavailable",
      "retryable": true,
      "status": 503
    },
    {
      "error_code": "unavailable",
      "retryable": "idempotent",
      "status": 503
    },
    {
      "error_code": "outcome_unknown",
      "retryable": false,
      "status": 503
    },
    {
      "error_code": "internal",
      "retryable": "idempotent",
      "status": 500
    }
  ],
  "reader_minor": 0,
  "schema_version": "0.1.0",
  "source": {
    "path": "docs/design/foundation/wire-contract.md",
    "sha256": "063bf24867a9d69953376976b0f5466f75ba454d62e19810725b9325b662c3bc"
  },
  "uncovered": [
    "registration_revision 首次分配值",
    "生产 TrustBundle/bootstrap 与真实注册签名密钥管理",
    "完整线对象、完整第 10 章 OpenAPI 与 critical 扩展编码",
    "跨语言执行",
    "真实 Foundation/IdP/Postgres/Collector 组件",
    "生产门禁、真实副作用与部署安全"
  ],
  "vector_version": "0.1.0",
  "workload_digest_domain": "omni.foundation.workload-registration.v1"
} as const;

export const sourceDigests = {
  "catalog": {
    "path": "catalog.json",
    "sha256": "sha256:a94d481c1d37a3612ca857e15e59dcf67eab7ad45bc9b207063780bc060a4401"
  },
  "catalogDigest": "sha256:c5fb6755f176b0a45b2f8e3a077ccf1660f8cd0945225403750885d47f771bf1",
  "schemas": [
    {
      "path": "json-schema/workload-registration-descriptor-preimage.json",
      "sha256": "sha256:5110560736afa24692b2137d501721a47be656f105ca333accd1c776e26c98db"
    },
    {
      "path": "json-schema/workload-registration-descriptor.json",
      "sha256": "sha256:baf0ff318fb2064a7367131f564cd2b926995a3a9d061cb4b148e07f3e2c63c2"
    },
    {
      "path": "json-schema/problem.json",
      "sha256": "sha256:6d9ddf9bf4c99bd686f8b001a5c5d6940b489dac0cddce04cf28a1bab33c4f6c"
    }
  ]
} as const;

export const descriptorPreimageSchema = {
  "$id": "https://omni.foundation/schemas/workload-registration-descriptor-preimage-v1.json",
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "additionalProperties": false,
  "properties": {
    "contract_version": {
      "const": "1.0",
      "type": "string"
    },
    "manifest_digest": {
      "pattern": "^(?!.*[\\r\\n])sha256:[0-9a-f]{64}$",
      "type": "string"
    },
    "registration_revision": {
      "pattern": "^(?!.*[\\r\\n])(?:0|[1-9][0-9]{0,18}|1[0-7][0-9]{18}|18[0-3][0-9]{17}|184[0-3][0-9]{16}|1844[0-5][0-9]{15}|18446[0-6][0-9]{14}|184467[0-3][0-9]{13}|1844674[0-3][0-9]{12}|184467440[0-6][0-9]{10}|1844674407[0-2][0-9]{9}|18446744073[0-6][0-9]{8}|1844674407370[0-8][0-9]{6}|18446744073709[0-4][0-9]{5}|184467440737095[0-4][0-9]{4}|18446744073709550[0-9]{3}|18446744073709551[0-5][0-9]{2}|1844674407370955160[0-9]{1}|1844674407370955161[0-4]|18446744073709551615)$",
      "type": "string",
      "x-revision-max": "18446744073709551615"
    },
    "schema": {
      "const": "omni.foundation.workload-registration-descriptor.v1",
      "type": "string"
    },
    "workload_id": {
      "pattern": "^(?!.*[\\r\\n])[a-z][a-z0-9_-]{0,127}$",
      "type": "string"
    },
    "workload_key_thumbprint": {
      "type": "string"
    }
  },
  "required": [
    "schema",
    "contract_version",
    "workload_id",
    "registration_revision",
    "manifest_digest",
    "workload_key_thumbprint"
  ],
  "title": "WorkloadRegistrationDescriptorPreimage",
  "type": "object",
  "x-catalog-digest": "sha256:c5fb6755f176b0a45b2f8e3a077ccf1660f8cd0945225403750885d47f771bf1",
  "x-contract-version": "1.0",
  "x-source-id": "schema.workload-registration-descriptor-preimage.v1"
} as const;

export type WorkloadRegistrationDescriptorPreimage = {
  readonly "contract_version": "1.0";
  readonly "manifest_digest": string;
  readonly "registration_revision": string;
  readonly "schema": "omni.foundation.workload-registration-descriptor.v1";
  readonly "workload_id": string;
  readonly "workload_key_thumbprint": string;
};

export const descriptorSchema = {
  "$id": "https://omni.foundation/schemas/workload-registration-descriptor-v1.json",
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "additionalProperties": false,
  "properties": {
    "contract_version": {
      "const": "1.0",
      "type": "string"
    },
    "descriptor_digest": {
      "pattern": "^(?!.*[\\r\\n])sha256:[0-9a-f]{64}$",
      "type": "string"
    },
    "manifest_digest": {
      "pattern": "^(?!.*[\\r\\n])sha256:[0-9a-f]{64}$",
      "type": "string"
    },
    "registration_revision": {
      "pattern": "^(?!.*[\\r\\n])(?:0|[1-9][0-9]{0,18}|1[0-7][0-9]{18}|18[0-3][0-9]{17}|184[0-3][0-9]{16}|1844[0-5][0-9]{15}|18446[0-6][0-9]{14}|184467[0-3][0-9]{13}|1844674[0-3][0-9]{12}|184467440[0-6][0-9]{10}|1844674407[0-2][0-9]{9}|18446744073[0-6][0-9]{8}|1844674407370[0-8][0-9]{6}|18446744073709[0-4][0-9]{5}|184467440737095[0-4][0-9]{4}|18446744073709550[0-9]{3}|18446744073709551[0-5][0-9]{2}|1844674407370955160[0-9]{1}|1844674407370955161[0-4]|18446744073709551615)$",
      "type": "string",
      "x-revision-max": "18446744073709551615"
    },
    "schema": {
      "const": "omni.foundation.workload-registration-descriptor.v1",
      "type": "string"
    },
    "signatures": {
      "items": {
        "maxLength": 16384,
        "pattern": "^(?!.*[\\r\\n])[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+$",
        "type": "string"
      },
      "maxItems": 8,
      "minItems": 1,
      "type": "array"
    },
    "workload_id": {
      "pattern": "^(?!.*[\\r\\n])[a-z][a-z0-9_-]{0,127}$",
      "type": "string"
    },
    "workload_key_thumbprint": {
      "type": "string"
    }
  },
  "required": [
    "schema",
    "contract_version",
    "workload_id",
    "registration_revision",
    "manifest_digest",
    "workload_key_thumbprint",
    "descriptor_digest",
    "signatures"
  ],
  "title": "WorkloadRegistrationDescriptor",
  "type": "object",
  "x-catalog-digest": "sha256:c5fb6755f176b0a45b2f8e3a077ccf1660f8cd0945225403750885d47f771bf1",
  "x-contract-version": "1.0",
  "x-source-id": "schema.workload-registration-descriptor.v1"
} as const;

export type WorkloadRegistrationDescriptor = {
  readonly "contract_version": "1.0";
  readonly "descriptor_digest": string;
  readonly "manifest_digest": string;
  readonly "registration_revision": string;
  readonly "schema": "omni.foundation.workload-registration-descriptor.v1";
  readonly "signatures": ReadonlyArray<string>;
  readonly "workload_id": string;
  readonly "workload_key_thumbprint": string;
};

export const problemSchema = {
  "$id": "https://omni.foundation/schemas/problem-v1.json",
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "additionalProperties": false,
  "allOf": [
    {
      "if": {
        "properties": {
          "error_code": {
            "const": "not_found"
          }
        },
        "required": [
          "error_code"
        ]
      },
      "then": {
        "properties": {
          "outcome_unknown": {
            "const": false
          },
          "retry_after_ms": {
            "type": "null"
          },
          "retryable": {
            "const": false
          },
          "revision": {
            "type": "null"
          },
          "status": {
            "const": 404
          }
        },
        "required": [
          "detail",
          "instance",
          "retry_after_ms"
        ]
      }
    }
  ],
  "properties": {
    "contract_version": {
      "const": "1.0",
      "type": "string"
    },
    "detail": {
      "type": "string"
    },
    "error_code": {
      "enum": [
        "invalid_request",
        "invalid_urn",
        "invalid_cursor",
        "cursor_binding_mismatch",
        "context_mismatch",
        "unauthenticated",
        "forbidden",
        "approval_required",
        "grant_invalid",
        "not_found",
        "cursor_stale",
        "revision_conflict",
        "idempotency_conflict",
        "idempotency_in_progress",
        "snapshot_stale",
        "revocation_gap",
        "integrity_error",
        "rate_limited",
        "fence_unavailable",
        "unavailable",
        "outcome_unknown",
        "internal"
      ],
      "type": "string"
    },
    "instance": {
      "anyOf": [
        {
          "format": "uri",
          "pattern": "^(?!.*[\\r\\n])[A-Za-z][A-Za-z0-9+.-]*:",
          "type": "string"
        },
        {
          "pattern": "^(?!.*[\\r\\n])/[^?#]*$",
          "type": "string"
        }
      ],
      "description": "The field-specific rule permits an absolute URI or a request path without query/fragment."
    },
    "outcome_unknown": {
      "type": "boolean"
    },
    "request_id": {
      "anyOf": [
        {
          "pattern": "^(?!.*[\\r\\n])[0-9a-f]{32}$",
          "type": "string"
        },
        {
          "pattern": "^(?!.*[\\r\\n])[a-z][a-z0-9_-]{0,127}$",
          "type": "string"
        }
      ]
    },
    "retry_after_ms": {
      "anyOf": [
        {
          "maximum": 2147483647,
          "minimum": 0,
          "type": "integer"
        },
        {
          "type": "null"
        }
      ]
    },
    "retryable": {
      "type": "boolean"
    },
    "revision": {
      "anyOf": [
        {
          "pattern": "^(?!.*[\\r\\n])(?:0|[1-9][0-9]{0,18}|1[0-7][0-9]{18}|18[0-3][0-9]{17}|184[0-3][0-9]{16}|1844[0-5][0-9]{15}|18446[0-6][0-9]{14}|184467[0-3][0-9]{13}|1844674[0-3][0-9]{12}|184467440[0-6][0-9]{10}|1844674407[0-2][0-9]{9}|18446744073[0-6][0-9]{8}|1844674407370[0-8][0-9]{6}|18446744073709[0-4][0-9]{5}|184467440737095[0-4][0-9]{4}|18446744073709550[0-9]{3}|18446744073709551[0-5][0-9]{2}|1844674407370955160[0-9]{1}|1844674407370955161[0-4]|18446744073709551615)$",
          "type": "string",
          "x-revision-max": "18446744073709551615"
        },
        {
          "type": "null"
        }
      ]
    },
    "status": {
      "maximum": 599,
      "minimum": 400,
      "type": "integer"
    },
    "title": {
      "type": "string"
    },
    "type": {
      "format": "uri",
      "pattern": "^(?!.*[\\r\\n])urn:omni:error:foundation:[a-z][a-z0-9_]*$",
      "type": "string"
    }
  },
  "required": [
    "type",
    "title",
    "status",
    "contract_version",
    "error_code",
    "request_id",
    "retryable",
    "revision",
    "outcome_unknown"
  ],
  "title": "Problem",
  "type": "object",
  "x-catalog-digest": "sha256:c5fb6755f176b0a45b2f8e3a077ccf1660f8cd0945225403750885d47f771bf1",
  "x-contract-version": "1.0",
  "x-source-id": "schema.problem.v1"
} as const;

export type ProblemDetails = {
  readonly "contract_version": "1.0";
  readonly "detail"?: string;
  readonly "error_code": "invalid_request" | "invalid_urn" | "invalid_cursor" | "cursor_binding_mismatch" | "context_mismatch" | "unauthenticated" | "forbidden" | "approval_required" | "grant_invalid" | "not_found" | "cursor_stale" | "revision_conflict" | "idempotency_conflict" | "idempotency_in_progress" | "snapshot_stale" | "revocation_gap" | "integrity_error" | "rate_limited" | "fence_unavailable" | "unavailable" | "outcome_unknown" | "internal";
  readonly "instance"?: string;
  readonly "outcome_unknown": boolean;
  readonly "request_id": string;
  readonly "retry_after_ms"?: number | null;
  readonly "retryable": boolean;
  readonly "revision": string | null;
  readonly "status": number;
  readonly "title": string;
  readonly "type": string;
};

export type ErrorCode = ProblemDetails["error_code"];

export type Feature = (typeof generatedCatalog.features)[number];
