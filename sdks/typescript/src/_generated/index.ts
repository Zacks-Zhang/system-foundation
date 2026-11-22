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
      "sha256": "sha256:fe0ca5710109f2aa6697d02fe81d3a89c8ee2c2e07453844d26537a66ae161d7",
      "source_id": "schema.problem.v1"
    },
    {
      "contract_version": "1.0",
      "kind": "json-schema",
      "path": "json-schema/workload-registration-descriptor-preimage.json",
      "sha256": "sha256:f4d5f4c6b4766dd2a7e085867d119189b0a02ad2bd7ab60f4d39656c936e2416",
      "source_id": "schema.workload-registration-descriptor-preimage.v1"
    },
    {
      "contract_version": "1.0",
      "kind": "json-schema",
      "path": "json-schema/workload-registration-descriptor.json",
      "sha256": "sha256:652c730fceae16718402e2a458434a3462e6ecb401e81449d5ee3106206f9bea",
      "source_id": "schema.workload-registration-descriptor.v1"
    },
    {
      "contract_version": "1.0",
      "kind": "openapi",
      "path": "openapi/foundation.json",
      "sha256": "sha256:68e9f0e56338954122b503d056783f1fe3ea2f616c99d1753ddc3050fa24cd43",
      "source_id": "catalog.fc-01a.v1"
    },
    {
      "contract_version": "1.0",
      "kind": "vectors",
      "path": "vectors/compatibility.json",
      "sha256": "sha256:bb15aa1e73783dca49ad86f8fcb1d746d3cc7366f0ac56dcf9ec40b204636015",
      "source_id": "vectors.compatibility.v1"
    },
    {
      "contract_version": "1.0",
      "kind": "vectors",
      "path": "vectors/jcs.json",
      "sha256": "sha256:c9e82aa1fd1f2a90a8c6e3dd93173db503dadba45a5e069d753b5c5322912fc8",
      "source_id": "vectors.jcs.v1"
    },
    {
      "contract_version": "1.0",
      "kind": "vectors",
      "path": "vectors/problem.json",
      "sha256": "sha256:ccac25ede1fea248b457c8ca11b97743c74df32c48e3ad158e4af2801e6350db",
      "source_id": "vectors.problem.v1"
    },
    {
      "contract_version": "1.0",
      "kind": "vectors",
      "path": "vectors/workload-registration-jws.json",
      "sha256": "sha256:5f3ef7608d39579dbe5f20a614ee099fb2eb83e9307159610c4ddb496f19fe51",
      "source_id": "vectors.workload-registration-jws.v1"
    },
    {
      "contract_version": "1.0",
      "kind": "vectors",
      "path": "vectors/workload-registration.json",
      "sha256": "sha256:bdf3713921d8270f1ebffe4316d8a2e1412e076d4f80972984997c15865c0b33",
      "source_id": "vectors.workload-registration.v1"
    }
  ],
  "catalog_digest": "sha256:21db920993622c0920316a8e77909f0750022e34e69b49b991c3f4042bc56552",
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
    "sha256": "660cc0222ae24217a552979e719b58bd80592358119108be00fe81f68929d5f1"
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
    "sha256": "sha256:06c84e35e960647184746e63d271dd535b19e2aa55b869f7881068ecc687acd1"
  },
  "catalogDigest": "sha256:21db920993622c0920316a8e77909f0750022e34e69b49b991c3f4042bc56552",
  "schemas": [
    {
      "path": "json-schema/workload-registration-descriptor-preimage.json",
      "sha256": "sha256:f4d5f4c6b4766dd2a7e085867d119189b0a02ad2bd7ab60f4d39656c936e2416"
    },
    {
      "path": "json-schema/workload-registration-descriptor.json",
      "sha256": "sha256:652c730fceae16718402e2a458434a3462e6ecb401e81449d5ee3106206f9bea"
    },
    {
      "path": "json-schema/problem.json",
      "sha256": "sha256:fe0ca5710109f2aa6697d02fe81d3a89c8ee2c2e07453844d26537a66ae161d7"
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
  "x-catalog-digest": "sha256:21db920993622c0920316a8e77909f0750022e34e69b49b991c3f4042bc56552",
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
  "x-catalog-digest": "sha256:21db920993622c0920316a8e77909f0750022e34e69b49b991c3f4042bc56552",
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
  "x-catalog-digest": "sha256:21db920993622c0920316a8e77909f0750022e34e69b49b991c3f4042bc56552",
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
