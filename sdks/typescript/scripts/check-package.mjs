#!/usr/bin/env node

import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import {
  mkdir,
  mkdtemp,
  readFile,
  realpath,
  rm,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const execute = promisify(execFile);
const packageRoot = fileURLToPath(new URL("../", import.meta.url));
const expectedPackageExports = {
  ".": {
    types: "./dist/index.d.ts",
    import: "./dist/index.js",
    default: "./dist/index.js",
  },
};
const productionFiles = [
  "README.md",
  "dist/_generated/index.d.ts",
  "dist/_generated/index.js",
  "dist/context-envelope.d.ts",
  "dist/context-envelope.js",
  "dist/errors.d.ts",
  "dist/errors.js",
  "dist/fence-approval.d.ts",
  "dist/fence-approval.js",
  "dist/identity-context.d.ts",
  "dist/identity-context.js",
  "dist/http-events.d.ts",
  "dist/http-events.js",
  "dist/index.d.ts",
  "dist/index.js",
  "dist/json.d.ts",
  "dist/json.js",
  "dist/jws.d.ts",
  "dist/jws.js",
  "dist/local-pep.d.ts",
  "dist/local-pep.js",
  "dist/manifest.d.ts",
  "dist/manifest.js",
  "dist/policy.d.ts",
  "dist/policy.js",
  "dist/raw.d.ts",
  "dist/raw.js",
  "dist/semantics.d.ts",
  "dist/semantics.js",
  "dist/snapshot.d.ts",
  "dist/snapshot.js",
  "package.json",
].sort();

const golden = {
  contract_version: "1.0",
  manifest_digest: `sha256:${"1".repeat(64)}`,
  registration_revision: "1",
  schema: "omni.foundation.workload-registration-descriptor.v1",
  workload_id: "wl_example",
  workload_key_thumbprint: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
};
const privateJwk = {
  crv: "Ed25519",
  d: "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A",
  kty: "OKP",
  x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
};
const publicJwk = { crv: privateJwk.crv, kty: privateJwk.kty, x: privateJwk.x };
const goldenJws = "eyJhbGciOiJFZERTQSIsImNvbnRyYWN0X3ZlcnNpb24iOiIxLjAiLCJkaWdlc3RfZG9tYWluIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi52MSIsImtpZCI6ImZvdW5kYXRpb24tcmVnaXN0cmF0aW9uLXRlc3QtMSIsInR5cCI6Im9tbmktd29ya2xvYWQtcmVnaXN0cmF0aW9uLWRlc2NyaXB0b3IrandzIn0.eyJjb250cmFjdF92ZXJzaW9uIjoiMS4wIiwibWFuaWZlc3RfZGlnZXN0Ijoic2hhMjU2OjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJyZWdpc3RyYXRpb25fcmV2aXNpb24iOiIxIiwic2NoZW1hIjoib21uaS5mb3VuZGF0aW9uLndvcmtsb2FkLXJlZ2lzdHJhdGlvbi1kZXNjcmlwdG9yLnYxIiwid29ya2xvYWRfaWQiOiJ3bF9leGFtcGxlIiwid29ya2xvYWRfa2V5X3RodW1icHJpbnQiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIn0.kv6Oqr5HkoUQDGth9fzUZjnbga5-Olu_i4ZZU2sqxYB4bFVIPeYcUrjdBxMAbqyA8n7CsdVgnnLrqzuoVhm-BQ";

export async function checkPackage() {
  const temporary = await mkdtemp(path.join(tmpdir(), "foundation-ts-package-"));
  try {
    const manifestDocument = JSON.parse(await readFile(
      path.resolve(packageRoot, "../../contract/generated/vectors/manifest.json"),
      "utf8",
    ));
    assert.equal(manifestDocument.vectors.length, 103);
    const identityDocument = JSON.parse(await readFile(
      path.resolve(packageRoot, "../../contract/generated/vectors/identity-context.json"),
      "utf8",
    ));
    assert.equal(identityDocument.vectors.length, 64);
    const contextDocument = JSON.parse(await readFile(
      path.resolve(packageRoot, "../../contract/generated/vectors/context-envelope.json"),
      "utf8",
    ));
    assert.equal(contextDocument.vectors.length, 58);
    const packDirectory = path.join(temporary, "pack");
    const extractDirectory = path.join(temporary, "extract");
    const installDirectory = path.join(temporary, "install");
    await Promise.all([
      mkdir(packDirectory, { recursive: true }),
      mkdir(extractDirectory, { recursive: true }),
      mkdir(installDirectory, { recursive: true }),
    ]);

    const { stdout: packOutput } = await execute("npm", [
      "pack",
      packageRoot,
      "--ignore-scripts",
      "--json",
      "--pack-destination",
      packDirectory,
    ], { cwd: temporary, maxBuffer: 4 * 1024 * 1024 });
    const packResult = JSON.parse(packOutput);
    assert.equal(Array.isArray(packResult), true);
    assert.equal(packResult.length, 1);
    const tarball = path.join(packDirectory, packResult[0].filename);
    const actualFiles = packResult[0].files.map((entry) => entry.path).sort();
    assert.deepEqual(actualFiles, productionFiles, "npm tarball must exactly match the production allowlist");

    await execute("tar", ["-xzf", tarball, "-C", extractDirectory]);
    const extractedPackage = path.join(extractDirectory, "package");
    for (const relative of actualFiles) {
      if (!/\.(?:js|d\.ts)$/.test(relative)) continue;
      const contents = await readFile(path.join(extractedPackage, relative), "utf8");
      assert.doesNotMatch(contents, /contract\/generated|test_only|foundation-contract generate|dist\/conformance/);
      assert.doesNotMatch(contents, /node:(?:fs|child_process|net|http|https)/);
      assert.doesNotMatch(contents, /nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A|foundation-registration-test-root/);
    }
    const packedManifest = JSON.parse(await readFile(path.join(extractedPackage, "package.json"), "utf8"));
    assert.equal(packedManifest.bin, undefined);
    assert.deepEqual(packedManifest.exports, expectedPackageExports, "npm package exports must contain only the exact root mapping");
    for (const dependency of Object.keys(packedManifest.dependencies ?? {})) {
      assert.doesNotMatch(dependency, /foundation-contract|conformance/i);
    }

    await writeFile(path.join(installDirectory, "package.json"), JSON.stringify({
      private: true,
      type: "module",
    }));
    await execute("npm", [
      "install",
      "--ignore-scripts",
      "--no-audit",
      "--no-fund",
      "--package-lock=false",
      tarball,
    ], { cwd: installDirectory, maxBuffer: 4 * 1024 * 1024 });

    const consumerCheck = `
      import assert from "node:assert/strict";
      import { access, readFile } from "node:fs/promises";
      import path from "node:path";
      import {
        actorAssertionMaterial,
        attenuateAuthorizationScope,
        buildRequestBinding,
        canonicalize,
        checkManifestSubmission,
        ContractError,
        deriveApprovalRequest,
        descriptorDigest,
        delegationBodyDigest,
        executionContextMaterial,
        externalSubjectMaterial,
        executePolicyOperation,
        fieldProjectionMaterial,
        HttpBody,
        httpBodyDigest,
        InMemoryNonceStore,
        InMemoryReplayStore,
        normalizeSemanticHeaders,
        parseUrn,
        principalContextMaterial,
        rawEnvelopeDigest,
        ReplayGuard,
        requestBindingDigest,
        semanticHeadersDigest,
        signAsyncContextRecord,
        signContextEnvelope,
        signWorkloadRegistrationDescriptor,
        signDelegation,
        validateActionInvocation,
        validateActorContext,
        validateAuthorizationScope,
        validateDelegationChain,
        validateEffectiveAction,
        validateDescriptor,
        validateManifest,
        validateManifestSet,
        validateNamespaceOwnership,
        validateResourceFacts,
        validateUrn,
        verifyActorAssertion,
        restoreAsyncContextRecord,
        verifyAsyncContextRecord,
        verifyContextEnvelope,
        verifyRequestBinding,
        verifyWorkloadRegistrationDescriptor,
      } from "@foundation/sdk-core";
      const golden = ${JSON.stringify(golden)};
      const privateKeyJwk = ${JSON.stringify(privateJwk)};
      const publicKeyJwk = ${JSON.stringify(publicJwk)};
      const canonical = canonicalize(golden);
      assert.equal(canonical.length, 308);
      assert.equal(Buffer.from(canonical).toString("hex"), ${JSON.stringify(Buffer.from(canonicalizeForEvidence(golden)).toString("hex"))});
      assert.equal(descriptorDigest(golden), "sha256:8f9c3bb64035388ae75df0ba9b1c8ff5a8663f4415bb709487495f35d30daeae");
      assert.deepEqual(validateDescriptor(golden), golden);
      const signed = signWorkloadRegistrationDescriptor(golden, {
        privateKeyJwk,
        kid: "foundation-registration-test-1",
        typ: "omni-workload-registration-descriptor+jws",
      });
      assert.deepEqual(signed.signatures, [${JSON.stringify(goldenJws)}]);
      const lookups = [];
      const trustView = {
        getWorkloadRegistrationKey(kid, context) {
          lookups.push(kid);
          assert.equal(context.issuer, "https://test-only.foundation.invalid/");
          assert.equal(context.effectiveNow.toISOString(), "2026-01-01T00:00:00.000Z");
          return publicKeyJwk;
        },
      };
      const verified = verifyWorkloadRegistrationDescriptor(signed, {
        trustView,
        issuer: "https://test-only.foundation.invalid/",
        effectiveNow: new Date("2026-01-01T00:00:00.000Z"),
      });
      assert.deepEqual(lookups, ["foundation-registration-test-1"]);
      assert.notEqual(lookups[0], golden.workload_key_thumbprint);
      assert.deepEqual(verified.verifiedKids, lookups);
      assert.equal(Buffer.from(verified.payload).toString("hex"), Buffer.from(canonical).toString("hex"));
      assert.equal(verified.descriptorDigest, signed.descriptor_digest);
      assert.deepEqual(verified.descriptor.signatures, signed.signatures);
      const tenantScope = {
        attribute_schema_digest: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        expression: {
          op: "EQ",
          args: [
            { kind: "ATTR", source: "TENANT", name: "tenant_id" },
            { kind: "LITERAL", type: "STRING", value: "acme" },
          ],
        },
        policy_revision: "1",
        required_features: [],
        resource_type: "urn:omni:resource:acme.report:report",
        scope_digest: "sha256:a956960a98eb2d0b746b211621718ab07abe4a30e1ede5baae6dba3bae17f8cf",
        scope_id: "ds-validate-tenant",
      };
      const policyRequests = {
        data_scope_compile: {
          operation: "data_scope_compile",
          value: tenantScope,
          field_mapping: { digest: tenantScope.attribute_schema_digest, fields: {} },
          resource_attribute_types: {},
          available_features: [],
          expected_resource_type: tenantScope.resource_type,
          expected_policy_revision: tenantScope.policy_revision,
          operations: ["list"],
        },
        data_scope_digest: {
          operation: "data_scope_digest",
          value: tenantScope,
          resource_attribute_type_map: {},
        },
        data_scope_validate: {
          operation: "data_scope_validate",
          value: tenantScope,
          resource_attribute_type_map: {},
        },
        hook_expression_validate: {
          operation: "hook_expression_validate",
          value: true,
        },
        policy_expr_validate: {
          operation: "policy_expr_validate",
          value: tenantScope.expression,
        },
        policy_scope_validate: {
          operation: "policy_scope_validate",
          value: {
            scope_type: "CALLER",
            tenant_id: "acme",
            caller_id: "portal",
            scope_key: "caller:acme:portal",
          },
        },
      };
      const realPerformanceNow = performance.now;
      performance.now = () => 0;
      try {
        const acceptedPolicyOperations = [];
        for (const [operation, request] of Object.entries(policyRequests)) {
          const result = executePolicyOperation(new TextEncoder().encode(JSON.stringify(request)));
          assert.equal(result.operation, operation);
          assert.equal(result.accepted, true, operation);
          assert.equal(result.error_code, null, operation);
          assert.deepEqual(result.suppressed_effects, [], operation);
          acceptedPolicyOperations.push(result.operation);
        }
        assert.deepEqual(acceptedPolicyOperations.sort(), Object.keys(policyRequests).sort());
        const futurePolicyResult = executePolicyOperation(new TextEncoder().encode(JSON.stringify({
          operation: "policy_decision",
          value: {},
        })));
        assert.equal(futurePolicyResult.accepted, false);
        assert.equal(futurePolicyResult.error_code, "invalid_request");
        assert.deepEqual(futurePolicyResult.suppressed_effects, [
          "business_write",
          "grant_consumption",
          "permit_issuance",
          "success_audit",
          "external_send",
        ]);
        assert.equal(Object.hasOwn(futurePolicyResult, "side_effects"), false);
      } finally {
        performance.now = realPerformanceNow;
      }
      const manifestDocument = ${JSON.stringify(manifestDocument)};
      const manifestResults = [];
      for (const vector of manifestDocument.vectors) {
        const input = structuredClone(vector.input);
        const result = {
          vector_id: vector.vector_id,
          canonical_hex: null,
          digest: null,
          accepted: false,
          error_code: null,
          status: null,
          operation_digest: null,
          payload_digest: null,
        };
        try {
          if (vector.operation === "manifest_validate") {
            const validation = validateManifest(input.value, {
              registeredExtensionNamespaces: input.registered_extension_namespaces ?? [],
              namespaceOwnerships: input.namespace_ownerships ?? [],
              ...(Object.hasOwn(input, "effective_now") ? { effectiveNow: input.effective_now } : {}),
            });
            result.canonical_hex = Buffer.from(validation.canonical).toString("hex");
            result.digest = validation.digest;
          } else if (vector.operation === "manifest_submission") {
            result.status = checkManifestSubmission(input.value, input.existing).status;
          } else if (vector.operation === "manifest_set_validate") {
            const validation = validateManifestSet(input.value);
            result.canonical_hex = Buffer.from(validation.canonical).toString("hex");
            result.digest = validation.digest;
          } else if (vector.operation === "effective_action_validate") {
            const validation = validateEffectiveAction(input.value, {
              manifest: input.manifest,
              policyApprovalRequired: input.policy_approval_required,
              hookApprovalRequired: input.hook_approval_required,
              ...(input.approval_request_effective === undefined
                ? {}
                : { approvalRequestEffective: input.approval_request_effective }),
            });
            result.canonical_hex = Buffer.from(validation.canonical).toString("hex");
            result.digest = validation.digest;
          } else if (vector.operation === "approval_request_derive") {
            const derivation = deriveApprovalRequest({
              targetScopeDigest: input.target_scope_digest,
              approvalRequestAction: input.approval_request_action,
              approvalOperation: input.approval_operation,
              targetFieldProjection: input.target_field_projection,
              approvalRequestFieldProjection: input.approval_request_field_projection,
            });
            result.canonical_hex = Buffer.from(derivation.operationCanonical).toString("hex");
            result.digest = derivation.operationDigest;
            result.operation_digest = derivation.operationDigest;
            result.payload_digest = derivation.payloadDigest;
          } else if (vector.operation === "urn_validate") {
            validateUrn(input.kind, input.value);
          } else if (vector.operation === "namespace_validate") {
            validateNamespaceOwnership(input.ownership, {
              kind: input.kind,
              value: input.value,
              effectiveNow: input.effective_now,
            });
          } else {
            throw new ContractError("invalid_request", "unknown manifest operation");
          }
          result.accepted = true;
        } catch (error) {
          if (!(error instanceof ContractError)) throw error;
          result.error_code = error.error_code;
        }
        const expected = vector.expected;
        assert.equal(result.accepted, expected.accepted, vector.vector_id);
        assert.equal(result.error_code, expected.error_code, vector.vector_id);
        for (const field of ["canonical_hex", "digest", "status", "operation_digest", "payload_digest"]) {
          if (Object.hasOwn(expected, field)) assert.equal(result[field], expected[field], vector.vector_id + ":" + field);
        }
        if (!result.accepted) {
          for (const field of ["canonical_hex", "digest", "status", "operation_digest", "payload_digest"]) {
            assert.equal(result[field], null, vector.vector_id + ":" + field);
          }
        }
        manifestResults.push(result);
      }
      assert.equal(manifestResults.length, 103);
      assert.equal(new Set(manifestResults.map((item) => item.vector_id)).size, 103);
      const manifestAccepted = manifestResults.filter((item) => item.accepted).length;
      const manifestRejected = manifestResults.length - manifestAccepted;
      assert.equal(manifestAccepted, 27);
      assert.equal(manifestRejected, 76);
      const identityDocument = ${JSON.stringify(identityDocument)};
      class ConsumerActorTrust {
        constructor(value) {
          assert.equal(value.test_only, true);
          assert.match(value.warning, /not a production TrustBundle/);
          this.value = value;
        }
        getActorAssertionKey(kid, context) {
          assert.equal(kid, this.value.kid);
          assert.equal(context.issuer, this.value.issuer);
          assert.equal(this.value.state ?? "ACTIVE", "ACTIVE");
          return this.value.public_key_jwk;
        }
      }
      class ConsumerDelegationTrust {
        constructor(value) {
          assert.equal(value.test_only, true);
          assert.match(value.warning, /not a production TrustBundle/);
          this.keys = value.keys;
        }
        getDelegationProofKey(kid, context) {
          const key = this.keys[kid];
          assert.ok(key);
          if (context.issuer !== key.issuer) {
            throw new ContractError("unauthenticated", "unregistered delegation proof issuer");
          }
          return [
            key.public_key_jwk,
            key.signer_principal_digest,
            key.signer_workload_id,
          ];
        }
      }
      const identityResults = [];
      for (const vector of identityDocument.vectors) {
        const input = vector.input;
        const result = {
          vector_id: vector.vector_id,
          canonical_hex: null,
          digest: null,
          accepted: false,
          error_code: null,
          actor_assertion_reference: null,
          actor_context_digest: null,
          chain_digest: null,
          chain_refs: null,
          execution_digest: null,
          remaining_depth: null,
          verified_kid: null,
        };
        try {
          let material;
          if (vector.operation === "principal_context_digest") {
            material = principalContextMaterial(input.value);
          } else if (vector.operation === "execution_context_digest") {
            material = executionContextMaterial(input.value);
          } else if (vector.operation === "external_subject_digest") {
            material = externalSubjectMaterial(input.value);
          } else if (vector.operation === "field_projection_digest") {
            material = fieldProjectionMaterial(input.value);
          } else if (vector.operation === "actor_assertion_digest") {
            material = actorAssertionMaterial(input.value);
          } else if (vector.operation === "actor_context_validate") {
            material = validateActorContext(input.value);
            result.actor_context_digest = material.digest;
            result.execution_digest = executionContextMaterial(material.value.execution).digest;
          } else if (vector.operation === "actor_assertion_verify") {
            const verified = verifyActorAssertion(input.value, {
              trustView: new ConsumerActorTrust(input.test_only_trust),
              expectedIssuer: input.expected_issuer,
              expectedAudiences: input.expected_audiences,
              effectiveNow: new Date(input.effective_now),
            });
            result.canonical_hex = null;
            result.digest = verified.assertionDigest;
            result.actor_assertion_reference = verified.reference;
            result.actor_context_digest = verified.actorContextDigest;
            result.execution_digest = verified.executionDigest;
            result.verified_kid = verified.verifiedKid;
            result.accepted = true;
          } else if (vector.operation === "delegation_validate") {
            const validation = validateDelegationChain(input.grants, {
              trustView: new ConsumerDelegationTrust(input.test_only_proof_trust),
              expectedAudiences: input.expected_audiences,
              currentStates: input.current_states,
              principalBindings: input.principal_bindings,
              effectiveNow: new Date(input.effective_now),
              revokedDelegationIds: input.revoked_delegation_ids ?? [],
            });
            result.canonical_hex = Buffer.from(validation.canonical).toString("hex");
            result.digest = validation.digest;
            result.chain_digest = validation.projection.chain_digest;
            result.chain_refs = validation.projection.chain_refs;
            result.remaining_depth = validation.projection.remaining_depth;
            result.accepted = true;
          } else {
            throw new ContractError("invalid_request", "unknown identity operation");
          }
          if (material !== undefined) {
            result.canonical_hex = Buffer.from(material.canonical).toString("hex");
            result.digest = material.digest;
            result.accepted = true;
          }
        } catch (error) {
          if (!(error instanceof ContractError)) throw error;
          result.error_code = error.error_code;
        }
        const expected = vector.expected;
        assert.equal(result.accepted, expected.accepted, vector.vector_id);
        assert.equal(result.error_code, expected.error_code, vector.vector_id);
        for (const field of [
          "canonical_hex",
          "digest",
          "actor_assertion_reference",
          "actor_context_digest",
          "chain_digest",
          "chain_refs",
          "execution_digest",
          "remaining_depth",
          "verified_kid",
        ]) {
          if (Object.hasOwn(expected, field)) {
            assert.deepEqual(result[field], expected[field], vector.vector_id + ":" + field);
          }
        }
        if (!result.accepted) {
          for (const field of [
            "canonical_hex",
            "digest",
            "actor_assertion_reference",
            "actor_context_digest",
            "chain_digest",
            "chain_refs",
            "execution_digest",
            "remaining_depth",
            "verified_kid",
          ]) {
            assert.equal(result[field], null, vector.vector_id + ":" + field);
          }
        }
        identityResults.push(result);
      }
      assert.equal(identityResults.length, 64);
      assert.equal(new Set(identityResults.map((item) => item.vector_id)).size, 64);
      const identityAccepted = identityResults.filter((item) => item.accepted).length;
      const identityRejected = identityResults.length - identityAccepted;
      assert.equal(identityAccepted, 14);
      assert.equal(identityRejected, 50);
      const contextDocument = ${JSON.stringify(contextDocument)};
      class ConsumerContextTrust {
        constructor(value) {
          assert.equal(value.test_only, true);
          assert.match(value.warning, /not a production TrustBundle/);
          this.value = value;
        }
        getContextEnvelopeKey(kid, context) {
          assert.equal(context.issuer, this.value.issuer);
          assert.equal(context.workloadId, this.value.workload_id);
          const key = this.value.keys[kid];
          assert.ok(key);
          return key;
        }
      }
      class ConsumerAsyncContextTrust {
        constructor(value) {
          assert.equal(value.test_only, true);
          assert.match(value.warning, /not a production TrustBundle/);
          this.value = value;
        }
        getAsyncContextRecordKey(kid, context) {
          assert.equal(context.workloadId, this.value.workload_id);
          const key = this.value.keys[kid];
          assert.ok(key);
          return key;
        }
      }
      const contextBody = (input) => {
        const raw = Buffer.from(input.raw_base64, "base64");
        const body = HttpBody.create(raw, input.content_type);
        assert.equal(body.byteLength, raw.length);
        assert.equal(body.digest, httpBodyDigest(raw));
        assert.equal(Object.hasOwn(body, "raw"), false);
        assert.equal("raw" in body, false);
        assert.equal(Object.getOwnPropertyDescriptor(HttpBody.prototype, "raw"), undefined);
        assert.ok(body.contentType === null || body.contentType.length <= 256);
        return body;
      };
      const contextScopeOptions = (input) => ({
        effectiveAction: input.effective_action,
        resourceDescriptor: input.resource_descriptor,
        declaredFields: input.declared_fields,
        ...(input.expected_resource_instance_digest === undefined
          ? {}
          : { expectedResourceInstanceDigest: input.expected_resource_instance_digest }),
      });
      const contextResults = [];
      for (const vector of contextDocument.vectors) {
        const input = vector.input;
        const result = {
          vector_id: vector.vector_id,
          canonical_hex: null,
          digest: null,
          accepted: false,
          error_code: null,
          jti: null,
          raw_envelope_digest: null,
          request_binding_digest: null,
          scope_digest: null,
          record_digest: null,
          verified_kid: null,
        };
        try {
          if (vector.operation === "semantic_headers_digest") {
            const normalized = normalizeSemanticHeaders(input.headers);
            result.canonical_hex = Buffer.from(canonicalize(normalized)).toString("hex");
            result.digest = semanticHeadersDigest(input.headers);
          } else if (vector.operation === "raw_envelope_digest") {
            result.digest = rawEnvelopeDigest(input.jws);
          } else if (vector.operation === "http_body_digest") {
            result.digest = contextBody(input).digest;
          } else if (vector.operation === "request_binding_build") {
            const binding = buildRequestBinding({
              method: input.method,
              uri: input.uri,
              body: contextBody(input),
              semanticHeaders: input.semantic_headers,
              operationDigest: input.operation_digest,
            });
            result.canonical_hex = Buffer.from(canonicalize(binding)).toString("hex");
            result.digest = requestBindingDigest(binding);
          } else if (vector.operation === "request_binding_validate") {
            const request = {
              method: input.method,
              uri: input.uri,
              body: contextBody(input),
              semanticHeaders: input.semantic_headers,
              operationDigest: input.operation_digest,
            };
            result.digest = verifyRequestBinding(input.value, request);
            result.canonical_hex = Buffer.from(canonicalize(buildRequestBinding(request))).toString("hex");
          } else if (vector.operation === "resource_facts_validate") {
            const material = validateResourceFacts(input.value, {
              resourceDescriptor: input.resource_descriptor,
            });
            result.canonical_hex = Buffer.from(material.canonical).toString("hex");
            result.digest = material.digest;
          } else if (vector.operation === "authorization_scope_validate") {
            const material = validateAuthorizationScope(input.value, contextScopeOptions(input));
            result.canonical_hex = Buffer.from(material.canonical).toString("hex");
            result.digest = material.digest;
          } else if (vector.operation === "action_invocation_validate") {
            const verified = verifyContextEnvelope(input.jws, {
              trustView: new ConsumerContextTrust(input.test_only_trust),
              ...contextScopeOptions(input),
              expectedIssuer: input.expected_issuer,
              expectedWorkloadId: input.expected_workload_id,
              expectedAudience: input.expected_audience,
              effectiveNow: new Date(input.effective_now),
            });
            const invocation = validateActionInvocation(input.value, {
              verifiedScope: verified.authorizationScope,
            });
            assert.equal(invocation.scopeDigest, verified.scope.digest);
            result.canonical_hex = Buffer.from(verified.scope.canonical).toString("hex");
            result.digest = invocation.scopeDigest;
          } else if (vector.operation === "scope_attenuate") {
            const material = attenuateAuthorizationScope(input.parent, input.child, contextScopeOptions(input));
            result.canonical_hex = Buffer.from(material.canonical).toString("hex");
            result.digest = material.digest;
          } else if (vector.operation === "context_envelope_validate") {
            const verified = verifyContextEnvelope(input.jws, {
              trustView: new ConsumerContextTrust(input.test_only_trust),
              ...contextScopeOptions(input),
              expectedIssuer: input.expected_issuer,
              expectedWorkloadId: input.expected_workload_id,
              expectedAudience: input.expected_audience,
              effectiveNow: new Date(input.effective_now),
              ...(input.enforce_time === undefined ? {} : { enforceTime: input.enforce_time }),
            });
            result.jti = verified.payload.jti;
            result.raw_envelope_digest = verified.rawEnvelopeDigest;
            result.request_binding_digest = verified.requestBindingDigest;
            result.scope_digest = verified.scope.digest;
            result.verified_kid = verified.verifiedKid;
          } else if (vector.operation === "replay_consume") {
            const effectiveNow = new Date(input.effective_now);
            const verified = verifyContextEnvelope(input.jws, {
              trustView: new ConsumerContextTrust(input.test_only_trust),
              ...contextScopeOptions(input),
              expectedIssuer: input.expected_issuer,
              expectedWorkloadId: input.expected_workload_id,
              expectedAudience: input.expected_audience,
              effectiveNow,
            });
            const store = new InMemoryReplayStore({
              unavailable: input.store_unavailable === true,
              initialRecords: input.records,
            });
            const record = new ReplayGuard(store).consume(verified, { effectiveNow });
            result.jti = record?.jti ?? null;
          } else if (vector.operation === "nonce_consume") {
            const store = new InMemoryNonceStore({
              unavailable: input.store_unavailable === true,
              initialRecords: input.records,
            });
            store.consume({
              purpose: input.purpose,
              nonce: input.nonce,
              validUntil: new Date(input.valid_until),
              effectiveNow: new Date(input.effective_now),
            });
          } else if (vector.operation === "async_context_validate") {
            const verifyOptions = {
              trustView: new ConsumerAsyncContextTrust(input.test_only_trust),
              ...contextScopeOptions(input),
              expectedOriginalWorkloadId: input.expected_original_workload_id,
              effectiveNow: new Date(input.effective_now),
            };
            const verified = verifyAsyncContextRecord(input.value, verifyOptions);
            result.canonical_hex = Buffer.from(verified.canonical).toString("hex");
            result.digest = verified.digest;
            result.record_digest = verified.digest;
            result.verified_kid = verified.verifiedKids[0];
          } else if (vector.operation === "async_context_restore") {
            const verified = restoreAsyncContextRecord(input.value, {
              trustView: new ConsumerAsyncContextTrust(input.test_only_trust),
              ...contextScopeOptions(input),
              expectedOriginalWorkloadId: input.expected_original_workload_id,
              effectiveNow: new Date(input.effective_now),
              currentActor: input.current_actor,
            });
            result.canonical_hex = Buffer.from(verified.canonical).toString("hex");
            result.digest = verified.digest;
            result.record_digest = verified.digest;
            result.verified_kid = verified.verifiedKids[0];
          } else {
            throw new ContractError("invalid_request", "unknown context operation");
          }
          result.accepted = true;
        } catch (error) {
          if (!(error instanceof ContractError)) throw error;
          result.error_code = error.error_code;
        }
        const expected = vector.expected;
        assert.equal(result.accepted, expected.accepted, vector.vector_id);
        assert.equal(result.error_code, expected.error_code, vector.vector_id);
        for (const field of [
          "canonical_hex",
          "digest",
          "jti",
          "raw_envelope_digest",
          "request_binding_digest",
          "scope_digest",
          "record_digest",
          "verified_kid",
        ]) {
          if (Object.hasOwn(expected, field)) assert.deepEqual(result[field], expected[field], vector.vector_id + ":" + field);
        }
        if (!result.accepted) {
          for (const field of [
            "canonical_hex",
            "digest",
            "jti",
            "raw_envelope_digest",
            "request_binding_digest",
            "scope_digest",
            "record_digest",
            "verified_kid",
          ]) {
            assert.equal(result[field], null, vector.vector_id + ":" + field);
          }
        }
        contextResults.push(result);
      }
      assert.equal(contextResults.length, 58);
      assert.equal(new Set(contextResults.map((item) => item.vector_id)).size, 58);
      const contextAccepted = contextResults.filter((item) => item.accepted).length;
      const contextRejected = contextResults.length - contextAccepted;
      assert.equal(contextAccepted, 16);
      assert.equal(contextRejected, 42);
      const contextAcceptedVector = contextDocument.vectors.find(
        (vector) => vector.vector_id === "context.envelope.accept",
      );
      assert.ok(contextAcceptedVector);
      const contextPayload = JSON.parse(Buffer.from(
        contextAcceptedVector.input.jws.split(".")[1],
        "base64url",
      ).toString("utf8"));
      assert.equal(signContextEnvelope(contextPayload, {
        privateKeyJwk,
        kid: "context-envelope-test1",
      }), contextAcceptedVector.input.jws);
      const asyncAcceptedVector = contextDocument.vectors.find(
        (vector) => vector.vector_id === "context.async-context.accept",
      );
      assert.ok(asyncAcceptedVector);
      const resignedAsync = signAsyncContextRecord(asyncAcceptedVector.input.value, {
        privateKeyJwk,
        kid: "async-record-test1",
      });
      assert.equal(resignedAsync.record_signatures[0], asyncAcceptedVector.input.value.record_signatures[0]);
      const delegationVector = identityDocument.vectors.find(
        (vector) => vector.vector_id === "identity.delegation.accept.two-hop",
      );
      assert.ok(delegationVector);
      const original = delegationVector.input.grants[1];
      const body = Object.fromEntries(
        Object.entries(original).filter(([key]) => key !== "grant_digest" && key !== "proofs"),
      );
      const resigned = signDelegation(body, {
        privateKeyJwk,
        kid: "delegation-child-test1",
        typ: "omni-foundation-delegation-grant+jws",
      });
      assert.equal(delegationBodyDigest(resigned), original.grant_digest);
      assert.deepEqual(resigned.proofs, original.proofs);
      assert.equal(Object.hasOwn(await import("@foundation/sdk-core"), "delegationGrantDigest"), false);
      assert.equal(Object.hasOwn(await import("@foundation/sdk-core"), "signDelegationGrant"), false);
      assert.equal(parseUrn("urn:omni:action:acme.docs:read", "action").namespace, "acme.docs");
      const manifestPath = path.resolve("node_modules/@foundation/sdk-core/package.json");
      const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
      assert.equal(manifest.bin, undefined);
      assert.equal(Object.hasOwn(manifest.exports ?? {}, "./conformance"), false);
      await assert.rejects(access(path.resolve("node_modules/@foundation/sdk-core/dist/conformance.js")));
      await assert.rejects(access(path.resolve("node_modules/@foundation/sdk-core/dist/test-only-trust.js")));
      await assert.rejects(access(path.resolve("node_modules/@foundation/sdk-core/dist/test-only-policy-fault.js")));
      await assert.rejects(access(path.resolve("node_modules/@foundation/sdk-core/scripts/generate.mjs")));
      await assert.rejects(access(path.resolve("node_modules/@foundation/sdk-core/test")));
      await assert.rejects(access(path.resolve("node_modules/@foundation/sdk-core/contract")));
      await assert.rejects(import("@foundation/sdk-core/conformance"));
      console.log(JSON.stringify({
        status: "PASS",
        payloadBytes: canonical.length,
        descriptorDigest: verified.descriptorDigest,
        identity: {
          vectors: identityResults.length,
          accepted: identityAccepted,
          rejected: identityRejected,
        },
        context: {
          vectors: contextResults.length,
          accepted: contextAccepted,
          rejected: contextRejected,
        },
        manifest: {
          vectors: manifestResults.length,
          accepted: manifestAccepted,
          rejected: manifestRejected,
          operation_counts: Object.fromEntries(
            [...new Set(manifestResults.map((_, index) => manifestDocument.vectors[index].operation))]
              .sort()
              .map((operation) => [operation, manifestDocument.vectors.filter((vector) => vector.operation === operation).length]),
          ),
        },
        signatureGolden: true,
        verifiedKids: verified.verifiedKids,
      }));
    `;
    const consumerPath = path.join(installDirectory, "isolated-consumer.mjs");
    await writeFile(consumerPath, consumerCheck, { encoding: "utf8", mode: 0o600 });
    const consumerCommand = [consumerPath];
    const { stdout: consumerOutput } = await execute(process.execPath, consumerCommand, {
      cwd: installDirectory,
      env: { ...process.env, NODE_PATH: "" },
      maxBuffer: 4 * 1024 * 1024,
    });
    const consumer = JSON.parse(consumerOutput);
    assert.equal(consumer.status, "PASS");

    return {
      filename: packResult[0].filename,
      files: actualFiles,
      fileCount: actualFiles.length,
      integrity: packResult[0].integrity,
      sha256: createHash("sha256").update(await readFile(tarball)).digest("hex"),
      size: packResult[0].size,
      consumerExecution: {
        mode: "file",
        filename: path.basename(consumerPath),
        argvBytes: Buffer.byteLength(consumerCommand.join("\0")),
      },
      isolatedConsumer: consumer,
    };
  } finally {
    await rm(temporary, { recursive: true, force: true });
  }
}

function canonicalizeForEvidence(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalizeForEvidence).join(",")}]`;
  return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonicalizeForEvidence(value[key])}`).join(",")}}`;
}

async function invokedAsMainModule() {
  if (!process.argv[1]) return false;
  const [entry, current] = await Promise.all([
    realpath(path.resolve(process.argv[1])),
    realpath(fileURLToPath(import.meta.url)),
  ]);
  return entry === current;
}

if (await invokedAsMainModule()) {
  checkPackage()
    .then((summary) => console.log(JSON.stringify(summary)))
    .catch((error) => {
      console.error(error instanceof Error ? error.stack : String(error));
      process.exitCode = 1;
    });
}
