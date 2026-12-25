import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  ContractError,
  HttpBody,
  InMemoryReplayStore,
  ReplayGuard,
  buildRequestBinding,
  restoreAsyncContextRecord,
  canonicalize,
  signAsyncContextRecord,
  verifyAsyncContextRecord,
  verifyContextEnvelope,
  verifyRequestBinding,
} from "../dist/index.js";
import { runVectorDocument } from "../dist/conformance.js";
import { generatedCatalog } from "../dist/_generated/index.js";

const repositoryRoot = path.resolve(fileURLToPath(new URL("../../..", import.meta.url)));
const contextOperations = new Set([
  "action_invocation_validate",
  "async_context_restore",
  "async_context_validate",
  "authorization_scope_validate",
  "context_envelope_validate",
  "http_body_digest",
  "nonce_consume",
  "replay_consume",
  "request_binding_build",
  "raw_envelope_digest",
  "request_binding_validate",
  "resource_facts_validate",
  "scope_attenuate",
  "semantic_headers_digest",
]);

class ContextTrust {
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
    return structuredClone(key);
  }
}

class AsyncContextTrust {
  constructor(value) {
    assert.equal(value.test_only, true);
    assert.match(value.warning, /not a production TrustBundle/);
    this.value = value;
  }

  getAsyncContextRecordKey(kid, context) {
    assert.equal(context.workloadId, this.value.workload_id);
    const key = this.value.keys[kid];
    assert.ok(key);
    return structuredClone(key);
  }
}

function digest(bytes) {
  return "sha256:" + createHash("sha256").update(bytes).digest("hex");
}

function readVectors(catalogPathname, vectorPathname) {
  const catalogBytes = readFileSync(catalogPathname);
  const catalog = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(catalogBytes));
  assert.deepEqual(catalog.machine_identity, generatedCatalog.machine_identity);
  assert.deepEqual(catalog.generation_profile, generatedCatalog.generation_profile);
  const vectorPath = path.resolve(vectorPathname);
  const matches = catalog.artifacts.filter(
    (artifact) => artifact.kind === "vectors"
      && typeof artifact.path === "string"
      && path.resolve(path.dirname(path.resolve(catalogPathname)), artifact.path) === vectorPath,
  );
  assert.equal(matches.length, 1, "context vector must be a unique catalog artifact");
  const vectorBytes = readFileSync(vectorPath);
  assert.equal(matches[0].sha256, digest(vectorBytes));
  const document = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(vectorBytes));
  assert.deepEqual(document.machine_identity, generatedCatalog.machine_identity);
  assert.deepEqual(document.generation_profile, generatedCatalog.generation_profile);
  assert.equal(document.source_id, matches[0].source_id);
  assert.ok(document.vectors.every((vector) => contextOperations.has(vector.operation)));
  return document;
}

function parseProbeArguments(argv) {
  if (argv.length !== 4) throw new Error("usage: context-envelope.mjs --catalog <path> --vector <path>");
  const values = new Map();
  for (let index = 0; index < argv.length; index += 2) {
    const flag = argv[index];
    const value = argv[index + 1];
    if ((flag !== "--catalog" && flag !== "--vector") || value === undefined || values.has(flag)) {
      throw new Error("usage: context-envelope.mjs --catalog <path> --vector <path>");
    }
    values.set(flag, value);
  }
  const catalog = values.get("--catalog");
  const vector = values.get("--vector");
  if (catalog === undefined || vector === undefined) {
    throw new Error("usage: context-envelope.mjs --catalog <path> --vector <path>");
  }
  return { catalog, vector };
}

function runProbe(argv) {
  const args = parseProbeArguments(argv);
  const document = readVectors(args.catalog, args.vector);
  const results = runVectorDocument(document);
  process.stdout.write(new TextDecoder().decode(canonicalize(results)) + "\n");
}

function runExample() {
  const document = JSON.parse(readFileSync(
    path.join(repositoryRoot, "contract/generated/vectors/context-envelope.json"),
    "utf8",
  ));
  const vectors = new Map(document.vectors.map((vector) => [vector.vector_id, vector]));
  const input = (id) => {
    const vector = vectors.get(id);
    assert.ok(vector, "missing vector: " + id);
    return structuredClone(vector.input);
  };

  const envelopeInput = input("context.envelope.accept");
  const verified = verifyContextEnvelope(envelopeInput.jws, {
    trustView: new ContextTrust(envelopeInput.test_only_trust),
    effectiveAction: envelopeInput.effective_action,
    resourceDescriptor: envelopeInput.resource_descriptor,
    declaredFields: envelopeInput.declared_fields,
    expectedIssuer: envelopeInput.expected_issuer,
    expectedWorkloadId: envelopeInput.expected_workload_id,
    expectedAudience: envelopeInput.expected_audience,
    effectiveNow: new Date(envelopeInput.effective_now),
    expectedResourceInstanceDigest: envelopeInput.expected_resource_instance_digest,
  });

  const bindingInput = input("context.request-binding.body.accept");
  const body = HttpBody.create(
    Buffer.from(bindingInput.raw_base64, "base64"),
    bindingInput.content_type,
  );
  const request = {
    method: bindingInput.method,
    uri: bindingInput.uri,
    body,
    semanticHeaders: bindingInput.semantic_headers,
    operationDigest: bindingInput.operation_digest,
  };
  const binding = buildRequestBinding(request);
  verifyRequestBinding(binding, request);

  const store = new InMemoryReplayStore();
  const guard = new ReplayGuard(store);
  const consumed = guard.consume(verified, { effectiveNow: new Date(envelopeInput.effective_now) });
  assert.equal(consumed?.jti, "context-request-one");
  assert.throws(
    () => guard.consume(verified, { effectiveNow: new Date(envelopeInput.effective_now) }),
    (error) => error instanceof ContractError && error.error_code === "integrity_error",
  );

  const asyncInput = input("context.async-context.accept");
  const asyncOptions = {
    trustView: new AsyncContextTrust(asyncInput.test_only_trust),
    effectiveAction: asyncInput.effective_action,
    resourceDescriptor: asyncInput.resource_descriptor,
    declaredFields: asyncInput.declared_fields,
    expectedOriginalWorkloadId: asyncInput.expected_original_workload_id,
    effectiveNow: new Date(asyncInput.effective_now),
    expectedResourceInstanceDigest: asyncInput.expected_resource_instance_digest,
  };
  const restored = restoreAsyncContextRecord(asyncInput.value, {
    ...asyncOptions,
    currentActor: asyncInput.current_actor,
  });
  const resigned = signAsyncContextRecord(asyncInput.value, {
    privateKeyJwk: {
      kty: "OKP",
      crv: "Ed25519",
      x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
      d: "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A",
    },
    kid: "async-record-test1",
  });
  restoreAsyncContextRecord(resigned, {
    ...asyncOptions,
    currentActor: asyncInput.current_actor,
  });

  console.log(JSON.stringify({
    contract_version: "1.0",
    context: {
      jti: verified.payload.jti,
      scope_digest: verified.scope.digest,
      request_binding_digest: verified.requestBindingDigest,
      raw_envelope_digest: verified.rawEnvelopeDigest,
      verified_kid: verified.verifiedKid,
    },
    request: {
      method: binding.method,
      uri: binding.uri,
      body_digest: binding.body_digest,
      binding_digest: verifyRequestBinding(binding, request),
    },
    replay: {
      store_records: store.records.length,
      retry_rejected: true,
    },
    async_context: {
      record_digest: restored.digest,
      scope_digest: restored.scopeDigest,
      restored_actor_bound: true,
      resigned_signature_count: resigned.record_signatures.length,
    },
  }, null, 2));
}

try {
  const args = process.argv.slice(2);
  if (args.length === 0) runExample();
  else runProbe(args);
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
}
