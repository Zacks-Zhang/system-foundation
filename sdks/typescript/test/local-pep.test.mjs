import assert from "node:assert/strict";
import childProcess from "node:child_process";
import { readFileSync } from "node:fs";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  ContractError,
  DECISION_INPUT_SCHEMA,
  evaluateLocalPepDecision,
  validateLocalPepBundleBindings,
} from "../dist/index.js";

const repositoryRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
const vectorPath = path.join(repositoryRoot, "conformance/local_pep/vectors/decisions.json");
const document = JSON.parse(readFileSync(vectorPath, "utf8"));

const RESULT_FIELDS = [
  "approval_required",
  "data_scopes",
  "decision",
  "effective_category",
  "effective_deadline",
  "field_projection",
  "freshness_bound_ms",
  "matched_rule_ids",
  "reason_code",
  "valid_until",
];

function run(vector) {
  try {
    return { result: evaluateLocalPepDecision(vector.input) };
  } catch (error) {
    assert.ok(error instanceof ContractError, `expected ContractError, got ${error}`);
    return { errorCode: String(error.error_code) };
  }
}

test("the decisions vector suite is explicit, closed and test-only", () => {
  assert.equal(document.source_id, "conformance.local_pep.decisions.v1");
  assert.equal(document.test_only, true);
  assert.equal(document.production_trust_bundle, "UNCOVERED");
  assert.ok(document.vectors.length >= 24);
  const ids = new Set(document.vectors.map((vector) => vector.vector_id));
  assert.equal(ids.size, document.vectors.length);
  for (const vector of document.vectors) {
    assert.equal(vector.input.schema, DECISION_INPUT_SCHEMA);
    assert.ok(Object.hasOwn(vector, "expected"));
  }
});

test("sdk-core matches every language-neutral LocalPep decision vector exactly", (context) => {
  context.mock.method(performance, "now", () => 0);
  for (const vector of document.vectors) {
    const outcome = run(vector);
    if (Object.hasOwn(vector.expected, "error_code")) {
      assert.equal(outcome.errorCode, vector.expected.error_code, vector.vector_id);
      assert.equal(outcome.result, undefined, vector.vector_id);
    } else {
      assert.equal(outcome.errorCode, undefined, vector.vector_id);
      assert.deepEqual(
        Object.keys(outcome.result).sort(),
        RESULT_FIELDS,
        vector.vector_id,
      );
      for (const [field, value] of Object.entries(vector.expected)) {
        assert.deepEqual(outcome.result[field], value, `${vector.vector_id}:${field}`);
      }
    }
  }
});

test("the evaluator is deterministic and never mutates its input", (context) => {
  context.mock.method(performance, "now", () => 0);
  for (const vector of document.vectors) {
    const snapshot = structuredClone(vector.input);
    const first = run({ input: structuredClone(vector.input) });
    const second = run({ input: structuredClone(vector.input) });
    assert.deepEqual(first, second, vector.vector_id);
    assert.deepEqual(vector.input, snapshot, vector.vector_id);
    if (first.result !== undefined) {
      const firstJson = JSON.stringify(first.result);
      const secondJson = JSON.stringify(run({ input: structuredClone(vector.input) }).result);
      assert.equal(firstJson, secondJson, vector.vector_id);
    }
  }
});

test("the evaluator performs zero filesystem, network or process side effects", (context) => {
  context.mock.method(performance, "now", () => 0);
  const calls = [];
  const forbid = (kind) => () => {
    calls.push(kind);
    throw new Error(`forbidden side effect: ${kind}`);
  };
  const targets = [
    [fs, ["writeFileSync", "writeFile", "appendFileSync", "appendFile", "rmSync", "rm", "unlinkSync", "unlink", "mkdirSync", "mkdir", "renameSync", "copyFileSync", "createWriteStream"], "filesystem"],
    [net, ["connect", "createConnection"], "network"],
    [net.Socket.prototype, ["write", "connect"], "network"],
    [http, ["request", "get"], "network"],
    [https, ["request", "get"], "network"],
    [childProcess, ["spawn", "spawnSync", "exec", "execSync", "execFile", "execFileSync", "fork"], "process"],
  ];
  for (const [target, methods, kind] of targets) {
    for (const method of methods) context.mock.method(target, method, forbid(`${kind}.${method}`));
  }
  for (const vector of document.vectors) run(vector);
  assert.deepEqual(calls, []);
});

test("validateLocalPepBundleBindings mirrors the frozen acceptance-time type binding", (context) => {
  context.mock.method(performance, "now", () => 0);
  const multi = document.vectors.find(
    (vector) => vector.vector_id === "decision.accept.multi-resource-document-allow",
  );
  assert.ok(multi);
  const readAction = "urn:omni:action:acme.docs:read";
  const folderAction = "urn:omni:action:acme.docs:list-folders";
  assert.doesNotThrow(() => validateLocalPepBundleBindings(multi.input.bundle, multi.input.type_map, readAction));
  assert.doesNotThrow(() => validateLocalPepBundleBindings(multi.input.bundle, multi.input.type_map, folderAction));
  assert.throws(
    () => validateLocalPepBundleBindings(multi.input.bundle, multi.input.type_map, "urn:omni:action:acme.docs:missing"),
    (error) => error instanceof ContractError && error.error_code === "integrity_error",
  );
  const actionOnlyMap = {
    document_id: "STRING",
    owner_id: "STRING",
    tags: "STRING_SET",
    risk_score: "NUMBER",
  };
  assert.throws(
    () => validateLocalPepBundleBindings(multi.input.bundle, actionOnlyMap, readAction),
    (error) => error instanceof ContractError && error.error_code === "invalid_request",
  );
  const mismatched = structuredClone(multi.input.bundle);
  mismatched.rules.find((rule) => rule.rule_id === "rule_folder").conditions = {
    op: "EQ",
    args: [
      { kind: "ATTR", source: "RESOURCE_ATTRIBUTE", name: "folder_id" },
      { kind: "LITERAL", type: "NUMBER", value: 1 },
    ],
  };
  assert.throws(
    () => validateLocalPepBundleBindings(mismatched, multi.input.type_map, folderAction),
    (error) => error instanceof ContractError && error.error_code === "invalid_request",
  );
});

test("the built evaluator module stays free of Node APIs and keeps the policy closure", () => {
  const source = readFileSync(path.join(repositoryRoot, "sdks/typescript/dist/local-pep.js"), "utf8");
  assert.doesNotMatch(source, /node:(?:fs|child_process|net|http|https|tls|dgram|dns)/);
  assert.doesNotMatch(source, /require\(/);
  assert.doesNotMatch(source, /test_only|contract\/generated/);
});
