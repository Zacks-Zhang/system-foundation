import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import {
  cp,
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  rm,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { promisify } from "node:util";

import { Ajv2020 } from "ajv/dist/2020.js";
import addFormatsModule from "ajv-formats";

import { catalogPath, packageRoot, repositoryRoot } from "./helpers.mjs";
import {
  commonTypesSchema,
  generatedCatalog,
  policyOperationStageAllowlist,
  policyOperations,
  registrationFactsSchema,
  removedPolicyOperations,
  schemasByPath,
  schemasByTitle,
  sourceDigests,
} from "../dist/_generated/index.js";

const execute = promisify(execFile);

test("generated schemas cover the complete catalog and preserve RegistrationFacts", () => {
  const schemaPaths = generatedCatalog.artifacts
    .filter((artifact) => artifact.kind === "json-schema")
    .map((artifact) => artifact.path)
    .sort();
  assert.equal(schemaPaths.length, 109);
  assert.deepEqual(Object.keys(schemasByPath).sort(), schemaPaths);
  assert.equal(Object.keys(schemasByTitle).length, 109);
  assert.equal(schemasByTitle.Manifest.title, "Manifest");
  assert.equal(schemasByTitle.ManifestSet.title, "ManifestSet");
  assert.equal(schemasByTitle.EffectiveActionDescriptor.title, "EffectiveActionDescriptor");
  assert.equal(schemasByTitle.PrincipalContext.title, "PrincipalContext");
  assert.equal(schemasByTitle.ExecutionContext.title, "ExecutionContext");
  assert.equal(schemasByTitle.ActorContext.title, "ActorContext");
  assert.equal(schemasByTitle.ActorAssertion.title, "ActorAssertion");
  assert.equal(schemasByTitle.DelegationGrant.title, "DelegationGrant");
  assert.equal(schemasByTitle.ContextEnvelope.title, "ContextEnvelope");
  assert.equal(schemasByTitle.AuthorizationScope.title, "AuthorizationScope");
  assert.equal(schemasByTitle.RequestBinding.title, "RequestBinding");
  assert.equal(schemasByTitle.AsyncContextRecord.title, "AsyncContextRecord");
  assert.equal(generatedCatalog.contract_version, "1.0");
  assert.equal(generatedCatalog.reader_minor, 0);
  assert.equal(Object.hasOwn(generatedCatalog, "catalog_digest"), false);
  assert.equal(Object.hasOwn(generatedCatalog.source, "sha256"), false);
  assert.equal(generatedCatalog.machine_identity.algorithm, "omni.foundation.catalog-machine-identity.v1");
  assert.match(generatedCatalog.machine_identity.digest, /^sha256:[0-9a-f]{64}$/);
  assert.deepEqual(sourceDigests.machineIdentity, generatedCatalog.machine_identity);
  assert.deepEqual(sourceDigests.generationProfile, generatedCatalog.generation_profile);
  assert.equal(sourceDigests.generatorVersion, "0.6.0");
  assert.deepEqual(generatedCatalog.features, [
    "approval-grant-v1",
    "policy-ast-v1",
    "policy-rbac-v1",
    "resource-attributes-v1",
    "resource-instance-digest-v1",
  ]);
  assert.equal(generatedCatalog.registration_facts_digest_domain, "omni.foundation.registration-facts.v1");
  assert.equal(generatedCatalog.principal_context_digest_domain, "omni.foundation.principal-context.v1");
  assert.equal(generatedCatalog.execution_context_digest_domain, "omni.foundation.execution-context.v1");
  assert.equal(generatedCatalog.actor_assertion_digest_domain, "omni.foundation.actor-assertion.v1");
  assert.equal(generatedCatalog.delegation_chain_digest_domain, "omni.foundation.delegation-chain.v1");
  assert.deepEqual(schemasByTitle.PrincipalContext.properties.actor_kind.enum, [
    "CALLER_ONLY",
    "END_USER",
  ]);
  assert.equal(registrationFactsSchema.additionalProperties, false);
  assert.deepEqual(Object.keys(registrationFactsSchema.properties).sort(), ["manifest", "workload"]);
  assert.equal(Object.hasOwn(registrationFactsSchema.properties, "microfrontends"), false);
  assert.deepEqual(registrationFactsSchema.properties.manifest.properties.state.enum, [
    "ACCEPTED",
    "ACTIVE",
    "DISABLED",
    "REVOKED",
  ]);
  assert.deepEqual(registrationFactsSchema.properties.workload.properties.state.enum, [
    "ACTIVE",
    "DISABLED",
    "REVOKED",
  ]);
  assert.equal(registrationFactsSchema.properties.manifest.additionalProperties, false);
  assert.equal(registrationFactsSchema.properties.workload.additionalProperties, false);
  assert.equal(policyOperations.length, 18);
  assert.equal(new Set(policyOperations.map((value) => value.operation)).size, 18);
  assert.deepEqual(policyOperationStageAllowlist, []);
  assert.deepEqual(removedPolicyOperations.map((value) => value.operation), ["policy_bundle_validate"]);
  assert.equal(policyOperations.some((value) => value.operation === "policy_bundle_validate"), false);
  assert.ok(policyOperations.every((value) => value.implemented_in_stage.startsWith("S05-")));
});

test("generated CommonTypes time schema rejects year zero and requires millisecond UTC bytes", () => {
  const ajv = new Ajv2020({ strict: true, validateFormats: true });
  const addFormats = addFormatsModule.default;
  addFormats(ajv);
  const validateTime = ajv.compile(commonTypesSchema.$defs.time);
  assert.equal(validateTime("2024-02-29T10:00:00.000Z"), true);
  assert.equal(validateTime("0000-01-01T00:00:00.000Z"), false);
  assert.equal(validateTime("2026-11-23T10:00:00Z"), false);
  assert.equal(validateTime("2026-11-23T10:00:00.0000Z"), false);
});

test("OpenAPI components are self-contained without root $id fields", async () => {
  const catalogBytes = await readFile(catalogPath);
  assert.equal(
    sourceDigests.catalog.sha256,
    `sha256:${createHash("sha256").update(catalogBytes).digest("hex")}`,
  );
  const artifact = generatedCatalog.artifacts.find((candidate) => candidate.kind === "openapi");
  const identityArtifact = generatedCatalog.artifacts.find(
    (candidate) => candidate.path === "vectors/identity-context.json",
  );
  assert.ok(artifact);
  assert.ok(identityArtifact);
  const artifactBytes = await readFile(path.join(repositoryRoot, "contract/generated", artifact.path));
  const identityArtifactBytes = await readFile(path.join(repositoryRoot, "contract/generated", identityArtifact.path));
  assert.equal(artifact.sha256, `sha256:${createHash("sha256").update(artifactBytes).digest("hex")}`);
  assert.equal(identityArtifact.sha256, `sha256:${createHash("sha256").update(identityArtifactBytes).digest("hex")}`);
  const document = JSON.parse(await readFile(
    path.join(repositoryRoot, "contract/generated", artifact.path),
    "utf8",
  ));
  const components = document.components.schemas;
  assert.equal(Object.keys(components).length, 109);
  assert.equal(Object.values(components).filter((schema) => Object.hasOwn(schema, "$defs")).length, 98);
  assert.equal(Object.values(components).filter((schema) => Object.hasOwn(schema, "$id")).length, 0);
});

test("generator derives new schemas, $defs refs, unions, intersections and bounded maps", async (context) => {
  const { root, isolatedPackage } = await isolatedProject();
  context.after(() => rm(root, { recursive: true, force: true }));
  const catalogPathname = path.join(root, "contract/generated/catalog.json");
  const catalog = JSON.parse(await readFile(catalogPathname, "utf8"));
  const fixture = {
    $schema: "https://json-schema.org/draft/2020-12/schema",
    $defs: {
      Node: {
        additionalProperties: false,
        properties: {
          child: { anyOf: [{ $ref: "#/$defs/Node" }, { type: "null" }] },
          label: { type: "string" },
        },
        required: ["label", "child"],
        type: "object",
      },
    },
    additionalProperties: false,
    properties: {
      bounded: {
        additionalProperties: { type: "number" },
        propertyNames: { pattern: "^[a-z][a-z0-9_]{0,63}$", type: "string" },
        type: "object",
        "x-bounded-map": true,
      },
      exact: { allOf: [{ enum: ["fixed"] }, { type: "string" }] },
      nullable: { type: ["string", "null"] },
      root: { $ref: "#" },
      tree: { $ref: "#/$defs/Node" },
      union: { oneOf: [{ const: "one" }, { const: "two" }] },
    },
    required: ["bounded", "exact", "nullable", "root", "tree", "union"],
    title: "DynamicFixture",
    type: "object",
    "x-generation-profile": catalog.generation_profile,
    "x-machine-identity": catalog.machine_identity,
    "x-contract-version": "1.0",
    "x-source-id": "schema.dynamic-fixture.v1",
  };
  const schemaRelative = "json-schema/dynamic-fixture.json";
  const schemaPathname = path.join(root, "contract/generated", schemaRelative);
  const schemaBytes = Buffer.from(`${JSON.stringify(fixture, null, 2)}\n`);
  await writeFile(schemaPathname, schemaBytes);
  const artifact = {
    contract_version: "1.0",
    kind: "json-schema",
    path: schemaRelative,
    sha256: `sha256:${createHash("sha256").update(schemaBytes).digest("hex")}`,
    source_id: "schema.dynamic-fixture.v1",
  };
  catalog.artifacts.push(artifact);
  await writeFile(catalogPathname, `${JSON.stringify(catalog, null, 2)}\n`);

  const output = path.join(root, "generated");
  await execute(process.execPath, [
    path.join(isolatedPackage, "scripts/generate.mjs"),
    "--catalog",
    catalogPathname,
    "--out",
    output,
  ], { cwd: root });
  const generated = await readFile(path.join(output, "index.ts"), "utf8");
  assert.match(generated, /export type DynamicFixture = \{/);
  assert.match(generated, /export type DynamicFixtureNode = \{/);
  assert.match(generated, /readonly "bounded": Readonly<Record<string, number>>/);
  assert.match(generated, /readonly "union": "one" \| "two"/);
  assert.match(generated, /readonly "nullable": string \| null/);
  assert.match(generated, /"json-schema\/dynamic-fixture\.json": dynamicFixtureSchema/);

  const tsc = path.join(packageRoot, "node_modules/.bin/tsc");
  await writeFile(path.join(root, "tsconfig.json"), JSON.stringify({
    compilerOptions: {
      module: "NodeNext",
      moduleResolution: "NodeNext",
      noEmit: true,
      strict: true,
      target: "ES2022",
    },
    include: [path.join(output, "index.ts")],
  }));
  await execute(tsc, ["--project", path.join(root, "tsconfig.json")], { cwd: root });
});

async function treeBytes(root) {
  const result = {};
  async function visit(directory, prefix = "") {
    const entries = await readdir(directory, { withFileTypes: true });
    entries.sort((left, right) => left.name.localeCompare(right.name));
    for (const entry of entries) {
      const relative = path.join(prefix, entry.name);
      if (entry.isDirectory()) await visit(path.join(directory, entry.name), relative);
      else result[relative] = await readFile(path.join(directory, entry.name));
    }
  }
  await visit(root);
  return result;
}

async function runGenerator(out) {
  await execute(process.execPath, [
    path.join(packageRoot, "scripts/generate.mjs"),
    "--catalog",
    catalogPath,
    "--out",
    out,
  ], { cwd: repositoryRoot });
}

for (const mutation of [
  "legacy-catalog",
  "unknown-profile",
  "identity-mismatch",
  "retired-source-sha256",
  "retired-catalog-keyword-array",
  "retired-schema-keyword",
  "retired-schema-keyword-array",
]) {
  test(`generator rejects ${mutation} without writing output`, async (context) => {
    const { root, isolatedPackage } = await isolatedProject();
    context.after(() => rm(root, { recursive: true, force: true }));
    const catalogPathname = path.join(root, "contract/generated/catalog.json");
    const catalog = JSON.parse(await readFile(catalogPathname, "utf8"));
    if (mutation === "legacy-catalog") {
      catalog.catalog_digest = "sha256:" + "0".repeat(64);
    } else if (mutation === "unknown-profile") {
      catalog.generation_profile.profile_version = "9.9.9";
    } else if (mutation === "identity-mismatch") {
      catalog.machine_identity.digest = "sha256:" + "0".repeat(64);
    } else if (mutation === "retired-source-sha256") {
      catalog.source.sha256 = "sha256:" + "0".repeat(64);
    } else if (mutation === "retired-catalog-keyword-array") {
      catalog.policy_operation_inventory[0]["x-catalog-digest"] = "sha256:" + "0".repeat(64);
    } else {
      const schemaRelative = mutation === "retired-schema-keyword"
        ? "json-schema/workload-registration-descriptor-preimage.json"
        : "json-schema/problem.json";
      const schemaPathname = path.join(root, "contract/generated", schemaRelative);
      const schema = JSON.parse(await readFile(schemaPathname, "utf8"));
      if (mutation === "retired-schema-keyword") {
        schema.properties.schema["x-catalog-digest"] = "sha256:" + "0".repeat(64);
      } else {
        schema.allOf[0].then["x-catalog-digest"] = "sha256:" + "0".repeat(64);
      }
      const schemaBytes = Buffer.from(`${JSON.stringify(schema, null, 2)}\n`);
      await writeFile(schemaPathname, schemaBytes);
      const artifact = catalog.artifacts.find((candidate) => candidate.path === schemaRelative);
      artifact.sha256 = `sha256:${createHash("sha256").update(schemaBytes).digest("hex")}`;
    }
    await writeFile(catalogPathname, `${JSON.stringify(catalog, null, 2)}\n`);
    const output = path.join(root, "output");
    let failure;
    try {
      await execute(process.execPath, [
        path.join(isolatedPackage, "scripts/generate.mjs"),
        "--catalog",
        catalogPathname,
        "--out",
        output,
      ], { cwd: root });
    } catch (error) {
      failure = error;
    }
    assert.ok(failure, `${mutation} unexpectedly generated output`);
    const diagnostic = `${failure.stdout ?? ""}${failure.stderr ?? ""}`;
    assert.match(
      diagnostic,
      mutation === "legacy-catalog"
        ? /retired catalog_digest/
        : mutation === "unknown-profile"
          ? /generation_profile is unknown/
          : mutation === "identity-mismatch"
            ? /x-machine-identity mismatch/
            : mutation === "retired-source-sha256"
              ? /retired source\.sha256/
              : /retired x-catalog-digest schema annotation/,
    );
    await assert.rejects(readFile(path.join(output, "index.ts")));
  });
}

async function isolatedProject() {
  const root = await mkdtemp(path.join(tmpdir(), "foundation-ts-generation-"));
  const isolatedPackage = path.join(root, "sdks/typescript");
  await mkdir(path.join(root, "contract"), { recursive: true });
  await mkdir(path.join(isolatedPackage, "src"), { recursive: true });
  await mkdir(path.join(isolatedPackage, "scripts"), { recursive: true });
  await cp(path.join(repositoryRoot, "contract/generated"), path.join(root, "contract/generated"), {
    recursive: true,
  });
  await cp(path.join(packageRoot, "src/_generated"), path.join(isolatedPackage, "src/_generated"), {
    recursive: true,
  });
  await cp(path.join(packageRoot, "scripts/generate.mjs"), path.join(isolatedPackage, "scripts/generate.mjs"));
  await cp(path.join(packageRoot, "package.json"), path.join(isolatedPackage, "package.json"));
  return { root, isolatedPackage };
}

async function isolatedSnapshot(root) {
  return {
    contract: await treeBytes(path.join(root, "contract/generated")),
    generated: await treeBytes(path.join(root, "sdks/typescript/src/_generated")),
  };
}

test("two real generator runs and checked-in types are byte-identical", async (context) => {
  const temporary = await mkdtemp(path.join(tmpdir(), "foundation-ts-generate-twice-"));
  context.after(() => rm(temporary, { recursive: true, force: true }));
  const first = path.join(temporary, "first");
  const second = path.join(temporary, "second");
  await runGenerator(first);
  await runGenerator(second);
  assert.deepEqual(await treeBytes(first), await treeBytes(second));
  assert.deepEqual(await treeBytes(first), await treeBytes(path.join(packageRoot, "src/_generated")));
});

for (const drift of ["modified", "missing", "extra", "catalog", "schema"]) {
  test(`generate:check really fails for ${drift} drift without rewriting inputs`, async (context) => {
    const { root, isolatedPackage } = await isolatedProject();
    context.after(() => rm(root, { recursive: true, force: true }));
    const generated = path.join(isolatedPackage, "src/_generated");
    const generatedIndex = path.join(generated, "index.ts");
    const isolatedCatalog = path.join(root, "contract/generated/catalog.json");

    if (drift === "modified") await writeFile(generatedIndex, "// hand edit\n", { flag: "a" });
    if (drift === "missing") await rm(generatedIndex);
    if (drift === "extra") await writeFile(path.join(generated, "stale.ts"), "export {}\n");
    if (drift === "catalog") {
      const value = JSON.parse(await readFile(isolatedCatalog, "utf8"));
      value.reader_minor += 1;
      await writeFile(isolatedCatalog, `${JSON.stringify(value, null, 2)}\n`);
    }
    if (drift === "schema") {
      const schemaPath = path.join(
        root,
        "contract/generated/json-schema/workload-registration-descriptor-preimage.json",
      );
      const value = JSON.parse(await readFile(schemaPath, "utf8"));
      value.additionalProperties = true;
      await writeFile(schemaPath, `${JSON.stringify(value, null, 2)}\n`);
    }

    const before = await isolatedSnapshot(root);
    let failure;
    try {
      await execute("npm", ["run", "--silent", "generate:check", "--prefix", isolatedPackage], {
        cwd: root,
      });
    } catch (error) {
      failure = error;
    }
    assert.ok(failure, `${drift} drift unexpectedly passed generate:check`);
    assert.notEqual(failure.code, 0);
    const diagnostic = `${failure.stdout ?? ""}${failure.stderr ?? ""}`;
    if (drift === "schema") assert.match(diagnostic, /schema digest mismatch/);
    else assert.match(diagnostic, /generated output drift/);
    assert.deepEqual(await isolatedSnapshot(root), before, `${drift} check rewrote a source file`);
  });
}
