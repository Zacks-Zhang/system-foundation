import assert from "node:assert/strict";
import { execFile } from "node:child_process";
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

import { catalogPath, packageRoot, repositoryRoot } from "./helpers.mjs";
import {
  generatedCatalog,
  registrationFactsSchema,
} from "../dist/_generated/index.js";

const execute = promisify(execFile);

test("RegistrationFacts types come from the closed four-state catalog schema", () => {
  assert.equal(generatedCatalog.contract_version, "1.0");
  assert.equal(generatedCatalog.reader_minor, 0);
  assert.deepEqual(generatedCatalog.features, ["approval-grant-v1", "resource-instance-digest-v1"]);
  assert.equal(generatedCatalog.registration_facts_digest_domain, "omni.foundation.registration-facts.v1");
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
