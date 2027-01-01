import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import {
  cp,
  mkdir,
  mkdtemp,
  readFile,
  realpath,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { promisify } from "node:util";

import { packageRoot } from "./helpers.mjs";

const execute = promisify(execFile);
const vectorFiles = ["manifest.json", "identity-context.json", "context-envelope.json"];

async function createPackageWorkspace() {
  const root = await mkdtemp(path.join(tmpdir(), "foundation-package-gate-"));
  const packageDirectory = path.join(root, "sdks/typescript");
  const vectorDirectory = path.join(root, "contract/generated/vectors");
  await mkdir(path.join(packageDirectory, "scripts"), { recursive: true });
  await mkdir(vectorDirectory, { recursive: true });
  await cp(path.join(packageRoot, "dist"), path.join(packageDirectory, "dist"), { recursive: true });
  for (const name of ["package.json", "README.md", "scripts/check-package.mjs"]) {
    await cp(path.join(packageRoot, name), path.join(packageDirectory, name));
  }
  for (const name of vectorFiles) {
    await cp(
      path.join(packageRoot, "../../contract/generated/vectors", name),
      path.join(vectorDirectory, name),
    );
  }
  return {
    root,
    packageDirectory,
    script: path.join(packageDirectory, "scripts/check-package.mjs"),
  };
}

async function expectPackageCheckFailure(script, cwd, stderrPattern) {
  await assert.rejects(
    execute(process.execPath, [script], { cwd, maxBuffer: 8 * 1024 * 1024 }),
    (error) => {
      assert.equal(error.code, 1);
      assert.match(error.stderr, stderrPattern);
      return true;
    },
  );
}

test("real npm tarball is isolated and passes an empty-directory consumer golden", async () => {
  const { stdout, stderr } = await execute(process.execPath, [
    path.join(packageRoot, "scripts/check-package.mjs"),
  ], {
    cwd: packageRoot,
    maxBuffer: 8 * 1024 * 1024,
  });
  assert.equal(stderr, "");
  const summary = JSON.parse(stdout);
  assert.equal(summary.fileCount, 32);
  assert.ok(summary.files.includes("dist/jws.js"));
  assert.ok(summary.files.includes("dist/jws.d.ts"));
  assert.ok(summary.files.includes("dist/identity-context.js"));
  assert.ok(summary.files.includes("dist/identity-context.d.ts"));
  assert.ok(summary.files.includes("dist/context-envelope.js"));
  assert.ok(summary.files.includes("dist/context-envelope.d.ts"));
  assert.ok(summary.files.includes("dist/manifest.js"));
  assert.ok(summary.files.includes("dist/manifest.d.ts"));
  assert.ok(summary.files.includes("dist/policy.js"));
  assert.ok(summary.files.includes("dist/policy.d.ts"));
  assert.ok(summary.files.includes("dist/local-pep.js"));
  assert.ok(summary.files.includes("dist/local-pep.d.ts"));
  assert.ok(!summary.files.some((file) => /conformance|test-only|fixture|scripts|contract/.test(file)));
  assert.match(summary.integrity, /^sha512-/);
  assert.match(summary.sha256, /^[0-9a-f]{64}$/);
  assert.deepEqual(summary.consumerExecution, {
    mode: "file",
    filename: "isolated-consumer.mjs",
    argvBytes: summary.consumerExecution.argvBytes,
  });
  assert.ok(summary.consumerExecution.argvBytes < 4096);
  assert.equal(summary.isolatedConsumer.status, "PASS");
  assert.equal(summary.isolatedConsumer.payloadBytes, 308);
  assert.equal(summary.isolatedConsumer.signatureGolden, true);
  assert.deepEqual(summary.isolatedConsumer.verifiedKids, ["foundation-registration-test-1"]);
  assert.deepEqual(summary.isolatedConsumer.identity, {
    vectors: 64,
    accepted: 14,
    rejected: 50,
  });
  assert.deepEqual(summary.isolatedConsumer.context, {
    vectors: 58,
    accepted: 16,
    rejected: 42,
  });
  assert.deepEqual(summary.isolatedConsumer.manifest, {
    vectors: 103,
    accepted: 27,
    rejected: 76,
    operation_counts: {
      approval_request_derive: 5,
      effective_action_validate: 11,
      manifest_set_validate: 4,
      manifest_submission: 8,
      manifest_validate: 51,
      namespace_validate: 12,
      urn_validate: 12,
    },
  });
});

test("package gate explicitly rejects the installed runtime-fault entry", async () => {
  const workspace = await createPackageWorkspace();
  try {
    const manifestPath = path.join(workspace.packageDirectory, "package.json");
    const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
    manifest.files.push("dist/test-only-policy-fault.js");
    await writeFile(manifestPath, JSON.stringify(manifest, null, 2) + "\n");

    let script = await readFile(workspace.script, "utf8");
    const oldAllowlist = '  "dist/index.d.ts",\n  "dist/index.js",';
    assert.ok(script.includes(oldAllowlist));
    script = script.replace(
      oldAllowlist,
      '  "dist/index.d.ts",\n  "dist/test-only-policy-fault.js",\n  "dist/index.js",',
    );
    await writeFile(workspace.script, script);

    await expectPackageCheckFailure(
      await realpath(workspace.script),
      workspace.packageDirectory,
      /Missing expected rejection/,
    );
  } finally {
    await rm(workspace.root, { recursive: true, force: true });
  }
});

test("package gate rejects a policy subpath export", async () => {
  const workspace = await createPackageWorkspace();
  try {
    const manifestPath = path.join(workspace.packageDirectory, "package.json");
    const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
    manifest.exports["./policy"] = {
      types: "./dist/policy.d.ts",
      import: "./dist/policy.js",
      default: "./dist/policy.js",
    };
    await writeFile(manifestPath, JSON.stringify(manifest, null, 2) + "\n");

    await expectPackageCheckFailure(
      await realpath(workspace.script),
      workspace.packageDirectory,
      /\.\/policy/,
    );
  } finally {
    await rm(workspace.root, { recursive: true, force: true });
  }
});

test("package gate runs when invoked through an absolute symlink", async () => {
  const workspace = await createPackageWorkspace();
  try {
    await writeFile(
      path.join(workspace.root, "contract/generated/vectors/manifest.json"),
      JSON.stringify({ vectors: [] }) + "\n",
    );
    const linkedScript = path.join(workspace.root, "linked-check-package.mjs");
    await symlink(workspace.script, linkedScript);

    await expectPackageCheckFailure(
      linkedScript,
      workspace.packageDirectory,
      /103/,
    );
  } finally {
    await rm(workspace.root, { recursive: true, force: true });
  }
});
