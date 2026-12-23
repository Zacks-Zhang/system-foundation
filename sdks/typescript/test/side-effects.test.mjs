import assert from "node:assert/strict";
import childProcess from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import test from "node:test";

import { vectors } from "./helpers.mjs";
import { runVector } from "./vector-runner.mjs";

test("all accepted and rejected vectors perform zero pure-function side effects", (context) => {
  // Vector dispatch validates PolicyBundles through a real performance.now deadline.
  // Freeze it in this test so the side-effect audit is independent of host scheduling.
  context.mock.method(performance, "now", () => 0);
  const calls = [];
  const forbid = (kind) => () => {
    calls.push(kind);
    throw new Error(`forbidden side effect: ${kind}`);
  };
  const targets = [
    [fs, [
      "writeFileSync", "writeFile", "appendFileSync", "appendFile", "rmSync", "rm",
      "unlinkSync", "unlink", "mkdirSync", "mkdir", "renameSync", "rename",
      "copyFileSync", "copyFile", "createWriteStream",
    ], "filesystem"],
    [net, ["connect", "createConnection"], "network"],
    [net.Socket.prototype, ["write", "connect"], "network"],
    [http, ["request", "get"], "network"],
    [https, ["request", "get"], "network"],
    [childProcess, ["spawn", "spawnSync", "exec", "execSync", "execFile", "execFileSync", "fork"], "process"],
  ];
  for (const [target, methods, kind] of targets) {
    for (const method of methods) context.mock.method(target, method, forbid(`${kind}.${method}`));
  }

  for (const vector of vectors) runVector(vector);
  assert.deepEqual(calls, []);
});
