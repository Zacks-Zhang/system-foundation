#!/usr/bin/env node
import { realpathSync } from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { startBffServer } from "./bff-server.js";
import { loadBffConfig, loadViewApiConfig } from "./config.js";
import { PortalDatabase } from "./db.js";
import { loadClientSecretFile } from "./keys.js";
import { runRevokePending } from "./maintenance.js";
import { startViewApiServer } from "./view-api-server.js";

function usage(): number {
  process.stderr.write(`${JSON.stringify({ status: "error", error: "usage" })}\n`);
  return 2;
}

function emit(payload: Record<string, unknown>): void {
  process.stdout.write(`${JSON.stringify(payload)}\n`);
}

function parseLimit(args: string[]): number {
  let limit = 100;
  let seenOnce = false;
  for (let index = 0; index < args.length; index += 1) {
    const argument = args[index]!;
    if (argument === "--once") {
      seenOnce = true;
      continue;
    }
    if (argument === "--limit") {
      const value = args[index + 1];
      if (value === undefined || !/^[1-9][0-9]{0,3}$/.test(value)) throw new Error("invalid --limit value");
      limit = Number(value);
      if (limit < 1 || limit > 1000) throw new Error("invalid --limit value");
      index += 1;
      continue;
    }
    throw new Error("unknown maintenance argument");
  }
  if (!seenOnce) throw new Error("--once is required");
  return limit;
}

async function runViewApiServe(): Promise<number> {
  try {
    const config = loadViewApiConfig(process.env);
    const running = await startViewApiServer(config);
    emit({ status: "listening", service: "portal-view-api", host: config.bindHost, port: running.port });
    const shutdown = async (): Promise<void> => {
      await running.close();
      process.exit(0);
    };
    process.once("SIGINT", () => void shutdown());
    process.once("SIGTERM", () => void shutdown());
    return -1;
  } catch (error) {
    process.stderr.write(`${JSON.stringify({ status: "error", error: "startup_failed" })}\n`);
    void error;
    return 1;
  }
}

async function runBffServe(): Promise<number> {
  try {
    const config = loadBffConfig(process.env);
    const running = await startBffServer(config);
    emit({ status: "listening", service: "portal-bff", host: config.httpHost, port: running.port });
    const shutdown = async (): Promise<void> => {
      await running.close();
      process.exit(0);
    };
    process.once("SIGINT", () => void shutdown());
    process.once("SIGTERM", () => void shutdown());
    return -1;
  } catch (error) {
    const message = error instanceof Error ? error.message : "";
    const configurationError = message.startsWith("configuration_error:");
    process.stderr.write(`${JSON.stringify({ status: "error", error: configurationError ? "configuration_error" : "startup_failed" })}\n`);
    return configurationError ? 2 : 1;
  }
}

async function runMaintenanceRevokePending(args: string[]): Promise<number> {
  let limit: number;
  try {
    limit = parseLimit(args);
  } catch {
    return usage();
  }
  let config;
  try {
    config = loadBffConfig(process.env);
  } catch {
    process.stderr.write(`${JSON.stringify({ status: "error", error: "configuration_error" })}\n`);
    return 2;
  }
  const db = new PortalDatabase(config.database);
  try {
    const clientSecret = loadClientSecretFile(config.oidc.clientSecretFile);
    const summary = await runRevokePending({ config, db, clientSecret }, { limit });
    emit({ status: "ok", operation: "revoke-pending", ...summary });
    return 0;
  } catch {
    process.stderr.write(`${JSON.stringify({ status: "error", error: "maintenance_failed" })}\n`);
    return 1;
  } finally {
    await db.close().catch(() => undefined);
  }
}

export async function main(argv: string[], programName = path.basename(process.argv[1] ?? "portal-bff")): Promise<number> {
  if (programName === "portal-view-api") {
    if (argv.length === 0 || (argv.length === 1 && argv[0] === "serve")) return runViewApiServe();
    return usage();
  }
  if (argv.length === 0) return usage();
  if (argv[0] === "serve" && argv.length === 1) return runBffServe();
  if (argv[0] === "view-api" && argv.length === 2 && argv[1] === "serve") return runViewApiServe();
  if (argv[0] === "maintenance" && argv[1] === "revoke-pending") return runMaintenanceRevokePending(argv.slice(2));
  return usage();
}

function invokedDirectly(): boolean {
  const entry = process.argv[1];
  if (entry === undefined) return false;
  try {
    return realpathSync(entry) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (invokedDirectly()) {
  void main(process.argv.slice(2)).then((code) => {
    if (code >= 0) process.exitCode = code;
  });
}
