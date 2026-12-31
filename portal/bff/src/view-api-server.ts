import http from "node:http";
import type { IncomingMessage, Server, ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";

import { ContractError } from "@foundation/sdk-node";

import type { ViewApiConfig } from "./config.js";
import { PortalDatabase } from "./db.js";
import {
  ViewError,
  createViewApiRuntime,
  readViewRequestBody,
  verifyIncomingViewRequest,
} from "./context-verify.js";
import type { IncomingHttpRequest, ViewApiRuntime } from "./context-verify.js";
import { loadPortalMaterialFile, assertStateDir, loadManifestFile } from "./keys.js";
import { loadTrustContext } from "./foundation.js";
import { buildSdkRuntime } from "./runtime-ports.js";
import type { SdkRuntimeBundle } from "./runtime-ports.js";
import {
  HttpError,
  generateRequestId,
  headerValues,
  logEvent,
  validateRequestId,
} from "./security.js";

export interface ViewApiApp {
  readonly config: ViewApiConfig;
  readonly db: PortalDatabase;
  readonly runtime: SdkRuntimeBundle;
  readonly viewRuntime: ViewApiRuntime;
  ready(): Promise<boolean>;
  close(): Promise<void>;
}

export async function createViewApiApp(config: ViewApiConfig): Promise<ViewApiApp> {
  assertStateDir(config.stateDir);
  const manifest = loadManifestFile(config.manifestFile, {
    label: "View API manifest",
    expectedModuleId: config.workloadId,
    expectedWorkloadId: config.workloadId,
    expectedWorkloadIssuer: config.workloadIssuer,
  });
  loadPortalMaterialFile(config.materialFile);
  const db = new PortalDatabase(config.database);
  try {
    const runtime = buildSdkRuntime({
      profile: config.profile,
      serviceId: config.workloadId,
      workloadId: config.workloadId,
      workloadIssuer: config.workloadIssuer,
      workloadKid: config.workloadKid,
      workloadKeyFile: config.workloadKeyFile,
      manifest,
      core: config.core,
      trustDomain: config.trustDomain,
      rootPinFile: config.rootPinFile,
      minTrustRevision: config.minTrustRevision,
      trustEpoch: config.trustEpoch,
      stateDir: config.stateDir,
      db,
      tenantId: config.tenantId,
    });
    const viewRuntime = createViewApiRuntime(config, db, runtime);
    const ready = async (): Promise<boolean> => {
      try {
        const effectiveNow = runtime.clock.now();
        const trust = await loadTrustContext(db, {
          tenantId: config.tenantId,
          trustDomain: config.trustDomain,
          pin: runtime.rootPin,
          minTrustRevision: config.minTrustRevision,
          effectiveNow,
        });
        loadPortalMaterialFile(config.materialFile, { expectedTrustRevision: trust.trustRevision });
        return true;
      } catch {
        return false;
      }
    };
    if (!(await ready())) throw new ViewError(503, "unavailable", "view api trust material is not ready");
    return {
      config,
      db,
      runtime,
      viewRuntime,
      ready,
      close: async () => {
        await db.close();
      },
    };
  } catch (error) {
    await db.close().catch(() => undefined);
    throw error;
  }
}

function requestIdOf(rawHeaders: string[]): string {
  const values = headerValues(rawHeaders, "x-request-id");
  if (values.length !== 1) return generateRequestId();
  return validateRequestId(values[0]) ?? generateRequestId();
}

function sendJson(
  res: ServerResponse,
  status: number,
  body: unknown,
  requestId: string,
  extraHeaders: Record<string, string> = {},
): void {
  const payload = Buffer.from(JSON.stringify(body), "utf8");
  res.statusCode = status;
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Request-Id", requestId);
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Content-Type", "application/json");
  res.setHeader("Content-Length", String(payload.length));
  for (const [name, value] of Object.entries(extraHeaders)) res.setHeader(name, value);
  res.end(payload);
}

export async function handleViewApiRequest(
  app: ViewApiApp,
  req: IncomingMessage,
  res: ServerResponse,
): Promise<void> {
  const started = Date.now();
  const requestId = requestIdOf(req.rawHeaders);
  const method = (req.method ?? "GET").toUpperCase();
  const rawUrl = req.url ?? "/";
  const path = rawUrl.split("?", 1)[0] ?? "/";
  let status = 500;
  let errorCode: string | undefined;
  const viewId: "identity" | "organization" | null = path === "/views/identity"
    ? "identity"
    : path === "/views/organization"
      ? "organization"
      : null;
  try {
    if (viewId === null) throw new ViewError(404, "not_found", "unknown view route");
    let body: Uint8Array;
    try {
      body = await readViewRequestBody(req);
    } catch (error) {
      if (error instanceof HttpError) throw new ViewError(error.status, error.code, error.message);
      throw new ViewError(400, "invalid_request", "request body is invalid");
    }
    const incoming: IncomingHttpRequest = {
      method,
      url: rawUrl,
      rawHeaders: req.rawHeaders,
      body,
    };
    const result = await verifyIncomingViewRequest(app.viewRuntime, incoming, viewId);
    status = 200;
    sendJson(res, 200, { view: result.view }, result.requestId);
  } catch (error) {
    let viewError: ViewError;
    if (error instanceof ViewError) {
      viewError = error;
    } else if (error instanceof HttpError) {
      viewError = new ViewError(error.status, error.code, error.message);
    } else if (error instanceof ContractError) {
      viewError = new ViewError(503, "unavailable", "view verification is unavailable");
    } else {
      viewError = new ViewError(500, "internal", "internal error");
    }
    status = viewError.status;
    errorCode = viewError.code;
    if (!res.headersSent) {
      sendJson(res, status, { error_code: viewError.code, request_id: requestId }, requestId);
    } else {
      res.end();
    }
  } finally {
    logEvent({
      event: "portal.view_api.request",
      request_id: requestId,
      method,
      path,
      status,
      duration_ms: Date.now() - started,
      ...(errorCode === undefined ? {} : { error_code: errorCode }),
    });
  }
}

export interface RunningViewApiServer {
  readonly server: Server;
  readonly app: ViewApiApp;
  readonly port: number;
  readonly url: string;
  close(): Promise<void>;
}

export async function startViewApiServer(
  config: ViewApiConfig,
  options: { readonly port?: number } = {},
): Promise<RunningViewApiServer> {
  const app = await createViewApiApp(config);
  const server = http.createServer((request, response) => {
    void handleViewApiRequest(app, request, response);
  });
  const port = options.port ?? config.bindPort;
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, config.bindHost, () => resolve());
  });
  const address = server.address() as AddressInfo;
  const url = `http://${config.bindHost}:${address.port}`;
  return {
    server,
    app,
    port: address.port,
    url,
    close: async () => {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await app.close();
    },
  };
}
