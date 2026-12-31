import { ContractError } from "@foundation/sdk-core";
import type { VerifiedContext } from "@foundation/sdk-core";
import {
  Cancellation,
  ContextFactory,
  ContextVerifyExpectation,
  Deadline,
  PortBinding,
  ReplayDisposition,
  ReplayGuard,
  VerifiedContextMaterial,
} from "@foundation/sdk-node";

import type { ViewApiConfig } from "./config.js";
import { PortalDatabase } from "./db.js";
import { buildVerifiedContextMaterial, loadPortalMaterialFile } from "./keys.js";
import { loadTrustContext } from "./foundation.js";
import type { SdkRuntimeBundle } from "./runtime-ports.js";
import { HttpBody, buildRequestBinding, requestBindingDigest, verifyRequestBinding } from "@foundation/sdk-core";
import {
  generateRequestId,
  headerValues,
  isJsonContentType,
  parseStrictJson,
  readLimitedBody,
  resolveRequestId,
  validateRequestId,
} from "./security.js";
import { PgReplayStore } from "./store.js";

export class ViewError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message = code) {
    super(message);
    this.name = "ViewError";
    this.status = status;
    this.code = code;
  }
}

export interface ViewApiRuntime {
  readonly config: ViewApiConfig;
  readonly db: PortalDatabase;
  readonly runtime: SdkRuntimeBundle;
  readonly replayStore: PgReplayStore;
  readonly replayGuard: ReplayGuard;
  readonly contextFactory: ContextFactory;
}

export function createViewApiRuntime(
  config: ViewApiConfig,
  db: PortalDatabase,
  runtime: SdkRuntimeBundle,
): ViewApiRuntime {
  const binding = new PortBinding(config.trustDomain, config.workloadId, config.workloadId);
  if (!runtime.binding.equals(binding)) {
    throw new ViewError(500, "internal", "view api runtime binding mismatch");
  }
  const replayStore = runtime.replayStore;
  const replayGuard = new ReplayGuard(replayStore, { binding: runtime.binding, clock: runtime.clock });
  const contextFactory = new ContextFactory({
    config: runtime.config,
    signingKey: runtime.signingKey,
    materialSource: {
      currentMaterial: (): VerifiedContextMaterial => {
        throw new ViewError(500, "internal", "view api never signs contexts");
      },
    },
  });
  return { config, db, runtime, replayStore, replayGuard, contextFactory };
}

export interface IncomingHttpRequest {
  readonly method: string;
  readonly url: string;
  readonly rawHeaders: string[];
  readonly body: Uint8Array;
}

export interface VerifyViewResult {
  readonly view: Record<string, unknown>;
  readonly requestId: string;
  readonly jti: string;
}

const ALLOWED_SEMANTIC_HEADERS = new Set([
  "accept",
  "content-type",
  "idempotency-key",
  "if-match",
  "if-none-match",
  "mcp-protocol-version",
]);
const FORBIDDEN_SENSITIVE_HEADERS = new Set(["authorization", "proxy-authorization", "cookie", "set-cookie"]);

function singleHeader(rawHeaders: string[], name: string, required: boolean): string | null {
  const values = headerValues(rawHeaders, name);
  if (values.length === 0) {
    if (required) throw new ViewError(401, "context_invalid", `missing ${name} header`);
    return null;
  }
  if (values.length > 1) throw new ViewError(401, "context_invalid", `duplicate ${name} header`);
  const value = values[0]!;
  if (value.length === 0 || value.length > 16_384) throw new ViewError(401, "context_invalid", `${name} header is invalid`);
  return value;
}

function semanticHeadersFrom(rawHeaders: string[]): Record<string, string[]> {
  const result: Record<string, string[]> = {};
  for (let index = 0; index < rawHeaders.length; index += 2) {
    const name = (rawHeaders[index] ?? "").toLowerCase();
    const value = rawHeaders[index + 1] ?? "";
    if (FORBIDDEN_SENSITIVE_HEADERS.has(name)) {
      throw new ViewError(401, "context_invalid", "credential headers are not accepted by the view api");
    }
    if (!ALLOWED_SEMANTIC_HEADERS.has(name)) continue;
    const values = result[name] ?? [];
    values.push(value);
    result[name] = values;
  }
  return result;
}

function mapContractError(error: unknown, stage: "verify" | "replay" | "binding"): ViewError {
  if (!(error instanceof ContractError)) return new ViewError(500, "internal", "unexpected verification failure");
  const code = String(error.error_code);
  if (stage === "replay") {
    if (code === "replay_detected") return new ViewError(409, "replay_detected", "context envelope was already consumed");
    if (code === "replay_conflict") return new ViewError(409, "replay_conflict", "context envelope binding conflicts");
    if (code === "forbidden") return new ViewError(403, "forbidden", "context envelope is not usable");
    if (code === "unauthenticated") return new ViewError(401, "context_invalid", "context envelope is not usable");
    return new ViewError(503, "unavailable", "replay store is unavailable");
  }
  if (stage === "binding") return new ViewError(401, "context_mismatch", "request binding differs from the signed context");
  if (code === "forbidden") return new ViewError(403, "forbidden", "context envelope is forbidden");
  return new ViewError(401, "context_invalid", "context envelope verification failed");
}

export async function verifyIncomingViewRequest(
  runtime: ViewApiRuntime,
  request: IncomingHttpRequest,
  viewId: "identity" | "organization",
): Promise<VerifyViewResult> {
  const config = runtime.config;
  const requestId = resolveOptionalRequestId(request.rawHeaders);
  if (request.method !== "GET") throw new ViewError(405, "method_not_allowed", "only GET is supported");
  const path = request.url.split("?", 1)[0] ?? "";
  if (path !== `/views/${viewId}`) throw new ViewError(404, "not_found", "unknown view route");
  if (!request.url.startsWith(`/views/${viewId}`)) throw new ViewError(404, "not_found", "unknown view route");

  if (headerValues(request.rawHeaders, "omni-foundation-context").length === 0) {
    throw new ViewError(401, "context_missing", "context header is required");
  }
  const envelope = singleHeader(request.rawHeaders, "omni-foundation-context", true);
  if (envelope === null) throw new ViewError(401, "context_missing", "context header is required");
  const contextId = singleHeader(request.rawHeaders, "omni-foundation-context-id", false);
  const traceparentHeader = singleHeader(request.rawHeaders, "traceparent", false);
  if (traceparentHeader === null) throw new ViewError(401, "context_invalid", "traceparent header is required");
  const semanticHeaders = semanticHeadersFrom(request.rawHeaders);
  const contentTypeHeader = (rawHeaders: string[]): string | null => {
    const values = headerValues(rawHeaders, "content-type");
    if (values.length === 0) return null;
    if (values.length > 1) throw new ViewError(401, "context_invalid", "duplicate content-type header");
    return values[0]!;
  };
  const contentType = contentTypeHeader(request.rawHeaders);

  const effectiveNow = runtime.runtime.clock.now();
  let material: VerifiedContextMaterial;
  try {
    const trust = await loadTrustContext(runtime.db, {
      tenantId: config.tenantId,
      trustDomain: config.trustDomain,
      pin: runtime.runtime.rootPin,
      minTrustRevision: config.minTrustRevision,
      effectiveNow,
    });
    const loaded = loadPortalMaterialFile(config.materialFile, {
      expectedTrustRevision: trust.trustRevision,
    });
    material = buildVerifiedContextMaterial(loaded, trust.trustBundle, {
      effectiveNow,
      expectedTrustRevision: trust.trustRevision,
    });
  } catch {
    throw new ViewError(503, "unavailable", "trust material is unavailable");
  }
  let verified: VerifiedContext;
  try {
    verified = runtime.contextFactory.verify(
      envelope,
      new ContextVerifyExpectation({
        material,
        expectedIssuer: config.expectedBffIssuer,
        expectedWorkloadId: config.expectedBffWorkloadId,
        expectedAudience: config.audience,
        effectiveNow,
      }),
    );
  } catch (error) {
    throw mapContractError(error, "verify");
  }
  const payload = verified.payload as unknown as Record<string, unknown>;
  const jti = String(payload.jti);
  if (contextId !== null && contextId !== jti) {
    throw new ViewError(401, "context_invalid", "Omni-Foundation-Context-Id does not match the envelope jti");
  }
  if (payload.traceparent !== traceparentHeader) {
    throw new ViewError(401, "context_invalid", "traceparent header differs from the signed envelope");
  }

  let actualBinding: unknown;
  try {
    const body = request.body.length === 0 && contentType === null
      ? HttpBody.create(new Uint8Array(0), null)
      : HttpBody.create(request.body, contentType);
    const scopeValue = verified.scope.value as Record<string, unknown>;
    const operationDigest = String(scopeValue.operation_digest);
    const requestBytes = {
      method: request.method,
      uri: `${config.publicOrigin}${request.url}`,
      body,
      semanticHeaders,
      operationDigest,
    };
    verifyRequestBinding(verified.payload.request_binding, requestBytes);
    actualBinding = buildRequestBinding(requestBytes);
    if (requestBindingDigest(actualBinding) !== verified.requestBindingDigest) {
      throw new ViewError(401, "context_mismatch", "request binding digest differs from the signed context");
    }
  } catch (error) {
    if (error instanceof ViewError) throw error;
    throw mapContractError(error, "binding");
  }

  const deadline = Deadline.fromTimeoutMs(5000, {
    monotonicNowNs: runtime.runtime.clock.monotonic(),
  });
  const cancellation = new Cancellation();
  let receipt;
  try {
    receipt = await runtime.replayGuard.consume(verified, actualBinding, {
      effectiveNow,
      deadline,
      cancellation,
    });
  } catch (error) {
    throw mapContractError(error, "replay");
  }
  if (receipt === null || receipt.jti !== jti) {
    throw new ViewError(503, "unavailable", "LOCAL_READ replay consumption did not produce a receipt");
  }

  const actorContext = verified.actor.value as Record<string, unknown>;
  const principal = actorContext.principal as Record<string, unknown>;
  const execution = actorContext.execution as Record<string, unknown>;
  const sessionRef = execution.session;
  if (typeof sessionRef !== "object" || sessionRef === null || Array.isArray(sessionRef)) {
    throw new ViewError(401, "context_invalid", "execution session reference is missing");
  }
  const session = sessionRef as Record<string, unknown>;
  if (session.state !== "ACTIVE") throw new ViewError(401, "revocation", "session is not active");
  const principalDigest = String(actorContext.principal_digest);
  const executionDigest = String(actorContext.execution_context_digest);
  const tenantId = String(principal.tenant_id);
  const endUser = principal.end_user as Record<string, unknown> | null;
  if (endUser === null || typeof endUser !== "object" || Array.isArray(endUser)) {
    throw new ViewError(401, "context_invalid", "principal end_user is missing");
  }
  const membershipId = String(endUser.membership_id);
  let currentRow: Record<string, unknown> | undefined;
  try {
    currentRow = await runtime.db.withTenantTransaction(
      config.tenantId,
      async (client) => {
        const result = await client.query(
          `SELECT s.state, s.session_epoch::text AS session_epoch, s.not_before, s.valid_until,
                  h.identity_epoch::text AS identity_epoch
             FROM foundation_identity.sessions s
             JOIN foundation_identity.identity_heads h ON h.tenant_id = s.tenant_id
            WHERE s.tenant_id = $1 AND s.session_id = $2`,
          [config.tenantId, String(session.session_id)],
        );
        return result.rows[0] as Record<string, unknown> | undefined;
      },
      { readOnly: true },
    );
  } catch {
    throw new ViewError(503, "unavailable", "session store is unavailable");
  }
  if (currentRow === undefined) throw new ViewError(401, "revocation", "session is unknown");
  const notBefore = currentRow.not_before;
  const validUntil = currentRow.valid_until;
  if (
    currentRow.state !== "ACTIVE"
    || currentRow.session_epoch !== session.session_epoch
    || currentRow.identity_epoch !== execution.identity_epoch
    || !(notBefore instanceof Date)
    || !(validUntil instanceof Date)
    || effectiveNow.getTime() < notBefore.getTime()
    || effectiveNow.getTime() >= validUntil.getTime()
  ) {
    throw new ViewError(401, "revocation", "session is no longer current");
  }

  if (viewId === "identity") {
    const orgUnitIds = Array.isArray(endUser.org_unit_ids) ? [...(endUser.org_unit_ids as string[])] : [];
    return {
      requestId,
      jti,
      view: {
        tenant_id: tenantId,
        caller_id: String(principal.caller_id),
        user_id: String(endUser.user_id),
        membership_id: membershipId,
        org_unit_ids: orgUnitIds,
        principal_digest: principalDigest,
        execution_context_digest: executionDigest,
        session: {
          session_id: String(session.session_id),
          session_epoch: String(session.session_epoch),
          session_revision: String(session.session_revision),
          state: String(session.state),
        },
        identity_revision: String(execution.identity_revision),
        identity_epoch: String(execution.identity_epoch),
      },
    };
  }
  let orgUnits: Record<string, unknown>[];
  try {
    orgUnits = await runtime.db.withTenantTransaction(
      config.tenantId,
      async (client) => {
        const result = await client.query(
          `SELECT m.org_unit_id, o.state, o.revision::text AS revision
             FROM foundation_identity.membership_org_units m
             JOIN foundation_identity.org_units o
               ON o.tenant_id = m.tenant_id AND o.org_unit_id = m.org_unit_id
            WHERE m.tenant_id = $1 AND m.membership_id = $2
            ORDER BY m.org_unit_id`,
          [config.tenantId, membershipId],
        );
        return (result.rows as Record<string, unknown>[]).map((row) => ({
          org_unit_id: String(row.org_unit_id),
          state: String(row.state),
          revision: String(row.revision),
        }));
      },
      { readOnly: true },
    );
  } catch {
    throw new ViewError(503, "unavailable", "organization store is unavailable");
  }
  return {
    requestId,
    jti,
    view: { tenant_id: tenantId, org_units: orgUnits },
  };
}

function resolveOptionalRequestId(rawHeaders: string[]): string {
  const values = headerValues(rawHeaders, "x-request-id");
  if (values.length !== 1) return generateRequestId();
  return validateRequestId(values[0]) ?? generateRequestId();
}

export async function readViewRequestBody(
  stream: AsyncIterable<Uint8Array | string>,
): Promise<Uint8Array> {
  return readLimitedBody(stream, 16 * 1024);
}

export { parseStrictJson, isJsonContentType, resolveRequestId };
