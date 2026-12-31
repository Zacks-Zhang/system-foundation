import { randomBytes } from "node:crypto";

import { HttpBody, buildRequestBinding, parseJson, resourceFactsDigest, signActorAssertion, validateAuthorizationScope } from "@foundation/sdk-core";
import type { VerifiedContextMaterial } from "@foundation/sdk-node";
import {
  ActorAssertionCredential,
  ActorAssertionExpectation,
  Cancellation,
  ContextFactory,
  ContractError,
  Deadline,
  IdentityVerifier,
  TrustBundleMaterial,
} from "@foundation/sdk-node";

import type { BffConfig } from "./config.js";
import { PortalDatabase } from "./db.js";
import { buildVerifiedContextMaterial, loadPortalMaterialFile } from "./keys.js";
import type { LoadedPortalMaterial, ProtectedSigningKey } from "./keys.js";
import { loadTrustContext } from "./foundation.js";
import { nodeHttpGet } from "./oidc.js";
import type { SdkRuntimeBundle } from "./runtime-ports.js";
import {
  HttpError,
  OPERATION_DIGEST_DOMAIN,
  PAYLOAD_DIGEST_DOMAIN,
  domainDigestJson,
  generateTraceparent,
  parseStrictJson,
  utcMs,
} from "./security.js";
import type { SessionContext } from "./store.js";

export type PortalViewId = "identity" | "organization";

export const PORTAL_VIEW_ACTION = "urn:omni:action:foundation.portal:view.read";
export const PORTAL_VIEW_RESOURCE_TYPE = "urn:omni:resource:foundation.portal:view";

export interface BffRuntime {
  readonly config: BffConfig;
  readonly db: PortalDatabase;
  readonly runtime: SdkRuntimeBundle;
  readonly verifier: IdentityVerifier;
  readonly actorKey: ProtectedSigningKey;
}

export function portalResourceId(viewId: PortalViewId): string {
  return `portal-view-${viewId}`;
}

export function portalOperationDigest(viewId: PortalViewId): string {
  return domainDigestJson(OPERATION_DIGEST_DOMAIN, {
    action: PORTAL_VIEW_ACTION,
    resource_type: PORTAL_VIEW_RESOURCE_TYPE,
    resource_id: portalResourceId(viewId),
    view_id: viewId,
  });
}

export function portalPayloadDigest(viewId: PortalViewId): string {
  return domainDigestJson(PAYLOAD_DIGEST_DOMAIN, { view_id: viewId });
}

export interface PortalScopeInput {
  readonly viewId: PortalViewId;
  readonly material: VerifiedContextMaterial;
  readonly effectiveNow: Date;
  readonly ttlSeconds: number;
}

export function buildPortalAuthorizationScope(input: PortalScopeInput): Record<string, unknown> {
  const { viewId, material, effectiveNow, ttlSeconds } = input;
  if (!Number.isInteger(ttlSeconds) || ttlSeconds < 1 || ttlSeconds > 120) {
    throw new HttpError(500, "internal", "context ttl is outside bounds");
  }
  const resourceDescriptor = material.resourceDescriptor;
  const resourceAttributeDigest = resourceFactsDigest(
    { resource_id: portalResourceId(viewId), version: "1", attributes: {} },
    { resourceDescriptor },
  );
  const notAfterSeconds = Math.floor(effectiveNow.getTime() / 1000) + ttlSeconds;
  const effectiveCategory = material.effectiveAction.effective_category as string;
  const scope: Record<string, unknown> = {
    schema: "omni.foundation.authorization-scope.v1",
    contract_version: "1.0",
    action: PORTAL_VIEW_ACTION,
    resource: {
      resource_type: PORTAL_VIEW_RESOURCE_TYPE,
      selector: { kind: "COLLECTION", resource_instance_digest: null },
    },
    data_scope: null,
    data_scope_digest: null,
    field_projection: null,
    field_projection_digest: null,
    effective_freshness_class: effectiveCategory,
    approval_required: effectiveCategory === "CRITICAL_APPROVAL",
    not_after: utcMs(new Date(notAfterSeconds * 1000)),
    operation_digest: portalOperationDigest(viewId),
    request_payload_digest: portalPayloadDigest(viewId),
    resource_attribute_digest: resourceAttributeDigest,
    parent_scope_digest: null,
  };
  try {
    validateAuthorizationScope(scope, {
      effectiveAction: material.effectiveAction,
      resourceDescriptor,
      declaredFields: material.declaredFields,
      expectedResourceInstanceDigest: material.expectedResourceInstanceDigest,
    });
  } catch (error) {
    if (error instanceof ContractError) throw new HttpError(503, "unavailable", "portal scope is incompatible with material");
    throw error;
  }
  return scope;
}

export function portalViewUri(baseUrl: string, viewId: PortalViewId): string {
  return `${baseUrl.replace(/\/$/, "")}/views/${viewId}`;
}

export function buildPortalRequestBinding(
  input: { readonly viewId: PortalViewId; readonly viewApiBaseUrl: string; readonly operationDigest: string },
): { readonly binding: Record<string, unknown>; readonly uri: string } {
  const uri = portalViewUri(input.viewApiBaseUrl, input.viewId);
  const binding = buildRequestBinding({
    method: "GET",
    uri,
    body: HttpBody.create(new Uint8Array(0), null),
    semanticHeaders: { accept: ["application/json"] },
    operationDigest: input.operationDigest,
  });
  return { binding: binding as unknown as Record<string, unknown>, uri };
}

export interface PortalMaterialResolution {
  readonly loaded: LoadedPortalMaterial;
  readonly material: VerifiedContextMaterial;
  readonly trustMaterial: TrustBundleMaterial;
  readonly trustRevision: string;
  readonly trustBundle: Record<string, unknown>;
}

export async function resolvePortalMaterial(
  runtime: Pick<BffRuntime, "config" | "db" | "runtime">,
  effectiveNow: Date,
): Promise<PortalMaterialResolution> {
  const config = runtime.config;
  const trust = await loadTrustContext(runtime.db, {
    tenantId: config.foundation.tenantId,
    trustDomain: config.foundation.trustDomain,
    pin: runtime.runtime.rootPin,
    minTrustRevision: config.foundation.minTrustRevision,
    effectiveNow,
  });
  const loaded = loadPortalMaterialFile(config.foundation.materialFile, {
    expectedTrustRevision: trust.trustRevision,
  });
  const material = buildVerifiedContextMaterial(loaded, trust.trustBundle, {
    effectiveNow,
    expectedTrustRevision: trust.trustRevision,
  });
  return {
    loaded,
    material,
    trustMaterial: trust.trustMaterial,
    trustRevision: trust.trustRevision,
    trustBundle: trust.trustBundle,
  };
}

export function buildPortalActorAssertion(input: {
  readonly config: BffConfig;
  readonly session: SessionContext;
  readonly actorKey: ProtectedSigningKey;
  readonly requestId: string;
  readonly effectiveNow: Date;
}): Record<string, unknown> {
  const { config, session, actorKey, requestId, effectiveNow } = input;
  const expiresAt = new Date(effectiveNow.getTime() + config.lifecycle.actorAssertionTtlSeconds * 1000);
  const assertionId = `asrt_${randomBytes(16).toString("hex")}`;
  const body: Record<string, unknown> = {
    schema: "omni.foundation.actor-assertion.v1",
    contract_version: "1.0",
    assertion_id: assertionId,
    issuer: config.foundation.actorIssuer,
    audience: [config.foundation.apiAudience],
    actor: {
      schema: "omni.foundation.assertion-actor-context.v1",
      contract_version: "1.0",
      principal: session.principal,
      execution_facts: {
        schema: "omni.foundation.assertion-execution-facts.v1",
        contract_version: "1.0",
        principal_digest: session.principalDigest,
        session: {
          session_id: session.sessionId,
          session_epoch: session.sessionEpoch,
          session_revision: session.sessionRevision,
          state: "ACTIVE",
        },
        delegation: null,
        identity_revision: session.identityRevision,
        identity_epoch: session.identityEpoch,
        extensions: {},
      },
      principal_digest: session.principalDigest,
    },
    issued_at: utcMs(effectiveNow),
    not_before: utcMs(effectiveNow),
    expires_at: utcMs(expiresAt),
    verification_evidence: {
      method: "BFF_SESSION",
      verified_at: utcMs(effectiveNow),
      issuer: config.oidc.issuer,
      subject_digest: session.subjectDigest,
      key_thumbprint: session.tokenKeyThumbprint,
      source_request_id: requestId,
      evidence_extensions: {},
    },
  };
  try {
    return signActorAssertion(body, {
      privateKeyJwk: actorKey.privateKeyJwk,
      kid: config.foundation.actorKid,
      typ: "omni-foundation-actor-assertion+jws",
    });
  } catch (error) {
    if (error instanceof ContractError) throw new HttpError(503, "unavailable", "actor assertion signing failed");
    throw error;
  }
}

function projectSession(value: unknown): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new HttpError(502, "upstream_failed", "upstream session projection is malformed");
  }
  const session = value as Record<string, unknown>;
  const allowed = ["session_id", "session_epoch", "session_revision", "state"];
  const projected: Record<string, unknown> = {};
  for (const key of allowed) {
    if (typeof session[key] !== "string") throw new HttpError(502, "upstream_failed", "upstream session field is missing");
    projected[key] = session[key];
  }
  return projected;
}

export function projectIdentityView(raw: unknown): Record<string, unknown> {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new HttpError(502, "upstream_failed", "upstream identity view is malformed");
  }
  const view = raw as Record<string, unknown>;
  const strings = [
    "tenant_id",
    "caller_id",
    "user_id",
    "membership_id",
    "principal_digest",
    "execution_context_digest",
    "identity_revision",
    "identity_epoch",
  ];
  const projected: Record<string, unknown> = {};
  for (const key of strings) {
    if (typeof view[key] !== "string") throw new HttpError(502, "upstream_failed", "upstream identity field is missing");
    projected[key] = view[key];
  }
  if (!Array.isArray(view.org_unit_ids) || view.org_unit_ids.some((item) => typeof item !== "string")) {
    throw new HttpError(502, "upstream_failed", "upstream identity org_unit_ids is malformed");
  }
  projected.org_unit_ids = [...(view.org_unit_ids as string[])];
  projected.session = projectSession(view.session);
  return projected;
}

export function projectOrganizationView(raw: unknown): Record<string, unknown> {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new HttpError(502, "upstream_failed", "upstream organization view is malformed");
  }
  const view = raw as Record<string, unknown>;
  if (typeof view.tenant_id !== "string" || !Array.isArray(view.org_units)) {
    throw new HttpError(502, "upstream_failed", "upstream organization view is malformed");
  }
  const orgUnits = view.org_units.map((item) => {
    if (typeof item !== "object" || item === null || Array.isArray(item)) {
      throw new HttpError(502, "upstream_failed", "upstream organization org_unit is malformed");
    }
    const record = item as Record<string, unknown>;
    if (typeof record.org_unit_id !== "string" || typeof record.state !== "string" || typeof record.revision !== "string") {
      throw new HttpError(502, "upstream_failed", "upstream organization org_unit is incomplete");
    }
    return { org_unit_id: record.org_unit_id, state: record.state, revision: record.revision };
  });
  return { tenant_id: view.tenant_id, org_units: orgUnits };
}

export async function callViewApi(
  runtime: BffRuntime,
  viewId: PortalViewId,
  session: SessionContext,
  input: { readonly requestId: string; readonly traceparent?: string },
): Promise<Record<string, unknown>> {
  const config = runtime.config;
  const effectiveNow = runtime.runtime.clock.now();
  const traceparent = input.traceparent ?? generateTraceparent();
  const materialResolution = await resolvePortalMaterial(runtime, effectiveNow);
  const assertion = buildPortalActorAssertion({
    config,
    session,
    actorKey: runtime.actorKey,
    requestId: input.requestId,
    effectiveNow,
  });
  const deadline = Deadline.fromTimeoutMs(config.lifecycle.upstreamTimeoutMs, {
    monotonicNowNs: runtime.runtime.clock.monotonic(),
  });
  const cancellation = new Cancellation();
  let identity;
  try {
    identity = await runtime.verifier.verify(
      ActorAssertionCredential.fromObject(assertion),
      new ActorAssertionExpectation({
        expectedIssuer: config.foundation.actorIssuer,
        expectedAudiences: [config.foundation.apiAudience],
        effectiveNow,
        trustMaterial: materialResolution.trustMaterial,
        sourceRequestId: input.requestId,
      }),
      { deadline, cancellation },
    );
  } catch (error) {
    if (error instanceof ContractError) {
      throw new HttpError(503, "unavailable", "portal context identity verification failed");
    }
    throw error;
  }
  const scope = buildPortalAuthorizationScope({
    viewId,
    material: materialResolution.material,
    effectiveNow,
    ttlSeconds: config.lifecycle.contextTtlSeconds,
  });
  const { binding, uri } = buildPortalRequestBinding({
    viewId,
    viewApiBaseUrl: config.foundation.viewApiBaseUrl,
    operationDigest: String(scope.operation_digest),
  });
  const factory = new ContextFactory({
    config: runtime.runtime.config,
    signingKey: runtime.runtime.signingKey,
    materialSource: { currentMaterial: () => materialResolution.material },
  });
  let envelope: string;
  try {
    envelope = await factory.create(identity, identity.actorContext, scope, binding, {
      audience: config.foundation.apiAudience,
      ttl: config.lifecycle.contextTtlSeconds,
      traceparent,
      deadline,
      cancellation,
    });
  } catch (error) {
    if (error instanceof ContractError) {
      throw new HttpError(503, "unavailable", "portal context envelope creation failed");
    }
    throw error;
  }
  let response;
  try {
    response = await nodeHttpGet(uri, {
      timeoutMs: config.lifecycle.upstreamTimeoutMs,
      maxBytes: config.lifecycle.maxResponseBytes,
      headers: {
        "omni-foundation-context": envelope,
        traceparent,
        "x-request-id": input.requestId,
        accept: "application/json",
      },
    });
  } catch (error) {
    if (error instanceof HttpError) throw new HttpError(502, "upstream_failed", "portal view API request failed");
    throw new HttpError(502, "upstream_failed", "portal view API request failed");
  }
  if (response.status !== 200) {
    throw new HttpError(502, "upstream_failed", "portal view API returned a non-200 status");
  }
  const mediaType = response.contentType.split(";", 1)[0]!.trim().toLowerCase();
  if (mediaType !== "application/json") {
    throw new HttpError(502, "upstream_failed", "portal view API returned a non-JSON type");
  }
  let parsed: unknown;
  try {
    parsed = parseStrictJson(response.body);
  } catch {
    throw new HttpError(502, "upstream_failed", "portal view API returned invalid JSON");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new HttpError(502, "upstream_failed", "portal view API response must be an object");
  }
  const view = (parsed as Record<string, unknown>).view;
  return viewId === "identity" ? projectIdentityView(view) : projectOrganizationView(view);
}

export { parseJson };
