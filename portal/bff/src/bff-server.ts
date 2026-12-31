import { randomBytes } from "node:crypto";
import http from "node:http";
import type { IncomingMessage, Server, ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";

import { parseJson, parseJson as strictParseJson } from "@foundation/sdk-core";
import {
  Cancellation,
  ContractError,
  Deadline,
  IdentityVerifier,
  OidcCredential,
  OidcIdentityExpectation,
  OidcTrustConfig,
} from "@foundation/sdk-node";

import type { BffConfig } from "./config.js";
import { PortalDatabase } from "./db.js";
import { FoundationMappingSource, resolveSessionIdentity } from "./foundation.js";
import type { FoundationIdentityConfig } from "./foundation.js";
import {
  assertStateDir,
  loadClientSecretFile,
  loadEd25519PrivateKeyFile,
  loadManifestFile,
  loadPortalMaterialFile,
} from "./keys.js";
import type { ProtectedSigningKey } from "./keys.js";
import { attemptSessionRevocation } from "./maintenance.js";
import type { RevocationDeps } from "./maintenance.js";
import {
  buildAuthorizationUrl,
  computeNonceDigest,
  exchangeAuthorizationCode,
  generateNonce,
  generatePkce,
  generateState,
  NodeJwksFetcher,
  idTokenVerifierFromConfig,
  refreshTokens,
} from "./oidc.js";
import type { IdTokenVerifier, TokenResponse } from "./oidc.js";
import { buildSdkRuntime } from "./runtime-ports.js";
import type { SdkRuntimeBundle } from "./runtime-ports.js";
import {
  HttpError,
  LOGIN_HANDLE_DOMAIN,
  LOGIN_STATE_DOMAIN,
  SESSION_HANDLE_DOMAIN,
  clearLoginCookie,
  clearSessionCookie,
  cookieHandle,
  domainDigestText,
  evaluateOrigin,
  generateRequestId,
  headerValue,
  headerValues,
  isJsonContentType,
  logEvent,
  loginCookie,
  parseCookieHeader,
  parseStrictJson,
  randomToken,
  readLimitedBody,
  resolveRequestId,
  sessionCookie,
  timingSafeEqualStrings,
  utcMs,
  validateReturnTo,
} from "./security.js";
import type { SessionContext } from "./store.js";
import {
  consumeLoginTransaction,
  createPortalSession,
  insertLoginTransaction,
  loadSessionContext,
  revokePortalSession,
  updateRefreshedSession,
} from "./store.js";
import { callViewApi, resolvePortalMaterial } from "./context-call.js";
import type { BffRuntime, PortalViewId } from "./context-call.js";

export interface BffApp {
  readonly config: BffConfig;
  readonly db: PortalDatabase;
  readonly runtime: SdkRuntimeBundle;
  readonly verifier: IdentityVerifier;
  readonly idTokenVerifier: IdTokenVerifier;
  readonly actorKey: ProtectedSigningKey;
  readonly clientSecret: string;
  readonly mappingConfig: FoundationIdentityConfig;
  readonly bffRuntime: BffRuntime;
  readonly revocations: RevocationDeps;
  ready(): Promise<boolean>;
  close(): Promise<void>;
}

interface HttpResult {
  readonly status: number;
  readonly body?: unknown;
  readonly cookies?: readonly string[];
  readonly location?: string;
  readonly headers?: Readonly<Record<string, string>>;
}

export async function createBffApp(config: BffConfig): Promise<BffApp> {
  assertStateDir(config.stateDir);
  const clientSecret = loadClientSecretFile(config.oidc.clientSecretFile);
  const actorKey = loadEd25519PrivateKeyFile(config.foundation.actorKeyFile, "actor key file");
  const manifest = loadManifestFile(config.foundation.bffManifestFile, {
    label: "BFF manifest",
    expectedModuleId: config.foundation.workloadId,
    expectedWorkloadId: config.foundation.workloadId,
    expectedWorkloadIssuer: config.foundation.workloadIssuer,
    expectedAudience: config.foundation.apiAudience,
  });
  loadPortalMaterialFile(config.foundation.materialFile);
  const db = new PortalDatabase(config.database);
  try {
    const runtime = buildSdkRuntime({
      profile: config.profile,
      serviceId: config.foundation.workloadId,
      workloadId: config.foundation.workloadId,
      workloadIssuer: config.foundation.workloadIssuer,
      workloadKid: config.foundation.workloadKid,
      workloadKeyFile: config.foundation.workloadKeyFile,
      manifest,
      core: config.core,
      trustDomain: config.foundation.trustDomain,
      rootPinFile: config.foundation.rootPinFile,
      minTrustRevision: config.foundation.minTrustRevision,
      trustEpoch: config.foundation.trustEpoch,
      stateDir: config.stateDir,
      db,
      tenantId: config.foundation.tenantId,
    });
    const jwksFetcher = new NodeJwksFetcher();
    const oidcTrust = new OidcTrustConfig({
      issuer: config.oidc.issuer,
      allowedAudiences: [...config.oidc.allowedAudiences],
      allowedClientIds: [...config.oidc.allowedClientIds],
      jwksUrl: config.oidc.jwksUrl,
      allowedAlgorithms: ["RS256"],
      forTestsOnly: config.profile === "isolated-test",
      timeoutSeconds: Math.max(0.5, config.oidc.timeoutMs / 1000),
      maxClockSkewSeconds: config.oidc.clockSkewSeconds,
      maxTokenBytes: config.oidc.maxTokenBytes,
      maxJwksBytes: config.oidc.maxJwksBytes,
      maxKeys: config.oidc.maxKeys,
    });
    const verifier = new IdentityVerifier({ oidcTrust: [oidcTrust], jwksFetcher });
    const idTokenVerifier = idTokenVerifierFromConfig(config.oidc, config.profile, jwksFetcher);
    const mappingConfig: FoundationIdentityConfig = {
      tenantId: config.foundation.tenantId,
      callerId: config.foundation.callerId,
      foundationClientId: config.foundation.foundationClientId,
      membershipId: config.foundation.membershipId,
      issuer: config.oidc.issuer,
    };
    const bffRuntime: BffRuntime = { config, db, runtime, verifier, actorKey };
    await resolvePortalMaterial(bffRuntime, runtime.clock.now());
    const app: BffApp = {
      config,
      db,
      runtime,
      verifier,
      idTokenVerifier,
      actorKey,
      clientSecret,
      mappingConfig,
      bffRuntime,
      revocations: { config, db, clientSecret },
      ready: async () => {
        try {
          await resolvePortalMaterial(bffRuntime, runtime.clock.now());
          return true;
        } catch {
          return false;
        }
      },
      close: async () => {
        await db.close();
      },
    };
    return app;
  } catch (error) {
    await db.close().catch(() => undefined);
    throw error;
  }
}

function sessionView(session: SessionContext, includeCsrf: boolean): Record<string, unknown> {
  const view: Record<string, unknown> = {
    tenant_id: session.tenantId,
    caller_id: session.callerId,
    client_id: session.clientId,
    mapping_id: session.mappingId,
    user_id: session.userId,
    membership_id: session.membershipId,
    org_unit_ids: [...session.orgUnitIds],
    session_id: session.sessionId,
    session_epoch: session.sessionEpoch,
    session_revision: session.sessionRevision,
    identity_revision: session.identityRevision,
    identity_epoch: session.identityEpoch,
    expires_at: utcMs(session.expiresAt),
  };
  if (includeCsrf) view.csrf_token = session.csrfToken;
  return view;
}

function mapIdentityError(error: unknown): HttpError {
  if (error instanceof HttpError) return error;
  if (error instanceof ContractError) {
    const code = String(error.error_code);
    if (["unauthenticated", "forbidden", "integrity_error", "invalid_request"].includes(code)) {
      return new HttpError(401, "unauthenticated", "login identity was rejected");
    }
    return new HttpError(503, "unavailable", "identity verification is unavailable");
  }
  return new HttpError(503, "unavailable", "identity verification is unavailable");
}

function tokenExpiryAdvisory(token: string, fallback: Date, now: Date): Date {
  try {
    const parts = token.split(".");
    if (parts.length !== 3) return fallback;
    const raw = Buffer.from(parts[1]!, "base64url");
    if (raw.toString("base64url") !== parts[1]) return fallback;
    const payload = parseJson(new Uint8Array(raw));
    if (typeof payload !== "object" || payload === null || Array.isArray(payload)) return fallback;
    const exp = (payload as Record<string, unknown>).exp;
    if (typeof exp !== "number" || !Number.isFinite(exp) || exp <= 0) return fallback;
    const expiry = new Date(exp * 1000);
    if (!Number.isFinite(expiry.getTime()) || expiry.getTime() <= now.getTime()) return fallback;
    return expiry.getTime() < fallback.getTime() ? expiry : fallback;
  } catch {
    return fallback;
  }
}

function digestOfHandle(handle: string): string {
  return domainDigestText(SESSION_HANDLE_DOMAIN, handle);
}

function requireMethod(method: string, expected: string): void {
  if (method !== expected) throw new HttpError(405, "method_not_allowed", "method is not allowed");
}

async function enforceWriteRequest(app: BffApp, req: IncomingMessage): Promise<void> {
  const origin = evaluateOrigin(req.rawHeaders, app.config.origin);
  if (!origin.ok) throw new HttpError(403, "origin_rejected", "origin check failed");
  if (!isJsonContentType(req.headers["content-type"])) {
    throw new HttpError(400, "invalid_request", "state-changing requests require application/json");
  }
  const body = await readLimitedBody(req, app.config.lifecycle.requestBodyMaxBytes);
  let parsed: unknown;
  try {
    parsed = parseStrictJson(body);
  } catch {
    throw new HttpError(400, "invalid_request", "request body is not strict JSON");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new HttpError(400, "invalid_request", "request body must be a JSON object");
  }
}

function requireCsrf(rawHeaders: string[], expected: string): void {
  const value = headerValue(rawHeaders, "x-portal-csrf");
  if (value === undefined || !timingSafeEqualStrings(value, expected)) {
    throw new HttpError(403, "csrf_failed", "synchronizer token check failed");
  }
}

async function verifyAccessToken(
  app: BffApp,
  accessToken: string,
  subject: string,
  subjectDigest: string,
  effectiveNow: Date,
  requestId: string,
) {
  const deadline = Deadline.fromTimeoutMs(app.config.oidc.timeoutMs, {
    monotonicNowNs: app.runtime.clock.monotonic(),
  });
  const cancellation = new Cancellation();
  return app.verifier.verify(
    OidcCredential.fromString(accessToken),
    new OidcIdentityExpectation({
      issuer: app.config.oidc.issuer,
      audience: app.config.foundation.apiAudience,
      tenantId: app.config.foundation.tenantId,
      expectedActorKind: "END_USER",
      effectiveNow,
      mappingSource: new FoundationMappingSource(app.db, app.mappingConfig, subject, subjectDigest),
      sourceRequestId: requestId,
    }),
    { deadline, cancellation },
  );
}

async function revokeInvalidatedSession(app: BffApp, session: SessionContext): Promise<void> {
  try {
    const now = app.runtime.clock.now();
    const result = await revokePortalSession(app.db, app.config.foundation.tenantId, session.sessionId, now);
    if (result.revoked && result.revocationId !== null) {
      await attemptSessionRevocation(app.revocations, {
        sessionId: session.sessionId,
        revocationId: result.revocationId,
        refreshToken: result.refreshToken,
        accessToken: result.accessToken,
      });
    }
  } catch {
    logEvent({
      event: "portal.session_revocation.error",
      session_id: session.sessionId,
    });
  }
}

async function handleLogin(app: BffApp, rawUrl: string): Promise<HttpResult> {
  const url = new URL(rawUrl, "http://bff.internal");
  const returnValues = url.searchParams.getAll("return_to");
  if (returnValues.length > 1) throw new HttpError(400, "invalid_request", "duplicate return_to");
  const returnTo = validateReturnTo(returnValues[0] ?? "/");
  const state = generateState();
  const nonce = generateNonce();
  const handle = randomToken(32);
  const pkce = generatePkce();
  const stateDigest = domainDigestText(LOGIN_STATE_DOMAIN, state);
  const loginHandleDigest = domainDigestText(LOGIN_HANDLE_DOMAIN, handle);
  const nonceDigest = computeNonceDigest(nonce);
  await insertLoginTransaction(app.db, app.config.foundation.tenantId, {
    stateDigest,
    loginHandleDigest,
    nonceDigest,
    codeVerifier: pkce.verifier,
    redirectUri: app.config.redirectUri,
    returnTo,
    issuer: app.config.oidc.issuer,
    ttlSeconds: app.config.lifecycle.loginTtlSeconds,
  });
  const location = buildAuthorizationUrl(app.config.oidc, {
    state,
    nonce,
    codeChallenge: pkce.challenge,
    redirectUri: app.config.redirectUri,
    clientId: app.config.oidc.clientId,
  });
  return {
    status: 302,
    location,
    cookies: [loginCookie(handle, app.config.lifecycle.loginTtlSeconds)],
  };
}

async function handleCallback(app: BffApp, req: IncomingMessage, rawUrl: string, requestId: string): Promise<HttpResult> {
  const url = new URL(rawUrl, "http://bff.internal");
  const codes = url.searchParams.getAll("code");
  const states = url.searchParams.getAll("state");
  const errors = url.searchParams.getAll("error");
  if (errors.length > 0) throw new HttpError(401, "unauthenticated", "authorization failed");
  if (codes.length !== 1 || states.length !== 1) {
    throw new HttpError(400, "invalid_request", "code and state are required exactly once");
  }
  const code = codes[0]!;
  const state = states[0]!;
  if (code.length === 0 || code.length > 4096 || state.length === 0 || state.length > 4096) {
    throw new HttpError(400, "invalid_request", "code or state is invalid");
  }
  const cookies = parseCookieHeader(req.headers.cookie);
  const loginHandle = cookieHandle(cookies, "__Host-portal_login");
  const stateDigest = domainDigestText(LOGIN_STATE_DOMAIN, state);
  const transaction = await consumeLoginTransaction(app.db, app.config.foundation.tenantId, stateDigest);
  if (transaction === null) throw new HttpError(401, "unauthenticated", "login transaction is unavailable");
  if (loginHandle === null) throw new HttpError(401, "unauthenticated", "login cookie is missing");
  const presentedHandleDigest = domainDigestText(LOGIN_HANDLE_DOMAIN, loginHandle);
  if (!timingSafeEqualStrings(presentedHandleDigest, transaction.loginHandleDigest)) {
    throw new HttpError(401, "unauthenticated", "login handle mismatch");
  }
  if (transaction.issuer !== app.config.oidc.issuer || transaction.redirectUri !== app.config.redirectUri) {
    throw new HttpError(401, "unauthenticated", "login transaction binding mismatch");
  }
  const tokens = await exchangeAuthorizationCode(app.config.oidc, app.clientSecret, {
    code,
    redirectUri: transaction.redirectUri,
    codeVerifier: transaction.codeVerifier,
  });
  const effectiveNow = app.runtime.clock.now();
  const idToken = await app.idTokenVerifier.verify(tokens.idToken, {
    expectedNonceDigest: transaction.nonceDigest,
    effectiveNow,
  });
  let verified;
  try {
    verified = await verifyAccessToken(app, tokens.accessToken, idToken.subject, idToken.subjectDigest, effectiveNow, requestId);
  } catch (error) {
    throw mapIdentityError(error);
  }
  if (verified.externalSubjectDigest !== idToken.subjectDigest) {
    throw new HttpError(401, "unauthenticated", "access and id token subjects differ");
  }
  let identity;
  try {
    identity = await resolveSessionIdentity(app.db, app.mappingConfig, {
      subject: idToken.subject,
      subjectDigest: idToken.subjectDigest,
      now: effectiveNow,
    });
  } catch (error) {
    if (error instanceof HttpError && error.status === 401) throw new HttpError(401, "unauthenticated", "login identity was rejected");
    throw error;
  }
  if (
    identity.principalDigest !== verified.principalDigest
    || identity.identityRevision !== verified.identityRevision
    || identity.identityEpoch !== verified.identityEpoch
  ) {
    throw new HttpError(401, "unauthenticated", "login identity changed during verification");
  }
  const sessionId = `sess_${randomBytes(16).toString("hex")}`;
  const sessionHandle = randomToken(32);
  const csrfToken = randomToken(32);
  const sessionExpiresAt = new Date(effectiveNow.getTime() + app.config.lifecycle.sessionTtlSeconds * 1000);
  const refreshExpiresAt = tokenExpiryAdvisory(tokens.refreshToken, sessionExpiresAt, effectiveNow);
  await createPortalSession(app.db, app.config.foundation.tenantId, {
    sessionId,
    sessionHandleDigest: digestOfHandle(sessionHandle),
    csrfToken,
    issuer: app.config.oidc.issuer,
    subjectDigest: idToken.subjectDigest,
    clientId: app.config.foundation.foundationClientId,
    tokenKeyThumbprint: idToken.keyThumbprint,
    idToken: tokens.idToken,
    accessToken: tokens.accessToken,
    refreshToken: tokens.refreshToken,
    accessTokenExpiresAt: verified.expiresAt,
    refreshTokenExpiresAt: refreshExpiresAt,
    identityRevision: verified.identityRevision,
    identityEpoch: verified.identityEpoch,
    identity,
    now: effectiveNow,
    ttlSeconds: app.config.lifecycle.sessionTtlSeconds,
  });
  return {
    status: 302,
    location: transaction.returnTo,
    cookies: [
      sessionCookie(sessionHandle, app.config.lifecycle.sessionTtlSeconds),
      clearLoginCookie(),
    ],
  };
}

async function handleSession(app: BffApp, req: IncomingMessage): Promise<HttpResult> {
  const cookies = parseCookieHeader(req.headers.cookie);
  const handle = cookieHandle(cookies, "__Host-portal_session");
  if (handle === null) throw new HttpError(401, "unauthenticated", "session cookie is missing");
  const session = await loadSessionContext(app.db, app.mappingConfig, digestOfHandle(handle), {
    idleSeconds: app.config.lifecycle.sessionIdleSeconds,
    touch: true,
    now: app.runtime.clock.now(),
  });
  if (session === null) throw new HttpError(401, "unauthenticated", "session is not active");
  return { status: 200, body: sessionView(session, true) };
}

async function handleRefresh(app: BffApp, req: IncomingMessage, requestId: string): Promise<HttpResult> {
  await enforceWriteRequest(app, req);
  const cookies = parseCookieHeader(req.headers.cookie);
  const handle = cookieHandle(cookies, "__Host-portal_session");
  if (handle === null) throw new HttpError(401, "unauthenticated", "session cookie is missing");
  const session = await loadSessionContext(app.db, app.mappingConfig, digestOfHandle(handle), {
    idleSeconds: app.config.lifecycle.sessionIdleSeconds,
    touch: false,
    now: app.runtime.clock.now(),
  });
  if (session === null) throw new HttpError(401, "unauthenticated", "session is not active");
  requireCsrf(req.rawHeaders, session.csrfToken);
  if (session.refreshToken === null) {
    await revokeInvalidatedSession(app, session);
    throw new HttpError(401, "unauthenticated", "refresh token is unavailable");
  }
  let tokens: TokenResponse;
  try {
    tokens = await refreshTokens(app.config.oidc, app.clientSecret, session.refreshToken);
  } catch (error) {
    if (error instanceof HttpError && error.status === 401) {
      await revokeInvalidatedSession(app, session);
      throw new HttpError(401, "unauthenticated", "refresh token was rejected");
    }
    throw error;
  }
  const effectiveNow = app.runtime.clock.now();
  let verified;
  try {
    if (tokens.idToken.length > 0) {
      const id = await app.idTokenVerifier.verify(tokens.idToken, {
        expectedNonceDigest: null,
        effectiveNow,
      });
      if (id.subjectDigest !== session.subjectDigest) throw new HttpError(401, "unauthenticated", "refreshed subject changed");
    }
    verified = await verifyAccessToken(app, tokens.accessToken, session.subject, session.subjectDigest, effectiveNow, requestId);
    if (verified.externalSubjectDigest !== session.subjectDigest || verified.identityEpoch !== session.identityEpoch) {
      throw new HttpError(401, "unauthenticated", "refreshed identity no longer matches the session");
    }
  } catch (error) {
    const mapped = error instanceof HttpError ? error : mapIdentityError(error);
    if (mapped.status === 401) await revokeInvalidatedSession(app, session);
    throw mapped;
  }
  const refreshExpiresAt = tokenExpiryAdvisory(tokens.refreshToken, session.expiresAt, effectiveNow);
  const updated = await updateRefreshedSession(app.db, app.config.foundation.tenantId, session.sessionId, {
    idToken: tokens.idToken.length > 0 ? tokens.idToken : null,
    accessToken: tokens.accessToken,
    refreshToken: tokens.refreshToken,
    accessTokenExpiresAt: verified.expiresAt,
    refreshTokenExpiresAt: refreshExpiresAt,
    identityRevision: verified.identityRevision,
    now: effectiveNow,
  });
  if (!updated) throw new HttpError(401, "unauthenticated", "session is not active");
  return {
    status: 200,
    body: sessionView({ ...session, identityRevision: verified.identityRevision }, true),
  };
}

async function handleLogout(app: BffApp, req: IncomingMessage): Promise<HttpResult> {
  await enforceWriteRequest(app, req);
  const cookies = parseCookieHeader(req.headers.cookie);
  const handle = cookieHandle(cookies, "__Host-portal_session");
  if (handle === null) return { status: 204, cookies: [clearSessionCookie()] };
  const session = await loadSessionContext(app.db, app.mappingConfig, digestOfHandle(handle), {
    idleSeconds: app.config.lifecycle.sessionIdleSeconds,
    touch: false,
    now: app.runtime.clock.now(),
  });
  if (session === null) return { status: 204, cookies: [clearSessionCookie()] };
  requireCsrf(req.rawHeaders, session.csrfToken);
  const now = app.runtime.clock.now();
  const result = await revokePortalSession(app.db, app.config.foundation.tenantId, session.sessionId, now);
  if (result.revoked && result.revocationId !== null) {
    try {
      await attemptSessionRevocation(app.revocations, {
        sessionId: session.sessionId,
        revocationId: result.revocationId,
        refreshToken: result.refreshToken,
        accessToken: result.accessToken,
      });
    } catch {
      logEvent({
        event: "portal.session_revocation.error",
        session_id: session.sessionId,
        revocation_id: result.revocationId,
      });
    }
  }
  return { status: 204, cookies: [clearSessionCookie()] };
}

async function handleView(app: BffApp, req: IncomingMessage, viewId: PortalViewId | "overview", requestId: string): Promise<HttpResult> {
  const cookies = parseCookieHeader(req.headers.cookie);
  const handle = cookieHandle(cookies, "__Host-portal_session");
  if (handle === null) throw new HttpError(401, "unauthenticated", "session cookie is missing");
  const session = await loadSessionContext(app.db, app.mappingConfig, digestOfHandle(handle), {
    idleSeconds: app.config.lifecycle.sessionIdleSeconds,
    touch: true,
    now: app.runtime.clock.now(),
  });
  if (session === null) throw new HttpError(401, "unauthenticated", "session is not active");
  try {
    if (viewId === "identity") {
      const view = await callViewApi(app.bffRuntime, "identity", session, { requestId });
      return { status: 200, body: { session: sessionView(session, false), view } };
    }
    if (viewId === "organization") {
      const view = await callViewApi(app.bffRuntime, "organization", session, { requestId });
      return { status: 200, body: { view } };
    }
    const identity = await callViewApi(app.bffRuntime, "identity", session, { requestId });
    const organization = await callViewApi(app.bffRuntime, "organization", session, { requestId });
    return { status: 200, body: { identity, organization } };
  } catch (error) {
    if (error instanceof HttpError) throw error;
    if (error instanceof ContractError) throw new HttpError(503, "unavailable", "portal view call failed");
    throw new HttpError(503, "unavailable", "portal view call failed");
  }
}

function sendResult(res: ServerResponse, requestId: string, result: HttpResult): void {
  res.statusCode = result.status;
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Request-Id", requestId);
  res.setHeader("X-Content-Type-Options", "nosniff");
  if (result.headers !== undefined) {
    for (const [name, value] of Object.entries(result.headers)) res.setHeader(name, value);
  }
  if (result.location !== undefined) res.setHeader("Location", result.location);
  if (result.cookies !== undefined && result.cookies.length > 0) res.setHeader("Set-Cookie", [...result.cookies]);
  if (result.body !== undefined) {
    const payload = Buffer.from(JSON.stringify(result.body), "utf8");
    res.setHeader("Content-Type", "application/json");
    res.setHeader("Content-Length", String(payload.length));
    res.end(payload);
    return;
  }
  res.end();
}

function determineRouteError(path: string, method: string): HttpError | null {
  const allowed: Record<string, string> = {
    "/bff/healthz": "GET",
    "/bff/readyz": "GET",
    "/bff/login": "GET",
    "/bff/callback": "GET",
    "/bff/session": "GET",
    "/bff/session/refresh": "POST",
    "/bff/logout": "POST",
    "/bff/api/views/identity": "GET",
    "/bff/api/views/organization": "GET",
    "/bff/api/views/overview": "GET",
  };
  const expected = allowed[path];
  if (expected !== undefined && method !== expected) return new HttpError(405, "method_not_allowed", "method is not allowed");
  if (expected === undefined) return new HttpError(404, "not_found", "route is not found");
  return null;
}

export async function handleBffRequest(app: BffApp, req: IncomingMessage, res: ServerResponse): Promise<void> {
  const started = Date.now();
  const method = (req.method ?? "GET").toUpperCase();
  const rawUrl = req.url ?? "/";
  const path = rawUrl.split("?", 1)[0] ?? "/";
  let requestId = generateRequestId();
  try {
    requestId = resolveRequestId(req.rawHeaders);
  } catch (error) {
    const status = error instanceof HttpError ? error.status : 400;
    const code = error instanceof HttpError ? error.code : "invalid_request";
    sendResult(res, requestId, { status, body: { error_code: code, request_id: requestId } });
    logEvent({ event: "portal.bff.request", request_id: requestId, method, path, status, duration_ms: Date.now() - started, error_code: code });
    return;
  }
  let status = 500;
  let errorCode: string | undefined;
  try {
    if (method === "OPTIONS") {
      const origins = headerValues(req.rawHeaders, "origin");
      if (origins.length > 1) throw new HttpError(403, "origin_rejected", "origin check failed");
      if (origins.length === 1) {
        const value = origins[0]!;
        if (value === "null" || value.length === 0) throw new HttpError(403, "origin_rejected", "origin check failed");
        let parsed: URL;
        try {
          parsed = new URL(value);
        } catch {
          throw new HttpError(403, "origin_rejected", "origin check failed");
        }
        if (parsed.origin !== app.config.origin) throw new HttpError(403, "origin_rejected", "origin check failed");
      }
      status = 204;
      sendResult(res, requestId, { status: 204 });
      return;
    }
    const routeError = determineRouteError(path, method);
    if (routeError !== null) throw routeError;
    let result: HttpResult;
    switch (path) {
      case "/bff/healthz":
        result = { status: 200, body: { status: "ok" } };
        break;
      case "/bff/readyz": {
        const ready = await app.ready();
        if (!ready) throw new HttpError(503, "unavailable", "portal bff is not ready");
        result = { status: 200, body: { status: "ready" } };
        break;
      }
      case "/bff/login":
        result = await handleLogin(app, rawUrl);
        break;
      case "/bff/callback":
        result = await handleCallback(app, req, rawUrl, requestId);
        break;
      case "/bff/session":
        result = await handleSession(app, req);
        break;
      case "/bff/session/refresh":
        result = await handleRefresh(app, req, requestId);
        break;
      case "/bff/logout":
        result = await handleLogout(app, req);
        break;
      case "/bff/api/views/identity":
        result = await handleView(app, req, "identity", requestId);
        break;
      case "/bff/api/views/organization":
        result = await handleView(app, req, "organization", requestId);
        break;
      case "/bff/api/views/overview":
        result = await handleView(app, req, "overview", requestId);
        break;
      default:
        throw new HttpError(404, "not_found", "route is not found");
    }
    status = result.status;
    sendResult(res, requestId, result);
  } catch (error) {
    let httpError: HttpError;
    if (error instanceof HttpError) {
      httpError = error;
    } else if (error instanceof ContractError) {
      const code = String(error.error_code);
      httpError = ["unauthenticated", "forbidden", "integrity_error"].includes(code)
        ? new HttpError(401, "unauthenticated", "request rejected")
        : new HttpError(503, "unavailable", "request cannot be processed");
    } else {
      httpError = new HttpError(500, "internal", "internal error");
    }
    status = httpError.status;
    errorCode = httpError.code;
    const cookies: string[] = [];
    if (status === 401) cookies.push(clearSessionCookie());
    if (path === "/bff/callback" && status === 401) cookies.push(clearLoginCookie());
    if (!res.headersSent) {
      sendResult(res, requestId, {
        status,
        body: { error_code: httpError.code, request_id: requestId },
        cookies,
      });
    } else {
      res.end();
    }
  } finally {
    logEvent({
      event: "portal.bff.request",
      request_id: requestId,
      method,
      path,
      status,
      duration_ms: Date.now() - started,
      ...(errorCode === undefined ? {} : { error_code: errorCode }),
    });
  }
}

export interface RunningBffServer {
  readonly server: Server;
  readonly app: BffApp;
  readonly port: number;
  readonly url: string;
  close(): Promise<void>;
}

export async function startBffServer(
  config: BffConfig,
  options: { readonly port?: number } = {},
): Promise<RunningBffServer> {
  const app = await createBffApp(config);
  const server = http.createServer((request, response) => {
    void handleBffRequest(app, request, response);
  });
  const port = options.port ?? config.httpPort;
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, config.httpHost, () => resolve());
  });
  const address = server.address() as AddressInfo;
  const url = `http://${config.httpHost}:${address.port}`;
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

export { strictParseJson };
