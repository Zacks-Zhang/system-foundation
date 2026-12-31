import { createHash, createPublicKey, verify as cryptoVerify } from "node:crypto";

import { canonicalize, externalSubjectDigest, parseJson } from "@foundation/sdk-core";

import { Cancellation, Deadline } from "../ports/contracts.js";
import { contractError, errorName, isContractError, isRecord } from "./errors.js";

const ID = /^[a-z][a-z0-9_-]{0,127}$/;
const CONTROL = /[\x00-\x1f\x7f]/;
const PLACEHOLDER = /(?:change[_-]?me|replace[_-]?me|placeholder|^<.*>$)/i;
const BASE64URL = /^[A-Za-z0-9_-]+$/;
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "::1", "localhost"]);
const PRIVATE_JWK_FIELDS = ["d", "p", "q", "dp", "dq", "qi", "oth"];
const RSA_JWK_FIELDS = new Set(["kid", "kty", "alg", "use", "key_ops", "n", "e", "x5c", "x5t", "x5t#S256"]);
const ALLOWED_ALGORITHMS = Object.freeze(["RS256"]);
const TRUST_CONFIG_KEYS = new Set([
  "issuer", "allowedAudiences", "allowedClientIds", "jwksUrl", "allowedAlgorithms", "forTestsOnly",
  "timeoutSeconds", "cacheTtlSeconds", "refreshCooldownSeconds", "maxUnknownKidRefreshes",
  "refreshWindowSeconds", "maxClockSkewSeconds", "maxTokenBytes", "maxJwksBytes", "maxKeys",
]);
const JWKS_MEDIA_TYPES = new Set(["application/json", "application/jwk-set+json"]);

function invalidConfiguration(message: string): never {
  throw contractError("invalid_configuration", message);
}

function invalid(message: string): never {
  throw contractError("invalid_request", message);
}

function unauthenticated(message: string): never {
  throw contractError("unauthenticated", message);
}

function integrity(message: string): never {
  throw contractError("integrity_error", message);
}

function isTimeoutFailure(error: unknown): boolean {
  if (errorName(error) === "TimeoutError") return true;
  return error instanceof Error && error.name === "TimeoutError";
}

function boundedSingleLine(value: unknown, label: string, maximum: number): string {
  if (typeof value !== "string" || value.length === 0 || value !== value.trim()) {
    invalidConfiguration(`${label} must be a non-empty single-line string`);
  }
  if (value.length > maximum || CONTROL.test(value)) invalidConfiguration(`${label} contains an invalid value`);
  return value;
}

function boundedInteger(value: unknown, label: string, minimum: number, maximum: number): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value < minimum || value > maximum) {
    invalidConfiguration(`${label} must be an integer between ${minimum} and ${maximum}`);
  }
  return value;
}

function boundedSeconds(value: unknown, label: string, minimum: number, maximum: number): number {
  if (typeof value !== "number" || !Number.isFinite(value) || value < minimum || value > maximum) {
    invalidConfiguration(`${label} must be a finite number between ${minimum} and ${maximum}`);
  }
  return value;
}

function hostOf(url: URL): string {
  const host = url.hostname.toLowerCase();
  return host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
}

function validateEndpointUrl(value: unknown, label: string, forTestsOnly: boolean): URL {
  if (typeof value !== "string" || value.length === 0 || value.length > 2048 || value !== value.trim()) {
    invalidConfiguration(`${label} must be a bounded single-line URL`);
  }
  if (/[\x00-\x1f\x7f]/.test(value) || /\s/.test(value) || value.includes("\\")) {
    invalidConfiguration(`${label} contains an invalid URL character`);
  }
  if (PLACEHOLDER.test(value)) invalidConfiguration(`${label} contains an invalid value`);
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    invalidConfiguration(`${label} is not a valid URL`);
  }
  const scheme = parsed.protocol.slice(0, -1).toLowerCase();
  if (scheme !== "http" && scheme !== "https") {
    invalidConfiguration(`${label} must use http(s) and include a host`);
  }
  const host = hostOf(parsed);
  if (host.length === 0) invalidConfiguration(`${label} is not a valid URL`);
  if (parsed.username !== "" || parsed.password !== "") invalidConfiguration(`${label} must not contain userinfo`);
  if (parsed.search !== "" || parsed.hash !== "" || value.endsWith("?") || value.endsWith("#")) {
    invalidConfiguration(`${label} must not contain a query or fragment`);
  }
  if (parsed.hostname.includes("*")) invalidConfiguration(`${label} must not contain a wildcard host`);
  if (!parsed.pathname.startsWith("/") || parsed.pathname === "/" || parsed.pathname.includes("//")) {
    invalidConfiguration(`${label} must contain a canonical absolute path`);
  }
  if (scheme === "http" && !LOOPBACK_HOSTS.has(host)) {
    invalidConfiguration("OIDC URLs require HTTPS outside loopback");
  }
  if (scheme === "http" && !forTestsOnly) {
    invalidConfiguration("loopback HTTP OIDC URLs require the explicit test configuration");
  }
  return parsed;
}

function originOf(url: URL): readonly [string, string, string] {
  const scheme = url.protocol.slice(0, -1).toLowerCase();
  const port = url.port || (scheme === "https" ? "443" : "80");
  return [scheme, hostOf(url), port];
}

function sameOrigin(left: URL, right: URL): boolean {
  const a = originOf(left);
  const b = originOf(right);
  return a[0] === b[0] && a[1] === b[1] && a[2] === b[2];
}

export interface OidcTrustConfigInit {
  readonly issuer: string;
  readonly allowedAudiences: readonly string[];
  readonly allowedClientIds?: readonly string[] | null;
  readonly jwksUrl: string;
  readonly allowedAlgorithms?: readonly string[];
  readonly forTestsOnly?: boolean;
  readonly timeoutSeconds?: number;
  readonly cacheTtlSeconds?: number;
  readonly refreshCooldownSeconds?: number;
  readonly maxUnknownKidRefreshes?: number;
  readonly refreshWindowSeconds?: number;
  readonly maxClockSkewSeconds?: number;
  readonly maxTokenBytes?: number;
  readonly maxJwksBytes?: number;
  readonly maxKeys?: number;
}

/** Bounded, fail-closed OIDC/JWKS configuration aligned with the Core T07 OidcConfig limits. */
export class OidcTrustConfig {
  readonly issuer: string;
  readonly allowedAudiences: readonly string[];
  readonly allowedClientIds: readonly string[] | null;
  readonly jwksUrl: string;
  readonly allowedAlgorithms: readonly string[];
  readonly forTestsOnly: boolean;
  readonly timeoutSeconds: number;
  readonly cacheTtlSeconds: number;
  readonly refreshCooldownSeconds: number;
  readonly maxUnknownKidRefreshes: number;
  readonly refreshWindowSeconds: number;
  readonly maxClockSkewSeconds: number;
  readonly maxTokenBytes: number;
  readonly maxJwksBytes: number;
  readonly maxKeys: number;

  constructor(init: OidcTrustConfigInit) {
    if (!isRecord(init)) invalidConfiguration("OidcTrustConfig must be constructed from an object");
    for (const key of Object.keys(init)) {
      if (!TRUST_CONFIG_KEYS.has(key)) invalidConfiguration(`OidcTrustConfig contains an unknown member: ${key}`);
    }
    const forTestsOnly = init.forTestsOnly ?? false;
    if (typeof forTestsOnly !== "boolean") invalidConfiguration("forTestsOnly must be a boolean");
    const issuer = boundedSingleLine(init.issuer, "issuer", 2048);
    if (PLACEHOLDER.test(issuer)) invalidConfiguration("issuer contains an invalid value");
    if (issuer.endsWith("/")) invalidConfiguration("issuer must not end with a slash");
    const issuerUrl = validateEndpointUrl(issuer, "issuer", forTestsOnly);
    const jwksUrl = boundedSingleLine(init.jwksUrl, "jwksUrl", 2048);
    const jwksParsed = validateEndpointUrl(jwksUrl, "jwksUrl", forTestsOnly);
    if (!sameOrigin(issuerUrl, jwksParsed)) invalidConfiguration("jwksUrl must be same-origin with issuer");

    if (!Array.isArray(init.allowedAudiences) || init.allowedAudiences.length === 0) {
      invalidConfiguration("allowedAudiences must be a non-empty array");
    }
    if (init.allowedAudiences.length > 64) invalidConfiguration("allowedAudiences contains too many values");
    const audiences: string[] = [];
    for (const item of init.allowedAudiences) {
      const audience = boundedSingleLine(item, "allowed audience", 512);
      if (/\s/.test(audience)) invalidConfiguration("allowed audience must not contain whitespace");
      audiences.push(audience);
    }
    if (new Set(audiences).size !== audiences.length) invalidConfiguration("allowedAudiences must be unique");

    let allowedClientIds: string[] | null = null;
    if (init.allowedClientIds !== undefined && init.allowedClientIds !== null) {
      if (!Array.isArray(init.allowedClientIds) || init.allowedClientIds.length === 0) {
        invalidConfiguration("allowedClientIds must be a non-empty array or null");
      }
      if (init.allowedClientIds.length > 256) invalidConfiguration("allowedClientIds contains too many values");
      allowedClientIds = [];
      for (const item of init.allowedClientIds) {
        const clientId = boundedSingleLine(item, "allowed client_id", 128);
        if (!ID.test(clientId)) invalidConfiguration("allowedClientIds contains an invalid identifier");
        allowedClientIds.push(clientId);
      }
      if (new Set(allowedClientIds).size !== allowedClientIds.length) {
        invalidConfiguration("allowedClientIds must be unique");
      }
    }

    const algorithms = init.allowedAlgorithms ?? ALLOWED_ALGORITHMS;
    if (!Array.isArray(algorithms) || algorithms.length !== 1 || algorithms[0] !== "RS256") {
      invalidConfiguration("allowedAlgorithms must be exactly ('RS256',)");
    }

    this.issuer = issuer;
    this.allowedAudiences = Object.freeze(audiences);
    this.allowedClientIds = allowedClientIds === null ? null : Object.freeze(allowedClientIds);
    this.jwksUrl = jwksUrl;
    this.allowedAlgorithms = Object.freeze(["RS256"]);
    this.forTestsOnly = forTestsOnly;
    this.timeoutSeconds = boundedSeconds(init.timeoutSeconds ?? 5, "timeoutSeconds", 0.5, 30);
    this.cacheTtlSeconds = boundedInteger(init.cacheTtlSeconds ?? 300, "cacheTtlSeconds", 1, 3600);
    this.refreshCooldownSeconds = boundedInteger(init.refreshCooldownSeconds ?? 5, "refreshCooldownSeconds", 1, 60);
    this.maxUnknownKidRefreshes = boundedInteger(init.maxUnknownKidRefreshes ?? 3, "maxUnknownKidRefreshes", 1, 5);
    this.refreshWindowSeconds = boundedInteger(init.refreshWindowSeconds ?? 60, "refreshWindowSeconds", 1, 3600);
    this.maxClockSkewSeconds = boundedInteger(init.maxClockSkewSeconds ?? 30, "maxClockSkewSeconds", 0, 120);
    this.maxTokenBytes = boundedInteger(init.maxTokenBytes ?? 16_384, "maxTokenBytes", 256, 65_536);
    this.maxJwksBytes = boundedInteger(init.maxJwksBytes ?? 1_048_576, "maxJwksBytes", 1024, 4_194_304);
    this.maxKeys = boundedInteger(init.maxKeys ?? 128, "maxKeys", 1, 512);
    Object.freeze(this);
  }
}

export interface JwksFetchLimits {
  readonly timeoutMs: number;
  readonly maxJwksBytes: number;
  readonly maxKeys: number;
}

export interface JwksHttpResponse {
  readonly status: number;
  readonly contentType: string;
  readonly body: Uint8Array;
  readonly finalUrl: string;
}

/** Injected bounded HTTP boundary for JWKS retrieval; production TLS adapters stay UNCOVERED. */
export interface JwksFetcher {
  fetch(
    jwksUrl: string,
    limits: JwksFetchLimits,
    options: { deadline: Deadline; cancellation: Cancellation },
  ): Promise<JwksHttpResponse>;
}

const CREDENTIAL_RAW = new WeakMap<object, string>();
const CREDENTIAL_TOKEN = Symbol("OidcCredential");

/** Opaque wrapper around a compact OIDC JWT; the raw string never enters repr or errors. */
export class OidcCredential {
  private constructor(raw: string, token: symbol) {
    if (token !== CREDENTIAL_TOKEN) invalid("OidcCredential must be created with OidcCredential.fromString");
    CREDENTIAL_RAW.set(this, raw);
    Object.freeze(this);
  }

  static fromString(value: unknown): OidcCredential {
    if (typeof value !== "string") invalid("OidcCredential requires a compact JWT string");
    return new OidcCredential(value, CREDENTIAL_TOKEN);
  }

  get byteLength(): number {
    return new TextEncoder().encode(rawCredential(this)).length;
  }

  toString(): string {
    return "OidcCredential([redacted])";
  }

  [Symbol.for("nodejs.util.inspect.custom")](): string {
    return this.toString();
  }
}

function rawCredential(value: unknown): string {
  if (typeof value !== "object" || value === null || !CREDENTIAL_RAW.has(value)) {
    invalid("credential must be an OidcCredential");
  }
  return CREDENTIAL_RAW.get(value)!;
}

export interface OidcTokenExpectation {
  readonly issuer: string;
  readonly audience: string;
  readonly effectiveNow: Date;
}

export interface VerifiedOidcToken {
  readonly issuer: string;
  readonly clientId: string;
  readonly audiences: readonly string[];
  readonly issuedAt: Date;
  readonly notBefore: Date;
  readonly expiresAt: Date;
  readonly subjectDigest: string;
  readonly keyThumbprint: string;
  readonly verifiedKid: string;
}

interface RsaSigningKey {
  readonly kid: string;
  readonly publicKey: ReturnType<typeof createPublicKey>;
  readonly jwk: { readonly kty: "RSA"; readonly n: string; readonly e: string };
  readonly thumbprint: string;
}

interface IssuerState {
  readonly config: OidcTrustConfig;
  keys: Map<string, RsaSigningKey> | null;
  fetchedAt: number | null;
  lastRefreshAttempt: number | null;
  unknownKidAttempts: number[];
  refreshPromise: Promise<void> | null;
}

function requireAsyncOptions(options: unknown): { deadline: Deadline; cancellation: Cancellation } {
  if (
    !isRecord(options)
    || !(options.deadline instanceof Deadline)
    || !(options.cancellation instanceof Cancellation)
  ) {
    invalid("async calls require explicit Deadline and Cancellation");
  }
  return { deadline: options.deadline, cancellation: options.cancellation };
}

function decodeBase64urlStrict(value: unknown, label: string, maximum: number): Uint8Array {
  if (typeof value !== "string" || value.length === 0 || value.length > maximum || !BASE64URL.test(value)) {
    invalid(`${label} is not canonical base64url`);
  }
  if (value.length % 4 === 1) invalid(`${label} is not canonical base64url`);
  const decoded = Buffer.from(value, "base64url");
  if (decoded.toString("base64url") !== value) invalid(`${label} is not canonical base64url`);
  return new Uint8Array(decoded);
}

function encodeBase64url(value: Uint8Array): string {
  return Buffer.from(value).toString("base64url");
}

function rsaThumbprint(n: string, e: string): string {
  return createHash("sha256").update(canonicalize({ e, kty: "RSA", n })).digest("base64url");
}

function bitLength(bytes: Uint8Array): number {
  const hex = Buffer.from(bytes).toString("hex");
  const value = BigInt("0x" + hex);
  return value === 0n ? 0 : value.toString(2).length;
}

function parseJwkEntry(entry: unknown): RsaSigningKey {
  if (!isRecord(entry)) integrity("JWKS entry is not an object");
  for (const field of PRIVATE_JWK_FIELDS) {
    if (field in entry) integrity("JWKS contains private key material");
  }
  if (entry.kty !== "RSA") integrity("JWKS entry kty is not RSA");
  if (entry.use !== undefined && entry.use !== "sig") integrity("JWKS entry use is not sig");
  if (entry.alg !== undefined && entry.alg !== "RS256") integrity("JWKS entry alg is not RS256");
  for (const key of Object.keys(entry)) {
    if (!RSA_JWK_FIELDS.has(key)) integrity("RSA JWK contains an unsupported field");
  }
  if (typeof entry.kid !== "string" || entry.kid.length === 0 || entry.kid !== entry.kid.trim() || entry.kid.length > 256 || CONTROL.test(entry.kid)) {
    integrity("JWKS entry kid is invalid");
  }
  const modulusBytes = decodeBase64urlStrict(entry.n, "JWKS RSA n", 2048);
  const exponentBytes = decodeBase64urlStrict(entry.e, "JWKS RSA e", 16);
  const modulus = BigInt("0x" + Buffer.from(modulusBytes).toString("hex"));
  const exponent = BigInt("0x" + Buffer.from(exponentBytes).toString("hex"));
  if (bitLength(modulusBytes) < 2048 || exponent < 3n || exponent % 2n === 0n) {
    integrity("RSA public key is too weak or malformed");
  }
  let publicKey: ReturnType<typeof createPublicKey>;
  try {
    publicKey = createPublicKey({ key: { kty: "RSA", n: entry.n as string, e: entry.e as string }, format: "jwk" });
  } catch {
    integrity("RSA public key is malformed");
  }
  const jwk = { kty: "RSA" as const, n: entry.n as string, e: entry.e as string };
  return { kid: entry.kid, publicKey, jwk, thumbprint: rsaThumbprint(jwk.n, jwk.e) };
}

function parseJwksDocument(document: unknown, config: OidcTrustConfig): Map<string, RsaSigningKey> {
  if (!isRecord(document) || Object.keys(document).length !== 1 || !Array.isArray(document.keys)) {
    integrity("JWKS document is malformed");
  }
  const entries = document.keys as unknown[];
  if (entries.length === 0) integrity("JWKS contains no usable RS256 signing key");
  if (entries.length > config.maxKeys) throw contractError("limit_exceeded", "JWKS key count exceeds the configured limit");
  const keys = new Map<string, RsaSigningKey>();
  for (const entry of entries) {
    const parsed = parseJwkEntry(entry);
    if (keys.has(parsed.kid)) integrity("JWKS contains duplicate kid values");
    keys.set(parsed.kid, parsed);
  }
  if (keys.size === 0) integrity("JWKS contains no usable RS256 signing key");
  return keys;
}

function validateJwksResponse(response: unknown, config: OidcTrustConfig): unknown {
  if (!isRecord(response)) integrity("JwksFetcher must return a response object");
  const status = response.status;
  const contentType = response.contentType;
  const body = response.body;
  const finalUrl = response.finalUrl;
  if (typeof status !== "number" || !Number.isInteger(status) || status < 100 || status > 599) {
    integrity("JwksFetcher returned an invalid status");
  }
  if (typeof contentType !== "string" || typeof finalUrl !== "string" || !(body instanceof Uint8Array)) {
    integrity("JwksFetcher returned a malformed response");
  }
  if (finalUrl !== config.jwksUrl) integrity("JWKS endpoint redirect was rejected");
  if (status !== 200) throw contractError("unavailable", "JWKS endpoint did not return HTTP 200");
  const mediaType = contentType.split(";", 1)[0]!.trim().toLowerCase();
  if (!JWKS_MEDIA_TYPES.has(mediaType)) integrity("JWKS endpoint returned a non-JSON type");
  if (body.length === 0) integrity("JWKS response is empty");
  if (body.length > config.maxJwksBytes) throw contractError("limit_exceeded", "JWKS response exceeds the configured limit");
  try {
    return parseJson(body);
  } catch (error) {
    if (isContractError(error)) integrity("JWKS response is not strict JSON");
    throw error;
  }
}

async function awaitSharedRefresh(
  promise: Promise<void>,
  cancellation: Cancellation,
): Promise<void> {
  cancellation.throwIfCancelled();
  let detach: (() => void) | null = null;
  const cancelled = new Promise<never>((_, reject) => {
    detach = cancellation.onCancel(() => reject(contractError("cancelled", "operation cancelled")));
  });
  promise.catch(() => undefined);
  try {
    await Promise.race([promise, cancelled]);
  } finally {
    if (detach !== null) (detach as () => void)();
  }
  cancellation.throwIfCancelled();
}

/**
 * Verifies Keycloak-shaped RS256 JWTs with bounded, issuer-isolated JWKS
 * caching, singleflight unknown-kid refresh, cooldown and refresh-window
 * limits. No refresh, retry or fallback happens without an explicit verify call.
 */
export class OidcTokenVerifier {
  private readonly _states: Map<string, IssuerState>;
  private readonly _fetcher: JwksFetcher;

  constructor(configs: readonly OidcTrustConfig[], jwksFetcher: JwksFetcher) {
    if (!Array.isArray(configs) || configs.length === 0) {
      invalidConfiguration("at least one OidcTrustConfig is required");
    }
    if (!isRecord(jwksFetcher) || typeof jwksFetcher.fetch !== "function") {
      invalidConfiguration("a JwksFetcher port with fetch() is required");
    }
    const states = new Map<string, IssuerState>();
    for (const config of configs) {
      if (!(config instanceof OidcTrustConfig)) invalidConfiguration("OidcTokenVerifier accepts OidcTrustConfig instances");
      if (states.has(config.issuer)) invalidConfiguration("duplicate OIDC issuer configuration");
      states.set(config.issuer, {
        config,
        keys: null,
        fetchedAt: null,
        lastRefreshAttempt: null,
        unknownKidAttempts: [],
        refreshPromise: null,
      });
    }
    this._states = states;
    this._fetcher = jwksFetcher;
  }

  async verify(
    credential: OidcCredential,
    expectation: OidcTokenExpectation,
    options: { deadline: Deadline; cancellation: Cancellation },
  ): Promise<VerifiedOidcToken> {
    const { deadline, cancellation } = requireAsyncOptions(options);
    if (!(credential instanceof OidcCredential)) invalid("credential must be an OidcCredential");
    if (!isRecord(expectation) || typeof expectation.issuer !== "string" || typeof expectation.audience !== "string" || !(expectation.effectiveNow instanceof Date) || !Number.isFinite(expectation.effectiveNow.getTime())) {
      invalid("OIDC expectation requires issuer, audience and effectiveNow");
    }
    cancellation.throwIfCancelled();
    const state = this._states.get(expectation.issuer);
    if (state === undefined) {
      // R3: an expectation issuer outside the configured allowlist is a caller
      // configuration error; a token whose iss claim differs is unauthenticated.
      invalid("OIDC expectation issuer is not configured");
    }
    const config = state.config;
    if (!config.allowedAudiences.includes(expectation.audience)) {
      unauthenticated("expected audience is not configured for this issuer");
    }
    const now = expectation.effectiveNow;
    const nowMs = now.getTime();
    const token = rawCredential(credential);
    if (new TextEncoder().encode(token).length > config.maxTokenBytes) {
      throw contractError("limit_exceeded", "access token exceeds the configured maximum size");
    }
    const parsed = parseCompactToken(token, config);
    const claims = validateClaims(parsed.payload, config, expectation.audience, nowMs);
    const key = await this._keyFor(state, parsed.kid, nowMs / 1000, { deadline, cancellation });
    cancellation.throwIfCancelled();
    let signatureValid = false;
    try {
      signatureValid = cryptoVerify("sha256", parsed.signingInput, key.publicKey, parsed.signature);
    } catch {
      signatureValid = false;
    }
    if (!signatureValid) unauthenticated("JWS signature is invalid");
    const subjectDigest = externalSubjectDigest({ issuer: claims.issuer, subject: claims.subject });
    return Object.freeze({
      issuer: claims.issuer,
      clientId: claims.clientId,
      audiences: Object.freeze([...claims.audiences]),
      issuedAt: claims.issuedAt,
      notBefore: claims.notBefore,
      expiresAt: claims.expiresAt,
      subjectDigest,
      keyThumbprint: key.thumbprint,
      verifiedKid: key.kid,
    });
  }

  private isFresh(state: IssuerState, nowSeconds: number): boolean {
    return state.keys !== null
      && state.fetchedAt !== null
      && nowSeconds >= state.fetchedAt
      && nowSeconds - state.fetchedAt < state.config.cacheTtlSeconds;
  }

  private async _keyFor(
    state: IssuerState,
    kid: string,
    nowSeconds: number,
    options: { deadline: Deadline; cancellation: Cancellation },
  ): Promise<RsaSigningKey> {
    const config = state.config;
    while (true) {
      if (this.isFresh(state, nowSeconds) && state.keys !== null) {
        const cached = state.keys.get(kid);
        if (cached !== undefined) return cached;
      }
      if (state.refreshPromise !== null) {
        const shared = state.refreshPromise;
        await awaitSharedRefresh(shared, options.cancellation);
        // Re-evaluate after the shared refresh; the loop joins any newer flight
        // and otherwise falls through to the cooldown decision, so waiters share
        // the leader's key set or bounded error without starting a second fetch.
        if (state.refreshPromise === shared) state.refreshPromise = null;
        continue;
      }
      break;
    }
    if (state.lastRefreshAttempt !== null) {
      const elapsed = nowSeconds - state.lastRefreshAttempt;
      if (elapsed < 0) throw contractError("clock_regression", "verification clock moved backwards");
      if (elapsed < config.refreshCooldownSeconds) {
        if (this.isFresh(state, nowSeconds)) unauthenticated("signing key is unknown");
        throw contractError("rate_limited", "JWKS refresh is rate limited");
      }
    }
    const cachePresent = state.keys !== null;
    if (cachePresent && this.isFresh(state, nowSeconds)) {
      const cutoff = nowSeconds - config.refreshWindowSeconds;
      state.unknownKidAttempts = state.unknownKidAttempts.filter((attempt) => attempt >= cutoff);
      if (state.unknownKidAttempts.length >= config.maxUnknownKidRefreshes) {
        throw contractError("rate_limited", "unknown-kid refresh budget is exhausted");
      }
      state.unknownKidAttempts.push(nowSeconds);
    }
    state.lastRefreshAttempt = nowSeconds;
    const refresh = this._refresh(state, nowSeconds, options);
    state.refreshPromise = refresh;
    try {
      await refresh;
    } finally {
      if (state.refreshPromise === refresh) state.refreshPromise = null;
    }
    const keys = state.keys;
    if (keys === null || !this.isFresh(state, nowSeconds)) unauthenticated("signing key is unknown");
    const key = keys!.get(kid);
    if (key === undefined) unauthenticated("signing key is unknown");
    return key;
  }

  private async _refresh(
    state: IssuerState,
    nowSeconds: number,
    options: { deadline: Deadline; cancellation: Cancellation },
  ): Promise<void> {
    const config = state.config;
    try {
      options.cancellation.throwIfCancelled();
      const limits: JwksFetchLimits = {
        timeoutMs: Math.round(config.timeoutSeconds * 1000),
        maxJwksBytes: config.maxJwksBytes,
        maxKeys: config.maxKeys,
      };
      const response = await this._fetcher.fetch(config.jwksUrl, limits, {
        deadline: options.deadline,
        cancellation: options.cancellation,
      });
      options.cancellation.throwIfCancelled();
      const document = validateJwksResponse(response, config);
      state.keys = parseJwksDocument(document, config);
      state.fetchedAt = nowSeconds;
    } catch (error) {
      state.keys = null;
      state.fetchedAt = null;
      if (isContractError(error)) throw error;
      if (options.cancellation.cancelled) throw contractError("cancelled", "operation cancelled");
      if (isTimeoutFailure(error)) throw contractError("timeout", "JWKS endpoint timed out");
      throw contractError("unavailable", "JWKS endpoint is unavailable");
    }
  }
}

interface ParsedToken {
  readonly kid: string;
  readonly payload: Record<string, unknown>;
  readonly signingInput: Uint8Array;
  readonly signature: Uint8Array;
}

function parseCompactToken(token: string, config: OidcTrustConfig): ParsedToken {
  if (token.length === 0 || CONTROL.test(token) || /\s/.test(token)) invalid("access token is malformed");
  const parts = token.split(".");
  if (parts.length !== 3) invalid("access token is not a compact JWS");
  const headerRaw = decodeBase64urlStrict(parts[0], "JWT header", config.maxTokenBytes);
  const payloadRaw = decodeBase64urlStrict(parts[1], "JWT payload", config.maxTokenBytes);
  const signature = decodeBase64urlStrict(parts[2], "JWT signature", 2048);
  let header: unknown;
  let payload: unknown;
  try {
    header = parseJson(headerRaw);
    payload = parseJson(payloadRaw);
  } catch (error) {
    if (isContractError(error)) invalid("JWT header or payload is not strict JSON");
    throw error;
  }
  if (!isRecord(header) || !isRecord(payload)) invalid("JWS header and payload must be objects");
  for (const key of Object.keys(header)) {
    if (key !== "alg" && key !== "typ" && key !== "kid") {
      invalid("JWS header contains a forbidden or unknown parameter");
    }
  }
  if (header.alg !== "RS256") invalid("JWS algorithm is not RS256");
  if (header.typ !== undefined && header.typ !== "JWT") invalid("JWS typ is invalid");
  if (typeof header.kid !== "string" || header.kid.length === 0 || header.kid.length > 256 || header.kid !== header.kid.trim() || CONTROL.test(header.kid)) {
    invalid("JWS kid is invalid");
  }
  const signingInput = Buffer.from(`${parts[0]}.${parts[1]}`, "ascii");
  return { kid: header.kid, payload, signingInput: new Uint8Array(signingInput), signature };
}

interface ValidatedClaims {
  readonly issuer: string;
  readonly subject: string;
  readonly clientId: string;
  readonly audiences: readonly string[];
  readonly issuedAt: Date;
  readonly notBefore: Date;
  readonly expiresAt: Date;
}

function claimText(value: unknown, label: string, maximum: number): string {
  if (typeof value !== "string" || value.length === 0 || value !== value.trim() || value.length > maximum || CONTROL.test(value)) {
    invalid(`${label} has an invalid type or value`);
  }
  return value;
}

function numericDate(value: unknown, label: string): number {
  if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) {
    invalid(`${label} must be a finite positive NumericDate`);
  }
  const millis = value * 1000;
  if (!Number.isFinite(millis) || Math.abs(millis) > 8.64e15) invalid(`${label} is out of range`);
  const parsed = new Date(millis);
  if (Number.isNaN(parsed.getTime()) || parsed.getUTCFullYear() > 9999) invalid(`${label} is out of range`);
  return value;
}

function validateClaims(
  payload: Record<string, unknown>,
  config: OidcTrustConfig,
  expectedAudience: string,
  nowMs: number,
): ValidatedClaims {
  const issuer = claimText(payload.iss, "iss", 2048);
  if (issuer !== config.issuer) unauthenticated("issuer does not match the configured issuer");
  const subject = claimText(payload.sub, "sub", 512);
  const tokenType = claimText(payload.typ, "typ", 64);
  if (tokenType !== "Bearer") unauthenticated("only Bearer access tokens are accepted");
  const authorizedParty = claimText(payload.azp, "azp", 256);
  if (!/^[a-z][a-z0-9_-]{0,127}$/.test(authorizedParty)) unauthenticated("azp is not a Foundation client identifier");
  if (config.allowedClientIds !== null && !config.allowedClientIds.includes(authorizedParty)) {
    unauthenticated("client is not allowed for this issuer");
  }
  for (const claimName of ["client_id", "clientId"]) {
    if (claimName in payload && payload[claimName] !== authorizedParty) {
      unauthenticated("client claims are inconsistent");
    }
  }
  const audienceValue = payload.aud;
  let audiences: string[];
  if (typeof audienceValue === "string") {
    audiences = [audienceValue];
  } else if (Array.isArray(audienceValue) && audienceValue.length > 0) {
    audiences = audienceValue as string[];
  } else {
    invalid("aud claim has an invalid type");
  }
  for (const audience of audiences) {
    if (typeof audience !== "string" || audience.length === 0 || audience.length > 512 || CONTROL.test(audience)) {
      invalid("aud claim contains an invalid value");
    }
  }
  if (new Set(audiences).size !== audiences.length) invalid("aud claim contains duplicates");
  if (!audiences.includes(expectedAudience)) unauthenticated("required audience is absent");

  const issuedAtSeconds = numericDate(payload.iat, "iat");
  const expiresAtSeconds = numericDate(payload.exp, "exp");
  const notBeforeSeconds = numericDate(payload.nbf, "nbf");
  const nowSeconds = nowMs / 1000;
  const skew = config.maxClockSkewSeconds;
  if (issuedAtSeconds > nowSeconds + skew) unauthenticated("iat is unreasonably in the future");
  if (expiresAtSeconds <= issuedAtSeconds) invalid("exp must follow iat");
  if (nowSeconds >= expiresAtSeconds) unauthenticated("token has expired");
  if (nowSeconds + skew < notBeforeSeconds) unauthenticated("token is not yet valid");
  if (notBeforeSeconds >= expiresAtSeconds) invalid("nbf must precede exp");
  return {
    issuer,
    subject,
    clientId: authorizedParty,
    audiences,
    issuedAt: new Date(issuedAtSeconds * 1000),
    notBefore: new Date(notBeforeSeconds * 1000),
    expiresAt: new Date(expiresAtSeconds * 1000),
  };
}
