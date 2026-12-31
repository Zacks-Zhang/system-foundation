import { createHash, createPublicKey, randomBytes, verify as cryptoVerify } from "node:crypto";
import http from "node:http";
import https from "node:https";

import { canonicalize, externalSubjectDigest, parseJson } from "@foundation/sdk-core";
import { Cancellation, Deadline, OidcTrustConfig } from "@foundation/sdk-node";
import type { JwksFetchLimits, JwksFetcher, JwksHttpResponse } from "@foundation/sdk-node";

import { HttpError, LOGIN_NONCE_DOMAIN, base64UrlDecodeStrict, domainDigestText, timingSafeEqualStrings } from "./security.js";
import type { OidcConfig, PortalProfile } from "./config.js";

const VERIFIER = /^[A-Za-z0-9._~-]{43,128}$/;
const BASE64URL = /^[A-Za-z0-9_-]+$/;
const CONTROL = /[\x00-\x1f\x7f]/;
const UTC_TIME = /^(?!0000)[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/;
const PRIVATE_JWK_FIELDS = ["d", "p", "q", "dp", "dq", "qi", "oth"];
const RSA_JWK_FIELDS = new Set(["kid", "kty", "alg", "use", "key_ops", "n", "e", "x5c", "x5t", "x5t#S256"]);
const JWKS_MEDIA_TYPES = new Set(["application/json", "application/jwk-set+json"]);

export interface PkcePair {
  readonly verifier: string;
  readonly challenge: string;
  readonly method: "S256";
}

export function generateCodeVerifier(): string {
  return randomBytes(32).toString("base64url");
}

export function codeChallengeS256(verifier: string): string {
  if (typeof verifier !== "string" || !VERIFIER.test(verifier)) {
    throw new HttpError(400, "invalid_request", "code_verifier must be 43..128 unreserved characters");
  }
  return createHash("sha256").update(verifier, "ascii").digest("base64url");
}

export function generatePkce(): PkcePair {
  const verifier = generateCodeVerifier();
  return { verifier, challenge: codeChallengeS256(verifier), method: "S256" };
}

export function generateState(): string {
  return randomBytes(32).toString("base64url");
}

export function generateNonce(): string {
  return randomBytes(32).toString("base64url");
}

export function computeNonceDigest(nonce: string): string {
  return domainDigestText(LOGIN_NONCE_DOMAIN, nonce);
}

export function buildAuthorizationUrl(
  config: { readonly authorizationEndpoint: string; readonly clientId: string },
  input: { readonly state: string; readonly nonce: string; readonly codeChallenge: string; readonly redirectUri: string; readonly clientId?: string },
): string {
  const url = new URL(config.authorizationEndpoint);
  if (url.search !== "" || url.hash !== "") throw new HttpError(500, "internal", "authorization endpoint must not carry query or fragment");
  const params = new URLSearchParams();
  params.set("response_type", "code");
  params.set("client_id", input.clientId ?? config.clientId);
  params.set("redirect_uri", input.redirectUri);
  params.set("scope", "openid");
  params.set("state", input.state);
  params.set("nonce", input.nonce);
  params.set("code_challenge", input.codeChallenge);
  params.set("code_challenge_method", "S256");
  url.search = params.toString();
  return url.toString();
}

export interface HttpFormResponse {
  readonly status: number;
  readonly contentType: string;
  readonly body: Uint8Array;
}

export interface NodeHttpOptions {
  readonly timeoutMs: number;
  readonly maxBytes: number;
  readonly headers?: Readonly<Record<string, string>>;
}

export function nodeHttpGet(
  target: string,
  options: NodeHttpOptions,
): Promise<HttpFormResponse> {
  return new Promise((resolve, reject) => {
    let settled = false;
    const finishError = (error: Error): void => {
      if (settled) return;
      settled = true;
      reject(error);
    };
    const url = new URL(target);
    if (url.protocol !== "http:" && url.protocol !== "https:") {
      finishError(new HttpError(400, "invalid_request", "unsupported URL scheme"));
      return;
    }
    const transport = url.protocol === "https:" ? https : http;
    const request = transport.request(
      url,
      { method: "GET", headers: { accept: "application/json", ...(options.headers ?? {}) }, agent: false },
      (response) => {
        const chunks: Buffer[] = [];
        let total = 0;
        response.on("data", (chunk: Buffer | string) => {
          const buffer = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
          total += buffer.length;
          if (total > options.maxBytes) {
            request.destroy();
            finishError(new HttpError(503, "unavailable", "response exceeded size limit"));
            return;
          }
          chunks.push(buffer);
        });
        response.on("end", () => {
          if (settled) return;
          settled = true;
          resolve({
            status: response.statusCode ?? 0,
            contentType: String(response.headers["content-type"] ?? ""),
            body: new Uint8Array(Buffer.concat(chunks)),
          });
        });
        response.on("error", () => finishError(new HttpError(503, "unavailable", "response stream error")));
      },
    );
    request.setTimeout(options.timeoutMs, () => {
      request.destroy();
      finishError(new HttpError(503, "unavailable", "request timed out"));
    });
    request.on("error", () => finishError(new HttpError(503, "unavailable", "request failed")));
    request.end();
  });
}

export class NodeJwksFetcher implements JwksFetcher {
  async fetch(jwksUrl: string, limits: JwksFetchLimits, options: { deadline: unknown; cancellation: { throwIfCancelled(): void } }): Promise<JwksHttpResponse> {
    options.cancellation.throwIfCancelled();
    const response = await nodeHttpGet(jwksUrl, {
      timeoutMs: limits.timeoutMs,
      maxBytes: limits.maxJwksBytes,
    });
    // Redirects are never followed: redirect statuses are returned with the
    // original URL so the caller rejects any non-200 or URL change.
    return {
      status: response.status,
      contentType: response.contentType,
      body: response.body,
      finalUrl: jwksUrl,
    };
  }
}

export function postForm(
  target: string,
  form: Readonly<Record<string, string>>,
  options: { readonly timeoutMs: number; readonly maxBytes: number },
): Promise<HttpFormResponse> {
  return new Promise((resolve, reject) => {
    let settled = false;
    const finishError = (error: Error): void => {
      if (settled) return;
      settled = true;
      reject(error);
    };
    const url = new URL(target);
    if (url.protocol !== "http:" && url.protocol !== "https:") {
      finishError(new HttpError(400, "invalid_request", "unsupported URL scheme"));
      return;
    }
    const body = Buffer.from(new URLSearchParams(form).toString(), "utf8");
    const transport = url.protocol === "https:" ? https : http;
    const request = transport.request(
      url,
      {
        method: "POST",
        agent: false,
        headers: {
          accept: "application/json",
          "content-type": "application/x-www-form-urlencoded",
          "content-length": String(body.length),
        },
      },
      (response) => {
        const chunks: Buffer[] = [];
        let total = 0;
        response.on("data", (chunk: Buffer | string) => {
          const buffer = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
          total += buffer.length;
          if (total > options.maxBytes) {
            request.destroy();
            finishError(new HttpError(503, "unavailable", "token response exceeded size limit"));
            return;
          }
          chunks.push(buffer);
        });
        response.on("end", () => {
          if (settled) return;
          settled = true;
          resolve({
            status: response.statusCode ?? 0,
            contentType: String(response.headers["content-type"] ?? ""),
            body: new Uint8Array(Buffer.concat(chunks)),
          });
        });
        response.on("error", () => finishError(new HttpError(503, "unavailable", "token response stream error")));
      },
    );
    request.setTimeout(options.timeoutMs, () => {
      request.destroy();
      finishError(new HttpError(503, "unavailable", "token request timed out"));
    });
    request.on("error", () => finishError(new HttpError(503, "unavailable", "token request failed")));
    request.write(body);
    request.end();
  });
}

export interface TokenResponse {
  readonly idToken: string;
  readonly accessToken: string;
  readonly refreshToken: string;
  readonly tokenType: "Bearer";
}

function parseTokenResponse(body: Uint8Array, requireIdToken: boolean): TokenResponse {
  let parsed: unknown;
  try {
    parsed = parseJson(body);
  } catch {
    throw new HttpError(401, "unauthenticated", "token response is not strict JSON");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new HttpError(401, "unauthenticated", "token response must be a JSON object");
  }
  const record = parsed as Record<string, unknown>;
  if (record.token_type !== "Bearer") {
    throw new HttpError(401, "unauthenticated", "token_type must be Bearer");
  }
  const requireString = (name: string, maximum = 65_536): string => {
    const value = record[name];
    if (typeof value !== "string" || value.length === 0 || value.length > maximum || CONTROL.test(value)) {
      throw new HttpError(401, "unauthenticated", `token response ${name} is invalid`);
    }
    return value;
  };
  const idToken = record.id_token;
  if (requireIdToken || idToken !== undefined) {
    if (typeof idToken !== "string" || idToken.length === 0 || idToken.length > 65_536 || CONTROL.test(idToken)) {
      throw new HttpError(401, "unauthenticated", "token response id_token is invalid");
    }
  }
  return {
    idToken: typeof idToken === "string" ? idToken : "",
    accessToken: requireString("access_token"),
    refreshToken: requireString("refresh_token"),
    tokenType: "Bearer",
  };
}

export async function exchangeAuthorizationCode(
  config: OidcConfig,
  clientSecret: string,
  input: { readonly code: string; readonly redirectUri: string; readonly codeVerifier: string },
): Promise<TokenResponse> {
  const response = await postForm(
    config.tokenEndpoint,
    {
      grant_type: "authorization_code",
      code: input.code,
      redirect_uri: input.redirectUri,
      client_id: config.clientId,
      client_secret: clientSecret,
      code_verifier: input.codeVerifier,
    },
    { timeoutMs: config.timeoutMs, maxBytes: 1_048_576 },
  );
  if (response.status !== 200) {
    if (response.status >= 500 || response.status < 400) {
      throw new HttpError(503, "unavailable", "token endpoint is unavailable");
    }
    throw new HttpError(401, "unauthenticated", "authorization code exchange was rejected");
  }
  return parseTokenResponse(response.body, true);
}

export async function refreshTokens(
  config: OidcConfig,
  clientSecret: string,
  refreshToken: string,
): Promise<TokenResponse> {
  const response = await postForm(
    config.tokenEndpoint,
    {
      grant_type: "refresh_token",
      refresh_token: refreshToken,
      client_id: config.clientId,
      client_secret: clientSecret,
    },
    { timeoutMs: config.timeoutMs, maxBytes: 1_048_576 },
  );
  if (response.status !== 200) {
    if (response.status >= 500 || response.status < 400) {
      throw new HttpError(503, "unavailable", "token endpoint is unavailable");
    }
    throw new HttpError(401, "unauthenticated", "refresh token was rejected");
  }
  return parseTokenResponse(response.body, false);
}

export interface RevocationOutcome {
  readonly ok: boolean;
  readonly errorCode?: string;
}

export async function revokeToken(
  config: OidcConfig,
  clientSecret: string,
  token: string,
  tokenTypeHint: "refresh_token" | "access_token",
): Promise<RevocationOutcome> {
  try {
    const response = await postForm(
      config.revocationEndpoint,
      {
        token,
        token_type_hint: tokenTypeHint,
        client_id: config.clientId,
        client_secret: clientSecret,
      },
      { timeoutMs: config.timeoutMs, maxBytes: 65_536 },
    );
    if (response.status === 200) return { ok: true };
    if (response.status >= 300 && response.status < 400) return { ok: false, errorCode: "redirect" };
    return { ok: false, errorCode: `http_${response.status}` };
  } catch (error) {
    if (error instanceof HttpError) {
      return { ok: false, errorCode: error.message === "token request timed out" ? "timeout" : "unreachable" };
    }
    return { ok: false, errorCode: "unreachable" };
  }
}

function rsaThumbprint(n: string, e: string): string {
  return createHash("sha256").update(canonicalize({ e, kty: "RSA", n })).digest("base64url");
}

function bitLength(bytes: Uint8Array): number {
  const value = BigInt("0x" + Buffer.from(bytes).toString("hex"));
  return value === 0n ? 0 : value.toString(2).length;
}

function decodeBase64urlStrict(value: unknown, label: string, maximum: number): Uint8Array {
  if (typeof value !== "string" || value.length === 0 || value.length > maximum || !BASE64URL.test(value)) {
    throw new HttpError(401, "unauthenticated", `${label} is not canonical base64url`);
  }
  if (value.length % 4 === 1) throw new HttpError(401, "unauthenticated", `${label} is not canonical base64url`);
  const decoded = Buffer.from(value, "base64url");
  if (decoded.toString("base64url") !== value) {
    throw new HttpError(401, "unauthenticated", `${label} is not canonical base64url`);
  }
  return new Uint8Array(decoded);
}

interface RsaSigningKey {
  readonly kid: string;
  readonly publicKey: ReturnType<typeof createPublicKey>;
  readonly thumbprint: string;
}

function parseJwksDocument(document: unknown, config: OidcTrustConfig): Map<string, RsaSigningKey> {
  if (typeof document !== "object" || document === null || Array.isArray(document)) {
    throw new HttpError(503, "unavailable", "JWKS document is malformed");
  }
  const record = document as Record<string, unknown>;
  if (Object.keys(record).length !== 1 || !Array.isArray(record.keys)) {
    throw new HttpError(503, "unavailable", "JWKS document is malformed");
  }
  const entries = record.keys as unknown[];
  if (entries.length === 0 || entries.length > config.maxKeys) {
    throw new HttpError(503, "unavailable", "JWKS key count is outside limits");
  }
  const keys = new Map<string, RsaSigningKey>();
  for (const entry of entries) {
    if (typeof entry !== "object" || entry === null || Array.isArray(entry)) {
      throw new HttpError(503, "unavailable", "JWKS entry is malformed");
    }
    const jwk = entry as Record<string, unknown>;
    for (const field of PRIVATE_JWK_FIELDS) {
      if (field in jwk) throw new HttpError(503, "unavailable", "JWKS contains private key material");
    }
    if (jwk.kty !== "RSA") continue;
    const entryUse = jwk.use === undefined ? "sig" : jwk.use;
    const entryAlg = jwk.alg === undefined ? "RS256" : jwk.alg;
    if (entryUse !== "sig" || entryAlg !== "RS256") continue;
    for (const key of Object.keys(jwk)) {
      if (!RSA_JWK_FIELDS.has(key)) throw new HttpError(503, "unavailable", "RSA JWK contains an unsupported field");
    }
    if (typeof jwk.kid !== "string" || jwk.kid.length === 0 || jwk.kid !== jwk.kid.trim() || jwk.kid.length > 256 || CONTROL.test(jwk.kid)) {
      throw new HttpError(503, "unavailable", "JWKS entry kid is invalid");
    }
    const modulusBytes = decodeBase64urlStrict(jwk.n, "JWKS RSA n", 2048);
    const exponentBytes = decodeBase64urlStrict(jwk.e, "JWKS RSA e", 16);
    const modulus = BigInt("0x" + Buffer.from(modulusBytes).toString("hex"));
    const exponent = BigInt("0x" + Buffer.from(exponentBytes).toString("hex"));
    if (bitLength(modulusBytes) < 2048 || exponent < 3n || exponent % 2n === 0n) {
      throw new HttpError(503, "unavailable", "RSA public key is too weak or malformed");
    }
    let publicKey: ReturnType<typeof createPublicKey>;
    try {
      publicKey = createPublicKey({ key: { kty: "RSA", n: jwk.n as string, e: jwk.e as string }, format: "jwk" });
    } catch {
      throw new HttpError(503, "unavailable", "RSA public key is malformed");
    }
    if (keys.has(jwk.kid)) throw new HttpError(503, "unavailable", "JWKS contains duplicate kid values");
    keys.set(jwk.kid, {
      kid: jwk.kid,
      publicKey,
      thumbprint: rsaThumbprint(jwk.n as string, jwk.e as string),
    });
  }
  if (keys.size === 0) throw new HttpError(503, "unavailable", "JWKS contains no usable RS256 signing key");
  return keys;
}

interface IssuerState {
  keys: Map<string, RsaSigningKey> | null;
  fetchedAt: number | null;
  lastRefreshAttempt: number | null;
  unknownKidAttempts: number[];
  refreshPromise: Promise<void> | null;
}

export interface IdTokenVerifierInit {
  readonly issuer: string;
  readonly clientId: string;
  readonly allowedClientIds: readonly string[];
  readonly jwksUrl: string;
  readonly forTestsOnly: boolean;
  readonly timeoutSeconds: number;
  readonly cacheTtlSeconds?: number;
  readonly refreshCooldownSeconds?: number;
  readonly maxUnknownKidRefreshes?: number;
  readonly refreshWindowSeconds?: number;
  readonly maxClockSkewSeconds: number;
  readonly maxTokenBytes: number;
  readonly maxJwksBytes: number;
  readonly maxKeys: number;
  readonly fetcher?: JwksFetcher;
}

export function idTokenVerifierFromConfig(
  config: OidcConfig,
  profile: PortalProfile,
  fetcher: JwksFetcher = new NodeJwksFetcher(),
): IdTokenVerifier {
  return new IdTokenVerifier({
    issuer: config.issuer,
    clientId: config.clientId,
    allowedClientIds: config.allowedClientIds,
    jwksUrl: config.jwksUrl,
    forTestsOnly: profile === "isolated-test",
    timeoutSeconds: Math.max(0.5, config.timeoutMs / 1000),
    maxClockSkewSeconds: config.clockSkewSeconds,
    maxTokenBytes: config.maxTokenBytes,
    maxJwksBytes: config.maxJwksBytes,
    maxKeys: config.maxKeys,
    fetcher,
  });
}

export interface VerifiedIdToken {
  readonly issuer: string;
  readonly subject: string;
  readonly subjectDigest: string;
  readonly clientId: string;
  readonly audiences: readonly string[];
  readonly issuedAt: Date;
  readonly notBefore: Date;
  readonly expiresAt: Date;
  readonly authTime: Date | null;
  readonly keyThumbprint: string;
  readonly verifiedKid: string;
}

export class IdTokenVerifier {
  private readonly config: OidcTrustConfig;
  private readonly clientId: string;
  private readonly fetcher: JwksFetcher;
  private readonly state: IssuerState = {
    keys: null,
    fetchedAt: null,
    lastRefreshAttempt: null,
    unknownKidAttempts: [],
    refreshPromise: null,
  };

  constructor(init: IdTokenVerifierInit) {
    this.config = new OidcTrustConfig({
      issuer: init.issuer,
      allowedAudiences: [init.clientId],
      allowedClientIds: [...init.allowedClientIds],
      jwksUrl: init.jwksUrl,
      allowedAlgorithms: ["RS256"],
      forTestsOnly: init.forTestsOnly,
      timeoutSeconds: init.timeoutSeconds,
      ...(init.cacheTtlSeconds === undefined ? {} : { cacheTtlSeconds: init.cacheTtlSeconds }),
      ...(init.refreshCooldownSeconds === undefined ? {} : { refreshCooldownSeconds: init.refreshCooldownSeconds }),
      ...(init.maxUnknownKidRefreshes === undefined ? {} : { maxUnknownKidRefreshes: init.maxUnknownKidRefreshes }),
      ...(init.refreshWindowSeconds === undefined ? {} : { refreshWindowSeconds: init.refreshWindowSeconds }),
      maxClockSkewSeconds: init.maxClockSkewSeconds,
      maxTokenBytes: init.maxTokenBytes,
      maxJwksBytes: init.maxJwksBytes,
      maxKeys: init.maxKeys,
    });
    if (!this.config.allowedClientIds?.includes(init.clientId)) {
      throw new HttpError(500, "internal", "ID token verifier client id is not allowed");
    }
    this.clientId = init.clientId;
    this.fetcher = init.fetcher ?? new NodeJwksFetcher();
  }

  async verify(
    token: string,
    options: { readonly expectedNonceDigest: string | null; readonly effectiveNow: Date },
  ): Promise<VerifiedIdToken> {
    const config = this.config;
    const now = options.effectiveNow;
    if (!(now instanceof Date) || !Number.isFinite(now.getTime())) {
      throw new HttpError(500, "internal", "effectiveNow is invalid");
    }
    if (typeof token !== "string" || token.length === 0 || CONTROL.test(token) || /\s/.test(token)) {
      throw new HttpError(401, "unauthenticated", "ID token is malformed");
    }
    if (new TextEncoder().encode(token).length > config.maxTokenBytes) {
      throw new HttpError(401, "unauthenticated", "ID token exceeds the configured maximum size");
    }
    const parts = token.split(".");
    if (parts.length !== 3) throw new HttpError(401, "unauthenticated", "ID token is not a compact JWS");
    const headerRaw = decodeBase64urlStrict(parts[0], "JWT header", config.maxTokenBytes);
    const payloadRaw = decodeBase64urlStrict(parts[1], "JWT payload", config.maxTokenBytes);
    const signature = decodeBase64urlStrict(parts[2], "JWT signature", 2048);
    let header: unknown;
    let payload: unknown;
    try {
      header = parseJson(headerRaw);
      payload = parseJson(payloadRaw);
    } catch {
      throw new HttpError(401, "unauthenticated", "ID token JSON is not strict");
    }
    if (typeof header !== "object" || header === null || Array.isArray(header) || typeof payload !== "object" || payload === null || Array.isArray(payload)) {
      throw new HttpError(401, "unauthenticated", "ID token header and payload must be objects");
    }
    const headerRecord = header as Record<string, unknown>;
    for (const key of Object.keys(headerRecord)) {
      if (key !== "alg" && key !== "typ" && key !== "kid") {
        throw new HttpError(401, "unauthenticated", "ID token header contains a forbidden parameter");
      }
    }
    if (headerRecord.alg !== "RS256") throw new HttpError(401, "unauthenticated", "ID token alg is not RS256");
    if (headerRecord.typ !== undefined && headerRecord.typ !== "JWT") {
      throw new HttpError(401, "unauthenticated", "ID token typ is invalid");
    }
    if (typeof headerRecord.kid !== "string" || headerRecord.kid.length === 0 || headerRecord.kid.length > 256 || headerRecord.kid !== headerRecord.kid.trim() || CONTROL.test(headerRecord.kid)) {
      throw new HttpError(401, "unauthenticated", "ID token kid is invalid");
    }
    const claims = this.validateClaims(payload as Record<string, unknown>, options.expectedNonceDigest, now);
    const key = await this.keyFor(headerRecord.kid, now.getTime() / 1000);
    const signingInput = Buffer.from(`${parts[0]}.${parts[1]}`, "ascii");
    let signatureValid = false;
    try {
      signatureValid = cryptoVerify("sha256", signingInput, key.publicKey, signature);
    } catch {
      signatureValid = false;
    }
    if (!signatureValid) throw new HttpError(401, "unauthenticated", "ID token signature is invalid");
    return Object.freeze({
      issuer: claims.issuer,
      subject: claims.subject,
      subjectDigest: externalSubjectDigest({ issuer: claims.issuer, subject: claims.subject }),
      clientId: claims.clientId,
      audiences: claims.audiences,
      issuedAt: claims.issuedAt,
      notBefore: claims.notBefore,
      expiresAt: claims.expiresAt,
      authTime: claims.authTime,
      keyThumbprint: key.thumbprint,
      verifiedKid: key.kid,
    });
  }

  private validateClaims(
    payload: Record<string, unknown>,
    expectedNonceDigest: string | null,
    now: Date,
  ): {
    issuer: string;
    subject: string;
    clientId: string;
    audiences: readonly string[];
    issuedAt: Date;
    notBefore: Date;
    expiresAt: Date;
    authTime: Date | null;
  } {
    const config = this.config;
    const claimText = (value: unknown, label: string, maximum: number): string => {
      if (typeof value !== "string" || value.length === 0 || value !== value.trim() || value.length > maximum || CONTROL.test(value)) {
        throw new HttpError(401, "unauthenticated", `ID token ${label} is invalid`);
      }
      return value;
    };
    const issuer = claimText(payload.iss, "iss", 2048);
    if (issuer !== config.issuer) throw new HttpError(401, "unauthenticated", "ID token issuer mismatch");
    const subject = claimText(payload.sub, "sub", 512);
    const audienceValue = payload.aud;
    let audiences: string[];
    if (typeof audienceValue === "string") {
      audiences = [audienceValue];
    } else if (Array.isArray(audienceValue) && audienceValue.length > 0) {
      audiences = audienceValue.map((item) => {
        if (typeof item !== "string" || item.length === 0 || item.length > 512 || CONTROL.test(item)) {
          throw new HttpError(401, "unauthenticated", "ID token aud contains an invalid value");
        }
        return item;
      });
    } else {
      throw new HttpError(401, "unauthenticated", "ID token aud is invalid");
    }
    if (new Set(audiences).size !== audiences.length) throw new HttpError(401, "unauthenticated", "ID token aud contains duplicates");
    if (!audiences.includes(this.clientId)) throw new HttpError(401, "unauthenticated", "ID token audience omits client_id");
    if (audiences.length > 1) {
      if (payload.azp !== this.clientId) throw new HttpError(401, "unauthenticated", "ID token azp mismatch for multi-audience");
    } else if (payload.azp !== undefined && payload.azp !== this.clientId) {
      throw new HttpError(401, "unauthenticated", "ID token azp differs from client_id");
    }
    const clientId = this.clientId;
    const numericDate = (value: unknown, label: string): number => {
      if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) {
        throw new HttpError(401, "unauthenticated", `ID token ${label} is invalid`);
      }
      const millis = value * 1000;
      if (!Number.isFinite(millis) || Math.abs(millis) > 8.64e15) throw new HttpError(401, "unauthenticated", `ID token ${label} is out of range`);
      const parsed = new Date(millis);
      if (Number.isNaN(parsed.getTime()) || parsed.getUTCFullYear() > 9999) {
        throw new HttpError(401, "unauthenticated", `ID token ${label} is out of range`);
      }
      return value;
    };
    if (payload.typ !== undefined) {
      const tokenUse = claimText(payload.typ, "typ", 32);
      if (tokenUse !== "ID") throw new HttpError(401, "unauthenticated", "ID token payload typ is not ID");
    }
    const iat = numericDate(payload.iat, "iat");
    const exp = numericDate(payload.exp, "exp");
    const nbf = payload.nbf === undefined ? iat : numericDate(payload.nbf, "nbf");
    const nowSeconds = now.getTime() / 1000;
    const skew = config.maxClockSkewSeconds;
    if (iat > nowSeconds + skew) throw new HttpError(401, "unauthenticated", "ID token iat is in the future");
    if (exp <= iat) throw new HttpError(401, "unauthenticated", "ID token exp does not follow iat");
    if (nowSeconds >= exp) throw new HttpError(401, "unauthenticated", "ID token has expired");
    if (nowSeconds + skew < nbf) throw new HttpError(401, "unauthenticated", "ID token is not yet valid");
    if (nbf >= exp) throw new HttpError(401, "unauthenticated", "ID token nbf does not precede exp");
    if (expectedNonceDigest !== null) {
      const nonce = claimText(payload.nonce, "nonce", 512);
      const actualDigest = computeNonceDigest(nonce);
      if (!timingSafeEqualStrings(actualDigest, expectedNonceDigest)) {
        throw new HttpError(401, "unauthenticated", "ID token nonce mismatch");
      }
    } else if (payload.nonce !== undefined) {
      claimText(payload.nonce, "nonce", 512);
    }
    let authTime: Date | null = null;
    if (payload.auth_time !== undefined && payload.auth_time !== null) {
      const seconds = numericDate(payload.auth_time, "auth_time");
      authTime = new Date(seconds * 1000);
    }
    return {
      issuer,
      subject,
      clientId,
      audiences,
      issuedAt: new Date(iat * 1000),
      notBefore: new Date(nbf * 1000),
      expiresAt: new Date(exp * 1000),
      authTime,
    };
  }

  private isFresh(nowSeconds: number): boolean {
    return this.state.keys !== null
      && this.state.fetchedAt !== null
      && nowSeconds >= this.state.fetchedAt
      && nowSeconds - this.state.fetchedAt < this.config.cacheTtlSeconds;
  }

  private async keyFor(kid: string, nowSeconds: number): Promise<RsaSigningKey> {
    const config = this.config;
    while (true) {
      if (this.isFresh(nowSeconds) && this.state.keys !== null) {
        const cached = this.state.keys.get(kid);
        if (cached !== undefined) return cached;
      }
      if (this.state.refreshPromise !== null) {
        await this.state.refreshPromise;
        continue;
      }
      break;
    }
    if (this.state.lastRefreshAttempt !== null) {
      const elapsed = nowSeconds - this.state.lastRefreshAttempt;
      if (elapsed < 0) throw new HttpError(401, "unauthenticated", "verification clock moved backwards");
      if (elapsed < config.refreshCooldownSeconds) {
        if (this.isFresh(nowSeconds)) throw new HttpError(401, "unauthenticated", "ID token signing key is unknown");
        throw new HttpError(503, "unavailable", "JWKS refresh is rate limited");
      }
    }
    const cachePresent = this.state.keys !== null;
    if (cachePresent && this.isFresh(nowSeconds)) {
      const cutoff = nowSeconds - config.refreshWindowSeconds;
      this.state.unknownKidAttempts = this.state.unknownKidAttempts.filter((attempt) => attempt >= cutoff);
      if (this.state.unknownKidAttempts.length >= config.maxUnknownKidRefreshes) {
        throw new HttpError(503, "unavailable", "unknown-kid refresh budget is exhausted");
      }
      this.state.unknownKidAttempts.push(nowSeconds);
    }
    this.state.lastRefreshAttempt = nowSeconds;
    const refresh = this.refresh(nowSeconds);
    this.state.refreshPromise = refresh;
    try {
      await refresh;
    } finally {
      if (this.state.refreshPromise === refresh) this.state.refreshPromise = null;
    }
    const keys = this.state.keys;
    if (keys === null || !this.isFresh(nowSeconds)) throw new HttpError(401, "unauthenticated", "ID token signing key is unknown");
    const key = keys.get(kid);
    if (key === undefined) throw new HttpError(401, "unauthenticated", "ID token signing key is unknown");
    return key;
  }

  private async refresh(nowSeconds: number): Promise<void> {
    const config = this.config;
    try {
      const limits: JwksFetchLimits = {
        timeoutMs: Math.round(config.timeoutSeconds * 1000),
        maxJwksBytes: config.maxJwksBytes,
        maxKeys: config.maxKeys,
      };
      const response = await this.fetcher.fetch(config.jwksUrl, limits, {
        deadline: new Deadline(0n),
        cancellation: new Cancellation(),
      });
      if (response.status !== 200 || response.body.length === 0 || response.body.length > config.maxJwksBytes) {
        throw new HttpError(503, "unavailable", "JWKS endpoint did not return a valid bounded response");
      }
      if (response.finalUrl !== config.jwksUrl) throw new HttpError(503, "unavailable", "JWKS redirect was rejected");
      const mediaType = response.contentType.split(";", 1)[0]!.trim().toLowerCase();
      if (!JWKS_MEDIA_TYPES.has(mediaType)) throw new HttpError(503, "unavailable", "JWKS endpoint returned a non-JSON type");
      let document: unknown;
      try {
        document = parseJson(response.body);
      } catch {
        throw new HttpError(503, "unavailable", "JWKS response is not strict JSON");
      }
      this.state.keys = parseJwksDocument(document, config);
      this.state.fetchedAt = nowSeconds;
    } catch (error) {
      this.state.keys = null;
      this.state.fetchedAt = null;
      if (error instanceof HttpError) throw error;
      throw new HttpError(503, "unavailable", "JWKS endpoint is unavailable");
    }
  }
}

export function validateEpochIso(value: string): boolean {
  return UTC_TIME.test(value);
}

export { BASE64URL };
