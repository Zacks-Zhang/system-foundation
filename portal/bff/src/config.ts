const CANONICAL_ID = /^[a-z][a-z0-9_-]{0,127}$/;
const TENANT_ID = /^[a-z][a-z0-9-]{0,55}$/;
const UINT64 = /^(?:0|[1-9][0-9]{0,19})$/;
const MAX_UINT64 = 18446744073709551615n;
const PLACEHOLDER = /(?:change[_-]?me|replace[_-]?me|placeholder|^<.*>$)/i;
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "::1", "localhost"]);
const CONTROL = /[\x00-\x1f\x7f]/;

export type PortalProfile = "production" | "isolated-test";

export interface DbConfig {
  readonly host: string;
  readonly port: number;
  readonly name: string;
  readonly user: "foundation_core_app";
  readonly passwordFile: string;
  readonly sslmode: "disable" | "prefer" | "require" | "verify-full";
  readonly connectTimeoutSeconds: number;
  readonly statementTimeoutMs: number;
}

export interface OidcConfig {
  readonly issuer: string;
  readonly authorizationEndpoint: string;
  readonly tokenEndpoint: string;
  readonly revocationEndpoint: string;
  readonly endSessionEndpoint: string | null;
  readonly jwksUrl: string;
  readonly clientId: string;
  readonly clientSecretFile: string;
  readonly allowedAudiences: readonly string[];
  readonly allowedClientIds: readonly string[];
  readonly clockSkewSeconds: number;
  readonly timeoutMs: number;
  readonly maxTokenBytes: number;
  readonly maxJwksBytes: number;
  readonly maxKeys: number;
}

export interface CoreEndpointsConfig {
  readonly bootstrapUri: string;
  readonly attestationUri: string;
  readonly snapshotUri: string;
}

export interface BffFoundationConfig {
  readonly tenantId: string;
  readonly callerId: string;
  readonly foundationClientId: string;
  readonly membershipId: string | null;
  readonly trustDomain: string;
  readonly rootPinFile: string;
  readonly minTrustRevision: string;
  readonly trustEpoch: string;
  readonly materialFile: string;
  readonly bffManifestFile: string;
  readonly workloadId: string;
  readonly workloadIssuer: string;
  readonly workloadKid: string;
  readonly workloadKeyFile: string;
  readonly actorIssuer: string;
  readonly actorKid: string;
  readonly actorKeyFile: string;
  readonly apiAudience: string;
  readonly viewApiBaseUrl: string;
}

export interface BffLifecycleConfig {
  readonly sessionTtlSeconds: number;
  readonly sessionIdleSeconds: number;
  readonly loginTtlSeconds: number;
  readonly contextTtlSeconds: number;
  readonly actorAssertionTtlSeconds: number;
  readonly revocationRetryMaxAttempts: number;
  readonly revocationRetryBackoffMs: number;
  readonly upstreamTimeoutMs: number;
  readonly maxResponseBytes: number;
  readonly requestBodyMaxBytes: number;
}

export interface BffConfig {
  readonly profile: PortalProfile;
  readonly database: DbConfig;
  readonly httpHost: string;
  readonly httpPort: number;
  readonly origin: string;
  readonly redirectUri: string;
  readonly stateDir: string;
  readonly oidc: OidcConfig;
  readonly foundation: BffFoundationConfig;
  readonly lifecycle: BffLifecycleConfig;
  readonly core: CoreEndpointsConfig;
}

export interface ViewApiConfig {
  readonly profile: PortalProfile;
  readonly database: DbConfig;
  readonly bindHost: string;
  readonly bindPort: number;
  readonly publicOrigin: string;
  readonly stateDir: string;
  readonly tenantId: string;
  readonly trustDomain: string;
  readonly rootPinFile: string;
  readonly minTrustRevision: string;
  readonly trustEpoch: string;
  readonly materialFile: string;
  readonly manifestFile: string;
  readonly workloadId: string;
  readonly workloadIssuer: string;
  readonly workloadKid: string;
  readonly workloadKeyFile: string;
  readonly expectedBffIssuer: string;
  readonly expectedBffWorkloadId: string;
  readonly audience: string;
  readonly core: CoreEndpointsConfig;
}

type Env = Readonly<Record<string, string | undefined>>;

function invalid(message: string): never {
  throw new Error(`configuration_error: ${message}`);
}

function raw(env: Env, name: string, fallback?: string): string {
  const value = env[name];
  if (value === undefined || value === "") {
    if (fallback !== undefined) return fallback;
    invalid(`${name} is required`);
  }
  if (typeof value !== "string" || value.length > 4096 || value !== value.trim() || CONTROL.test(value)) {
    invalid(`${name} must be a bounded single-line value`);
  }
  if (PLACEHOLDER.test(value)) invalid(`${name} contains an invalid placeholder value`);
  return value;
}

function optional(env: Env, name: string): string | null {
  const value = env[name];
  if (value === undefined || value === "") return null;
  return raw(env, name);
}

function absPath(env: Env, name: string, fallback?: string): string {
  const value = raw(env, name, fallback);
  if (!value.startsWith("/") || value.includes("..") || CONTROL.test(value)) {
    invalid(`${name} must be an absolute clean path`);
  }
  return value;
}

function profileOf(env: Env, name: string): PortalProfile {
  const value = raw(env, name);
  if (value !== "production" && value !== "isolated-test") {
    invalid(`${name} must be production or isolated-test`);
  }
  return value;
}

function boundedInt(env: Env, name: string, fallback: number, minimum: number, maximum: number): number {
  const value = env[name] === undefined || env[name] === "" ? String(fallback) : raw(env, name);
  if (!/^-?[0-9]{1,9}$/.test(value)) invalid(`${name} must be an integer`);
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed < minimum || parsed > maximum) {
    invalid(`${name} must be between ${minimum} and ${maximum}`);
  }
  return parsed;
}

function optionalInt(env: Env, name: string, minimum: number, maximum: number): number | null {
  const value = optional(env, name);
  if (value === null) return null;
  if (!/^-?[0-9]{1,9}$/.test(value)) invalid(`${name} must be an integer`);
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed < minimum || parsed > maximum) {
    invalid(`${name} must be between ${minimum} and ${maximum}`);
  }
  return parsed;
}

function canonicalId(env: Env, name: string, pattern = CANONICAL_ID, fallback?: string): string {
  const value = raw(env, name, fallback);
  if (!pattern.test(value)) invalid(`${name} must be a canonical identifier`);
  return value;
}

function uint64(env: Env, name: string, fallback?: string): string {
  const value = raw(env, name, fallback);
  if (!UINT64.test(value) || BigInt(value) > MAX_UINT64) invalid(`${name} must be a canonical uint64`);
  return value;
}

function hostOf(url: URL): string {
  const host = url.hostname.toLowerCase();
  return host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
}

function validateHttpUrl(value: string, label: string, profile: PortalProfile): URL {
  if (!value || value.length > 2048 || /[\s\\]/.test(value) || CONTROL.test(value)) {
    invalid(`${label} must be a bounded URL`);
  }
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    invalid(`${label} must be an absolute URL`);
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") invalid(`${label} must use http or https`);
  if (parsed.username !== "" || parsed.password !== "") invalid(`${label} must not include userinfo`);
  if (parsed.hash !== "") invalid(`${label} must not include a fragment`);
  const scheme = parsed.protocol.slice(0, -1);
  if (scheme === "http") {
    if (profile === "production" || !LOOPBACK_HOSTS.has(hostOf(parsed))) {
      invalid(`${label} requires HTTPS outside isolated-test loopback`);
    }
  }
  return parsed;
}

function endpointUrl(env: Env, name: string, profile: PortalProfile, originUrl: URL, { allowQuery = false } = {}): string {
  const value = raw(env, name);
  const parsed = validateHttpUrl(value, name, profile);
  if (parsed.origin !== originUrl.origin) invalid(`${name} must share the issuer origin`);
  if (!allowQuery && parsed.search !== "") invalid(`${name} must not include a query string`);
  return parsed.toString();
}

function parseOrigin(value: string, label: string, profile: PortalProfile): string {
  const parsed = validateHttpUrl(value, label, profile);
  if (parsed.pathname !== "/" || parsed.search !== "" || parsed.hash !== "") {
    invalid(`${label} must be an exact origin`);
  }
  return parsed.origin;
}

function parseCsv(value: string, label: string, maximum = 64): string[] {
  const items = value.split(",").map((item) => item.trim());
  if (items.length === 0 || items.length > maximum || items.some((item) => item.length === 0 || item.length > 512 || /\s/.test(item) || CONTROL.test(item))) {
    invalid(`${label} must be a bounded comma-separated list`);
  }
  if (new Set(items).size !== items.length) invalid(`${label} must contain unique values`);
  return items;
}

function requireUriAudience(value: string, label: string): string {
  if (!/^[A-Za-z][A-Za-z0-9+.-]*:[^\s]+$/.test(value) || value.length > 2048) {
    invalid(`${label} must be an absolute URI`);
  }
  return value;
}

export function loadDbConfig(env: Env = process.env): DbConfig {
  const user = raw(env, "FOUNDATION_DB_USER");
  if (user !== "foundation_core_app") invalid("FOUNDATION_DB_USER must be foundation_core_app");
  const host = raw(env, "FOUNDATION_DB_HOST");
  if (/[\s/]/.test(host)) invalid("FOUNDATION_DB_HOST is invalid");
  const sslmode = raw(env, "FOUNDATION_DB_SSLMODE", "disable");
  if (!["disable", "prefer", "require", "verify-full"].includes(sslmode)) {
    invalid("FOUNDATION_DB_SSLMODE is not supported");
  }
  return Object.freeze({
    host,
    port: boundedInt(env, "FOUNDATION_DB_PORT", 5432, 1, 65535),
    name: raw(env, "FOUNDATION_DB_NAME"),
    user: "foundation_core_app" as const,
    passwordFile: absPath(env, "FOUNDATION_DB_PASSWORD_FILE"),
    sslmode: sslmode as DbConfig["sslmode"],
    connectTimeoutSeconds: boundedInt(env, "FOUNDATION_DB_CONNECT_TIMEOUT_SECONDS", 10, 1, 60),
    statementTimeoutMs: boundedInt(env, "FOUNDATION_DB_STATEMENT_TIMEOUT_MS", 60_000, 1000, 600_000),
  });
}

function loadCoreEndpoints(env: Env, profile: PortalProfile): CoreEndpointsConfig {
  const validate = (name: string, fallback: string): string => {
    const value = raw(env, name, fallback);
    const parsed = validateHttpUrl(value, name, profile);
    if (parsed.username || parsed.password || parsed.hash) invalid(`${name} must not contain credentials or fragments`);
    return value;
  };
  return Object.freeze({
    bootstrapUri: validate("FOUNDATION_CORE_BOOTSTRAP_URI", "https://core.foundation.invalid/bootstrap"),
    attestationUri: validate("FOUNDATION_CORE_ATTESTATION_URI", "https://core.foundation.invalid/attestation"),
    snapshotUri: validate("FOUNDATION_CORE_SNAPSHOT_URI", "https://core.foundation.invalid/snapshot"),
  });
}

function validateProtectedPath(env: Env, name: string): string {
  return absPath(env, name);
}

export function loadBffConfig(env: Env = process.env): BffConfig {
  const profile = profileOf(env, "FOUNDATION_PORTAL_PROFILE");
  const origin = parseOrigin(raw(env, "FOUNDATION_PORTAL_ORIGIN"), "FOUNDATION_PORTAL_ORIGIN", profile);
  const redirectUri = raw(env, "FOUNDATION_PORTAL_REDIRECT_URI");
  const redirect = validateHttpUrl(redirectUri, "FOUNDATION_PORTAL_REDIRECT_URI", profile);
  if (redirect.origin !== origin || redirect.pathname !== "/bff/callback" || redirect.search !== "") {
    invalid("FOUNDATION_PORTAL_REDIRECT_URI must be <origin>/bff/callback");
  }
  const issuer = raw(env, "FOUNDATION_PORTAL_OIDC_ISSUER");
  if (issuer.endsWith("/")) invalid("FOUNDATION_PORTAL_OIDC_ISSUER must not end with a slash");
  const issuerUrl = validateHttpUrl(issuer, "FOUNDATION_PORTAL_OIDC_ISSUER", profile);
  if (issuerUrl.pathname === "/") invalid("FOUNDATION_PORTAL_OIDC_ISSUER must include the realm path");
  const endSessionEndpoint = optional(env, "FOUNDATION_PORTAL_OIDC_END_SESSION_ENDPOINT");
  const clientId = canonicalId(env, "FOUNDATION_PORTAL_OIDC_CLIENT_ID");
  const audiences = parseCsv(raw(env, "FOUNDATION_PORTAL_OIDC_ALLOWED_AUDIENCES"), "FOUNDATION_PORTAL_OIDC_ALLOWED_AUDIENCES");
  for (const audience of audiences) requireUriAudience(audience, "FOUNDATION_PORTAL_OIDC_ALLOWED_AUDIENCES");
  const clientIdsRaw = optional(env, "FOUNDATION_PORTAL_OIDC_ALLOWED_CLIENT_IDS");
  const allowedClientIds = clientIdsRaw === null ? [clientId] : parseCsv(clientIdsRaw, "FOUNDATION_PORTAL_OIDC_ALLOWED_CLIENT_IDS", 256);
  if (allowedClientIds.some((item) => !CANONICAL_ID.test(item)) || !allowedClientIds.includes(clientId)) {
    invalid("FOUNDATION_PORTAL_OIDC_ALLOWED_CLIENT_IDS must include the configured client id");
  }
  const viewApiBaseUrlRaw = raw(env, "FOUNDATION_PORTAL_VIEW_API_BASE_URL");
  const viewApi = validateHttpUrl(viewApiBaseUrlRaw, "FOUNDATION_PORTAL_VIEW_API_BASE_URL", profile);
  if (viewApi.pathname !== "/" || viewApi.search !== "" || viewApi.hash !== "") {
    invalid("FOUNDATION_PORTAL_VIEW_API_BASE_URL must be an exact origin");
  }
  const workloadIssuer = requireUriAudience(raw(env, "FOUNDATION_PORTAL_WORKLOAD_ISSUER"), "FOUNDATION_PORTAL_WORKLOAD_ISSUER");
  const actorIssuer = requireUriAudience(raw(env, "FOUNDATION_PORTAL_ACTOR_ISSUER"), "FOUNDATION_PORTAL_ACTOR_ISSUER");
  const apiAudience = requireUriAudience(raw(env, "FOUNDATION_PORTAL_API_AUDIENCE"), "FOUNDATION_PORTAL_API_AUDIENCE");
  const contextTtlSeconds = boundedInt(env, "FOUNDATION_PORTAL_CONTEXT_TTL_SECONDS", 30, 1, 120);
  const actorAssertionTtlSeconds = boundedInt(env, "FOUNDATION_PORTAL_ACTOR_ASSERTION_TTL_SECONDS", 60, 1, 120);
  if (actorAssertionTtlSeconds <= contextTtlSeconds) {
    invalid("FOUNDATION_PORTAL_ACTOR_ASSERTION_TTL_SECONDS must exceed FOUNDATION_PORTAL_CONTEXT_TTL_SECONDS");
  }
  const stateDir = absPath(env, "FOUNDATION_PORTAL_STATE_DIR");
  const membership = optional(env, "FOUNDATION_PORTAL_MEMBERSHIP_ID");
  if (membership !== null && !CANONICAL_ID.test(membership)) invalid("FOUNDATION_PORTAL_MEMBERSHIP_ID must be a canonical id");
  const foundationClientId = canonicalId(env, "FOUNDATION_PORTAL_FOUNDATION_CLIENT_ID");
  if (foundationClientId !== clientId) invalid("FOUNDATION_PORTAL_FOUNDATION_CLIENT_ID must equal the OIDC client id");
  const foundation = Object.freeze({
    tenantId: canonicalId(env, "FOUNDATION_PORTAL_TENANT_ID", TENANT_ID),
    callerId: canonicalId(env, "FOUNDATION_PORTAL_CALLER_ID"),
    foundationClientId,
    membershipId: membership,
    trustDomain: canonicalId(env, "FOUNDATION_PORTAL_TRUST_DOMAIN"),
    rootPinFile: validateProtectedPath(env, "FOUNDATION_PORTAL_ROOT_PIN_FILE"),
    minTrustRevision: uint64(env, "FOUNDATION_PORTAL_MIN_TRUST_REVISION"),
    trustEpoch: uint64(env, "FOUNDATION_PORTAL_TRUST_EPOCH"),
    materialFile: validateProtectedPath(env, "FOUNDATION_PORTAL_MATERIAL_FILE"),
    bffManifestFile: validateProtectedPath(env, "FOUNDATION_PORTAL_BFF_MANIFEST_FILE"),
    workloadId: canonicalId(env, "FOUNDATION_PORTAL_WORKLOAD_ID"),
    workloadIssuer,
    workloadKid: canonicalId(env, "FOUNDATION_PORTAL_WORKLOAD_KID"),
    workloadKeyFile: validateProtectedPath(env, "FOUNDATION_PORTAL_WORKLOAD_KEY_FILE"),
    actorIssuer,
    actorKid: canonicalId(env, "FOUNDATION_PORTAL_ACTOR_KID"),
    actorKeyFile: validateProtectedPath(env, "FOUNDATION_PORTAL_ACTOR_KEY_FILE"),
    apiAudience,
    viewApiBaseUrl: viewApi.origin,
  });
  if (foundation.workloadId !== "portal-bff") invalid("FOUNDATION_PORTAL_WORKLOAD_ID must be portal-bff");
  const oidc: OidcConfig = Object.freeze({
    issuer,
    authorizationEndpoint: endpointUrl(env, "FOUNDATION_PORTAL_OIDC_AUTHORIZATION_ENDPOINT", profile, issuerUrl),
    tokenEndpoint: endpointUrl(env, "FOUNDATION_PORTAL_OIDC_TOKEN_ENDPOINT", profile, issuerUrl),
    revocationEndpoint: endpointUrl(env, "FOUNDATION_PORTAL_OIDC_REVOCATION_ENDPOINT", profile, issuerUrl),
    endSessionEndpoint: endSessionEndpoint === null ? null : endpointUrl(env, "FOUNDATION_PORTAL_OIDC_END_SESSION_ENDPOINT", profile, issuerUrl),
    jwksUrl: endpointUrl(env, "FOUNDATION_PORTAL_OIDC_JWKS_URL", profile, issuerUrl),
    clientId,
    clientSecretFile: validateProtectedPath(env, "FOUNDATION_PORTAL_OIDC_CLIENT_SECRET_FILE"),
    allowedAudiences: Object.freeze(audiences),
    allowedClientIds: Object.freeze(allowedClientIds),
    clockSkewSeconds: boundedInt(env, "FOUNDATION_PORTAL_OIDC_CLOCK_SKEW_SECONDS", 30, 0, 120),
    timeoutMs: boundedInt(env, "FOUNDATION_PORTAL_OIDC_TIMEOUT_MS", 5000, 250, 30_000),
    maxTokenBytes: boundedInt(env, "FOUNDATION_PORTAL_OIDC_MAX_TOKEN_BYTES", 16_384, 256, 65_536),
    maxJwksBytes: boundedInt(env, "FOUNDATION_PORTAL_OIDC_MAX_JWKS_BYTES", 1_048_576, 1024, 4_194_304),
    maxKeys: boundedInt(env, "FOUNDATION_PORTAL_OIDC_MAX_KEYS", 128, 1, 512),
  });
  if (!oidc.allowedAudiences.includes(foundation.apiAudience) && !oidc.allowedAudiences.includes(apiAudience)) {
    invalid("FOUNDATION_PORTAL_OIDC_ALLOWED_AUDIENCES must include FOUNDATION_PORTAL_API_AUDIENCE");
  }
  const lifecycle: BffLifecycleConfig = Object.freeze({
    sessionTtlSeconds: boundedInt(env, "FOUNDATION_PORTAL_SESSION_TTL_SECONDS", 3600, 300, 28_800),
    sessionIdleSeconds: boundedInt(env, "FOUNDATION_PORTAL_SESSION_IDLE_SECONDS", 900, 60, 3600),
    loginTtlSeconds: boundedInt(env, "FOUNDATION_PORTAL_LOGIN_TTL_SECONDS", 300, 60, 300),
    contextTtlSeconds,
    actorAssertionTtlSeconds,
    revocationRetryMaxAttempts: boundedInt(env, "FOUNDATION_PORTAL_REVOCATION_RETRY_MAX_ATTEMPTS", 5, 1, 20),
    revocationRetryBackoffMs: boundedInt(env, "FOUNDATION_PORTAL_REVOCATION_RETRY_BACKOFF_MS", 1000, 10, 60_000),
    upstreamTimeoutMs: boundedInt(env, "FOUNDATION_PORTAL_UPSTREAM_TIMEOUT_MS", 5000, 100, 30_000),
    maxResponseBytes: boundedInt(env, "FOUNDATION_PORTAL_MAX_RESPONSE_BYTES", 1_048_576, 1024, 16_777_216),
    requestBodyMaxBytes: 16 * 1024,
  });
  if (lifecycle.sessionIdleSeconds >= lifecycle.sessionTtlSeconds) {
    invalid("FOUNDATION_PORTAL_SESSION_IDLE_SECONDS must be below FOUNDATION_PORTAL_SESSION_TTL_SECONDS");
  }
  const host = raw(env, "FOUNDATION_PORTAL_HTTP_HOST", "127.0.0.1");
  if (/[\s/]/.test(host) || (!LOOPBACK_HOSTS.has(host) && profile !== "production")) {
    invalid("FOUNDATION_PORTAL_HTTP_HOST is invalid for the profile");
  }
  return Object.freeze({
    profile,
    database: loadDbConfig(env),
    httpHost: host,
    httpPort: boundedInt(env, "FOUNDATION_PORTAL_PORT", 8080, 1, 65535),
    origin,
    redirectUri: redirect.toString(),
    stateDir,
    oidc,
    foundation,
    lifecycle,
    core: loadCoreEndpoints(env, profile),
  });
}

export function loadViewApiConfig(env: Env = process.env): ViewApiConfig {
  const profile = profileOf(env, "FOUNDATION_VIEW_API_PROFILE");
  const publicOrigin = parseOrigin(raw(env, "FOUNDATION_VIEW_API_PUBLIC_ORIGIN"), "FOUNDATION_VIEW_API_PUBLIC_ORIGIN", profile);
  const audience = requireUriAudience(raw(env, "FOUNDATION_VIEW_API_AUDIENCE"), "FOUNDATION_VIEW_API_AUDIENCE");
  const expectedBffIssuer = requireUriAudience(raw(env, "FOUNDATION_VIEW_API_EXPECTED_BFF_ISSUER"), "FOUNDATION_VIEW_API_EXPECTED_BFF_ISSUER");
  const bindHost = raw(env, "FOUNDATION_VIEW_API_BIND_HOST", "127.0.0.1");
  if (/[\s/]/.test(bindHost) || (!LOOPBACK_HOSTS.has(bindHost) && profile !== "production")) {
    invalid("FOUNDATION_VIEW_API_BIND_HOST is invalid for the profile");
  }
  return Object.freeze({
    profile,
    database: loadDbConfig(env),
    bindHost,
    bindPort: boundedInt(env, "FOUNDATION_VIEW_API_PORT", 8090, 1, 65535),
    publicOrigin,
    stateDir: absPath(env, "FOUNDATION_VIEW_API_STATE_DIR"),
    tenantId: canonicalId(env, "FOUNDATION_VIEW_API_TENANT_ID", TENANT_ID),
    trustDomain: canonicalId(env, "FOUNDATION_VIEW_API_TRUST_DOMAIN"),
    rootPinFile: validateProtectedPath(env, "FOUNDATION_VIEW_API_ROOT_PIN_FILE"),
    minTrustRevision: uint64(env, "FOUNDATION_VIEW_API_MIN_TRUST_REVISION"),
    trustEpoch: uint64(env, "FOUNDATION_VIEW_API_TRUST_EPOCH"),
    materialFile: validateProtectedPath(env, "FOUNDATION_VIEW_API_MATERIAL_FILE"),
    manifestFile: validateProtectedPath(env, "FOUNDATION_VIEW_API_MANIFEST_FILE"),
    workloadId: canonicalId(env, "FOUNDATION_VIEW_API_WORKLOAD_ID"),
    workloadIssuer: requireUriAudience(raw(env, "FOUNDATION_VIEW_API_WORKLOAD_ISSUER"), "FOUNDATION_VIEW_API_WORKLOAD_ISSUER"),
    workloadKid: canonicalId(env, "FOUNDATION_VIEW_API_WORKLOAD_KID"),
    workloadKeyFile: validateProtectedPath(env, "FOUNDATION_VIEW_API_WORKLOAD_KEY_FILE"),
    expectedBffIssuer,
    expectedBffWorkloadId: canonicalId(env, "FOUNDATION_VIEW_API_EXPECTED_BFF_WORKLOAD_ID"),
    audience,
    core: loadCoreEndpoints(env, profile),
  });
}

export function optionalBffHttpPort(env: Env = process.env): number | null {
  return optionalInt(env, "FOUNDATION_PORTAL_PORT", 1, 65535);
}
