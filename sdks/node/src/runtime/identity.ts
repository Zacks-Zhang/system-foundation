import {
  parseSnapshotTime,
  principalContextMaterial,
  verifyActorAssertion,
} from "@foundation/sdk-core";
import type { ActorAssertionReference } from "@foundation/sdk-core";

import { Cancellation, Deadline } from "../ports/contracts.js";
import { contractError, errorName, isContractError, isRecord } from "./errors.js";
import { OidcCredential, OidcTokenVerifier } from "./jwks.js";
import type { JwksFetcher, OidcTrustConfig, VerifiedOidcToken } from "./jwks.js";
import type { TrustBundleMaterial } from "./trust-material.js";

type RecordValue = Record<string, unknown>;

const CANONICAL_UINT64 = /^(?:0|[1-9][0-9]{0,19})$/;
const MAX_UINT64 = (1n << 64n) - 1n;
const REQUEST_ID = /^(?:[0-9a-f]{32}|[a-z][a-z0-9_-]{0,127})$/;
const ID = /^[a-z][a-z0-9_-]{0,127}$/;
const CONTROL = /[\x00-\x1f\x7f]/;
const ACTOR_KINDS = new Set(["CALLER_ONLY", "END_USER"]);
const METHODS = new Set(["OIDC_USER", "OAUTH_CLIENT", "BFF_SESSION", "DELEGATION", "WORKLOAD"]);
const OIDC_EXPECTATION_KEYS = new Set([
  "issuer", "audience", "tenantId", "expectedActorKind", "effectiveNow", "mappingSource", "sourceRequestId",
]);
const ACTOR_EXPECTATION_KEYS = new Set([
  "expectedIssuer", "expectedAudiences", "effectiveNow", "trustMaterial", "sourceRequestId",
]);
const VERIFIER_KEYS = new Set(["oidcTrust", "jwksFetcher"]);

function invalid(message: string): never {
  throw contractError("invalid_request", message);
}

function invalidConfiguration(message: string): never {
  throw contractError("invalid_configuration", message);
}

function integrity(message: string): never {
  throw contractError("integrity_error", message);
}

function unauthenticated(message: string): never {
  throw contractError("unauthenticated", message);
}

function deepFreeze<T>(value: T, seen = new WeakSet<object>()): T {
  if (value === null || typeof value !== "object") return value;
  if (seen.has(value as object)) return value;
  seen.add(value as object);
  if (!Object.isFrozen(value)) Object.freeze(value);
  for (const child of Object.values(value as RecordValue)) deepFreeze(child, seen);
  return value;
}

function sealedClone<T>(value: T): T {
  return deepFreeze(structuredClone(value));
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

function requireDate(value: unknown, label: string): Date {
  if (!(value instanceof Date) || !Number.isFinite(value.getTime())) invalid(`${label} must be a valid Date`);
  return value;
}

function canonicalUint64(value: unknown, label: string): string {
  if (typeof value !== "string" || !CANONICAL_UINT64.test(value) || BigInt(value) > MAX_UINT64) {
    integrity(`${label} must be a canonical uint64 string`);
  }
  return value;
}

function isTimeoutFailure(error: unknown): boolean {
  if (errorName(error) === "TimeoutError") return true;
  return error instanceof Error && error.name === "TimeoutError";
}

function requestIdValue(value: unknown, label: string): string {
  if (typeof value !== "string" || !REQUEST_ID.test(value)) invalid(`${label} must be a canonical request id`);
  return value;
}

export type ActorKind = "CALLER_ONLY" | "END_USER";
export type IdentityMethod = "OIDC_USER" | "OAUTH_CLIENT" | "BFF_SESSION" | "DELEGATION" | "WORKLOAD";

const ASSERTION_RAW = new WeakMap<object, RecordValue>();
const ASSERTION_TOKEN = Symbol("ActorAssertionCredential");

/** Opaque wrapper around a closed ActorAssertion object; repr never echoes it. */
export class ActorAssertionCredential {
  private constructor(value: RecordValue, token: symbol) {
    if (token !== ASSERTION_TOKEN) invalid("ActorAssertionCredential must be created with ActorAssertionCredential.fromObject");
    ASSERTION_RAW.set(this, value);
    Object.freeze(this);
  }

  static fromObject(value: unknown): ActorAssertionCredential {
    if (!isRecord(value)) invalid("ActorAssertionCredential requires a closed ActorAssertion object");
    let clone: RecordValue;
    try {
      clone = structuredClone(value) as RecordValue;
    } catch {
      invalid("ActorAssertionCredential requires structured-cloneable JSON data");
    }
    return new ActorAssertionCredential(clone, ASSERTION_TOKEN);
  }

  toString(): string {
    return "ActorAssertionCredential([sealed])";
  }

  [Symbol.for("nodejs.util.inspect.custom")](): string {
    return this.toString();
  }
}

function rawAssertion(value: unknown): RecordValue {
  if (typeof value !== "object" || value === null || !ASSERTION_RAW.has(value)) {
    invalid("credential must be an ActorAssertionCredential");
  }
  return ASSERTION_RAW.get(value)!;
}

/** Only verified external facts are handed to the mapping boundary; no token claims leak. */
export interface VerifiedExternalIdentity {
  readonly issuer: string;
  readonly clientId: string;
  readonly audiences: readonly string[];
  readonly issuedAt: Date;
  readonly notBefore: Date;
  readonly expiresAt: Date;
  readonly subjectDigest: string;
  readonly keyThumbprint: string;
}

export interface VerifiedIdentityMapping {
  readonly principal: unknown;
  readonly principalDigest: string;
  readonly identityRevision: string;
  readonly identityEpoch: string;
  readonly orgUnits?: unknown;
}

export interface IdentityMappingSource {
  resolveMapping(
    verifiedExternal: VerifiedExternalIdentity,
    expectation: OidcIdentityExpectation,
    options: { deadline: Deadline; cancellation: Cancellation },
  ): Promise<VerifiedIdentityMapping>;
}

export interface OidcIdentityExpectationInit {
  readonly issuer: string;
  readonly audience: string;
  readonly tenantId: string;
  readonly expectedActorKind: ActorKind;
  readonly effectiveNow: Date;
  readonly mappingSource: IdentityMappingSource;
  readonly sourceRequestId?: string;
}

export class OidcIdentityExpectation {
  readonly issuer: string;
  readonly audience: string;
  readonly tenantId: string;
  readonly expectedActorKind: ActorKind;
  readonly effectiveNow: Date;
  readonly mappingSource: IdentityMappingSource;
  readonly sourceRequestId: string | null;

  constructor(init: OidcIdentityExpectationInit) {
    if (!isRecord(init)) invalid("OidcIdentityExpectation requires an object");
    for (const key of Object.keys(init)) {
      if (!OIDC_EXPECTATION_KEYS.has(key)) invalid(`OidcIdentityExpectation contains an unknown member: ${key}`);
    }
    if (typeof init.issuer !== "string" || init.issuer.length === 0 || init.issuer.length > 2048 || CONTROL.test(init.issuer)) {
      invalid("OIDC expectation issuer must be a bounded string");
    }
    if (typeof init.audience !== "string" || init.audience.length === 0 || init.audience.length > 512 || CONTROL.test(init.audience)) {
      invalid("OIDC expectation audience must be a bounded string");
    }
    if (typeof init.tenantId !== "string" || !ID.test(init.tenantId)) invalid("OIDC expectation tenant_id must be a canonical id");
    if (typeof init.expectedActorKind !== "string" || !ACTOR_KINDS.has(init.expectedActorKind)) {
      invalid("OIDC expectation expectedActorKind must be CALLER_ONLY or END_USER");
    }
    const effectiveNow = requireDate(init.effectiveNow, "effectiveNow");
    if (!isRecord(init.mappingSource) || typeof init.mappingSource.resolveMapping !== "function") {
      invalidConfiguration("OIDC expectation requires an IdentityMappingSource with resolveMapping()");
    }
    this.sourceRequestId = init.sourceRequestId === undefined
      ? null
      : requestIdValue(init.sourceRequestId, "sourceRequestId");
    this.issuer = init.issuer;
    this.audience = init.audience;
    this.tenantId = init.tenantId;
    this.expectedActorKind = init.expectedActorKind;
    this.effectiveNow = new Date(effectiveNow.getTime());
    this.mappingSource = init.mappingSource;
    Object.freeze(this);
  }
}

export interface ActorAssertionExpectationInit {
  readonly expectedIssuer: string;
  readonly expectedAudiences: readonly string[];
  readonly effectiveNow: Date;
  readonly trustMaterial: TrustBundleMaterial;
  readonly sourceRequestId?: string;
}

export class ActorAssertionExpectation {
  readonly expectedIssuer: string;
  readonly expectedAudiences: readonly string[];
  readonly effectiveNow: Date;
  readonly trustMaterial: TrustBundleMaterial;
  readonly sourceRequestId: string | null;

  constructor(init: ActorAssertionExpectationInit) {
    if (!isRecord(init)) invalid("ActorAssertionExpectation requires an object");
    for (const key of Object.keys(init)) {
      if (!ACTOR_EXPECTATION_KEYS.has(key)) invalid(`ActorAssertionExpectation contains an unknown member: ${key}`);
    }
    if (typeof init.expectedIssuer !== "string" || init.expectedIssuer.length === 0 || init.expectedIssuer.length > 2048 || CONTROL.test(init.expectedIssuer)) {
      invalid("ActorAssertion expectation expectedIssuer must be a bounded string");
    }
    if (!Array.isArray(init.expectedAudiences) || init.expectedAudiences.length === 0) {
      invalid("ActorAssertion expectation expectedAudiences must be a non-empty array");
    }
    const audiences: string[] = [];
    for (const audience of init.expectedAudiences) {
      if (typeof audience !== "string" || audience.length === 0 || audience.length > 2048 || CONTROL.test(audience)) {
        invalid("ActorAssertion expectation expectedAudiences must contain bounded strings");
      }
      audiences.push(audience);
    }
    if (new Set(audiences).size !== audiences.length) invalid("ActorAssertion expectation expectedAudiences must be unique");
    const effectiveNow = requireDate(init.effectiveNow, "effectiveNow");
    if (!isRecord(init.trustMaterial) || typeof init.trustMaterial.getActorAssertionKey !== "function") {
      invalid("ActorAssertion expectation requires a TrustBundleMaterial");
    }
    this.sourceRequestId = init.sourceRequestId === undefined
      ? null
      : requestIdValue(init.sourceRequestId, "sourceRequestId");
    this.expectedIssuer = init.expectedIssuer;
    this.expectedAudiences = Object.freeze(audiences);
    this.effectiveNow = new Date(effectiveNow.getTime());
    this.trustMaterial = init.trustMaterial;
    Object.freeze(this);
  }
}

export interface VerificationEvidenceProjection {
  readonly method: IdentityMethod;
  readonly verifiedAt: Date;
  readonly issuer: string;
  readonly subjectDigest: string;
  readonly keyThumbprint: string;
  readonly authTime: Date | null;
  readonly tokenIdDigest: string | null;
  readonly sourceRequestId: string | null;
}

export interface VerifiedIdentityFields {
  readonly principal: RecordValue;
  readonly principalDigest: string;
  readonly identityRevision: string;
  readonly identityEpoch: string;
  readonly actorKind: ActorKind;
  readonly method: IdentityMethod;
  readonly issuer: string;
  readonly externalSubjectDigest: string;
  readonly verifiedKid: string;
  readonly keyThumbprint: string;
  readonly expiresAt: Date;
  readonly execution: RecordValue | null;
  readonly actorContext: RecordValue | null;
  readonly assertionReference: ActorAssertionReference | null;
  readonly assertionDigest: string | null;
  readonly executionContextDigest: string | null;
  readonly verificationEvidence: VerificationEvidenceProjection;
}

const VERIFIED_IDENTITIES = new WeakSet<object>();
const IDENTITY_TOKEN = Symbol("VerifiedIdentity");

/**
 * Provenance-sealed result of IdentityVerifier.verify. Only objects created by
 * the verifier are accepted by ContextFactory.create; forged plain objects or
 * prototype copies are rejected.
 */
export class VerifiedIdentity {
  readonly principal: Readonly<RecordValue>;
  readonly principalDigest: string;
  readonly identityRevision: string;
  readonly identityEpoch: string;
  readonly actorKind: ActorKind;
  readonly method: IdentityMethod;
  readonly issuer: string;
  readonly externalSubjectDigest: string;
  readonly verifiedKid: string;
  readonly keyThumbprint: string;
  readonly expiresAt: Date;
  readonly execution: Readonly<RecordValue> | null;
  readonly actorContext: Readonly<RecordValue> | null;
  readonly assertionReference: ActorAssertionReference | null;
  readonly assertionDigest: string | null;
  readonly executionContextDigest: string | null;
  readonly verificationEvidence: VerificationEvidenceProjection;

  constructor(fields: VerifiedIdentityFields, token: symbol) {
    if (token !== IDENTITY_TOKEN) invalid("VerifiedIdentity can only be created by IdentityVerifier.verify");
    this.principal = sealedClone(fields.principal);
    this.principalDigest = fields.principalDigest;
    this.identityRevision = fields.identityRevision;
    this.identityEpoch = fields.identityEpoch;
    this.actorKind = fields.actorKind;
    this.method = fields.method;
    this.issuer = fields.issuer;
    this.externalSubjectDigest = fields.externalSubjectDigest;
    this.verifiedKid = fields.verifiedKid;
    this.keyThumbprint = fields.keyThumbprint;
    this.expiresAt = new Date(fields.expiresAt.getTime());
    this.execution = fields.execution === null ? null : sealedClone(fields.execution);
    this.actorContext = fields.actorContext === null ? null : sealedClone(fields.actorContext);
    this.assertionReference = fields.assertionReference === null
      ? null
      : Object.freeze({ ...fields.assertionReference });
    this.assertionDigest = fields.assertionDigest;
    this.executionContextDigest = fields.executionContextDigest;
    this.verificationEvidence = Object.freeze({
      ...fields.verificationEvidence,
      verifiedAt: new Date(fields.verificationEvidence.verifiedAt.getTime()),
      authTime: fields.verificationEvidence.authTime === null
        ? null
        : new Date(fields.verificationEvidence.authTime.getTime()),
    });
    VERIFIED_IDENTITIES.add(this);
    Object.freeze(this);
  }
}

export function isVerifiedIdentity(value: unknown): value is VerifiedIdentity {
  return typeof value === "object" && value !== null && VERIFIED_IDENTITIES.has(value);
}

function sealIdentity(fields: VerifiedIdentityFields): VerifiedIdentity {
  return new VerifiedIdentity(fields, IDENTITY_TOKEN);
}

export interface IdentityVerifierInit {
  readonly oidcTrust?: readonly OidcTrustConfig[];
  readonly jwksFetcher?: JwksFetcher;
}

export class IdentityVerifier {
  private readonly _oidc: OidcTokenVerifier | null;

  constructor(init: IdentityVerifierInit) {
    if (!isRecord(init)) invalidConfiguration("IdentityVerifier must be constructed from an object");
    for (const key of Object.keys(init)) {
      if (!VERIFIER_KEYS.has(key)) invalidConfiguration(`IdentityVerifier contains an unknown member: ${key}`);
    }
    const configs = init.oidcTrust ?? [];
    if (!Array.isArray(configs)) invalidConfiguration("oidcTrust must be an array of OidcTrustConfig");
    if (configs.length > 0) {
      if (init.jwksFetcher === undefined) invalidConfiguration("jwksFetcher is required when oidcTrust is configured");
      this._oidc = new OidcTokenVerifier(configs, init.jwksFetcher as JwksFetcher);
    } else {
      if (init.jwksFetcher !== undefined && (!isRecord(init.jwksFetcher) || typeof init.jwksFetcher.fetch !== "function")) {
        invalidConfiguration("jwksFetcher must provide fetch()");
      }
      this._oidc = null;
    }
    Object.freeze(this);
  }

  async verify(
    credential: OidcCredential | ActorAssertionCredential,
    expectation: OidcIdentityExpectation | ActorAssertionExpectation,
    options: { deadline: Deadline; cancellation: Cancellation },
  ): Promise<VerifiedIdentity> {
    const asyncOptions = requireAsyncOptions(options);
    asyncOptions.cancellation.throwIfCancelled();
    if (credential instanceof OidcCredential) {
      if (!(expectation instanceof OidcIdentityExpectation)) invalid("OIDC credential requires an OidcIdentityExpectation");
      return this._verifyOidc(credential, expectation, asyncOptions);
    }
    if (credential instanceof ActorAssertionCredential) {
      if (!(expectation instanceof ActorAssertionExpectation)) invalid("ActorAssertion credential requires an ActorAssertionExpectation");
      return this._verifyActorAssertion(credential, expectation, asyncOptions);
    }
    invalid("credential must be an OidcCredential or ActorAssertionCredential");
  }

  private async _verifyOidc(
    credential: OidcCredential,
    expectation: OidcIdentityExpectation,
    options: { deadline: Deadline; cancellation: Cancellation },
  ): Promise<VerifiedIdentity> {
    if (this._oidc === null) invalid("OIDC expectation issuer is not configured");
    const token: VerifiedOidcToken = await this._oidc.verify(
      credential,
      { issuer: expectation.issuer, audience: expectation.audience, effectiveNow: expectation.effectiveNow },
      options,
    );
    options.cancellation.throwIfCancelled();
    const verifiedExternal: VerifiedExternalIdentity = Object.freeze({
      issuer: token.issuer,
      clientId: token.clientId,
      audiences: Object.freeze([...token.audiences]),
      issuedAt: new Date(token.issuedAt.getTime()),
      notBefore: new Date(token.notBefore.getTime()),
      expiresAt: new Date(token.expiresAt.getTime()),
      subjectDigest: token.subjectDigest,
      keyThumbprint: token.keyThumbprint,
    });
    let mapping: unknown;
    try {
      mapping = await expectation.mappingSource.resolveMapping(verifiedExternal, expectation, options);
    } catch (error) {
      if (isContractError(error)) throw error;
      if (options.cancellation.cancelled) throw contractError("cancelled", "operation cancelled");
      if (isTimeoutFailure(error)) throw contractError("timeout", "identity mapping source timed out");
      throw contractError("unavailable", "identity mapping source is unavailable");
    }
    options.cancellation.throwIfCancelled();
    if (!isRecord(mapping)) integrity("mapping source must return a VerifiedIdentityMapping object");
    let principalMaterial: ReturnType<typeof principalContextMaterial>;
    try {
      principalMaterial = principalContextMaterial(mapping.principal);
    } catch {
      integrity("mapping principal is not a valid PrincipalContext");
    }
    const principal = principalMaterial.value;
    if (mapping.principalDigest !== principalMaterial.digest) {
      integrity("mapping principal_digest does not match the recomputed PrincipalContext digest");
    }
    if (principal.actor_kind !== expectation.expectedActorKind) {
      integrity("mapping principal actor_kind differs from the expected actor kind");
    }
    if (principal.tenant_id !== expectation.tenantId) {
      integrity("mapping principal tenant_id differs from the trusted tenant");
    }
    if (principal.actor_kind === "CALLER_ONLY" && principal.end_user !== null) {
      integrity("CALLER_ONLY principal cannot carry end_user");
    }
    if (principal.actor_kind === "END_USER" && principal.end_user === null) {
      integrity("END_USER principal requires end_user");
    }
    const identityRevision = canonicalUint64(mapping.identityRevision, "identity_revision");
    const identityEpoch = canonicalUint64(mapping.identityEpoch, "identity_epoch");
    const method: IdentityMethod = expectation.expectedActorKind === "END_USER" ? "OIDC_USER" : "OAUTH_CLIENT";
    return sealIdentity({
      principal: principalMaterial.value as RecordValue,
      principalDigest: principalMaterial.digest,
      identityRevision,
      identityEpoch,
      actorKind: expectation.expectedActorKind,
      method,
      issuer: token.issuer,
      externalSubjectDigest: token.subjectDigest,
      verifiedKid: token.verifiedKid,
      keyThumbprint: token.keyThumbprint,
      expiresAt: new Date(token.expiresAt.getTime()),
      execution: null,
      actorContext: null,
      assertionReference: null,
      assertionDigest: null,
      executionContextDigest: null,
      verificationEvidence: {
        method,
        verifiedAt: new Date(expectation.effectiveNow.getTime()),
        issuer: token.issuer,
        subjectDigest: token.subjectDigest,
        keyThumbprint: token.keyThumbprint,
        authTime: null,
        tokenIdDigest: null,
        sourceRequestId: expectation.sourceRequestId,
      },
    });
  }

  private async _verifyActorAssertion(
    credential: ActorAssertionCredential,
    expectation: ActorAssertionExpectation,
    options: { deadline: Deadline; cancellation: Cancellation },
  ): Promise<VerifiedIdentity> {
    const assertion = rawAssertion(credential);
    const trust = expectation.trustMaterial.validateActorAssertionExpectation({
      issuer: expectation.expectedIssuer,
      expectedAudiences: expectation.expectedAudiences,
      effectiveNow: expectation.effectiveNow,
    });
    let verification: ReturnType<typeof verifyActorAssertion>;
    try {
      verification = verifyActorAssertion(assertion, {
        trustView: expectation.trustMaterial,
        expectedIssuer: expectation.expectedIssuer,
        expectedAudiences: expectation.expectedAudiences,
        effectiveNow: expectation.effectiveNow,
      });
    } catch (error) {
      if (isContractError(error)) throw error;
      throw contractError("unauthenticated", "ActorAssertion verification failed");
    }
    options.cancellation.throwIfCancelled();
    const principal = verification.principal;
    const actorKind = principal.actor_kind;
    if (typeof actorKind !== "string" || !ACTOR_KINDS.has(actorKind)) integrity("ActorAssertion principal actor_kind is invalid");
    if (!trust.allowedActorKinds.includes(actorKind)) unauthenticated("actor kind is not allowed by issuer trust");
    expectation.trustMaterial.verifyAssertionReference(verification.reference, {
      actorKind,
      effectiveNow: expectation.effectiveNow,
    });
    const execution = verification.execution;
    const evidence = assertion.verification_evidence;
    if (!isRecord(evidence) || typeof evidence.method !== "string" || !METHODS.has(evidence.method)) {
      integrity("ActorAssertion verification evidence is invalid");
    }
    const expiresAt = parseSnapshotTime(assertion.expires_at, "ActorAssertion expires_at");
    const verifiedAt = parseSnapshotTime(evidence.verified_at, "verification_evidence.verified_at");
    const authTime = evidence.auth_time === undefined ? null : parseSnapshotTime(evidence.auth_time, "verification_evidence.auth_time");
    if (typeof evidence.issuer !== "string" || typeof evidence.subject_digest !== "string" || typeof evidence.key_thumbprint !== "string") {
      integrity("ActorAssertion verification evidence is incomplete");
    }
    const tokenIdDigest = evidence.token_id_digest === undefined ? null : evidence.token_id_digest;
    if (tokenIdDigest !== null && typeof tokenIdDigest !== "string") integrity("verification_evidence.token_id_digest is invalid");
    const sourceRequestId = typeof evidence.source_request_id === "string" ? evidence.source_request_id : null;
    if (sourceRequestId === null) integrity("ActorAssertion verification evidence omits source_request_id");
    const actorContext = verification.actorContext as RecordValue;
    return sealIdentity({
      principal: principal as RecordValue,
      principalDigest: actorContext.principal_digest as string,
      identityRevision: execution.identity_revision as string,
      identityEpoch: execution.identity_epoch as string,
      actorKind: actorKind as ActorKind,
      method: evidence.method as IdentityMethod,
      issuer: evidence.issuer,
      externalSubjectDigest: evidence.subject_digest,
      verifiedKid: verification.verifiedKid,
      keyThumbprint: verification.reference.actor_issuer_key_thumbprint,
      expiresAt,
      execution: execution as RecordValue,
      actorContext,
      assertionReference: verification.reference,
      assertionDigest: verification.assertionDigest,
      executionContextDigest: verification.executionDigest,
      verificationEvidence: {
        method: evidence.method as IdentityMethod,
        verifiedAt,
        issuer: evidence.issuer,
        subjectDigest: evidence.subject_digest,
        keyThumbprint: evidence.key_thumbprint,
        authTime,
        tokenIdDigest,
        sourceRequestId,
      },
    });
  }
}
