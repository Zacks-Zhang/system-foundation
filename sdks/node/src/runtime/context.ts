import { randomBytes } from "node:crypto";

import {
  attenuateAuthorizationScope,
  canonicalize,
  effectiveActionDigest,
  parseJson,
  parseSnapshotTime,
  prepareContextEnvelopeSigning,
  rawEnvelopeDigest,
  requestBindingDigest,
  validateActorContext,
  validateAuthorizationScope,
  verifyContextEnvelope,
} from "@foundation/sdk-core";
import type { ActorAssertionReference, VerifiedContext } from "@foundation/sdk-core";

import { KeyMetadata, KeyPurpose, signWithKeyProvider } from "../ports/contracts.js";
import { Cancellation, Deadline } from "../ports/contracts.js";
import { SdkConfig } from "./config.js";
import { contractError, errorName, isContractError, isRecord } from "./errors.js";
import { isVerifiedIdentity } from "./identity.js";
import type { VerifiedIdentity } from "./identity.js";
import { TrustBundleMaterial } from "./trust-material.js";

type RecordValue = Record<string, unknown>;

const ID = /^[a-z][a-z0-9_-]{0,127}$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const THUMBPRINT = /^[A-Za-z0-9_-]{43}$/;
const FIELD_NAME = /^[a-z][a-z0-9_]{0,63}$/;
const URI = /^[A-Za-z][A-Za-z0-9+.-]*:[^\s]+$/;
const CONTROL = /[\x00-\x1f\x7f]/;
const CANONICAL_UINT64 = /^(?:0|[1-9][0-9]{0,19})$/;
const MAX_UINT64 = (1n << 64n) - 1n;
const TRACEPARENT = /^00-(?!0{32})[0-9a-f]{32}-(?!0{16})[0-9a-f]{16}-0[01]$/;
const CONTEXT_ENVELOPE_SCHEMA = "omni.foundation.context-envelope.v1";
const MATERIAL_KEYS = new Set([
  "trustBundle", "effectiveAction", "resourceDescriptor", "declaredFields",
  "policyRevision", "trustRevision", "expectedResourceInstanceDigest",
]);
const SIGNING_KEY_KEYS = new Set(["keyRef", "kid", "issuer", "workloadId", "thumbprint"]);
const VERIFY_EXPECTATION_KEYS = new Set([
  "material", "expectedIssuer", "expectedWorkloadId", "expectedAudience", "effectiveNow", "parentContext", "enforceTime",
]);
const FACTORY_KEYS = new Set(["config", "signingKey", "materialSource"]);

function invalid(message: string): never {
  throw contractError("invalid_request", message);
}

function invalidConfiguration(message: string): never {
  throw contractError("invalid_configuration", message);
}

function integrity(message: string): never {
  throw contractError("integrity_error", message);
}

function forbidden(message: string): never {
  throw contractError("forbidden", message);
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

function safeClone<T>(value: T, label: string): T {
  try {
    return structuredClone(value);
  } catch {
    invalid(`${label} must be structured-cloneable JSON data`);
  }
}

function requireDate(value: unknown, label: string): Date {
  if (!(value instanceof Date) || !Number.isFinite(value.getTime())) invalid(`${label} must be a valid Date`);
  return value;
}

function canonicalUint64(value: unknown, label: string): string {
  if (typeof value !== "string" || !CANONICAL_UINT64.test(value) || BigInt(value) > MAX_UINT64) {
    invalid(`${label} must be a canonical uint64 string`);
  }
  return value;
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

function isTimeoutFailure(error: unknown): boolean {
  if (errorName(error) === "TimeoutError") return true;
  return error instanceof Error && error.name === "TimeoutError";
}

function boundedUri(value: unknown, label: string): string {
  if (typeof value !== "string" || value.length === 0 || value.length > 2048 || CONTROL.test(value) || !URI.test(value)) {
    invalid(`${label} must be a bounded absolute URI`);
  }
  return value;
}

function audienceOption(value: unknown, label: string): { wire: string | string[]; list: string[] } {
  if (typeof value === "string") {
    const audience = boundedUri(value, label);
    return { wire: audience, list: [audience] };
  }
  if (!Array.isArray(value) || value.length === 0 || value.length > 16) {
    invalid(`${label} must be a URI string or a non-empty string array`);
  }
  const list = value.map((item) => boundedUri(item, label));
  if (new Set(list).size !== list.length) invalid(`${label} must be unique`);
  return { wire: [...list], list };
}

function wireOptionExtensions(value: unknown): RecordValue {
  if (value === undefined || value === null) return {};
  if (!isRecord(value)) invalid("extensions must be an object");
  return safeClone(value, "extensions");
}

function jtiValue(excluded?: string): string {
  for (let attempt = 0; attempt < 4; attempt += 1) {
    const candidate = `jti_${randomBytes(16).toString("hex")}`;
    if (candidate !== excluded) return candidate;
  }
  throw contractError("unavailable", "jti generation did not produce a fresh identifier");
}

export interface VerifiedContextMaterialInit {
  readonly trustBundle: unknown;
  readonly effectiveAction: unknown;
  readonly resourceDescriptor: unknown;
  readonly declaredFields: readonly string[];
  readonly policyRevision: string;
  readonly trustRevision: string;
  readonly expectedResourceInstanceDigest?: string | null;
}

/**
 * Immutable material view consumed by ContextFactory. FS-03 provides the real
 * signed snapshot reader; the SDK only trusts this narrow injected boundary and
 * re-validates the tuple on every verify/create call.
 */
export class VerifiedContextMaterial {
  readonly trustBundle: Readonly<RecordValue>;
  readonly effectiveAction: Readonly<RecordValue>;
  readonly resourceDescriptor: Readonly<RecordValue>;
  readonly declaredFields: readonly string[];
  readonly policyRevision: string;
  readonly trustRevision: string;
  readonly expectedResourceInstanceDigest: string | null;

  constructor(init: VerifiedContextMaterialInit) {
    if (!isRecord(init)) invalid("VerifiedContextMaterial requires an object");
    for (const key of Object.keys(init)) {
      if (!MATERIAL_KEYS.has(key)) invalid(`VerifiedContextMaterial contains an unknown member: ${key}`);
    }
    let trustBundleSource: unknown = init.trustBundle;
    if (trustBundleSource instanceof Uint8Array) trustBundleSource = parseJson(trustBundleSource);
    if (!isRecord(trustBundleSource)) invalid("trust_bundle must be a closed TrustBundle object");
    const trustBundle = sealedClone(trustBundleSource);
    if (!isRecord(init.effectiveAction)) invalid("effective_action must be an EffectiveActionDescriptor object");
    let effectiveDigest: string;
    try {
      effectiveDigest = effectiveActionDigest(init.effectiveAction);
    } catch (error) {
      if (isContractError(error)) throw error;
      invalid("effective_action cannot be validated");
    }
    if (init.effectiveAction.action_descriptor_digest !== effectiveDigest) {
      integrity("EffectiveActionDescriptor self digest mismatch");
    }
    const effectiveAction = sealedClone(init.effectiveAction);
    if (!isRecord(init.resourceDescriptor)) invalid("resource_descriptor must be a ResourceDescriptor object");
    const resourceDescriptor = sealedClone(init.resourceDescriptor);
    if (!Array.isArray(init.declaredFields) || init.declaredFields.some((field) => typeof field !== "string" || !FIELD_NAME.test(field))) {
      invalid("declared_fields must be an array of canonical field names");
    }
    const declaredFields = Object.freeze([...init.declaredFields] as string[]);
    const policyRevision = canonicalUint64(init.policyRevision, "policy_revision");
    const trustRevision = canonicalUint64(init.trustRevision, "trust_revision");
    const expected = init.expectedResourceInstanceDigest ?? null;
    if (expected !== null && (typeof expected !== "string" || !DIGEST.test(expected))) {
      invalid("expected_resource_instance_digest must be a canonical sha256 digest or null");
    }
    this.trustBundle = trustBundle;
    this.effectiveAction = effectiveAction;
    this.resourceDescriptor = resourceDescriptor;
    this.declaredFields = declaredFields;
    this.policyRevision = policyRevision;
    this.trustRevision = trustRevision;
    this.expectedResourceInstanceDigest = expected;
    Object.freeze(this);
  }
}

/** Synchronous, no-I/O material boundary supplied by FS-03. */
export interface VerifiedMaterialSource {
  currentMaterial(): VerifiedContextMaterial;
}

export interface SigningKeyBindingInit {
  readonly keyRef: string;
  readonly kid: string;
  readonly issuer: string;
  readonly workloadId: string;
  readonly thumbprint: string;
}

/** Explicit KeyProvider reference bound to one workload signing key. */
export class SigningKeyBinding {
  readonly keyRef: string;
  readonly kid: string;
  readonly issuer: string;
  readonly workloadId: string;
  readonly thumbprint: string;

  constructor(init: SigningKeyBindingInit) {
    if (!isRecord(init)) invalidConfiguration("SigningKeyBinding requires an object");
    for (const key of Object.keys(init)) {
      if (!SIGNING_KEY_KEYS.has(key)) invalidConfiguration(`SigningKeyBinding contains an unknown member: ${key}`);
    }
    if (typeof init.keyRef !== "string" || init.keyRef.length === 0 || init.keyRef.length > 512) {
      invalidConfiguration("SigningKeyBinding keyRef must be a bounded non-empty string");
    }
    if (typeof init.kid !== "string" || !ID.test(init.kid)) invalidConfiguration("SigningKeyBinding kid must be a canonical id");
    if (typeof init.issuer !== "string" || init.issuer.length === 0 || init.issuer.length > 2048 || CONTROL.test(init.issuer) || !URI.test(init.issuer)) {
      invalidConfiguration("SigningKeyBinding issuer must be a bounded absolute URI");
    }
    if (typeof init.workloadId !== "string" || !ID.test(init.workloadId)) {
      invalidConfiguration("SigningKeyBinding workloadId must be a canonical id");
    }
    if (typeof init.thumbprint !== "string" || !THUMBPRINT.test(init.thumbprint)) {
      invalidConfiguration("SigningKeyBinding thumbprint must be a canonical RFC 7638 thumbprint");
    }
    this.keyRef = init.keyRef;
    this.kid = init.kid;
    this.issuer = init.issuer;
    this.workloadId = init.workloadId;
    this.thumbprint = init.thumbprint;
    Object.freeze(this);
  }
}

export interface ContextVerifyExpectationInit {
  readonly material: VerifiedContextMaterial;
  readonly expectedIssuer: string;
  readonly expectedWorkloadId: string;
  readonly expectedAudience: string;
  readonly effectiveNow: Date;
  readonly parentContext?: VerifiedContext | null;
  readonly enforceTime?: boolean;
}

export class ContextVerifyExpectation {
  readonly material: VerifiedContextMaterial;
  readonly expectedIssuer: string;
  readonly expectedWorkloadId: string;
  readonly expectedAudience: string;
  readonly effectiveNow: Date;
  readonly parentContext: VerifiedContext | undefined;
  readonly enforceTime: boolean | undefined;

  constructor(init: ContextVerifyExpectationInit) {
    if (!isRecord(init)) invalid("ContextVerifyExpectation requires an object");
    for (const key of Object.keys(init)) {
      if (!VERIFY_EXPECTATION_KEYS.has(key)) invalid(`ContextVerifyExpectation contains an unknown member: ${key}`);
    }
    if (!(init.material instanceof VerifiedContextMaterial)) {
      invalid("ContextVerifyExpectation requires a VerifiedContextMaterial");
    }
    const expectedIssuer = boundedUri(init.expectedIssuer, "expectedIssuer");
    if (typeof init.expectedWorkloadId !== "string" || !ID.test(init.expectedWorkloadId)) {
      invalid("expectedWorkloadId must be a canonical id");
    }
    const expectedAudience = boundedUri(init.expectedAudience, "expectedAudience");
    const effectiveNow = requireDate(init.effectiveNow, "effectiveNow");
    if (init.enforceTime !== undefined && typeof init.enforceTime !== "boolean") {
      invalid("enforceTime must be a boolean");
    }
    if (init.parentContext !== undefined && init.parentContext !== null && !isRecord(init.parentContext)) {
      invalid("parentContext must be a VerifiedContext or null");
    }
    this.material = init.material;
    this.expectedIssuer = expectedIssuer;
    this.expectedWorkloadId = init.expectedWorkloadId;
    this.expectedAudience = expectedAudience;
    this.effectiveNow = new Date(effectiveNow.getTime());
    this.parentContext = init.parentContext === undefined || init.parentContext === null
      ? undefined
      : init.parentContext;
    this.enforceTime = init.enforceTime;
    Object.freeze(this);
  }
}

export interface ContextFactoryInit {
  readonly config: SdkConfig;
  readonly signingKey: SigningKeyBinding;
  readonly materialSource: VerifiedMaterialSource;
}

export interface ContextSigningOptions {
  readonly audience: string | readonly string[];
  readonly ttl: number;
  readonly traceparent: string;
  readonly notAfter?: string | null;
  readonly extensions?: Readonly<Record<string, unknown>> | null;
  readonly deadline: Deadline;
  readonly cancellation: Cancellation;
}

export interface AttenuationReduction {
  readonly authorizationScope: unknown;
}

function requireSigningOptions(options: unknown): {
  audience: { wire: string | string[]; list: string[] };
  ttl: number;
  traceparent: string;
  notAfter: string | null | undefined;
  extensions: RecordValue | null;
  deadline: Deadline;
  cancellation: Cancellation;
} {
  const asyncOptions = requireAsyncOptions(options);
  const record = options as RecordValue;
  const audience = audienceOption(record.audience, "audience");
  if (typeof record.ttl !== "number" || !Number.isInteger(record.ttl) || record.ttl <= 0 || record.ttl > 120) {
    invalid("ttl must be a positive integer number of seconds no greater than 120");
  }
  if (typeof record.traceparent !== "string" || !TRACEPARENT.test(record.traceparent)) {
    invalid("traceparent is not canonical W3C version 00 without zero IDs");
  }
  let notAfter: string | null | undefined;
  if (record.notAfter === undefined) {
    notAfter = undefined;
  } else if (record.notAfter === null) {
    notAfter = null;
  } else {
    if (typeof record.notAfter !== "string") invalid("notAfter must be a canonical UTC timestamp string");
    parseSnapshotTime(record.notAfter, "notAfter");
    notAfter = record.notAfter;
  }
  let extensions: RecordValue | null = null;
  if (record.extensions !== undefined && record.extensions !== null) {
    if (!isRecord(record.extensions)) invalid("extensions must be an object");
    extensions = wireOptionExtensions(record.extensions);
  }
  return {
    audience,
    ttl: record.ttl,
    traceparent: record.traceparent,
    notAfter,
    extensions,
    deadline: asyncOptions.deadline,
    cancellation: asyncOptions.cancellation,
  };
}

function notAfterBoundaries(
  notAfter: string | null | undefined,
  scopeNotAfter: string,
  notAfterCeilingMs: number,
): string {
  const chosen = notAfter === undefined || notAfter === null ? scopeNotAfter : notAfter;
  const chosenMs = parseSnapshotTime(chosen, "not_after").getTime();
  const scopeMs = parseSnapshotTime(scopeNotAfter, "authorization_scope.not_after").getTime();
  if (chosenMs < scopeMs) invalid("not_after cannot precede authorization_scope.not_after");
  if (chosenMs > notAfterCeilingMs) forbidden("not_after is later than the parent or envelope deadline");
  return chosen;
}

/**
 * In-process FS-02 Context factory. create/attenuate only touch the injected
 * KeyProvider; verify is synchronous and performs no I/O of any kind.
 */
export class ContextFactory {
  private readonly _config: SdkConfig;
  private readonly _signingKey: SigningKeyBinding;
  private readonly _materialSource: VerifiedMaterialSource;

  constructor(init: ContextFactoryInit) {
    if (!isRecord(init)) invalidConfiguration("ContextFactory must be constructed from an object");
    for (const key of Object.keys(init)) {
      if (!FACTORY_KEYS.has(key)) invalidConfiguration(`ContextFactory contains an unknown member: ${key}`);
    }
    if (!(init.config instanceof SdkConfig)) invalidConfiguration("ContextFactory requires an SdkConfig");
    if (!(init.signingKey instanceof SigningKeyBinding)) invalidConfiguration("ContextFactory requires a SigningKeyBinding");
    if (!isRecord(init.materialSource) || typeof init.materialSource.currentMaterial !== "function") {
      invalidConfiguration("ContextFactory requires a VerifiedMaterialSource with currentMaterial()");
    }
    const config = init.config;
    if (!config.requiredKeyPurposes.has(KeyPurpose.CONTEXT_ENVELOPE)) {
      invalidConfiguration("SdkConfig.requiredKeyPurposes must include KeyPurpose.CONTEXT_ENVELOPE");
    }
    if (!config.keyProvider.purposes.has(KeyPurpose.CONTEXT_ENVELOPE)) {
      invalidConfiguration("KeyProvider.purposes must include KeyPurpose.CONTEXT_ENVELOPE");
    }
    if (init.signingKey.workloadId !== config.workloadId) {
      invalidConfiguration("SigningKeyBinding workloadId differs from SdkConfig.workloadId");
    }
    this._config = config;
    this._signingKey = init.signingKey;
    this._materialSource = init.materialSource;
    Object.freeze(this);
  }

  private _currentMaterial(): VerifiedContextMaterial {
    const material = this._materialSource.currentMaterial();
    if (!(material instanceof VerifiedContextMaterial)) {
      integrity("VerifiedMaterialSource must return a VerifiedContextMaterial");
    }
    return material;
  }

  private _wallTime(): Date {
    let value: unknown;
    try {
      value = this._config.clock.wallTime();
    } catch (error) {
      if (isContractError(error)) throw error;
      if (isTimeoutFailure(error)) throw contractError("timeout", "Clock.wallTime port raised TimeoutError");
      throw contractError("unavailable", "Clock.wallTime port raised an error");
    }
    if (!(value instanceof Date) || !Number.isFinite(value.getTime())) {
      invalid("Clock.wallTime must return a valid Date");
    }
    return new Date(value.getTime());
  }

  private async _verifySigningKey(
    material: VerifiedContextMaterial,
    audiences: readonly string[],
    effectiveNow: Date,
    options: { deadline: Deadline; cancellation: Cancellation },
  ): Promise<void> {
    const provider = this._config.keyProvider;
    let metadata: unknown;
    try {
      options.cancellation.throwIfCancelled();
      metadata = await provider.publicMetadata(this._signingKey.keyRef, {
        deadline: options.deadline,
        cancellation: options.cancellation,
      });
    } catch (error) {
      if (isContractError(error)) throw error;
      if (options.cancellation.cancelled) throw contractError("cancelled", "operation cancelled");
      if (isTimeoutFailure(error)) throw contractError("timeout", "KeyProvider.publicMetadata timed out");
      throw contractError("unavailable", "KeyProvider.publicMetadata is unavailable");
    }
    options.cancellation.throwIfCancelled();
    if (!(metadata instanceof KeyMetadata)) integrity("KeyProvider.publicMetadata must return KeyMetadata");
    if (metadata.keyRef !== this._signingKey.keyRef) integrity("KeyProvider metadata key_ref differs from the request");
    if (!metadata.purposes.has(KeyPurpose.CONTEXT_ENVELOPE)) forbidden("key purpose is not authorized for this provider");
    if (metadata.thumbprint !== this._signingKey.thumbprint) {
      integrity("KeyProvider metadata thumbprint differs from the configured SigningKeyBinding");
    }
    const trustMaterial = new TrustBundleMaterial(material.trustBundle, { effectiveNow });
    for (const audience of audiences) {
      trustMaterial.assertSigningKey({
        kid: this._signingKey.kid,
        issuer: this._signingKey.issuer,
        workloadId: this._signingKey.workloadId,
        expectedAudience: audience,
        thumbprint: this._signingKey.thumbprint,
        effectiveNow,
      });
    }
  }

  /**
   * Synchronous, no-IO verification. Re-validates the current material trust
   * bundle at effectiveNow, runs the frozen sdk-core verifyContextEnvelope,
   * then enforces the FS-02 assertion reference invariants.
   */
  verify(envelope: unknown, expectation: ContextVerifyExpectation): VerifiedContext {
    if (!(expectation instanceof ContextVerifyExpectation)) invalid("verify requires a ContextVerifyExpectation");
    if (typeof envelope !== "string") invalid("ContextEnvelope wire value must be one compact JWS string");
    const material = expectation.material;
    const trustMaterial = new TrustBundleMaterial(material.trustBundle, { effectiveNow: expectation.effectiveNow });
    const trustView = trustMaterial.contextEnvelopeTrustView(expectation.expectedAudience);
    const verified = verifyContextEnvelope(envelope, {
      trustView,
      effectiveAction: material.effectiveAction,
      resourceDescriptor: material.resourceDescriptor,
      declaredFields: material.declaredFields,
      expectedIssuer: expectation.expectedIssuer,
      expectedWorkloadId: expectation.expectedWorkloadId,
      expectedAudience: expectation.expectedAudience,
      effectiveNow: expectation.effectiveNow,
      ...(material.expectedResourceInstanceDigest === null
        ? {}
        : { expectedResourceInstanceDigest: material.expectedResourceInstanceDigest }),
      ...(expectation.enforceTime === undefined ? {} : { enforceTime: expectation.enforceTime }),
      ...(expectation.parentContext === undefined ? {} : { parentContext: expectation.parentContext }),
    });
    const actorValue = verified.actor.value as RecordValue;
    const principal = actorValue.principal as RecordValue;
    const execution = actorValue.execution as RecordValue;
    const actorKind = principal.actor_kind;
    const reference = execution.assertion_reference;
    if (actorKind === "CALLER_ONLY") {
      if (
        reference !== null
        || verified.payload.assertion_digest !== null
        || execution.session !== null
        || execution.delegation !== null
      ) {
        integrity("CALLER_ONLY envelope must not carry session, delegation or assertion reference");
      }
    } else if (actorKind === "END_USER") {
      if (reference === null) integrity("END_USER envelope requires an assertion reference");
      if (verified.payload.assertion_digest === null) integrity("END_USER envelope requires assertion_digest");
      trustMaterial.verifyAssertionReference(reference as unknown as ActorAssertionReference, {
        actorKind,
        effectiveNow: expectation.effectiveNow,
      });
    } else {
      integrity("principal actor_kind is invalid");
    }
    return verified;
  }

  async create(
    identity: VerifiedIdentity,
    execution: unknown,
    scope: unknown,
    binding: unknown,
    options: ContextSigningOptions,
  ): Promise<string> {
    if (!isVerifiedIdentity(identity)) invalid("ContextFactory.create requires a provenance-sealed VerifiedIdentity");
    const parsed = requireSigningOptions(options);
    parsed.cancellation.throwIfCancelled();
    const actorMaterial = validateActorContext(execution);
    const actorValue = actorMaterial.value as RecordValue;
    const actorPrincipal = actorValue.principal as RecordValue;
    const actorExecution = actorValue.execution as RecordValue;
    if (actorValue.principal_digest !== identity.principalDigest || actorExecution.principal_digest !== identity.principalDigest) {
      integrity("execution principal_digest differs from the VerifiedIdentity");
    }
    if (Buffer.compare(Buffer.from(canonicalize(actorPrincipal)), Buffer.from(canonicalize(identity.principal))) !== 0) {
      integrity("execution principal differs from the VerifiedIdentity principal");
    }
    if (actorPrincipal.actor_kind !== identity.actorKind) {
      integrity("execution principal actor_kind differs from the VerifiedIdentity");
    }
    const executionReference = actorExecution.assertion_reference;
    const identityReference = identity.assertionReference;
    const referencesEqual = executionReference === null
      ? identityReference === null
      : identityReference !== null
        && Buffer.compare(
          Buffer.from(canonicalize(executionReference)),
          Buffer.from(canonicalize(identityReference)),
        ) === 0;
    if (!referencesEqual) integrity("execution assertion_reference differs from the VerifiedIdentity");
    if (identity.actorKind === "CALLER_ONLY") {
      if (
        identityReference !== null
        || executionReference !== null
        || actorExecution.session !== null
        || actorExecution.delegation !== null
        || identity.assertionDigest !== null
      ) {
        integrity("CALLER_ONLY execution must have null session, delegation and assertion reference");
      }
    } else {
      if (identityReference === null || executionReference === null) {
        integrity("END_USER execution requires a complete assertion reference");
      }
      const session = actorExecution.session;
      if (!isRecord(session) || session.state !== "ACTIVE") {
        forbidden("END_USER execution session must be ACTIVE");
      }
    }
    const identityRevision = canonicalUint64(actorExecution.identity_revision, "execution.identity_revision");
    canonicalUint64(actorExecution.identity_epoch, "execution.identity_epoch");
    const material = this._currentMaterial();
    const scopeOptions = {
      effectiveAction: material.effectiveAction,
      resourceDescriptor: material.resourceDescriptor,
      declaredFields: material.declaredFields,
      expectedResourceInstanceDigest: material.expectedResourceInstanceDigest,
    };
    const scopeMaterial = validateAuthorizationScope(scope, scopeOptions);
    if (scopeMaterial.value.parent_scope_digest !== null) {
      invalid("first-hop AuthorizationScope parent_scope_digest must be null");
    }
    if (!isRecord(binding)) invalid("binding must be a closed RequestBinding");
    requestBindingDigest(binding);
    if (binding.operation_digest !== scopeMaterial.value.operation_digest) {
      throw contractError("context_mismatch", "RequestBinding operation differs from AuthorizationScope");
    }
    const now = this._wallTime();
    const iat = Math.floor(now.getTime() / 1000);
    const nbf = iat;
    const exp = iat + parsed.ttl;
    if (exp * 1000 > identity.expiresAt.getTime()) {
      invalid("ContextEnvelope exp must not exceed the VerifiedIdentity expiry");
    }
    const notAfter = notAfterBoundaries(
      parsed.notAfter,
      scopeMaterial.value.not_after as string,
      exp * 1000,
    );
    await this._verifySigningKey(material, parsed.audience.list, now, parsed);
    const reference = identityReference;
    const payload: RecordValue = {
      schema: CONTEXT_ENVELOPE_SCHEMA,
      iss: this._signingKey.issuer,
      sub: this._signingKey.workloadId,
      aud: parsed.audience.wire,
      iat,
      nbf,
      exp,
      not_after: notAfter,
      jti: jtiValue(),
      actor: actorValue,
      assertion_digest: reference === null ? null : reference.assertion_digest,
      authorization_scope: scopeMaterial.value,
      request_binding: safeClone(binding, "binding"),
      policy_revision: material.policyRevision,
      trust_revision: material.trustRevision,
      identity_revision: identityRevision,
      fence_epoch: null,
      hop: 0,
      parent_envelope_digest: null,
      traceparent: parsed.traceparent,
      extensions: parsed.extensions ?? {},
    };
    return this._signPayload(payload, parsed);
  }

  async attenuate(
    context: VerifiedContext,
    reduction: AttenuationReduction,
    binding: unknown,
    options: ContextSigningOptions,
  ): Promise<string> {
    if (!isRecord(context) || typeof context.rawJws !== "string" || !isRecord(context.payload)) {
      invalid("ContextFactory.attenuate requires a VerifiedContext");
    }
    if (!isRecord(reduction) || Object.keys(reduction).length !== 1 || !("authorizationScope" in reduction)) {
      invalid("reduction must contain only the child authorizationScope");
    }
    const parsed = requireSigningOptions(options);
    parsed.cancellation.throwIfCancelled();
    const parentPayload = context.payload as RecordValue;
    const parentExpiresAt = requireDate(context.expiresAt, "parent expiresAt");
    const parentNotAfter = parseSnapshotTime(parentPayload.not_after, "parent not_after");
    const now = this._wallTime();
    if (now.getTime() >= parentExpiresAt.getTime()) {
      throw contractError("unauthenticated", "parent ContextEnvelope has expired");
    }
    if (now.getTime() >= parentNotAfter.getTime()) forbidden("parent ContextEnvelope not_after has passed");
    const material = this._currentMaterial();
    const scopeOptions = {
      effectiveAction: material.effectiveAction,
      resourceDescriptor: material.resourceDescriptor,
      declaredFields: material.declaredFields,
      expectedResourceInstanceDigest: material.expectedResourceInstanceDigest,
    };
    const parentScope = (context.scope as { value?: unknown } | undefined)?.value;
    const childScopeMaterial = attenuateAuthorizationScope(parentScope, reduction.authorizationScope, scopeOptions);
    if (!isRecord(binding)) invalid("binding must be a closed RequestBinding");
    requestBindingDigest(binding);
    if (binding.operation_digest !== childScopeMaterial.value.operation_digest) {
      throw contractError("context_mismatch", "RequestBinding operation differs from AuthorizationScope");
    }
    const parentAudiences = typeof parentPayload.aud === "string"
      ? [parentPayload.aud]
      : (parentPayload.aud as unknown[]).map((item) => String(item));
    for (const audience of parsed.audience.list) {
      if (!parentAudiences.includes(audience)) forbidden("ContextEnvelope continuation widens audience");
    }
    const parentHop = parentPayload.hop;
    if (typeof parentHop !== "number" || !Number.isSafeInteger(parentHop) || parentHop < 0) {
      integrity("parent ContextEnvelope hop is invalid");
    }
    const hop = parentHop + 1;
    if (hop > 32) invalid("ContextEnvelope hop must not exceed 32");
    const iat = Math.floor(now.getTime() / 1000);
    const nbf = iat;
    const exp = iat + parsed.ttl;
    if (exp * 1000 > parentExpiresAt.getTime()) forbidden("ContextEnvelope continuation extends exp");
    const notAfter = notAfterBoundaries(parsed.notAfter, childScopeMaterial.value.not_after as string, exp * 1000);
    if (parseSnapshotTime(notAfter, "not_after").getTime() > parentNotAfter.getTime()) {
      forbidden("not_after cannot be later than the parent ContextEnvelope not_after");
    }
    const parentExtensions = parentPayload.extensions as RecordValue;
    if (!isRecord(parentExtensions)) integrity("parent ContextEnvelope extensions are invalid");
    const childExtensions: RecordValue = {};
    if (parsed.extensions === null) {
      for (const [key, value] of Object.entries(parentExtensions)) childExtensions[key] = safeClone(value, "extensions");
    } else {
      for (const key of Object.keys(parsed.extensions)) {
        if (!Object.hasOwn(parentExtensions, key)) forbidden("attenuation cannot add a new extension key");
        if (Buffer.compare(
          Buffer.from(canonicalize(parsed.extensions[key])),
          Buffer.from(canonicalize(parentExtensions[key])),
        ) !== 0) {
          forbidden("attenuation cannot change an extension value");
        }
        childExtensions[key] = parsed.extensions[key];
      }
    }
    await this._verifySigningKey(material, parsed.audience.list, now, parsed);
    const actor = safeClone(parentPayload.actor, "actor") as RecordValue;
    const execution = actor.execution as RecordValue;
    const reference = execution.assertion_reference;
    const parentJti = parentPayload.jti as string;
    const payload: RecordValue = {
      schema: CONTEXT_ENVELOPE_SCHEMA,
      iss: this._signingKey.issuer,
      sub: this._signingKey.workloadId,
      aud: parsed.audience.wire,
      iat,
      nbf,
      exp,
      not_after: notAfter,
      jti: jtiValue(parentJti),
      actor,
      assertion_digest: reference === null ? null : (reference as RecordValue).assertion_digest,
      authorization_scope: childScopeMaterial.value,
      request_binding: safeClone(binding, "binding"),
      policy_revision: material.policyRevision,
      trust_revision: material.trustRevision,
      identity_revision: execution.identity_revision,
      fence_epoch: null,
      hop,
      parent_envelope_digest: rawEnvelopeDigest(context.rawJws),
      traceparent: parsed.traceparent,
      extensions: childExtensions,
    };
    const envelope = await this._signPayload(payload, parsed);
    // The signed child must pass the frozen continuation verification against
    // the provenance-sealed parent; forged parents and any non-mechanical
    // widening are rejected here before the envelope is returned.
    const verifyAudience = parsed.audience.list[0]!;
    this.verify(envelope, new ContextVerifyExpectation({
      material,
      expectedIssuer: this._signingKey.issuer,
      expectedWorkloadId: this._signingKey.workloadId,
      expectedAudience: verifyAudience,
      effectiveNow: now,
      parentContext: context,
    }));
    return envelope;
  }

  private async _signPayload(
    payload: RecordValue,
    options: { deadline: Deadline; cancellation: Cancellation },
  ): Promise<string> {
    const prepared = prepareContextEnvelopeSigning(payload, { kid: this._signingKey.kid });
    const signature = await signWithKeyProvider(
      this._config.keyProvider,
      this._signingKey.keyRef,
      prepared.signingInput,
      KeyPurpose.CONTEXT_ENVELOPE,
      { clock: this._config.clock, deadline: options.deadline, cancellation: options.cancellation },
    );
    return prepared.finalize(signature.value);
  }
}
