import { parseJson, parseSnapshotTime, validateTrustBundle } from "@foundation/sdk-core";
import type {
  ActorAssertionReference,
  ActorAssertionTrustContext,
  ActorAssertionTrustView,
  ContextEnvelopeTrustContext,
  ContextEnvelopeTrustView,
  PublicKeyJwk,
} from "@foundation/sdk-core";

import { contractError, isRecord } from "./errors.js";
import { publicKeyThumbprint } from "../trust/pin.js";

type RecordValue = Record<string, unknown>;

interface TrustRootRecord extends RecordValue {
  root_id: string;
  root_revision: string;
  root_digest: string;
  usages: string[];
  public_key_jwk: RecordValue;
  not_before: string;
  valid_until: string;
  state: string;
}

interface TrustKeyRecord extends RecordValue {
  kid: string;
  root_id: string;
  issuer: string;
  usages: string[];
  public_key_jwk: RecordValue;
  not_before: string;
  valid_until: string;
  state: string;
  key_revision: string;
}

interface IssuerTrustRecord extends RecordValue {
  issuer: string;
  allowed_usages: string[];
  allowed_actor_kinds: string[];
  audiences: string[];
  state: string;
  not_before: string;
  valid_until: string;
}

function unauthenticated(message: string): never {
  throw contractError("unauthenticated", message);
}

function invalid(message: string): never {
  throw contractError("invalid_request", message);
}

function deepFreeze<T>(value: T, seen = new WeakSet<object>()): T {
  if (value === null || typeof value !== "object") return value;
  if (seen.has(value as object)) return value;
  seen.add(value as object);
  if (!Object.isFrozen(value)) Object.freeze(value);
  for (const child of Object.values(value as RecordValue)) deepFreeze(child, seen);
  return value;
}

function withinWindow(record: { not_before: string; valid_until: string }, effectiveNow: Date): boolean {
  const now = effectiveNow.getTime();
  return parseSnapshotTime(record.not_before).getTime() <= now && now < parseSnapshotTime(record.valid_until).getTime();
}

function publicJwkOf(value: unknown): PublicKeyJwk {
  if (!isRecord(value) || value.kty !== "OKP" || value.crv !== "Ed25519" || typeof value.x !== "string") {
    unauthenticated("trust key is not a closed Ed25519 JWK");
  }
  return Object.freeze({ kty: "OKP", crv: "Ed25519", x: value.x }) as unknown as PublicKeyJwk;
}

function keyThumbprintOf(value: unknown): string {
  try {
    return publicKeyThumbprint(value);
  } catch {
    unauthenticated("trust key thumbprint cannot be computed");
  }
}

/**
 * Read-only trust view over one already validated TrustBundle. Construction and
 * every view lookup re-run the frozen validateTrustBundle so schema, digest,
 * Ed25519 signatures, roots, rotation proofs, windows and max_stale are reused
 * without reimplementing any digest or signature algorithm. No I/O, no cache.
 */
export class TrustBundleMaterial implements ActorAssertionTrustView {
  private readonly _bundle: RecordValue;
  private readonly _effectiveNow: Date;

  constructor(trustBundle: unknown, options: { effectiveNow: Date }) {
    if (!isRecord(options) || !(options.effectiveNow instanceof Date) || !Number.isFinite(options.effectiveNow.getTime())) {
      invalid("TrustBundleMaterial requires an effectiveNow Date");
    }
    let source: unknown;
    if (trustBundle instanceof Uint8Array) {
      source = parseJson(trustBundle);
    } else {
      source = trustBundle;
    }
    if (!isRecord(source)) invalid("TrustBundle must be an object");
    let clone: RecordValue;
    try {
      clone = structuredClone(source) as RecordValue;
    } catch {
      invalid("TrustBundle must be structured-cloneable JSON data");
    }
    validateTrustBundle(clone, { effectiveNow: options.effectiveNow });
    this._bundle = deepFreeze(clone);
    this._effectiveNow = new Date(options.effectiveNow.getTime());
    Object.freeze(this);
  }

  get trustBundle(): Readonly<Record<string, unknown>> {
    return this._bundle;
  }

  get effectiveNow(): Date {
    return new Date(this._effectiveNow.getTime());
  }

  private _revalidate(effectiveNow: Date): void {
    if (!(effectiveNow instanceof Date) || !Number.isFinite(effectiveNow.getTime())) {
      invalid("trust view requires a valid effectiveNow Date");
    }
    validateTrustBundle(this._bundle, { effectiveNow });
  }

  private _roots(): Map<string, TrustRootRecord> {
    const roots = this._bundle.roots as TrustRootRecord[];
    return new Map(roots.map((root) => [root.root_id, root]));
  }

  private _keys(): TrustKeyRecord[] {
    return this._bundle.keys as TrustKeyRecord[];
  }

  private _issuerTrust(issuer: string): IssuerTrustRecord | undefined {
    const trusts = this._bundle.issuer_trusts as IssuerTrustRecord[];
    return trusts.find((trust) => trust.issuer === issuer);
  }

  private _requireIssuerTrust(issuer: string, usage: string, effectiveNow: Date): IssuerTrustRecord {
    const trust = this._issuerTrust(issuer);
    if (trust === undefined) unauthenticated("issuer trust is absent from the TrustBundle");
    if (trust.state !== "ACTIVE") unauthenticated("issuer trust is not ACTIVE");
    if (!withinWindow(trust, effectiveNow)) unauthenticated("issuer trust is outside its validity window");
    if (!Array.isArray(trust.allowed_usages) || !trust.allowed_usages.includes(usage)) {
      unauthenticated("issuer trust does not allow the requested usage");
    }
    return trust;
  }

  private _requireActiveRoot(key: TrustKeyRecord, effectiveNow: Date): void {
    const root = this._roots().get(key.root_id);
    if (root === undefined) unauthenticated("trust key references a missing root");
    if (root.state !== "ACTIVE") unauthenticated("trust key root is not ACTIVE");
    if (!withinWindow(root, effectiveNow)) unauthenticated("trust key root is outside its validity window");
  }

  private _requireUsableKey(
    key: TrustKeyRecord,
    options: { issuer: string; usage: string; effectiveNow: Date },
  ): void {
    if (key.issuer !== options.issuer) unauthenticated("trust key issuer does not match the expected issuer");
    if (!Array.isArray(key.usages) || !key.usages.includes(options.usage)) {
      unauthenticated("trust key is not authorized for the requested usage");
    }
    if (key.state !== "ACTIVE" && key.state !== "RETIRING") unauthenticated("trust key is not ACTIVE or RETIRING");
    if (!withinWindow(key, options.effectiveNow)) unauthenticated("trust key is outside its validity window");
    this._requireActiveRoot(key, options.effectiveNow);
  }

  /**
   * ActorAssertion trust view: enforces IssuerTrust ACTOR_ASSERTION usage,
   * issuer/key match, ACTOR usage, key and root state and validity windows.
   */
  getActorAssertionKey(kid: string, context: ActorAssertionTrustContext): PublicKeyJwk {
    if (!isRecord(context) || typeof context.issuer !== "string" || !(context.effectiveNow instanceof Date)) {
      invalid("getActorAssertionKey requires issuer and effectiveNow");
    }
    if (typeof kid !== "string" || kid.length === 0) unauthenticated("signing key is unknown");
    this._revalidate(context.effectiveNow);
    this._requireIssuerTrust(context.issuer, "ACTOR_ASSERTION", context.effectiveNow);
    const key = this._keys().find((candidate) => candidate.kid === kid);
    if (key === undefined) unauthenticated("signing key is unknown");
    this._requireUsableKey(key, { issuer: context.issuer, usage: "ACTOR", effectiveNow: context.effectiveNow });
    return publicJwkOf(key.public_key_jwk);
  }

  /** Pre-verification IssuerTrust checks for ActorAssertion expectations. */
  validateActorAssertionExpectation(options: {
    issuer: string;
    expectedAudiences: readonly string[];
    effectiveNow: Date;
  }): { readonly allowedActorKinds: readonly string[] } {
    this._revalidate(options.effectiveNow);
    const trust = this._requireIssuerTrust(options.issuer, "ACTOR_ASSERTION", options.effectiveNow);
    if (!Array.isArray(options.expectedAudiences) || options.expectedAudiences.length === 0) {
      invalid("expectedAudiences must be a non-empty array");
    }
    for (const audience of options.expectedAudiences) {
      if (typeof audience !== "string" || audience.length === 0) invalid("expectedAudiences must contain strings");
      if (!trust.audiences.includes(audience)) unauthenticated("expected audience is not allowed by issuer trust");
    }
    return { allowedActorKinds: Object.freeze([...trust.allowed_actor_kinds]) };
  }

  /** Post-verification actor kind check against IssuerTrust.allowed_actor_kinds. */
  ensureActorKindAllowed(issuer: string, actorKind: string, effectiveNow: Date): void {
    this._revalidate(effectiveNow);
    const trust = this._requireIssuerTrust(issuer, "ACTOR_ASSERTION", effectiveNow);
    if (!trust.allowed_actor_kinds.includes(actorKind)) {
      unauthenticated("actor kind is not allowed by issuer trust");
    }
  }

  /**
   * Verifies that an ActorAssertion reference from a verified ExecutionContext
   * matches an ACTIVE/RETIRING ACTOR key of the same issuer in this bundle and
   * that the issuer trust still allows the actor kind.
   */
  verifyAssertionReference(
    reference: ActorAssertionReference,
    options: { actorKind: string; effectiveNow: Date },
  ): void {
    if (
      !isRecord(reference)
      || typeof reference.actor_issuer !== "string"
      || typeof reference.actor_issuer_key_thumbprint !== "string"
      || typeof reference.assertion_digest !== "string"
    ) {
      unauthenticated("assertion reference is malformed");
    }
    this._revalidate(options.effectiveNow);
    const trust = this._requireIssuerTrust(reference.actor_issuer, "ACTOR_ASSERTION", options.effectiveNow);
    if (!trust.allowed_actor_kinds.includes(options.actorKind)) {
      unauthenticated("actor kind is not allowed by issuer trust");
    }
    const matched = this._keys().some((key) => {
      if (key.issuer !== reference.actor_issuer) return false;
      if (!Array.isArray(key.usages) || !key.usages.includes("ACTOR")) return false;
      if (key.state !== "ACTIVE" && key.state !== "RETIRING") return false;
      if (!withinWindow(key, options.effectiveNow)) return false;
      const root = this._roots().get(key.root_id);
      if (root === undefined || root.state !== "ACTIVE" || !withinWindow(root, options.effectiveNow)) return false;
      return keyThumbprintOf(key.public_key_jwk) === reference.actor_issuer_key_thumbprint;
    });
    if (!matched) unauthenticated("assertion reference key is absent or not authorized in the TrustBundle");
  }

  /**
   * ContextEnvelope trust view bound to the receiving expected audience. Each
   * lookup re-validates the bundle and enforces IssuerTrust WORKLOAD_ENVELOPE
   * usage, audience, WORKLOAD key usage, key/root state and windows.
   */
  contextEnvelopeTrustView(expectedAudience: string): ContextEnvelopeTrustView {
    if (typeof expectedAudience !== "string" || expectedAudience.length === 0) {
      invalid("contextEnvelopeTrustView requires an expected audience");
    }
    return Object.freeze({
      getContextEnvelopeKey: (kid: string, context: ContextEnvelopeTrustContext): PublicKeyJwk =>
        this._contextEnvelopeKey(kid, context, expectedAudience),
    });
  }

  private _contextEnvelopeKey(
    kid: string,
    context: ContextEnvelopeTrustContext,
    expectedAudience: string,
  ): PublicKeyJwk {
    if (!isRecord(context) || typeof context.issuer !== "string" || !(context.effectiveNow instanceof Date)) {
      invalid("getContextEnvelopeKey requires issuer, workloadId and effectiveNow");
    }
    if (typeof kid !== "string" || kid.length === 0) unauthenticated("signing key is unknown");
    this._revalidate(context.effectiveNow);
    const trust = this._requireIssuerTrust(context.issuer, "WORKLOAD_ENVELOPE", context.effectiveNow);
    if (!trust.audiences.includes(expectedAudience)) {
      unauthenticated("expected audience is not allowed by issuer trust");
    }
    const key = this._keys().find((candidate) => candidate.kid === kid);
    if (key === undefined) unauthenticated("signing key is unknown");
    this._requireUsableKey(key, { issuer: context.issuer, usage: "WORKLOAD", effectiveNow: context.effectiveNow });
    return publicJwkOf(key.public_key_jwk);
  }

  /**
   * Signing-time check for ContextFactory.create/attenuate: the bound signing
   * key must resolve through the WORKLOAD_ENVELOPE trust view for the workload
   * issuer/audience and match the configured RFC 7638 thumbprint.
   */
  assertSigningKey(options: {
    kid: string;
    issuer: string;
    workloadId: string;
    expectedAudience: string;
    thumbprint: string;
    effectiveNow: Date;
  }): void {
    const jwk = this._contextEnvelopeKey(
      options.kid,
      { issuer: options.issuer, workloadId: options.workloadId, effectiveNow: options.effectiveNow },
      options.expectedAudience,
    );
    if (keyThumbprintOf(jwk) !== options.thumbprint) {
      unauthenticated("signing key thumbprint differs from the TrustBundle key");
    }
  }
}
