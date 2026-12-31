import { createHash } from "node:crypto";

import {
  InMemoryReplayStore as S04InMemoryReplayStore,
  ReplayGuard as S04ReplayGuard,
  canonicalize,
  parseSnapshotTime,
  requestBindingDigest,
} from "@foundation/sdk-core";
import type { VerifiedContext } from "@foundation/sdk-core";

import { Cancellation, Deadline, PortBinding, consumeReplayOnce } from "../ports/contracts.js";
import type { Clock, ReplayStore } from "../ports/contracts.js";
import { contractError, isRecord } from "./errors.js";

type RecordValue = Record<string, unknown>;

const REPLAY_NAMESPACE = "context_envelope_jti";
const REPLAY_OWNER_DOMAIN = "omni.foundation.replay-owner.v1";
const RETENTION_MS = 120_000;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const ID = /^[a-z][a-z0-9_-]{0,127}$/;
const URI = /^[A-Za-z][A-Za-z0-9+.-]*:[^\s]+$/;

function invalid(message: string): never {
  throw contractError("invalid_request", message);
}

function invalidConfiguration(message: string): never {
  throw contractError("invalid_configuration", message);
}

function requireDate(value: unknown, label: string): Date {
  if (!(value instanceof Date) || !Number.isFinite(value.getTime())) invalid(`${label} must be a valid Date`);
  return value;
}

function wireTime(value: Date): string {
  return value.toISOString();
}

/**
 * Cross-language internal store key (DEC-014 D7; not a Wire digest domain):
 * "omni.foundation.replay-owner.v1:" + base64url(SHA-256(domain || 0x00 || JCS([iss,aud,jti]))).
 */
function replayOwnerKey(iss: string, aud: string, jti: string): string {
  const domain = Buffer.from(REPLAY_OWNER_DOMAIN, "utf8");
  const canonical = Buffer.from(canonicalize([iss, aud, jti]));
  const input = Buffer.concat([domain, Buffer.from([0]), canonical]);
  return `${REPLAY_OWNER_DOMAIN}:${createHash("sha256").update(input).digest("base64url")}`;
}

export interface ReplayReceiptInit {
  readonly iss: string;
  readonly aud: string;
  readonly jti: string;
  readonly request_binding_digest: string;
  readonly first_consumed_at: string;
  readonly expires_at: string;
  readonly retain_until: string;
}

/** Wire-shaped ReplayRecord projection returned for a NEW persistent consumption. */
export class ReplayReceipt {
  readonly iss: string;
  readonly aud: string;
  readonly jti: string;
  readonly request_binding_digest: string;
  readonly first_consumed_at: string;
  readonly expires_at: string;
  readonly retain_until: string;

  constructor(init: ReplayReceiptInit) {
    if (!isRecord(init)) invalid("ReplayReceipt requires an object");
    if (typeof init.iss !== "string" || init.iss.length === 0 || init.iss.length > 2048 || !URI.test(init.iss)) {
      invalid("ReplayReceipt iss must be a canonical URI");
    }
    if (typeof init.aud !== "string" || init.aud.length === 0 || init.aud.length > 2048 || !URI.test(init.aud)) {
      invalid("ReplayReceipt aud must be a canonical URI");
    }
    if (typeof init.jti !== "string" || !ID.test(init.jti)) invalid("ReplayReceipt jti must be a canonical id");
    if (typeof init.request_binding_digest !== "string" || !DIGEST.test(init.request_binding_digest)) {
      invalid("ReplayReceipt request_binding_digest must be a canonical sha256 digest");
    }
    const consumed = parseSnapshotTime(init.first_consumed_at, "first_consumed_at");
    const expires = parseSnapshotTime(init.expires_at, "expires_at");
    const retain = parseSnapshotTime(init.retain_until, "retain_until");
    if (consumed.getTime() >= expires.getTime() || retain.getTime() !== expires.getTime() + RETENTION_MS) {
      invalid("ReplayReceipt lifetime or retain_until is inconsistent");
    }
    this.iss = init.iss;
    this.aud = init.aud;
    this.jti = init.jti;
    this.request_binding_digest = init.request_binding_digest;
    this.first_consumed_at = init.first_consumed_at;
    this.expires_at = init.expires_at;
    this.retain_until = init.retain_until;
    Object.freeze(this);
  }
}

export interface ReplayGuardInit {
  readonly binding: PortBinding;
  readonly clock: Clock;
}

export interface ReplayConsumeOptions {
  readonly effectiveNow: Date;
  readonly deadline: Deadline;
  readonly cancellation: Cancellation;
}

/**
 * Asynchronous persistent ReplayGuard over the injected FS-01 ReplayStore port.
 * It never falls back to an in-memory store, never accepts a caller exemption
 * switch, and fails closed on unavailable, timed-out, cancelled or regressed
 * stores. The PUBLIC_NONSECURITY exemption is derived only from the verified
 * context facts (frozen S04 derivation), never from request input.
 */
export class ReplayGuard {
  private readonly _store: ReplayStore;
  private readonly _binding: PortBinding;
  private readonly _clock: Clock;

  constructor(store: ReplayStore, init: ReplayGuardInit) {
    if (!isRecord(init) || Object.keys(init).some((key) => key !== "binding" && key !== "clock")) {
      invalidConfiguration("ReplayGuard requires a binding and clock");
    }
    if (!isRecord(store) || typeof store.consume !== "function") {
      invalidConfiguration("ReplayGuard requires a ReplayStore port with consume()");
    }
    if (!(init.binding instanceof PortBinding)) invalid("ReplayGuard binding must be a PortBinding");
    if (!(store.binding instanceof PortBinding) || !store.binding.equals(init.binding)) {
      invalid("ReplayStore binding differs from the configured resource binding");
    }
    if (
      !isRecord(init.clock)
      || typeof init.clock.wallTime !== "function"
      || typeof init.clock.monotonic !== "function"
    ) {
      invalidConfiguration("ReplayGuard requires a Clock port");
    }
    this._store = store;
    this._binding = init.binding;
    this._clock = init.clock;
    Object.freeze(this);
  }

  async consume(
    context: VerifiedContext,
    binding: unknown,
    options: ReplayConsumeOptions,
  ): Promise<ReplayReceipt | null> {
    if (!isRecord(options)) invalid("ReplayGuard.consume requires options");
    const effectiveNow = requireDate(options.effectiveNow, "effective_now");
    if (!(options.deadline instanceof Deadline) || !(options.cancellation instanceof Cancellation)) {
      invalid("ReplayGuard.consume requires Deadline and Cancellation");
    }
    const { deadline, cancellation } = options;
    cancellation.throwIfCancelled();
    if (!isRecord(context)) invalid("ReplayGuard.consume accepts only a verified VerifiedContext");
    // The frozen S04 sync ReplayGuard is used only as a provenance and fact
    // derivation probe on a throwaway in-memory adapter: it proves the context
    // is provenance-sealed, applies the exact S04 PUBLIC_NONSECURITY fact
    // derivation, and rejects expired non-exempt contexts. Persistence always
    // goes through the injected ReplayStore below.
    const probe = new S04ReplayGuard(new S04InMemoryReplayStore());
    const derived = probe.consume(context, { effectiveNow });
    if (!isRecord(binding)) invalid("ReplayGuard.consume requires a closed RequestBinding");
    const bindingDigest = requestBindingDigest(binding);
    if (bindingDigest !== context.requestBindingDigest) {
      throw contractError("context_mismatch", "RequestBinding digest differs from the verified ContextEnvelope");
    }
    const payload = context.payload as unknown as RecordValue;
    const expiresAt = requireDate(context.expiresAt, "context.expiresAt");
    if (effectiveNow.getTime() >= expiresAt.getTime()) {
      throw contractError("unauthenticated", "context has expired");
    }
    const notAfterMs = parseSnapshotTime(payload.not_after, "ContextEnvelope.not_after").getTime();
    if (effectiveNow.getTime() >= notAfterMs) {
      throw contractError("forbidden", "ContextEnvelope not_after has passed");
    }
    const nbf = payload.nbf;
    if (typeof nbf !== "number" || !Number.isSafeInteger(nbf)) invalid("ContextEnvelope nbf is invalid");
    if (effectiveNow.getTime() < nbf * 1000) {
      throw contractError("unauthenticated", "ContextEnvelope is not yet valid");
    }
    if (derived === null) return null;
    const iss = derived.iss;
    const aud = derived.aud;
    const jti = derived.jti;
    const storeBindingDigest = derived.request_binding_digest;
    if (storeBindingDigest !== bindingDigest) {
      throw contractError("context_mismatch", "derived request_binding_digest differs from the RequestBinding");
    }
    const ttlMs = expiresAt.getTime() - effectiveNow.getTime() + RETENTION_MS;
    await consumeReplayOnce(this._store, {
      expectedBinding: this._binding,
      namespace: REPLAY_NAMESPACE,
      key: replayOwnerKey(iss, aud, jti),
      bindingDigest: storeBindingDigest,
      ttlMs,
      clock: this._clock,
      deadline,
      cancellation,
    });
    return new ReplayReceipt({
      iss,
      aud,
      jti,
      request_binding_digest: storeBindingDigest,
      first_consumed_at: wireTime(effectiveNow),
      expires_at: wireTime(expiresAt),
      retain_until: wireTime(new Date(expiresAt.getTime() + RETENTION_MS)),
    });
  }
}
