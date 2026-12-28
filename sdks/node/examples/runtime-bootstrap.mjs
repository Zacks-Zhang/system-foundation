#!/usr/bin/env node
/**
 * Offline, fail-closed BootstrapTrustPin and effective_now demonstration.
 *
 * It never claims a successful production bootstrap. It contains only a
 * public key and no secret. Real Core bootstrap and attestation are UNCOVERED.
 */
import { AnchoredClock, BootstrapTrustPin, ContractError, publicKeyThumbprint } from "../dist/index.js";

const PUBLIC_X = "0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc";

class OfflineClock {
  constructor() {
    this.wall = new Date("2026-12-27T08:00:00.000Z");
    this.mono = 10_000_000_000n;
  }
  wallTime() { return new Date(this.wall.getTime()); }
  monotonic() { return this.mono; }
}

function errorCode(operation) {
  try { operation(); } catch (error) {
    if (error instanceof ContractError) return error.error_code;
    throw error;
  }
  throw new Error("operation unexpectedly passed");
}

function main() {
  const jwk = { kty: "OKP", crv: "Ed25519", x: PUBLIC_X };
  const complete = {
    trust_domain: "trust_example",
    root_id: "root_example",
    min_root_revision: "3",
    // Shape-valid only. Production must match the real TrustBundle root.
    root_digest: "sha256:" + "a".repeat(64),
    public_key_jwk: jwk,
    public_key_thumbprint: publicKeyThumbprint(jwk),
  };
  const pin = BootstrapTrustPin.fromMapping(complete);
  console.log("COMPLETE_PIN_LOCAL_SHAPE=ACCEPTED");
  console.log("PUBLIC_KEY_THUMBPRINT=" + pin.publicKeyThumbprint);

  const digestOnly = {
    trust_domain: complete.trust_domain,
    root_id: complete.root_id,
    min_root_revision: complete.min_root_revision,
    root_digest: complete.root_digest,
  };
  console.log("DIGEST_ONLY_PIN=BLOCKED:" + errorCode(() => BootstrapTrustPin.fromMapping(digestOnly)));

  const clock = new OfflineClock();
  const anchored = new AnchoredClock(clock);
  const received = clock.wallTime();
  const anchor = anchored.capture();
  clock.wall = new Date(received.getTime() - 3_600_000);
  clock.mono += 5_000_000_000n;
  const effective = anchored.effectiveNow(anchor);
  if (effective.getTime() !== received.getTime() + 5_000) throw new Error("wall rollback must not extend window");
  console.log("WALL_ROLLBACK_EFFECTIVE_NOW=" + effective.toISOString());

  const rejectedClock = new OfflineClock();
  const rejectedAnchored = new AnchoredClock(rejectedClock);
  const rejectedIssued = rejectedClock.wallTime();
  const rejectedAnchor = rejectedAnchored.capture();
  rejectedClock.wall = new Date(rejectedClock.wall.getTime() + 10_000);
  const firstRejection = errorCode(() => rejectedAnchored.ensureFresh(rejectedAnchor, {
    issuedAt: rejectedIssued, validUntil: new Date(rejectedIssued.getTime() + 3_600_000), maxStaleMs: 10_000,
  }));
  rejectedClock.wall = new Date(rejectedClock.wall.getTime() - 10_000);
  const retryRejection = errorCode(() => rejectedAnchored.ensureFresh(rejectedAnchor, {
    issuedAt: rejectedIssued, validUntil: new Date(rejectedIssued.getTime() + 3_600_000), maxStaleMs: 10_000,
  }));
  if (firstRejection !== retryRejection) throw new Error("rejected anchor must stay rejected");
  console.log("REJECTED_ANCHOR_REPLAY=BLOCKED:" + retryRejection);

  const equalityClock = new OfflineClock();
  const equalityAnchored = new AnchoredClock(equalityClock);
  const issued = equalityClock.wallTime();
  const equalityAnchor = equalityAnchored.capture();
  equalityClock.mono += 10_000_000_000n;
  console.log("AGE_EQUAL_MAX_STALE=BLOCKED:" + errorCode(() => equalityAnchored.ensureFresh(equalityAnchor, {
    issuedAt: issued, validUntil: new Date(issued.getTime() + 3_600_000), maxStaleMs: 10_000,
  })));

  const regressionClock = new OfflineClock();
  const regressionAnchored = new AnchoredClock(regressionClock);
  const regressionAnchor = regressionAnchored.capture();
  regressionClock.mono -= 1n;
  console.log("MONOTONIC_REGRESSION=BLOCKED:" + errorCode(() => regressionAnchored.effectiveNow(regressionAnchor)));

  console.log("REAL_CORE_BOOTSTRAP=UNCOVERED");
  console.log("REAL_IDP_ATTESTATION=UNCOVERED");
  console.log("PRODUCTION_PORTS_AND_PERSISTENCE=UNCOVERED");
}

main();
