import test from "node:test";
import assert from "node:assert/strict";

import { AnchoredClock, ContractError } from "../../dist/index.js";
import { FaultingClock, ManualClock } from "../support.mjs";

function errorCode(fn) {
  try { return fn(); } catch (error) { assert.equal(error instanceof ContractError, true); return error.error_code; }
  assert.fail("expected error");
}

test("effective_now keeps monotonic elapsed when wall moves back", () => {
  const clock = new ManualClock(); const anchored = new AnchoredClock(clock);
  const received = clock.wallTime(); const anchor = anchored.capture();
  clock.advance(5000); clock.wall = new Date(received.getTime() - 3_600_000);
  assert.equal(anchored.effectiveNow(anchor).getTime(), received.getTime() + 5000);
});

test("wall forward jump advances effective_now and can expire", () => {
  const clock = new ManualClock(); const anchored = new AnchoredClock(clock);
  const issued = clock.wallTime(); const anchor = anchored.capture();
  clock.wall = new Date(clock.wall.getTime() + 5000);
  assert.equal(anchored.effectiveNow(anchor).getTime(), issued.getTime() + 5000);
  assert.equal(errorCode(() => anchored.ensureFresh(anchor, { issuedAt: issued, validUntil: new Date(issued.getTime() + 5000), maxStaleMs: 60000 })), "snapshot_stale");
});

test("observed effective_now high water survives wall rollback", () => {
  const clock = new ManualClock(); const anchored = new AnchoredClock(clock);
  const received = clock.wallTime(); const anchor = anchored.capture(); clock.advance(5000);
  assert.equal(anchored.effectiveNow(anchor).getTime(), received.getTime() + 5000);
  clock.wallBack(5000); assert.equal(anchored.effectiveNow(anchor).getTime(), received.getTime() + 5000);
});

test("a rejected anchor cannot be revived by wall rollback", () => {
  const clock = new ManualClock(); const anchored = new AnchoredClock(clock);
  const issued = clock.wallTime(); const anchor = anchored.capture(); clock.advance(10000);
  assert.equal(errorCode(() => anchored.ensureFresh(anchor, { issuedAt: issued, validUntil: new Date(issued.getTime() + 3_600_000), maxStaleMs: 10000 })), "snapshot_stale");
  clock.wallBack(10000);
  assert.equal(errorCode(() => anchored.ensureFresh(anchor, { issuedAt: issued, validUntil: new Date(issued.getTime() + 3_600_000), maxStaleMs: 10000 })), "snapshot_stale");
});

test("monotonic regression fails closed instead of clamping to zero", () => {
  const clock = new ManualClock(); const anchored = new AnchoredClock(clock); const anchor = anchored.capture();
  clock.monotonicBack(1); assert.equal(errorCode(() => anchored.effectiveNow(anchor)), "clock_regression");
  clock.mono += 1n; assert.equal(errorCode(() => anchored.effectiveNow(anchor)), "clock_regression");
});

test("max_stale and valid_until equality boundaries are rejected; one ms inside is accepted", () => {
  const clock = new ManualClock(); const anchored = new AnchoredClock(clock);
  const issued = clock.wallTime(); const anchor = anchored.capture(); clock.advance(9999);
  assert.equal(anchored.ensureFresh(anchor, { issuedAt: issued, validUntil: new Date(issued.getTime() + 60000), maxStaleMs: 10000 }).getTime(), issued.getTime() + 9999);
  assert.equal(anchored.ageMs(anchor, issued), 9999);
  clock.advance(1);
  assert.equal(errorCode(() => anchored.ensureFresh(anchor, { issuedAt: issued, validUntil: new Date(issued.getTime() + 3600000), maxStaleMs: 10000 })), "snapshot_stale");
  assert.equal(errorCode(() => anchored.ensureFresh(anchor, { issuedAt: issued, validUntil: new Date(issued.getTime() + 10000), maxStaleMs: 60000 })), "snapshot_stale");
});

test("anchor is process local and discarded anchors cannot be reused", () => {
  const first = new AnchoredClock(new ManualClock()); const anchor = first.capture();
  assert.equal(errorCode(() => new AnchoredClock(new ManualClock()).effectiveNow(anchor)), "anchor_missing");
  first.discard(anchor); assert.equal(errorCode(() => first.effectiveNow(anchor)), "anchor_missing");
  first.clear(); assert.equal(errorCode(() => first.effectiveNow(anchor)), "anchor_missing");
});

for (const method of ["wallTime", "monotonic"]) {
  for (const [name, Ctor] of [["Error", Error], ["TimeoutError", class TimeoutError extends Error {}]]) {
    test("clock adapter failures normalize without leaking message: " + method + " " + name, () => {
      const goal = name === "TimeoutError";
      const clock = new FaultingClock(new ManualClock());
      const anchored = new AnchoredClock(clock); const anchor = anchored.capture();
      const err = name === "TimeoutError" ? new Ctor("adapter secret must not leak") : new Ctor("adapter secret must not leak");
      clock.fail(method, err);
      try { anchored.effectiveNow(anchor); assert.fail("expected"); }
      catch (error) { assert.equal(error.error_code, goal ? "timeout" : "unavailable"); assert.equal(error.message.includes("adapter secret"), false); }
    });
  }
}

test("clock recovery cannot reuse a rejected anchor", () => {
  const clock = new ManualClock(); const faulting = new FaultingClock(clock); const anchored = new AnchoredClock(faulting);
  const anchor = anchored.capture(); const issued = clock.wallTime(); faulting.fail("monotonic", new Error("secret"));
  assert.equal(errorCode(() => anchored.effectiveNow(anchor)), "unavailable");
  faulting.recover();
  assert.equal(errorCode(() => anchored.effectiveNow(anchor)), "unavailable");
  const replacement = anchored.capture();
  anchored.ensureFresh(replacement, { issuedAt: issued, validUntil: new Date(issued.getTime() + 60000), maxStaleMs: 10000 });
});
