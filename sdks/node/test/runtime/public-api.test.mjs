import test from "node:test";
import assert from "node:assert/strict";

import * as sdk from "../../dist/index.js";

test("package root exports the T12 runtime, pin, state, clock and port API", () => {
  for (const name of [
    "Runtime", "SdkConfig", "RuntimeLimits", "BootstrapTrustPin", "PIN_FIELDS", "publicKeyThumbprint", "verifyBootstrapPin",
    "FoundationSdk", "RuntimeBootstrapError", "RuntimeState", "HealthSnapshot", "CapabilitySet", "AnchoredClock",
    "ReceivedAnchor", "SystemClock", "BootstrapRequest", "VerifiedBootstrap",
    "PortBinding", "Cancellation", "Deadline", "KeyPurpose", "EndpointPurpose", "ReplayDisposition",
    "Signature", "KeyMetadata", "SnapshotWatermark", "VerifiedMaterialBundle", "CoreEndpoint", "HttpRequest",
    "HttpLimits", "HttpStageTimings", "HttpResponse", "ensureWatermarkNotLower", "validateReplayArguments",
    "consumeReplayOnce", "validateHttpExchange", "callHttpTransport", "signWithKeyProvider", "ContractError",
  ]) assert.ok(Object.prototype.hasOwnProperty.call(sdk, name), name);
});

test("health view is immutable and rejects forged readiness", () => {
  assert.throws(() => new sdk.HealthSnapshot(sdk.RuntimeState.EMPTY, true, true, 0, "x", "", sdk.CapabilitySet.empty()), /readiness must be true only in READY/);
  const h = new sdk.HealthSnapshot(sdk.RuntimeState.EMPTY, false, true, 0, "empty", "", sdk.CapabilitySet.empty());
  assert.equal(Object.isFrozen(h), true);
  assert.equal(h.readiness, false);
});

test("CapabilitySet values expose a detached snapshot", () => {
  const capabilities = new sdk.CapabilitySet(["a", "b"]);
  const values = capabilities.values;
  values.delete("a"); values.add("forged");
  assert.deepEqual([...capabilities], ["a", "b"]);
  assert.equal(capabilities.has("forged"), false);
  assert.equal(capabilities.size, 2);
});
