#!/usr/bin/env node
/**
 * Offline FS-02 Identity/Context/ReplayGuard demonstration.
 *
 * It verifies real Ed25519 ActorAssertion and RS256 OIDC/JWKS material from the
 * test-only public fixtures, then builds an ephemeral in-memory trust bundle
 * (keys never leave this process and are never printed) to demonstrate
 * ContextFactory create/verify/attenuate and ReplayGuard consumption.
 *
 * It contains no network calls, no secret, and no raw token or private key in
 * its output. Real Keycloak/Core, production KMS/HSM, persistent production
 * ReplayStore and TLS remain UNCOVERED.
 */
import { createHash, generateKeyPairSync, sign as cryptoSign } from "node:crypto";
import { readFileSync } from "node:fs";

import { canonicalize, signActorAssertion, trustRootDigest } from "@foundation/sdk-core";
import {
  ActorAssertionCredential,
  ActorAssertionExpectation,
  Cancellation,
  ContextFactory,
  ContextVerifyExpectation,
  ContractError,
  Deadline,
  IdentityVerifier,
  KeyMetadata,
  KeyPurpose,
  OidcCredential,
  OidcIdentityExpectation,
  OidcTrustConfig,
  PortBinding,
  ReplayGuard,
  Signature,
  SigningKeyBinding,
  TrustBundleMaterial,
  VerifiedContextMaterial,
  publicKeyThumbprint,
} from "../dist/index.js";
import { buildTestSdkConfig } from "../test/fs02-support.mjs";
import { SERVICE_ID, TRUST_DOMAIN, WORKLOAD_ID } from "../test/support.mjs";

const CORE = JSON.parse(readFileSync(new URL("../test/fixtures/fs02/core-fixtures.json", import.meta.url), "utf8"));
const OIDC = JSON.parse(readFileSync(new URL("../test/fixtures/fs02/oidc-rs256-fixture.json", import.meta.url), "utf8"));
const VECTOR = JSON.parse(
  readFileSync(new URL("../../../contract/generated/vectors/context-envelope.json", import.meta.url), "utf8"),
).vectors.find((item) => item.vector_id === "context.envelope.accept");
const VECTOR_INPUT = VECTOR.input;
const VECTOR_PAYLOAD = JSON.parse(Buffer.from(VECTOR_INPUT.jws.split(".")[1], "base64url").toString("utf8"));
const EFFECTIVE_NOW = new Date(CORE.effective_now);
const WORKLOAD_ISSUER = "https://workload-issuer.example.test";
const ACTOR_ISSUER = "https://issuer.actor.example.test";
const ACTOR_AUDIENCE = "https://api.example.test/foundation";
const WORKLOAD_AUDIENCE = "https://foundation.example.test";
const WORKLOAD_NEXT_AUDIENCE = "https://next.example.test";
const TRACEPARENT = "00-11111111111111111111111111111111-2222222222222222-01";

class DemoClock {
  constructor() {
    this.wall = new Date("2026-01-01T00:00:10.000Z");
    this.mono = 10_000_000_000n;
  }
  wallTime() { return new Date(this.wall.getTime()); }
  monotonic() { return this.mono; }
}

class DemoKeyProvider {
  constructor(binding, key) {
    this.binding = binding;
    this.purposes = new Set([KeyPurpose.CONTEXT_ENVELOPE]);
    this.productionBacked = false;
    this.key = key;
  }
  async sign(keyRef, payload, purpose) {
    if (keyRef !== this.key.keyRef || purpose !== KeyPurpose.CONTEXT_ENVELOPE) throw new Error("key mismatch");
    return new Signature(keyRef, purpose, "EdDSA", new Uint8Array(cryptoSign(null, Buffer.from(payload), this.key.privateKey)));
  }
  async publicMetadata(keyRef) {
    return new KeyMetadata(keyRef, this.key.publicJwk, this.key.thumbprint, this.purposes);
  }
}

class DemoMaterialSource {
  constructor(material) { this.material = material; }
  currentMaterial() { return this.material; }
}

function ed25519(kid) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const exported = publicKey.export({ format: "jwk" });
  const publicJwk = { kty: "OKP", crv: "Ed25519", x: exported.x };
  return { kid, privateKey, publicJwk, privateJwk: privateKey.export({ format: "jwk" }), thumbprint: publicKeyThumbprint(publicJwk) };
}

function domainDigest(domain, value) {
  const domainBytes = Buffer.from(domain, "utf8");
  const canonical = Buffer.from(canonicalize(value));
  return "sha256:" + createHash("sha256")
    .update(Buffer.concat([domainBytes, Buffer.from([0]), canonical]))
    .digest("hex");
}

function buildEphemeralBundle() {
  const rootKey = ed25519("root-demo");
  const contentKey = ed25519("content-demo");
  const actorKey = ed25519("actor-demo");
  const workloadKey = ed25519("workload-demo");
  const window = { not_before: "2026-01-01T00:00:00.000Z", valid_until: "2026-01-02T00:00:00.000Z" };
  const root = {
    root_id: "root_demo",
    root_revision: "3",
    root_digest: trustRootDigest({
      trust_domain: TRUST_DOMAIN, root_id: "root_demo", usages: ["CONTENT", "ACTOR", "WORKLOAD"], public_key_jwk: rootKey.publicJwk,
    }),
    usages: ["CONTENT", "ACTOR", "WORKLOAD"],
    public_key_jwk: rootKey.publicJwk,
    ...window,
    state: "ACTIVE",
  };
  const body = {
    schema: "omni.foundation.trust-bundle.v1",
    contract_version: "1.0",
    trust_domain: TRUST_DOMAIN,
    trust_scope: "GLOBAL",
    tenant_id: null,
    trust_revision: "13",
    issued_at: "2026-01-01T00:00:00.000Z",
    not_before: "2026-01-01T00:00:00.000Z",
    valid_until: "2026-01-01T01:00:00.000Z",
    max_stale_ms: 300000,
    roots: [root],
    root_rotation_proofs: [],
    keys: [
      { kid: contentKey.kid, root_id: "root_demo", issuer: "https://trust.example.test", usages: ["CONTENT"], public_key_jwk: contentKey.publicJwk, ...window, state: "ACTIVE", key_revision: "1" },
      { kid: actorKey.kid, root_id: "root_demo", issuer: ACTOR_ISSUER, usages: ["ACTOR"], public_key_jwk: actorKey.publicJwk, ...window, state: "ACTIVE", key_revision: "1" },
      { kid: workloadKey.kid, root_id: "root_demo", issuer: WORKLOAD_ISSUER, usages: ["WORKLOAD"], public_key_jwk: workloadKey.publicJwk, ...window, state: "ACTIVE", key_revision: "1" },
    ],
    issuer_trusts: [
      { issuer: ACTOR_ISSUER, allowed_usages: ["ACTOR_ASSERTION"], allowed_actor_kinds: ["END_USER"], audiences: [ACTOR_AUDIENCE], ...window, state: "ACTIVE" },
      { issuer: WORKLOAD_ISSUER, allowed_usages: ["WORKLOAD_ENVELOPE"], allowed_actor_kinds: ["CALLER_ONLY", "END_USER"], audiences: [WORKLOAD_AUDIENCE, WORKLOAD_NEXT_AUDIENCE], ...window, state: "ACTIVE" },
    ],
  };
  const contentDigest = domainDigest("omni.foundation.trust-bundle.v1", body);
  const header = {
    alg: "EdDSA",
    contract_version: "1.0",
    digest_domain: "omni.foundation.trust-bundle.v1",
    kid: contentKey.kid,
    typ: "omni-trust-bundle+jws",
  };
  const headerSegment = Buffer.from(canonicalize(header)).toString("base64url");
  const payloadSegment = Buffer.from(canonicalize(body)).toString("base64url");
  const signature = cryptoSign(null, Buffer.from(`${headerSegment}.${payloadSegment}`, "ascii"), contentKey.privateKey);
  const bundle = {
    ...body,
    content_digest: contentDigest,
    content_signatures: [`${headerSegment}.${payloadSegment}.${Buffer.from(signature).toString("base64url")}`],
  };
  return { bundle, actorKey, workloadKey };
}

async function failureCode(action) {
  try {
    await action();
  } catch (error) {
    if (error instanceof ContractError) return error.error_code;
    throw error;
  }
  throw new Error("operation unexpectedly passed");
}

async function main() {
  const options = () => ({ deadline: new Deadline(10_000_000_000n + 60_000_000_000n), cancellation: new Cancellation() });

  // 1. Real Ed25519 ActorAssertion verification against the fixture TrustBundle.
  const fixtureTrust = new TrustBundleMaterial(CORE.trust_bundle, { effectiveNow: EFFECTIVE_NOW });
  const identityVerifier = new IdentityVerifier({});
  const actorIdentity = await identityVerifier.verify(
    ActorAssertionCredential.fromObject(CORE.actor_assertion.signed_assertion),
    new ActorAssertionExpectation({
      expectedIssuer: ACTOR_ISSUER,
      expectedAudiences: [ACTOR_AUDIENCE],
      effectiveNow: EFFECTIVE_NOW,
      trustMaterial: fixtureTrust,
    }),
    options(),
  );
  console.log(`ACTOR_ASSERTION_VERIFIED=actor_kind:${actorIdentity.actorKind},method:${actorIdentity.method},kid:${actorIdentity.verifiedKid}`);
  console.log(`ACTOR_ASSERTION_PRINCIPAL_DIGEST=${actorIdentity.principalDigest}`);
  console.log(`ACTOR_ASSERTION_EXECUTION_DIGEST=${actorIdentity.executionContextDigest}`);

  // 2. Real RS256 OIDC/JWKS verification through the injected bounded fetcher.
  const oidcConfig = new OidcTrustConfig({
    issuer: OIDC.issuer,
    allowedAudiences: OIDC.allowed_audiences,
    allowedClientIds: OIDC.allowed_client_ids,
    jwksUrl: OIDC.jwks_url,
  });
  const offlineFetcher = {
    async fetch(jwksUrl) {
      return {
        status: 200,
        contentType: "application/json",
        body: new TextEncoder().encode(JSON.stringify(OIDC.jwks)),
        finalUrl: jwksUrl,
      };
    },
  };
  const mapping = {
    async resolveMapping() {
      return {
        principal: structuredClone(CORE.principals.caller_only),
        principalDigest: CORE.principals.caller_only_digest,
        identityRevision: CORE.identity_revision,
        identityEpoch: CORE.identity_epoch,
      };
    },
  };
  const oidcVerifier = new IdentityVerifier({ oidcTrust: [oidcConfig], jwksFetcher: offlineFetcher });
  const oidcExpectation = () => new OidcIdentityExpectation({
    issuer: OIDC.issuer,
    audience: OIDC.audience,
    tenantId: OIDC.tenant_id,
    expectedActorKind: "CALLER_ONLY",
    effectiveNow: EFFECTIVE_NOW,
    mappingSource: mapping,
  });
  const oidcIdentity = await oidcVerifier.verify(OidcCredential.fromString(OIDC.jwt), oidcExpectation(), options());
  console.log(`OIDC_JWKS_VERIFIED=actor_kind:${oidcIdentity.actorKind},method:${oidcIdentity.method},kid:${oidcIdentity.verifiedKid}`);
  console.log(`OIDC_SUBJECT_DIGEST=${oidcIdentity.externalSubjectDigest}`);
  const tampered = `${OIDC.jwt.slice(0, -1)}${OIDC.jwt.endsWith("A") ? "B" : "A"}`;
  const tamperedCode = await failureCode(() => oidcVerifier.verify(OidcCredential.fromString(tampered), oidcExpectation(), options()));
  if (tamperedCode !== "unauthenticated") throw new Error("tampered JWT must be unauthenticated");
  console.log(`TAMPERED_JWT_REJECTED=${tamperedCode}`);

  // 3. Ephemeral in-memory trust bundle for ContextFactory create/verify/attenuate.
  const { bundle, actorKey, workloadKey } = buildEphemeralBundle();
  const ephemeralTrust = new TrustBundleMaterial(bundle, { effectiveNow: EFFECTIVE_NOW });
  const assertionBody = structuredClone(CORE.actor_assertion.signed_assertion);
  delete assertionBody.signatures;
  assertionBody.issuer = ACTOR_ISSUER;
  assertionBody.audience = [ACTOR_AUDIENCE];
  const ephemeralAssertion = signActorAssertion(assertionBody, {
    privateKeyJwk: actorKey.privateJwk,
    kid: actorKey.kid,
    typ: "omni-foundation-actor-assertion+jws",
  });
  const identity = await identityVerifier.verify(
    ActorAssertionCredential.fromObject(ephemeralAssertion),
    new ActorAssertionExpectation({
      expectedIssuer: ACTOR_ISSUER,
      expectedAudiences: [ACTOR_AUDIENCE],
      effectiveNow: EFFECTIVE_NOW,
      trustMaterial: ephemeralTrust,
    }),
    options(),
  );
  const binding = new PortBinding(TRUST_DOMAIN, SERVICE_ID, WORKLOAD_ID);
  const clock = new DemoClock();
  const keyRef = "keyref-demo-context-envelope";
  const keyProvider = new DemoKeyProvider(binding, {
    keyRef,
    privateKey: workloadKey.privateKey,
    publicJwk: workloadKey.publicJwk,
    thumbprint: workloadKey.thumbprint,
  });
  const config = buildTestSdkConfig({ clock, keyProvider });
  const scope = structuredClone(VECTOR_PAYLOAD.authorization_scope);
  scope.not_after = "2026-01-01T00:00:30.000Z";
  const requestBinding = structuredClone(VECTOR_PAYLOAD.request_binding);
  const material = new VerifiedContextMaterial({
    trustBundle: bundle,
    effectiveAction: VECTOR_INPUT.effective_action,
    resourceDescriptor: VECTOR_INPUT.resource_descriptor,
    declaredFields: VECTOR_INPUT.declared_fields,
    policyRevision: "12",
    trustRevision: "13",
    expectedResourceInstanceDigest: VECTOR_INPUT.expected_resource_instance_digest,
  });
  const factory = new ContextFactory({
    config,
    signingKey: new SigningKeyBinding({
      keyRef,
      kid: workloadKey.kid,
      issuer: WORKLOAD_ISSUER,
      workloadId: WORKLOAD_ID,
      thumbprint: workloadKey.thumbprint,
    }),
    materialSource: new DemoMaterialSource(material),
  });
  const signingOptions = () => ({
    audience: [WORKLOAD_AUDIENCE, WORKLOAD_NEXT_AUDIENCE],
    ttl: 30,
    traceparent: TRACEPARENT,
    deadline: new Deadline(clock.monotonic() + 60_000_000_000n),
    cancellation: new Cancellation(),
  });
  const envelope = await factory.create(identity, identity.actorContext, scope, requestBinding, signingOptions());
  const verified = factory.verify(envelope, new ContextVerifyExpectation({
    material,
    expectedIssuer: WORKLOAD_ISSUER,
    expectedWorkloadId: WORKLOAD_ID,
    expectedAudience: WORKLOAD_AUDIENCE,
    effectiveNow: EFFECTIVE_NOW,
  }));
  console.log(`ENVELOPE_CREATED_AND_VERIFIED=kid:${verified.verifiedKid},scope_digest:${verified.scope.digest}`);
  console.log(`ENVELOPE_RAW_DIGEST=${verified.rawEnvelopeDigest}`);

  const childScope = {
    ...structuredClone(scope),
    parent_scope_digest: verified.scope.digest,
    not_after: "2026-01-01T00:00:15.000Z",
  };
  const childEnvelope = await factory.attenuate(
    verified,
    { authorizationScope: childScope },
    { ...requestBinding, uri: "https://api.example.test/v1/documents/next" },
    {
      audience: WORKLOAD_NEXT_AUDIENCE,
      ttl: 20,
      traceparent: TRACEPARENT,
      deadline: new Deadline(clock.monotonic() + 60_000_000_000n),
      cancellation: new Cancellation(),
    },
  );
  const childVerified = factory.verify(childEnvelope, new ContextVerifyExpectation({
    material,
    expectedIssuer: WORKLOAD_ISSUER,
    expectedWorkloadId: WORKLOAD_ID,
    expectedAudience: WORKLOAD_NEXT_AUDIENCE,
    effectiveNow: EFFECTIVE_NOW,
    parentContext: verified,
  }));
  console.log(`ENVELOPE_ATTENUATED_AND_VERIFIED=parent_hop:${verified.payload.hop},child_hop:${childVerified.payload.hop},scope_digest:${childVerified.scope.digest}`);
  const widened = {
    ...structuredClone(scope),
    parent_scope_digest: verified.scope.digest,
    not_after: "2026-01-01T00:00:15.000Z",
    operation_digest: "sha256:" + "7".repeat(64),
  };
  const wideningCode = await failureCode(() => factory.attenuate(verified, { authorizationScope: widened }, requestBinding, {
    audience: WORKLOAD_NEXT_AUDIENCE,
    ttl: 20,
    traceparent: TRACEPARENT,
    deadline: new Deadline(clock.monotonic() + 60_000_000_000n),
    cancellation: new Cancellation(),
  }));
  if (wideningCode !== "invalid_request") throw new Error("widening attenuation must be rejected");
  console.log(`WIDENING_ATTENUATION_REJECTED=${wideningCode}`);

  // 4. ReplayGuard over an injected ReplayStore port (in-example demo store, not an SDK default).
  const records = new Map();
  const demoReplayStore = {
    binding,
    productionBacked: false,
    persistentCrossInstance: false,
    atomic: true,
    async consume(namespace, key, bindingDigest) {
      const owner = `${namespace}\u0000${key}`;
      if (records.has(owner)) return records.get(owner) === bindingDigest ? "replay" : "conflict";
      records.set(owner, bindingDigest);
      return "new";
    },
  };
  const replayGuard = new ReplayGuard(demoReplayStore, { binding, clock });
  const replayOptions = () => ({
    effectiveNow: EFFECTIVE_NOW,
    deadline: new Deadline(clock.monotonic() + 60_000_000_000n),
    cancellation: new Cancellation(),
  });
  const receipt = await replayGuard.consume(verified, verified.requestBinding, replayOptions());
  console.log(`REPLAY_FIRST=NEW,jti:${receipt.jti},retain_until:${receipt.retain_until}`);
  const replayCode = await failureCode(() => replayGuard.consume(verified, verified.requestBinding, replayOptions()));
  if (replayCode !== "replay_detected") throw new Error("duplicate jti must be rejected");
  console.log(`REPLAY_REPEAT_REJECTED=${replayCode}`);

  console.log("REAL_KEYCLOAK_JOINT_ACCEPTANCE=UNCOVERED");
  console.log("PRODUCTION_KMS_HSM=UNCOVERED");
  console.log("PERSISTENT_PRODUCTION_REPLAY_STORE=UNCOVERED");
  console.log("LOCAL_PEP_POLICY_DECISION=UNCOVERED");
}

main().catch((error) => {
  console.error(`FS02_EXAMPLE_FAILED=${error instanceof Error ? error.name : "unknown"}`);
  process.exit(1);
});
