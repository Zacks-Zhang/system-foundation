import assert from "node:assert/strict";
import test from "node:test";

import {
  actorAssertionDigest,
  executionContextDigest,
  externalSubjectDigest,
  fieldProjectionDigest,
  principalContextDigest,
  signActorAssertion,
  signDelegation,
  validateActorContext,
  validateDelegationChain,
  verifyActorAssertion,
} from "../dist/index.js";
import { assertContractError } from "./helpers.mjs";

const NOW = new Date("2026-01-01T00:00:10.000Z");
const AUDIENCE = "https://api.example.test/foundation";
const PUBLIC_JWK = {
  kty: "OKP",
  crv: "Ed25519",
  x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
};
const PRIVATE_JWK = {
  ...PUBLIC_JWK,
  d: "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A",
};

class ActorTrust {
  getActorAssertionKey(kid, context) {
    assert.equal(kid, "identity-actor-test1");
    assert.equal(context.issuer, "https://issuer.actor.example.test");
    assert.equal(context.effectiveNow.getTime(), NOW.getTime());
    return structuredClone(PUBLIC_JWK);
  }
}

class DelegationTrust {
  constructor(signers) {
    this.signers = signers;
  }

  getDelegationProofKey(kid, context) {
    assert.equal(context.effectiveNow.getTime(), NOW.getTime());
    const signer = this.signers[kid];
    assert.ok(signer);
    return [structuredClone(PUBLIC_JWK), signer.principal, signer.workload];
  }
}

function principal(orgIds = ["org-b", "org-a"]) {
  return {
    schema: "omni.foundation.principal-context.v1",
    contract_version: "1.0",
    tenant_id: "tenant-a",
    caller_id: "caller-web",
    actor_kind: "END_USER",
    client: { client_id: "client-portal", mapping_id: "mapping-alice" },
    end_user: {
      user_id: "user-alice",
      membership_id: "membership-alice",
      org_unit_ids: orgIds,
    },
    extensions: { "acme.identity": { region: "cn" } },
  };
}

function execution(principalDigest, sessionId = "session-one", extensions = { "acme.execution": { mode: "web" } }) {
  return {
    schema: "omni.foundation.execution-context.v1",
    contract_version: "1.0",
    principal_digest: principalDigest,
    session: {
      session_id: sessionId,
      session_epoch: "3",
      session_revision: "7",
      state: "ACTIVE",
    },
    delegation: null,
    assertion_reference: null,
    identity_revision: "11",
    identity_epoch: "2",
    extensions,
  };
}

function assertionBody() {
  const principalValue = principal();
  const principalDigest = principalContextDigest(principalValue);
  return {
    schema: "omni.foundation.actor-assertion.v1",
    contract_version: "1.0",
    assertion_id: "assertion-alice",
    issuer: "https://issuer.actor.example.test",
    audience: [AUDIENCE],
    actor: {
      schema: "omni.foundation.assertion-actor-context.v1",
      contract_version: "1.0",
      principal: principalValue,
      execution_facts: {
        schema: "omni.foundation.assertion-execution-facts.v1",
        contract_version: "1.0",
        principal_digest: principalDigest,
        session: {
          session_id: "session-one",
          session_epoch: "3",
          session_revision: "7",
          state: "ACTIVE",
        },
        delegation: null,
        identity_revision: "11",
        identity_epoch: "2",
        extensions: { "acme.execution": { mode: "web" } },
      },
      principal_digest: principalDigest,
    },
    issued_at: "2026-01-01T00:00:00.000Z",
    not_before: "2026-01-01T00:00:00.000Z",
    expires_at: "2026-01-01T00:01:00.000Z",
    verification_evidence: {
      method: "OIDC_USER",
      verified_at: "2026-01-01T00:00:05.000Z",
      issuer: "https://login.example.test",
      subject_digest: externalSubjectDigest({
        issuer: "https://login.example.test",
        subject: "alice",
      }),
      auth_time: "2025-12-31T23:59:00.000Z",
      key_thumbprint: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      token_id_digest: `sha256:${"2".repeat(64)}`,
      source_request_id: "0123456789abcdef0123456789abcdef",
      evidence_extensions: {},
    },
  };
}

function signedAssertion() {
  return signActorAssertion(assertionBody(), {
    privateKeyJwk: PRIVATE_JWK,
    kid: "identity-actor-test1",
    typ: "omni-foundation-actor-assertion+jws",
  });
}

function delegationBody({
  delegationId,
  parent,
  grantor,
  delegateWorkload,
  delegate,
  fields,
}) {
  const projection = fields === null ? null : { fields };
  return {
    schema: "omni.foundation.delegation-grant.v1",
    contract_version: "1.0",
    tenant_id: "tenant-a",
    caller_id: "caller-web",
    delegation_id: delegationId,
    parent_delegation_id: parent,
    issuer: "https://issuer.actor.example.test",
    grantor_principal_digest: grantor,
    delegate_workload_id: delegateWorkload,
    delegate_principal_digest: delegate,
    audience: [AUDIENCE],
    allowed_actions: [
      "urn:omni:action:foundation:read",
      "urn:omni:action:foundation:list",
    ],
    allowed_resource_types: ["urn:omni:resource:acme.report:report"],
    resource_constraints: null,
    data_scope: null,
    data_scope_digest: null,
    field_projection: projection,
    field_projection_digest: projection === null ? null : fieldProjectionDigest(projection),
    not_before: "2026-01-01T00:00:00.000Z",
    expires_at: "2026-01-01T00:02:00.000Z",
    max_remaining_depth: parent === null ? 2 : 1,
    identity_revision: "11",
    policy_revision: "9",
  };
}

function delegationChain() {
  const rootPrincipal = principalContextDigest(principal());
  const firstDelegate = `sha256:${"2".repeat(64)}`;
  const secondDelegate = `sha256:${"3".repeat(64)}`;
  const root = signDelegation(
    delegationBody({
      delegationId: "delegation-root",
      parent: null,
      grantor: rootPrincipal,
      delegateWorkload: "workload-audit",
      delegate: firstDelegate,
      fields: ["id", "title"],
    }),
    {
      privateKeyJwk: PRIVATE_JWK,
      kid: "delegation-root-test1",
      typ: "omni-foundation-delegation-grant+jws",
    },
  );
  const childBody = delegationBody({
    delegationId: "delegation-leaf",
    parent: "delegation-root",
    grantor: firstDelegate,
    delegateWorkload: "workload-worker",
    delegate: secondDelegate,
    fields: ["id"],
  });
  childBody.allowed_actions = ["urn:omni:action:foundation:read"];
  const child = signDelegation(childBody, {
    privateKeyJwk: PRIVATE_JWK,
    kid: "delegation-child-test1",
    typ: "omni-foundation-delegation-grant+jws",
  });
  return {
    grants: [root, child],
    bindings: {
      [rootPrincipal]: {
        actor_kind: "END_USER",
        end_user_binding_digest: `sha256:${"4".repeat(64)}`,
      },
      [firstDelegate]: {
        actor_kind: "END_USER",
        end_user_binding_digest: `sha256:${"4".repeat(64)}`,
      },
      [secondDelegate]: {
        actor_kind: "END_USER",
        end_user_binding_digest: `sha256:${"4".repeat(64)}`,
      },
    },
    states: [
      { delegation_id: "delegation-root", delegation_revision: "4", state: "ACTIVE" },
      { delegation_id: "delegation-leaf", delegation_revision: "5", state: "ACTIVE" },
    ],
    trust: new DelegationTrust({
      "delegation-root-test1": {
        principal: rootPrincipal,
        workload: "workload-root-authority",
      },
      "delegation-child-test1": {
        principal: firstDelegate,
        workload: "workload-audit",
      },
    }),
  };
}

test("principal digest is stable while complete execution digest changes per session", () => {
  const first = principal(["org-b", "org-a"]);
  const second = principal(["org-a", "org-b"]);
  assert.equal(principalContextDigest(first), principalContextDigest(second));
  const digest = principalContextDigest(first);
  assert.notEqual(executionContextDigest(execution(digest, "session-one")), executionContextDigest(execution(digest, "session-two")));
});

test("opaque extension arrays preserve order and empty field projection succeeds", () => {
  const first = principal();
  first.extensions["acme.identity"].ordered = ["z-last", "a-first"];
  const second = principal();
  second.extensions["acme.identity"].ordered = ["a-first", "z-last"];
  assert.notEqual(principalContextDigest(first), principalContextDigest(second));
  assert.equal(fieldProjectionDigest({ fields: [] }).length, 71);
  assert.equal(fieldProjectionDigest({ fields: ["a".repeat(64)] }).length, 71);
  assertContractError(() => fieldProjectionDigest({ fields: [""] }));
  assertContractError(() => fieldProjectionDigest({ fields: ["a".repeat(65)] }));
  for (const subject of [
    "Authorization: Bearer raw-token",
    "Authorization: Basic dXNlcjpwYXNz",
    "Authorization: ApiKey raw",
    "cookie: session=raw",
    "set-cookie: session=raw",
    "x-api-key: raw",
    "  eyJhbGciOiJub25lIn0.eyJzdWIiOiJhbGljZSJ9.",
  ]) {
    assertContractError(() => externalSubjectDigest({
      issuer: "https://login.example.test",
      subject,
    }));
  }
});

test("ActorContext binds stable principal and full execution projections", () => {
  const principalValue = principal();
  const principalDigest = principalContextDigest(principalValue);
  const executionValue = execution(principalDigest);
  const actor = {
    schema: "omni.foundation.actor-context.v1",
    contract_version: "1.0",
    principal: principalValue,
    execution: executionValue,
    principal_digest: principalDigest,
    execution_context_digest: executionContextDigest(executionValue),
  };
  assert.equal(validateActorContext(actor).digest.length, 71);
  const broken = structuredClone(actor);
  broken.execution.extensions["acme.execution"].mode = "changed";
  assertContractError(() => validateActorContext(broken), "integrity_error");
});

test("ActorAssertion is signed as body-only and verified into one reference", () => {
  const assertion = signedAssertion();
  assert.ok(assertion.signatures[0].split(".").length === 3);
  const result = verifyActorAssertion(assertion, {
    trustView: new ActorTrust(),
    expectedIssuer: "https://issuer.actor.example.test",
    expectedAudiences: [AUDIENCE],
    effectiveNow: NOW,
  });
  assert.equal(result.assertionDigest, actorAssertionDigest(assertion));
  assert.equal(result.reference.assertion_digest, result.assertionDigest);
  assert.equal(result.execution.assertion_reference.actor_issuer_key_thumbprint.length, 43);
  assert.equal(result.executionDigest, result.execution.execution_context_digest ?? executionContextDigest(result.execution));
  assert.equal(result.actorContext.execution_context_digest, result.executionDigest);
  assert.equal(Object.hasOwn(assertion, "assertion_digest"), false);
  assert.equal(Object.hasOwn(assertion.actor.execution_facts, "assertion_reference"), false);
});

test("ActorAssertion rejects payload, issuer and raw credential substitution", () => {
  const assertion = signedAssertion();
  assertion.assertion_id += "-changed";
  assertContractError(() => verifyActorAssertion(assertion, {
    trustView: new ActorTrust(),
    expectedIssuer: "https://issuer.actor.example.test",
    expectedAudiences: [AUDIENCE],
    effectiveNow: NOW,
  }), "integrity_error");
  const body = assertionBody();
  body.actor.execution_facts.assertion_reference = body.actor.principal_digest;
  assertContractError(() => signActorAssertion(body, {
    privateKeyJwk: PRIVATE_JWK,
    kid: "identity-actor-test1",
    typ: "omni-foundation-actor-assertion+jws",
  }));
  const secret = assertionBody();
  secret.access_token = "Bearer raw";
  assertContractError(() => signActorAssertion(secret, {
    privateKeyJwk: PRIVATE_JWK,
    kid: "identity-actor-test1",
    typ: "omni-foundation-actor-assertion+jws",
  }));
  const sparseAudiences = [AUDIENCE];
  sparseAudiences.length = 2;
  assertContractError(() => verifyActorAssertion(signedAssertion(), {
    trustView: new ActorTrust(),
    expectedIssuer: "https://issuer.actor.example.test",
    expectedAudiences: sparseAudiences,
    effectiveNow: NOW,
  }));
});

test("Delegation chain attenuates, binds current state and rejects expansion", () => {
  const { grants, bindings, states, trust } = delegationChain();
  const result = validateDelegationChain(grants, {
    trustView: trust,
    expectedAudiences: [AUDIENCE],
    currentStates: states,
    principalBindings: bindings,
    effectiveNow: NOW,
  });
  assert.equal(result.projection.root_delegation_id, "delegation-root");
  assert.equal(result.projection.leaf_delegation_id, "delegation-leaf");
  assert.equal(result.projection.remaining_depth, 1);
  assert.deepEqual(result.projection.chain_refs.map((ref) => ref.delegation_id), ["delegation-root", "delegation-leaf"]);
  assertContractError(() => validateDelegationChain(grants, {
    trustView: trust,
    expectedAudiences: [AUDIENCE],
    currentStates: [...states].reverse(),
    principalBindings: bindings,
    effectiveNow: NOW,
  }));
  assertContractError(() => validateDelegationChain(grants, {
    trustView: trust,
    expectedAudiences: [AUDIENCE],
    currentStates: states,
    principalBindings: bindings,
    effectiveNow: NOW,
    revokedDelegationIds: ["delegation-leaf"],
  }), "forbidden");
  const expanded = structuredClone(grants[1]);
  const expandedBody = Object.fromEntries(
    Object.entries(expanded).filter(([key]) => key !== "grant_digest" && key !== "proofs"),
  );
  expandedBody.allowed_actions = ["urn:omni:action:foundation:write"];
  const resigned = signDelegation(expandedBody, {
    privateKeyJwk: PRIVATE_JWK,
    kid: "delegation-child-test1",
    typ: "omni-foundation-delegation-grant+jws",
  });
  assertContractError(() => validateDelegationChain([grants[0], resigned], {
    trustView: trust,
    expectedAudiences: [AUDIENCE],
    currentStates: states,
    principalBindings: bindings,
    effectiveNow: NOW,
  }));
  const sparseAudiences = [AUDIENCE];
  sparseAudiences.length = 2;
  assertContractError(() => validateDelegationChain(grants, {
    trustView: trust,
    expectedAudiences: sparseAudiences,
    currentStates: states,
    principalBindings: bindings,
    effectiveNow: NOW,
  }));
});

test("current delegation state distinguishes malformed revisions and enum values", () => {
  const { grants, bindings, states, trust } = delegationChain();
  const validate = (currentStates, revokedDelegationIds = []) => validateDelegationChain(grants, {
    trustView: trust,
    expectedAudiences: [AUDIENCE],
    currentStates,
    principalBindings: bindings,
    effectiveNow: NOW,
    revokedDelegationIds,
  });
  for (const revision of [4, true, "04", "18446744073709551616"]) {
    const invalid = structuredClone(states);
    invalid[0].delegation_revision = revision;
    assertContractError(() => validate(invalid));
  }
  for (const state of ["UNKNOWN", "", null]) {
    const invalid = structuredClone(states);
    invalid[0].state = state;
    assertContractError(() => validate(invalid));
  }
  for (const state of ["REVOKED", "DISABLED"]) {
    const inactive = structuredClone(states);
    inactive[0].state = state;
    assertContractError(() => validate(inactive), "forbidden");
  }
  assertContractError(() => validate(states, ["delegation-root"]), "forbidden");
  assertContractError(() => validateDelegationChain(grants, {
    trustView: trust,
    expectedAudiences: [""],
    currentStates: states,
    principalBindings: bindings,
    effectiveNow: NOW,
  }));
});

test("root trust identities require canonical principal and workload formats", () => {
  const { grants, bindings, states, trust } = delegationChain();
  for (const [field, value] of [
    ["principal", "not-a-sha256-digest"],
    ["workload", "Bad.Workload"],
  ]) {
    const signers = structuredClone(trust.signers);
    signers["delegation-root-test1"][field] = value;
    assertContractError(() => validateDelegationChain(grants, {
      trustView: new DelegationTrust(signers),
      expectedAudiences: [AUDIENCE],
      currentStates: states,
      principalBindings: bindings,
      effectiveNow: NOW,
    }));
  }
});

test("every child proof binds the parent delegate workload", () => {
  const { grants, bindings, states } = delegationChain();
  const childBody = Object.fromEntries(
    Object.entries(grants[1]).filter(([key]) => key !== "grant_digest" && key !== "proofs"),
  );
  const alternate = signDelegation(childBody, {
    privateKeyJwk: PRIVATE_JWK,
    kid: "delegation-child-second-test1",
    typ: "omni-foundation-delegation-grant+jws",
  });
  const multiple = {
    ...grants[1],
    proofs: [grants[1].proofs[0], alternate.proofs[0]],
  };
  const trust = (secondWorkload) => new DelegationTrust({
    "delegation-root-test1": {
      principal: principalContextDigest(principal()),
      workload: "workload-root-authority",
    },
    "delegation-child-test1": {
      principal: `sha256:${"2".repeat(64)}`,
      workload: "workload-audit",
    },
    "delegation-child-second-test1": {
      principal: `sha256:${"2".repeat(64)}`,
      workload: secondWorkload,
    },
  });
  const options = (trustView) => ({
    trustView,
    expectedAudiences: [AUDIENCE],
    currentStates: states,
    principalBindings: bindings,
    effectiveNow: NOW,
  });
  assert.equal(
    validateDelegationChain([grants[0], multiple], options(trust("workload-audit"))).projection.remaining_depth,
    1,
  );
  assertContractError(
    () => validateDelegationChain([grants[0], multiple], options(trust("workload-other"))),
    "integrity_error",
  );
});
