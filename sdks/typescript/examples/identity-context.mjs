import {
  actorAssertionDigest,
  executionContextDigest,
  externalSubjectDigest,
  fieldProjectionDigest,
  principalContextDigest,
  signActorAssertion,
  signDelegation,
  validateDelegationChain,
  verifyActorAssertion,
} from "../dist/index.js";

const now = new Date("2026-01-01T00:00:10.000Z");
const audience = "https://api.example.test/foundation";
const publicKeyJwk = {
  kty: "OKP",
  crv: "Ed25519",
  x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
};
const privateKeyJwk = {
  ...publicKeyJwk,
  d: "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A",
};

class LocalActorTrust {
  getActorAssertionKey() {
    return structuredClone(publicKeyJwk);
  }
}

class LocalDelegationTrust {
  constructor(signers) {
    this.signers = signers;
  }

  getDelegationProofKey(kid) {
    const signer = this.signers[kid];
    return [structuredClone(publicKeyJwk), signer.principal, signer.workload];
  }
}

function principal() {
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
      org_unit_ids: ["org-a", "org-b"],
    },
    extensions: { "acme.identity": { region: "cn" } },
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
    audience: [audience],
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

function delegationBody({ id, parent, grantor, workload, delegate, fields, depth }) {
  const projection = fields === null ? null : { fields };
  return {
    schema: "omni.foundation.delegation-grant.v1",
    contract_version: "1.0",
    tenant_id: "tenant-a",
    caller_id: "caller-web",
    delegation_id: id,
    parent_delegation_id: parent,
    issuer: "https://issuer.actor.example.test",
    grantor_principal_digest: grantor,
    delegate_workload_id: workload,
    delegate_principal_digest: delegate,
    audience: [audience],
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
    max_remaining_depth: depth,
    identity_revision: "11",
    policy_revision: "9",
  };
}

const assertion = signActorAssertion(assertionBody(), {
  privateKeyJwk,
  kid: "identity-actor-test1",
  typ: "omni-foundation-actor-assertion+jws",
});
const verified = verifyActorAssertion(assertion, {
  trustView: new LocalActorTrust(),
  expectedIssuer: "https://issuer.actor.example.test",
  expectedAudiences: [audience],
  effectiveNow: now,
});

const principalDigest = principalContextDigest(principal());
const rootDelegate = `sha256:${"2".repeat(64)}`;
const leafDelegate = `sha256:${"3".repeat(64)}`;
const root = signDelegation(
  delegationBody({
    id: "delegation-root",
    parent: null,
    grantor: principalDigest,
    workload: "workload-audit",
    delegate: rootDelegate,
    fields: ["id", "title"],
    depth: 2,
  }),
  {
    privateKeyJwk,
    kid: "delegation-root-test1",
    typ: "omni-foundation-delegation-grant+jws",
  },
);
const childBody = delegationBody({
  id: "delegation-leaf",
  parent: "delegation-root",
  grantor: rootDelegate,
  workload: "workload-worker",
  delegate: leafDelegate,
  fields: ["id"],
  depth: 1,
});
childBody.allowed_actions = ["urn:omni:action:foundation:read"];
const child = signDelegation(childBody, {
  privateKeyJwk,
  kid: "delegation-child-test1",
  typ: "omni-foundation-delegation-grant+jws",
});
const bindingDigest = `sha256:${"4".repeat(64)}`;
const delegation = validateDelegationChain([root, child], {
  trustView: new LocalDelegationTrust({
    "delegation-root-test1": {
      principal: principalDigest,
      workload: "workload-root-authority",
    },
    "delegation-child-test1": {
      principal: rootDelegate,
      workload: "workload-audit",
    },
  }),
  expectedAudiences: [audience],
  currentStates: [
    { delegation_id: "delegation-root", delegation_revision: "4", state: "ACTIVE" },
    { delegation_id: "delegation-leaf", delegation_revision: "5", state: "ACTIVE" },
  ],
  principalBindings: {
    [principalDigest]: { actor_kind: "END_USER", end_user_binding_digest: bindingDigest },
    [rootDelegate]: { actor_kind: "END_USER", end_user_binding_digest: bindingDigest },
    [leafDelegate]: { actor_kind: "END_USER", end_user_binding_digest: bindingDigest },
  },
  effectiveNow: now,
});

console.log(JSON.stringify({
  principal_digest: principalDigest,
  execution_digest: verified.executionDigest,
  actor_context_digest: verified.actorContextDigest,
  assertion_digest: actorAssertionDigest(assertion),
  actor_issuer_key_thumbprint: verified.reference.actor_issuer_key_thumbprint,
  session_execution_differs: executionContextDigest({
    ...verified.execution,
    session: { ...verified.execution.session, session_id: "session-two" },
  }) !== verified.executionDigest,
  delegation: {
    root: delegation.projection.root_delegation_id,
    leaf: delegation.projection.leaf_delegation_id,
    remaining_depth: delegation.projection.remaining_depth,
    chain_digest: delegation.projection.chain_digest,
  },
}, null, 2));
