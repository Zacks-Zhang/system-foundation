#!/usr/bin/env node
// Executable example for the T10 Portal BFF session + signed Context call slice.
// Runs only against the real isolated PostgreSQL/Keycloak stack started by
// portal/bff/scripts/ci.sh. Output contains only bounded status and digest
// summaries; tokens, cookies, secrets and private key material are never printed.
import {
  createPortalDb,
  decodeJwsPayload,
  httpRequest,
  loginPortal,
  pickPort,
  setupPortalFixture,
  startPortalStack,
} from "../test/support/harness.mjs";

const UNCOVERED = [
  "Policy/PEP/DataScope/Decision, PolicyBundle/EffectiveActionDescriptor compilation and signing",
  "Foundation API assembly (/v1/foundation/** including session revoke HTTP)",
  "production KMS/HSM, TLS, HA, PITR, secret manager and deployment/GA",
  "Portal Web/@foundation/sdk-web, microfrontends, CSP and permission hints",
  "multi-tenant/multi-issuer routing and tenant/caller switching",
  "delegation, ContextEnvelope attenuation/multi-hop and AsyncContextRecord",
  "Runtime bootstrap/refresh with real Foundation API snapshots (UnconfiguredBootstrapAuthority fails closed)",
];

async function quiet(work) {
  const original = process.stdout.write.bind(process.stdout);
  const chunks = [];
  process.stdout.write = (chunk, encoding, callback) => {
    chunks.push(String(chunk));
    if (typeof encoding === "function") encoding();
    else if (typeof callback === "function") callback();
    return true;
  };
  try {
    const result = await work();
    return { result, output: chunks.join("") };
  } finally {
    process.stdout.write = original;
  }
}

async function main() {
  const bffPort = await pickPort();
  let fixture;
  let stack;
  let db;
  try {
    const { result } = await quiet(async () => {
      fixture = await setupPortalFixture({ bffPort });
      stack = await startPortalStack(fixture, { useProxy: true });
      db = await createPortalDb(fixture);
      const login = await loginPortal(fixture, stack.bffOrigin, { returnTo: "/workspace" });
      if (login.callbackStatus !== 302 || login.sessionCookie === null) {
        throw new Error("login did not establish a session");
      }
      const session = login.session;
      const preview = await httpRequest({
        port: stack.bff.port,
        path: "/bff/api/views/overview",
        rawHeaders: [["cookie", login.sessionCookie]],
      });
      if (preview.status !== 200) throw new Error("overview call failed");
      const overview = preview.json();
      const envelopeHeader = stack.proxy.requests.map((request) => {
        for (let index = 0; index < request.rawHeaders.length; index += 2) {
          if (request.rawHeaders[index].toLowerCase() === "omni-foundation-context") {
            return request.rawHeaders[index + 1];
          }
        }
        return null;
      }).filter((value) => typeof value === "string");
      const jtis = envelopeHeader.map((envelope) => decodeJwsPayload(envelope).jti);
      const logout = await httpRequest({
        port: stack.bff.port,
        method: "POST",
        path: "/bff/logout",
        rawHeaders: [
          ["cookie", login.sessionCookie],
          ["x-portal-csrf", login.csrfToken],
          ["origin", stack.bffOrigin],
          ["content-type", "application/json"],
        ],
        body: "{}",
      });
      if (logout.status !== 204) throw new Error("logout failed");
      const afterLogout = await httpRequest({
        port: stack.bff.port,
        path: "/bff/session",
        rawHeaders: [["cookie", login.sessionCookie]],
      });
      const revocation = await db.query(
        fixture.data.tenant_id,
        `SELECT state, attempts FROM foundation_identity.portal_session_revocations
          WHERE tenant_id = $1 AND session_id = $2`,
        [fixture.data.tenant_id, session.session_id],
      );
      return {
        session: {
          tenant_id: session.tenant_id,
          session_id: session.session_id,
          session_epoch: session.session_epoch,
          session_revision: session.session_revision,
          identity_revision: session.identity_revision,
          identity_epoch: session.identity_epoch,
        },
        overview: {
          identity_principal_digest: overview.identity.principal_digest,
          identity_execution_context_digest: overview.identity.execution_context_digest,
          organization_org_unit_count: overview.organization.org_units.length,
          upstream_calls: stack.proxy.requests.length,
          distinct_jti_count: new Set(jtis).size,
        },
        logout: {
          response_status: logout.status,
          old_session_status: afterLogout.status,
          revocation_state: revocation.rows[0]?.state ?? "MISSING",
          revocation_attempts: revocation.rows[0]?.attempts ?? 0,
        },
        uncovered: UNCOVERED,
      };
    });
    process.stdout.write(`${JSON.stringify({ status: "ok", example: "portal-session-context", ...result })}\n`);
  } finally {
    await db?.close().catch(() => undefined);
    await stack?.close().catch(() => undefined);
    await fixture?.cleanup().catch(() => undefined);
  }
}

void main().catch(() => {
  process.stderr.write(`${JSON.stringify({ status: "error", example: "portal-session-context" })}\n`);
  process.exitCode = 1;
});
