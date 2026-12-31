import { externalSubjectDigest, parseJson, principalContextDigest } from "@foundation/sdk-core";
import { TrustBundleMaterial, contractError, verifyBootstrapPin } from "@foundation/sdk-node";
import type { BootstrapTrustPin, IdentityMappingSource, OidcIdentityExpectation, VerifiedExternalIdentity, VerifiedIdentityMapping } from "@foundation/sdk-node";
import type { Cancellation, Deadline } from "@foundation/sdk-node";

import type { TenantConnection } from "./db.js";
import { PortalDatabase } from "./db.js";
import { HttpError } from "./security.js";

type Row = Record<string, unknown>;

export class IdentityDeniedError extends Error {
  constructor(message = "identity is not resolvable") {
    super(message);
    this.name = "IdentityDeniedError";
  }
}

function deny(): never {
  throw new IdentityDeniedError();
}

function withinWindow(row: Row, now: Date): boolean {
  const notBefore = row.not_before;
  const validUntil = row.valid_until;
  if (!(notBefore instanceof Date) || !(validUntil instanceof Date)) return false;
  const nowMs = now.getTime();
  return notBefore.getTime() <= nowMs && nowMs < validUntil.getTime();
}

function canonicalUint64(value: unknown, label: string): string {
  if (typeof value !== "string" || !/^(?:0|[1-9][0-9]{0,19})$/.test(value) || BigInt(value) > 18446744073709551615n) {
    throw new Error(`${label} is not a canonical uint64 string`);
  }
  return value;
}

export interface FoundationIdentityConfig {
  readonly tenantId: string;
  readonly callerId: string;
  readonly foundationClientId: string;
  readonly membershipId: string | null;
  readonly issuer: string;
}

export interface ResolvedIdentity {
  readonly principal: Record<string, unknown>;
  readonly principalDigest: string;
  readonly identityRevision: string;
  readonly identityEpoch: string;
  readonly userId: string;
  readonly membershipId: string;
  readonly callerId: string;
  readonly mappingId: string;
  readonly clientId: string;
  readonly orgUnitIds: readonly string[];
  readonly subjectDigest: string;
  readonly subject: string;
}

export interface ResolveIdentityInput {
  readonly subject?: string;
  readonly subjectDigest: string;
  readonly expectedUserId?: string;
  readonly expectedMembershipId?: string;
  readonly expectedClientMappingId?: string;
  readonly now: Date;
}

export async function resolveIdentity(
  client: TenantConnection,
  config: FoundationIdentityConfig,
  input: ResolveIdentityInput,
): Promise<ResolvedIdentity> {
  const now = input.now;
  let mappings: Row[];
  if (input.subject !== undefined) {
    const result = await client.query(
      `SELECT mapping_id, user_id, issuer, subject, state, not_before, valid_until
         FROM foundation_identity.external_identity_mappings
        WHERE tenant_id = $1 AND issuer = $2 AND subject = $3`,
      [config.tenantId, config.issuer, input.subject],
    );
    mappings = result.rows as Row[];
  } else {
    const result = await client.query(
      `SELECT mapping_id, user_id, issuer, subject, state, not_before, valid_until
         FROM foundation_identity.external_identity_mappings
        WHERE tenant_id = $1 AND issuer = $2 AND user_id = $3`,
      [config.tenantId, config.issuer, input.expectedUserId ?? ""],
    );
    mappings = (result.rows as Row[]).filter((row) => (
      row.state === "ACTIVE"
      && withinWindow(row, now)
      && typeof row.subject === "string"
      && externalSubjectDigest({ issuer: config.issuer, subject: row.subject }) === input.subjectDigest
    ));
  }
  if (mappings.length !== 1) deny();
  const mapping = mappings[0]!;
  if (mapping.state !== "ACTIVE" || !withinWindow(mapping, now)) deny();
  if (typeof mapping.subject !== "string" || typeof mapping.user_id !== "string") deny();
  if (input.expectedUserId !== undefined && mapping.user_id !== input.expectedUserId) deny();
  const subjectDigest = externalSubjectDigest({ issuer: config.issuer, subject: mapping.subject });
  if (subjectDigest !== input.subjectDigest) deny();

  const userResult = await client.query(
    `SELECT user_id, state, not_before, valid_until
       FROM foundation_identity.user_principals
      WHERE tenant_id = $1 AND user_id = $2`,
    [config.tenantId, mapping.user_id],
  );
  const user = userResult.rows[0] as Row | undefined;
  if (user === undefined || user.state !== "ACTIVE" || !withinWindow(user, now)) deny();
  const userId = String(user.user_id);

  const membershipResult = await client.query(
    `SELECT membership_id, state, not_before, valid_until
       FROM foundation_identity.memberships
      WHERE tenant_id = $1 AND user_id = $2
      ORDER BY membership_id`,
    [config.tenantId, userId],
  );
  let memberships = (membershipResult.rows as Row[]).filter((row) => row.state === "ACTIVE" && withinWindow(row, now));
  if (config.membershipId !== null) {
    memberships = memberships.filter((row) => row.membership_id === config.membershipId);
  }
  if (memberships.length !== 1) deny();
  const membership = memberships[0]!;
  const membershipId = String(membership.membership_id);
  if (input.expectedMembershipId !== undefined && membershipId !== input.expectedMembershipId) deny();

  const orgUnitResult = await client.query(
    `SELECT m.org_unit_id, o.state, o.not_before, o.valid_until
       FROM foundation_identity.membership_org_units m
       JOIN foundation_identity.org_units o
         ON o.tenant_id = m.tenant_id AND o.org_unit_id = m.org_unit_id
      WHERE m.tenant_id = $1 AND m.membership_id = $2
      ORDER BY m.org_unit_id`,
    [config.tenantId, membershipId],
  );
  const orgUnits = orgUnitResult.rows as Row[];
  if (orgUnits.length === 0) deny();
  for (const orgUnit of orgUnits) {
    if (orgUnit.state !== "ACTIVE" || !withinWindow(orgUnit, now)) deny();
  }
  const orgUnitIds = orgUnits.map((row) => String(row.org_unit_id));

  const callerResult = await client.query(
    `SELECT caller_id, state, not_before, valid_until
       FROM foundation_identity.callers
      WHERE tenant_id = $1 AND caller_id = $2`,
    [config.tenantId, config.callerId],
  );
  const caller = callerResult.rows[0] as Row | undefined;
  if (caller === undefined || caller.state !== "ACTIVE" || !withinWindow(caller, now)) deny();

  const clientMappingResult = await client.query(
    `SELECT mapping_id, client_id, caller_id, state, not_before, valid_until
       FROM foundation_identity.client_mappings
      WHERE tenant_id = $1 AND client_id = $2`,
    [config.tenantId, config.foundationClientId],
  );
  const clientMapping = clientMappingResult.rows[0] as Row | undefined;
  if (
    clientMapping === undefined
    || clientMapping.state !== "ACTIVE"
    || !withinWindow(clientMapping, now)
    || clientMapping.caller_id !== config.callerId
  ) {
    deny();
  }
  const mappingId = String(clientMapping.mapping_id);
  if (input.expectedClientMappingId !== undefined && mappingId !== input.expectedClientMappingId) deny();

  const headResult = await client.query(
    "SELECT identity_revision::text AS identity_revision, identity_epoch::text AS identity_epoch FROM foundation_identity.identity_heads WHERE tenant_id = $1",
    [config.tenantId],
  );
  const head = headResult.rows[0] as Row | undefined;
  if (head === undefined) deny();
  const identityRevision = canonicalUint64(head.identity_revision, "identity_revision");
  const identityEpoch = canonicalUint64(head.identity_epoch, "identity_epoch");

  const principal: Record<string, unknown> = {
    schema: "omni.foundation.principal-context.v1",
    contract_version: "1.0",
    tenant_id: config.tenantId,
    caller_id: config.callerId,
    actor_kind: "END_USER",
    client: { client_id: config.foundationClientId, mapping_id: mappingId },
    end_user: { user_id: userId, membership_id: membershipId, org_unit_ids: orgUnitIds },
    extensions: {},
  };
  let principalDigest: string;
  try {
    principalDigest = principalContextDigest(principal);
  } catch {
    deny();
  }
  return {
    principal,
    principalDigest,
    identityRevision,
    identityEpoch,
    userId,
    membershipId,
    callerId: config.callerId,
    mappingId,
    clientId: config.foundationClientId,
    orgUnitIds,
    subjectDigest,
    subject: mapping.subject,
  };
}

export class FoundationMappingSource implements IdentityMappingSource {
  private readonly db: PortalDatabase;
  private readonly config: FoundationIdentityConfig;
  private readonly subject: string;
  private readonly subjectDigest: string;

  constructor(db: PortalDatabase, config: FoundationIdentityConfig, subject: string, subjectDigest: string) {
    this.db = db;
    this.config = config;
    this.subject = subject;
    this.subjectDigest = subjectDigest;
  }

  async resolveMapping(
    verifiedExternal: VerifiedExternalIdentity,
    expectation: OidcIdentityExpectation,
    options: { deadline: Deadline; cancellation: Cancellation },
  ): Promise<VerifiedIdentityMapping> {
    try {
      options.cancellation.throwIfCancelled();
      if (
        verifiedExternal.issuer !== expectation.issuer
        || expectation.issuer !== this.config.issuer
        || expectation.tenantId !== this.config.tenantId
        || expectation.expectedActorKind !== "END_USER"
      ) {
        throw new IdentityDeniedError();
      }
      const boundDigest = externalSubjectDigest({ issuer: verifiedExternal.issuer, subject: this.subject });
      if (boundDigest !== this.subjectDigest || verifiedExternal.subjectDigest !== this.subjectDigest) {
        throw new IdentityDeniedError();
      }
      const resolved = await this.db.withTenantTransaction(
        this.config.tenantId,
        (client) => resolveIdentity(client, this.config, {
          subject: this.subject,
          subjectDigest: this.subjectDigest,
          now: expectation.effectiveNow,
        }),
        { readOnly: true },
      );
      options.cancellation.throwIfCancelled();
      return {
        principal: resolved.principal,
        principalDigest: resolved.principalDigest,
        identityRevision: resolved.identityRevision,
        identityEpoch: resolved.identityEpoch,
      };
    } catch (error) {
      if (error instanceof IdentityDeniedError) {
        throw contractError("unauthenticated", "login identity was rejected");
      }
      throw error;
    }
  }
}

export async function resolveSessionIdentity(
  db: PortalDatabase,
  config: FoundationIdentityConfig,
  input: ResolveIdentityInput,
): Promise<ResolvedIdentity> {
  try {
    return await db.withTenantTransaction(
      config.tenantId,
      (client) => resolveIdentity(client, config, input),
      { readOnly: true },
    );
  } catch (error) {
    if (error instanceof IdentityDeniedError) {
      throw new HttpError(401, "unauthenticated", "session identity is no longer valid");
    }
    throw error;
  }
}

export interface TrustContext {
  readonly trustBundle: Record<string, unknown>;
  readonly trustRevision: string;
  readonly trustMaterial: TrustBundleMaterial;
}

export async function loadTrustContext(
  db: PortalDatabase,
  input: {
    readonly tenantId: string;
    readonly trustDomain: string;
    readonly pin: BootstrapTrustPin;
    readonly minTrustRevision: string;
    readonly effectiveNow: Date;
  },
): Promise<TrustContext> {
  let rows: Row[];
  try {
    rows = await db.withTenantTransaction(
      input.tenantId,
      async (client) => {
        const result = await client.query(
          `SELECT h.trust_revision::text AS trust_revision, b.canonical_bytes
             FROM foundation_trust.trust_heads h
             JOIN foundation_trust.trust_bundles b
               ON b.trust_domain = h.trust_domain
              AND b.trust_scope = h.trust_scope
              AND b.scope_key = h.scope_key
              AND b.trust_revision = h.trust_revision
              AND b.content_digest = h.content_digest
            WHERE h.trust_domain = $1
              AND h.trust_scope = 'GLOBAL'
              AND h.tenant_id IS NULL`,
          [input.trustDomain],
        );
        return result.rows as Row[];
      },
      { readOnly: true },
    );
  } catch {
    throw new HttpError(503, "unavailable", "trust material is unavailable");
  }
  if (rows.length !== 1) throw new HttpError(503, "unavailable", "trust head is unavailable");
  const row = rows[0]!;
  const trustRevision = canonicalUint64(row.trust_revision, "trust_revision");
  if (BigInt(trustRevision) < BigInt(input.minTrustRevision)) {
    throw new HttpError(503, "unavailable", "trust revision is below the configured minimum");
  }
  const bytes = row.canonical_bytes;
  if (!(bytes instanceof Uint8Array)) throw new HttpError(503, "unavailable", "trust bundle bytes are unavailable");
  let trustBundle: unknown;
  try {
    trustBundle = parseJson(bytes);
  } catch {
    throw new HttpError(503, "unavailable", "trust bundle is not strict JSON");
  }
  if (typeof trustBundle !== "object" || trustBundle === null || Array.isArray(trustBundle)) {
    throw new HttpError(503, "unavailable", "trust bundle is malformed");
  }
  const bundleRecord = trustBundle as Record<string, unknown>;
  if (bundleRecord.trust_revision !== trustRevision) {
    throw new HttpError(503, "unavailable", "trust bundle revision mismatch");
  }
  try {
    verifyBootstrapPin(input.pin, { trustBundle: bundleRecord, effectiveNow: input.effectiveNow });
    const trustMaterial = new TrustBundleMaterial(bundleRecord, { effectiveNow: input.effectiveNow });
    return { trustBundle: bundleRecord, trustRevision, trustMaterial };
  } catch {
    throw new HttpError(503, "unavailable", "trust bundle validation failed");
  }
}
