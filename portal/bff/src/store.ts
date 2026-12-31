import { randomBytes } from "node:crypto";

import { ContractError } from "@foundation/sdk-core";
import { PortBinding, ReplayDisposition, contractError, validateReplayArguments } from "@foundation/sdk-node";
import type { Cancellation, Deadline, ReplayStore } from "@foundation/sdk-node";

import { PortalDatabase } from "./db.js";
import type { TenantConnection } from "./db.js";
import { FoundationMappingSource, resolveIdentity } from "./foundation.js";
import type { FoundationIdentityConfig, ResolvedIdentity } from "./foundation.js";
import { IdentityDeniedError } from "./foundation.js";
import { HttpError } from "./security.js";

type Row = Record<string, unknown>;

export interface LoginTransactionInput {
  readonly stateDigest: string;
  readonly loginHandleDigest: string;
  readonly nonceDigest: string;
  readonly codeVerifier: string;
  readonly redirectUri: string;
  readonly returnTo: string;
  readonly issuer: string;
  readonly ttlSeconds: number;
}

export interface LoginTransactionRecord {
  readonly loginHandleDigest: string;
  readonly nonceDigest: string;
  readonly codeVerifier: string;
  readonly redirectUri: string;
  readonly returnTo: string;
  readonly issuer: string;
}

export async function insertLoginTransaction(
  db: PortalDatabase,
  tenantId: string,
  input: LoginTransactionInput,
): Promise<void> {
  await db.withTenantTransaction(tenantId, async (client) => {
    await client.query(
      `INSERT INTO foundation_identity.portal_login_transactions
         (tenant_id, state_digest, login_handle_digest, nonce_digest, code_verifier,
          redirect_uri, return_to, issuer, created_at, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, clock_timestamp(),
               clock_timestamp() + ($9 * interval '1 second'))`,
      [
        tenantId,
        input.stateDigest,
        input.loginHandleDigest,
        input.nonceDigest,
        input.codeVerifier,
        input.redirectUri,
        input.returnTo,
        input.issuer,
        input.ttlSeconds,
      ],
    );
  });
}

export async function consumeLoginTransaction(
  db: PortalDatabase,
  tenantId: string,
  stateDigest: string,
): Promise<LoginTransactionRecord | null> {
  return db.withTenantTransaction(tenantId, async (client) => {
    const result = await client.query(
      `UPDATE foundation_identity.portal_login_transactions
          SET consumed_at = clock_timestamp()
        WHERE tenant_id = $1
          AND state_digest = $2
          AND consumed_at IS NULL
          AND expires_at > clock_timestamp()
        RETURNING login_handle_digest, nonce_digest, code_verifier, redirect_uri, return_to, issuer`,
      [tenantId, stateDigest],
    );
    const row = result.rows[0] as Row | undefined;
    if (row === undefined) return null;
    return {
      loginHandleDigest: String(row.login_handle_digest),
      nonceDigest: String(row.nonce_digest),
      codeVerifier: String(row.code_verifier),
      redirectUri: String(row.redirect_uri),
      returnTo: String(row.return_to),
      issuer: String(row.issuer),
    };
  });
}

export interface CreatePortalSessionInput {
  readonly sessionId: string;
  readonly sessionHandleDigest: string;
  readonly csrfToken: string;
  readonly issuer: string;
  readonly subjectDigest: string;
  readonly clientId: string;
  readonly tokenKeyThumbprint: string;
  readonly idToken: string;
  readonly accessToken: string;
  readonly refreshToken: string;
  readonly accessTokenExpiresAt: Date;
  readonly refreshTokenExpiresAt: Date;
  readonly identityRevision: string;
  readonly identityEpoch: string;
  readonly identity: ResolvedIdentity;
  readonly now: Date;
  readonly ttlSeconds: number;
}

export async function createPortalSession(
  db: PortalDatabase,
  tenantId: string,
  input: CreatePortalSessionInput,
): Promise<void> {
  const expiresAt = new Date(input.now.getTime() + input.ttlSeconds * 1000);
  await db.withTenantTransaction(tenantId, async (client) => {
    await client.query(
      `INSERT INTO foundation_identity.sessions
         (tenant_id, session_id, user_id, membership_id, caller_id, client_mapping_id,
          session_epoch, revision, state, not_before, valid_until, created_at, updated_at)
       VALUES ($1, $2, $3, $4, $5, $6, 1, 1, 'ACTIVE', $7, $8, $7, $7)`,
      [
        tenantId,
        input.sessionId,
        input.identity.userId,
        input.identity.membershipId,
        input.identity.callerId,
        input.identity.mappingId,
        input.now,
        expiresAt,
      ],
    );
    await client.query(
      `INSERT INTO foundation_identity.portal_sessions
         (tenant_id, session_id, session_handle_digest, csrf_token, issuer, subject_digest,
          client_id, token_key_thumbprint, id_token, access_token, refresh_token,
          access_token_expires_at, refresh_token_expires_at, identity_revision, identity_epoch,
          session_epoch, created_at, last_seen_at, expires_at, state, updated_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14::numeric, $15::numeric,
               1, $16, $16, $17, 'ACTIVE', $16)`,
      [
        tenantId,
        input.sessionId,
        input.sessionHandleDigest,
        input.csrfToken,
        input.issuer,
        input.subjectDigest,
        input.clientId,
        input.tokenKeyThumbprint,
        input.idToken,
        input.accessToken,
        input.refreshToken,
        input.accessTokenExpiresAt,
        input.refreshTokenExpiresAt,
        input.identityRevision,
        input.identityEpoch,
        input.now,
        expiresAt,
      ],
    );
  });
}

export interface SessionContext {
  readonly sessionId: string;
  readonly tenantId: string;
  readonly callerId: string;
  readonly clientId: string;
  readonly mappingId: string;
  readonly userId: string;
  readonly membershipId: string;
  readonly orgUnitIds: readonly string[];
  readonly sessionEpoch: string;
  readonly sessionRevision: string;
  readonly identityRevision: string;
  readonly identityEpoch: string;
  readonly csrfToken: string;
  readonly expiresAt: Date;
  readonly subjectDigest: string;
  readonly subject: string;
  readonly tokenKeyThumbprint: string;
  readonly principal: Record<string, unknown>;
  readonly principalDigest: string;
  readonly accessToken: string | null;
  readonly refreshToken: string | null;
  readonly idToken: string | null;
  readonly accessTokenExpiresAt: Date;
  readonly refreshTokenExpiresAt: Date;
}

export interface SessionLookupOptions {
  readonly idleSeconds: number;
  readonly touch: boolean;
  readonly now: Date;
}

export async function loadSessionContext(
  db: PortalDatabase,
  config: FoundationIdentityConfig,
  handleDigest: string,
  options: SessionLookupOptions,
): Promise<SessionContext | null> {
  try {
    return await db.withTenantTransaction(config.tenantId, async (client) => {
      const result = await client.query(
        `SELECT p.session_id, p.csrf_token, p.issuer, p.subject_digest, p.client_id,
                p.token_key_thumbprint, p.id_token, p.access_token, p.refresh_token,
                p.access_token_expires_at, p.refresh_token_expires_at,
                p.identity_revision::text AS stored_identity_revision,
                p.identity_epoch::text AS identity_epoch,
                p.session_epoch::text AS portal_session_epoch,
                p.last_seen_at, p.expires_at, p.state AS portal_state,
                s.user_id, s.membership_id, s.caller_id, s.client_mapping_id,
                s.session_epoch::text AS session_epoch, s.revision::text AS session_revision,
                s.state AS session_state, s.not_before, s.valid_until,
                h.identity_revision::text AS current_identity_revision,
                h.identity_epoch::text AS current_identity_epoch
           FROM foundation_identity.portal_sessions p
           JOIN foundation_identity.sessions s
             ON s.tenant_id = p.tenant_id AND s.session_id = p.session_id
           LEFT JOIN foundation_identity.identity_heads h
             ON h.tenant_id = p.tenant_id
          WHERE p.tenant_id = $1 AND p.session_handle_digest = $2`,
        [config.tenantId, handleDigest],
      );
      const row = result.rows[0] as Row | undefined;
      if (row === undefined) return null;
      if (row.portal_state !== "ACTIVE" || row.session_state !== "ACTIVE") return null;
      if (row.portal_session_epoch !== row.session_epoch) return null;
      if (row.current_identity_epoch === null || row.current_identity_epoch === undefined) return null;
      if (row.current_identity_epoch !== row.identity_epoch) return null;
      if (row.caller_id !== config.callerId) return null;
      const now = options.now;
      const notBefore = row.not_before;
      const validUntil = row.valid_until;
      const expiresAt = row.expires_at;
      const lastSeen = row.last_seen_at;
      if (!(notBefore instanceof Date) || !(validUntil instanceof Date) || !(expiresAt instanceof Date) || !(lastSeen instanceof Date)) {
        return null;
      }
      if (now.getTime() < notBefore.getTime() || now.getTime() >= validUntil.getTime()) return null;
      if (now.getTime() >= expiresAt.getTime()) return null;
      if (now.getTime() - lastSeen.getTime() >= options.idleSeconds * 1000) return null;
      let identity: ResolvedIdentity;
      try {
        identity = await resolveIdentity(client, config, {
          subjectDigest: String(row.subject_digest),
          expectedUserId: String(row.user_id),
          expectedMembershipId: String(row.membership_id),
          expectedClientMappingId: String(row.client_mapping_id),
          now,
        });
      } catch (error) {
        if (error instanceof IdentityDeniedError) return null;
        throw error;
      }
      const identityRevision = String(row.current_identity_revision);
      if (options.touch) {
        const updated = await client.query(
          `UPDATE foundation_identity.portal_sessions
              SET last_seen_at = $3, identity_revision = $4::numeric, updated_at = clock_timestamp()
            WHERE tenant_id = $1 AND session_handle_digest = $2 AND state = 'ACTIVE'
            RETURNING 1`,
          [config.tenantId, handleDigest, now, identityRevision],
        );
        if (updated.rowCount !== 1) return null;
      }
      return {
        sessionId: String(row.session_id),
        tenantId: config.tenantId,
        callerId: String(row.caller_id),
        clientId: String(row.client_id),
        mappingId: identity.mappingId,
        userId: identity.userId,
        membershipId: identity.membershipId,
        orgUnitIds: identity.orgUnitIds,
        sessionEpoch: String(row.session_epoch),
        sessionRevision: String(row.session_revision),
        identityRevision,
        identityEpoch: String(row.current_identity_epoch),
        csrfToken: String(row.csrf_token),
        expiresAt,
        subjectDigest: identity.subjectDigest,
        subject: identity.subject,
        tokenKeyThumbprint: String(row.token_key_thumbprint),
        principal: identity.principal,
        principalDigest: identity.principalDigest,
        accessToken: row.access_token === null ? null : String(row.access_token),
        refreshToken: row.refresh_token === null ? null : String(row.refresh_token),
        idToken: row.id_token === null ? null : String(row.id_token),
        accessTokenExpiresAt: row.access_token_expires_at instanceof Date ? row.access_token_expires_at : now,
        refreshTokenExpiresAt: row.refresh_token_expires_at instanceof Date ? row.refresh_token_expires_at : now,
      };
    }, { readOnly: !options.touch });
  } catch (error) {
    if (error instanceof HttpError) throw error;
    throw new HttpError(503, "unavailable", "session store is unavailable");
  }
}

export interface LogoutResult {
  readonly revoked: boolean;
  readonly revocationId: string | null;
  readonly refreshToken: string | null;
  readonly accessToken: string | null;
}

export async function revokePortalSession(
  db: PortalDatabase,
  tenantId: string,
  sessionId: string,
  now: Date,
): Promise<LogoutResult> {
  try {
    return await db.withTenantTransaction(tenantId, async (client) => {
      const portalResult = await client.query(
        `SELECT refresh_token, access_token, state
           FROM foundation_identity.portal_sessions
          WHERE tenant_id = $1 AND session_id = $2
          FOR UPDATE`,
        [tenantId, sessionId],
      );
      const portal = portalResult.rows[0] as Row | undefined;
      if (portal === undefined) return { revoked: false, revocationId: null, refreshToken: null, accessToken: null };
      const refreshToken = portal.refresh_token === null ? null : String(portal.refresh_token);
      const accessToken = portal.access_token === null ? null : String(portal.access_token);
      const sessionUpdate = await client.query(
        `UPDATE foundation_identity.sessions
            SET state = 'REVOKED', session_epoch = session_epoch + 1, revision = revision + 1,
                revoked_at = $3, updated_at = $3
          WHERE tenant_id = $1 AND session_id = $2 AND state = 'ACTIVE'
          RETURNING 1`,
        [tenantId, sessionId, now],
      );
      if (sessionUpdate.rowCount !== 1) {
        return { revoked: false, revocationId: null, refreshToken: null, accessToken: null };
      }
      await client.query(
        `UPDATE foundation_identity.portal_sessions
            SET state = 'REVOKED', revoked_at = $3, revocation_reason = 'SESSION_LOGOUT', updated_at = $3
          WHERE tenant_id = $1 AND session_id = $2 AND state = 'ACTIVE'`,
        [tenantId, sessionId, now],
      );
      const revocationId = `rev_${randomBytes(16).toString("hex")}`;
      const inserted = await client.query(
        `INSERT INTO foundation_identity.portal_session_revocations
           (tenant_id, revocation_id, session_id, reason_code, state, attempts,
            next_attempt_at, created_at, updated_at)
         VALUES ($1, $2, $3, 'SESSION_LOGOUT', 'PENDING', 0, $4, $4, $4)
         ON CONFLICT (tenant_id, session_id, reason_code) DO NOTHING
         RETURNING revocation_id`,
        [tenantId, revocationId, sessionId, now],
      );
      if (inserted.rowCount === 1) {
        return { revoked: true, revocationId, refreshToken, accessToken };
      }
      const existing = await client.query(
        `SELECT revocation_id, state FROM foundation_identity.portal_session_revocations
          WHERE tenant_id = $1 AND session_id = $2 AND reason_code = 'SESSION_LOGOUT'`,
        [tenantId, sessionId],
      );
      const row = existing.rows[0] as Row | undefined;
      if (row === undefined) return { revoked: true, revocationId: null, refreshToken, accessToken };
      return { revoked: true, revocationId: String(row.revocation_id), refreshToken, accessToken };
    });
  } catch (error) {
    if (error instanceof HttpError) throw error;
    throw new HttpError(503, "unavailable", "session store is unavailable");
  }
}

export async function completeRevocation(
  db: PortalDatabase,
  tenantId: string,
  revocationId: string,
  sessionId: string,
  now: Date,
): Promise<boolean> {
  return db.withTenantTransaction(tenantId, async (client) => {
    const updated = await client.query(
      `UPDATE foundation_identity.portal_session_revocations
          SET state = 'DONE', attempts = attempts + 1, last_error_code = NULL,
              next_attempt_at = $3, updated_at = $3, completed_at = $3
        WHERE tenant_id = $1 AND revocation_id = $2 AND state = 'PENDING'
        RETURNING 1`,
      [tenantId, revocationId, now],
    );
    if (updated.rowCount !== 1) return false;
    await client.query(
      `UPDATE foundation_identity.portal_sessions
          SET id_token = NULL, access_token = NULL, refresh_token = NULL, updated_at = $3
        WHERE tenant_id = $1 AND session_id = $2`,
      [tenantId, sessionId, now],
    );
    return true;
  });
}

export interface RevocationFailureResult {
  readonly state: "PENDING" | "FAILED";
  readonly attempts: number;
  readonly nextAttemptAt: Date;
  readonly completedAt: Date | null;
}

export async function failRevocation(
  db: PortalDatabase,
  tenantId: string,
  revocationId: string,
  errorCode: string,
  options: { readonly maxAttempts: number; readonly backoffMs: number; readonly now: Date },
): Promise<RevocationFailureResult | null> {
  return db.withTenantTransaction(tenantId, async (client) => {
    const current = await client.query(
      `SELECT attempts FROM foundation_identity.portal_session_revocations
        WHERE tenant_id = $1 AND revocation_id = $2 AND state = 'PENDING'
        FOR UPDATE`,
      [tenantId, revocationId],
    );
    const row = current.rows[0] as Row | undefined;
    if (row === undefined) return null;
    const attempts = Number(row.attempts) + 1;
    const terminal = attempts >= options.maxAttempts;
    const exponential = Math.min(options.backoffMs * 2 ** Math.min(attempts - 1, 10), 3_600_000);
    const nextAttemptAt = new Date(options.now.getTime() + exponential);
    const completedAt = terminal ? options.now : null;
    await client.query(
      `UPDATE foundation_identity.portal_session_revocations
          SET state = $3, attempts = $4, last_error_code = $5,
              next_attempt_at = $6, updated_at = $7, completed_at = $8
        WHERE tenant_id = $1 AND revocation_id = $2`,
      [
        tenantId,
        revocationId,
        terminal ? "FAILED" : "PENDING",
        attempts,
        errorCode,
        nextAttemptAt,
        options.now,
        completedAt,
      ],
    );
    return {
      state: terminal ? "FAILED" : "PENDING",
      attempts,
      nextAttemptAt,
      completedAt,
    };
  });
}

export interface RefreshUpdateInput {
  readonly idToken: string | null;
  readonly accessToken: string;
  readonly refreshToken: string;
  readonly accessTokenExpiresAt: Date;
  readonly refreshTokenExpiresAt: Date;
  readonly identityRevision: string;
  readonly now: Date;
}

export async function updateRefreshedSession(
  db: PortalDatabase,
  tenantId: string,
  sessionId: string,
  input: RefreshUpdateInput,
): Promise<boolean> {
  return db.withTenantTransaction(tenantId, async (client) => {
    const result = await client.query(
      `UPDATE foundation_identity.portal_sessions
          SET id_token = COALESCE($3, id_token),
              access_token = $4,
              refresh_token = $5,
              access_token_expires_at = $6,
              refresh_token_expires_at = $7,
              identity_revision = $8::numeric,
              last_seen_at = $9,
              updated_at = clock_timestamp()
        WHERE tenant_id = $1 AND session_id = $2 AND state = 'ACTIVE'`,
      [
        tenantId,
        sessionId,
        input.idToken,
        input.accessToken,
        input.refreshToken,
        input.accessTokenExpiresAt,
        input.refreshTokenExpiresAt,
        input.identityRevision,
        input.now,
      ],
    );
    return result.rowCount === 1;
  });
}

export interface PendingRevocationRow {
  readonly revocationId: string;
  readonly sessionId: string;
  readonly attempts: number;
  readonly refreshToken: string | null;
  readonly accessToken: string | null;
}

export async function withPendingRevocations<T>(
  db: PortalDatabase,
  tenantId: string,
  limit: number,
  now: Date,
  work: (rows: readonly PendingRevocationRow[], client: TenantConnection) => Promise<T>,
): Promise<T> {
  return db.withTenantTransaction(tenantId, async (client) => {
    const result = await client.query(
      `SELECT r.revocation_id, r.session_id, r.attempts, p.refresh_token, p.access_token
         FROM foundation_identity.portal_session_revocations r
         JOIN foundation_identity.portal_sessions p
           ON p.tenant_id = r.tenant_id AND p.session_id = r.session_id
        WHERE r.tenant_id = $1
          AND r.state = 'PENDING'
          AND r.next_attempt_at <= $2
        ORDER BY r.created_at, r.revocation_id
        LIMIT $3
        FOR UPDATE OF r SKIP LOCKED`,
      [tenantId, now, limit],
    );
    const rows: PendingRevocationRow[] = (result.rows as Row[]).map((row) => ({
      revocationId: String(row.revocation_id),
      sessionId: String(row.session_id),
      attempts: Number(row.attempts),
      refreshToken: row.refresh_token === null ? null : String(row.refresh_token),
      accessToken: row.access_token === null ? null : String(row.access_token),
    }));
    return work(rows, client);
  });
}

export async function completePendingRevocation(
  client: TenantConnection,
  tenantId: string,
  row: PendingRevocationRow,
  now: Date,
): Promise<void> {
  await client.query(
    `UPDATE foundation_identity.portal_session_revocations
        SET state = 'DONE', attempts = attempts + 1, last_error_code = NULL,
            next_attempt_at = $3, updated_at = $3, completed_at = $3
      WHERE tenant_id = $1 AND revocation_id = $2`,
    [tenantId, row.revocationId, now],
  );
  await client.query(
    `UPDATE foundation_identity.portal_sessions
        SET id_token = NULL, access_token = NULL, refresh_token = NULL, updated_at = $3
      WHERE tenant_id = $1 AND session_id = $2`,
    [tenantId, row.sessionId, now],
  );
}

export async function failPendingRevocation(
  client: TenantConnection,
  tenantId: string,
  row: PendingRevocationRow,
  errorCode: string,
  options: { readonly maxAttempts: number; readonly backoffMs: number; readonly now: Date },
): Promise<RevocationFailureResult> {
  const attempts = row.attempts + 1;
  const terminal = attempts >= options.maxAttempts;
  const exponential = Math.min(options.backoffMs * 2 ** Math.min(attempts - 1, 10), 3_600_000);
  const nextAttemptAt = new Date(options.now.getTime() + exponential);
  const completedAt = terminal ? options.now : null;
  await client.query(
    `UPDATE foundation_identity.portal_session_revocations
        SET state = $3, attempts = $4, last_error_code = $5,
            next_attempt_at = $6, updated_at = $7, completed_at = $8
      WHERE tenant_id = $1 AND revocation_id = $2`,
    [
      tenantId,
      row.revocationId,
      terminal ? "FAILED" : "PENDING",
      attempts,
      errorCode,
      nextAttemptAt,
      options.now,
      completedAt,
    ],
  );
  return {
    state: terminal ? "FAILED" : "PENDING",
    attempts,
    nextAttemptAt,
    completedAt,
  };
}

export class PgReplayStore implements ReplayStore {
  readonly binding: PortBinding;
  readonly productionBacked = true;
  readonly persistentCrossInstance = true;
  readonly atomic = true;
  private readonly db: PortalDatabase;
  private readonly tenantId: string;

  constructor(db: PortalDatabase, binding: PortBinding, tenantId: string) {
    this.db = db;
    this.binding = binding;
    this.tenantId = tenantId;
  }

  async consume(
    namespace: string,
    key: string,
    bindingDigest: string,
    ttlMs: number,
    options: { deadline: Deadline; cancellation: Cancellation },
  ): Promise<ReplayDisposition> {
    validateReplayArguments(namespace, key, bindingDigest, ttlMs);
    options.cancellation.throwIfCancelled();
    try {
      return await this.db.withTenantTransaction(this.tenantId, async (client) => {
        for (let attempt = 0; attempt < 3; attempt += 1) {
          options.cancellation.throwIfCancelled();
          const inserted = await client.query(
            `INSERT INTO foundation_identity.portal_replay_records
               (tenant_id, namespace, owner_key, binding_digest, retain_until, created_at)
             VALUES ($1, $2, $3, $4, clock_timestamp() + ($5 * interval '1 millisecond'), clock_timestamp())
             ON CONFLICT (tenant_id, namespace, owner_key) DO NOTHING
             RETURNING 1`,
            [this.tenantId, namespace, key, bindingDigest, ttlMs],
          );
          if (inserted.rowCount === 1) return ReplayDisposition.NEW;
          const existing = await client.query(
            `SELECT binding_digest, retain_until <= clock_timestamp() AS expired
               FROM foundation_identity.portal_replay_records
              WHERE tenant_id = $1 AND namespace = $2 AND owner_key = $3
              FOR UPDATE`,
            [this.tenantId, namespace, key],
          );
          const row = existing.rows[0] as Row | undefined;
          if (row === undefined) continue;
          if (row.expired !== true) {
            return row.binding_digest === bindingDigest ? ReplayDisposition.REPLAY : ReplayDisposition.CONFLICT;
          }
          const replaced = await client.query(
            `UPDATE foundation_identity.portal_replay_records
                SET binding_digest = $4,
                    retain_until = clock_timestamp() + ($5 * interval '1 millisecond'),
                    created_at = clock_timestamp()
              WHERE tenant_id = $1 AND namespace = $2 AND owner_key = $3
                AND retain_until <= clock_timestamp()
              RETURNING 1`,
            [this.tenantId, namespace, key, bindingDigest, ttlMs],
          );
          if (replaced.rowCount === 1) return ReplayDisposition.NEW;
          return row.binding_digest === bindingDigest ? ReplayDisposition.REPLAY : ReplayDisposition.CONFLICT;
        }
        return ReplayDisposition.CONFLICT;
      });
    } catch (error) {
      if (error instanceof ContractError) throw error;
      throw contractError("unavailable", "replay store is unavailable");
    }
  }
}

export { FoundationMappingSource };
