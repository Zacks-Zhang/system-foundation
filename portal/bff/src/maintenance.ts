import type { BffConfig } from "./config.js";
import { PortalDatabase } from "./db.js";
import { revokeToken } from "./oidc.js";
import { logEvent } from "./security.js";
import {
  completePendingRevocation,
  completeRevocation,
  failPendingRevocation,
  failRevocation,
  withPendingRevocations,
} from "./store.js";
import type { PendingRevocationRow } from "./store.js";

export interface RevocationDeps {
  readonly config: BffConfig;
  readonly db: PortalDatabase;
  readonly clientSecret: string;
}

export interface RevocationAttemptResult {
  readonly state: "DONE" | "PENDING" | "FAILED";
  readonly attempts: number;
}

export async function attemptSessionRevocation(
  deps: RevocationDeps,
  input: {
    readonly sessionId: string;
    readonly revocationId: string;
    readonly refreshToken: string | null;
    readonly accessToken: string | null;
  },
): Promise<RevocationAttemptResult> {
  const now = new Date();
  const token = input.refreshToken ?? input.accessToken;
  const hint = input.refreshToken !== null ? "refresh_token" : "access_token";
  if (token === null || token.length === 0) {
    const completed = await completeRevocation(
      deps.db,
      deps.config.foundation.tenantId,
      input.revocationId,
      input.sessionId,
      now,
    );
    return { state: completed ? "DONE" : "PENDING", attempts: 0 };
  }
  const outcome = await revokeToken(deps.config.oidc, deps.clientSecret, token, hint);
  if (outcome.ok) {
    const completed = await completeRevocation(
      deps.db,
      deps.config.foundation.tenantId,
      input.revocationId,
      input.sessionId,
      now,
    );
    return { state: completed ? "DONE" : "PENDING", attempts: 1 };
  }
  const failure = await failRevocation(
    deps.db,
    deps.config.foundation.tenantId,
    input.revocationId,
    outcome.errorCode ?? "unreachable",
    {
      maxAttempts: deps.config.lifecycle.revocationRetryMaxAttempts,
      backoffMs: deps.config.lifecycle.revocationRetryBackoffMs,
      now,
    },
  );
  if (failure === null) {
    return { state: "PENDING", attempts: 0 };
  }
  logEvent({
    event: failure.state === "FAILED" ? "portal.session_revocation.failed" : "portal.session_revocation.pending",
    session_id: input.sessionId,
    revocation_id: input.revocationId,
    attempts: failure.attempts,
    error_code: outcome.errorCode ?? "unreachable",
    next_attempt_at: failure.nextAttemptAt.toISOString(),
  });
  return { state: failure.state, attempts: failure.attempts };
}

export interface RevokePendingSummary {
  readonly processed: number;
  readonly done: number;
  readonly pending: number;
  readonly failed: number;
}

export async function runRevokePending(
  deps: RevocationDeps,
  options: { readonly limit: number },
): Promise<RevokePendingSummary> {
  const tenantId = deps.config.foundation.tenantId;
  const now = new Date();
  return withPendingRevocations(deps.db, tenantId, options.limit, now, async (rows, client) => {
    let done = 0;
    let pending = 0;
    let failed = 0;
    for (const row of rows) {
      const token = row.refreshToken ?? row.accessToken;
      const hint = row.refreshToken !== null ? "refresh_token" : "access_token";
      const outcome = token === null || token.length === 0
        ? { ok: true as const }
        : await revokeToken(deps.config.oidc, deps.clientSecret, token, hint);
      const attemptNow = new Date();
      if (outcome.ok) {
        await completePendingRevocation(client, tenantId, row, attemptNow);
        done += 1;
        continue;
      }
      const failure = await failPendingRevocation(client, tenantId, row, outcome.errorCode ?? "unreachable", {
        maxAttempts: deps.config.lifecycle.revocationRetryMaxAttempts,
        backoffMs: deps.config.lifecycle.revocationRetryBackoffMs,
        now: attemptNow,
      });
      logEvent({
        event: failure.state === "FAILED" ? "portal.session_revocation.failed" : "portal.session_revocation.pending",
        session_id: row.sessionId,
        revocation_id: row.revocationId,
        attempts: failure.attempts,
        error_code: outcome.errorCode ?? "unreachable",
        next_attempt_at: failure.nextAttemptAt.toISOString(),
      });
      if (failure.state === "FAILED") failed += 1;
      else pending += 1;
    }
    return { processed: rows.length, done, pending, failed };
  });
}

export type { PendingRevocationRow };
