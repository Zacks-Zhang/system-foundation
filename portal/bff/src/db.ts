import { Pool } from "pg";
import type { PoolClient } from "pg";

import type { DbConfig } from "./config.js";
import { loadClientSecretFile } from "./keys.js";

export type TenantConnection = PoolClient;

export interface TenantTransactionOptions {
  readonly readOnly?: boolean;
}

export class PortalDatabase {
  private readonly pool: Pool;

  constructor(config: DbConfig) {
    const password = loadClientSecretFile(config.passwordFile);
    this.pool = new Pool({
      host: config.host,
      port: config.port,
      database: config.name,
      user: config.user,
      password,
      ssl: config.sslmode === "disable" ? false : { rejectUnauthorized: config.sslmode === "verify-full" },
      connectionTimeoutMillis: config.connectTimeoutSeconds * 1000,
      statement_timeout: config.statementTimeoutMs,
      application_name: "foundation-portal-bff",
      max: 10,
    });
  }

  async withTenantTransaction<T>(
    tenantId: string,
    work: (client: TenantConnection) => Promise<T>,
    options: TenantTransactionOptions = {},
  ): Promise<T> {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      if (options.readOnly === true) await client.query("SET TRANSACTION READ ONLY");
      await client.query("SELECT set_config('foundation.tenant_id', $1, true)", [tenantId]);
      const result = await work(client);
      await client.query("COMMIT");
      return result;
    } catch (error) {
      try {
        await client.query("ROLLBACK");
      } catch {
        // The original failure is the actionable error.
      }
      throw error;
    } finally {
      client.release();
    }
  }

  async close(): Promise<void> {
    await this.pool.end();
  }
}
