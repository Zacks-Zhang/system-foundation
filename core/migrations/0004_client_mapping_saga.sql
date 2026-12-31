-- Forward-only client mapping saga, database lease/fencing, and drift
-- reconciliation evidence for T08.
-- This migration only adds tables, indexes, trigger guards, policies, and
-- minimal grants inside foundation_identity. It does not modify 0001-0003,
-- backfill data, create roles, grant publisher access, or store secrets.

CREATE TABLE foundation_identity.work_leases (
  tenant_id text NOT NULL REFERENCES foundation_identity.tenants(tenant_id),
  work_kind text NOT NULL CHECK (work_kind IN ('CLIENT_SAGA', 'RECONCILIATION')),
  work_id text NOT NULL CHECK (
    length(work_id) BETWEEN 1 AND 256
    AND work_id !~ '[[:cntrl:]]'
  ),
  owner text NOT NULL CHECK (owner ~ '^[a-z][a-z0-9_-]{0,63}$'),
  fencing numeric(20,0) NOT NULL CHECK (fencing BETWEEN 1 AND 18446744073709551615),
  expires_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, work_kind, work_id)
);

CREATE INDEX work_leases_expiry_idx
  ON foundation_identity.work_leases (tenant_id, work_kind, expires_at);

CREATE TABLE foundation_identity.client_sagas (
  tenant_id text NOT NULL REFERENCES foundation_identity.tenants(tenant_id),
  saga_id text NOT NULL CHECK (saga_id ~ '^saga_[0-9a-f]{32}$'),
  saga_kind text NOT NULL CHECK (saga_kind IN ('CREATE', 'ROTATE', 'DISABLE')),
  idempotency_key text NOT NULL CHECK (
    length(idempotency_key) BETWEEN 1 AND 256
    AND idempotency_key !~ '[[:cntrl:]]'
  ),
  request_digest text NOT NULL CHECK (request_digest ~ '^sha256:[0-9a-f]{64}$'),
  mapping_id text CHECK (mapping_id IS NULL OR mapping_id ~ '^[a-z][a-z0-9_-]{0,127}$'),
  client_id text NOT NULL CHECK (client_id ~ '^[a-z][a-z0-9_-]{0,127}$'),
  caller_id text CHECK (caller_id IS NULL OR caller_id ~ '^[a-z][a-z0-9_-]{0,127}$'),
  issuer text NOT NULL CHECK (length(issuer) BETWEEN 1 AND 2048 AND issuer !~ '[[:cntrl:]]'),
  realm text NOT NULL CHECK (realm ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$'),
  desired_config_bytes bytea NOT NULL CHECK (octet_length(desired_config_bytes) BETWEEN 2 AND 65536),
  desired_config_digest text NOT NULL CHECK (desired_config_digest ~ '^sha256:[0-9a-f]{64}$'),
  not_before timestamptz,
  valid_until timestamptz,
  secret_output_path text CHECK (
    secret_output_path IS NULL
    OR (length(secret_output_path) BETWEEN 1 AND 4096 AND secret_output_path !~ '[[:cntrl:]]')
  ),
  state text NOT NULL CHECK (
    state IN ('PENDING', 'RUNNING', 'COMPENSATING', 'COMPLETED', 'ABORTED', 'FAILED')
  ),
  stage text NOT NULL CHECK (
    stage IN (
      'REQUESTED',
      'CLIENT_APPLIED',
      'MAPPING_PREPARED',
      'MAPPING_DISABLED',
      'ACTIVATED',
      'CLIENT_DISABLED'
    )
  ),
  mapping_revision numeric(20,0) CHECK (
    mapping_revision IS NULL OR mapping_revision BETWEEN 0 AND 18446744073709551615
  ),
  attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  next_attempt_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  deadline_at timestamptz NOT NULL,
  last_error_code text CHECK (
    last_error_code IS NULL OR last_error_code ~ '^[a-z][a-z0-9_]{0,63}$'
  ),
  lease_fencing numeric(20,0) CHECK (
    lease_fencing IS NULL OR lease_fencing BETWEEN 1 AND 18446744073709551615
  ),
  revision numeric(20,0) NOT NULL CHECK (revision BETWEEN 1 AND 18446744073709551615),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, saga_id),
  UNIQUE (tenant_id, saga_kind, idempotency_key),
  CHECK (
    (saga_kind = 'DISABLE'
      AND not_before IS NULL
      AND valid_until IS NULL
      AND secret_output_path IS NULL)
    OR
    (saga_kind IN ('CREATE', 'ROTATE')
      AND mapping_id IS NOT NULL
      AND caller_id IS NOT NULL
      AND not_before IS NOT NULL
      AND valid_until IS NOT NULL
      AND valid_until > not_before
      AND secret_output_path IS NOT NULL)
  ),
  CHECK (
    (state = 'PENDING' AND stage = 'REQUESTED')
    OR (state = 'RUNNING' AND stage IN ('REQUESTED', 'CLIENT_APPLIED', 'MAPPING_PREPARED', 'MAPPING_DISABLED'))
    OR (state = 'COMPENSATING' AND stage IN ('REQUESTED', 'CLIENT_APPLIED', 'MAPPING_PREPARED', 'MAPPING_DISABLED'))
    OR (state = 'COMPLETED' AND (
      (saga_kind IN ('CREATE', 'ROTATE') AND stage = 'ACTIVATED')
      OR (saga_kind = 'DISABLE' AND stage = 'CLIENT_DISABLED')
    ))
    OR (state = 'ABORTED' AND saga_kind IN ('CREATE', 'ROTATE') AND stage = 'CLIENT_DISABLED')
    OR (state = 'FAILED' AND stage IN ('REQUESTED', 'CLIENT_APPLIED', 'MAPPING_PREPARED', 'MAPPING_DISABLED'))
  )
);

CREATE UNIQUE INDEX client_sagas_active_mapping_idx
  ON foundation_identity.client_sagas (tenant_id, mapping_id)
  WHERE state IN ('PENDING', 'RUNNING', 'COMPENSATING') AND mapping_id IS NOT NULL;

CREATE UNIQUE INDEX client_sagas_active_client_idx
  ON foundation_identity.client_sagas (tenant_id, client_id)
  WHERE state IN ('PENDING', 'RUNNING', 'COMPENSATING');

CREATE INDEX client_sagas_claim_idx
  ON foundation_identity.client_sagas (tenant_id, next_attempt_at, created_at, saga_id)
  WHERE state IN ('PENDING', 'RUNNING', 'COMPENSATING');

CREATE INDEX client_sagas_client_idx
  ON foundation_identity.client_sagas (tenant_id, client_id, created_at);

CREATE TABLE foundation_identity.client_saga_history (
  tenant_id text NOT NULL,
  saga_id text NOT NULL,
  revision numeric(20,0) NOT NULL CHECK (revision BETWEEN 1 AND 18446744073709551615),
  state text NOT NULL CHECK (
    state IN ('PENDING', 'RUNNING', 'COMPENSATING', 'COMPLETED', 'ABORTED', 'FAILED')
  ),
  stage text NOT NULL CHECK (
    stage IN (
      'REQUESTED',
      'CLIENT_APPLIED',
      'MAPPING_PREPARED',
      'MAPPING_DISABLED',
      'ACTIVATED',
      'CLIENT_DISABLED'
    )
  ),
  fencing numeric(20,0) NOT NULL CHECK (fencing BETWEEN 0 AND 18446744073709551615),
  canonical_bytes bytea NOT NULL CHECK (octet_length(canonical_bytes) BETWEEN 2 AND 65536),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, saga_id, revision),
  FOREIGN KEY (tenant_id, saga_id)
    REFERENCES foundation_identity.client_sagas (tenant_id, saga_id)
);

CREATE TABLE foundation_identity.reconciliation_runs (
  tenant_id text NOT NULL REFERENCES foundation_identity.tenants(tenant_id),
  run_id text NOT NULL CHECK (run_id ~ '^run_[0-9a-f]{32}$'),
  issuer text NOT NULL CHECK (length(issuer) BETWEEN 1 AND 2048 AND issuer !~ '[[:cntrl:]]'),
  realm text NOT NULL CHECK (realm ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$'),
  state text NOT NULL CHECK (state IN ('COMPLETED', 'FAILED')),
  scanned_mappings integer NOT NULL CHECK (scanned_mappings >= 0),
  scanned_clients integer NOT NULL CHECK (scanned_clients >= 0),
  skipped_unmanaged integer NOT NULL CHECK (skipped_unmanaged >= 0),
  finding_count integer NOT NULL CHECK (finding_count >= 0),
  new_finding_count integer NOT NULL CHECK (new_finding_count >= 0),
  last_error_code text CHECK (
    last_error_code IS NULL OR last_error_code ~ '^[a-z][a-z0-9_]{0,63}$'
  ),
  started_at timestamptz NOT NULL,
  finished_at timestamptz NOT NULL,
  canonical_bytes bytea NOT NULL CHECK (octet_length(canonical_bytes) BETWEEN 2 AND 65536),
  PRIMARY KEY (tenant_id, run_id),
  CHECK (finished_at >= started_at),
  CHECK (
    (state = 'FAILED' AND last_error_code IS NOT NULL)
    OR (state = 'COMPLETED' AND last_error_code IS NULL)
  ),
  CHECK (state = 'COMPLETED' OR (finding_count = 0 AND new_finding_count = 0))
);

CREATE INDEX reconciliation_runs_started_idx
  ON foundation_identity.reconciliation_runs (tenant_id, started_at);

CREATE TABLE foundation_identity.reconciliation_findings (
  tenant_id text NOT NULL,
  finding_id text NOT NULL CHECK (finding_id ~ '^find_[0-9a-f]{64}$'),
  run_id text NOT NULL,
  kind text NOT NULL CHECK (
    kind IN (
      'MAPPING_ACTIVE_CLIENT_MISSING',
      'MAPPING_ACTIVE_CLIENT_DISABLED',
      'MAPPING_ACTIVE_CONFIG_DRIFT',
      'MAPPING_INACTIVE_CLIENT_ENABLED'
    )
  ),
  client_id text NOT NULL CHECK (client_id ~ '^[a-z][a-z0-9_-]{0,127}$'),
  mapping_id text CHECK (mapping_id IS NULL OR mapping_id ~ '^[a-z][a-z0-9_-]{0,127}$'),
  mapping_revision numeric(20,0) CHECK (
    mapping_revision IS NULL OR mapping_revision BETWEEN 0 AND 18446744073709551615
  ),
  observed_config_digest text CHECK (
    observed_config_digest IS NULL OR observed_config_digest ~ '^sha256:[0-9a-f]{64}$'
  ),
  observed_enabled boolean NOT NULL,
  canonical_bytes bytea NOT NULL CHECK (octet_length(canonical_bytes) BETWEEN 2 AND 65536),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, finding_id),
  FOREIGN KEY (tenant_id, run_id)
    REFERENCES foundation_identity.reconciliation_runs (tenant_id, run_id)
);

CREATE INDEX reconciliation_findings_run_idx
  ON foundation_identity.reconciliation_findings (tenant_id, run_id);

CREATE FUNCTION foundation_identity.enforce_work_lease_update()
RETURNS trigger
LANGUAGE plpgsql
AS $fn$
BEGIN
  IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
     OR NEW.work_kind IS DISTINCT FROM OLD.work_kind
     OR NEW.work_id IS DISTINCT FROM OLD.work_id THEN
    RAISE EXCEPTION 'work lease identity columns are immutable'
      USING ERRCODE = '55000';
  END IF;
  IF NEW.fencing < OLD.fencing THEN
    RAISE EXCEPTION 'work lease fencing cannot move backwards'
      USING ERRCODE = '23514';
  END IF;
  IF NEW.owner IS DISTINCT FROM OLD.owner OR NEW.fencing IS DISTINCT FROM OLD.fencing THEN
    IF NEW.fencing <> OLD.fencing + 1 THEN
      RAISE EXCEPTION 'work lease takeover requires fencing to increase by exactly one'
        USING ERRCODE = '23514';
    END IF;
  END IF;
  RETURN NEW;
END
$fn$;

CREATE TRIGGER work_leases_update_guard
  BEFORE UPDATE ON foundation_identity.work_leases
  FOR EACH ROW EXECUTE FUNCTION foundation_identity.enforce_work_lease_update();

CREATE FUNCTION foundation_identity.forbid_work_lease_delete()
RETURNS trigger
LANGUAGE plpgsql
AS $fn$
BEGIN
  RAISE EXCEPTION 'work leases are durable and cannot be removed'
    USING ERRCODE = '55000';
END
$fn$;

CREATE TRIGGER work_leases_delete_guard
  BEFORE DELETE ON foundation_identity.work_leases
  FOR EACH ROW EXECUTE FUNCTION foundation_identity.forbid_work_lease_delete();

CREATE FUNCTION foundation_identity.enforce_client_saga_invariants()
RETURNS trigger
LANGUAGE plpgsql
AS $fn$
BEGIN
  IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
     OR NEW.saga_id IS DISTINCT FROM OLD.saga_id
     OR NEW.saga_kind IS DISTINCT FROM OLD.saga_kind
     OR NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key
     OR NEW.request_digest IS DISTINCT FROM OLD.request_digest
     OR NEW.mapping_id IS DISTINCT FROM OLD.mapping_id
     OR NEW.client_id IS DISTINCT FROM OLD.client_id
     OR NEW.caller_id IS DISTINCT FROM OLD.caller_id
     OR NEW.issuer IS DISTINCT FROM OLD.issuer
     OR NEW.realm IS DISTINCT FROM OLD.realm
     OR NEW.desired_config_bytes IS DISTINCT FROM OLD.desired_config_bytes
     OR NEW.desired_config_digest IS DISTINCT FROM OLD.desired_config_digest
     OR NEW.not_before IS DISTINCT FROM OLD.not_before
     OR NEW.valid_until IS DISTINCT FROM OLD.valid_until
     OR NEW.secret_output_path IS DISTINCT FROM OLD.secret_output_path
     OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
    RAISE EXCEPTION 'client saga identity columns are immutable'
      USING ERRCODE = '55000';
  END IF;
  IF OLD.state IN ('COMPLETED', 'ABORTED', 'FAILED') THEN
    RAISE EXCEPTION 'terminal client saga rows are immutable'
      USING ERRCODE = '55000';
  END IF;
  IF NEW.revision <> OLD.revision + 1 THEN
    RAISE EXCEPTION 'client saga revision must increase by exactly one'
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$fn$;

CREATE TRIGGER client_sagas_update_guard
  BEFORE UPDATE ON foundation_identity.client_sagas
  FOR EACH ROW EXECUTE FUNCTION foundation_identity.enforce_client_saga_invariants();

CREATE FUNCTION foundation_identity.forbid_client_saga_delete()
RETURNS trigger
LANGUAGE plpgsql
AS $fn$
BEGIN
  RAISE EXCEPTION 'client saga rows are durable and cannot be removed'
    USING ERRCODE = '55000';
END
$fn$;

CREATE TRIGGER client_sagas_delete_guard
  BEFORE DELETE ON foundation_identity.client_sagas
  FOR EACH ROW EXECUTE FUNCTION foundation_identity.forbid_client_saga_delete();

CREATE TRIGGER client_saga_history_immutable
  BEFORE UPDATE OR DELETE ON foundation_identity.client_saga_history
  FOR EACH ROW EXECUTE FUNCTION foundation_identity.forbid_command_evidence_mutation();

CREATE TRIGGER reconciliation_runs_immutable
  BEFORE UPDATE OR DELETE ON foundation_identity.reconciliation_runs
  FOR EACH ROW EXECUTE FUNCTION foundation_identity.forbid_command_evidence_mutation();

CREATE TRIGGER reconciliation_findings_immutable
  BEFORE UPDATE OR DELETE ON foundation_identity.reconciliation_findings
  FOR EACH ROW EXECUTE FUNCTION foundation_identity.forbid_command_evidence_mutation();

ALTER TABLE foundation_identity.work_leases ENABLE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.work_leases FORCE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.client_sagas ENABLE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.client_sagas FORCE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.client_saga_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.client_saga_history FORCE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.reconciliation_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.reconciliation_runs FORCE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.reconciliation_findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.reconciliation_findings FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON foundation_identity.work_leases
  USING (tenant_id = foundation_identity.current_tenant_id())
  WITH CHECK (tenant_id = foundation_identity.current_tenant_id());
CREATE POLICY tenant_isolation ON foundation_identity.client_sagas
  USING (tenant_id = foundation_identity.current_tenant_id())
  WITH CHECK (tenant_id = foundation_identity.current_tenant_id());
CREATE POLICY tenant_isolation ON foundation_identity.client_saga_history
  USING (tenant_id = foundation_identity.current_tenant_id())
  WITH CHECK (tenant_id = foundation_identity.current_tenant_id());
CREATE POLICY tenant_isolation ON foundation_identity.reconciliation_runs
  USING (tenant_id = foundation_identity.current_tenant_id())
  WITH CHECK (tenant_id = foundation_identity.current_tenant_id());
CREATE POLICY tenant_isolation ON foundation_identity.reconciliation_findings
  USING (tenant_id = foundation_identity.current_tenant_id())
  WITH CHECK (tenant_id = foundation_identity.current_tenant_id());

GRANT SELECT, INSERT, UPDATE ON foundation_identity.work_leases TO foundation_core_app;
GRANT SELECT, INSERT, UPDATE ON foundation_identity.client_sagas TO foundation_core_app;
GRANT SELECT, INSERT ON foundation_identity.client_saga_history TO foundation_core_app;
GRANT SELECT, INSERT ON foundation_identity.reconciliation_runs TO foundation_core_app;
GRANT SELECT, INSERT ON foundation_identity.reconciliation_findings TO foundation_core_app;

REVOKE EXECUTE ON FUNCTION foundation_identity.enforce_work_lease_update() FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION foundation_identity.forbid_work_lease_delete() FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION foundation_identity.enforce_client_saga_invariants() FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION foundation_identity.forbid_client_saga_delete() FROM PUBLIC;

GRANT EXECUTE ON FUNCTION foundation_identity.enforce_work_lease_update()
  TO foundation_core_app;
GRANT EXECUTE ON FUNCTION foundation_identity.forbid_work_lease_delete()
  TO foundation_core_app;
GRANT EXECUTE ON FUNCTION foundation_identity.enforce_client_saga_invariants()
  TO foundation_core_app;
GRANT EXECUTE ON FUNCTION foundation_identity.forbid_client_saga_delete()
  TO foundation_core_app;
