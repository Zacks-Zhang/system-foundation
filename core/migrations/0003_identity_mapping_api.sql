-- Forward-only identity command evidence for T07.
-- This migration adds idempotency receipts, append-only record history, and a
-- transactional outbox. It does not modify identity authority rows, add a
-- second identity store, provide a downgrade, or store credentials/claims.

CREATE TABLE foundation_identity.command_receipts (
  tenant_id text NOT NULL REFERENCES foundation_identity.tenants(tenant_id),
  caller_id text NOT NULL CHECK (caller_id ~ '^[a-z][a-z0-9_-]{0,127}$'),
  operation_id text NOT NULL CHECK (
    length(operation_id) BETWEEN 1 AND 256
    AND operation_id !~ '[[:cntrl:]]'
  ),
  idempotency_key text NOT NULL CHECK (
    length(idempotency_key) BETWEEN 1 AND 256
    AND idempotency_key !~ '[[:cntrl:]]'
  ),
  request_digest text NOT NULL CHECK (request_digest ~ '^sha256:[0-9a-f]{64}$'),
  result_body jsonb NOT NULL CHECK (jsonb_typeof(result_body) = 'object'),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, caller_id, operation_id, idempotency_key)
);

CREATE TABLE foundation_identity.identity_record_history (
  tenant_id text NOT NULL REFERENCES foundation_identity.tenants(tenant_id),
  entity_kind text NOT NULL CHECK (
    entity_kind IN (
      'TENANT',
      'ORG_UNIT',
      'USER_PRINCIPAL',
      'EXTERNAL_IDENTITY_MAPPING',
      'MEMBERSHIP',
      'CALLER',
      'CLIENT_MAPPING'
    )
  ),
  entity_id text NOT NULL CHECK (
    length(entity_id) BETWEEN 1 AND 256
    AND entity_id !~ '[[:cntrl:]]'
  ),
  revision numeric(20,0) NOT NULL CHECK (revision BETWEEN 0 AND 18446744073709551615),
  state text NOT NULL CHECK (state IN ('ACTIVE', 'DISABLED', 'REVOKED')),
  canonical_bytes bytea NOT NULL CHECK (octet_length(canonical_bytes) BETWEEN 2 AND 1048576),
  receipt_caller_id text NOT NULL,
  receipt_operation_id text NOT NULL,
  receipt_idempotency_key text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, entity_kind, entity_id, revision),
  FOREIGN KEY (
    tenant_id,
    receipt_caller_id,
    receipt_operation_id,
    receipt_idempotency_key
  ) REFERENCES foundation_identity.command_receipts (
    tenant_id,
    caller_id,
    operation_id,
    idempotency_key
  )
);

CREATE INDEX identity_record_history_receipt_idx
  ON foundation_identity.identity_record_history (
    tenant_id,
    receipt_caller_id,
    receipt_operation_id,
    receipt_idempotency_key
  );

CREATE TABLE foundation_identity.identity_outbox (
  tenant_id text NOT NULL REFERENCES foundation_identity.tenants(tenant_id),
  event_id text NOT NULL CHECK (
    length(event_id) BETWEEN 1 AND 256
    AND event_id !~ '[[:cntrl:]]'
  ),
  aggregate_kind text NOT NULL CHECK (
    aggregate_kind IN (
      'TENANT',
      'ORG_UNIT',
      'USER_PRINCIPAL',
      'EXTERNAL_IDENTITY_MAPPING',
      'MEMBERSHIP',
      'CALLER',
      'CLIENT_MAPPING'
    )
  ),
  aggregate_id text NOT NULL CHECK (
    length(aggregate_id) BETWEEN 1 AND 256
    AND aggregate_id !~ '[[:cntrl:]]'
  ),
  aggregate_revision numeric(20,0) NOT NULL CHECK (
    aggregate_revision BETWEEN 0 AND 18446744073709551615
  ),
  event_type text NOT NULL CHECK (
    length(event_type) BETWEEN 1 AND 128
    AND event_type !~ '[[:cntrl:]]'
  ),
  payload_digest text NOT NULL CHECK (payload_digest ~ '^sha256:[0-9a-f]{64}$'),
  canonical_payload bytea NOT NULL CHECK (octet_length(canonical_payload) BETWEEN 2 AND 1048576),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, event_id),
  UNIQUE (tenant_id, aggregate_kind, aggregate_id, aggregate_revision, event_type)
);

CREATE INDEX identity_outbox_aggregate_idx
  ON foundation_identity.identity_outbox (
    tenant_id,
    aggregate_kind,
    aggregate_id,
    aggregate_revision
  );

CREATE INDEX memberships_user_resolve_idx
  ON foundation_identity.memberships (tenant_id, user_id, state, not_before, valid_until);

CREATE FUNCTION foundation_identity.forbid_command_evidence_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $fn$
BEGIN
  RAISE EXCEPTION '% is append-only and cannot be updated or deleted', TG_TABLE_NAME
    USING ERRCODE = '55000';
END
$fn$;

CREATE TRIGGER command_receipts_immutable
  BEFORE UPDATE OR DELETE ON foundation_identity.command_receipts
  FOR EACH ROW EXECUTE FUNCTION foundation_identity.forbid_command_evidence_mutation();

CREATE TRIGGER identity_record_history_immutable
  BEFORE UPDATE OR DELETE ON foundation_identity.identity_record_history
  FOR EACH ROW EXECUTE FUNCTION foundation_identity.forbid_command_evidence_mutation();

CREATE TRIGGER identity_outbox_immutable
  BEFORE UPDATE OR DELETE ON foundation_identity.identity_outbox
  FOR EACH ROW EXECUTE FUNCTION foundation_identity.forbid_command_evidence_mutation();

ALTER TABLE foundation_identity.command_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.command_receipts FORCE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.identity_record_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.identity_record_history FORCE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.identity_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.identity_outbox FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON foundation_identity.command_receipts
  USING (tenant_id = foundation_identity.current_tenant_id())
  WITH CHECK (tenant_id = foundation_identity.current_tenant_id());
CREATE POLICY tenant_isolation ON foundation_identity.identity_record_history
  USING (tenant_id = foundation_identity.current_tenant_id())
  WITH CHECK (tenant_id = foundation_identity.current_tenant_id());
CREATE POLICY tenant_isolation ON foundation_identity.identity_outbox
  USING (tenant_id = foundation_identity.current_tenant_id())
  WITH CHECK (tenant_id = foundation_identity.current_tenant_id());

GRANT SELECT, INSERT ON foundation_identity.command_receipts TO foundation_core_app;
GRANT SELECT, INSERT ON foundation_identity.identity_record_history TO foundation_core_app;
GRANT SELECT, INSERT ON foundation_identity.identity_outbox TO foundation_core_app;

REVOKE EXECUTE ON FUNCTION foundation_identity.forbid_command_evidence_mutation() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION foundation_identity.forbid_command_evidence_mutation()
  TO foundation_core_app;
