-- Forward-only Policy compiler persistence for FP-02 S1 (foundation_policy).
-- This migration only adds a schema, tables, indexes, functions, triggers, RLS
-- policies and minimal grants inside foundation_policy. It does not alter
-- 0001-0005 objects, roles, data or policies, and it provides no downgrade path.

CREATE SCHEMA foundation_policy;
REVOKE ALL ON SCHEMA foundation_policy FROM PUBLIC;

CREATE FUNCTION foundation_policy.policy_scope_lock_key(scope_key text)
RETURNS bigint
LANGUAGE sql
IMMUTABLE
PARALLEL SAFE
AS $fn$
  SELECT hashtextextended('foundation_policy.scope:' || scope_key, 0::bigint)
$fn$;

CREATE FUNCTION foundation_policy.is_compact_jws(value text)
RETURNS boolean
LANGUAGE sql
IMMUTABLE
PARALLEL SAFE
AS $fn$
  SELECT value IS NOT NULL
     AND length(value) <= 16384
     AND value ~ '^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$'
$fn$;

CREATE FUNCTION foundation_policy.is_jws_array(value jsonb)
RETURNS boolean
LANGUAGE sql
IMMUTABLE
PARALLEL SAFE
AS $fn$
  SELECT value IS NOT NULL
     AND jsonb_typeof(value) = 'array'
     AND jsonb_array_length(value) BETWEEN 1 AND 16
     AND NOT EXISTS (
       SELECT 1
       FROM jsonb_array_elements(value) AS element
       WHERE jsonb_typeof(element) IS DISTINCT FROM 'string'
          OR NOT foundation_policy.is_compact_jws(element #>> '{}')
     )
     AND jsonb_array_length(value) = (
       SELECT count(DISTINCT element #>> '{}')
       FROM jsonb_array_elements(value) AS element
     )
$fn$;

CREATE TABLE foundation_policy.rbac_compiler_revisions (
  compiler_owner text NOT NULL CHECK (compiler_owner ~ '^[a-z][a-z0-9_-]{0,127}$'),
  compiler_version text NOT NULL CHECK (compiler_version = 'rbac-to-policy.v1'),
  compiler_revision numeric(20,0) NOT NULL CHECK (
    compiler_revision BETWEEN 1 AND 18446744073709551615
  ),
  definition_digest text NOT NULL CHECK (definition_digest ~ '^sha256:[0-9a-f]{64}$'),
  canonical_bytes bytea NOT NULL CHECK (octet_length(canonical_bytes) BETWEEN 2 AND 1048576),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (compiler_owner, compiler_version, compiler_revision)
);

CREATE TABLE foundation_policy.policy_rbac_inputs (
  scope_type text NOT NULL CHECK (scope_type IN ('GLOBAL', 'TENANT', 'CALLER')),
  tenant_id text REFERENCES foundation_identity.tenants(tenant_id),
  caller_id text CHECK (caller_id IS NULL OR caller_id ~ '^[a-z][a-z0-9_-]{0,127}$'),
  scope_key text NOT NULL CHECK (
    scope_key ~ '^(?:global|tenant:[a-z][a-z0-9-]{0,55}|caller:[a-z][a-z0-9-]{0,55}:[a-z][a-z0-9_-]{0,127})$'
  ),
  input_revision numeric(20,0) NOT NULL CHECK (
    input_revision BETWEEN 1 AND 18446744073709551615
  ),
  rbac_input_digest text NOT NULL CHECK (rbac_input_digest ~ '^sha256:[0-9a-f]{64}$'),
  canonical_bytes bytea NOT NULL CHECK (octet_length(canonical_bytes) BETWEEN 2 AND 16777216),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (scope_key, input_revision),
  UNIQUE (scope_key, input_revision, rbac_input_digest),
  CHECK ((scope_type = 'GLOBAL') = (tenant_id IS NULL)),
  CHECK ((scope_type = 'CALLER') = (caller_id IS NOT NULL)),
  CHECK (
    scope_key = CASE scope_type
      WHEN 'GLOBAL' THEN 'global'
      WHEN 'TENANT' THEN 'tenant:' || tenant_id
      ELSE 'caller:' || tenant_id || ':' || caller_id
    END
  )
);

CREATE TABLE foundation_policy.policy_fragments (
  scope_type text NOT NULL CHECK (scope_type IN ('GLOBAL', 'TENANT', 'CALLER')),
  tenant_id text REFERENCES foundation_identity.tenants(tenant_id),
  caller_id text CHECK (caller_id IS NULL OR caller_id ~ '^[a-z][a-z0-9_-]{0,127}$'),
  scope_key text NOT NULL CHECK (
    scope_key ~ '^(?:global|tenant:[a-z][a-z0-9-]{0,55}|caller:[a-z][a-z0-9-]{0,55}:[a-z][a-z0-9_-]{0,127})$'
  ),
  policy_revision numeric(20,0) NOT NULL CHECK (
    policy_revision BETWEEN 0 AND 18446744073709551615
  ),
  rbac_input_revision numeric(20,0) NOT NULL CHECK (
    rbac_input_revision BETWEEN 1 AND 18446744073709551615
  ),
  rbac_input_digest text NOT NULL CHECK (rbac_input_digest ~ '^sha256:[0-9a-f]{64}$'),
  fragment_digest text NOT NULL CHECK (fragment_digest ~ '^sha256:[0-9a-f]{64}$'),
  canonical_bytes bytea NOT NULL CHECK (octet_length(canonical_bytes) BETWEEN 2 AND 16777216),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (scope_key, policy_revision),
  UNIQUE (scope_key, policy_revision, fragment_digest),
  FOREIGN KEY (scope_key, rbac_input_revision, rbac_input_digest)
    REFERENCES foundation_policy.policy_rbac_inputs (scope_key, input_revision, rbac_input_digest),
  CHECK ((scope_type = 'GLOBAL') = (tenant_id IS NULL)),
  CHECK ((scope_type = 'CALLER') = (caller_id IS NOT NULL)),
  CHECK (
    scope_key = CASE scope_type
      WHEN 'GLOBAL' THEN 'global'
      WHEN 'TENANT' THEN 'tenant:' || tenant_id
      ELSE 'caller:' || tenant_id || ':' || caller_id
    END
  )
);

CREATE TABLE foundation_policy.policy_revisions (
  scope_type text NOT NULL CHECK (scope_type IN ('GLOBAL', 'TENANT', 'CALLER')),
  tenant_id text REFERENCES foundation_identity.tenants(tenant_id),
  caller_id text CHECK (caller_id IS NULL OR caller_id ~ '^[a-z][a-z0-9_-]{0,127}$'),
  scope_key text NOT NULL CHECK (
    scope_key ~ '^(?:global|tenant:[a-z][a-z0-9-]{0,55}|caller:[a-z][a-z0-9-]{0,55}:[a-z][a-z0-9_-]{0,127})$'
  ),
  policy_revision numeric(20,0) NOT NULL CHECK (
    policy_revision BETWEEN 0 AND 18446744073709551615
  ),
  bundle_id text NOT NULL CHECK (bundle_id ~ '^[a-z][a-z0-9_-]{0,127}$'),
  content_digest text NOT NULL CHECK (content_digest ~ '^sha256:[0-9a-f]{64}$'),
  rbac_input_digest text NOT NULL CHECK (rbac_input_digest ~ '^sha256:[0-9a-f]{64}$'),
  composition_digest text NOT NULL CHECK (composition_digest ~ '^sha256:[0-9a-f]{64}$'),
  manifest_set_digest text NOT NULL CHECK (manifest_set_digest ~ '^sha256:[0-9a-f]{64}$'),
  rbac_compiler_owner text NOT NULL CHECK (rbac_compiler_owner ~ '^[a-z][a-z0-9_-]{0,127}$'),
  rbac_compiler_version text NOT NULL CHECK (rbac_compiler_version = 'rbac-to-policy.v1'),
  rbac_compiler_revision numeric(20,0) NOT NULL CHECK (
    rbac_compiler_revision BETWEEN 1 AND 18446744073709551615
  ),
  policy_dependencies jsonb NOT NULL CHECK (jsonb_typeof(policy_dependencies) = 'array'),
  input_windows jsonb NOT NULL CHECK (jsonb_typeof(input_windows) = 'array'),
  manifest_actions jsonb NOT NULL CHECK (jsonb_typeof(manifest_actions) = 'object'),
  resource_attribute_types jsonb NOT NULL CHECK (
    jsonb_typeof(resource_attribute_types) = 'array'
  ),
  resource_attribute_type_map jsonb NOT NULL CHECK (
    jsonb_typeof(resource_attribute_type_map) = 'object'
  ),
  available_features jsonb NOT NULL CHECK (jsonb_typeof(available_features) = 'array'),
  provenance_proof jsonb NOT NULL CHECK (jsonb_typeof(provenance_proof) = 'object'),
  provenance_proof_digest text NOT NULL CHECK (
    provenance_proof_digest ~ '^sha256:[0-9a-f]{64}$'
  ),
  not_before timestamptz NOT NULL,
  valid_until timestamptz NOT NULL,
  max_stale_ms integer NOT NULL CHECK (max_stale_ms BETWEEN 0 AND 300000),
  effective_now timestamptz NOT NULL,
  canonical_bytes bytea NOT NULL CHECK (octet_length(canonical_bytes) BETWEEN 2 AND 16777216),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (scope_key, policy_revision),
  UNIQUE (scope_key, policy_revision, content_digest),
  FOREIGN KEY (rbac_compiler_owner, rbac_compiler_version, rbac_compiler_revision)
    REFERENCES foundation_policy.rbac_compiler_revisions (
      compiler_owner, compiler_version, compiler_revision
    ),
  CHECK (not_before < valid_until),
  CHECK ((scope_type = 'GLOBAL') = (tenant_id IS NULL)),
  CHECK ((scope_type = 'CALLER') = (caller_id IS NOT NULL)),
  CHECK (
    scope_key = CASE scope_type
      WHEN 'GLOBAL' THEN 'global'
      WHEN 'TENANT' THEN 'tenant:' || tenant_id
      ELSE 'caller:' || tenant_id || ':' || caller_id
    END
  )
);

CREATE TABLE foundation_policy.policy_heads (
  scope_type text NOT NULL CHECK (scope_type IN ('GLOBAL', 'TENANT', 'CALLER')),
  tenant_id text REFERENCES foundation_identity.tenants(tenant_id),
  caller_id text CHECK (caller_id IS NULL OR caller_id ~ '^[a-z][a-z0-9_-]{0,127}$'),
  scope_key text NOT NULL CHECK (
    scope_key ~ '^(?:global|tenant:[a-z][a-z0-9-]{0,55}|caller:[a-z][a-z0-9-]{0,55}:[a-z][a-z0-9_-]{0,127})$'
  ),
  head_revision numeric(20,0) NOT NULL CHECK (
    head_revision BETWEEN 1 AND 18446744073709551615
  ),
  policy_revision numeric(20,0) NOT NULL CHECK (
    policy_revision BETWEEN 0 AND 18446744073709551615
  ),
  content_digest text NOT NULL CHECK (content_digest ~ '^sha256:[0-9a-f]{64}$'),
  rbac_compiler_owner text NOT NULL CHECK (rbac_compiler_owner ~ '^[a-z][a-z0-9_-]{0,127}$'),
  rbac_compiler_version text NOT NULL CHECK (rbac_compiler_version = 'rbac-to-policy.v1'),
  rbac_compiler_revision numeric(20,0) NOT NULL CHECK (
    rbac_compiler_revision BETWEEN 1 AND 18446744073709551615
  ),
  composition_digest text NOT NULL CHECK (composition_digest ~ '^sha256:[0-9a-f]{64}$'),
  policy_dependencies jsonb NOT NULL CHECK (jsonb_typeof(policy_dependencies) = 'array'),
  revocation_cursor text NOT NULL CHECK (
    revocation_cursor ~ '^rev:(?:global|tenant:[a-z][a-z0-9-]{0,55}|caller:[a-z][a-z0-9-]{0,55}:[a-z][a-z0-9_-]{0,127}):(?:0|[1-9][0-9]*)$'
  ),
  updated_at timestamptz NOT NULL,
  head_digest text NOT NULL CHECK (head_digest ~ '^sha256:[0-9a-f]{64}$'),
  head_signatures jsonb NOT NULL CHECK (foundation_policy.is_jws_array(head_signatures)),
  canonical_bytes bytea NOT NULL CHECK (octet_length(canonical_bytes) BETWEEN 2 AND 16777216),
  recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (scope_key),
  FOREIGN KEY (scope_key, policy_revision, content_digest)
    REFERENCES foundation_policy.policy_revisions (scope_key, policy_revision, content_digest),
  CHECK ((scope_type = 'GLOBAL') = (tenant_id IS NULL)),
  CHECK ((scope_type = 'CALLER') = (caller_id IS NOT NULL)),
  CHECK (
    scope_key = CASE scope_type
      WHEN 'GLOBAL' THEN 'global'
      WHEN 'TENANT' THEN 'tenant:' || tenant_id
      ELSE 'caller:' || tenant_id || ':' || caller_id
    END
  ),
  CHECK (starts_with(revocation_cursor, 'rev:' || scope_key || ':'))
);

CREATE TABLE foundation_policy.policy_recovery_checkpoints (
  scope_type text NOT NULL CHECK (scope_type IN ('GLOBAL', 'TENANT', 'CALLER')),
  tenant_id text REFERENCES foundation_identity.tenants(tenant_id),
  caller_id text CHECK (caller_id IS NULL OR caller_id ~ '^[a-z][a-z0-9_-]{0,127}$'),
  scope_key text NOT NULL CHECK (
    scope_key ~ '^(?:global|tenant:[a-z][a-z0-9-]{0,55}|caller:[a-z][a-z0-9-]{0,55}:[a-z][a-z0-9_-]{0,127})$'
  ),
  checkpoint_revision numeric(20,0) NOT NULL CHECK (
    checkpoint_revision BETWEEN 1 AND 18446744073709551615
  ),
  policy_head_revision numeric(20,0) NOT NULL CHECK (
    policy_head_revision BETWEEN 1 AND 18446744073709551615
  ),
  policy_revision numeric(20,0) NOT NULL CHECK (
    policy_revision BETWEEN 0 AND 18446744073709551615
  ),
  content_digest text NOT NULL CHECK (content_digest ~ '^sha256:[0-9a-f]{64}$'),
  rbac_compiler_owner text NOT NULL CHECK (rbac_compiler_owner ~ '^[a-z][a-z0-9_-]{0,127}$'),
  rbac_compiler_version text NOT NULL CHECK (rbac_compiler_version = 'rbac-to-policy.v1'),
  rbac_compiler_revision numeric(20,0) NOT NULL CHECK (
    rbac_compiler_revision BETWEEN 1 AND 18446744073709551615
  ),
  composition_digest text NOT NULL CHECK (composition_digest ~ '^sha256:[0-9a-f]{64}$'),
  policy_dependencies jsonb NOT NULL CHECK (jsonb_typeof(policy_dependencies) = 'array'),
  revocation_cursor text NOT NULL CHECK (
    revocation_cursor ~ '^rev:(?:global|tenant:[a-z][a-z0-9-]{0,55}|caller:[a-z][a-z0-9-]{0,55}:[a-z][a-z0-9_-]{0,127}):(?:0|[1-9][0-9]*)$'
  ),
  created_at timestamptz NOT NULL,
  checkpoint_digest text NOT NULL CHECK (checkpoint_digest ~ '^sha256:[0-9a-f]{64}$'),
  signatures jsonb NOT NULL CHECK (foundation_policy.is_jws_array(signatures)),
  canonical_bytes bytea NOT NULL CHECK (octet_length(canonical_bytes) BETWEEN 2 AND 16777216),
  recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (scope_key, checkpoint_revision),
  UNIQUE (scope_key, policy_head_revision),
  CHECK ((scope_type = 'GLOBAL') = (tenant_id IS NULL)),
  CHECK ((scope_type = 'CALLER') = (caller_id IS NOT NULL)),
  CHECK (
    scope_key = CASE scope_type
      WHEN 'GLOBAL' THEN 'global'
      WHEN 'TENANT' THEN 'tenant:' || tenant_id
      ELSE 'caller:' || tenant_id || ':' || caller_id
    END
  ),
  CHECK (starts_with(revocation_cursor, 'rev:' || scope_key || ':'))
);

CREATE FUNCTION foundation_policy.enforce_rbac_compiler_revision()
RETURNS trigger
LANGUAGE plpgsql
AS $fn$
DECLARE
  latest numeric(20,0);
BEGIN
  PERFORM pg_advisory_xact_lock(
    foundation_policy.policy_scope_lock_key(
      'compiler:' || NEW.compiler_owner || ':' || NEW.compiler_version
    )
  );
  SELECT COALESCE(MAX(compiler_revision), 0) INTO latest
  FROM foundation_policy.rbac_compiler_revisions
  WHERE compiler_owner = NEW.compiler_owner
    AND compiler_version = NEW.compiler_version;
  IF NEW.compiler_revision <= latest THEN
    RAISE EXCEPTION 'rbac_compiler_revision must advance strictly for one compiler owner and version'
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$fn$;

CREATE TRIGGER rbac_compiler_revisions_monotonic
  BEFORE INSERT ON foundation_policy.rbac_compiler_revisions
  FOR EACH ROW EXECUTE FUNCTION foundation_policy.enforce_rbac_compiler_revision();

CREATE FUNCTION foundation_policy.forbid_policy_fact_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $fn$
BEGIN
  RAISE EXCEPTION '% is append-only and cannot be changed or removed', TG_TABLE_NAME
    USING ERRCODE = '55000';
END
$fn$;

CREATE TRIGGER rbac_compiler_revisions_append_only
  BEFORE UPDATE OR DELETE ON foundation_policy.rbac_compiler_revisions
  FOR EACH ROW EXECUTE FUNCTION foundation_policy.forbid_policy_fact_mutation();

CREATE TRIGGER policy_rbac_inputs_append_only
  BEFORE UPDATE OR DELETE ON foundation_policy.policy_rbac_inputs
  FOR EACH ROW EXECUTE FUNCTION foundation_policy.forbid_policy_fact_mutation();

CREATE TRIGGER policy_fragments_append_only
  BEFORE UPDATE OR DELETE ON foundation_policy.policy_fragments
  FOR EACH ROW EXECUTE FUNCTION foundation_policy.forbid_policy_fact_mutation();

CREATE TRIGGER policy_revisions_append_only
  BEFORE UPDATE OR DELETE ON foundation_policy.policy_revisions
  FOR EACH ROW EXECUTE FUNCTION foundation_policy.forbid_policy_fact_mutation();

CREATE TRIGGER policy_recovery_checkpoints_append_only
  BEFORE UPDATE OR DELETE ON foundation_policy.policy_recovery_checkpoints
  FOR EACH ROW EXECUTE FUNCTION foundation_policy.forbid_policy_fact_mutation();

CREATE TRIGGER policy_heads_delete_guard
  BEFORE DELETE ON foundation_policy.policy_heads
  FOR EACH ROW EXECUTE FUNCTION foundation_policy.forbid_policy_fact_mutation();

CREATE FUNCTION foundation_policy.guard_policy_head_update()
RETURNS trigger
LANGUAGE plpgsql
AS $fn$
DECLARE
  cursor_prefix text;
  old_seq numeric(20,0);
  new_seq numeric(20,0);
BEGIN
  IF NEW.scope_type IS DISTINCT FROM OLD.scope_type
     OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
     OR NEW.caller_id IS DISTINCT FROM OLD.caller_id
     OR NEW.scope_key IS DISTINCT FROM OLD.scope_key
     OR NEW.recorded_at IS DISTINCT FROM OLD.recorded_at THEN
    RAISE EXCEPTION 'policy head scope and recorded_at are immutable'
      USING ERRCODE = '55000';
  END IF;
  IF NEW.head_revision <> OLD.head_revision + 1 THEN
    RAISE EXCEPTION 'policy head_revision must advance by exactly one'
      USING ERRCODE = '23514';
  END IF;
  IF NEW.policy_revision < OLD.policy_revision THEN
    RAISE EXCEPTION 'policy head policy_revision cannot regress'
      USING ERRCODE = '23514';
  END IF;
  IF NEW.policy_revision > OLD.policy_revision + 1 THEN
    RAISE EXCEPTION 'policy head policy_revision must advance by exactly one'
      USING ERRCODE = '23514';
  END IF;
  IF NEW.policy_revision = OLD.policy_revision AND (
       NEW.content_digest IS DISTINCT FROM OLD.content_digest
       OR NEW.rbac_compiler_owner IS DISTINCT FROM OLD.rbac_compiler_owner
       OR NEW.rbac_compiler_version IS DISTINCT FROM OLD.rbac_compiler_version
       OR NEW.rbac_compiler_revision IS DISTINCT FROM OLD.rbac_compiler_revision
       OR NEW.composition_digest IS DISTINCT FROM OLD.composition_digest
       OR NEW.policy_dependencies IS DISTINCT FROM OLD.policy_dependencies
     ) THEN
    RAISE EXCEPTION 'tombstone policy head must keep the last content and compiler fields'
      USING ERRCODE = '23514';
  END IF;
  IF NEW.rbac_compiler_revision < OLD.rbac_compiler_revision THEN
    RAISE EXCEPTION 'policy head rbac_compiler_revision cannot regress'
      USING ERRCODE = '23514';
  END IF;
  IF NEW.updated_at < OLD.updated_at THEN
    RAISE EXCEPTION 'policy head updated_at cannot regress'
      USING ERRCODE = '23514';
  END IF;
  cursor_prefix := 'rev:' || OLD.scope_key || ':';
  IF NOT starts_with(NEW.revocation_cursor, cursor_prefix) THEN
    RAISE EXCEPTION 'policy head revocation_cursor scope mismatch'
      USING ERRCODE = '23514';
  END IF;
  old_seq := substring(OLD.revocation_cursor FROM length(cursor_prefix) + 1)::numeric;
  new_seq := substring(NEW.revocation_cursor FROM length(cursor_prefix) + 1)::numeric;
  IF new_seq < old_seq THEN
    RAISE EXCEPTION 'policy head revocation_cursor cannot regress'
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$fn$;

CREATE TRIGGER policy_heads_update_guard
  BEFORE UPDATE ON foundation_policy.policy_heads
  FOR EACH ROW EXECUTE FUNCTION foundation_policy.guard_policy_head_update();

CREATE FUNCTION foundation_policy.enforce_policy_checkpoint_chain()
RETURNS trigger
LANGUAGE plpgsql
AS $fn$
DECLARE
  previous foundation_policy.policy_recovery_checkpoints%ROWTYPE;
BEGIN
  PERFORM pg_advisory_xact_lock(foundation_policy.policy_scope_lock_key(NEW.scope_key));
  SELECT * INTO previous
  FROM foundation_policy.policy_recovery_checkpoints
  WHERE scope_key = NEW.scope_key
  ORDER BY checkpoint_revision DESC
  LIMIT 1;
  IF NOT FOUND THEN
    IF NEW.checkpoint_revision <> 1 THEN
      RAISE EXCEPTION 'first recovery checkpoint must use checkpoint_revision 1'
        USING ERRCODE = '23514';
    END IF;
    IF NEW.policy_head_revision <> 1 THEN
      RAISE EXCEPTION 'first recovery checkpoint must bind policy_head_revision 1'
        USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
  END IF;
  IF NEW.scope_type IS DISTINCT FROM previous.scope_type
     OR NEW.tenant_id IS DISTINCT FROM previous.tenant_id
     OR NEW.caller_id IS DISTINCT FROM previous.caller_id THEN
    RAISE EXCEPTION 'recovery checkpoint scope identity changed'
      USING ERRCODE = '55000';
  END IF;
  IF NEW.checkpoint_revision <> previous.checkpoint_revision + 1 THEN
    RAISE EXCEPTION 'recovery checkpoint revisions must be contiguous'
      USING ERRCODE = '23514';
  END IF;
  IF NEW.policy_head_revision <> previous.policy_head_revision + 1 THEN
    RAISE EXCEPTION 'recovery checkpoint head revisions must be contiguous'
      USING ERRCODE = '23514';
  END IF;
  IF NEW.policy_revision < previous.policy_revision THEN
    RAISE EXCEPTION 'recovery checkpoint policy_revision cannot regress'
      USING ERRCODE = '23514';
  END IF;
  IF NEW.policy_revision > previous.policy_revision + 1 THEN
    RAISE EXCEPTION 'recovery checkpoint policy_revision must advance by exactly one'
      USING ERRCODE = '23514';
  END IF;
  IF NEW.policy_revision = previous.policy_revision AND (
       NEW.content_digest IS DISTINCT FROM previous.content_digest
       OR NEW.composition_digest IS DISTINCT FROM previous.composition_digest
       OR NEW.rbac_compiler_owner IS DISTINCT FROM previous.rbac_compiler_owner
       OR NEW.rbac_compiler_version IS DISTINCT FROM previous.rbac_compiler_version
       OR NEW.rbac_compiler_revision IS DISTINCT FROM previous.rbac_compiler_revision
       OR NEW.policy_dependencies IS DISTINCT FROM previous.policy_dependencies
     ) THEN
    RAISE EXCEPTION 'tombstone recovery checkpoint changed content or compiler fields'
      USING ERRCODE = '23514';
  END IF;
  IF NEW.rbac_compiler_revision < previous.rbac_compiler_revision THEN
    RAISE EXCEPTION 'recovery checkpoint compiler revision cannot regress'
      USING ERRCODE = '23514';
  END IF;
  IF NEW.created_at < previous.created_at THEN
    RAISE EXCEPTION 'recovery checkpoint created_at cannot regress'
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$fn$;

CREATE TRIGGER policy_recovery_checkpoints_chain
  BEFORE INSERT ON foundation_policy.policy_recovery_checkpoints
  FOR EACH ROW EXECUTE FUNCTION foundation_policy.enforce_policy_checkpoint_chain();

ALTER TABLE foundation_policy.policy_rbac_inputs ENABLE ROW LEVEL SECURITY;
ALTER TABLE foundation_policy.policy_rbac_inputs FORCE ROW LEVEL SECURITY;
ALTER TABLE foundation_policy.policy_fragments ENABLE ROW LEVEL SECURITY;
ALTER TABLE foundation_policy.policy_fragments FORCE ROW LEVEL SECURITY;
ALTER TABLE foundation_policy.policy_revisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE foundation_policy.policy_revisions FORCE ROW LEVEL SECURITY;
ALTER TABLE foundation_policy.policy_heads ENABLE ROW LEVEL SECURITY;
ALTER TABLE foundation_policy.policy_heads FORCE ROW LEVEL SECURITY;
ALTER TABLE foundation_policy.policy_recovery_checkpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE foundation_policy.policy_recovery_checkpoints FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_scope_visibility ON foundation_policy.policy_rbac_inputs
  USING ((scope_type = 'GLOBAL' AND tenant_id IS NULL) OR tenant_id = foundation_identity.current_tenant_id())
  WITH CHECK ((scope_type = 'GLOBAL' AND tenant_id IS NULL) OR tenant_id = foundation_identity.current_tenant_id());
CREATE POLICY tenant_scope_visibility ON foundation_policy.policy_fragments
  USING ((scope_type = 'GLOBAL' AND tenant_id IS NULL) OR tenant_id = foundation_identity.current_tenant_id())
  WITH CHECK ((scope_type = 'GLOBAL' AND tenant_id IS NULL) OR tenant_id = foundation_identity.current_tenant_id());
CREATE POLICY tenant_scope_visibility ON foundation_policy.policy_revisions
  USING ((scope_type = 'GLOBAL' AND tenant_id IS NULL) OR tenant_id = foundation_identity.current_tenant_id())
  WITH CHECK ((scope_type = 'GLOBAL' AND tenant_id IS NULL) OR tenant_id = foundation_identity.current_tenant_id());
CREATE POLICY tenant_scope_visibility ON foundation_policy.policy_heads
  USING ((scope_type = 'GLOBAL' AND tenant_id IS NULL) OR tenant_id = foundation_identity.current_tenant_id())
  WITH CHECK ((scope_type = 'GLOBAL' AND tenant_id IS NULL) OR tenant_id = foundation_identity.current_tenant_id());
CREATE POLICY tenant_scope_visibility ON foundation_policy.policy_recovery_checkpoints
  USING ((scope_type = 'GLOBAL' AND tenant_id IS NULL) OR tenant_id = foundation_identity.current_tenant_id())
  WITH CHECK ((scope_type = 'GLOBAL' AND tenant_id IS NULL) OR tenant_id = foundation_identity.current_tenant_id());

GRANT USAGE ON SCHEMA foundation_policy TO foundation_core_app;
GRANT SELECT, INSERT ON foundation_policy.rbac_compiler_revisions TO foundation_core_app;
GRANT SELECT, INSERT ON foundation_policy.policy_rbac_inputs TO foundation_core_app;
GRANT SELECT, INSERT ON foundation_policy.policy_fragments TO foundation_core_app;
GRANT SELECT, INSERT ON foundation_policy.policy_revisions TO foundation_core_app;
GRANT SELECT, INSERT, UPDATE ON foundation_policy.policy_heads TO foundation_core_app;
GRANT SELECT, INSERT ON foundation_policy.policy_recovery_checkpoints TO foundation_core_app;

REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA foundation_policy FROM PUBLIC;
GRANT EXECUTE ON FUNCTION foundation_policy.policy_scope_lock_key(text)
  TO foundation_core_app;
GRANT EXECUTE ON FUNCTION foundation_policy.is_compact_jws(text)
  TO foundation_core_app;
GRANT EXECUTE ON FUNCTION foundation_policy.is_jws_array(jsonb)
  TO foundation_core_app;
GRANT EXECUTE ON FUNCTION foundation_policy.enforce_rbac_compiler_revision()
  TO foundation_core_app;
GRANT EXECUTE ON FUNCTION foundation_policy.forbid_policy_fact_mutation()
  TO foundation_core_app;
GRANT EXECUTE ON FUNCTION foundation_policy.guard_policy_head_update()
  TO foundation_core_app;
GRANT EXECUTE ON FUNCTION foundation_policy.enforce_policy_checkpoint_chain()
  TO foundation_core_app;
