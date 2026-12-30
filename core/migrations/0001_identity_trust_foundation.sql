-- Forward-only identity and trust foundation for T06.
-- No downgrade, destructive rollback, session, delegation, policy, registration,
-- approval, or bootstrap-pin authority table is created by this revision.

CREATE SCHEMA foundation_identity;
CREATE SCHEMA foundation_trust;

CREATE FUNCTION foundation_identity.current_tenant_id()
RETURNS text
LANGUAGE sql
STABLE
PARALLEL SAFE
AS $fn$
  SELECT CASE
    WHEN value ~ '^[a-z][a-z0-9-]{0,55}$' THEN value
    ELSE NULL
  END
  FROM (SELECT current_setting('foundation.tenant_id', true) AS value) AS setting
$fn$;

CREATE FUNCTION foundation_trust.text_array_unique(items text[])
RETURNS boolean
LANGUAGE sql
IMMUTABLE
PARALLEL SAFE
AS $fn$
  SELECT items IS NOT NULL
     AND array_position(items, NULL::text) IS NULL
     AND cardinality(items) = cardinality(ARRAY(SELECT DISTINCT item FROM unnest(items) AS item))
$fn$;

CREATE FUNCTION foundation_trust.is_uri_array(items text[])
RETURNS boolean
LANGUAGE sql
IMMUTABLE
PARALLEL SAFE
AS $fn$
  SELECT items IS NOT NULL
     AND cardinality(items) > 0
     AND COALESCE(array_ndims(items), 0) = 1
     AND array_position(items, NULL::text) IS NULL
     AND NOT EXISTS (
       SELECT 1
       FROM unnest(items) AS element
       WHERE element IS NULL
          OR length(element) > 2048
          OR element !~ '^[A-Za-z][A-Za-z0-9+.-]*:[^[:space:][:cntrl:]]+$'
     )
$fn$;

CREATE FUNCTION foundation_trust.root_usage_lock_key(trust_domain text, root_id text)
RETURNS bigint
LANGUAGE sql
IMMUTABLE
PARALLEL SAFE
AS $fn$
  SELECT hashtextextended(
    'foundation_trust.root_usages:' || trust_domain || chr(31) || root_id,
    0::bigint
  )
$fn$;

CREATE FUNCTION foundation_trust.trust_scope_lock_key(
  trust_domain text,
  trust_scope text,
  tenant_id text
)
RETURNS bigint
LANGUAGE sql
IMMUTABLE
PARALLEL SAFE
AS $fn$
  SELECT hashtextextended(
    'foundation_trust.scope:' || trust_domain || chr(31) || trust_scope || chr(31) || COALESCE(tenant_id, ''),
    0::bigint
  )
$fn$;

CREATE FUNCTION foundation_trust.is_ed25519_public_jwk(value jsonb)
RETURNS boolean
LANGUAGE plpgsql
IMMUTABLE
PARALLEL SAFE
AS $fn$
DECLARE
  decoded bytea;
BEGIN
  IF value IS NULL OR jsonb_typeof(value) <> 'object' THEN
    RETURN false;
  END IF;
  IF (SELECT count(*) FROM jsonb_object_keys(value)) <> 3
     OR NOT (value ?& ARRAY['kty', 'crv', 'x']) THEN
    RETURN false;
  END IF;
  IF jsonb_typeof(value->'kty') IS DISTINCT FROM 'string'
     OR jsonb_typeof(value->'crv') IS DISTINCT FROM 'string'
     OR value->>'kty' IS DISTINCT FROM 'OKP'
     OR value->>'crv' IS DISTINCT FROM 'Ed25519' THEN
    RETURN false;
  END IF;
  IF jsonb_typeof(value->'x') <> 'string'
     OR value->>'x' !~ '^[A-Za-z0-9_-]{43}$' THEN
    RETURN false;
  END IF;
  decoded := decode(translate(value->>'x', '-_', '+/') || '=', 'base64');
  RETURN octet_length(decoded) = 32;
EXCEPTION WHEN others THEN
  RETURN false;
END
$fn$;

CREATE FUNCTION foundation_trust.is_compact_jws(value text)
RETURNS boolean
LANGUAGE sql
IMMUTABLE
PARALLEL SAFE
AS $fn$
  SELECT value IS NOT NULL
     AND length(value) <= 16384
     AND value ~ '^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$'
$fn$;

CREATE TABLE foundation_identity.tenants (
  tenant_id text PRIMARY KEY CHECK (tenant_id ~ '^[a-z][a-z0-9-]{0,55}$'),
  state text NOT NULL CHECK (state IN ('ACTIVE', 'DISABLED', 'REVOKED')),
  revision numeric(20,0) NOT NULL CHECK (revision BETWEEN 0 AND 18446744073709551615),
  canonical_bytes bytea NOT NULL CHECK (octet_length(canonical_bytes) BETWEEN 2 AND 1048576),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE foundation_identity.identity_heads (
  tenant_id text PRIMARY KEY REFERENCES foundation_identity.tenants(tenant_id),
  identity_revision numeric(20,0) NOT NULL CHECK (identity_revision BETWEEN 0 AND 18446744073709551615),
  identity_epoch numeric(20,0) NOT NULL CHECK (identity_epoch BETWEEN 0 AND 18446744073709551615),
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE foundation_identity.org_units (
  tenant_id text NOT NULL REFERENCES foundation_identity.tenants(tenant_id),
  org_unit_id text NOT NULL CHECK (org_unit_id ~ '^[a-z][a-z0-9_-]{0,127}$'),
  state text NOT NULL CHECK (state IN ('ACTIVE', 'DISABLED', 'REVOKED')),
  revision numeric(20,0) NOT NULL CHECK (revision BETWEEN 0 AND 18446744073709551615),
  not_before timestamptz NOT NULL,
  valid_until timestamptz NOT NULL,
  canonical_bytes bytea NOT NULL CHECK (octet_length(canonical_bytes) BETWEEN 2 AND 1048576),
  PRIMARY KEY (tenant_id, org_unit_id),
  CHECK (valid_until > not_before)
);

CREATE TABLE foundation_identity.user_principals (
  tenant_id text NOT NULL REFERENCES foundation_identity.tenants(tenant_id),
  user_id text NOT NULL CHECK (user_id ~ '^[a-z][a-z0-9_-]{0,127}$'),
  state text NOT NULL CHECK (state IN ('ACTIVE', 'DISABLED', 'REVOKED')),
  revision numeric(20,0) NOT NULL CHECK (revision BETWEEN 0 AND 18446744073709551615),
  not_before timestamptz NOT NULL,
  valid_until timestamptz NOT NULL,
  canonical_bytes bytea NOT NULL CHECK (octet_length(canonical_bytes) BETWEEN 2 AND 1048576),
  PRIMARY KEY (tenant_id, user_id),
  CHECK (valid_until > not_before)
);

CREATE TABLE foundation_identity.external_identity_mappings (
  tenant_id text NOT NULL REFERENCES foundation_identity.tenants(tenant_id),
  mapping_id text NOT NULL CHECK (mapping_id ~ '^[a-z][a-z0-9_-]{0,127}$'),
  user_id text NOT NULL,
  issuer text NOT NULL CHECK (length(issuer) <= 2048 AND issuer ~ '^[A-Za-z][A-Za-z0-9+.-]*:[^[:space:]]+$'),
  subject text NOT NULL CHECK (length(subject) BETWEEN 1 AND 512 AND subject !~ '[[:cntrl:]]'),
  state text NOT NULL CHECK (state IN ('ACTIVE', 'DISABLED', 'REVOKED')),
  revision numeric(20,0) NOT NULL CHECK (revision BETWEEN 0 AND 18446744073709551615),
  not_before timestamptz NOT NULL,
  valid_until timestamptz NOT NULL,
  canonical_bytes bytea NOT NULL CHECK (octet_length(canonical_bytes) BETWEEN 2 AND 1048576),
  PRIMARY KEY (tenant_id, mapping_id),
  UNIQUE (tenant_id, issuer, subject),
  FOREIGN KEY (tenant_id, user_id) REFERENCES foundation_identity.user_principals(tenant_id, user_id),
  CHECK (valid_until > not_before)
);

CREATE TABLE foundation_identity.memberships (
  tenant_id text NOT NULL REFERENCES foundation_identity.tenants(tenant_id),
  membership_id text NOT NULL CHECK (membership_id ~ '^[a-z][a-z0-9_-]{0,127}$'),
  user_id text NOT NULL,
  state text NOT NULL CHECK (state IN ('ACTIVE', 'DISABLED', 'REVOKED')),
  revision numeric(20,0) NOT NULL CHECK (revision BETWEEN 0 AND 18446744073709551615),
  not_before timestamptz NOT NULL,
  valid_until timestamptz NOT NULL,
  canonical_bytes bytea NOT NULL CHECK (octet_length(canonical_bytes) BETWEEN 2 AND 1048576),
  PRIMARY KEY (tenant_id, membership_id),
  FOREIGN KEY (tenant_id, user_id) REFERENCES foundation_identity.user_principals(tenant_id, user_id),
  CHECK (valid_until > not_before)
);

CREATE TABLE foundation_identity.membership_org_units (
  tenant_id text NOT NULL,
  membership_id text NOT NULL,
  org_unit_id text NOT NULL CHECK (org_unit_id ~ '^[a-z][a-z0-9_-]{0,127}$'),
  PRIMARY KEY (tenant_id, membership_id, org_unit_id),
  FOREIGN KEY (tenant_id, membership_id) REFERENCES foundation_identity.memberships(tenant_id, membership_id),
  FOREIGN KEY (tenant_id, org_unit_id) REFERENCES foundation_identity.org_units(tenant_id, org_unit_id)
);

CREATE INDEX membership_org_units_org_unit_idx
  ON foundation_identity.membership_org_units (tenant_id, org_unit_id);

CREATE TABLE foundation_identity.callers (
  tenant_id text NOT NULL REFERENCES foundation_identity.tenants(tenant_id),
  caller_id text NOT NULL CHECK (caller_id ~ '^[a-z][a-z0-9_-]{0,127}$'),
  state text NOT NULL CHECK (state IN ('ACTIVE', 'DISABLED', 'REVOKED')),
  revision numeric(20,0) NOT NULL CHECK (revision BETWEEN 0 AND 18446744073709551615),
  not_before timestamptz NOT NULL,
  valid_until timestamptz NOT NULL,
  canonical_bytes bytea NOT NULL CHECK (octet_length(canonical_bytes) BETWEEN 2 AND 1048576),
  PRIMARY KEY (tenant_id, caller_id),
  CHECK (valid_until > not_before)
);

CREATE TABLE foundation_identity.client_mappings (
  tenant_id text NOT NULL REFERENCES foundation_identity.tenants(tenant_id),
  mapping_id text NOT NULL CHECK (mapping_id ~ '^[a-z][a-z0-9_-]{0,127}$'),
  client_id text NOT NULL CHECK (client_id ~ '^[a-z][a-z0-9_-]{0,127}$'),
  caller_id text NOT NULL,
  state text NOT NULL CHECK (state IN ('ACTIVE', 'DISABLED', 'REVOKED')),
  revision numeric(20,0) NOT NULL CHECK (revision BETWEEN 0 AND 18446744073709551615),
  not_before timestamptz NOT NULL,
  valid_until timestamptz NOT NULL,
  canonical_bytes bytea NOT NULL CHECK (octet_length(canonical_bytes) BETWEEN 2 AND 1048576),
  PRIMARY KEY (tenant_id, mapping_id),
  UNIQUE (tenant_id, client_id),
  FOREIGN KEY (tenant_id, caller_id) REFERENCES foundation_identity.callers(tenant_id, caller_id),
  CHECK (valid_until > not_before)
);

CREATE TABLE foundation_identity.workloads (
  tenant_id text NOT NULL REFERENCES foundation_identity.tenants(tenant_id),
  workload_id text NOT NULL CHECK (workload_id ~ '^[a-z][a-z0-9_-]{0,127}$'),
  issuer text NOT NULL CHECK (length(issuer) <= 2048 AND issuer ~ '^[A-Za-z][A-Za-z0-9+.-]*:[^[:space:]]+$'),
  state text NOT NULL CHECK (state IN ('ACTIVE', 'DISABLED', 'REVOKED')),
  revision numeric(20,0) NOT NULL CHECK (revision BETWEEN 0 AND 18446744073709551615),
  not_before timestamptz NOT NULL,
  valid_until timestamptz NOT NULL,
  canonical_bytes bytea NOT NULL CHECK (octet_length(canonical_bytes) BETWEEN 2 AND 1048576),
  PRIMARY KEY (tenant_id, workload_id),
  CHECK (valid_until > not_before)
);

CREATE FUNCTION foundation_identity.assert_membership_has_org_units()
RETURNS trigger
LANGUAGE plpgsql
AS $fn$
DECLARE
  target_tenants text[];
  target_memberships text[];
  previous_tenant text;
  violation boolean := false;
  index integer;
BEGIN
  IF TG_TABLE_NAME = 'memberships' THEN
    IF TG_OP = 'DELETE' THEN
      target_tenants := ARRAY[OLD.tenant_id];
      target_memberships := ARRAY[OLD.membership_id];
    ELSE
      target_tenants := ARRAY[NEW.tenant_id];
      target_memberships := ARRAY[NEW.membership_id];
    END IF;
  ELSIF TG_OP = 'DELETE' THEN
    target_tenants := ARRAY[OLD.tenant_id];
    target_memberships := ARRAY[OLD.membership_id];
  ELSIF TG_OP = 'UPDATE'
    AND (OLD.tenant_id IS DISTINCT FROM NEW.tenant_id
      OR OLD.membership_id IS DISTINCT FROM NEW.membership_id) THEN
    target_tenants := ARRAY[OLD.tenant_id, NEW.tenant_id];
    target_memberships := ARRAY[OLD.membership_id, NEW.membership_id];
  ELSE
    target_tenants := ARRAY[NEW.tenant_id];
    target_memberships := ARRAY[NEW.membership_id];
  END IF;

  previous_tenant := current_setting('foundation.tenant_id', true);
  FOR index IN 1..cardinality(target_tenants) LOOP
    PERFORM set_config('foundation.tenant_id', target_tenants[index], true);
    IF EXISTS (
      SELECT 1 FROM foundation_identity.memberships
      WHERE tenant_id = target_tenants[index]
        AND membership_id = target_memberships[index]
    ) AND NOT EXISTS (
      SELECT 1 FROM foundation_identity.membership_org_units
      WHERE tenant_id = target_tenants[index]
        AND membership_id = target_memberships[index]
    ) THEN
      violation := true;
      EXIT;
    END IF;
  END LOOP;
  PERFORM set_config(
    'foundation.tenant_id',
    COALESCE(previous_tenant, ''),
    true
  );

  IF violation THEN
    RAISE EXCEPTION 'membership must reference at least one org unit'
      USING ERRCODE = '23514';
  END IF;
  RETURN NULL;
END
$fn$;

CREATE FUNCTION foundation_identity.serialize_membership_child_changes()
RETURNS trigger
LANGUAGE plpgsql
AS $fn$
BEGIN
  IF TG_OP = 'INSERT' THEN
    UPDATE foundation_identity.memberships
       SET state = state
     WHERE tenant_id = NEW.tenant_id
       AND membership_id = NEW.membership_id;
  ELSIF TG_OP = 'DELETE' THEN
    UPDATE foundation_identity.memberships
       SET state = state
     WHERE tenant_id = OLD.tenant_id
       AND membership_id = OLD.membership_id;
  ELSIF OLD.tenant_id = NEW.tenant_id
    AND OLD.membership_id = NEW.membership_id THEN
    UPDATE foundation_identity.memberships
       SET state = state
     WHERE tenant_id = NEW.tenant_id
       AND membership_id = NEW.membership_id;
  ELSIF OLD.tenant_id < NEW.tenant_id
    OR (OLD.tenant_id = NEW.tenant_id
      AND OLD.membership_id < NEW.membership_id) THEN
    UPDATE foundation_identity.memberships
       SET state = state
     WHERE tenant_id = OLD.tenant_id
       AND membership_id = OLD.membership_id;
    UPDATE foundation_identity.memberships
       SET state = state
     WHERE tenant_id = NEW.tenant_id
       AND membership_id = NEW.membership_id;
  ELSE
    UPDATE foundation_identity.memberships
       SET state = state
     WHERE tenant_id = NEW.tenant_id
       AND membership_id = NEW.membership_id;
    UPDATE foundation_identity.memberships
       SET state = state
     WHERE tenant_id = OLD.tenant_id
       AND membership_id = OLD.membership_id;
  END IF;
  RETURN NULL;
END
$fn$;

CREATE TRIGGER membership_org_units_serialize_changes
  AFTER INSERT OR UPDATE OR DELETE ON foundation_identity.membership_org_units
  FOR EACH ROW EXECUTE FUNCTION foundation_identity.serialize_membership_child_changes();

CREATE CONSTRAINT TRIGGER memberships_require_org_unit
  AFTER INSERT OR UPDATE ON foundation_identity.memberships
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION foundation_identity.assert_membership_has_org_units();

CREATE CONSTRAINT TRIGGER membership_org_units_not_empty
  AFTER INSERT OR UPDATE OR DELETE ON foundation_identity.membership_org_units
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION foundation_identity.assert_membership_has_org_units();

CREATE TABLE foundation_trust.trust_roots (
  trust_domain text NOT NULL CHECK (trust_domain ~ '^[a-z][a-z0-9_-]{0,127}$'),
  root_id text NOT NULL CHECK (root_id ~ '^[a-z][a-z0-9_-]{0,127}$'),
  root_revision numeric(20,0) NOT NULL CHECK (root_revision BETWEEN 0 AND 18446744073709551615),
  root_digest text NOT NULL CHECK (root_digest ~ '^sha256:[0-9a-f]{64}$'),
  usages text[] NOT NULL CHECK (
    cardinality(usages) > 0
    AND foundation_trust.text_array_unique(usages)
    AND usages <@ ARRAY['CONTENT','ATTESTATION','FENCE_ATTESTATION','WORKLOAD','ACTOR','APPROVAL','RESTORE']::text[]
  ),
  public_key_jwk jsonb NOT NULL CHECK (foundation_trust.is_ed25519_public_jwk(public_key_jwk)),
  not_before timestamptz NOT NULL,
  valid_until timestamptz NOT NULL,
  state text NOT NULL CHECK (state IN ('ACTIVE', 'RETIRING', 'REVOKED')),
  canonical_bytes bytea NOT NULL CHECK (octet_length(canonical_bytes) BETWEEN 2 AND 1048576),
  PRIMARY KEY (trust_domain, root_id),
  CHECK (valid_until > not_before)
);

CREATE TABLE foundation_trust.signing_keys (
  trust_domain text NOT NULL,
  kid text NOT NULL CHECK (kid ~ '^[a-z][a-z0-9_-]{0,127}$'),
  root_id text NOT NULL,
  issuer text NOT NULL CHECK (length(issuer) <= 2048 AND issuer ~ '^[A-Za-z][A-Za-z0-9+.-]*:[^[:space:]]+$'),
  usages text[] NOT NULL CHECK (
    cardinality(usages) > 0
    AND foundation_trust.text_array_unique(usages)
    AND usages <@ ARRAY['CONTENT','ATTESTATION','FENCE_ATTESTATION','WORKLOAD','ACTOR','APPROVAL','RESTORE']::text[]
  ),
  public_key_jwk jsonb NOT NULL CHECK (foundation_trust.is_ed25519_public_jwk(public_key_jwk)),
  not_before timestamptz NOT NULL,
  valid_until timestamptz NOT NULL,
  state text NOT NULL CHECK (state IN ('ACTIVE', 'RETIRING', 'REVOKED')),
  key_revision numeric(20,0) NOT NULL CHECK (key_revision BETWEEN 0 AND 18446744073709551615),
  canonical_bytes bytea NOT NULL CHECK (octet_length(canonical_bytes) BETWEEN 2 AND 1048576),
  PRIMARY KEY (trust_domain, kid),
  FOREIGN KEY (trust_domain, root_id) REFERENCES foundation_trust.trust_roots(trust_domain, root_id),
  CHECK (valid_until > not_before)
);

CREATE INDEX signing_keys_root_idx ON foundation_trust.signing_keys (trust_domain, root_id);

CREATE TABLE foundation_trust.issuer_trusts (
  trust_domain text NOT NULL CHECK (trust_domain ~ '^[a-z][a-z0-9_-]{0,127}$'),
  issuer text NOT NULL CHECK (length(issuer) <= 2048 AND issuer ~ '^[A-Za-z][A-Za-z0-9+.-]*:[^[:space:]]+$'),
  allowed_usages text[] NOT NULL CHECK (
    foundation_trust.text_array_unique(allowed_usages)
    AND allowed_usages <@ ARRAY['ACTOR_ASSERTION','WORKLOAD_ENVELOPE','APPROVAL_CALLBACK']::text[]
  ),
  allowed_actor_kinds text[] NOT NULL CHECK (
    foundation_trust.text_array_unique(allowed_actor_kinds)
    AND allowed_actor_kinds <@ ARRAY['CALLER_ONLY','END_USER']::text[]
  ),
  audiences text[] NOT NULL CHECK (
    foundation_trust.is_uri_array(audiences)
    AND foundation_trust.text_array_unique(audiences)
  ),
  state text NOT NULL CHECK (state IN ('ACTIVE', 'DISABLED', 'REVOKED')),
  not_before timestamptz NOT NULL,
  valid_until timestamptz NOT NULL,
  canonical_bytes bytea NOT NULL CHECK (octet_length(canonical_bytes) BETWEEN 2 AND 1048576),
  PRIMARY KEY (trust_domain, issuer),
  CHECK (valid_until > not_before)
);

CREATE TABLE foundation_trust.root_rotation_proofs (
  trust_domain text NOT NULL,
  old_root_id text NOT NULL,
  old_root_revision numeric(20,0) NOT NULL CHECK (old_root_revision BETWEEN 0 AND 18446744073709551615),
  old_root_digest text NOT NULL CHECK (old_root_digest ~ '^sha256:[0-9a-f]{64}$'),
  new_root_id text NOT NULL,
  new_root_revision numeric(20,0) NOT NULL CHECK (new_root_revision BETWEEN 0 AND 18446744073709551615),
  new_root_digest text NOT NULL CHECK (new_root_digest ~ '^sha256:[0-9a-f]{64}$'),
  new_root_possession_proof text NOT NULL CHECK (foundation_trust.is_compact_jws(new_root_possession_proof)),
  old_root_signature text NOT NULL CHECK (foundation_trust.is_compact_jws(old_root_signature)),
  rotation_digest text NOT NULL CHECK (rotation_digest ~ '^sha256:[0-9a-f]{64}$'),
  canonical_bytes bytea NOT NULL CHECK (octet_length(canonical_bytes) BETWEEN 2 AND 1048576),
  PRIMARY KEY (trust_domain, old_root_id, old_root_revision, new_root_id, new_root_revision),
  UNIQUE (trust_domain, new_root_id, new_root_revision),
  FOREIGN KEY (trust_domain, old_root_id) REFERENCES foundation_trust.trust_roots(trust_domain, root_id),
  FOREIGN KEY (trust_domain, new_root_id) REFERENCES foundation_trust.trust_roots(trust_domain, root_id),
  CHECK (new_root_revision > old_root_revision)
);

CREATE TABLE foundation_trust.trust_bundles (
  trust_domain text NOT NULL CHECK (trust_domain ~ '^[a-z][a-z0-9_-]{0,127}$'),
  trust_scope text NOT NULL CHECK (trust_scope IN ('GLOBAL', 'TENANT')),
  tenant_id text REFERENCES foundation_identity.tenants(tenant_id),
  scope_key text GENERATED ALWAYS AS (COALESCE(tenant_id, '')) STORED,
  trust_revision numeric(20,0) NOT NULL CHECK (trust_revision BETWEEN 0 AND 18446744073709551615),
  issued_at timestamptz NOT NULL,
  not_before timestamptz NOT NULL,
  valid_until timestamptz NOT NULL,
  max_stale_ms integer NOT NULL CHECK (max_stale_ms BETWEEN 0 AND 300000),
  content_digest text NOT NULL CHECK (content_digest ~ '^sha256:[0-9a-f]{64}$'),
  canonical_bytes bytea NOT NULL CHECK (octet_length(canonical_bytes) BETWEEN 2 AND 16777216),
  PRIMARY KEY (trust_domain, trust_scope, scope_key, trust_revision),
  UNIQUE (trust_domain, trust_scope, scope_key, trust_revision, content_digest),
  CHECK (
    (trust_scope = 'GLOBAL' AND tenant_id IS NULL)
    OR (trust_scope = 'TENANT' AND tenant_id IS NOT NULL)
  ),
  CHECK (not_before < valid_until)
);

CREATE TABLE foundation_trust.trust_heads (
  trust_domain text NOT NULL CHECK (trust_domain ~ '^[a-z][a-z0-9_-]{0,127}$'),
  trust_scope text NOT NULL CHECK (trust_scope IN ('GLOBAL', 'TENANT')),
  tenant_id text REFERENCES foundation_identity.tenants(tenant_id),
  scope_key text GENERATED ALWAYS AS (COALESCE(tenant_id, '')) STORED,
  trust_revision numeric(20,0) NOT NULL CHECK (trust_revision BETWEEN 0 AND 18446744073709551615),
  content_digest text NOT NULL CHECK (content_digest ~ '^sha256:[0-9a-f]{64}$'),
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (trust_domain, trust_scope, scope_key),
  FOREIGN KEY (trust_domain, trust_scope, scope_key, trust_revision, content_digest)
    REFERENCES foundation_trust.trust_bundles(trust_domain, trust_scope, scope_key, trust_revision, content_digest),
  CHECK (
    (trust_scope = 'GLOBAL' AND tenant_id IS NULL)
    OR (trust_scope = 'TENANT' AND tenant_id IS NOT NULL)
  )
);

CREATE FUNCTION foundation_trust.enforce_signing_key_root_usages()
RETURNS trigger
LANGUAGE plpgsql
AS $fn$
DECLARE
  root_usages text[];
BEGIN
  IF current_setting('transaction_isolation') IS DISTINCT FROM 'read committed' THEN
    RAISE EXCEPTION 'signing key mutations require READ COMMITTED isolation'
      USING ERRCODE = '40001';
  END IF;
  PERFORM pg_advisory_xact_lock(
    foundation_trust.root_usage_lock_key(NEW.trust_domain, NEW.root_id)
  );
  SELECT usages INTO root_usages
  FROM foundation_trust.trust_roots
  WHERE trust_domain = NEW.trust_domain AND root_id = NEW.root_id;
  IF root_usages IS NULL OR NOT (NEW.usages <@ root_usages) THEN
    RAISE EXCEPTION 'signing key usages exceed its root'
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$fn$;

CREATE TRIGGER signing_keys_root_usages
  BEFORE INSERT OR UPDATE ON foundation_trust.signing_keys
  FOR EACH ROW EXECUTE FUNCTION foundation_trust.enforce_signing_key_root_usages();

CREATE FUNCTION foundation_trust.enforce_trust_root_usage_update()
RETURNS trigger
LANGUAGE plpgsql
AS $fn$
BEGIN
  IF current_setting('transaction_isolation') IS DISTINCT FROM 'read committed' THEN
    RAISE EXCEPTION 'trust root usage mutations require READ COMMITTED isolation'
      USING ERRCODE = '40001';
  END IF;
  IF NEW.usages IS NOT DISTINCT FROM OLD.usages THEN
    RETURN NEW;
  END IF;
  PERFORM pg_advisory_xact_lock(
    foundation_trust.root_usage_lock_key(NEW.trust_domain, NEW.root_id)
  );
  IF EXISTS (
    SELECT 1
    FROM foundation_trust.signing_keys AS signing_key
    WHERE signing_key.trust_domain = NEW.trust_domain
      AND signing_key.root_id = NEW.root_id
      AND NOT (signing_key.usages <@ NEW.usages)
  ) THEN
    RAISE EXCEPTION 'trust root usages cannot exclude existing signing keys'
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$fn$;

CREATE TRIGGER trust_roots_usages_cover_keys
  BEFORE UPDATE OF usages ON foundation_trust.trust_roots
  FOR EACH ROW EXECUTE FUNCTION foundation_trust.enforce_trust_root_usage_update();

CREATE FUNCTION foundation_trust.enforce_trust_bundle_revision()
RETURNS trigger
LANGUAGE plpgsql
AS $fn$
DECLARE
  latest_revision numeric(20,0);
BEGIN
  IF current_setting('transaction_isolation') IS DISTINCT FROM 'read committed' THEN
    RAISE EXCEPTION 'trust bundle mutations require READ COMMITTED isolation'
      USING ERRCODE = '40001';
  END IF;
  PERFORM pg_advisory_xact_lock(
    foundation_trust.trust_scope_lock_key(
      NEW.trust_domain,
      NEW.trust_scope,
      NEW.tenant_id
    )
  );
  SELECT max(trust_revision)
    INTO latest_revision
  FROM foundation_trust.trust_bundles
  WHERE trust_domain = NEW.trust_domain
    AND trust_scope = NEW.trust_scope
    AND scope_key = COALESCE(NEW.tenant_id, '');
  IF latest_revision IS NOT NULL AND NEW.trust_revision < latest_revision THEN
    RAISE EXCEPTION 'trust bundle revision must exceed existing scope revisions'
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$fn$;

CREATE TRIGGER trust_bundles_revision_order
  BEFORE INSERT ON foundation_trust.trust_bundles
  FOR EACH ROW EXECUTE FUNCTION foundation_trust.enforce_trust_bundle_revision();

CREATE FUNCTION foundation_trust.enforce_trust_head_revision()
RETURNS trigger
LANGUAGE plpgsql
AS $fn$
DECLARE
  latest_revision numeric(20,0);
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'trust_heads rows are append-only and cannot be removed'
      USING ERRCODE = '55000';
  END IF;
  IF current_setting('transaction_isolation') IS DISTINCT FROM 'read committed' THEN
    RAISE EXCEPTION 'trust head mutations require READ COMMITTED isolation'
      USING ERRCODE = '40001';
  END IF;
  IF TG_OP = 'UPDATE' THEN
    IF NEW.trust_domain IS DISTINCT FROM OLD.trust_domain
       OR NEW.trust_scope IS DISTINCT FROM OLD.trust_scope
       OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id THEN
      RAISE EXCEPTION 'trust_heads scope columns are immutable'
        USING ERRCODE = '55000';
    END IF;
  END IF;

  PERFORM pg_advisory_xact_lock(
    foundation_trust.trust_scope_lock_key(
      NEW.trust_domain,
      NEW.trust_scope,
      NEW.tenant_id
    )
  );

  IF TG_OP = 'UPDATE' AND NEW.trust_revision <= OLD.trust_revision THEN
    RAISE EXCEPTION 'trust head revision must strictly increase'
      USING ERRCODE = '23514';
  END IF;

  SELECT max(trust_revision)
    INTO latest_revision
  FROM foundation_trust.trust_bundles
  WHERE trust_domain = NEW.trust_domain
    AND trust_scope = NEW.trust_scope
    AND scope_key = COALESCE(NEW.tenant_id, '');
  IF latest_revision IS NOT NULL AND NEW.trust_revision < latest_revision THEN
    RAISE EXCEPTION 'trust head must reference the latest scope revision'
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$fn$;

CREATE TRIGGER trust_heads_revision_order
  BEFORE INSERT OR UPDATE OR DELETE ON foundation_trust.trust_heads
  FOR EACH ROW EXECUTE FUNCTION foundation_trust.enforce_trust_head_revision();

CREATE FUNCTION foundation_trust.forbid_bundle_update()
RETURNS trigger
LANGUAGE plpgsql
AS $fn$
BEGIN
  RAISE EXCEPTION 'trust_bundles is append-only; publish the change at a higher revision'
    USING ERRCODE = '55000';
END
$fn$;

CREATE TRIGGER trust_bundles_immutable
  BEFORE UPDATE OR DELETE ON foundation_trust.trust_bundles
  FOR EACH ROW EXECUTE FUNCTION foundation_trust.forbid_bundle_update();

ALTER TABLE foundation_identity.tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.tenants FORCE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.identity_heads ENABLE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.identity_heads FORCE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.org_units ENABLE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.org_units FORCE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.user_principals ENABLE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.user_principals FORCE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.external_identity_mappings ENABLE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.external_identity_mappings FORCE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.memberships FORCE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.membership_org_units ENABLE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.membership_org_units FORCE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.callers ENABLE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.callers FORCE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.client_mappings ENABLE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.client_mappings FORCE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.workloads ENABLE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.workloads FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON foundation_identity.tenants
  USING (tenant_id = foundation_identity.current_tenant_id())
  WITH CHECK (tenant_id = foundation_identity.current_tenant_id());
CREATE POLICY tenant_isolation ON foundation_identity.identity_heads
  USING (tenant_id = foundation_identity.current_tenant_id())
  WITH CHECK (tenant_id = foundation_identity.current_tenant_id());
CREATE POLICY tenant_isolation ON foundation_identity.org_units
  USING (tenant_id = foundation_identity.current_tenant_id())
  WITH CHECK (tenant_id = foundation_identity.current_tenant_id());
CREATE POLICY tenant_isolation ON foundation_identity.user_principals
  USING (tenant_id = foundation_identity.current_tenant_id())
  WITH CHECK (tenant_id = foundation_identity.current_tenant_id());
CREATE POLICY tenant_isolation ON foundation_identity.external_identity_mappings
  USING (tenant_id = foundation_identity.current_tenant_id())
  WITH CHECK (tenant_id = foundation_identity.current_tenant_id());
CREATE POLICY tenant_isolation ON foundation_identity.memberships
  USING (tenant_id = foundation_identity.current_tenant_id())
  WITH CHECK (tenant_id = foundation_identity.current_tenant_id());
CREATE POLICY tenant_isolation ON foundation_identity.membership_org_units
  USING (tenant_id = foundation_identity.current_tenant_id())
  WITH CHECK (tenant_id = foundation_identity.current_tenant_id());
CREATE POLICY tenant_isolation ON foundation_identity.callers
  USING (tenant_id = foundation_identity.current_tenant_id())
  WITH CHECK (tenant_id = foundation_identity.current_tenant_id());
CREATE POLICY tenant_isolation ON foundation_identity.client_mappings
  USING (tenant_id = foundation_identity.current_tenant_id())
  WITH CHECK (tenant_id = foundation_identity.current_tenant_id());
CREATE POLICY tenant_isolation ON foundation_identity.workloads
  USING (tenant_id = foundation_identity.current_tenant_id())
  WITH CHECK (tenant_id = foundation_identity.current_tenant_id());

ALTER TABLE foundation_trust.trust_bundles ENABLE ROW LEVEL SECURITY;
ALTER TABLE foundation_trust.trust_bundles FORCE ROW LEVEL SECURITY;
ALTER TABLE foundation_trust.trust_heads ENABLE ROW LEVEL SECURITY;
ALTER TABLE foundation_trust.trust_heads FORCE ROW LEVEL SECURITY;

CREATE POLICY scope_visibility ON foundation_trust.trust_bundles
  USING (trust_scope = 'GLOBAL' OR tenant_id = foundation_identity.current_tenant_id())
  WITH CHECK (trust_scope = 'GLOBAL' OR tenant_id = foundation_identity.current_tenant_id());
CREATE POLICY scope_visibility ON foundation_trust.trust_heads
  USING (trust_scope = 'GLOBAL' OR tenant_id = foundation_identity.current_tenant_id())
  WITH CHECK (trust_scope = 'GLOBAL' OR tenant_id = foundation_identity.current_tenant_id());

REVOKE CREATE ON SCHEMA foundation_identity, foundation_trust, foundation_meta FROM PUBLIC;
GRANT USAGE ON SCHEMA foundation_identity, foundation_trust, foundation_meta TO foundation_core_app;
GRANT SELECT ON foundation_meta.schema_migrations TO foundation_core_app;

GRANT SELECT, INSERT, UPDATE ON foundation_identity.tenants TO foundation_core_app;
GRANT SELECT, INSERT, UPDATE ON foundation_identity.identity_heads TO foundation_core_app;
GRANT SELECT, INSERT, UPDATE ON foundation_identity.org_units TO foundation_core_app;
GRANT SELECT, INSERT, UPDATE ON foundation_identity.user_principals TO foundation_core_app;
GRANT SELECT, INSERT, UPDATE ON foundation_identity.external_identity_mappings TO foundation_core_app;
GRANT SELECT, INSERT, UPDATE ON foundation_identity.memberships TO foundation_core_app;
GRANT SELECT, INSERT, UPDATE ON foundation_identity.membership_org_units TO foundation_core_app;
GRANT SELECT, INSERT, UPDATE ON foundation_identity.callers TO foundation_core_app;
GRANT SELECT, INSERT, UPDATE ON foundation_identity.client_mappings TO foundation_core_app;
GRANT SELECT, INSERT, UPDATE ON foundation_identity.workloads TO foundation_core_app;

GRANT SELECT ON foundation_trust.trust_roots TO foundation_core_app;
GRANT SELECT ON foundation_trust.signing_keys TO foundation_core_app;
GRANT SELECT ON foundation_trust.issuer_trusts TO foundation_core_app;
GRANT SELECT ON foundation_trust.root_rotation_proofs TO foundation_core_app;
GRANT SELECT ON foundation_trust.trust_bundles TO foundation_core_app;
GRANT SELECT ON foundation_trust.trust_heads TO foundation_core_app;

REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA foundation_identity, foundation_trust FROM PUBLIC;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA foundation_identity TO foundation_core_app;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA foundation_trust TO foundation_core_app;
