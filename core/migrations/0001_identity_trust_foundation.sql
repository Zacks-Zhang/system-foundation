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
     AND cardinality(items) = cardinality(ARRAY(SELECT DISTINCT item FROM unnest(items) AS item))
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
  IF value->>'kty' <> 'OKP' OR value->>'crv' <> 'Ed25519' THEN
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
  target_tenant text;
  target_membership text;
BEGIN
  IF TG_OP = 'DELETE' THEN
    target_tenant := OLD.tenant_id;
    target_membership := OLD.membership_id;
  ELSE
    target_tenant := NEW.tenant_id;
    target_membership := NEW.membership_id;
  END IF;
  IF EXISTS (
    SELECT 1 FROM foundation_identity.memberships
    WHERE tenant_id = target_tenant AND membership_id = target_membership
  ) AND NOT EXISTS (
    SELECT 1 FROM foundation_identity.membership_org_units
    WHERE tenant_id = target_tenant AND membership_id = target_membership
  ) THEN
    RAISE EXCEPTION 'membership must reference at least one org unit'
      USING ERRCODE = '23514';
  END IF;
  RETURN NULL;
END
$fn$;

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
    cardinality(audiences) > 0 AND foundation_trust.text_array_unique(audiences)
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
  CHECK (not_before <= issued_at AND issued_at < valid_until)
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

GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA foundation_identity TO foundation_core_app;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA foundation_trust TO foundation_core_app;
