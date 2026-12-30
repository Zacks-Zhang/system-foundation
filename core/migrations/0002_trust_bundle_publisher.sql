-- Forward-only trust publisher role and database invariants for T09.
-- The login role and its password are supplied by deployment bootstrap.
-- This migration stores no credentials, creates no bootstrap-pin authority
-- table, and provides no destructive downgrade.

GRANT USAGE ON SCHEMA foundation_identity, foundation_trust
  TO foundation_trust_publisher;

GRANT SELECT, INSERT, UPDATE ON foundation_trust.trust_roots
  TO foundation_trust_publisher;
GRANT SELECT, INSERT, UPDATE ON foundation_trust.signing_keys
  TO foundation_trust_publisher;
GRANT SELECT, INSERT, UPDATE ON foundation_trust.issuer_trusts
  TO foundation_trust_publisher;
GRANT SELECT, INSERT ON foundation_trust.root_rotation_proofs
  TO foundation_trust_publisher;
GRANT SELECT, INSERT ON foundation_trust.trust_bundles
  TO foundation_trust_publisher;
GRANT SELECT, INSERT, UPDATE ON foundation_trust.trust_heads
  TO foundation_trust_publisher;

CREATE FUNCTION foundation_trust.guard_trust_root_update()
RETURNS trigger
LANGUAGE plpgsql
AS $fn$
BEGIN
  IF NEW.trust_domain IS DISTINCT FROM OLD.trust_domain
     OR NEW.root_id IS DISTINCT FROM OLD.root_id THEN
    RAISE EXCEPTION 'trust root identity columns are immutable'
      USING ERRCODE = '55000';
  END IF;
  IF NEW.public_key_jwk IS DISTINCT FROM OLD.public_key_jwk THEN
    RAISE EXCEPTION 'trust root public key cannot be replaced in place'
      USING ERRCODE = '55000';
  END IF;
  IF OLD.state = 'REVOKED' AND (
       NEW.root_revision IS DISTINCT FROM OLD.root_revision
       OR NEW.root_digest IS DISTINCT FROM OLD.root_digest
       OR NEW.usages IS DISTINCT FROM OLD.usages
       OR NEW.not_before IS DISTINCT FROM OLD.not_before
       OR NEW.valid_until IS DISTINCT FROM OLD.valid_until
       OR NEW.state IS DISTINCT FROM OLD.state
       OR NEW.canonical_bytes IS DISTINCT FROM OLD.canonical_bytes
     ) THEN
    RAISE EXCEPTION 'REVOKED trust root is terminal and immutable'
      USING ERRCODE = '23514';
  END IF;
  IF NEW.root_revision < OLD.root_revision THEN
    RAISE EXCEPTION 'trust root revision cannot move backwards'
      USING ERRCODE = '23514';
  END IF;
  IF NEW.root_revision = OLD.root_revision AND (
       NEW.root_digest IS DISTINCT FROM OLD.root_digest
       OR NEW.usages IS DISTINCT FROM OLD.usages
       OR NEW.not_before IS DISTINCT FROM OLD.not_before
       OR NEW.valid_until IS DISTINCT FROM OLD.valid_until
       OR NEW.state IS DISTINCT FROM OLD.state
       OR NEW.canonical_bytes IS DISTINCT FROM OLD.canonical_bytes
     ) THEN
    RAISE EXCEPTION 'trust root metadata changes require a higher root_revision'
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$fn$;

CREATE TRIGGER trust_roots_update_guard
  BEFORE UPDATE ON foundation_trust.trust_roots
  FOR EACH ROW EXECUTE FUNCTION foundation_trust.guard_trust_root_update();

CREATE FUNCTION foundation_trust.guard_signing_key_update()
RETURNS trigger
LANGUAGE plpgsql
AS $fn$
BEGIN
  IF NEW.trust_domain IS DISTINCT FROM OLD.trust_domain
     OR NEW.kid IS DISTINCT FROM OLD.kid
     OR NEW.root_id IS DISTINCT FROM OLD.root_id
     OR NEW.issuer IS DISTINCT FROM OLD.issuer THEN
    RAISE EXCEPTION 'signing key identity columns are immutable'
      USING ERRCODE = '55000';
  END IF;
  IF NEW.public_key_jwk IS DISTINCT FROM OLD.public_key_jwk THEN
    RAISE EXCEPTION 'signing key public key cannot be replaced in place'
      USING ERRCODE = '55000';
  END IF;
  IF OLD.state = 'REVOKED' AND (
       NEW.key_revision IS DISTINCT FROM OLD.key_revision
       OR NEW.usages IS DISTINCT FROM OLD.usages
       OR NEW.not_before IS DISTINCT FROM OLD.not_before
       OR NEW.valid_until IS DISTINCT FROM OLD.valid_until
       OR NEW.state IS DISTINCT FROM OLD.state
       OR NEW.canonical_bytes IS DISTINCT FROM OLD.canonical_bytes
     ) THEN
    RAISE EXCEPTION 'REVOKED signing key is terminal and immutable'
      USING ERRCODE = '23514';
  END IF;
  IF NEW.key_revision < OLD.key_revision THEN
    RAISE EXCEPTION 'signing key revision cannot move backwards'
      USING ERRCODE = '23514';
  END IF;
  IF NEW.key_revision = OLD.key_revision AND (
       NEW.usages IS DISTINCT FROM OLD.usages
       OR NEW.not_before IS DISTINCT FROM OLD.not_before
       OR NEW.valid_until IS DISTINCT FROM OLD.valid_until
       OR NEW.state IS DISTINCT FROM OLD.state
       OR NEW.canonical_bytes IS DISTINCT FROM OLD.canonical_bytes
     ) THEN
    RAISE EXCEPTION 'signing key metadata changes require a higher key_revision'
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$fn$;

-- PostgreSQL orders same-event triggers by name. This guard must run before
-- signing_keys_root_usages so immutable key identity/public material failures
-- retain their 55000 classification instead of being reported as usage errors.
CREATE TRIGGER a_signing_keys_update_guard
  BEFORE UPDATE ON foundation_trust.signing_keys
  FOR EACH ROW EXECUTE FUNCTION foundation_trust.guard_signing_key_update();

CREATE FUNCTION foundation_trust.guard_issuer_trust_update()
RETURNS trigger
LANGUAGE plpgsql
AS $fn$
BEGIN
  IF NEW.trust_domain IS DISTINCT FROM OLD.trust_domain
     OR NEW.issuer IS DISTINCT FROM OLD.issuer THEN
    RAISE EXCEPTION 'issuer trust identity columns are immutable'
      USING ERRCODE = '55000';
  END IF;
  IF OLD.state = 'REVOKED' AND (
       NEW.allowed_usages IS DISTINCT FROM OLD.allowed_usages
       OR NEW.allowed_actor_kinds IS DISTINCT FROM OLD.allowed_actor_kinds
       OR NEW.audiences IS DISTINCT FROM OLD.audiences
       OR NEW.state IS DISTINCT FROM OLD.state
       OR NEW.not_before IS DISTINCT FROM OLD.not_before
       OR NEW.valid_until IS DISTINCT FROM OLD.valid_until
       OR NEW.canonical_bytes IS DISTINCT FROM OLD.canonical_bytes
     ) THEN
    RAISE EXCEPTION 'REVOKED issuer trust is terminal and immutable'
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$fn$;

CREATE TRIGGER issuer_trusts_update_guard
  BEFORE UPDATE ON foundation_trust.issuer_trusts
  FOR EACH ROW EXECUTE FUNCTION foundation_trust.guard_issuer_trust_update();

CREATE FUNCTION foundation_trust.forbid_trust_fact_delete()
RETURNS trigger
LANGUAGE plpgsql
AS $fn$
BEGIN
  RAISE EXCEPTION '% trust facts are append-only and cannot be deleted', TG_TABLE_NAME
    USING ERRCODE = '55000';
END
$fn$;

CREATE TRIGGER trust_roots_delete_guard
  BEFORE DELETE ON foundation_trust.trust_roots
  FOR EACH ROW EXECUTE FUNCTION foundation_trust.forbid_trust_fact_delete();

CREATE TRIGGER signing_keys_delete_guard
  BEFORE DELETE ON foundation_trust.signing_keys
  FOR EACH ROW EXECUTE FUNCTION foundation_trust.forbid_trust_fact_delete();

CREATE TRIGGER issuer_trusts_delete_guard
  BEFORE DELETE ON foundation_trust.issuer_trusts
  FOR EACH ROW EXECUTE FUNCTION foundation_trust.forbid_trust_fact_delete();

CREATE FUNCTION foundation_trust.forbid_rotation_proof_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $fn$
BEGIN
  RAISE EXCEPTION 'root_rotation_proofs is append-only and cannot be changed or removed'
    USING ERRCODE = '55000';
END
$fn$;

CREATE TRIGGER root_rotation_proofs_immutable
  BEFORE UPDATE OR DELETE ON foundation_trust.root_rotation_proofs
  FOR EACH ROW EXECUTE FUNCTION foundation_trust.forbid_rotation_proof_mutation();

-- New functions default to PUBLIC EXECUTE in PostgreSQL. Revoke that default,
-- then grant only the existing validation/lock helpers needed by publisher
-- DML and the single identity helper used by tenant-scoped trust RLS.
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA foundation_trust FROM PUBLIC;
GRANT EXECUTE ON FUNCTION foundation_trust.text_array_unique(text[])
  TO foundation_trust_publisher;
GRANT EXECUTE ON FUNCTION foundation_trust.is_uri_array(text[])
  TO foundation_trust_publisher;
GRANT EXECUTE ON FUNCTION foundation_trust.root_usage_lock_key(text, text)
  TO foundation_trust_publisher;
GRANT EXECUTE ON FUNCTION foundation_trust.trust_scope_lock_key(text, text, text)
  TO foundation_trust_publisher;
GRANT EXECUTE ON FUNCTION foundation_trust.is_ed25519_public_jwk(jsonb)
  TO foundation_trust_publisher;
GRANT EXECUTE ON FUNCTION foundation_trust.is_compact_jws(text)
  TO foundation_trust_publisher;
GRANT EXECUTE ON FUNCTION foundation_identity.current_tenant_id()
  TO foundation_trust_publisher;
