-- Forward-only Portal session, login transaction, logout revocation retry and
-- persistent cross-instance replay storage for T10.
-- This migration only adds tables, indexes, trigger guards, policies and
-- minimal grants inside foundation_identity. It does not alter 0001-0004
-- objects, roles, data or policies, and it provides no downgrade path.

CREATE TABLE foundation_identity.sessions (
  tenant_id text NOT NULL REFERENCES foundation_identity.tenants(tenant_id),
  session_id text NOT NULL CHECK (session_id ~ '^[a-z][a-z0-9_-]{0,127}$'),
  user_id text NOT NULL CHECK (user_id ~ '^[a-z][a-z0-9_-]{0,127}$'),
  membership_id text NOT NULL CHECK (membership_id ~ '^[a-z][a-z0-9_-]{0,127}$'),
  caller_id text NOT NULL CHECK (caller_id ~ '^[a-z][a-z0-9_-]{0,127}$'),
  client_mapping_id text NOT NULL CHECK (client_mapping_id ~ '^[a-z][a-z0-9_-]{0,127}$'),
  session_epoch numeric(20,0) NOT NULL CHECK (session_epoch BETWEEN 1 AND 18446744073709551615),
  revision numeric(20,0) NOT NULL CHECK (revision BETWEEN 1 AND 18446744073709551615),
  state text NOT NULL CHECK (state IN ('ACTIVE', 'DISABLED', 'REVOKED')),
  not_before timestamptz NOT NULL,
  valid_until timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  revoked_at timestamptz,
  PRIMARY KEY (tenant_id, session_id),
  CHECK (valid_until > not_before),
  FOREIGN KEY (tenant_id, user_id)
    REFERENCES foundation_identity.user_principals (tenant_id, user_id),
  FOREIGN KEY (tenant_id, membership_id)
    REFERENCES foundation_identity.memberships (tenant_id, membership_id),
  FOREIGN KEY (tenant_id, caller_id)
    REFERENCES foundation_identity.callers (tenant_id, caller_id),
  FOREIGN KEY (tenant_id, client_mapping_id)
    REFERENCES foundation_identity.client_mappings (tenant_id, mapping_id)
);

CREATE INDEX sessions_tenant_state_idx
  ON foundation_identity.sessions (tenant_id, state, valid_until);

CREATE TABLE foundation_identity.portal_sessions (
  tenant_id text NOT NULL REFERENCES foundation_identity.tenants(tenant_id),
  session_id text NOT NULL,
  session_handle_digest text NOT NULL CHECK (session_handle_digest ~ '^sha256:[0-9a-f]{64}$'),
  csrf_token text NOT NULL CHECK (csrf_token ~ '^[A-Za-z0-9_-]{43}$'),
  issuer text NOT NULL CHECK (length(issuer) BETWEEN 1 AND 2048 AND issuer !~ '[[:cntrl:]]'),
  subject_digest text NOT NULL CHECK (subject_digest ~ '^sha256:[0-9a-f]{64}$'),
  client_id text NOT NULL CHECK (client_id ~ '^[a-z][a-z0-9_-]{0,127}$'),
  token_key_thumbprint text NOT NULL CHECK (token_key_thumbprint ~ '^[A-Za-z0-9_-]{43}$'),
  id_token text,
  access_token text,
  refresh_token text,
  access_token_expires_at timestamptz NOT NULL,
  refresh_token_expires_at timestamptz NOT NULL,
  identity_revision numeric(20,0) NOT NULL CHECK (identity_revision BETWEEN 0 AND 18446744073709551615),
  identity_epoch numeric(20,0) NOT NULL CHECK (identity_epoch BETWEEN 0 AND 18446744073709551615),
  session_epoch numeric(20,0) NOT NULL CHECK (session_epoch BETWEEN 1 AND 18446744073709551615),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  last_seen_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  expires_at timestamptz NOT NULL,
  state text NOT NULL CHECK (state IN ('ACTIVE', 'REVOKED')),
  revoked_at timestamptz,
  revocation_reason text CHECK (
    revocation_reason IS NULL OR revocation_reason ~ '^[A-Z][A-Z0-9_]{0,63}$'
  ),
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, session_handle_digest),
  UNIQUE (tenant_id, session_id),
  FOREIGN KEY (tenant_id, session_id)
    REFERENCES foundation_identity.sessions (tenant_id, session_id),
  CHECK (expires_at > created_at),
  CHECK (last_seen_at >= created_at),
  CHECK (state = 'ACTIVE' OR revoked_at IS NOT NULL)
);

CREATE INDEX portal_sessions_session_idx
  ON foundation_identity.portal_sessions (tenant_id, session_id);

CREATE TABLE foundation_identity.portal_login_transactions (
  tenant_id text NOT NULL REFERENCES foundation_identity.tenants(tenant_id),
  state_digest text NOT NULL CHECK (state_digest ~ '^sha256:[0-9a-f]{64}$'),
  login_handle_digest text NOT NULL CHECK (login_handle_digest ~ '^sha256:[0-9a-f]{64}$'),
  nonce_digest text NOT NULL CHECK (nonce_digest ~ '^sha256:[0-9a-f]{64}$'),
  code_verifier text NOT NULL CHECK (code_verifier ~ '^[A-Za-z0-9._~-]{43,128}$'),
  redirect_uri text NOT NULL CHECK (length(redirect_uri) BETWEEN 1 AND 2048 AND redirect_uri !~ '[[:cntrl:]]'),
  return_to text NOT NULL CHECK (
    length(return_to) BETWEEN 1 AND 2048
    AND left(return_to, 1) = '/'
    AND left(return_to, 2) <> '//'
    AND return_to !~ '[[:cntrl:]]'
    AND strpos(return_to, chr(92)) = 0
  ),
  issuer text NOT NULL CHECK (length(issuer) BETWEEN 1 AND 2048 AND issuer !~ '[[:cntrl:]]'),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  PRIMARY KEY (tenant_id, state_digest),
  CHECK (expires_at > created_at)
);

CREATE INDEX portal_login_transactions_expiry_idx
  ON foundation_identity.portal_login_transactions (tenant_id, expires_at);

CREATE TABLE foundation_identity.portal_session_revocations (
  tenant_id text NOT NULL REFERENCES foundation_identity.tenants(tenant_id),
  revocation_id text NOT NULL CHECK (revocation_id ~ '^rev_[0-9a-f]{32}$'),
  session_id text NOT NULL,
  reason_code text NOT NULL CHECK (reason_code IN ('SESSION_LOGOUT')),
  state text NOT NULL CHECK (state IN ('PENDING', 'DONE', 'FAILED')),
  attempts integer NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 100),
  next_attempt_at timestamptz NOT NULL,
  last_error_code text CHECK (
    last_error_code IS NULL OR last_error_code ~ '^[a-z][a-z0-9_]{0,63}$'
  ),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  completed_at timestamptz,
  PRIMARY KEY (tenant_id, revocation_id),
  UNIQUE (tenant_id, session_id, reason_code),
  FOREIGN KEY (tenant_id, session_id)
    REFERENCES foundation_identity.sessions (tenant_id, session_id),
  CHECK (state = 'PENDING' OR completed_at IS NOT NULL)
);

CREATE INDEX portal_session_revocations_pending_idx
  ON foundation_identity.portal_session_revocations
    (tenant_id, state, next_attempt_at, created_at);

CREATE TABLE foundation_identity.portal_replay_records (
  tenant_id text NOT NULL REFERENCES foundation_identity.tenants(tenant_id),
  namespace text NOT NULL CHECK (namespace ~ '^[a-z][a-z0-9_-]{0,127}$'),
  owner_key text NOT NULL CHECK (octet_length(owner_key) BETWEEN 1 AND 512),
  binding_digest text NOT NULL CHECK (binding_digest ~ '^sha256:[0-9a-f]{64}$'),
  retain_until timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, namespace, owner_key)
);

CREATE INDEX portal_replay_records_retain_idx
  ON foundation_identity.portal_replay_records (tenant_id, retain_until);

CREATE FUNCTION foundation_identity.enforce_session_invariants()
RETURNS trigger
LANGUAGE plpgsql
AS $fn$
BEGIN
  IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
     OR NEW.session_id IS DISTINCT FROM OLD.session_id
     OR NEW.user_id IS DISTINCT FROM OLD.user_id
     OR NEW.membership_id IS DISTINCT FROM OLD.membership_id
     OR NEW.caller_id IS DISTINCT FROM OLD.caller_id
     OR NEW.client_mapping_id IS DISTINCT FROM OLD.client_mapping_id
     OR NEW.not_before IS DISTINCT FROM OLD.not_before
     OR NEW.valid_until IS DISTINCT FROM OLD.valid_until
     OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
    RAISE EXCEPTION 'session binding columns are immutable'
      USING ERRCODE = '55000';
  END IF;
  IF OLD.state = 'REVOKED' THEN
    RAISE EXCEPTION 'revoked session rows are terminal'
      USING ERRCODE = '55000';
  END IF;
  IF NEW.state = 'ACTIVE' THEN
    IF OLD.state <> 'ACTIVE'
       OR NEW.session_epoch <> OLD.session_epoch
       OR NEW.revision <> OLD.revision THEN
      RAISE EXCEPTION 'session activation and revision drift are forbidden'
        USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
  END IF;
  IF NEW.state = OLD.state THEN
    IF NEW.session_epoch <> OLD.session_epoch OR NEW.revision <> OLD.revision THEN
      RAISE EXCEPTION 'session epoch and revision advance only on revocation'
        USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
  END IF;
  IF OLD.state = 'ACTIVE' AND NEW.state IN ('DISABLED', 'REVOKED') THEN
    IF NEW.session_epoch <> OLD.session_epoch + 1 OR NEW.revision <= OLD.revision THEN
      RAISE EXCEPTION 'session revocation requires epoch increment and revision advance'
        USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
  END IF;
  IF OLD.state = 'DISABLED' AND NEW.state = 'REVOKED' THEN
    IF NEW.session_epoch <> OLD.session_epoch + 1 OR NEW.revision <= OLD.revision THEN
      RAISE EXCEPTION 'session revocation requires epoch increment and revision advance'
        USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'session state transition is forbidden'
    USING ERRCODE = '23514';
END
$fn$;

CREATE TRIGGER sessions_update_guard
  BEFORE UPDATE ON foundation_identity.sessions
  FOR EACH ROW EXECUTE FUNCTION foundation_identity.enforce_session_invariants();

CREATE FUNCTION foundation_identity.enforce_portal_session_invariants()
RETURNS trigger
LANGUAGE plpgsql
AS $fn$
BEGIN
  IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
     OR NEW.session_id IS DISTINCT FROM OLD.session_id
     OR NEW.session_handle_digest IS DISTINCT FROM OLD.session_handle_digest
     OR NEW.csrf_token IS DISTINCT FROM OLD.csrf_token
     OR NEW.issuer IS DISTINCT FROM OLD.issuer
     OR NEW.subject_digest IS DISTINCT FROM OLD.subject_digest
     OR NEW.client_id IS DISTINCT FROM OLD.client_id
     OR NEW.token_key_thumbprint IS DISTINCT FROM OLD.token_key_thumbprint
     OR NEW.identity_epoch IS DISTINCT FROM OLD.identity_epoch
     OR NEW.session_epoch IS DISTINCT FROM OLD.session_epoch
     OR NEW.created_at IS DISTINCT FROM OLD.created_at
     OR NEW.expires_at IS DISTINCT FROM OLD.expires_at THEN
    RAISE EXCEPTION 'portal session binding columns are immutable'
      USING ERRCODE = '55000';
  END IF;
  IF OLD.state = 'REVOKED' THEN
    IF NEW.state <> 'REVOKED'
       OR NEW.revoked_at IS DISTINCT FROM OLD.revoked_at
       OR NEW.revocation_reason IS DISTINCT FROM OLD.revocation_reason THEN
      RAISE EXCEPTION 'revoked portal session rows are terminal'
        USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
  END IF;
  IF NEW.state = 'ACTIVE' AND NEW.revoked_at IS NOT NULL THEN
    RAISE EXCEPTION 'active portal session cannot carry revoked_at'
      USING ERRCODE = '23514';
  END IF;
  IF NEW.state = 'REVOKED' AND NEW.revoked_at IS NULL THEN
    RAISE EXCEPTION 'revoked portal session requires revoked_at'
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$fn$;

CREATE TRIGGER portal_sessions_update_guard
  BEFORE UPDATE ON foundation_identity.portal_sessions
  FOR EACH ROW EXECUTE FUNCTION foundation_identity.enforce_portal_session_invariants();

CREATE FUNCTION foundation_identity.enforce_portal_login_transaction_invariants()
RETURNS trigger
LANGUAGE plpgsql
AS $fn$
BEGIN
  IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
     OR NEW.state_digest IS DISTINCT FROM OLD.state_digest
     OR NEW.login_handle_digest IS DISTINCT FROM OLD.login_handle_digest
     OR NEW.nonce_digest IS DISTINCT FROM OLD.nonce_digest
     OR NEW.code_verifier IS DISTINCT FROM OLD.code_verifier
     OR NEW.redirect_uri IS DISTINCT FROM OLD.redirect_uri
     OR NEW.return_to IS DISTINCT FROM OLD.return_to
     OR NEW.issuer IS DISTINCT FROM OLD.issuer
     OR NEW.created_at IS DISTINCT FROM OLD.created_at
     OR NEW.expires_at IS DISTINCT FROM OLD.expires_at THEN
    RAISE EXCEPTION 'portal login transaction bindings are immutable'
      USING ERRCODE = '55000';
  END IF;
  IF OLD.consumed_at IS NOT NULL THEN
    RAISE EXCEPTION 'portal login transactions are single-use'
      USING ERRCODE = '55000';
  END IF;
  RETURN NEW;
END
$fn$;

CREATE TRIGGER portal_login_transactions_update_guard
  BEFORE UPDATE ON foundation_identity.portal_login_transactions
  FOR EACH ROW EXECUTE FUNCTION foundation_identity.enforce_portal_login_transaction_invariants();

CREATE FUNCTION foundation_identity.enforce_portal_session_revocation_invariants()
RETURNS trigger
LANGUAGE plpgsql
AS $fn$
BEGIN
  IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
     OR NEW.revocation_id IS DISTINCT FROM OLD.revocation_id
     OR NEW.session_id IS DISTINCT FROM OLD.session_id
     OR NEW.reason_code IS DISTINCT FROM OLD.reason_code
     OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
    RAISE EXCEPTION 'portal session revocation bindings are immutable'
      USING ERRCODE = '55000';
  END IF;
  IF OLD.state <> 'PENDING' THEN
    RAISE EXCEPTION 'terminal portal session revocations are immutable'
      USING ERRCODE = '55000';
  END IF;
  IF NEW.attempts < OLD.attempts THEN
    RAISE EXCEPTION 'portal session revocation attempts cannot regress'
      USING ERRCODE = '23514';
  END IF;
  IF NEW.state IN ('DONE', 'FAILED') AND NEW.completed_at IS NULL THEN
    RAISE EXCEPTION 'terminal portal session revocation requires completed_at'
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$fn$;

CREATE TRIGGER portal_session_revocations_update_guard
  BEFORE UPDATE ON foundation_identity.portal_session_revocations
  FOR EACH ROW EXECUTE FUNCTION foundation_identity.enforce_portal_session_revocation_invariants();

CREATE FUNCTION foundation_identity.enforce_portal_replay_record_invariants()
RETURNS trigger
LANGUAGE plpgsql
AS $fn$
BEGIN
  IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
     OR NEW.namespace IS DISTINCT FROM OLD.namespace
     OR NEW.owner_key IS DISTINCT FROM OLD.owner_key THEN
    RAISE EXCEPTION 'portal replay record identity columns are immutable'
      USING ERRCODE = '55000';
  END IF;
  IF NEW.retain_until <= OLD.retain_until THEN
    RAISE EXCEPTION 'portal replay record retention must advance on replacement'
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$fn$;

CREATE TRIGGER portal_replay_records_update_guard
  BEFORE UPDATE ON foundation_identity.portal_replay_records
  FOR EACH ROW EXECUTE FUNCTION foundation_identity.enforce_portal_replay_record_invariants();

CREATE FUNCTION foundation_identity.forbid_portal_record_delete()
RETURNS trigger
LANGUAGE plpgsql
AS $fn$
BEGIN
  RAISE EXCEPTION 'portal records are durable and cannot be removed'
    USING ERRCODE = '55000';
END
$fn$;

CREATE TRIGGER sessions_delete_guard
  BEFORE DELETE ON foundation_identity.sessions
  FOR EACH ROW EXECUTE FUNCTION foundation_identity.forbid_portal_record_delete();

CREATE TRIGGER portal_sessions_delete_guard
  BEFORE DELETE ON foundation_identity.portal_sessions
  FOR EACH ROW EXECUTE FUNCTION foundation_identity.forbid_portal_record_delete();

CREATE TRIGGER portal_login_transactions_delete_guard
  BEFORE DELETE ON foundation_identity.portal_login_transactions
  FOR EACH ROW EXECUTE FUNCTION foundation_identity.forbid_portal_record_delete();

CREATE TRIGGER portal_session_revocations_delete_guard
  BEFORE DELETE ON foundation_identity.portal_session_revocations
  FOR EACH ROW EXECUTE FUNCTION foundation_identity.forbid_portal_record_delete();

CREATE TRIGGER portal_replay_records_delete_guard
  BEFORE DELETE ON foundation_identity.portal_replay_records
  FOR EACH ROW EXECUTE FUNCTION foundation_identity.forbid_portal_record_delete();

ALTER TABLE foundation_identity.sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.sessions FORCE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.portal_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.portal_sessions FORCE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.portal_login_transactions ENABLE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.portal_login_transactions FORCE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.portal_session_revocations ENABLE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.portal_session_revocations FORCE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.portal_replay_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE foundation_identity.portal_replay_records FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON foundation_identity.sessions
  USING (tenant_id = foundation_identity.current_tenant_id())
  WITH CHECK (tenant_id = foundation_identity.current_tenant_id());
CREATE POLICY tenant_isolation ON foundation_identity.portal_sessions
  USING (tenant_id = foundation_identity.current_tenant_id())
  WITH CHECK (tenant_id = foundation_identity.current_tenant_id());
CREATE POLICY tenant_isolation ON foundation_identity.portal_login_transactions
  USING (tenant_id = foundation_identity.current_tenant_id())
  WITH CHECK (tenant_id = foundation_identity.current_tenant_id());
CREATE POLICY tenant_isolation ON foundation_identity.portal_session_revocations
  USING (tenant_id = foundation_identity.current_tenant_id())
  WITH CHECK (tenant_id = foundation_identity.current_tenant_id());
CREATE POLICY tenant_isolation ON foundation_identity.portal_replay_records
  USING (tenant_id = foundation_identity.current_tenant_id())
  WITH CHECK (tenant_id = foundation_identity.current_tenant_id());

GRANT SELECT, INSERT, UPDATE ON foundation_identity.sessions TO foundation_core_app;
GRANT SELECT, INSERT, UPDATE ON foundation_identity.portal_sessions TO foundation_core_app;
GRANT SELECT, INSERT, UPDATE ON foundation_identity.portal_login_transactions TO foundation_core_app;
GRANT SELECT, INSERT, UPDATE ON foundation_identity.portal_session_revocations TO foundation_core_app;
GRANT SELECT, INSERT, UPDATE ON foundation_identity.portal_replay_records TO foundation_core_app;

REVOKE EXECUTE ON FUNCTION foundation_identity.enforce_session_invariants() FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION foundation_identity.enforce_portal_session_invariants() FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION foundation_identity.enforce_portal_login_transaction_invariants() FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION foundation_identity.enforce_portal_session_revocation_invariants() FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION foundation_identity.enforce_portal_replay_record_invariants() FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION foundation_identity.forbid_portal_record_delete() FROM PUBLIC;

GRANT EXECUTE ON FUNCTION foundation_identity.enforce_session_invariants()
  TO foundation_core_app;
GRANT EXECUTE ON FUNCTION foundation_identity.enforce_portal_session_invariants()
  TO foundation_core_app;
GRANT EXECUTE ON FUNCTION foundation_identity.enforce_portal_login_transaction_invariants()
  TO foundation_core_app;
GRANT EXECUTE ON FUNCTION foundation_identity.enforce_portal_session_revocation_invariants()
  TO foundation_core_app;
GRANT EXECUTE ON FUNCTION foundation_identity.enforce_portal_replay_record_invariants()
  TO foundation_core_app;
GRANT EXECUTE ON FUNCTION foundation_identity.forbid_portal_record_delete()
  TO foundation_core_app;
