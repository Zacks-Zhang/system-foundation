#!/usr/bin/env bash
set -Eeuo pipefail

for required_name in \
  FOUNDATION_CORE_MIGRATOR_PASSWORD \
  FOUNDATION_CORE_APP_PASSWORD \
  FOUNDATION_CORE_TRUST_PUBLISHER_PASSWORD \
  FOUNDATION_KEYCLOAK_DB_PASSWORD; do
  if [[ -z "${!required_name:-}" ]]; then
    printf 'missing required database initialization variable: %s\n' "$required_name" >&2
    exit 1
  fi
done

psql \
  --no-psqlrc \
  --set ON_ERROR_STOP=1 \
  --username "$POSTGRES_USER" \
  --dbname postgres \
  --set migrator_password="$FOUNDATION_CORE_MIGRATOR_PASSWORD" \
  --set app_password="$FOUNDATION_CORE_APP_PASSWORD" \
  --set publisher_password="$FOUNDATION_CORE_TRUST_PUBLISHER_PASSWORD" \
  --set keycloak_password="$FOUNDATION_KEYCLOAK_DB_PASSWORD" <<'SQL'
SELECT format(
  'CREATE ROLE foundation_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD %L',
  :'migrator_password'
)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'foundation_migrator') \gexec
ALTER ROLE foundation_migrator WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS
  PASSWORD :'migrator_password';

SELECT format(
  'CREATE ROLE foundation_core_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD %L',
  :'app_password'
)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'foundation_core_app') \gexec
ALTER ROLE foundation_core_app WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS
  PASSWORD :'app_password';

SELECT format(
  'CREATE ROLE foundation_trust_publisher LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD %L',
  :'publisher_password'
)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'foundation_trust_publisher') \gexec
ALTER ROLE foundation_trust_publisher WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS
  PASSWORD :'publisher_password';

SELECT format(
  'CREATE ROLE foundation_keycloak LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD %L',
  :'keycloak_password'
)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'foundation_keycloak') \gexec
ALTER ROLE foundation_keycloak WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS
  PASSWORD :'keycloak_password';

SELECT 'CREATE DATABASE foundation_core OWNER foundation_migrator ENCODING ''UTF8'''
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'foundation_core') \gexec
ALTER DATABASE foundation_core OWNER TO foundation_migrator;
REVOKE ALL ON DATABASE foundation_core FROM PUBLIC;
REVOKE ALL ON DATABASE foundation_core FROM foundation_core_app;
REVOKE ALL ON DATABASE foundation_core FROM foundation_trust_publisher;
REVOKE ALL ON DATABASE foundation_core FROM foundation_keycloak;
GRANT CONNECT ON DATABASE foundation_core TO foundation_core_app;
GRANT CONNECT ON DATABASE foundation_core TO foundation_trust_publisher;

SELECT 'CREATE DATABASE foundation_keycloak OWNER foundation_keycloak ENCODING ''UTF8'''
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'foundation_keycloak') \gexec
ALTER DATABASE foundation_keycloak OWNER TO foundation_keycloak;
REVOKE ALL ON DATABASE foundation_keycloak FROM PUBLIC;
REVOKE ALL ON DATABASE foundation_keycloak FROM foundation_core_app;
REVOKE ALL ON DATABASE foundation_keycloak FROM foundation_trust_publisher;
REVOKE ALL ON DATABASE foundation_keycloak FROM foundation_migrator;
GRANT CONNECT, TEMP ON DATABASE foundation_keycloak TO foundation_keycloak;
SQL
