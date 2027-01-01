#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Official postgres image init hook: apply default and Mode B grants, create the
# default and full scanner logins, and profile-specific fixtures.
set -eu

: "${ROAGUARD_SCAN_PASSWORD:?ROAGUARD_SCAN_PASSWORD is required}"
: "${POSTGRES_PASSWORD:?POSTGRES_PASSWORD is required}"
: "${HARNESS_PROFILE:?HARNESS_PROFILE is required}"

case "$ROAGUARD_SCAN_PASSWORD" in
  *[!A-Za-z0-9_-]*)
    echo "ROAGUARD_SCAN_PASSWORD must contain only letters, digits, '_' or '-'" >&2
    exit 1
    ;;
esac

case "$HARNESS_PROFILE" in
  postgres15-hardened|postgres15-weak|postgres17-hardened|postgres17-weak|postgres18-hardened|postgres18-weak)
    ;;
  *)
    echo "unknown HARNESS_PROFILE: $HARNESS_PROFILE" >&2
    exit 1
    ;;
esac

run_psql() {
  PGHOST= PGHOSTADDR= psql -v ON_ERROR_STOP=1 --no-password \
    --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" "$@"
}

# Default zero-DDL scanner grants, then the opt-in Mode B helper. The full
# scanner login inherits the documented default and helper grants from
# roaguard_scan.
run_psql -f /grants/postgresql-default.sql
run_psql -f /grants/postgresql-full-auth-state.sql

case "$HARNESS_PROFILE" in
  *-hardened)
    run_psql -v scan_password="$ROAGUARD_SCAN_PASSWORD" <<'SQL'
SET password_encryption = 'scram-sha-256';
ALTER ROLE roaguard_scan PASSWORD :'scan_password';
CREATE ROLE roaguard_scan_full LOGIN IN ROLE roaguard_scan CONNECTION LIMIT 2;
ALTER ROLE roaguard_scan_full PASSWORD :'scan_password';
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE CONNECT ON DATABASE postgres FROM PUBLIC;
GRANT CONNECT ON DATABASE postgres TO roaguard_scan, roaguard_scan_full;
CREATE EXTENSION IF NOT EXISTS pgaudit;
ALTER SYSTEM SET pgaudit.log = 'ddl, role';
SQL
    ;;
  *-weak)
    run_psql -v scan_password="$ROAGUARD_SCAN_PASSWORD" <<'SQL'
SET password_encryption = 'md5';
ALTER ROLE roaguard_scan PASSWORD :'scan_password';
CREATE ROLE roaguard_scan_full LOGIN IN ROLE roaguard_scan CONNECTION LIMIT 2;
ALTER ROLE roaguard_scan_full PASSWORD :'scan_password';
CREATE ROLE weak_md5 LOGIN PASSWORD :'scan_password';
CREATE ROLE weak_nopass LOGIN;
CREATE ROLE weak_super LOGIN SUPERUSER PASSWORD :'scan_password';
CREATE ROLE weak_privileged LOGIN CREATEDB CREATEROLE REPLICATION BYPASSRLS PASSWORD :'scan_password';
CREATE ROLE weak_file LOGIN PASSWORD :'scan_password';
GRANT pg_read_server_files TO weak_file;
GRANT CREATE ON SCHEMA public TO PUBLIC;
GRANT CONNECT ON DATABASE postgres TO PUBLIC;
CREATE FUNCTION public.weak_definer() RETURNS integer LANGUAGE sql SECURITY DEFINER AS 'SELECT 1';
CREATE PROCEDURAL LANGUAGE weak_pl HANDLER plpgsql_call_handler INLINE plpgsql_inline_handler VALIDATOR plpgsql_validator;
SQL
    ;;
esac
