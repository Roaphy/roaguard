-- SPDX-License-Identifier: Apache-2.0
-- roaguard DEFAULT (zero-DDL) least-privilege scanner role for PostgreSQL 15-19
--
-- Security model:
--   - Creates NO schemas, views, or functions in any database.
--   - Does NOT grant access to pg_authid (pg_roles masks rolpassword as
--     '********'). Checks requiring password-hash state (RG-PG-AUTH-002 and
--     RG-PG-AUTH-003) deterministically return MANUAL in default mode.
--     Use grants/postgresql-full-auth-state.sql (opt-in Mode B) in production
--     to automate those checks without exposing password hashes.
--   - Deliberately does NOT grant: pg_monitor, pg_read_all_data,
--     pg_execute_server_program, pg_read_server_files, pg_write_server_files,
--     or pg_stat_scan_tables.
--   - Run as a superuser once per cluster. Set the password interactively via
--     `\password roaguard_scan` in psql, or configure client-certificate auth.

CREATE ROLE roaguard_scan
  LOGIN
  NOSUPERUSER
  NOCREATEDB
  NOCREATEROLE
  NOREPLICATION
  NOBYPASSRLS
  CONNECTION LIMIT 2;

ALTER ROLE roaguard_scan SET default_transaction_read_only = on;
ALTER ROLE roaguard_scan SET statement_timeout = '5s';
ALTER ROLE roaguard_scan SET lock_timeout = '1s';
ALTER ROLE roaguard_scan SET idle_in_transaction_session_timeout = '10s';

-- Read all GUCs including superuser-only settings. The metadata catalogs and
-- views used by the check catalog (pg_roles, pg_database, pg_proc,
-- pg_language, pg_auth_members, pg_stat_ssl) are readable by PUBLIC by default
-- and need no extra grant.
GRANT pg_read_all_settings TO roaguard_scan;

-- pg_hba_file_rules and its underlying function are both restricted to
-- superusers by default across PostgreSQL 15-19 (system_views.sql on 15-18;
-- view REVOKE in system_views.sql plus pg_proc.dat proacl='{POSTGRES=X}' on 19).
GRANT EXECUTE ON FUNCTION pg_catalog.pg_hba_file_rules() TO roaguard_scan;
GRANT SELECT  ON pg_catalog.pg_hba_file_rules            TO roaguard_scan;

-- If PUBLIC CONNECT has been revoked on target databases, grant explicitly:
-- GRANT CONNECT ON DATABASE <dbname> TO roaguard_scan;
