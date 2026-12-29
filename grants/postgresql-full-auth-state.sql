-- SPDX-License-Identifier: Apache-2.0
-- roaguard OPT-IN Mode B ("full") helper for PostgreSQL 15-19
--
-- Recommended for production:
--   - Apply grants/postgresql-default.sql first.
--   - Creates roaguard_meta.role_auth_state() as SECURITY DEFINER with a
--     pinned search_path (pg_catalog, pg_temp).
--   - Exposes only role name, authentication hash classification
--     ('none' | 'scram' | 'md5' | 'other'), boolean has_password, and
--     rolvaliduntil. Never returns rolpassword or any hash material.
--   - Enables automated evaluation of RG-PG-AUTH-002 and RG-PG-AUTH-003.
--   - Run as a superuser in the maintenance database scanned by roaguard.

CREATE SCHEMA IF NOT EXISTS roaguard_meta;

CREATE OR REPLACE FUNCTION roaguard_meta.role_auth_state()
RETURNS TABLE (
  rolname name,
  auth_kind text,
  has_password boolean,
  valid_until timestamptz
)
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT
    rolname,
    CASE
      WHEN rolpassword IS NULL                THEN 'none'
      WHEN rolpassword LIKE 'SCRAM-SHA-256$%' THEN 'scram'
      WHEN rolpassword ~ '^md5[0-9a-f]{32}$'  THEN 'md5'
      ELSE 'other'
    END AS auth_kind,
    rolpassword IS NOT NULL AS has_password,
    rolvaliduntil
  FROM pg_catalog.pg_authid
  WHERE rolcanlogin;
$$;

REVOKE ALL ON SCHEMA roaguard_meta FROM PUBLIC;
REVOKE ALL ON FUNCTION roaguard_meta.role_auth_state() FROM PUBLIC;
GRANT USAGE   ON SCHEMA roaguard_meta TO roaguard_scan;
GRANT EXECUTE ON FUNCTION roaguard_meta.role_auth_state() TO roaguard_scan;
