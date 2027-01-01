-- SPDX-License-Identifier: Apache-2.0
-- roaguard DEFAULT (zero-DDL) least-privilege scanner account for:
--   MariaDB 10.11 / 11.4 / 11.8 / 12.3 LTS
--
-- Security model:
--   - Creates NO schemas or views on the target.
--   - MariaDB's mysql.user is a VIEW over mysql.global_priv and does not
--     support column-level privileges, so the documented grant is a
--     table-level SELECT on the view. roaguard's default-mode statements
--     project only Host/User/plugin metadata and never the hash column.
--   - Hash/Priv-JSON assertions (RG-MD-AUTH-001) return MANUAL in default
--     mode. Use grants/mariadb-full-views.sql (opt-in Mode B) to automate
--     them via SQL SECURITY DEFINER views that expose booleans only.
--   - NEVER grant SELECT on mysql.global_priv itself: that table holds the
--     raw Priv JSON (authentication strings for every account).
--   - Replace <SCANNER_HOST> with the scanner IP/hostname (never '%') and
--     set the password interactively (never commit passwords).
--   - MariaDB does not support MySQL's FAILED_LOGIN_ATTEMPTS /
--     PASSWORD_LOCK_TIME account options in this form; adapt the account
--     options line to your server's supported syntax.

CREATE USER 'roaguard_scan'@'<SCANNER_HOST>'
  IDENTIFIED BY '<SET_INTERACTIVELY>'
  REQUIRE SSL
  WITH MAX_USER_CONNECTIONS 2;

GRANT SELECT ON mysql.user TO 'roaguard_scan'@'<SCANNER_HOST>';
GRANT SELECT ON mysql.db TO 'roaguard_scan'@'<SCANNER_HOST>';
GRANT SELECT ON mysql.tables_priv TO 'roaguard_scan'@'<SCANNER_HOST>';
GRANT SELECT ON performance_schema.global_variables TO 'roaguard_scan'@'<SCANNER_HOST>';

-- SHOW VARIABLES, SHOW STATUS, and information_schema require no further
-- privileges for the default MariaDB checks.
