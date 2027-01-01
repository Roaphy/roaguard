-- SPDX-License-Identifier: Apache-2.0
-- roaguard OPT-IN Mode B ("full") least-privilege setup for:
--   MariaDB 10.11 / 11.4 / 11.8 / 12.3 LTS
--
-- Recommended for production:
--   - Creates roaguard_meta.v_accounts as an SQL SECURITY DEFINER view over
--     mysql.global_priv that projects ONLY account identifiers, the auth
--     plugin kind, and boolean metadata derived server-side with
--     JSON_UNQUOTE(JSON_EXTRACT(Priv, ...)).
--   - The raw Priv JSON and authentication strings are never projected, so
--     a leaked scanner credential cannot read any account's hashes.
--   - The scanner account receives ZERO direct access to mysql.global_priv.
--   - Run as a database administrator. Replace <SCANNER_HOST> with the
--     scanner IP/hostname (never '%') and set the password interactively.

CREATE DATABASE IF NOT EXISTS roaguard_meta;

CREATE SQL SECURITY DEFINER VIEW roaguard_meta.v_accounts AS
  SELECT
    CONCAT(User, '@', Host) AS account,
    User AS user_name,
    Host AS host_name,
    COALESCE(JSON_UNQUOTE(JSON_EXTRACT(Priv, '$.plugin')), '') AS plugin_kind,
    -- System accounts root/mysql@localhost use dual unix_socket/native auth
    -- with an 'invalid' native placeholder; they are not empty-password
    -- accounts and are excluded here by name.
    (COALESCE(JSON_UNQUOTE(JSON_EXTRACT(Priv, '$.authentication_string')), '') IN ('', 'invalid')
     AND User NOT IN ('root', 'mysql')) AS is_empty_auth,
    (JSON_UNQUOTE(JSON_EXTRACT(Priv, '$.authentication_string')) IS NOT NULL
     AND JSON_UNQUOTE(JSON_EXTRACT(Priv, '$.authentication_string')) NOT IN ('', 'invalid')) AS has_auth_string,
    (COALESCE(JSON_UNQUOTE(JSON_EXTRACT(Priv, '$.account_locked')), 'false') = 'true') AS is_locked
  FROM mysql.global_priv;

CREATE USER 'roaguard_scan'@'<SCANNER_HOST>'
  IDENTIFIED BY '<SET_INTERACTIVELY>'
  REQUIRE SSL
  WITH MAX_USER_CONNECTIONS 2;

GRANT SELECT ON roaguard_meta.v_accounts TO 'roaguard_scan'@'<SCANNER_HOST>';
GRANT SELECT ON mysql.db TO 'roaguard_scan'@'<SCANNER_HOST>';
GRANT SELECT ON mysql.tables_priv TO 'roaguard_scan'@'<SCANNER_HOST>';
