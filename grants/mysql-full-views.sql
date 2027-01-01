-- SPDX-License-Identifier: Apache-2.0
-- roaguard OPT-IN Mode B ("full") least-privilege setup for:
--   MySQL 8.0 / 8.4, Percona Server for MySQL 8.4, Percona XtraDB Cluster 8.4
--
-- Recommended for production:
--   - Creates a dedicated roaguard_meta schema with SQL SECURITY DEFINER views
--     that expose only boolean and metadata projections.
--   - The roaguard_scan account receives ZERO direct access to mysql.* tables
--     and cannot read authentication_string even if its credential is leaked.
--   - Enables automated evaluation of RG-MY-AUTH-001 (empty auth string).
--   - Run as a database administrator. Replace <SCANNER_HOST> with the scanner
--     IP/hostname (never '%') and set the password interactively.
--   - On PXC 8.4, run once on one node; DDL replicates across the cluster.

CREATE DATABASE IF NOT EXISTS roaguard_meta;

CREATE SQL SECURITY DEFINER VIEW roaguard_meta.v_accounts AS
  SELECT
    CONCAT(User, '@', Host)              AS account,
    User                                 AS user_name,
    Host                                 AS host_name,
    plugin,
    (authentication_string = '')         AS is_empty_auth,
    (account_locked = 'Y')               AS is_locked,
    (ssl_type = '')                      AS no_tls_required,
    (Super_priv = 'Y')                   AS has_super,
    (File_priv = 'Y')                    AS has_file,
    (Process_priv = 'Y')                 AS has_process,
    (Shutdown_priv = 'Y')                AS has_shutdown,
    (Reload_priv = 'Y')                  AS has_reload,
    (Grant_priv = 'Y')                   AS has_grant_option,
    (Create_user_priv = 'Y')             AS has_create_user,
    (Create_role_priv = 'Y')             AS has_create_role,
    (Drop_role_priv = 'Y')               AS has_drop_role,
    (Repl_slave_priv = 'Y')              AS has_repl_slave,
    (Repl_client_priv = 'Y')             AS has_repl_client,
    (password_expired = 'Y')             AS is_password_expired,
    password_lifetime,
    COALESCE(JSON_CONTAINS_PATH(User_attributes, 'one', '$.Password_locking'), 0) AS has_password_locking
  FROM mysql.user;

CREATE SQL SECURITY DEFINER VIEW roaguard_meta.v_global_grants AS
  SELECT
    CONCAT(USER, '@', HOST) AS account,
    USER                    AS user_name,
    HOST                    AS host_name,
    PRIV                    AS privilege_name,
    (WITH_GRANT_OPTION = 'Y') AS with_grant_option
  FROM mysql.global_grants;

CREATE SQL SECURITY DEFINER VIEW roaguard_meta.v_schema_grants AS
  SELECT
    CONCAT(User, '@', Host) AS account,
    User                    AS user_name,
    Host                    AS host_name,
    Db                      AS schema_name,
    (Grant_priv = 'Y')      AS with_grant_option
  FROM mysql.db;

CREATE SQL SECURITY DEFINER VIEW roaguard_meta.v_components AS
  SELECT component_urn
  FROM mysql.component;

CREATE USER 'roaguard_scan'@'<SCANNER_HOST>'
  IDENTIFIED WITH caching_sha2_password BY '<SET_INTERACTIVELY>'
  REQUIRE SSL
  WITH MAX_USER_CONNECTIONS 2
  FAILED_LOGIN_ATTEMPTS 5 PASSWORD_LOCK_TIME 1
  PASSWORD EXPIRE NEVER;

GRANT SELECT ON roaguard_meta.* TO 'roaguard_scan'@'<SCANNER_HOST>';
GRANT SELECT ON performance_schema.replication_connection_configuration
  TO 'roaguard_scan'@'<SCANNER_HOST>';
GRANT SELECT ON performance_schema.keyring_component_status
  TO 'roaguard_scan'@'<SCANNER_HOST>';
