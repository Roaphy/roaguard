-- SPDX-License-Identifier: Apache-2.0
-- roaguard DEFAULT (zero-DDL) least-privilege scanner account for:
--   MySQL 8.0 / 8.4, Percona Server for MySQL 8.4, Percona XtraDB Cluster 8.4
--
-- Security model:
--   - Creates NO schemas, views, or stored functions on the target.
--   - Intentionally does NOT grant SELECT on mysql.user.authentication_string.
--     Because raw hash column access is absent, RG-MY-AUTH-001 (empty
--     authentication string check) deterministically returns MANUAL in default
--     mode. Use grants/mysql-full-views.sql (opt-in Mode B) in production to
--     automate RG-MY-AUTH-001 without granting hash access to the scanner.
--   - Intentionally does NOT grant: SUPER, PROCESS, REPLICATION CLIENT, FILE,
--     SELECT on application schemas, or SENSITIVE_VARIABLES_OBSERVER.
--   - Replace <SCANNER_HOST> with the scanner IP/hostname (never '%') and set
--     the password interactively (never commit passwords or shell history).
--   - On PXC 8.4, run once on one node; DDL replicates across the cluster.

CREATE USER 'roaguard_scan'@'<SCANNER_HOST>'
  IDENTIFIED WITH caching_sha2_password BY '<SET_INTERACTIVELY>'
  REQUIRE SSL
  WITH MAX_USER_CONNECTIONS 2
  FAILED_LOGIN_ATTEMPTS 5 PASSWORD_LOCK_TIME 1
  PASSWORD EXPIRE NEVER;

-- Non-hash metadata columns on mysql.user (authentication_string omitted).
GRANT SELECT (
  Host,
  User,
  plugin,
  account_locked,
  password_expired,
  password_lifetime,
  ssl_type,
  Super_priv,
  File_priv,
  Process_priv,
  Shutdown_priv,
  Reload_priv,
  Grant_priv,
  Create_user_priv,
  Create_role_priv,
  Drop_role_priv,
  Repl_slave_priv,
  Repl_client_priv,
  User_attributes
) ON mysql.user TO 'roaguard_scan'@'<SCANNER_HOST>';

GRANT SELECT ON mysql.global_grants TO 'roaguard_scan'@'<SCANNER_HOST>';
GRANT SELECT ON mysql.db            TO 'roaguard_scan'@'<SCANNER_HOST>';
GRANT SELECT ON mysql.component     TO 'roaguard_scan'@'<SCANNER_HOST>';
GRANT SELECT ON performance_schema.replication_connection_configuration
  TO 'roaguard_scan'@'<SCANNER_HOST>';
GRANT SELECT ON performance_schema.keyring_component_status
  TO 'roaguard_scan'@'<SCANNER_HOST>';

-- SHOW VARIABLES, SHOW STATUS, and information_schema.PLUGINS require no
-- additional privilege.
