-- SPDX-License-Identifier: Apache-2.0
-- roaguard OPT-IN Mode B ("full") setup for ProxySQL 3.x admin interface.
--
-- WARNING: this tier uses admin-admin_credentials, a READ-WRITE credential
-- with no granular RBAC in ProxySQL. roaguard issues only curated SELECT
-- statements and stamps reports with read_write_credential_warning, but
-- anyone holding this credential can reconfigure the proxy. Prefer the
-- default stats-only tier (grants/proxysql-default.sql) unless config-table
-- checks (default credentials, plaintext mysql_users passwords, admin bind)
-- are explicitly required.
--
-- Never combine this tier with --allow-custom-checks: custom YAML is
-- untrusted input next to a read-write credential.
--
-- 1. Create a dedicated, non-default named admin credential for the scanner
--    (keeping the interactive administrator separate), set interactively:
UPDATE main.global_variables
   SET variable_value = 'admin:<SET_INTERACTIVELY>;roaguard_admin:<SET_INTERACTIVELY>'
 WHERE variable_name = 'admin-admin_credentials';
LOAD ADMIN VARIABLES TO RUNTIME;
SAVE ADMIN VARIABLES TO DISK;
--
-- 2. Use roaguard_admin (not admin:admin) in targets.yaml with mode: full.
--    roaguard refuses to scan if the credential is still the factory
--    default, and its config statements project booleans/names only —
--    credential values (admin-*, mysql-monitor_password) are never
--    selected into evidence.
