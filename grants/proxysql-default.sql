-- SPDX-License-Identifier: Apache-2.0
-- roaguard DEFAULT (stats-only) setup for ProxySQL 3.x admin interface.
--
-- ProxySQL has no SQL GRANT model for the admin interface: access tiers are
-- credential lists. Default mode uses admin-stats_credentials, which can
-- read ONLY the stats/monitor schemas (config tables in main.* are not
-- visible). Run as a ProxySQL administrator on the admin interface (6032),
-- replacing placeholders interactively; never commit real passwords.
--
-- 1. Create a dedicated non-default stats credential (never stats:stats):
UPDATE main.global_variables
   SET variable_value = 'roaguard_stats:<SET_INTERACTIVELY>'
 WHERE variable_name = 'admin-stats_credentials';
LOAD ADMIN VARIABLES TO RUNTIME;
SAVE ADMIN VARIABLES TO DISK;
--
-- 2. Keep the admin listener off wildcard addresses where operations allow:
--    (verify current value first; 0.0.0.0:6032 is the factory default)
-- UPDATE main.global_variables
--    SET variable_value = '127.0.0.1:6032'
--  WHERE variable_name = 'admin-mysql_ifaces';
-- LOAD ADMIN VARIABLES TO RUNTIME;
-- SAVE ADMIN VARIABLES TO DISK;
--
-- 3. Point targets.yaml at this credential with mode: default.
--    Default-mode roaguard checks read stats.stats_tls_certificates,
--    stats.stats_proxysql_global and stats.stats_mysql_global only;
--    collect-config checks deterministically report MANUAL.
