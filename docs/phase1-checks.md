# Phase 1 check catalog

All Phase 1 parameters below are backed by primary-source evidence recorded in
[`docs/verification-ledger.md`](verification-ledger.md) and
[`data/verification/phase1.json`](../data/verification/phase1.json).
`benchmark_ref` is optional and omitted by default; checks cite official vendor
documentation URLs instead.

## Material version differences caught during M0 verification

1. **MySQL 8.0 vs 8.4 dynamic privileges (`sql/auth/dynamic_privileges_impl.cc`):**
   `SET_USER_ID` exists in MySQL 8.0, but MySQL 8.4 removed `SET_USER_ID` and
   replaced it with `SET_ANY_DEFINER` and `ALLOW_NONEXISTENT_DEFINER`.
   `RG-MY-PRIV-004` must match version-appropriate privilege names.
2. **MySQL 8.4 authentication defaults:** `default_authentication_plugin` is
   removed in 8.4, and `mysql_native_password` defaults to `OFF`.
3. **PXC 8.4 cluster encryption:** `pxc_encrypt_cluster_traffic` defaults to
   `ON` and is static (`Dynamic: No`, `READ_ONLY`). `pxc_strict_mode` accepts
   `DISABLED`, `PERMISSIVE`, `ENFORCING`, `MASTER` and documents default
   `ENFORCING or DISABLED` (`mysqld--help-notwin.result` reports `DISABLED`
   because the test harness runs outside cluster mode). Cluster ports `4567`,
   `4568`, and `4444` are confirmed in `secure-network.html`.
4. **PostgreSQL 16–19 `pg_hba_file_rules` columns:** PG 15 starts with
   `line_number`; PG 16–19 add `rule_number` and `file_name`.
5. **PostgreSQL 19 `pg_hba_file_rules()` ACL:** PG 15–18 revoke execute in
   `system_views.sql`; PG 19 sets `proacl => '{POSTGRES=X}'` directly in
   `src/include/catalog/pg_proc.dat`. Both `GRANT SELECT` and `GRANT EXECUTE`
   remain required for non-superusers on PG 15–19.
6. **PostgreSQL 18–19 `log_connections`:** Changed from `boolean` (PG 15–17) to
   `string` accepting comma-separated stages (`receipt`, `authentication`,
   `authorization`, `setup_durations`, `all`), default empty string `''`.
   Legacy `on`/`off`/`true`/`false`/`yes`/`no`/`1`/`0` remain accepted for
   backwards compatibility (`on` maps to `receipt, authentication, authorization`).
7. **PostgreSQL 18–19 `md5` deprecation:** `md5` password authentication is
   documented as deprecated starting in PostgreSQL 18.
8. **Lifecycle dates verified 2026-12-29:**
   - MySQL 8.0 EOL: `2026-04-30` (already EOL; aggregator — cross-check Oracle)
   - MySQL 8.4 LTS EOL: `2032-04-30`
   - MySQL 9.7 LTS EOL: `2034-04-30`
   - Percona Server / PXC: match upstream MySQL EOL per Percona policy
   - PostgreSQL: 14 (`2026-11-12`, EOL), 15 (`2027-11-11`), 16 (`2028-11-09`),
     17 (`2029-11-08`), 18 (`2030-11-14`), 19 (`2031-11-19`)

## MySQL 8.0 / 8.4, Percona Server 8.4, PXC 8.4 (`RG-MY-*`)

| ID | Check | Mode | Sev | Key ledger ID(s) |
| --- | --- | --- | --- | --- |
| RG-MY-AUTH-001 | No enabled account has an empty authentication string | `full` (`MANUAL` in `default`) | critical | `MY-8.0-T-USER_COLUMNS`, `MY-8.4-T-USER_COLUMNS` |
| RG-MY-AUTH-002 | No anonymous accounts (`User=''`) | `default`/`full` | high | `MY-8.0-T-USER_COLUMNS`, `MY-8.4-T-USER_COLUMNS` |
| RG-MY-AUTH-003 | `skip_grant_tables` is OFF | `default`/`full` | critical | `MY-8.0-V-SKIP_GRANT_TABLES`, `MY-8.4-V-SKIP_GRANT_TABLES` |
| RG-MY-AUTH-004 | No account uses `mysql_native_password` | `default`/`full` | medium | `MY-8.4-V-NATIVE_PASSWORD_OPTION` |
| RG-MY-AUTH-005 | `authentication_policy` first factor is not `mysql_native_password` | `default`/`full` | medium | `MY-8.0-V-AUTHENTICATION_POLICY`, `MY-8.4-V-AUTHENTICATION_POLICY` |
| RG-MY-AUTH-006 | MySQL 8.0 only: `default_authentication_plugin` = `caching_sha2_password` (removed in 8.4) | `default`/`full` | medium | `MY-8.0-V-DEFAULT_AUTH_PLUGIN`, `MY-8.4-V-DEFAULT_AUTH_PLUGIN_REMOVED` |
| RG-MY-AUTH-007 | Password validation component enabled; `validate_password.policy` >= MEDIUM, `length` >= 12 | `default`/`full` | medium | `MY-8.4-V-VALIDATE_PASSWORD_COMPONENT` |
| RG-MY-AUTH-008 | Brute-force throttling (`connection_control` or `User_attributes` password locking) | `default`/`full` | low | `MY-8.4-PLUGIN-CONNECTION_CONTROL`, `MY-8.4-T-USER_COLUMNS` |
| RG-MY-ACCT-001 | Admin names (`root`, `params.admin_names`) restricted to local hosts | `default`/`full` | high | `MY-8.4-T-USER_COLUMNS` |
| RG-MY-ACCT-002 | Accounts with host `%` within accepted list | `default`/`full` | medium | `MY-8.4-T-USER_COLUMNS` |
| RG-MY-ACCT-003 | No leftover sample/test schemas (`test`) | `default`/`full` | low | `MY-8.4-T-DB` |
| RG-MY-PRIV-001 | `SUPER` held only by allowlisted accounts | `default`/`full` | high | `MY-8.4-T-USER_COLUMNS` |
| RG-MY-PRIV-002 | `FILE` held only by allowlisted accounts | `default`/`full` | high | `MY-8.4-T-USER_COLUMNS` |
| RG-MY-PRIV-003 | `GRANT OPTION` / `CREATE USER` / `SHUTDOWN` / `PROCESS` / `RELOAD` restricted | `default`/`full` | medium | `MY-8.4-T-USER_COLUMNS` |
| RG-MY-PRIV-004 | Dynamic privileges restricted (`SET_USER_ID` on 8.0; `SET_ANY_DEFINER`/`ALLOW_NONEXISTENT_DEFINER` on 8.4) | `default`/`full` | medium | `MY-8.0-PRIV-DYNAMIC`, `MY-8.0-PRIV-SET_USER_ID`, `MY-8.4-PRIV-DEFINER_REPLACEMENT` |
| RG-MY-PRIV-005 | No non-system account holds schema grants on `mysql`, `performance_schema`, `sys` | `default`/`full` | high | `MY-8.4-T-DB` |
| RG-MY-PRIV-006 | `local_infile` is OFF | `default`/`full` | high | `MY-8.0-V-LOCAL_INFILE`, `MY-8.4-V-LOCAL_INFILE` |
| RG-MY-PRIV-007 | `secure_file_priv` is not empty | `default`/`full` | medium | `MY-8.0-V-SECURE_FILE_PRIV`, `MY-8.4-V-SECURE_FILE_PRIV` |
| RG-MY-NET-001 | `bind_address` not wildcard unless allowlisted | `default`/`full` | medium | `MY-8.0-V-BIND_ADDRESS`, `MY-8.4-V-BIND_ADDRESS` |
| RG-MY-NET-002 | `skip_name_resolve` is ON | `default`/`full` | low | `MY-8.0-V-SKIP_NAME_RESOLVE`, `MY-8.4-V-SKIP_NAME_RESOLVE` |
| RG-MY-NET-003 | X Plugin `mysqlx_bind_address` not wildcard when active | `default`/`full` | medium | `MY-8.0-V-MYSQLX_BIND_ADDRESS`, `MY-8.4-V-MYSQLX_BIND_ADDRESS` |
| RG-MY-TLS-001 | `require_secure_transport` is ON | `default`/`full` | high | `MY-8.0-V-REQUIRE_SECURE_TRANSPORT`, `MY-8.4-V-REQUIRE_SECURE_TRANSPORT` |
| RG-MY-TLS-002 | `tls_version` allows only TLSv1.2 / TLSv1.3 | `default`/`full` | high | `MY-8.0-V-TLS_VERSION`, `MY-8.4-V-TLS_VERSION` |
| RG-MY-TLS-003 | `ssl_cipher` / `tls_ciphersuites` exclude NULL/EXPORT/RC4/DES/MD5/SHA-1/CCM_8 | `default`/`full` | medium | `MY-8.0-V-SSL_CIPHER`, `MY-8.4-V-TLS_CIPHERSUITES` |
| RG-MY-TLS-004 | Server certificate expiry (`Ssl_server_not_after`) >= threshold | `default`/`full` | medium | `MY-8.0-S-SSL_SERVER_NOT_AFTER`, `MY-8.4-S-SSL_SERVER_NOT_AFTER` |
| RG-MY-TLS-005 | Remote-reachable accounts require TLS (`ssl_type` non-empty) | `default`/`full` | medium | `MY-8.4-T-USER_COLUMNS` |
| RG-MY-TLS-006 | Scan session negotiated TLS (`Ssl_cipher`, informational) | `default`/`full` | info | `MY-8.0-S-SSL_CIPHER`, `MY-8.4-S-SSL_CIPHER` |
| RG-MY-ENC-001 | `default_table_encryption` is ON | `default`/`full` | medium | `MY-8.0-V-DEFAULT_TABLE_ENCRYPTION`, `MY-8.4-V-DEFAULT_TABLE_ENCRYPTION` |
| RG-MY-ENC-002 | Keyring component/plugin active (`component_keyring_*` on Percona 8.4) | `default`/`full` | medium | `PS-8.4-V-KEYRING_COMPONENTS`, `MY-8.4-T-COMPONENT` |
| RG-MY-ENC-003 | `binlog_encryption` ON when `log_bin`=ON | `default`/`full` | medium | `MY-8.0-V-BINLOG_ENCRYPTION`, `MY-8.4-V-BINLOG_ENCRYPTION` |
| RG-MY-ENC-004 | InnoDB `redo_log_encrypt` and `undo_log_encrypt` ON | `default`/`full` | medium | `MY-8.4-V-REDO_LOG_ENCRYPT`, `MY-8.4-V-UNDO_LOG_ENCRYPT` |
| RG-MY-AUD-001 | Audit mechanism active (`component_audit_log_filter` / plugin) | `default`/`full` | medium | `PS-8.4-V-AUDIT_LOG_FILTER`, `MY-8.4-T-IS_PLUGINS` |
| RG-MY-AUD-002 | `general_log` is OFF | `default`/`full` | medium | `MY-8.0-V-GENERAL_LOG`, `MY-8.4-V-GENERAL_LOG` |
| RG-MY-AUD-003 | `log_raw` is OFF | `default`/`full` | high | `MY-8.0-V-LOG_RAW`, `MY-8.4-V-LOG_RAW` |
| RG-MY-AUD-004 | `log_error_verbosity` >= 2 | `default`/`full` | low | `MY-8.0-V-LOG_ERROR_VERBOSITY`, `MY-8.4-V-LOG_ERROR_VERBOSITY` |
| RG-MY-LIFE-001 | Release line within vendor support (8.0 EOL `2026-04-30`) | lifecycle | high | `LIFE-MYSQL-8.0`, `LIFE-MYSQL-8.4`, `LIFE-PERCONA-MATCHES-UPSTREAM` |
| RG-MY-LIFE-002 | Latest known minor of release line (advisory) | advisory | low | `LIFE-MYSQL-8.4` |
| RG-MY-LIFE-003 | Upstream CVE advisories (`MANUAL`, "unverified against OS/distro backports") | advisory | info | n/a |
| RG-MY-REPL-001 | Replica channels enforce TLS (`SSL_ALLOWED`) | `default`/`full` | high | `MY-8.4-T-REPL_SSL_ALLOWED` |
| RG-MY-REPL-002 | Replication accounts not `@'%'` and require TLS (excludes exact PXC internal accounts) | `default`/`full` | medium | `MY-8.4-T-USER_COLUMNS` |
| RG-MY-REPL-003 | Replicas enable `super_read_only` | `default`/`full` | medium | `MY-8.0-V-SUPER_READ_ONLY`, `MY-8.4-V-SUPER_READ_ONLY` |
| RG-MY-PXC-001 | `pxc_encrypt_cluster_traffic` is ON (default `ON`, static) | `default`/`full` | high | `PXC-8.4-V-ENCRYPT_TRAFFIC`, `PXC-8.4-V-ENCRYPT_TRAFFIC_STATIC` |
| RG-MY-PXC-002 | `pxc_strict_mode` is `ENFORCING` | `default`/`full` | medium | `PXC-8.4-V-STRICT_MODE_VALUES`, `PXC-8.4-V-STRICT_MODE_DEFAULT` |
| RG-MY-PXC-003 | Galera `socket.ssl` enabled in `wsrep_provider_options` (boolean extraction only) | `default`/`full` | high | `PXC-8.4-V-WSREP_PROVIDER_OPTIONS_SSL` |
| RG-MY-PXC-004 | Galera ports 4567/4568/4444 restricted to cluster peers | manual | high | `PXC-8.4-NET-GALERA_PORTS` |
| RG-MY-BKP-001 | `log_bin` enabled (PITR prerequisite) | `default`/`full` | low | `MY-8.0-V-LOG_BIN`, `MY-8.4-V-LOG_BIN` |
| RG-MY-BKP-002 | Backups encrypted, off-host, and restore-tested | manual | medium | n/a |
| RG-MY-HOST-001..004 | Data dir, config, TLS/keyring files, and process user | host (`MANUAL` by default) | medium | n/a |

## PostgreSQL 15–19 (`RG-PG-*`)

| ID | Check | Mode | Sev | Key ledger ID(s) |
| --- | --- | --- | --- | --- |
| RG-PG-AUTH-001 | `password_encryption` = `scram-sha-256` | `default`/`full` | high | `PG-15-V-PASSWORD_ENCRYPTION`..`PG-19-V-PASSWORD_ENCRYPTION` |
| RG-PG-AUTH-002 | No login role stores an MD5 hash | `full` (`MANUAL` in `default`) | medium | `PG-15-VIEW-ROLES`, `PG-15-CAT-PG_AUTHID` |
| RG-PG-AUTH-003 | No login role without password where password auth applies | `full` (`MANUAL` in `default`) | high | `PG-15-VIEW-ROLES`, `PG-15-CAT-PG_AUTHID` |
| RG-PG-AUTH-004 | No `pg_hba` rule uses `trust` | `default`/`full` | critical | `PG-15-VIEW-HBA_SUPERUSER_ONLY`, `PG-15-HBA-METHODS` |
| RG-PG-AUTH-005 | No `pg_hba` rule uses cleartext `password` | `default`/`full` | high | `PG-15-HBA-METHODS` |
| RG-PG-AUTH-006 | No `pg_hba` rule uses `md5` (deprecated in PG 18–19) | `default`/`full` | low | `PG-18-HBA-MD5-DEPRECATED`, `PG-19-HBA-MD5-DEPRECATED` |
| RG-PG-AUTH-007 | LDAP rules use TLS (`ldaps` / `ldaptls`) | `default`/`full` | medium | `PG-15-HBA-METHODS` |
| RG-PG-AUTH-008 | Superusers cannot authenticate from remote `pg_hba` entries | `default`/`full` | high | `PG-15-VIEW-HBA_COLUMNS`, `PG-16-VIEW-HBA_COLUMNS` |
| RG-PG-PRIV-001 | Superusers limited to allowlist | `default`/`full` | high | `PG-15-VIEW-ROLES` |
| RG-PG-PRIV-002 | `CREATEROLE`/`CREATEDB`/`REPLICATION`/`BYPASSRLS` limited | `default`/`full` | medium/high | `PG-15-VIEW-ROLES` |
| RG-PG-PRIV-003 | No unexpected members of `pg_execute_server_program`, `pg_read_server_files`, `pg_write_server_files` | `default`/`full` | high | `PG-15-ROLE-SERVER_FILES`, `PG-15-CAT-PG_AUTH_MEMBERS` |
| RG-PG-PRIV-004 | `PUBLIC` lacks `CREATE` on schema `public` | `default`/`full` | medium | `PG-15-INFO-PRIV_AND_RECOVERY`, `PG-15-REL-PUBLIC_SCHEMA` |
| RG-PG-PRIV-005 | `PUBLIC` lacks `CONNECT` on non-template databases | `default`/`full` | low | `PG-15-INFO-PRIV_AND_RECOVERY` |
| RG-PG-PRIV-006 | `SECURITY DEFINER` functions pin `search_path` | `default`/`full` | medium | `PG-15-CAT-PG_PROC` |
| RG-PG-PRIV-007 | No untrusted procedural languages installed | `default`/`full` | medium | `PG-15-CAT-PG_LANGUAGE` |
| RG-PG-PRIV-008 | `lo_compat_privileges` is `off` | `default`/`full` | medium | `PG-15-V-LO_COMPAT` |
| RG-PG-NET-001 | `listen_addresses` not wildcard unless allowlisted | `default`/`full` | medium | `PG-15-V-LISTEN_ADDRESSES` |
| RG-PG-NET-002 | No remote `pg_hba` rule allows `0.0.0.0/0` or `::/0` (except `reject`) | `default`/`full` | high | `PG-15-VIEW-HBA_COLUMNS` |
| RG-PG-NET-003 | `unix_socket_permissions` <= `0770` | `default`/`full` | medium | `PG-15-V-UNIX_SOCKET_PERMISSIONS` |
| RG-PG-TLS-001 | `ssl` is `on` | `default`/`full` | high | `PG-15-V-SSL` |
| RG-PG-TLS-002 | `ssl_min_protocol_version` >= TLSv1.2 | `default`/`full` | high | `PG-15-V-SSL_MIN_PROTOCOL` |
| RG-PG-TLS-003 | Remote `pg_hba` rules use `hostssl`/`hostgssenc` | `default`/`full` | high | `PG-15-HBA-METHODS` |
| RG-PG-TLS-004 | Scan session negotiated TLS (`pg_stat_ssl`, informational) | `default`/`full` | info | `PG-15-VIEW-PG_STAT_SSL` |
| RG-PG-TLS-005 | Standby `primary_conninfo` uses `sslmode` >= `require` (boolean projection only) | `default`/`full` | high | `PG-15-V-PRIMARY_CONNINFO`, `PG-15-SSLMODE` |
| RG-PG-ENC-001 | Data at rest encryption (external/volume/extension) | manual | high | n/a |
| RG-PG-AUD-001 | `pgaudit` loaded via `shared_preload_libraries` and `pgaudit.log` non-empty | `default`/`full` | medium | `PG-EXT-PGAUDIT` |
| RG-PG-AUD-002 | `log_connections` enabled (handles boolean on 15–17 and stage string / backcompat on 18–19) | `default`/`full` | medium | `PG-15-V-LOG_CONNECTIONS`, `PG-18-V-LOG_CONNECTIONS_STRING`, `PG-19-V-LOG_CONNECTIONS_BACKCOMPAT` |
| RG-PG-AUD-003 | `log_disconnections` is `on` | `default`/`full` | low | `PG-15-V-LOG_CONNECTIONS` |
| RG-PG-AUD-004 | `log_statement` >= `ddl` | `default`/`full` | low | `PG-15-V-LOG_STATEMENT` |
| RG-PG-AUD-005 | `log_line_prefix` includes time, user, db, pid | `default`/`full` | low | `PG-15-V-LOG_LINE_PREFIX` |
| RG-PG-LIFE-001 | Major version within community support | lifecycle | high | `LIFE-PG-15`..`LIFE-PG-19` |
| RG-PG-LIFE-002 | Latest known minor for the major (advisory) | advisory | low | `LIFE-PG-15`..`LIFE-PG-19` |
| RG-PG-LIFE-003 | Upstream CVE advisories (`MANUAL`, "unverified against OS/distro backports") | advisory | info | n/a |
| RG-PG-REPL-001 | `pg_hba` replication rules avoid `trust` and require TLS | `default`/`full` | high | `PG-15-HBA-METHODS` |
| RG-PG-REPL-002 | `primary_conninfo` contains no inline `password=` (boolean projection only) | `default`/`full` | medium | `PG-15-V-PRIMARY_CONNINFO` |
| RG-PG-BKP-001 | `archive_mode` is `on` or `always` | `default`/`full` | low | `PG-15-V-ARCHIVE_MODE` |
| RG-PG-BKP-002 | Backups encrypted, off-host, and restore-tested | manual | medium | n/a |
| RG-PG-HOST-001..003 | Data dir, `pg_hba.conf`, and `ssl_key_file` permissions | host (`MANUAL` by default) | medium | `PG-15-V-FILE_LOCATIONS`, `PG-15-V-SSL_KEY_FILE` |

## PostgreSQL harness coverage exceptions

The PostgreSQL Docker Compose harness runs hardened and weak targets for
PostgreSQL 15.20, 17.12, and 18.7 in default zero-DDL mode and Mode B. Every
automated config check must show a live `PASS` on hardened targets and a live
`FAIL` on weak targets, with these explicit exceptions:

- **`RG-PG-TLS-001`, `RG-PG-TLS-004`:** the collector requires TLS before any
  check runs, so a target with `ssl=off` fails at connect time and cannot
  produce a finding. The Go catalog tests cover their `FAIL` evaluation.
- **`RG-PG-LIFE-001`:** the harness runs while PostgreSQL 15, 17, and 18 are
  supported. Lifecycle unit tests cover the `FAIL` path with a refreshed
  non-stale catalog dated after PG 15 reaches EOL on 2027-11-11.
- **`RG-PG-LIFE-002`, `RG-PG-LIFE-003`:** advisory checks never emit `FAIL` by
  design; they emit `PASS` or `MANUAL` with the advisory label.
- **Mode A hash checks (`RG-PG-AUTH-002`, `RG-PG-AUTH-003`):** default targets
  must emit `MANUAL` with the Mode B reason; full targets live-test `PASS` and
  `FAIL` through the `SECURITY DEFINER` helper.

`RG-PG-AUD-001` is live-tested with the third-party `pgaudit` package installed
in the hardened harness targets and absent from weak targets.
