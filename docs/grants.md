# Least-privilege scanner accounts (`grants/`)

`roaguard` relies on database-enforced least privilege as its primary safety
boundary, reinforced by a scanner self-check at connect time and explicit
read-only transactions for every query batch.

## Default mode (zero-DDL) vs opt-in Mode B (`full`)

| Engine | Default (zero-DDL) | Opt-in Mode B (`full`, recommended for production) |
| --- | --- | --- |
| MySQL 8.0 / 8.4, Percona Server 8.4, PXC 8.4 | [`grants/mysql-default.sql`](../grants/mysql-default.sql) — creates NO schema/views; omits `mysql.user.authentication_string`. `RG-MY-AUTH-001` returns `MANUAL`. | [`grants/mysql-full-views.sql`](../grants/mysql-full-views.sql) — admin creates `roaguard_meta` `SQL SECURITY DEFINER` boolean views; scanner has zero `mysql.*` access. Automates `RG-MY-AUTH-001`. |
| PostgreSQL 15–19 | [`grants/postgresql-default.sql`](../grants/postgresql-default.sql) — creates NO schema/functions; no `pg_authid` access. `RG-PG-AUTH-002` and `RG-PG-AUTH-003` return `MANUAL`. | [`grants/postgresql-full-auth-state.sql`](../grants/postgresql-full-auth-state.sql) — admin creates `roaguard_meta.role_auth_state()` (`SECURITY DEFINER`, pinned `search_path = pg_catalog, pg_temp`) returning `(rolname, auth_kind, has_password, valid_until)` only. Automates `RG-PG-AUTH-002` and `RG-PG-AUTH-003`. |

## Printing the embedded scripts

The SQL files above are embedded in the `roaguard` binary and can be printed
without reading files from disk:

```bash
roaguard grants mysql --mode default
roaguard grants percona --mode full
roaguard grants pxc --mode default
roaguard grants postgresql --mode full
```

- `<mysql|percona|pxc>` with `--mode default` prints `grants/mysql-default.sql`;
  with `--mode full` it prints `grants/mysql-full-views.sql`.
- `postgresql` with `--mode default` prints `grants/postgresql-default.sql`;
  with `--mode full` it prints `grants/postgresql-full-auth-state.sql`.
- Default mode is zero-DDL and recommended; `full` is the opt-in Mode B setup.

## Metadata reads granted in each mode

- **MySQL / Percona / PXC:** Both grant scripts include the two
  `performance_schema` metadata tables required by the catalog:
  `performance_schema.replication_connection_configuration` (replication TLS)
  and `performance_schema.keyring_component_status` (keyring/encryption
  status). Default mode also grants non-hash metadata columns on
  `mysql.user`, `mysql.global_grants`, `mysql.db`, and `mysql.component`.
  Mode B replaces `mysql.*` access with `roaguard_meta.*` views plus the two
  `performance_schema` tables. The MySQL self-check rejects scanner accounts
  with administrative, file, process, replication-client, or broad schema
  privileges beyond these documented grants.
- **PostgreSQL 15–19:** Default mode grants `pg_read_all_settings`,
  `EXECUTE ON FUNCTION pg_catalog.pg_hba_file_rules()`, and `SELECT ON
  pg_catalog.pg_hba_file_rules`. Metadata catalogs and views used by the
  checks (`pg_roles`, `pg_database`, `pg_proc`, `pg_language`,
  `pg_auth_members`, `pg_stat_ssl`, and `pg_settings`) are readable by
  `PUBLIC` by default and need no extra object grant. Mode B applies
  `grants/postgresql-full-auth-state.sql` after the default grants and adds
  `USAGE` on `roaguard_meta` plus `EXECUTE` on
  `roaguard_meta.role_auth_state()` for `roaguard_scan`. The PostgreSQL
  self-check rejects `SUPERUSER`, `CREATEDB`, `CREATEROLE`, `REPLICATION`,
  `BYPASSRLS`, `pg_monitor`, `pg_read_all_data`, `pg_write_all_data`,
  `pg_execute_server_program`, `pg_read_server_files`,
  `pg_write_server_files`, `pg_stat_scan_tables`, and direct `SELECT` on
  `pg_authid`. The same self-check runs for default and Mode B scanner roles.

## Why `pg_hba_file_rules` requires two grants on PostgreSQL 15–19

Across PostgreSQL 15–19, both the view and the underlying function are
restricted to superusers by default (verified in `postgres/postgres`
`src/backend/catalog/system_views.sql` on 15–18, and in `system_views.sql` plus
`src/include/catalog/pg_proc.dat` `proacl => '{POSTGRES=X}'` on 19). Grant both:

```sql
GRANT EXECUTE ON FUNCTION pg_catalog.pg_hba_file_rules() TO roaguard_scan;
GRANT SELECT  ON pg_catalog.pg_hba_file_rules            TO roaguard_scan;
```

## Privileges intentionally NOT granted

- **MySQL / Percona / PXC:** `SUPER`, `PROCESS`, `REPLICATION CLIENT`, `FILE`,
  `SELECT` on application schemas, `SENSITIVE_VARIABLES_OBSERVER`, and (in
  default mode) `mysql.user.authentication_string`.
- **PostgreSQL:** `SUPERUSER`, `CREATEDB`, `CREATEROLE`, `REPLICATION`,
  `BYPASSRLS`, `pg_monitor`, `pg_read_all_data`, `pg_write_all_data`,
  `pg_execute_server_program`, `pg_read_server_files`,
  `pg_write_server_files`, `pg_stat_scan_tables`, and `pg_authid`.

## Session guards applied by RoaGuard

- **MySQL / Percona / PXC:** `START TRANSACTION READ ONLY` per fetch batch;
  `SET SESSION max_execution_time=<ms>` (SELECT-only timeout, verified in
  `sql/sys_vars.cc`).
- **PostgreSQL 15–19:** role-level and connection-level
  `default_transaction_read_only=on`, `statement_timeout`, `lock_timeout`,
  `idle_in_transaction_session_timeout`, plus `BEGIN READ ONLY` per batch.
- **ProxySQL 3.x (Phase 2):** dedicated collector wrapper with
  `interpolateParams=true`; does NOT share MySQL session-init statements.
