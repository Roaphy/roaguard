#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Shared init hook for the MySQL, Percona Server, and PXC harness containers.
# It applies the least-privilege default grants, the opt-in Mode B metadata
# views for a second scanner account, and profile-specific fixtures.
set -e

: "${ROAGUARD_SCAN_PASSWORD:?ROAGUARD_SCAN_PASSWORD is required}"
: "${MYSQL_ROOT_PASSWORD:?MYSQL_ROOT_PASSWORD is required}"
: "${HARNESS_PROFILE:?HARNESS_PROFILE is required}"

case "$ROAGUARD_SCAN_PASSWORD" in
  *[!A-Za-z0-9_-]*)
    echo "ROAGUARD_SCAN_PASSWORD must contain only letters, digits, '_' or '-'" >&2
    exit 1
    ;;
esac

root_sql() {
  mysql --protocol=socket -uroot -p"${MYSQL_ROOT_PASSWORD}" "$@"
}

# Default-mode scanner account: no schema DDL, no raw mysql.user hash column.
sed \
  -e "s/<SCANNER_HOST>/%/g" \
  -e "s/<SET_INTERACTIVELY>/${ROAGUARD_SCAN_PASSWORD}/g" \
  /grants/mysql-default.sql \
  | root_sql

# Mode B scanner account: a separate roaguard_scan_full user gets only the
# definer views in roaguard_meta plus the replication metadata table.
sed \
  -e "s/'roaguard_scan'@/'roaguard_scan_full'@/g" \
  -e "s/<SCANNER_HOST>/%/g" \
  -e "s/<SET_INTERACTIVELY>/${ROAGUARD_SCAN_PASSWORD}/g" \
  /grants/mysql-full-views.sql \
  | root_sql

case "$HARNESS_PROFILE" in
  mysql-hardened|percona-hardened|pxc-hardened|mysql80-hardened)
    root_sql -e "INSTALL COMPONENT 'file://component_validate_password';"
    root_sql -e "SET PERSIST validate_password.policy = 'MEDIUM'; SET PERSIST validate_password.length = 12;"
    if [ -f /usr/lib64/mysql/plugin/component_audit_log_filter.so ]; then
      root_sql <<'SQL'
CREATE TABLE IF NOT EXISTS mysql.audit_log_filter (
  filter_id INT UNSIGNED NOT NULL AUTO_INCREMENT,
  name VARCHAR(255) NOT NULL,
  filter JSON NOT NULL,
  PRIMARY KEY (filter_id),
  UNIQUE KEY filter_name (name)
) ENGINE=InnoDB CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_as_ci;
CREATE TABLE IF NOT EXISTS mysql.audit_log_user (
  username VARCHAR(32) NOT NULL,
  userhost VARCHAR(255) NOT NULL,
  filtername VARCHAR(255) NOT NULL,
  PRIMARY KEY (username, userhost),
  FOREIGN KEY (filtername) REFERENCES mysql.audit_log_filter(name)
) ENGINE=InnoDB CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_as_ci;
SQL
      root_sql -e "INSTALL COMPONENT 'file://component_audit_log_filter';"
    fi
    # Password-locking attribute on every enabled account satisfies AUTH-008
    # without loading an extra connection-throttling plugin.
    ACCOUNTS="/tmp/roaguard-accounts.$$"
    root_sql --batch --skip-column-names \
      -e "SELECT CONCAT('\`', User, '\`@\`', Host, '\`') FROM mysql.user WHERE account_locked = 'N'" \
      >"$ACCOUNTS"
    while IFS= read -r acct; do
      [ -n "$acct" ] || continue
      root_sql -e "ALTER USER ${acct} FAILED_LOGIN_ATTEMPTS 5 PASSWORD_LOCK_TIME 1;"
    done <"$ACCOUNTS"
    rm -f "$ACCOUNTS"
    if [ "$HARNESS_PROFILE" = "pxc-hardened" ]; then
      # The PXC entrypoint grants monitor broad system-schema access; the
      # harness does not use that account, so remove the schema grant.
      root_sql -e "REVOKE SELECT ON performance_schema.* FROM 'monitor'@'localhost';"
    fi
    ;;
  mysql-weak|percona-weak|pxc-weak|mysql80-weak)
    DEFINER_PRIV=SET_ANY_DEFINER
    if [ "$HARNESS_PROFILE" = "mysql80-weak" ]; then
      # MySQL 8.0 uses SET_USER_ID; 8.4 replaced it with SET_ANY_DEFINER.
      DEFINER_PRIV=SET_USER_ID
    fi
    root_sql <<SQL
CREATE USER IF NOT EXISTS 'root'@'%' IDENTIFIED BY 'WeakRoot1';
GRANT ALL ON *.* TO 'root'@'%' WITH GRANT OPTION;
CREATE USER IF NOT EXISTS 'weak_native'@'%' IDENTIFIED WITH mysql_native_password BY 'WeakNative1';
CREATE USER IF NOT EXISTS 'weak_empty'@'%' IDENTIFIED BY '';
CREATE USER IF NOT EXISTS ''@'%' IDENTIFIED BY 'WeakAnon1';
CREATE DATABASE IF NOT EXISTS test;
CREATE USER IF NOT EXISTS 'weak_super'@'%' IDENTIFIED BY 'WeakSuper1';
GRANT SUPER ON *.* TO 'weak_super'@'%';
CREATE USER IF NOT EXISTS 'weak_file'@'%' IDENTIFIED BY 'WeakFile1';
GRANT FILE ON *.* TO 'weak_file'@'%';
CREATE USER IF NOT EXISTS 'weak_admin'@'%' IDENTIFIED BY 'WeakAdmin1';
GRANT PROCESS, RELOAD, CREATE USER, SHUTDOWN ON *.* TO 'weak_admin'@'%' WITH GRANT OPTION;
CREATE USER IF NOT EXISTS 'weak_definer'@'%' IDENTIFIED BY 'WeakDefiner1';
GRANT ${DEFINER_PRIV} ON *.* TO 'weak_definer'@'%';
CREATE USER IF NOT EXISTS 'weak_sys'@'%' IDENTIFIED BY 'WeakSys1';
GRANT SELECT ON mysql.* TO 'weak_sys'@'%';
GRANT SELECT ON test.* TO 'weak_sys'@'%';
CREATE USER IF NOT EXISTS 'repl'@'%' IDENTIFIED BY 'WeakRepl1';
GRANT REPLICATION SLAVE ON *.* TO 'repl'@'%';
ALTER USER 'roaguard_scan'@'%' REQUIRE NONE;
SQL
    ;;
  *)
    echo "unknown HARNESS_PROFILE: $HARNESS_PROFILE" >&2
    exit 1
    ;;
esac
