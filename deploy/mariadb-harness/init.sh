#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Shared init hook for MariaDB harness containers (hardened 11.4 / weak 10.11).
set -e

: "${ROAGUARD_SCAN_PASSWORD:?ROAGUARD_SCAN_PASSWORD is required}"
: "${HARNESS_PROFILE:?HARNESS_PROFILE is required}"

case "$ROAGUARD_SCAN_PASSWORD" in
  *[!A-Za-z0-9_-]*)
    echo "ROAGUARD_SCAN_PASSWORD must contain only letters, digits, '_' or '-'" >&2
    exit 1
    ;;
esac

root_sql() {
  mariadb --protocol=socket -uroot -p"${MARIADB_ROOT_PASSWORD:?MARIADB_ROOT_PASSWORD is required}" "$@"
}

# Hardened profile gets this directory from a tmpfs mount (init scripts run
# as the mysql user and cannot create it under /var/lib).
mkdir -p /var/lib/mysql-files 2>/dev/null || true

# Default-mode scanner account (zero-DDL grants from the shipped script).
if [ "$HARNESS_PROFILE" = "mariadb-weak" ]; then
  # Weak profile intentionally drops the REQUIRE SSL clause.
  sed \
    -e "s/<SCANNER_HOST>/%/g" \
    -e "s/<SET_INTERACTIVELY>/${ROAGUARD_SCAN_PASSWORD}/g" \
    -e "s/REQUIRE SSL/REQUIRE NONE/g" \
    /grants/mariadb-default.sql \
    | root_sql
else
  sed \
    -e "s/<SCANNER_HOST>/%/g" \
    -e "s/<SET_INTERACTIVELY>/${ROAGUARD_SCAN_PASSWORD}/g" \
    /grants/mariadb-default.sql \
    | root_sql
fi

# Mode B scanner account (separate user, views only).
if [ "$HARNESS_PROFILE" = "mariadb-weak" ]; then
  sed \
    -e "s/'roaguard_scan'@/'roaguard_scan_full'@/g" \
    -e "s/<SCANNER_HOST>/%/g" \
    -e "s/<SET_INTERACTIVELY>/${ROAGUARD_SCAN_PASSWORD}/g" \
    -e "s/REQUIRE SSL/REQUIRE NONE/g" \
    /grants/mariadb-full-views.sql \
    | root_sql
else
  sed \
    -e "s/'roaguard_scan'@/'roaguard_scan_full'@/g" \
    -e "s/<SCANNER_HOST>/%/g" \
    -e "s/<SET_INTERACTIVELY>/${ROAGUARD_SCAN_PASSWORD}/g" \
    /grants/mariadb-full-views.sql \
    | root_sql
fi

case "$HARNESS_PROFILE" in
  mariadb-hardened)
    ;;
  mariadb-weak)
    root_sql <<'SQL'
CREATE USER IF NOT EXISTS 'weak_empty'@'%' IDENTIFIED BY '';
CREATE USER IF NOT EXISTS ''@'%' IDENTIFIED BY 'WeakAnon1';
SET SESSION old_passwords = 1;
CREATE USER IF NOT EXISTS 'weak_old'@'%' IDENTIFIED BY 'WeakOld1';
SET SESSION old_passwords = 0;
CREATE USER IF NOT EXISTS 'weak_super'@'%' IDENTIFIED BY 'WeakSuper1';
GRANT SUPER ON *.* TO 'weak_super'@'%';
SQL
    ;;
  *)
    echo "unknown HARNESS_PROFILE: $HARNESS_PROFILE" >&2
    exit 1
    ;;
esac
