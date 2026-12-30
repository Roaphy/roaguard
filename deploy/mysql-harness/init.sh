#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Official mysql image init hook: apply the least-privilege default grants with
# harness-only credentials supplied through the environment.
set -eu

: "${ROAGUARD_SCAN_PASSWORD:?ROAGUARD_SCAN_PASSWORD is required}"
: "${MYSQL_ROOT_PASSWORD:?MYSQL_ROOT_PASSWORD is required}"

case "$ROAGUARD_SCAN_PASSWORD" in
  *[!A-Za-z0-9_-]*)
    echo "ROAGUARD_SCAN_PASSWORD must contain only letters, digits, '_' or '-'" >&2
    exit 1
    ;;
esac

sed \
  -e "s/<SCANNER_HOST>/%/g" \
  -e "s/<SET_INTERACTIVELY>/${ROAGUARD_SCAN_PASSWORD}/g" \
  /grants/mysql-default.sql \
  | mysql -uroot -p"${MYSQL_ROOT_PASSWORD}"
