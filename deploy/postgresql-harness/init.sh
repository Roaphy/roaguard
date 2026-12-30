#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Official postgres image init hook: apply the least-privilege default role
# grants and set the harness-only scanner password from the environment.
set -eu

: "${ROAGUARD_SCAN_PASSWORD:?ROAGUARD_SCAN_PASSWORD is required}"
: "${POSTGRES_PASSWORD:?POSTGRES_PASSWORD is required}"

case "$ROAGUARD_SCAN_PASSWORD" in
  *[!A-Za-z0-9_-]*)
    echo "ROAGUARD_SCAN_PASSWORD must contain only letters, digits, '_' or '-'" >&2
    exit 1
    ;;
esac

PGHOST= PGHOSTADDR= psql -v ON_ERROR_STOP=1 --no-password \
  --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -f /grants/postgresql-default.sql

PGHOST= PGHOSTADDR= psql -v ON_ERROR_STOP=1 --no-password \
  --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v scan_password="$ROAGUARD_SCAN_PASSWORD" <<'SQL'
ALTER ROLE roaguard_scan PASSWORD :'scan_password';
SQL
