#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copy the harness-only self-signed TLS certificate and key from the read-only
# bind mount into a postgres-owned directory. Hardened targets also install the
# third-party pgaudit package so RG-PG-AUD-001 can be live-tested.
set -eu

if [ "${ROAGUARD_INSTALL_PGAUDIT:-0}" = "1" ]; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq --no-install-recommends "postgresql-${PG_MAJOR}-pgaudit" >/dev/null
  rm -rf /var/lib/apt/lists/*
fi

SRC=/harness-tls-src
DST=/tmp/roaguard-tls

mkdir -p "$DST"
cp "$SRC/server.crt" "$SRC/server.key" "$DST/"
chown -R postgres:postgres "$DST"
chmod 600 "$DST/server.key"
chmod 644 "$DST/server.crt"

exec docker-entrypoint.sh postgres "$@"
