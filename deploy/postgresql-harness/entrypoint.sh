#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copy the harness-only self-signed TLS certificate and key from the read-only
# bind mount into a postgres-owned directory, then run the official entrypoint.
set -eu

SRC=/harness-tls-src
DST=/tmp/roaguard-tls

mkdir -p "$DST"
cp "$SRC/server.crt" "$SRC/server.key" "$DST/"
chown -R postgres:postgres "$DST"
chmod 600 "$DST/server.key"
chmod 644 "$DST/server.crt"

exec docker-entrypoint.sh postgres "$@"
