#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Starts the MySQL 8.4, Percona Server 8.4, and single-node PXC 8.4 hardened
# and weak harness instances, runs default-mode and Mode B scans, and verifies
# every automated check's expected PASS/FAIL/MANUAL/SKIPPED outcome.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HARNESS_DIR="$ROOT_DIR/deploy/mysql-harness"
COMPOSE_FILE="$HARNESS_DIR/compose.yaml"

export ROAGUARD_SCAN_PASSWORD="${ROAGUARD_SCAN_PASSWORD:-roaguard-harness-test-only}"
export ROAGUARD_HARNESS_ROOT_PASSWORD="${ROAGUARD_HARNESS_ROOT_PASSWORD:-roaguard-root-harness-only}"

if ! command -v docker >/dev/null 2>&1; then
  echo "test-mysql-harness: docker is required" >&2
  exit 2
fi
if ! docker compose version >/dev/null 2>&1; then
  echo "test-mysql-harness: docker compose v2 is required" >&2
  exit 2
fi
if ! command -v openssl >/dev/null 2>&1; then
  echo "test-mysql-harness: openssl is required to generate harness TLS certificates" >&2
  exit 2
fi

PYTHON_BIN="${PYTHON_BIN:-python3}"
if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
  PYTHON_BIN="python"
fi
if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
  echo "test-mysql-harness: python is required to verify reports" >&2
  exit 2
fi

TMP_DIR="$(mktemp -d)"
TLS_HARDENED="$TMP_DIR/tls-hardened"
TLS_WEAK="$TMP_DIR/tls-weak"

generate_tls() {
  local dir="$1"
  local days="$2"
  mkdir -p "$dir"
  openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
    -subj "/CN=roaguard-harness-ca" \
    -keyout "$dir/ca.key" -out "$dir/ca.pem" >/dev/null 2>&1
  openssl req -newkey rsa:2048 -nodes \
    -subj "/CN=localhost" \
    -keyout "$dir/server.key" -out "$dir/server.csr" >/dev/null 2>&1
  printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' >"$dir/server.ext"
  openssl x509 -req -in "$dir/server.csr" \
    -CA "$dir/ca.pem" -CAkey "$dir/ca.key" -CAcreateserial \
    -days "$days" -extfile "$dir/server.ext" -out "$dir/server.crt" >/dev/null 2>&1
  rm -f "$dir/server.csr" "$dir/server.ext" "$dir/ca.key" "$dir/ca.srl"
  chmod 755 "$dir"
  chmod 644 "$dir"/*
}

generate_tls "$TLS_HARDENED" 3650
generate_tls "$TLS_WEAK" 1
chmod 755 "$TMP_DIR"
export ROAGUARD_MYSQL_TLS_HARDENED="$TLS_HARDENED"
export ROAGUARD_MYSQL_TLS_WEAK="$TLS_WEAK"

compose() {
  docker compose -f "$COMPOSE_FILE" "$@"
}

cleanup() {
  local status=$?
  if [ "$status" -ne 0 ]; then
    echo "test-mysql-harness: failed (exit $status); container diagnostics:" >&2
    compose ps -a >&2 || true
    compose run --rm --no-deps --user 999:999 --entrypoint sh mysql-hardened -c 'id; ls -ld /var/lib/mysql-keyring; mount | grep mysql-keyring || true; touch /var/lib/mysql-keyring/.probe && echo probe-ok || echo probe-fail; printf "" > /var/lib/mysql-keyring/component_keyring_file && echo create-ok || echo create-fail; ls -la /var/lib/mysql-keyring; mkdir -p /tmp/probe-data; mysqld --initialize-insecure --datadir=/tmp/probe-data --log-error-verbosity=3; echo mysqld-rc=$?; ls -la /var/lib/mysql-keyring' >&2 || true
    compose run --rm --no-deps --user 1001:1001 --entrypoint sh percona-hardened -c 'id; ls -ld /var/lib/mysql-keyring; touch /var/lib/mysql-keyring/.probe && echo probe-ok || echo probe-fail' >&2 || true
    compose logs --no-color --tail=1200 >&2 || true
  fi
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$TMP_DIR"
  exit "$status"
}
trap cleanup EXIT

echo "Starting MySQL, Percona, and PXC harness containers..."
compose up -d --wait --quiet-pull

echo "Configuring a plaintext replication channel fixture on mysql-weak..."
compose exec -T mysql-weak mysql --protocol=socket -uroot -p"$ROAGUARD_HARNESS_ROOT_PASSWORD" \
  -e "CHANGE REPLICATION SOURCE TO SOURCE_HOST='127.0.0.1', SOURCE_PORT=1, SOURCE_SSL=0, SOURCE_CONNECT_RETRY=1; START REPLICA;"
sleep 1

echo "Building roaguard..."
(
  cd "$ROOT_DIR"
  CGO_ENABLED=0 go build -o "$TMP_DIR/roaguard" ./cmd/roaguard
)

run_scan() {
  local name="$1"
  local targets="$2"
  local want_code="$3"
  local report="$TMP_DIR/${name}.json"
  local db="$TMP_DIR/${name}.db"
  local stdout="$TMP_DIR/${name}.out"
  local stderr="$TMP_DIR/${name}.err"
  local code=0

  set +e
  "$TMP_DIR/roaguard" scan \
    --allowlist "$HARNESS_DIR/allowlist.yaml" \
    --targets "$HARNESS_DIR/$targets" \
    --db "$db" \
    --report "$report" \
    >"$stdout" 2>"$stderr"
  code=$?
  set -e

  if [ "$code" -ne "$want_code" ]; then
    echo "FAIL: $name scan exited $code, want $want_code" >&2
    cat "$stdout" >&2 || true
    cat "$stderr" >&2 || true
    if [ -f "$report" ]; then
      "$PYTHON_BIN" - "$report" >&2 <<'PY' || true
import json
import sys
with open(sys.argv[1], "r", encoding="utf-8") as handle:
    report = json.load(handle)
for finding in report.get("findings", []):
    if finding.get("status") not in {"PASS", "MANUAL"}:
        print(finding.get("target"), finding.get("check_id"), finding.get("status"), finding.get("reason"), finding.get("redacted_evidence"))
PY
    fi
    return 1
  fi
}

run_scan hardened targets-hardened.yaml 0
run_scan weak targets-weak.yaml 1

echo "Validating harness report outcomes..."
"$PYTHON_BIN" "$HARNESS_DIR/verify.py" "$TMP_DIR/hardened.json" "$TMP_DIR/weak.json"

echo "MySQL/Percona/PXC hardened-vs-weak harness passed."
