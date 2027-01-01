#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Starts PostgreSQL 15, 17, and 18 hardened and weak harness instances, runs
# default-mode and Mode B scans against every instance, and verifies every
# automated check's expected live PASS/FAIL/MANUAL/SKIPPED outcome.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HARNESS_DIR="$ROOT_DIR/deploy/postgresql-harness"
COMPOSE_FILE="$HARNESS_DIR/compose.yaml"

export ROAGUARD_SCAN_PASSWORD="${ROAGUARD_SCAN_PASSWORD:-roaguard-harness-test-only}"
export ROAGUARD_HARNESS_ROOT_PASSWORD="${ROAGUARD_HARNESS_ROOT_PASSWORD:-roaguard-root-harness-only}"

if ! command -v docker >/dev/null 2>&1; then
  echo "test-postgresql-harness: docker is required" >&2
  exit 2
fi
if ! docker compose version >/dev/null 2>&1; then
  echo "test-postgresql-harness: docker compose v2 is required" >&2
  exit 2
fi
if ! command -v openssl >/dev/null 2>&1; then
  echo "test-postgresql-harness: openssl is required to generate harness TLS certificates" >&2
  exit 2
fi

PYTHON_BIN="${PYTHON_BIN:-python3}"
if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
  PYTHON_BIN="python"
fi
if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
  echo "test-postgresql-harness: python is required to verify reports" >&2
  exit 2
fi

TMP_DIR="$(mktemp -d)"
TLS_DIR="$TMP_DIR/tls"
mkdir -p "$TLS_DIR"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  -keyout "$TLS_DIR/server.key" -out "$TLS_DIR/server.crt" >/dev/null 2>&1
chmod 755 "$TMP_DIR" "$TLS_DIR"
chmod 600 "$TLS_DIR/server.key"
chmod 644 "$TLS_DIR/server.crt"
export ROAGUARD_PG_TLS_SRC="$TLS_DIR"

compose() {
  docker compose -f "$COMPOSE_FILE" "$@"
}

cleanup() {
  local status=$?
  if [ "$status" -ne 0 ]; then
    echo "test-postgresql-harness: failed (exit $status); container diagnostics:" >&2
    compose ps -a >&2 || true
    compose logs --no-color --tail=300 >&2 || true
  fi
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$TMP_DIR"
  exit "$status"
}
trap cleanup EXIT

echo "Starting PostgreSQL 15/17/18 hardened and weak harness containers..."
compose up -d --wait --quiet-pull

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
        print(
            finding.get("target"),
            finding.get("check_id"),
            finding.get("status"),
            finding.get("reason"),
            finding.get("redacted_evidence"),
        )
PY
    fi
    return 1
  fi
}

run_scan hardened targets-hardened.yaml 0
run_scan weak targets-weak.yaml 1

echo "Validating harness report outcomes..."
"$PYTHON_BIN" "$ROOT_DIR/deploy/postgresql-harness/verify.py" \
  "$TMP_DIR/hardened.json" "$TMP_DIR/weak.json"

echo "PostgreSQL 15/17/18 hardened-vs-weak harness passed."
