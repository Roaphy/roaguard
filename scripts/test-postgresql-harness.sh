#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Starts the hardened and weak PostgreSQL 17 harness instances, runs
# `roaguard scan` against each, and proves the starter checks emit PASS on the
# hardened target and FAIL on the weak target.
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
    compose logs --no-color --tail=200 >&2 || true
  fi
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$TMP_DIR"
  exit "$status"
}
trap cleanup EXIT

echo "Starting PostgreSQL harness containers..."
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
  local want_statuses="$4"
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
    return 1
  fi
  if ! "$PYTHON_BIN" - "$report" "$want_statuses" <<'PY'
import json
import sys

report_path, want_path = sys.argv[1], sys.argv[2]
with open(want_path, "r", encoding="utf-8") as handle:
    want = json.load(handle)
with open(report_path, "r", encoding="utf-8") as handle:
    report = json.load(handle)
got = {finding["check_id"]: finding["status"] for finding in report.get("findings", [])}
if got != want:
    raise SystemExit(f"unexpected findings for {report_path}: {got!r}, want {want!r}")
if len(report.get("targets", [])) != 1:
    raise SystemExit(f"expected one target in {report_path}")
for finding in report.get("findings", []):
    if finding["check_id"] != "RG-PG-AUTH-004":
        continue
    evidence = finding.get("redacted_evidence", [])
    if finding["status"] == "PASS" and evidence != [{"matched_rows": 0}]:
        raise SystemExit(f"rows_none PASS missing summary evidence: {evidence!r}")
    if finding["status"] == "FAIL" and not any(row.get("auth_method") == "trust" for row in evidence):
        raise SystemExit(f"rows_none FAIL missing offending trust rule metadata: {evidence!r}")
PY
  then
    echo "FAIL: $name report check failed" >&2
    cat "$stdout" >&2 || true
    cat "$stderr" >&2 || true
    exit 1
  fi
  echo "PASS: $name scan exited $want_code with expected check statuses"
}

cat >"$TMP_DIR/want-hardened.json" <<'JSON'
{"RG-PG-TLS-001": "PASS", "RG-PG-AUTH-001": "PASS", "RG-PG-AUTH-004": "PASS"}
JSON
cat >"$TMP_DIR/want-weak.json" <<'JSON'
{"RG-PG-TLS-001": "PASS", "RG-PG-AUTH-001": "FAIL", "RG-PG-AUTH-004": "FAIL"}
JSON

run_scan postgresql-hardened targets-hardened.yaml 0 "$TMP_DIR/want-hardened.json"
run_scan postgresql-weak targets-weak.yaml 1 "$TMP_DIR/want-weak.json"

echo "PostgreSQL hardened-vs-weak harness passed."
