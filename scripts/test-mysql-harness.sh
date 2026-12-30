#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Starts the hardened and weak MySQL 8.4 harness instances, runs `roaguard scan`
# against each, and proves the starter checks emit PASS on the hardened target
# and FAIL on the weak target.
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

PYTHON_BIN="${PYTHON_BIN:-python3}"
if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
  PYTHON_BIN="python"
fi
if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
  echo "test-mysql-harness: python is required to verify reports" >&2
  exit 2
fi

TMP_DIR="$(mktemp -d)"
compose() {
  docker compose -f "$COMPOSE_FILE" "$@"
}

cleanup() {
  local status=$?
  if [ "$status" -ne 0 ]; then
    echo "test-mysql-harness: failed (exit $status); container diagnostics:" >&2
    compose ps -a >&2 || true
    compose logs --no-color --tail=200 >&2 || true
  fi
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$TMP_DIR"
  exit "$status"
}
trap cleanup EXIT

echo "Starting MySQL harness containers..."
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
  local want_status="$4"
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
  if ! "$PYTHON_BIN" - "$report" "$want_status" <<'PY'
import json
import sys

report_path, want = sys.argv[1], sys.argv[2]
with open(report_path, "r", encoding="utf-8") as handle:
    report = json.load(handle)
expected = {"RG-MY-TLS-001": want, "RG-MY-NET-002": want}
got = {finding["check_id"]: finding["status"] for finding in report.get("findings", [])}
if got != expected:
    raise SystemExit(f"unexpected findings for {report_path}: {got!r}, want {expected!r}")
if len(report.get("targets", [])) != 1:
    raise SystemExit(f"expected one target in {report_path}")
PY
  then
    echo "FAIL: $name report check failed" >&2
    cat "$stdout" >&2 || true
    cat "$stderr" >&2 || true
    exit 1
  fi
  echo "PASS: $name scan exited $want_code with both starter checks $want_status"
}

run_scan mysql-hardened targets-hardened.yaml 0 PASS
run_scan mysql-weak targets-weak.yaml 1 FAIL

echo "MySQL hardened-vs-weak harness passed."
