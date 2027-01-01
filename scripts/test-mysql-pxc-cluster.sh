#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Bootstraps a three-node Percona XtraDB Cluster 8.4, verifies cluster
# membership, scans the bootstrap node in Mode B, and checks the PXC and
# general hardened outcomes.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HARNESS_DIR="$ROOT_DIR/deploy/mysql-harness"
COMPOSE_FILE="$HARNESS_DIR/compose-pxc-cluster.yaml"

export ROAGUARD_SCAN_PASSWORD="${ROAGUARD_SCAN_PASSWORD:-roaguard-harness-test-only}"
export ROAGUARD_HARNESS_ROOT_PASSWORD="${ROAGUARD_HARNESS_ROOT_PASSWORD:-roaguard-root-harness-only}"

if ! command -v docker >/dev/null 2>&1; then
  echo "test-mysql-pxc-cluster: docker is required" >&2
  exit 2
fi
if ! docker compose version >/dev/null 2>&1; then
  echo "test-mysql-pxc-cluster: docker compose v2 is required" >&2
  exit 2
fi
if ! command -v openssl >/dev/null 2>&1; then
  echo "test-mysql-pxc-cluster: openssl is required to generate cluster TLS certificates" >&2
  exit 2
fi

PYTHON_BIN="${PYTHON_BIN:-python3}"
if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
  PYTHON_BIN="python"
fi
if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
  echo "test-mysql-pxc-cluster: python is required to verify reports" >&2
  exit 2
fi

TMP_DIR="$(mktemp -d)"
TLS_DIR="$TMP_DIR/tls"
mkdir -p "$TLS_DIR"
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
  -subj "/CN=roaguard-pxc-harness-ca" \
  -keyout "$TLS_DIR/ca.key" -out "$TLS_DIR/ca.pem" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes \
  -subj "/CN=pxc1" \
  -keyout "$TLS_DIR/server.key" -out "$TLS_DIR/server.csr" >/dev/null 2>&1
printf 'subjectAltName=DNS:pxc1,DNS:pxc2,DNS:pxc3,DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth,clientAuth\n' >"$TLS_DIR/server.ext"
openssl x509 -req -in "$TLS_DIR/server.csr" \
  -CA "$TLS_DIR/ca.pem" -CAkey "$TLS_DIR/ca.key" -CAcreateserial \
  -days 3650 -extfile "$TLS_DIR/server.ext" -out "$TLS_DIR/server.crt" >/dev/null 2>&1
rm -f "$TLS_DIR/server.csr" "$TLS_DIR/server.ext" "$TLS_DIR/ca.key" "$TLS_DIR/ca.srl"
chmod 755 "$TMP_DIR" "$TLS_DIR"
chmod 644 "$TLS_DIR"/*
KEYRING_DIR="$TMP_DIR/keyring"
mkdir -p "$KEYRING_DIR"
chmod 777 "$KEYRING_DIR"
export ROAGUARD_MYSQL_PXC_TLS="$TLS_DIR"
export ROAGUARD_MYSQL_PXC_KEYRING="$KEYRING_DIR"

compose() {
  docker compose -f "$COMPOSE_FILE" "$@"
}

cleanup() {
  local status=$?
  if [ "$status" -ne 0 ]; then
    echo "test-mysql-pxc-cluster: failed (exit $status); container diagnostics:" >&2
    compose ps -a >&2 || true
    compose logs --no-color --tail=1200 >&2 || true
  fi
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$TMP_DIR"
  exit "$status"
}
trap cleanup EXIT

echo "Starting three-node PXC cluster..."
compose up -d --wait --quiet-pull

echo "Waiting for all three cluster nodes to sync..."
cluster_ready=0
for _ in $(seq 1 60); do
  state="$(compose exec -T -e MYSQL_PWD="$ROAGUARD_SCAN_PASSWORD" pxc1 \
    mysql -h127.0.0.1 --protocol=TCP --ssl-mode=REQUIRED -uroaguard_scan \
    --batch --skip-column-names \
    -e "SELECT CONCAT((SELECT VARIABLE_VALUE FROM performance_schema.global_status WHERE VARIABLE_NAME='wsrep_cluster_size'), ':', (SELECT VARIABLE_VALUE FROM performance_schema.global_status WHERE VARIABLE_NAME='wsrep_cluster_status'), ':', (SELECT VARIABLE_VALUE FROM performance_schema.global_status WHERE VARIABLE_NAME='wsrep_local_state_comment'));" 2>&1 || true)"
  if [ "$state" = "3:Primary:Synced" ]; then
    cluster_ready=1
    break
  fi
  sleep 2
done
if [ "$cluster_ready" -ne 1 ]; then
  echo "FAIL: PXC cluster did not reach 3:Primary:Synced (last state: ${state:-none})" >&2
  exit 1
fi

echo "Building roaguard..."
(
  cd "$ROOT_DIR"
  CGO_ENABLED=0 go build -o "$TMP_DIR/roaguard" ./cmd/roaguard
)

report="$TMP_DIR/pxc-cluster.json"
"$TMP_DIR/roaguard" scan \
  --allowlist "$HARNESS_DIR/allowlist.yaml" \
  --targets "$HARNESS_DIR/targets-pxc-cluster.yaml" \
  --db "$TMP_DIR/pxc-cluster.db" \
  --report "$report"

"$PYTHON_BIN" - "$report" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as handle:
    report = json.load(handle)
findings = {f["check_id"]: f for f in report.get("findings", [])}
expected = {
    "RG-MY-PXC-001": "PASS",
    "RG-MY-PXC-002": "PASS",
    "RG-MY-PXC-003": "PASS",
    "RG-MY-PXC-004": "MANUAL",
    "RG-MY-AUD-001": "PASS",
    "RG-MY-AUTH-001": "PASS",
    "RG-MY-LIFE-001": "PASS",
}
errors = []
for check_id, want in expected.items():
    got = findings.get(check_id, {}).get("status")
    if got != want:
        errors.append(f"{check_id}: got {got}, want {want} ({findings.get(check_id, {}).get('reason')})")
for finding in report.get("findings", []):
    if finding.get("status") in {"FAIL", "ERROR"}:
        errors.append(f"{finding.get('check_id')}: unexpected {finding.get('status')} ({finding.get('reason')})")
if len(report.get("targets", [])) != 1:
    errors.append("expected one target in cluster report")
if errors:
    raise SystemExit("\n".join(errors))
print(f"PXC cluster scan verified: {len(findings)} findings, no FAIL/ERROR.")
PY

echo "PXC three-node cluster harness passed."
