#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Starts ProxySQL 3.0.7 weak and hardened profiles sequentially (host
# networking, shared admin port 6032), scans each in default (stats) and
# full (admin) tiers, verifies outcomes, and asserts that full-mode scans
# leave main config state byte-identical.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HARNESS_DIR="$ROOT_DIR/deploy/proxysql-harness"
COMPOSE_FILE="$HARNESS_DIR/compose.yaml"
CLIENT_IMAGE="mariadb:11.4@sha256:a106fece95d9c406df814614fb6c7922df0687a04b38810c794223e12758eca0"

command -v docker >/dev/null 2>&1 || { echo "test-proxysql-harness: docker is required" >&2; exit 2; }
docker compose version >/dev/null 2>&1 || { echo "test-proxysql-harness: docker compose v2 is required" >&2; exit 2; }
PYTHON_BIN="${PYTHON_BIN:-python3}"
command -v "$PYTHON_BIN" >/dev/null 2>&1 || PYTHON_BIN="python"
command -v "$PYTHON_BIN" >/dev/null 2>&1 || { echo "test-proxysql-harness: python is required" >&2; exit 2; }

TMP_DIR="$(mktemp -d)"
cleanup() {
  docker compose -f "$COMPOSE_FILE" down -v >/dev/null 2>&1 || true
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

echo "test-proxysql-harness: building roaguard"
CGO_ENABLED=0 go build -trimpath -o "$TMP_DIR/roaguard" ./cmd/roaguard

snapshot_config() {
  local user="$1" password="$2" outfile="$3"
  docker run --rm --network host -e MYSQL_PWD="$password" "$CLIENT_IMAGE" \
    mariadb -h127.0.0.1 -P6032 -u"$user" -N -B -e "
      SELECT variable_name, variable_value FROM main.global_variables ORDER BY variable_name;
      SELECT username, default_hostgroup FROM main.mysql_users ORDER BY username;
      SELECT hostgroup_id, hostname, port FROM main.mysql_servers ORDER BY hostgroup_id, hostname;
      SELECT rule_id, active FROM main.mysql_query_rules ORDER BY rule_id;
    " >"$outfile"
  sha256sum "$outfile" | awk '{print $1}'
}

write_targets() {
  local path="$1" mode="$2" user="$3" envvar="$4"
  cat >"$path" <<EOF
schema_version: 1
targets:
  - name: proxysql-target
    engine: proxysql
    host: 127.0.0.1
    port: 6032
    mode: ${mode}
    auth:
      username: ${user}
      password_env: ${envvar}
EOF
}

run_scan() {
  local targets="$1" report="$2"
  set +e
  "$TMP_DIR/roaguard" scan \
    --allowlist "$HARNESS_DIR/allowlist.yaml" \
    --targets "$targets" \
    --db "$TMP_DIR/scan.db" \
    --report "$report" \
    --format json >/dev/null
  local rc=$?
  set -e
  echo "scan exit=$rc targets=$targets"
  # 0/1/3 are all legitimate scan outcomes; assertions read the JSON report.
  # Roaguard stamps read_write_credential_warning on full-mode reports.
  return 0
}

verify_report() {
  "$PYTHON_BIN" - "$1" "$2" <<'PY'
import json, sys, pathlib
path = pathlib.Path(sys.argv[1])
mode = sys.argv[2]
data = json.loads(path.read_text())
statuses = {f["check_id"]: f["status"] for f in data["findings"]}
warning = data.get("read_write_credential_warning", "")

def expect(check, want):
    got = statuses.get(check, "MISSING")
    if got != want:
        detail = next((f for f in data["findings"] if f["check_id"] == check), {})
        print(f"FAIL: {check} = {got}, want {want} ({path}) detail={detail}")
        sys.exit(1)
    print(f"ok: {check} = {got}")

if mode == "weak-default":
    expect("RG-PX-AUTH-001", "MANUAL")
    expect("RG-PX-AUTH-003", "MANUAL")
    expect("RG-PX-NET-001", "MANUAL")
    if warning:
        print("FAIL: default mode must not stamp read_write_credential_warning")
        sys.exit(1)
elif mode == "weak-full":
    expect("RG-PX-AUTH-001", "FAIL")
    expect("RG-PX-AUTH-002", "FAIL")
    expect("RG-PX-AUTH-003", "FAIL")
    expect("RG-PX-NET-001", "FAIL")
    expect("RG-PX-MON-001", "FAIL")
    if "read-write credentials" not in warning:
        print(f"FAIL: full-mode warning missing: {warning!r}")
        sys.exit(1)
elif mode == "hardened-default":
    expect("RG-PX-AUTH-001", "MANUAL")
    if warning:
        print("FAIL: default mode must not stamp read_write_credential_warning")
        sys.exit(1)
elif mode == "hardened-full":
    for check in ["RG-PX-AUTH-001", "RG-PX-AUTH-002", "RG-PX-AUTH-003", "RG-PX-NET-001", "RG-PX-MON-001", "RG-PX-LIFE-001"]:
        expect(check, "PASS")
    if "read-write credentials" not in warning:
        print(f"FAIL: full-mode warning missing: {warning!r}")
        sys.exit(1)
print(f"ok: {path.name} expectations met")
PY
}

# ---- Weak profile (default stats tier + full admin tier) ----
export ROAGUARD_PROXYSQL_STATS_PASSWORD="stats"
export ROAGUARD_PROXYSQL_ADMIN_PASSWORD="harness-admin-weak"
write_targets "$TMP_DIR/targets-weak-default.yaml" default stats ROAGUARD_PROXYSQL_STATS_PASSWORD
write_targets "$TMP_DIR/targets-weak-full.yaml" full roaguard_admin ROAGUARD_PROXYSQL_ADMIN_PASSWORD

echo "test-proxysql-harness: starting ProxySQL weak profile"
docker compose -f "$COMPOSE_FILE" up -d --wait proxysql-weak || { docker compose -f "$COMPOSE_FILE" logs --no-color proxysql-weak || true; exit 1; }
run_scan "$TMP_DIR/targets-weak-default.yaml" "$TMP_DIR/weak-default.json"
verify_report "$TMP_DIR/weak-default.json" weak-default

BEFORE="$(snapshot_config roaguard_admin harness-admin-weak "$TMP_DIR/weak-before.txt")"
run_scan "$TMP_DIR/targets-weak-full.yaml" "$TMP_DIR/weak-full.json"
verify_report "$TMP_DIR/weak-full.json" weak-full
AFTER="$(snapshot_config roaguard_admin harness-admin-weak "$TMP_DIR/weak-after.txt")"
if [ "$BEFORE" != "$AFTER" ]; then
  echo "FAIL: weak full-mode scan mutated ProxySQL main config state" >&2
  diff "$TMP_DIR/weak-before.txt" "$TMP_DIR/weak-after.txt" || true
  exit 1
fi
echo "ok: weak full-mode scan left main config unchanged ($BEFORE)"
docker compose -f "$COMPOSE_FILE" down >/dev/null 2>&1 || true

# ---- Hardened profile ----
export ROAGUARD_PROXYSQL_STATS_PASSWORD="harness-stats-strong"
export ROAGUARD_PROXYSQL_ADMIN_PASSWORD="harness-admin-strong"
write_targets "$TMP_DIR/targets-hardened-default.yaml" default roaguard_stats ROAGUARD_PROXYSQL_STATS_PASSWORD
write_targets "$TMP_DIR/targets-hardened-full.yaml" full roaguard_admin ROAGUARD_PROXYSQL_ADMIN_PASSWORD

echo "test-proxysql-harness: starting ProxySQL hardened profile"
docker compose -f "$COMPOSE_FILE" up -d --wait proxysql-hardened || { docker compose -f "$COMPOSE_FILE" logs --no-color proxysql-hardened || true; exit 1; }
run_scan "$TMP_DIR/targets-hardened-default.yaml" "$TMP_DIR/hardened-default.json"
verify_report "$TMP_DIR/hardened-default.json" hardened-default

BEFORE="$(snapshot_config roaguard_admin harness-admin-strong "$TMP_DIR/hardened-before.txt")"
run_scan "$TMP_DIR/targets-hardened-full.yaml" "$TMP_DIR/hardened-full.json"
verify_report "$TMP_DIR/hardened-full.json" hardened-full
AFTER="$(snapshot_config roaguard_admin harness-admin-strong "$TMP_DIR/hardened-after.txt")"
if [ "$BEFORE" != "$AFTER" ]; then
  echo "FAIL: hardened full-mode scan mutated ProxySQL main config state" >&2
  diff "$TMP_DIR/hardened-before.txt" "$TMP_DIR/hardened-after.txt" || true
  exit 1
fi
echo "ok: hardened full-mode scan left main config unchanged ($BEFORE)"
echo "test-proxysql-harness: all expectations met"
