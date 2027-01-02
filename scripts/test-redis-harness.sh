#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Sequential hardened/weak profiles for Redis 8.2/7.4 and Valkey 8.1/8.0 on
# host networking port 6390. Hardened profiles are TLS-only (proves the
# in-dialer TLS handshake) with the default user off and no requirepass.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HARNESS_DIR="$ROOT_DIR/deploy/redis-harness"
COMPOSE_FILE="$HARNESS_DIR/compose.yaml"

export ROAGUARD_SCAN_PASSWORD="${ROAGUARD_SCAN_PASSWORD:-roaguard-harness-test-only}"

command -v docker >/dev/null 2>&1 || { echo "test-redis-harness: docker is required" >&2; exit 2; }
docker compose version >/dev/null 2>&1 || { echo "test-redis-harness: docker compose v2 is required" >&2; exit 2; }
command -v openssl >/dev/null 2>&1 || { echo "test-redis-harness: openssl is required" >&2; exit 2; }
PYTHON_BIN="${PYTHON_BIN:-python3}"
command -v "$PYTHON_BIN" >/dev/null 2>&1 || PYTHON_BIN="python"
command -v "$PYTHON_BIN" >/dev/null 2>&1 || { echo "test-redis-harness: python is required" >&2; exit 2; }

TMP_DIR="$(mktemp -d)"
cleanup() {
  docker compose -f "$COMPOSE_FILE" down -v >/dev/null 2>&1 || true
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

TLS_DIR="$TMP_DIR/tls"
mkdir -p "$TLS_DIR"
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
  -subj "/CN=roaguard-harness-ca" \
  -keyout "$TLS_DIR/ca.key" -out "$TLS_DIR/ca.pem" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes \
  -subj "/CN=localhost" \
  -keyout "$TLS_DIR/server.key" -out "$TLS_DIR/server.csr" >/dev/null 2>&1
printf '[v3]\nsubjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' >"$TLS_DIR/server.ext"
openssl x509 -req -in "$TLS_DIR/server.csr" \
  -CA "$TLS_DIR/ca.pem" -CAkey "$TLS_DIR/ca.key" -CAcreateserial \
  -days 3650 -extfile "$TLS_DIR/server.ext" -extensions v3 -out "$TLS_DIR/server.crt" >/dev/null 2>&1
rm -f "$TLS_DIR/server.csr" "$TLS_DIR/server.ext" "$TLS_DIR/ca.key" "$TLS_DIR/ca.srl"
chmod 755 "$TLS_DIR"
chmod 644 "$TLS_DIR"/*
export ROAGUARD_REDIS_TLS_DIR="$TLS_DIR"

echo "test-redis-harness: building roaguard"
CGO_ENABLED=0 go build -trimpath -o "$TMP_DIR/roaguard" ./cmd/roaguard

render_conf() {
  local template="$1" out="$2"
  sed "s/__SCAN_PASSWORD__/${ROAGUARD_SCAN_PASSWORD}/g" "$template" >"$out"
  export ROAGUARD_REDIS_CONF="$out"
}

write_targets() {
  local path="$1" engine="$2" tls_extra="$3"
  cat >"$path" <<EOF
schema_version: 1
targets:
  - name: ${engine}-target
    engine: ${engine}
    flavor: ${engine}
    host: 127.0.0.1
    port: 6390
    mode: default
    auth:
      username: roaguard_scan
      password_env: ROAGUARD_SCAN_PASSWORD
${tls_extra}
EOF
}

write_targets "$TMP_DIR/targets-hardened-redis.yaml" redis "    tls:
      ca_file: ${TLS_DIR}/ca.pem"
write_targets "$TMP_DIR/targets-hardened-valkey.yaml" valkey "    tls:
      ca_file: ${TLS_DIR}/ca.pem"
write_targets "$TMP_DIR/targets-weak-redis.yaml" redis "    tls:
      verify: false"
write_targets "$TMP_DIR/targets-weak-valkey.yaml" valkey "    tls:
      verify: false"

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
  return 0
}

verify_report() {
  "$PYTHON_BIN" - "$1" "$2" <<'PY'
import json, sys, pathlib
path = pathlib.Path(sys.argv[1])
mode = sys.argv[2]
data = json.loads(path.read_text())
prefix = "RG-RD" if "redis" in mode else "RG-VK"
statuses = {f["check_id"]: f["status"] for f in data["findings"]}

def expect(suffix, want):
    check = f"{prefix}-{suffix}"
    got = statuses.get(check, "MISSING")
    if got != want:
        detail = next((f for f in data["findings"] if f["check_id"] == check), {})
        print(f"FAIL: {check} = {got}, want {want} ({path}) detail={detail}")
        sys.exit(1)
    print(f"ok: {check} = {got}")

for f in data["findings"]:
    if f["status"] == "ERROR":
        print(f"ERROR finding in {path.name}: {f}")

if mode.endswith("hardened"):
    for suffix in ["AUTH-001", "AUTH-002", "NET-001", "NET-002", "TLS-001", "TLS-002", "TLS-003", "TLS-004", "SEC-001", "SEC-002", "SEC-003", "LIFE-001"]:
        expect(suffix, "PASS")
else:
    for suffix in ["AUTH-001", "AUTH-002", "NET-001", "NET-002", "TLS-001", "TLS-002", "TLS-004", "SEC-001", "SEC-002", "SEC-003"]:
        expect(suffix, "FAIL")
    expect("LIFE-001", "PASS")
print(f"ok: {path.name} expectations met")
PY
}

# Empirical grants-pipe check (weak profile, after scan verification):
# probe the raw script (redis-cli does not treat # lines as comments on
# stdin), then execute the documented comment-filtered form and require
# the scanner user to exist afterwards.
verify_grants_pipe() {
  local service="$1" cli="$2" engine="$3"
  echo "test-redis-harness: grants pipe probe (raw, $service)"
  local raw_out
  raw_out=$("$TMP_DIR/roaguard" grants "$engine" --mode default \
    | sed "s/REPLACE_INTERACTIVELY/${ROAGUARD_SCAN_PASSWORD}/g" \
    | docker compose -f "$COMPOSE_FILE" exec -T "$service" "$cli" -p 6390 2>&1 || true)
  echo "raw pipe output:"
  printf '%s\n' "$raw_out" | head -10
  echo "test-redis-harness: grants pipe via documented filtered form ($service)"
  local filtered_out
  filtered_out=$("$TMP_DIR/roaguard" grants "$engine" --mode default \
    | sed "s/REPLACE_INTERACTIVELY/${ROAGUARD_SCAN_PASSWORD}/g" \
    | grep -v '^[[:space:]]*#' \
    | docker compose -f "$COMPOSE_FILE" exec -T "$service" "$cli" -p 6390 2>&1 || true)
  echo "filtered pipe output:"
  printf '%s\n' "$filtered_out" | head -10
  if grep -q "unknown command '#'" <<<"$filtered_out"; then
    echo "FAIL: redis-cli rejected '#' comment lines in filtered grants pipe" >&2
    exit 1
  fi
  local acl_list
  if ! acl_list="$(docker compose -f "$COMPOSE_FILE" exec -T "$service" "$cli" -p 6390 ACL LIST 2>&1)" || ! grep -q "user roaguard_scan" <<<"$acl_list"; then
    echo "FAIL: roaguard_scan not created by filtered grants pipe on $service" >&2
    exit 1
  fi
  echo "ok: filtered grants pipe created roaguard_scan on $service"
}

run_profile() {
  local service="$1" template="$2" targets="$3" report="$4" mode="$5"
  echo "test-redis-harness: starting $service"
  render_conf "$HARNESS_DIR/$template" "$TMP_DIR/redis.conf"
  docker compose -f "$COMPOSE_FILE" up -d --wait "$service" || {
    docker compose -f "$COMPOSE_FILE" logs --no-color "$service" || true
    exit 1
  }
  run_scan "$targets" "$report"
  verify_report "$report" "$mode"
  case "$mode" in
    redis-weak) verify_grants_pipe "$service" redis-cli redis ;;
    valkey-weak) verify_grants_pipe "$service" valkey-cli valkey ;;
  esac
  docker compose -f "$COMPOSE_FILE" down >/dev/null 2>&1 || true
}

run_profile redis-hardened redis-hardened.conf.tmpl "$TMP_DIR/targets-hardened-redis.yaml" "$TMP_DIR/redis-hardened.json" redis-hardened
run_profile redis-weak redis-weak.conf.tmpl "$TMP_DIR/targets-weak-redis.yaml" "$TMP_DIR/redis-weak.json" redis-weak
run_profile valkey-hardened redis-hardened.conf.tmpl "$TMP_DIR/targets-hardened-valkey.yaml" "$TMP_DIR/valkey-hardened.json" valkey-hardened
run_profile valkey-weak redis-weak.conf.tmpl "$TMP_DIR/targets-weak-valkey.yaml" "$TMP_DIR/valkey-weak.json" valkey-weak

echo "test-redis-harness: all expectations met"
