#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Sequential hardened/weak profiles for Redis Sentinel 8.2/7.4 and Valkey
# Sentinel 8.1/8.0 (each paired with a same-version master) on host
# networking. Hardened Sentinels are TLS-only (proves the in-dialer TLS
# handshake) with the default user off and dedicated peer/master auth;
# weak Sentinels are plaintext with the factory default user.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HARNESS_DIR="$ROOT_DIR/deploy/sentinel-harness"
COMPOSE_FILE="$HARNESS_DIR/compose.yaml"

export ROAGUARD_SCAN_PASSWORD="${ROAGUARD_SCAN_PASSWORD:-roaguard-harness-test-only}"
ROAGUARD_MASTER_PASSWORD="${ROAGUARD_MASTER_PASSWORD:-roaguard-harness-master-only}"
ROAGUARD_PEER_PASSWORD="${ROAGUARD_PEER_PASSWORD:-roaguard-harness-peer-only}"

command -v docker >/dev/null 2>&1 || { echo "test-sentinel-harness: docker is required" >&2; exit 2; }
docker compose version >/dev/null 2>&1 || { echo "test-sentinel-harness: docker compose v2 is required" >&2; exit 2; }
command -v openssl >/dev/null 2>&1 || { echo "test-sentinel-harness: openssl is required" >&2; exit 2; }
PYTHON_BIN="${PYTHON_BIN:-python3}"
command -v "$PYTHON_BIN" >/dev/null 2>&1 || PYTHON_BIN="python"
command -v "$PYTHON_BIN" >/dev/null 2>&1 || { echo "test-sentinel-harness: python is required" >&2; exit 2; }

TMP_DIR="$(mktemp -d)"
cleanup() {
  docker compose -f "$COMPOSE_FILE" down -v >/dev/null 2>&1 || true
  # Sentinel rewrites sentinel.conf as the container user; a plain rm can
  # fail on those files, and leftover runner temp files are harmless.
  chmod -R u+rwX "$TMP_DIR" >/dev/null 2>&1 || true
  rm -rf "$TMP_DIR" >/dev/null 2>&1 || true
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
export ROAGUARD_SENTINEL_TLS_DIR="$TLS_DIR"

echo "test-sentinel-harness: building roaguard"
CGO_ENABLED=0 go build -trimpath -o "$TMP_DIR/roaguard" ./cmd/roaguard

write_targets() {
  local path="$1" flavor="$2" tls_extra="$3"
  cat >"$path" <<EOF
schema_version: 1
targets:
  - name: sentinel-${flavor}-target
    engine: sentinel
    flavor: ${flavor}
    host: 127.0.0.1
    port: 26379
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

write_full_targets() {
  local path="$1" flavor="$2"
  cat >"$path" <<EOF
schema_version: 1
targets:
  - name: sentinel-${flavor}-full-target
    engine: sentinel
    flavor: ${flavor}
    host: 127.0.0.1
    port: 26379
    mode: full
    auth:
      username: roaguard_scan_full
      password_env: ROAGUARD_SCAN_PASSWORD
    tls:
      ca_file: ${TLS_DIR}/ca.pem
EOF
}
write_full_targets "$TMP_DIR/targets-full-redis.yaml" redis
write_full_targets "$TMP_DIR/targets-full-valkey.yaml" valkey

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
prefix = "RG-SN"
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

if mode.endswith("full"):
    # Full-mode (admin-tier) credential holds +sentinel|config, so the
    # SENTINEL CONFIG GET checks evaluate for real and AUTH-002 FAILs on
    # the scanner's own grant by design (see RG-SN-AUTH-002 rationale).
    for suffix in ["AUTH-001", "AUTH-003", "AUTH-004", "NET-001", "NET-002", "NET-003", "LIFE-001"]:
        expect(suffix, "PASS")
    expect("AUTH-002", "FAIL")
elif mode.endswith("hardened"):
    for suffix in ["AUTH-001", "AUTH-002", "NET-001", "LIFE-001"]:
        expect(suffix, "PASS")
    # SENTINEL CONFIG GET cannot be granted without CONFIG SET (ACL allows
    # one pipe level), so the default-tier scanner cannot evaluate these;
    # they degrade to MANUAL by capability design (full tier evaluates).
    # Generic CONFIG GET (bind/protected-mode/tls-*) is not in a Sentinel
    # command table at all, so those parameters are not catalogued.
    for suffix in ["AUTH-003", "AUTH-004", "NET-002", "NET-003"]:
        expect(suffix, "MANUAL")
else:
    for suffix in ["AUTH-001", "AUTH-002"]:
        expect(suffix, "FAIL")
    expect("NET-001", "PASS")
    for suffix in ["AUTH-003", "AUTH-004", "NET-002", "NET-003"]:
        expect(suffix, "MANUAL")
    expect("LIFE-001", "PASS")
print(f"ok: {path.name} expectations met")
PY
}

# Hash of SENTINEL CONFIG GET state (values hashed in-container so the
# sentinel-pass value never reaches the log). Used to prove a full-mode
# scan leaves Sentinel configuration unchanged.
sentinel_config_snapshot() {
  local service="$1" cli="$2"
  docker compose -f "$COMPOSE_FILE" exec -T -e SCANPW="$ROAGUARD_SCAN_PASSWORD" "$service" \
    bash -c "$cli --tls --cacert /harness-tls/ca.pem -h 127.0.0.1 -p 26379 --user roaguard_scan_full -a \"\$SCANPW\" --no-auth-warning SENTINEL CONFIG GET resolve-hostnames announce-hostnames sentinel-user sentinel-pass loglevel | sha256sum | cut -d' ' -f1"
}

# Empirical grants-pipe check (weak profile, after scan verification):
# probe the raw script (prints how many '#' lines redis-cli rejects as
# unknown commands), then execute the documented comment-filtered form
# and require zero '#' errors. Sentinel runtime ACL SETUSER support is
# reported in the output; the comment handling is what is asserted.
verify_grants_pipe() {
  local service="$1" cli="$2"
  echo "test-sentinel-harness: grants pipe probe (raw, $service)"
  local raw_out
  raw_out=$("$TMP_DIR/roaguard" grants sentinel --mode default \
    | sed "s/REPLACE_INTERACTIVELY/${ROAGUARD_SCAN_PASSWORD}/g" \
    | docker compose -f "$COMPOSE_FILE" exec -T "$service" "$cli" -p 26379 2>&1 || true)
  echo "raw pipe output:"
  printf '%s\n' "$raw_out" | head -8
  echo "test-sentinel-harness: grants pipe via documented filtered form ($service)"
  local filtered_out
  filtered_out=$("$TMP_DIR/roaguard" grants sentinel --mode default \
    | sed "s/REPLACE_INTERACTIVELY/${ROAGUARD_SCAN_PASSWORD}/g" \
    | grep -v '^[[:space:]]*#' \
    | docker compose -f "$COMPOSE_FILE" exec -T "$service" "$cli" -p 26379 2>&1 || true)
  echo "filtered pipe output:"
  printf '%s\n' "$filtered_out" | head -8
  if printf '%s' "$filtered_out" | grep -q "unknown command '#'"; then
    echo "FAIL: redis-cli rejected '#' comment lines in filtered grants pipe" >&2
    exit 1
  fi
  echo "ok: filtered grants pipe produced no '#' unknown-command errors"
}

run_profile() {
  local master_service="$1" sentinel_service="$2" flavor="$3" hardened="$4" report="$5"
  local conf_dir="$TMP_DIR/conf-${flavor}-${hardened}"
  mkdir -p "$conf_dir"
  if [ "$hardened" = "hardened" ]; then
    sed -e "s/__MASTER_PASSWORD__/${ROAGUARD_MASTER_PASSWORD}/g" \
        -e "s/__PEER_PASSWORD__/${ROAGUARD_PEER_PASSWORD}/g" \
        -e "s/__SCAN_PASSWORD__/${ROAGUARD_SCAN_PASSWORD}/g" \
        "$HARNESS_DIR/sentinel-hardened.conf.tmpl" >"$conf_dir/sentinel.conf"
    sed "s/__MASTER_PASSWORD__/${ROAGUARD_MASTER_PASSWORD}/g" \
        "$HARNESS_DIR/master-hardened.conf.tmpl" >"$TMP_DIR/master.conf"
  else
    cp "$HARNESS_DIR/sentinel-weak.conf.tmpl" "$conf_dir/sentinel.conf"
    cp "$HARNESS_DIR/master-weak.conf.tmpl" "$TMP_DIR/master.conf"
  fi
  export ROAGUARD_SENTINEL_CONF_DIR="$conf_dir"
  export ROAGUARD_MASTER_CONF="$TMP_DIR/master.conf"
  echo "test-sentinel-harness: starting $master_service + $sentinel_service"
  docker compose -f "$COMPOSE_FILE" up -d --wait "$master_service" "$sentinel_service" || {
    docker compose -f "$COMPOSE_FILE" logs --no-color "$master_service" "$sentinel_service" || true
    exit 1
  }
  run_scan "$TMP_DIR/targets-${hardened}-${flavor}.yaml" "$report"
  verify_report "$report" "${flavor}-${hardened}"
  if [ "$hardened" = "hardened" ]; then
    local cli="redis-cli"
    [ "$flavor" = "valkey" ] && cli="valkey-cli"
    echo "test-sentinel-harness: full-mode phase ($flavor): restart sentinel with admin-tier user"
    docker compose -f "$COMPOSE_FILE" stop "$sentinel_service" >/dev/null 2>&1 || true
    # Sentinel rewrote its conf as the container user; render the full-tier
    # conf into a fresh directory instead of overwriting that file.
    local conf_full_dir="$TMP_DIR/conf-${flavor}-full"
    mkdir -p "$conf_full_dir"
    sed -e "s/__MASTER_PASSWORD__/${ROAGUARD_MASTER_PASSWORD}/g" \
        -e "s/__PEER_PASSWORD__/${ROAGUARD_PEER_PASSWORD}/g" \
        -e "s/__SCAN_PASSWORD__/${ROAGUARD_SCAN_PASSWORD}/g" \
        "$HARNESS_DIR/sentinel-full.conf.tmpl" >"$conf_full_dir/sentinel.conf"
    export ROAGUARD_SENTINEL_CONF_DIR="$conf_full_dir"
    docker compose -f "$COMPOSE_FILE" up -d --wait "$sentinel_service" || {
      docker compose -f "$COMPOSE_FILE" logs --no-color "$sentinel_service" || true
      exit 1
    }
    echo "test-sentinel-harness: full-mode scan ($flavor) with config-state snapshot"
    local before after
    before="$(sentinel_config_snapshot "$sentinel_service" "$cli")"
    echo "config snapshot before: $before"
    run_scan "$TMP_DIR/targets-full-${flavor}.yaml" "$TMP_DIR/${flavor}-sentinel-full.json"
    verify_report "$TMP_DIR/${flavor}-sentinel-full.json" "${flavor}-full"
    after="$(sentinel_config_snapshot "$sentinel_service" "$cli")"
    echo "config snapshot after:  $after"
    if [ "$before" != "$after" ]; then
      echo "FAIL: Sentinel config state changed across full-mode scan" >&2
      exit 1
    fi
    echo "ok: Sentinel config state unchanged across full-mode scan"
  else
    local cli="redis-cli"
    [ "$flavor" = "valkey" ] && cli="valkey-cli"
    verify_grants_pipe "$sentinel_service" "$cli"
  fi
  docker compose -f "$COMPOSE_FILE" down >/dev/null 2>&1 || true
}

run_profile redis-sentinel-hardened-master redis-sentinel-hardened redis hardened "$TMP_DIR/redis-sentinel-hardened.json"
run_profile redis-sentinel-weak-master redis-sentinel-weak redis weak "$TMP_DIR/redis-sentinel-weak.json"
run_profile valkey-sentinel-hardened-master valkey-sentinel-hardened valkey hardened "$TMP_DIR/valkey-sentinel-hardened.json"
run_profile valkey-sentinel-weak-master valkey-sentinel-weak valkey weak "$TMP_DIR/valkey-sentinel-weak.json"

echo "test-sentinel-harness: all expectations met"
