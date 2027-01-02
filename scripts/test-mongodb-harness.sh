#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Starts MongoDB 8.0 hardened (TLS-required, loopback, auth) and MongoDB 7.0
# weak (plaintext, wildcard bind, localhost bypass, JS on) harness instances,
# scans both, and verifies expected PASS/FAIL per check.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HARNESS_DIR="$ROOT_DIR/deploy/mongodb-harness"
COMPOSE_FILE="$HARNESS_DIR/compose.yaml"

export ROAGUARD_SCAN_PASSWORD="${ROAGUARD_SCAN_PASSWORD:-roaguard-harness-test-only}"

command -v docker >/dev/null 2>&1 || { echo "test-mongodb-harness: docker is required" >&2; exit 2; }
docker compose version >/dev/null 2>&1 || { echo "test-mongodb-harness: docker compose v2 is required" >&2; exit 2; }
command -v openssl >/dev/null 2>&1 || { echo "test-mongodb-harness: openssl is required" >&2; exit 2; }
PYTHON_BIN="${PYTHON_BIN:-python3}"
command -v "$PYTHON_BIN" >/dev/null 2>&1 || PYTHON_BIN="python"
command -v "$PYTHON_BIN" >/dev/null 2>&1 || { echo "test-mongodb-harness: python is required" >&2; exit 2; }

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
cat "$TLS_DIR/server.crt" "$TLS_DIR/server.key" >"$TLS_DIR/server.pem"
# Client certificate for mTLS: MongoDB with net.tls.CAFile rejects TLS
# connections that present no client certificate.
openssl req -newkey rsa:2048 -nodes \
  -subj "/CN=roaguard_scan" \
  -keyout "$TLS_DIR/client.key" -out "$TLS_DIR/client.csr" >/dev/null 2>&1
openssl x509 -req -in "$TLS_DIR/client.csr" \
  -CA "$TLS_DIR/ca.pem" -CAkey "$TLS_DIR/ca.key" -CAcreateserial \
  -days 3650 -out "$TLS_DIR/client.crt" >/dev/null 2>&1
cat "$TLS_DIR/client.crt" "$TLS_DIR/client.key" >"$TLS_DIR/client.pem"
rm -f "$TLS_DIR/server.csr" "$TLS_DIR/server.ext" "$TLS_DIR/ca.key" "$TLS_DIR/ca.srl" "$TLS_DIR/server.key" "$TLS_DIR/client.csr"
chmod 755 "$TLS_DIR"
chmod 644 "$TLS_DIR"/*
export ROAGUARD_MONGO_TLS_HARDENED="$TLS_DIR"

echo "test-mongodb-harness: building roaguard"
CGO_ENABLED=0 go build -trimpath -o "$TMP_DIR/roaguard" ./cmd/roaguard

# Execute the embedded grants script directly: generate the init script
# from `roaguard grants mongodb` itself (password substituted), so any
# mongosh syntax regression in grants/mongodb-default.sql fails here.
"$TMP_DIR/roaguard" grants mongodb --mode default \
  | sed "s/REPLACE_INTERACTIVELY/${ROAGUARD_SCAN_PASSWORD}/g" >"$TMP_DIR/init.js"
export ROAGUARD_MONGO_INIT_JS="$TMP_DIR/init.js"

write_targets() {
  local path="$1" port="$2" host="$3" tls_extra="$4"
  cat >"$path" <<EOF
schema_version: 1
targets:
  - name: mongodb-target
    engine: mongodb
    flavor: mongodb
    host: ${host}
    port: ${port}
    mode: default
    auth:
      username: roaguard_scan
      password_env: ROAGUARD_SCAN_PASSWORD
${tls_extra}
EOF
}

write_targets "$TMP_DIR/targets-hardened.yaml" 27017 localhost "    tls:
      ca_file: ${TLS_DIR}/ca.pem
      client_cert_file: ${TLS_DIR}/client.crt
      client_key_file: ${TLS_DIR}/client.key"
write_targets "$TMP_DIR/targets-weak.yaml" 27018 127.0.0.1 "    tls:
      verify: false"

echo "test-mongodb-harness: starting MongoDB hardened + weak"
docker compose -f "$COMPOSE_FILE" up -d --wait || {
  echo "--- mongodb-harness: container logs ---"
  docker compose -f "$COMPOSE_FILE" logs --no-color || true
  exit 1
}

run_scan() {
  local targets="$1" report="$2"
  "$TMP_DIR/roaguard" scan \
    --allowlist "$HARNESS_DIR/allowlist.yaml" \
    --targets "$targets" \
    --db "$TMP_DIR/scan.db" \
    --report "$report" \
    --format json >/dev/null
}

probe_users() {
  echo "test-mongodb-harness: scanner usersInfo probe (hardened)"
  docker compose -f "$COMPOSE_FILE" exec -T mongodb-hardened \
    mongosh --quiet --tls --tlsCAFile /harness-tls/ca.pem \
    --tlsCertificateKeyFile /harness-tls/client.pem \
    -u roaguard_scan -p "$ROAGUARD_SCAN_PASSWORD" --authenticationDatabase admin \
    --eval 'const r=db.getSiblingDB("admin").runCommand({usersInfo:{forAllDBs:true},showCredentials:false,showCustomData:false}); print("usersInfo ok="+r.ok+" count="+(r.users?r.users.length:"?")+" names="+(r.users?r.users.map(u=>u.user+"@"+u.db).join(","):"")); const a=db.getSiblingDB("admin").runCommand({usersInfo:"roaguard_scan",showCredentials:false,showCustomData:false}); print("byName ok="+a.ok+" count="+(a.users?a.users.length:"?")); const c=db.getSiblingDB("admin").runCommand({getCmdLineOpts:1}); print("cmdlinekeys="+Object.keys(c).join(",")); print("cmdline="+JSON.stringify(c).slice(0,800))' \
    127.0.0.1:27017/admin || true
}

probe_users
set +e
run_scan "$TMP_DIR/targets-hardened.yaml" "$TMP_DIR/hardened.json"; echo "hardened scan exit=$?"
run_scan "$TMP_DIR/targets-weak.yaml" "$TMP_DIR/weak.json"; echo "weak scan exit=$?"
set -e

"$PYTHON_BIN" - "$TMP_DIR" <<'PY'
import json, sys, pathlib
tmp = pathlib.Path(sys.argv[1])

def load(name):
    data = json.loads((tmp / name).read_text())
    return data, {f["check_id"]: f["status"] for f in data["findings"]}

def dump_errors(path):
    data, _ = load(path)
    for f in data["findings"]:
        if f["status"] == "ERROR":
            print(f"ERROR finding in {path}: {f}")

def expect(report, check, want):
    got = report.get(check, "MISSING")
    if got != want:
        print(f"FAIL: {check} = {got}, want {want}")
        sys.exit(1)
    print(f"ok: {check} = {got}")

def detail(path, check):
    data, _ = load(path)
    for f in data["findings"]:
        if f["check_id"] == check:
            print(f"detail {path} {check}: {f}")

dump_errors("hardened.json")
dump_errors("weak.json")
detail("hardened.json", "RG-MO-AUTH-001")
detail("hardened.json", "RG-MO-AUTH-003")
detail("hardened.json", "RG-MO-TLS-001")
detail("weak.json", "RG-MO-AUTH-003")
_, hardened = load("hardened.json")
for check in ["RG-MO-AUTH-001", "RG-MO-AUTH-002", "RG-MO-AUTH-003", "RG-MO-AUTH-004", "RG-MO-TLS-001", "RG-MO-NET-001", "RG-MO-SEC-001", "RG-MO-SEC-002", "RG-MO-LIFE-001"]:
    expect(hardened, check, "PASS")

_, weak = load("weak.json")
expect(weak, "RG-MO-AUTH-001", "PASS")
for check in ["RG-MO-AUTH-002", "RG-MO-AUTH-003", "RG-MO-AUTH-004", "RG-MO-TLS-001", "RG-MO-NET-001", "RG-MO-SEC-001"]:
    expect(weak, check, "FAIL")
print("test-mongodb-harness: all expectations met")
PY
