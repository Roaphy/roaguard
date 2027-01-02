#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Starts MariaDB 11.4 (hardened, zero-config-era explicit TLS) and MariaDB
# 10.11 (weak) harness instances, scans both in default and Mode B, and
# verifies expected PASS/FAIL/MANUAL outcomes per check.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HARNESS_DIR="$ROOT_DIR/deploy/mariadb-harness"
COMPOSE_FILE="$HARNESS_DIR/compose.yaml"

export ROAGUARD_SCAN_PASSWORD="${ROAGUARD_SCAN_PASSWORD:-roaguard-harness-test-only}"
export ROAGUARD_HARNESS_ROOT_PASSWORD="${ROAGUARD_HARNESS_ROOT_PASSWORD:-roaguard-root-harness-only}"

command -v docker >/dev/null 2>&1 || { echo "test-mariadb-harness: docker is required" >&2; exit 2; }
docker compose version >/dev/null 2>&1 || { echo "test-mariadb-harness: docker compose v2 is required" >&2; exit 2; }
command -v openssl >/dev/null 2>&1 || { echo "test-mariadb-harness: openssl is required" >&2; exit 2; }
PYTHON_BIN="${PYTHON_BIN:-python3}"
command -v "$PYTHON_BIN" >/dev/null 2>&1 || PYTHON_BIN="python"
command -v "$PYTHON_BIN" >/dev/null 2>&1 || { echo "test-mariadb-harness: python is required" >&2; exit 2; }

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
echo "test-mariadb-harness: server certificate SANs:"
openssl x509 -in "$TLS_DIR/server.crt" -noout -ext subjectAltName || true
rm -f "$TLS_DIR/server.csr" "$TLS_DIR/server.ext" "$TLS_DIR/ca.key" "$TLS_DIR/ca.srl"
# MariaDB file-key-management encrypted key file. The plugin implements
# legacy openssl EVP_BytesToKey with SHA1 (see plugin/file_key_management/
# parser.cc), and plaintext lines are "<id>;<hex AES key>".
printf '1;00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF\n' >"$TLS_DIR/keyfile.plain"
openssl enc -aes-256-cbc -md sha1 -salt -k "harness-master-key" -in "$TLS_DIR/keyfile.plain" -out "$TLS_DIR/keyfile.enc" >/dev/null 2>&1
rm -f "$TLS_DIR/keyfile.plain"
chmod 755 "$TLS_DIR"
chmod 644 "$TLS_DIR"/*
export ROAGUARD_MARIADB_TLS_HARDENED="$TLS_DIR"

echo "test-mariadb-harness: building roaguard"
CGO_ENABLED=0 go build -trimpath -o "$TMP_DIR/roaguard" ./cmd/roaguard

write_targets() {
  local path="$1" port="$2" mode="$3" user="$4" tls_extra="$5" host="${6:-127.0.0.1}"
  cat >"$path" <<EOF
schema_version: 1
targets:
  - name: mariadb-target
    engine: mariadb
    flavor: mariadb
    host: ${host}
    port: ${port}
    mode: ${mode}
    auth:
      username: ${user}
      password_env: ROAGUARD_SCAN_PASSWORD
${tls_extra}
EOF
}

write_targets "$TMP_DIR/targets-hardened.yaml" 13307 default roaguard_scan "    tls:
      ca_file: ${TLS_DIR}/ca.pem" localhost
write_targets "$TMP_DIR/targets-hardened-full.yaml" 13307 full roaguard_scan_full "    tls:
      ca_file: ${TLS_DIR}/ca.pem" localhost
write_targets "$TMP_DIR/targets-weak.yaml" 13308 default roaguard_scan "    tls:
      verify: false"
write_targets "$TMP_DIR/targets-weak-full.yaml" 13308 full roaguard_scan_full "    tls:
      verify: false"

probe_tls() {
  echo "test-mariadb-harness: TLS probe inside hardened container"
  docker compose -f "$COMPOSE_FILE" exec -T mariadb-hardened \
    mariadb -h127.0.0.1 -P13307 -uroaguard_scan -p"${ROAGUARD_SCAN_PASSWORD}" \
    --ssl-ca=/harness-tls/ca.pem -e "SELECT VERSION(); SHOW STATUS LIKE 'Ssl_cipher'; SHOW STATUS LIKE 'Ssl_version'" || true
  echo "test-mariadb-harness: openssl STARTTLS probe"
  printf 'Q\n' | openssl s_client -connect 127.0.0.1:13307 -starttls mysql \
    -CAfile "$TLS_DIR/ca.pem" -verify_return_error -servername localhost 2>&1 | sed -n '1,60p' || true
  echo "test-mariadb-harness: server TLS variables"
  docker compose -f "$COMPOSE_FILE" exec -T mariadb-hardened \
    mariadb -uroot -p"${ROAGUARD_HARNESS_ROOT_PASSWORD}" -e \
    "SHOW VARIABLES WHERE Variable_name IN ('have_ssl','ssl_cert','ssl_key','ssl_ca','tls_version','require_secure_transport')" || true
}

echo "test-mariadb-harness: starting MariaDB 11.4 hardened + 10.11 weak"
docker compose -f "$COMPOSE_FILE" up -d --wait || {
  echo "--- mariadb-harness: container logs ---"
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

# Exit codes 1 (FAIL findings) and 3 (ERROR) are expected outcomes; verify
# through the JSON reports instead of the process exit code.
probe_tls
echo "test-mariadb-harness: driver TLS probe variants"
ROAGUARD_MARIADB_LIVE=1 \
ROAGUARD_MARIADB_HOST=127.0.0.1 \
ROAGUARD_MARIADB_PORT=13307 \
ROAGUARD_MARIADB_USER=roaguard_scan \
ROAGUARD_MARIADB_PASSWORD="${ROAGUARD_SCAN_PASSWORD}" \
ROAGUARD_MARIADB_CA="${TLS_DIR}/ca.pem" \
  go test ./internal/collector/mariadb/ -run TestLiveTLSProbe -v -count=1 2>&1 | grep -E "probe |driver:|FAIL|ok " || true
dump_aborted() {
  echo "test-mariadb-harness: aborted-connection diagnostics"
  docker compose -f "$COMPOSE_FILE" exec -T mariadb-hardened \
    mariadb -uroot -p"${ROAGUARD_HARNESS_ROOT_PASSWORD}" -N -e \
    "SHOW GLOBAL STATUS WHERE Variable_name LIKE 'Aborted%'" || true
  docker compose -f "$COMPOSE_FILE" logs --no-color mariadb-hardened 2>/dev/null | grep -iE "aborted|ssl|tls|handshake" | tail -20 || true
  echo "test-mariadb-harness: MariaDB error log tail"
  docker compose -f "$COMPOSE_FILE" exec -T mariadb-hardened sh -c 'cat /var/lib/mysql/*.err 2>/dev/null | tail -60' || true
}
set +e
run_scan "$TMP_DIR/targets-hardened.yaml" "$TMP_DIR/hardened-default.json"; echo "hardened default scan exit=$?"
run_scan "$TMP_DIR/targets-hardened-full.yaml" "$TMP_DIR/hardened-full.json"; echo "hardened full scan exit=$?"
dump_aborted
run_scan "$TMP_DIR/targets-weak.yaml" "$TMP_DIR/weak-default.json"; echo "weak default scan exit=$?"
run_scan "$TMP_DIR/targets-weak-full.yaml" "$TMP_DIR/weak-full.json"; echo "weak full scan exit=$?"
set -e

"$PYTHON_BIN" - "$TMP_DIR" <<'PY'
import json, sys, pathlib
tmp = pathlib.Path(sys.argv[1])

def load(name):
    data = json.loads((tmp / name).read_text())
    return {f["check_id"]: f["status"] for f in data["findings"]}

def expect(report, check, want, allowed=()):
    got = report.get(check, "MISSING")
    if got != want and got not in allowed:
        print(f"FAIL: {check} = {got}, want {want} (allowed extra: {allowed})")
        sys.exit(1)
    print(f"ok: {check} = {got}")

def dump_errors(path):
    data = json.loads((tmp / path).read_text())
    for f in data["findings"]:
        if f["status"] == "ERROR":
            print(f"ERROR finding in {path}: {f}")

dump_errors("hardened-default.json")
dump_errors("hardened-full.json")
dump_errors("weak-default.json")
dump_errors("weak-full.json")
hardened_default = load("hardened-default.json")
for check in ["RG-MD-TLS-001", "RG-MD-TLS-003", "RG-MD-TLS-004", "RG-MD-NET-001", "RG-MD-NET-002", "RG-MD-PRIV-001", "RG-MD-PRIV-002", "RG-MD-AUDIT-001", "RG-MD-ENC-001", "RG-MD-AUTH-002", "RG-MD-AUTH-003", "RG-MD-LIFE-001"]:
    expect(hardened_default, check, "PASS")
# Empty-auth needs Mode B (hash columns are never granted in default mode).
expect(hardened_default, "RG-MD-AUTH-001", "MANUAL")

hardened_full = load("hardened-full.json")
expect(hardened_full, "RG-MD-AUTH-001", "PASS")

weak_default = load("weak-default.json")
for check in ["RG-MD-TLS-001", "RG-MD-NET-002", "RG-MD-PRIV-001", "RG-MD-PRIV-002", "RG-MD-AUDIT-001", "RG-MD-ENC-001", "RG-MD-AUTH-002", "RG-MD-AUTH-003"]:
    expect(weak_default, check, "FAIL")

weak_full = load("weak-full.json")
expect(weak_full, "RG-MD-AUTH-001", "FAIL")
print("test-mariadb-harness: all expectations met")
PY
