#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# roaguard repository hygiene and release gate.
#
# Checks:
#   1. No leftover TODO-VERIFY placeholders in checks/, schemas/, grants/,
#      data/, docs/phase1-checks.md, or docs/verification-ledger.md.
#      (Omitting benchmark_ref is allowed and never fails this gate.)
#   2. Every JSON file under schemas/ and data/verification/ parses cleanly.
#   3. data/verification/phase1.json has 0 FAILED and 0 UNAVAILABLE claims.
#   4. Every tracked .go file starts with the Apache-2.0 SPDX header.
#   5. LICENSE contains Apache License 2.0 text and NOTICE exists.
set -euo pipefail

problems=0

fail() {
  echo "::error::$1" >&2
  problems=$((problems + 1))
}

PY=""
if command -v python3 >/dev/null 2>&1 && python3 -c 'import sys' >/dev/null 2>&1; then
  PY="python3"
elif command -v python >/dev/null 2>&1 && python -c 'import sys' >/dev/null 2>&1; then
  PY="python"
else
  fail "python3 or python is required for JSON and ledger validation"
fi

# 1. TODO-VERIFY placeholder check (benchmark_ref omission is explicitly allowed).
# schemas/check.schema.json is excluded because it encodes the prohibition rule itself.
scan_paths=()
for p in checks grants data docs/phase1-checks.md docs/verification-ledger.md schemas/allowlist.schema.json schemas/targets.schema.json schemas/report.schema.json; do
  if [ -e "$p" ]; then
    scan_paths+=("$p")
  fi
done
if [ "${#scan_paths[@]}" -gt 0 ]; then
  if matches="$(grep -rn -- 'TODO-VERIFY' "${scan_paths[@]}" || true)" && [ -n "$matches" ]; then
    echo "$matches" >&2
    fail "found leftover TODO-VERIFY placeholder(s)"
  fi
fi

# 2. JSON validity check
if [ -n "$PY" ]; then
  while IFS= read -r -d '' jf; do
    if ! "$PY" -m json.tool "$jf" >/dev/null 2>&1; then
      fail "invalid JSON: $jf"
    fi
  done < <(find schemas data/verification -type f -name '*.json' -print0 2>/dev/null || true)
fi

# 3. Verification ledger status check
if [ -n "$PY" ] && [ -f data/verification/phase1.json ]; then
  if ! "$PY" - <<'EOF'
import json, sys
with open("data/verification/phase1.json", encoding="utf-8") as fh:
    doc = json.load(fh)
claims = doc.get("claims", [])
if not claims:
    print("phase1.json has no claims", file=sys.stderr)
    sys.exit(1)
bad = [c for c in claims if c.get("status") in ("FAILED", "UNAVAILABLE")]
if bad:
    for c in bad:
        print(f"{c.get('status')} {c.get('id')}: {c.get('evidence')}", file=sys.stderr)
    sys.exit(1)
print(f"Verification ledger OK: {len(claims)} claim(s), 0 failed, 0 unavailable.")
EOF
  then
    fail "data/verification/phase1.json has failed or unavailable claims"
  fi
else
  fail "missing data/verification/phase1.json"
fi

# 4. SPDX header on every tracked .go file
while IFS= read -r -d '' gf; do
  first_line="$(head -n 1 "$gf")"
  if [ "$first_line" != "// SPDX-License-Identifier: Apache-2.0" ]; then
    fail "missing SPDX-License-Identifier header in $gf"
  fi
done < <(git ls-files -z -- '*.go')

# 5. LICENSE and NOTICE
if [ ! -f LICENSE ] || ! grep -q "Apache License" LICENSE || ! grep -q "Version 2.0" LICENSE; then
  fail "LICENSE must contain the Apache License 2.0 text"
fi
if [ ! -f NOTICE ]; then
  fail "NOTICE file is missing"
fi

if [ "$problems" -gt 0 ]; then
  echo "Hygiene gate FAILED ($problems problem(s))." >&2
  exit 1
fi

echo "Hygiene gate PASSED."
