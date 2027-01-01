# SPDX-License-Identifier: Apache-2.0
"""Validate the PostgreSQL 15/17/18 hardened-vs-weak harness reports."""

from __future__ import annotations

import json
import re
import sys

HARNESS_TARGETS = [
    "postgresql15-hardened",
    "postgresql15-hardened-full",
    "postgresql15-weak",
    "postgresql15-weak-full",
    "postgresql17-hardened",
    "postgresql17-hardened-full",
    "postgresql17-weak",
    "postgresql17-weak-full",
    "postgresql18-hardened",
    "postgresql18-hardened-full",
    "postgresql18-weak",
    "postgresql18-weak-full",
]

CONFIG_CHECKS = {
    "RG-PG-AUTH-001", "RG-PG-AUTH-002", "RG-PG-AUTH-003", "RG-PG-AUTH-004",
    "RG-PG-AUTH-005", "RG-PG-AUTH-006", "RG-PG-AUTH-007", "RG-PG-AUTH-008",
    "RG-PG-PRIV-001", "RG-PG-PRIV-002", "RG-PG-PRIV-003", "RG-PG-PRIV-004",
    "RG-PG-PRIV-005", "RG-PG-PRIV-006", "RG-PG-PRIV-007", "RG-PG-PRIV-008",
    "RG-PG-NET-001", "RG-PG-NET-002", "RG-PG-NET-003",
    "RG-PG-TLS-001", "RG-PG-TLS-002", "RG-PG-TLS-003", "RG-PG-TLS-004",
    "RG-PG-TLS-005",
    "RG-PG-AUD-001", "RG-PG-AUD-002", "RG-PG-AUD-003", "RG-PG-AUD-004",
    "RG-PG-AUD-005",
    "RG-PG-REPL-001", "RG-PG-REPL-002",
    "RG-PG-BKP-001",
}

MANUAL_CHECKS = {
    "RG-PG-ENC-001",
    "RG-PG-BKP-002",
    "RG-PG-HOST-001",
    "RG-PG-HOST-002",
    "RG-PG-HOST-003",
}

LIFECYCLE_CHECKS = {"RG-PG-LIFE-001"}
ADVISORY_CHECKS = {"RG-PG-LIFE-002", "RG-PG-LIFE-003"}
ALL_CHECKS = CONFIG_CHECKS | MANUAL_CHECKS | LIFECYCLE_CHECKS | ADVISORY_CHECKS

# Automated checks whose FAIL path cannot be reached through a live connection
# because the collector refuses non-TLS connections before any check runs.
# The Go catalog tests cover their PASS and FAIL evaluation directly.
LIVE_BOTH_REQUIRED_EXCEPTIONS = {
    "RG-PG-TLS-001",  # ssl=off targets fail at connect time; Go tests cover FAIL
    "RG-PG-TLS-004",  # scanner always negotiates TLS before checks run
}

TARGET_RE = re.compile(r"^postgresql(\d+)-(hardened|weak)(-full)?$")


def target_info(target: str) -> tuple[int, bool, bool]:
    match = TARGET_RE.match(target)
    if not match:
        raise ValueError(f"unexpected target name: {target}")
    return int(match.group(1)), match.group(2) == "weak", match.group(3) == "-full"


def expected_statuses(target: str, check_id: str) -> set[str]:
    major, weak, full = target_info(target)

    if check_id in MANUAL_CHECKS:
        return {"MANUAL"}
    if check_id in LIFECYCLE_CHECKS:
        return {"PASS"}  # PG 15/17/18 are supported; PG 15 post-EOL is a Go test
    if check_id in ADVISORY_CHECKS:
        return {"PASS"}  # advisory checks never emit FAIL
    if check_id in {"RG-PG-AUTH-002", "RG-PG-AUTH-003"}:
        if not full:
            return {"MANUAL"}
        return {"FAIL"} if weak else {"PASS"}
    if check_id == "RG-PG-AUTH-006":
        if major < 18:
            return {"SKIPPED"}
        return {"FAIL"} if weak else {"PASS"}
    if check_id in LIVE_BOTH_REQUIRED_EXCEPTIONS:
        return {"PASS"}
    if weak:
        return {"FAIL"}
    return {"PASS"}


def load_report(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def main() -> int:
    if len(sys.argv) != 3:
        raise SystemExit("usage: verify.py <hardened-report.json> <weak-report.json>")
    reports = [load_report(sys.argv[1]), load_report(sys.argv[2])]

    findings_by_target: dict[str, list[dict]] = {}
    targets_meta: dict[str, dict] = {}
    for report in reports:
        for target in report.get("targets", []):
            targets_meta[target["name"]] = target
        for finding in report.get("findings", []):
            findings_by_target.setdefault(finding["target"], []).append(finding)

    if sorted(findings_by_target) != sorted(HARNESS_TARGETS):
        raise SystemExit(f"harness targets mismatch: {sorted(findings_by_target)!r}")
    if sorted(targets_meta) != sorted(HARNESS_TARGETS):
        raise SystemExit(f"harness target metadata mismatch: {sorted(targets_meta)!r}")

    errors: list[str] = []
    observed: dict[str, set[str]] = {}
    for target in HARNESS_TARGETS:
        major, weak, full = target_info(target)
        meta = targets_meta[target]
        version = str(meta.get("version", ""))
        version_match = re.match(r"^(\d+)\.", version)
        if not version_match or int(version_match.group(1)) != major:
            errors.append(f"{target}: reported version {version!r} does not match major {major}")
        want_mode = "full" if full else "default"
        if meta.get("mode") != want_mode:
            errors.append(f"{target}: reported mode {meta.get('mode')!r}, want {want_mode!r}")

        findings = {f["check_id"]: f for f in findings_by_target[target]}
        if set(findings) != ALL_CHECKS:
            missing = sorted(ALL_CHECKS - set(findings))
            extra = sorted(set(findings) - ALL_CHECKS)
            errors.append(f"{target}: check-set mismatch missing={missing} extra={extra}")
            continue
        for check_id, finding in findings.items():
            status = finding["status"]
            observed.setdefault(check_id, set()).add(status)
            allowed = expected_statuses(target, check_id)
            if status not in allowed:
                errors.append(
                    f"{target}/{check_id}: status={status} allowed={sorted(allowed)} "
                    f"reason={finding.get('reason', '')!r} "
                    f"evidence={finding.get('redacted_evidence', [])!r}"
                )
                continue
            evidence = finding.get("redacted_evidence") or []
            if check_id in CONFIG_CHECKS and status in {"PASS", "FAIL"} and not evidence:
                errors.append(f"{target}/{check_id}: {status} finding has no positive evidence")
            if check_id in {"RG-PG-AUTH-002", "RG-PG-AUTH-003"}:
                if not full:
                    if "Mode B" not in finding.get("reason", ""):
                        errors.append(
                            f"{target}/{check_id}: default MANUAL reason missing Mode B: "
                            f"{finding.get('reason')!r}"
                        )
                elif status == "PASS" and evidence != [{"matched_rows": 0}]:
                    errors.append(
                        f"{target}/{check_id}: PASS evidence={evidence!r}, want matched_rows summary"
                    )
            if check_id == "RG-PG-AUD-002":
                type_row = next(
                    (row for row in evidence if isinstance(row, dict) and "log_connections_type" in row),
                    None,
                )
                if type_row is None:
                    errors.append(f"{target}/{check_id}: evidence missing log_connections_type: {evidence!r}")
                else:
                    want_type = "string" if major >= 18 else "bool"
                    if type_row.get("log_connections_type") != want_type:
                        errors.append(
                            f"{target}/{check_id}: log_connections_type={type_row.get('log_connections_type')!r}, "
                            f"want {want_type!r}"
                        )
                    want_enabled = not weak
                    if type_row.get("log_connections_enabled") is not want_enabled:
                        errors.append(
                            f"{target}/{check_id}: log_connections_enabled="
                            f"{type_row.get('log_connections_enabled')!r}, want {want_enabled!r}"
                        )

    for check_id in sorted(CONFIG_CHECKS - LIVE_BOTH_REQUIRED_EXCEPTIONS):
        statuses = observed.get(check_id, set())
        if "PASS" not in statuses or "FAIL" not in statuses:
            errors.append(
                f"{check_id}: live harness did not observe both PASS and FAIL "
                f"(observed={sorted(statuses)})"
            )
    for check_id in sorted(LIFECYCLE_CHECKS | ADVISORY_CHECKS):
        statuses = observed.get(check_id, set())
        if statuses != {"PASS"}:
            errors.append(f"{check_id}: lifecycle/advisory observed={sorted(statuses)}, want PASS")

    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1
    print(
        f"Verified {len(HARNESS_TARGETS)} targets across {len(ALL_CHECKS)} checks; "
        "live PASS/FAIL coverage is complete except documented TLS handshake exceptions."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
