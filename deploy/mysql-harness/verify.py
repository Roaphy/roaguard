# SPDX-License-Identifier: Apache-2.0
"""Validate the MySQL/Percona/PXC hardened-vs-weak harness reports."""

from __future__ import annotations

import json
import sys

HARNESS_TARGETS = [
    "mysql-hardened",
    "mysql-hardened-full",
    "percona-hardened",
    "percona-hardened-full",
    "pxc-hardened",
    "pxc-hardened-full",
    "mysql-weak",
    "mysql-weak-full",
    "percona-weak",
    "percona-weak-full",
    "pxc-weak",
    "pxc-weak-full",
]

CONFIG_CHECKS = {
    "RG-MY-AUTH-001", "RG-MY-AUTH-002", "RG-MY-AUTH-003", "RG-MY-AUTH-004",
    "RG-MY-AUTH-005", "RG-MY-AUTH-006", "RG-MY-AUTH-007", "RG-MY-AUTH-008",
    "RG-MY-ACCT-001", "RG-MY-ACCT-002", "RG-MY-ACCT-003",
    "RG-MY-PRIV-001", "RG-MY-PRIV-002", "RG-MY-PRIV-003", "RG-MY-PRIV-004",
    "RG-MY-PRIV-005", "RG-MY-PRIV-006", "RG-MY-PRIV-007",
    "RG-MY-NET-001", "RG-MY-NET-002", "RG-MY-NET-003",
    "RG-MY-TLS-001", "RG-MY-TLS-002", "RG-MY-TLS-003", "RG-MY-TLS-004",
    "RG-MY-TLS-005", "RG-MY-TLS-006",
    "RG-MY-ENC-001", "RG-MY-ENC-002", "RG-MY-ENC-003", "RG-MY-ENC-004",
    "RG-MY-AUD-001", "RG-MY-AUD-002", "RG-MY-AUD-003", "RG-MY-AUD-004",
    "RG-MY-REPL-001", "RG-MY-REPL-002", "RG-MY-REPL-003",
    "RG-MY-PXC-001", "RG-MY-PXC-002", "RG-MY-PXC-003",
    "RG-MY-BKP-001",
}

MANUAL_CHECKS = {
    "RG-MY-PXC-004",
    "RG-MY-BKP-002",
    "RG-MY-HOST-001",
    "RG-MY-HOST-002",
    "RG-MY-HOST-003",
    "RG-MY-HOST-004",
}

LIFECYCLE_CHECKS = {
    "RG-MY-LIFE-001",
    "RG-MY-LIFE-002",
    "RG-MY-LIFE-003",
}

ALL_CHECKS = CONFIG_CHECKS | MANUAL_CHECKS | LIFECYCLE_CHECKS

# Checks whose FAIL path cannot be reached through a live connection with the
# least-privilege client, or is version/flavor gated; the Go catalog tests cover
# their PASS and FAIL paths directly.
LIVE_BOTH_REQUIRED_EXCEPTIONS = {
    "RG-MY-AUTH-003",  # skip_grant_tables servers are rejected by self-check
    "RG-MY-AUTH-006",  # MySQL 8.0-only; harness instances are 8.4
    "RG-MY-TLS-003",   # MySQL 8.4 rejects weak cipher values at startup; Go tests cover FAIL
    "RG-MY-TLS-006",   # scanner always negotiates TLS before checks run
}


def flavor_of(target: str) -> str:
    return target.split("-", 1)[0]


def is_weak(target: str) -> bool:
    return "-weak" in target


def is_full(target: str) -> bool:
    return target.endswith("-full")


def expected_statuses(target: str, check_id: str) -> set[str]:
    flavor = flavor_of(target)
    weak = is_weak(target)
    full = is_full(target)

    if check_id == "RG-MY-AUTH-006":
        return {"SKIPPED"}
    if check_id == "RG-MY-AUD-001" and flavor == "mysql":
        return {"SKIPPED"}
    if check_id in {"RG-MY-PXC-001", "RG-MY-PXC-002", "RG-MY-PXC-003", "RG-MY-PXC-004"} and flavor != "pxc":
        return {"SKIPPED"}
    if check_id in {"RG-MY-PXC-004", "RG-MY-BKP-002", "RG-MY-HOST-001", "RG-MY-HOST-002", "RG-MY-HOST-003", "RG-MY-HOST-004"}:
        return {"MANUAL"}
    if check_id == "RG-MY-LIFE-001":
        return {"PASS"}
    if check_id == "RG-MY-LIFE-002":
        return {"PASS"} if flavor == "mysql" else {"MANUAL"}
    if check_id == "RG-MY-LIFE-003":
        return {"PASS"}

    if check_id == "RG-MY-AUTH-001":
        if not full:
            return {"MANUAL"}
        return {"FAIL"} if weak else {"PASS"}

    if not weak:
        return {"PASS"}

    if check_id == "RG-MY-AUTH-003":
        return {"PASS"}
    if check_id == "RG-MY-TLS-003":
        return {"PASS"}  # MySQL 8.4 rejects weak cipher values at startup; Go tests cover FAIL
    if check_id == "RG-MY-TLS-006":
        return {"PASS"}
    if check_id == "RG-MY-AUD-001":
        return {"FAIL"}
    if check_id == "RG-MY-ENC-003" and flavor == "percona":
        return {"PASS"}  # log_bin is OFF on percona-weak, so the conditional passes
    if check_id == "RG-MY-BKP-001":
        return {"FAIL"} if flavor == "percona" else {"PASS"}
    if check_id == "RG-MY-NET-003" and flavor != "mysql":
        return {"PASS", "FAIL"}
    if check_id == "RG-MY-REPL-001":
        return {"FAIL"} if flavor == "mysql" else {"PASS"}
    return {"FAIL"}


def load_report(path: str):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def main() -> int:
    if len(sys.argv) != 3:
        raise SystemExit("usage: verify.py <hardened-report.json> <weak-report.json>")
    reports = [load_report(sys.argv[1]), load_report(sys.argv[2])]
    findings_by_target: dict[str, list[dict]] = {}
    for report in reports:
        for finding in report.get("findings", []):
            findings_by_target.setdefault(finding["target"], []).append(finding)

    if sorted(findings_by_target) != sorted(HARNESS_TARGETS):
        raise SystemExit(f"harness targets mismatch: {sorted(findings_by_target)!r}")

    observed: dict[str, set[str]] = {}
    errors: list[str] = []
    for target in HARNESS_TARGETS:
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
                    f"reason={finding.get('reason', '')!r} evidence={finding.get('redacted_evidence', [])!r}"
                )
            if check_id == "RG-MY-AUTH-001":
                evidence = finding.get("redacted_evidence") or []
                if not is_full(target):
                    if "Mode B" not in finding.get("reason", ""):
                        errors.append(f"{target}/RG-MY-AUTH-001: default MANUAL reason missing Mode B: {finding.get('reason')!r}")
                elif status == "PASS" and evidence != [{"matched_rows": 0}]:
                    errors.append(f"{target}/RG-MY-AUTH-001: PASS evidence={evidence!r}, want matched_rows summary")
                elif status == "FAIL" and not any("weak_empty" in str(row.get("account", "")) for row in evidence):
                    errors.append(f"{target}/RG-MY-AUTH-001: FAIL evidence missing weak_empty account: {evidence!r}")

    for check_id in sorted(CONFIG_CHECKS - LIVE_BOTH_REQUIRED_EXCEPTIONS):
        statuses = observed.get(check_id, set())
        if "PASS" not in statuses or "FAIL" not in statuses:
            errors.append(f"{check_id}: live harness did not observe both PASS and FAIL (observed={sorted(statuses)})")

    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1
    print(f"Verified {len(HARNESS_TARGETS)} targets across {len(ALL_CHECKS)} checks; live PASS/FAIL coverage is complete.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
