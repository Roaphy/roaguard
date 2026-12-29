# Declarative check YAML schema

Machine-readable schema: [`schemas/check.schema.json`](../schemas/check.schema.json)
(JSON Schema Draft 2020-12).

## Required and optional fields

| Field | Required | Notes |
| --- | --- | --- |
| `id` | Yes | `RG-<ENG>-<DOMAIN>-<NNN>`, unique and immutable once released |
| `title` | Yes | Original wording |
| `engine` | Yes | `mysql`, `postgresql`, and Phase 2/3 engines |
| `flavors` | No | Subset such as `[mysql, percona, pxc]`; defaults to all flavors of `engine` |
| `version_range` | Yes | Normalized version constraint; out of range emits `SKIPPED` |
| `severity` | Yes | `critical`, `high`, `medium`, `low`, `info` |
| `domain` | Yes | `authentication`, `accounts`, `privileges`, `network`, `tls`, `encryption`, `auditing`, `lifecycle`, `replication`, `backups`, `cluster`, `host` |
| `kind` | No | `config` (default), `lifecycle`, `advisory`, `manual`, `host` |
| `when` | No | Preconditions on other facts; false emits `SKIPPED` |
| `query` | For `config` | Static statement(s) tagged with `mode` (`default`, `full`, `any`), `requires`, and `projection` |
| `expected` | Yes | Declarative assertion from the closed operator set |
| `params` | No | Tunable defaults overridable in `targets.yaml` |
| `rationale` | Yes | Original wording |
| `remediation` | Yes | Original wording |
| `benchmark_ref` | **No** | Optional external control identifier(s); omitting it is valid and never fails CI. `TODO-VERIFY` is forbidden. |
| `references` | For `config` / `lifecycle` | Non-empty list of official `https://` vendor documentation URLs |
| `ledger_ids` | No | Cross-references into `docs/verification-ledger.md` |
| `requires` | No | Fact sources / privileges needed; drives capability probing and `ERROR` vs `MANUAL` reporting |
| `evidence` | For `config` | Allowlist of projected columns permitted in SQLite and reports |
| `manual_guidance` | For `manual` / `host` | Steps for manual verification |
| `advisory_label` | For `advisory` | Fixed value `"unverified against OS/distro backports"` |
| `verified` | Yes | `{status: verified|unverified, source, checked}` |

## Closed operator set

`eq`, `ne`, `in`, `not_in`, `gte`, `lte`, `version_gte`, `subset_of`,
`contains_all`, `matches` (RE2 only), `count_eq`, `count_lte`, `rows_none`,
`rows_all`, `row_where`, and `extract` (typed extraction of booleans from
structured variables such as `wsrep_provider_options`).

No scripting or `eval` is permitted.

## Deterministic status algebra

| Status | Emitted when |
| --- | --- |
| `PASS` | Assertion evaluated on positive evidence and held |
| `FAIL` | Assertion evaluated and did not hold (forbidden for `kind: advisory`) |
| `MANUAL` | Requires human review by design (`manual`/`host` without local collector, matching advisories, stale lifecycle data, or hash-dependent checks in default zero-DDL mode) |
| `SKIPPED` | Not applicable (engine/flavor/version out of range, `when` false, or unsupported capability) |
| `ERROR` | Evaluation prevented (permission denied, timeout, connection failure, unknown variable/table, empty result where data was required, redaction/size violation) |

Precedence: `SKIPPED` -> `ERROR` -> `MANUAL` -> `FAIL` -> `PASS`.
Missing permissions or failed queries never evaluate to `PASS`.

## Release hygiene rule

`scripts/check-hygiene.sh` fails if any leftover `TODO-VERIFY` placeholder
appears in `checks/`, `schemas/`, `grants/`, `data/`, `docs/phase1-checks.md`,
or `docs/verification-ledger.md`. It never fails on an omitted `benchmark_ref`.
