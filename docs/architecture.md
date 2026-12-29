# Architecture

`roaguard` is a defensive, read-only security configuration auditor for
open-source databases. CLI and embedded web GUI share one Go scan engine inside
a single static binary (`CGO_ENABLED=0`).

## Core components

- **Allowlist & Target Guard (`internal/netguard`):** Reads an admin-owned,
  read-only `allowlist.yaml` (`schemas/allowlist.schema.json`) kept strictly
  separate from target inventory (`targets.yaml`, `schemas/targets.schema.json`).
  DNS is resolved once per connect, every returned IP is checked against the
  allowlist and a non-overridable hard deny set (link-local/metadata
  `169.254.0.0/16`, `fe80::/10`, unspecified, multicast), and the validated IP
  is dialed directly with TLS `ServerName` preserved.
- **Inventory (`internal/inventory`):** Loads `targets.yaml` with secret
  references only (`password_env`, `vault_ref`, or `password_file`). Plaintext
  passwords are rejected by schema and loader.
- **Collectors (`internal/collector/*`):** One Go package per engine behind a
  common `Collector` / `Session` interface. `Fetch` accepts only a registry
  `StatementRef`, never free-form SQL.
  - Phase 1: `mysql` (`mysql`, `percona`, `pxc` flavors) via
    `go-sql-driver/mysql`; `postgres` (PostgreSQL 15–19) via `jackc/pgx/v5`.
  - Phase 2: `mariadb`, `proxysql` (compile-time separate wrapper using
    `interpolateParams=true`, never sharing MySQL session-init statements such
    as `SET SESSION TRANSACTION READ ONLY` or `max_execution_time`), `mongodb`,
    `redis` (Redis / Valkey).
  - Phase 3: `opensearch`, `clickhouse`, `cassandra`.
- **Check registry (`internal/checks`):** Built-in YAML checks embedded via
  `go:embed` and validated against `schemas/check.schema.json`. External YAML
  files require explicit `--allow-custom-checks`.
- **Rule engine (`internal/rules`):** Deterministic evaluator with a closed set
  of operators (RE2 regex only, no scripting or `eval`).
- **Lifecycle & advisory data (`internal/lifecycle`):** Embedded, dated YAML
  files under `data/lifecycle/`. EOL checks compute date arithmetic (`PASS` /
  `FAIL`, or `MANUAL` if `as_of` exceeds 180 days). CVE advisories are strictly
  `kind: advisory` and can never emit `FAIL`.
- **Evidence store (`internal/evidence`):** Two-layer redaction: per-check
  projected-column allowlist plus a runtime denylist on sensitive column names
  and value patterns (hashes, PEM blocks, DSN credentials).
- **Persistence (`internal/store/sqlite`):** Behind a `Repository` interface so
  PostgreSQL can be added later. Uses pure-Go `modernc.org/sqlite` (BSD-3-Clause,
  keeps builds `CGO_ENABLED=0` static). Configured with `journal_mode=WAL`,
  `busy_timeout=5000`, `foreign_keys=ON`, `synchronous=NORMAL`, a single-writer
  pool (`SetMaxOpenConns(1)` with `BEGIN IMMEDIATE`), and a separate read-only
  pool (`query_only=ON`).
- **Reporters (`internal/report`):** HTML, JSON (`schemas/report.schema.json`),
  and SARIF 2.1.0. Written with mode `0600`.
- **GUI server (`internal/server`, `web/`):** React + Vite UI embedded via
  `go:embed`. Binds `127.0.0.1` by default and refuses non-loopback binds
  without TLS. Auth v1 uses a single generated setup token exchanged for a
  session cookie, or reverse-proxy/OIDC delegation. Multi-user RBAC is deferred.
  Enforces CSRF protection, strict CSP, login rate limiting, and a hash-chained
  audit log.
- **Optional AI layer (`internal/ai`, built last, off by default):** Separate
  package with no import path to collectors, secret providers, or repository
  writes (enforced by an import-boundary test). Receives redacted findings only
  and treats all database-originated strings as untrusted quoted data.

## Scan flow (one target)

1. Match target host/port against admin-owned `allowlist.yaml`.
2. Resolve DNS once, validate every IP against allowlist and hard deny set.
3. Dial pinned IP with TLS verification enabled by default
   (`--insecure-skip-verify` requires explicit opt-in and stamps the report).
4. Apply engine-specific session guards (read-only transaction, statement and
   lock timeouts, low concurrency: default 2 targets, 1 connection per target,
   max 2).
5. Run scanner self-check against own grants; refuse if over-privileged unless
   explicitly overridden.
6. Fingerprint engine, flavor, normalized version, and role.
7. Probe readable capabilities (`default` zero-DDL vs opt-in `full` Mode B).
8. Filter checks by engine, flavor, `version_range`, and `when` preconditions.
9. Execute deduplicated registry statements inside read-only transactions.
10. Evaluate rules deterministically, redact evidence, persist to SQLite, and
    generate reports.

## CI and integration harness

- **Unit & static gates:** `gofmt`, `go vet`, `go test -race ./...`,
  uncapped `golangci-lint` v2, `govulncheck`, `scripts/check-hygiene.sh`,
  Roaphy Gate (`strict: true`), OSV-Scanner, OpenSSF Scorecard, and `npm audit`
  once `web/` lands.
- **Integration harness (M3/M4):** Docker Compose with one hardened and one
  intentionally weak instance per engine/version. Every automated check must
  have integration tests proving both `PASS` and `FAIL`, plus `ERROR` tests for
  under-privileged accounts and `MANUAL` tests in default zero-DDL mode.
- **PXC 8.4 CI cadence:** single-node bootstrap on pull requests; full 3-node
  cluster nightly.

## Approved design decisions

1. **Zero-DDL default vs opt-in Mode B:** default grants omit raw password-hash
   columns and return `MANUAL` for hash-dependent checks. Mode B (`full`) is
   opt-in and recommended for production.
2. **Pure-Go SQLite:** `modernc.org/sqlite` keeps release binaries static
   (`CGO_ENABLED=0`).
3. **PXC CI:** single-node bootstrap on PRs, 3-node cluster nightly.
4. **Split allowlist and targets:** `allowlist.yaml` is separate from
   `targets.yaml`.
5. **Optional `benchmark_ref`:** CIS IDs are not required; official vendor doc
   URLs are required in `references`, and the hygiene gate blocks only leftover
   `TODO-VERIFY` placeholders.
