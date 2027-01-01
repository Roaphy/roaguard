# RoaGuard

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue?style=flat-square)](LICENSE)
[![tests](https://img.shields.io/github/actions/workflow/status/Roaphy/roaguard/tests.yml?style=flat-square&label=tests&logo=github)](https://github.com/Roaphy/roaguard/actions/workflows/tests.yml)
[![gate](https://img.shields.io/github/actions/workflow/status/Roaphy/roaguard/gate.yml?style=flat-square&label=gate&logo=github)](https://github.com/Roaphy/roaguard/actions/workflows/gate.yml)

**RoaGuard** (`roaguard`) is a defensive, read-only security configuration auditor for
open-source databases, designed as a single static Go binary with a CLI and an
embedded React + Vite web GUI.

It is strictly **not** a penetration-testing tool: no exploitation, brute
force, injection, password cracking, remote OS shell execution, or
configuration changes. Only scan databases you are explicitly authorized to
audit.

> **Status:** Milestone 1 foundation is complete (SQLite WAL store, strict YAML
> check/lifecycle loaders, rule engine, redaction). Milestone 2 adds the
> `roaguard scan` CLI, the Phase 1 MySQL/Percona/PXC and PostgreSQL collectors,
> and Docker Compose hardened-vs-weak harnesses for both engines. Milestone 3a
> adds the full Phase 1 MySQL 8.0/8.4, Percona Server 8.4, and PXC 8.4 check
> catalog (51 ledger-backed checks) with MySQL/Percona/single-node-PXC harness
> coverage, and Milestone 3b adds the full Phase 1 PostgreSQL 15–19 check
> catalog (40 ledger-backed checks) with PostgreSQL 15/17/18 default and Mode B
> harness coverage.

## Scope

- **Phase 1:** MySQL 8.0 / 8.4, Percona Server for MySQL 8.4, Percona XtraDB
  Cluster (PXC) 8.4, PostgreSQL 15–19
- **Phase 2:** MariaDB, ProxySQL 3.x (dedicated collector wrapper with
  `interpolateParams=true` and no MySQL session-init statements), MongoDB,
  Redis / Valkey
- **Phase 3:** OpenSearch, ClickHouse, Cassandra

## Safety model at a glance

- **Zero-DDL least-privilege default:** scanner accounts never receive raw
  password-hash access (`mysql.user.authentication_string` or `pg_authid`).
  Checks needing password-hash state return `MANUAL` by default; opt-in Mode B
  (`roaguard_meta` boolean views / `SECURITY DEFINER` helper) is available and
  recommended for production.
- **Split allowlist and target inventory:** network scope (allowed CIDRs, hosts,
  and ports) lives in an admin-owned, read-only `allowlist.yaml` separate from
  `targets.yaml` (inventory and secret references only).
- **Anti-SSRF and TLS verification:** DNS is resolved once, validated, and
  pinned for dialing. TLS certificate verification is enabled by default.
- **Deterministic status algebra:** `PASS`, `FAIL`, `MANUAL`, `SKIPPED`,
  `ERROR`. Missing privileges or failed queries never evaluate to `PASS`. CVE
  advisories can never emit `FAIL` and are labeled *"unverified against
  OS/distro backports"*.
- **No external benchmark dependency:** `benchmark_ref` is optional; automated
  checks cite official vendor documentation URLs.
- **Static, CGO-free builds:** SQLite persistence (M1) uses pure-Go
  `modernc.org/sqlite` in WAL mode with a single-writer pool.

## Documentation

- [Architecture](docs/architecture.md)
- [Threat model](docs/threat-model.md)
- [Check YAML schema](docs/check-schema.md)
- [Least-privilege GRANT scripts](docs/grants.md)
- [Phase 1 check catalog](docs/phase1-checks.md)
- [Phase 1 verification ledger](docs/verification-ledger.md)
- [Security policy](SECURITY.md)

## Build and local checks

```bash
gofmt -l .
go vet ./...
go test -race ./...
CGO_ENABLED=0 go build -o roaguard ./cmd/roaguard
./roaguard version
bash scripts/check-hygiene.sh
```

Run a scan against the split `allowlist.yaml` and `targets.yaml` files:

```bash
roaguard scan   --allowlist allowlist.yaml   --targets targets.yaml   --db roaguard.db   --report report.json
```

Exit codes: `0` clean (no `FAIL`/`ERROR`), `1` at least one `FAIL`, `2`
usage/config/storage error, `3` `ERROR` findings without `FAIL`.

## License

RoaGuard is licensed under the [Apache License, Version 2.0](LICENSE).
See [NOTICE](NOTICE) and [AUTHORS](AUTHORS).
