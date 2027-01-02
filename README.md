<div align="center">
  <img src="docs/brand/icon.png" width="88" alt="RoaGuard icon">
  <h1>RoaGuard</h1>
  <p><em>RoaGuard (<code>roaguard</code>) is a defensive, read-only security configuration auditor for open-source databases, designed as a single static Go binary with a CLI and an embedded React + Vite web GUI.</em></p>
  <p>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue?style=flat-square" alt="License: Apache-2.0"></a>
    <a href="https://github.com/Roaphy/roaguard/actions/workflows/tests.yml"><img src="https://img.shields.io/github/actions/workflow/status/Roaphy/roaguard/tests.yml?style=flat-square&amp;label=tests&amp;logo=github" alt="tests"></a>
    <a href="https://github.com/Roaphy/roaguard/actions/workflows/gate.yml"><img src="https://img.shields.io/github/actions/workflow/status/Roaphy/roaguard/gate.yml?style=flat-square&amp;label=gate&amp;logo=github" alt="gate"></a>
    <a href="https://github.com/Roaphy/roaguard/actions/workflows/webui.yml"><img src="https://img.shields.io/github/actions/workflow/status/Roaphy/roaguard/webui.yml?style=flat-square&amp;label=webui&amp;logo=github" alt="webui"></a>
    <a href="https://github.com/Roaphy/roaguard/blob/main/go.mod"><img src="https://img.shields.io/github/go-mod/go-version/Roaphy/roaguard?style=flat-square&amp;color=00ADD8" alt="Go version"></a>
    <a href="https://scorecard.dev/viewer/?uri=github.com/Roaphy/roaguard"><img src="https://api.scorecard.dev/projects/github.com/Roaphy/roaguard/badge" alt="OpenSSF Scorecard"></a>
  </p>
  <p><sub>A <a href="https://github.com/Roaphy">Roaphy</a> tool</sub></p>
</div>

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
> harness coverage. Milestone 4 adds self-contained HTML and SARIF 2.1.0
> reporters, CLI `grants` and `init` helpers, `scan --format`, ldflags version
> injection, and a nightly-only MySQL 8.0 harness target. Milestone 5 adds the loopback
`roaguard serve` API (single-admin auth, encrypted vault credentials, SSE
scan progress, report downloads) with an embedded React + Vite web console.
Phase 2 (M6a/M6b) adds MariaDB, ProxySQL 3.x, MongoDB, and Redis/Valkey
collectors, check catalogs, grants scripts, and hardened-vs-weak Docker
harnesses for each engine.

## Scope

- **Phase 1:** MySQL 8.0 / 8.4, Percona Server for MySQL 8.4, Percona XtraDB
  Cluster (PXC) 8.4, PostgreSQL 15–19
- **Phase 2:** MariaDB 10.11–12.3, ProxySQL 3.x (dedicated collector with
  `interpolateParams=true` and no MySQL session-init statements, two-tier
  stats/admin credentials), MongoDB 7.0/8.0, Redis 7.2/7.4/8.x,
  Valkey 7.2/8.x/9.x, Redis/Valkey Sentinel 7.2/8.x/9.x (isolated
  `sentinel` engine, default port 26379)
- **Web console (M5):** loopback `roaguard serve` API on `127.0.0.1:8766`
  with an embedded React + Vite console (posture dashboard, risk map,
  targets, live scans, findings workbench, GRANT viewer, report downloads)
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
- **Deterministic status algebra:** `PASS`, `FAIL`, `WAIVED`, `MANUAL`,
  `SKIPPED`, `ERROR`. Missing privileges or failed queries never evaluate to
  `PASS`. CVE advisories can never emit `FAIL` and are labeled *"unverified
  against OS/distro backports"*. Explicit, audited, expiring waivers only
  suppress `FAIL` findings and keep them visible as `WAIVED`.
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
- [Running as a systemd service](docs/systemd.md) (hardened unit in `deploy/systemd/`)
- [Security policy](SECURITY.md)

## Install and upgrade

Download the archive for your platform from the
[releases page](https://github.com/Roaphy/roaguard/releases/latest):

| Platform | Archive |
| --- | --- |
| Linux x86_64 | `roaguard-<version>-linux-amd64.tar.gz` |
| Linux arm64 | `roaguard-<version>-linux-arm64.tar.gz` |
| macOS arm64 | `roaguard-<version>-darwin-arm64.tar.gz` |
| Windows x86_64 | `roaguard-<version>-windows-amd64.zip` |

Verify the archive against `SHA256SUMS`, unpack it, and put the binary on your
`PATH`:

```bash
sha256sum -c SHA256SUMS --ignore-missing
tar -xzf roaguard-<version>-linux-amd64.tar.gz
sudo install -m 0755 roaguard-<version>-linux-amd64/roaguard /usr/local/bin/roaguard
roaguard version
```

On Windows, unzip the archive and add the folder with `roaguard.exe` to your
`PATH`.

To upgrade, download the newer archive, verify it with its `SHA256SUMS`, replace
the binary, and restart any running `roaguard serve` process. Your database,
config files, and allowlist stay where they are.

## Build and local checks

```bash
gofmt -l .
go vet ./...
go test -race ./...
make build
./bin/roaguard version
bash scripts/check-hygiene.sh
```

`make build` injects the version (`git describe --tags` or `0.0.0-dev`),
commit SHA, and UTC build date with `-ldflags`. Override them when needed:

```bash
make build VERSION=1.0.0 COMMIT=abc123 BUILD_DATE=2027-01-01T00:00:00Z
```

Scaffold split `allowlist.yaml` and `targets.yaml` files (secret references
only, no plaintext passwords), print the embedded least-privilege grants, and
run a scan:

```bash
roaguard init --dir ./config
roaguard grants mysql --mode default
roaguard grants postgresql --mode full
roaguard scan \
  --allowlist config/allowlist.yaml \
  --targets config/targets.yaml \
  --db roaguard.db \
  --format html \
  --report report.html
```

`--format` accepts `json` (default), `html`, or `sarif`. Reports are written
atomically with mode `0600` when `--report FILE` is set, or to stdout when it is
omitted or `-`. HTML reports are self-contained with no external assets or
scripts; SARIF output is 2.1.0. Both apply the same redaction rules as JSON.

`roaguard grants` prints the embedded least-privilege setup scripts for
`mysql`, `percona`, `pxc`, `postgresql`, `mariadb`, `proxysql`, `mongodb`,
`redis`, `valkey`, and `sentinel`, with `--mode default` (zero-DDL /
least-privilege, recommended) or `--mode full` (opt-in Mode B). For ProxySQL,
`full` uses read-write admin credentials and is explicitly warned about;
Redis/Valkey/Sentinel scripts are restricted ACL users (no keyspace access;
Sentinel grants only read-only SENTINEL subcommands). The MySQL 8.0
compatibility harness runs only in the nightly workflow
(`.github/workflows/mysql80-nightly.yml`), not in pull-request CI.

## Web UI quickstart

Build the release binary with the embedded console, then serve it:

```bash
make build-webui          # npm ci + Vite build, then go build -tags webui
./bin/roaguard serve \
  --db roaguard.db \
  --allowlist config/allowlist.yaml
# listening on 127.0.0.1:8766 (default)
```

Open <http://127.0.0.1:8766> in a browser. On first run with no admin
account, `serve` prints a one-time setup token **once** to stderr (valid
15 minutes); paste it into the console setup screen to create the single
`admin` account, then log in. The console is same-origin only (no CORS),
stores no secrets in `localStorage`, and keeps its CSRF token in memory
only. A plain `go build` without `-tags webui` produces an API-only binary
whose `version` output reports `ui=stub`; release binaries report
`ui=embedded`.

Exit codes: `0` clean (no unwaived `FAIL`/`ERROR`), `1` at least one
unwaived `FAIL`, `2` usage/config/storage error, `3` `ERROR` findings without
`FAIL`. `roaguard scan` evaluates active waivers stored in the same SQLite
database when the scan completes: `FAIL` findings covered by an unexpired
waiver are reported as `WAIVED` and do not trigger exit code `1`; expired
waivers evaluate as `FAIL` again. Waived findings stay visible and are never
hidden.

## License

RoaGuard is licensed under the [Apache License, Version 2.0](LICENSE).
See [NOTICE](NOTICE) and [AUTHORS](AUTHORS).
