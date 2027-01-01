# M5 GUI and API design (planning proposal)

Status: **approved with amendments (see "Approval amendments" below)**. M5a
application code follows this document; M5b (React/Vite) must not start until
M5a merges and passes its security tests.

## Goals and non-goals

M5 turns the existing single-binary CLI into a local, read-only operations
console. It adds a loopback-first HTTP API, local single-admin authentication,
write-only encrypted target credentials, live scan progress, and an embedded
React console. It keeps these rules from Phases 1-4:

- Database scans stay strictly read-only.
- `allowlist.yaml` stays admin-owned and read-only from disk. The GUI cannot
  edit CIDRs, hosts, ports, or bypass SSRF validation.
- Reports use the existing redaction, digest, and status invariants.
- The result is still one CGO-free static Go binary.

Out of scope for M5: multi-user RBAC, SSO/OIDC, remote/cloud control plane,
editing `allowlist.yaml`, editing `targets.yaml`, custom check uploads, and
database writes of any kind.

## Delivery split

| PR | Scope | Delivered behaviour |
| --- | --- | --- |
| **M5a** | Go `serve` API, auth, encrypted credentials, scan coordinator, SSE, report downloads | Complete API and security boundary; usable with curl or tests |
| **M5b** | Embedded React + Vite dark-mode console via `go:embed` | The UI, air-gapped assets, and frontend build/CI wiring |

M5b consumes only the M5a API. M5a must merge and pass its security tests
before M5b application code starts.

## Shared invariants

- Bind `127.0.0.1:8787` by default. Loopback means `127.0.0.0/8` or `::1`.
  Any other bind address is refused unless **both** `--tls-cert` and
  `--tls-key` are supplied. TLS minimum is 1.2.
- No CORS headers. The API and console are same-origin only. Mutating requests
  check `Origin` when present.
- All scan collectors use the existing `netguard.Dialer` with the allowlist
  loaded from disk. DNS is resolved once, pinned, and checked against hard-deny
  ranges.
- Secrets, passwords, bearer tokens, setup tokens, and session IDs never appear
  in logs, audit details, errors, reports, URLs, or GET responses.
- All JSON bodies use strict decoding, size limits (1 MiB default; 64 KiB for
  credential requests), and a uniform error envelope:
  `{"error":{"code":"...","message":"..."}}`.

## M5a: Go `serve` API, auth, secrets, and SSE

### Command and bind

```text
roaguard serve \
  --db roaguard.db \
  --allowlist allowlist.yaml \
  [--listen 127.0.0.1:8787] \
  [--tls-cert server.crt --tls-key server.key] \
  [--secret-key-file /run/secrets/roaguard.key] \
  [--max-concurrent-targets 2] \
  [--shutdown-timeout 15s]
```

- `--allowlist` is required. It is read-only; startup fails if it is missing
  or invalid. Every target is checked against the allowlist when saved and
  again at scan time. No HTTP handler opens a write path to `allowlist.yaml`.
- Non-loopback listeners require TLS cert+key. The key file must be mode
  `0600`; certificates are loaded at startup.
- Graceful shutdown stops new HTTP work, cancels active scan contexts, waits up
  to `--shutdown-timeout`, closes SSE streams, records aborted jobs, and closes
  SQLite cleanly.

### Authentication and sessions (minimal v1)

- **First-run setup:** If no admin exists, `serve` generates a random one-time
  setup token (32 bytes, base64url), prints it **once** to stderr, and keeps
  only its SHA-256 hash in memory with a 15-minute expiry. The token is
  compared in constant time and invalidated immediately on first successful
  use; it is never written to SQLite or audit logs. Restarting before setup
  prints a new token.
  `POST /api/v1/auth/setup` consumes the token and creates the single local
  admin (`admin`) with a password. Setup is rejected after the admin exists.
- **Admin password:** stored in self-describing format
  `pbkdf2-sha256$<iterations>$<salt>$<hash>` using PBKDF2-HMAC-SHA-256 from
  the Go standard library `crypto/pbkdf2` with **at least 600,000 iterations**,
  a per-password random salt, and constant-time comparison.
- **Login:** `POST /api/v1/auth/login` returns a session cookie and CSRF
  token. When TLS is enabled the cookie is `__Host-roaguard_session`
  (`Secure; HttpOnly; SameSite=Strict; Path=/`, host-only); on plain-HTTP
  loopback (`127.0.0.1`/`::1`) it is `roaguard_session`
  (`HttpOnly; SameSite=Strict; Path=/`, **no `Secure`**) — the `__Host-`
  prefix requires `Secure`, which some non-Chromium browsers reject for local
  HTTP login. Server stores only the session ID hash. Sessions expire after
  12 hours and are revoked on logout.
- **CSRF:** cookie-authenticated unsafe methods require
  `X-CSRF-Token`, tied to the session and returned only by an authenticated
  session endpoint. `Authorization: Bearer` requests are exempt because
  browsers do not attach them automatically.
- **Bearer token:** an authenticated admin can create one labelled API bearer
  token. The raw token is shown once; only its SHA-256 hash and prefix are
  stored. It can be revoked. Tokens are accepted only in the `Authorization`
  header, never query strings.
- **Rate limiting:** login attempts are limited per source IP and account
  (for example 5 failures per 5 minutes with backoff). Excess attempts return
  `429`. Setup attempts are also rate-limited. Failures use generic messages.
  In v1, rate limiting and audit IP logging **ignore `X-Forwarded-For`,
  `Forwarded`, and `X-Real-IP` unconditionally** and use only the TCP peer
  address (`RemoteAddr`); no trusted-proxy support is provided.
- **Headers:** `Content-Security-Policy` is strict and self-only:
  `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'
  data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri
  'none'; form-action 'self'; frame-ancestors 'none'`. Also send
  `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`,
  `Permissions-Policy`, `Cache-Control: no-store` on API responses, and HSTS
  when TLS is enabled.
- **Audit:** existing hash-chained `audit_log` records `auth.setup`,
  `auth.login.success`, `auth.login.failure`, `auth.logout`, token create/
  revoke, target create/update/delete, credential set/delete, scan start/
  complete/abort, and `report.export`. Details contain IDs and outcomes only,
  never secret values.

### Write-only encrypted target credentials

- **Key outside SQLite:** a secret key may come from one of:
  `--secret-key-file` / `ROAGUARD_SECRET_KEY_FILE` (regular file, mode `0600`,
  no group/world permission, no symlink), `ROAGUARD_SECRET_KEY` (base64 env
  value), or an existing `vault://` secret reference resolved through the
  `secrets` provider at startup. Whenever a key source is configured the
  checks are strict and fail-closed (32-byte key), and startup also fails
  closed if SQLite already contains encrypted credentials but no usable key
  is configured. With no local key configured, `serve` may still run in
  vault/env/reference and read-only-report mode; attempts to write encrypted
  credentials are then rejected with a clear error. The key is never
  auto-generated into SQLite and never logged. Offline key rotation
  (re-encrypting stored credentials under a new key) is a **deferred CLI
  subcommand**, not part of M5a; the stored `key_id` keeps that possible.
- **Storage:** AES-256-GCM with a fresh random 12-byte nonce per encryption.
  Additional authenticated data binds the envelope version, key ID, target
  name, and username so ciphertext cannot be swapped between targets. Store
  only `key_id`, `nonce`, and `ciphertext+tag` in the new `target_credentials`
  table. Decrypt only inside the scan coordinator when building the target
  connection spec, then clear temporary buffers.
- **API behaviour:** `POST /api/v1/targets` and
  `PUT /api/v1/targets/{name}/credential` accept a password over TLS (or
  loopback) and never return it. `GET` target responses return only metadata
  such as `credential: {"configured": true, "mode": "stored"}`. Update
  replaces the ciphertext; delete clears it. Passwords are rejected in query
  strings and never echoed in validation errors.
- Target credentials can also use existing non-stored references
  (`password_env`, `password_file`, `vault_ref`); only the reference names are
  stored. The GUI-facing target model reuses the existing inventory and
  `collector.TargetSpec` validation instead of inventing a second schema.
- Reports, HTML, JSON, SARIF, logs, audit details, and error messages contain
  only redacted evidence from `evidence.Redactor`; no GET or export endpoint
  can read credentials.

### Allowlist SSRF wall

- `serve` loads `allowlist.yaml` through `inventory.LoadAllowlistFile` and uses
  the resulting allowlist to build `netguard.Dialer`. The web server holds no
  allowlist write code. There is no endpoint that accepts CIDRs, hosts, or
  ports for configuration.
- `GET /api/v1/allowlist` (read-only) returns a summary for the UI banner.
- Saving a target validates host/port against the allowlist. Scan start and
  every dial validate again through `netguard.Dialer`, including DNS pinning
  and hard-deny addresses. Editing target metadata, TLS options, labels, or
  parameters cannot bypass this check.
- Tests cover out-of-scope target creation/scan rejection, DNS rebinding, and
  the absence of allowlist mutation routes.

### Persistence (SQLite migration v2)

Existing tables stay compatible for CLI scans; new schema is added through a
new migration. Candidate tables:

- `web_admins`: id, username, password hash, salt, iterations, timestamps.
- `web_sessions`: session hash primary key, admin id, CSRF token hash, created,
  expires, last seen.
- `api_tokens`: id, label, token hash, token prefix, created, last used,
  revoked.
- `target_credentials`: target name primary key, key id, nonce, ciphertext,
  updated timestamp; no credential column is returned by list/read queries.
- Extend existing `targets` with non-secret fields needed by the console
  (database, TLS settings JSON, labels JSON, parameter overrides JSON, auth
  username, credential mode/reference) with backward-compatible defaults.

Active scan jobs live in memory in the coordinator. Completed scans and
findings continue to use the existing `scans` and `findings` tables, so report
downloads do not depend on report files on disk.

### Scan orchestration, SSE, and reports

- **Start:** `POST /api/v1/scans` accepts target names, validates they exist
  and match the allowlist, and returns `202` with a scan ID. A coordinator
  rejects a target that already has an active scan with `409` (maximum one
  active scan per target). Across distinct targets, workers are bounded
  (default 2, flag cap 8).
- **Reuse:** the coordinator invokes the existing engine, collectors, check
  registry, redaction, lifecycle data, and reporters. It adds an optional
  engine progress callback (per-target and per-check completion) rather than
  duplicating evaluation logic. Scan IDs, findings, statuses, digests, and
  redaction match CLI output.
- **SSE:** `GET /api/v1/scans/{scan_id}/events` streams
  `text/event-stream` events with `id`, `event`, and JSON `data`: `scan.started`,
  `target.started`, `target.progress`, `target.completed`, `scan.completed`,
  and `scan.error`. Events carry counts and sanitized status only, never raw
  evidence or credentials. A sequence number and a bounded in-memory replay
  buffer (1,024 events per scan, oldest dropped first) support
  `Last-Event-ID` reconnects; a 15-second comment heartbeat keeps the stream
  alive. The SSE handler clears the server `WriteTimeout` deadline for its
  stream (`http.NewResponseController(w).SetWriteDeadline(time.Time{})`) so
  long scans are never cut mid-stream. Concurrent streams per scan are capped
  (8, excess gets `429`), and finished jobs — with their replay buffers — are
  evicted after a retention TTL (default 5 minutes; completed scans remain in
  SQLite). Session-cookie auth is used by browser `EventSource`; bearer
  clients can use streaming `fetch` or poll `GET /api/v1/scans/{scan_id}`.
- **Status:** `GET /api/v1/scans` and `GET /api/v1/scans/{scan_id}` return
  active job state or stored completed scan summaries. When a scan finishes,
  the same redacted result is persisted through the existing store.
- **Graceful shutdown:** cancel active scan contexts, emit a final aborted
  event when possible, record `scan.aborted` in the audit log, do not persist
  partial results as completed scans, close SSE streams, and close SQLite
  within the shutdown timeout.
- **Report download:** `GET /api/v1/scans/{scan_id}/report?format=json|html|sarif`
  loads the stored scan and findings and renders them with the existing
  `jsonreport`, `htmlreport`, and `sarifreport` packages (same digest and
  redaction). It sets the correct content type, `Content-Disposition:
  attachment`, `X-Content-Type-Options: nosniff`,
  `Content-Security-Policy: sandbox`, and `Cache-Control: no-store`, and
  writes a `report.export` audit event. No user-supplied file paths are read.
- **CLI report export (M5a):** `roaguard report --db <path> --scan-id <id>
  --format json|html|sarif --out <path>` renders a stored scan through the
  same SQLite-to-`ScanResult` loader and reporters as the HTTP download
  endpoint. A test proves byte-for-byte identity between CLI and API output
  for the same stored scan.
- **Grants viewer API:** `GET /api/v1/grants/{engine}?mode=default|full`
  returns the embedded SQL script from the `grants` package as read-only text
  for the M5b copyable viewer.

### M5a API surface

| Method | Path | Notes |
| --- | --- | --- |
| GET | `/healthz` | Minimal unauthenticated liveness (`{"status":"ok"}`) |
| GET | `/api/v1/auth/status` | Whether setup is required; no secrets |
| POST | `/api/v1/auth/setup` | One-time token + admin password; one use |
| POST | `/api/v1/auth/login` | Sets session cookie; rate-limited |
| POST | `/api/v1/auth/logout` | Revokes session; CSRF protected |
| GET | `/api/v1/auth/session` | Admin identity + CSRF token |
| POST/DELETE | `/api/v1/auth/tokens` | Create (shown once) / revoke bearer tokens |
| GET | `/api/v1/allowlist` | Read-only allowlist summary |
| GET/POST | `/api/v1/targets` | List metadata (no secrets) / create target |
| GET/PUT/DELETE | `/api/v1/targets/{name}` | Read metadata / update / delete |
| PUT/DELETE | `/api/v1/targets/{name}/credential` | Write-only set / clear stored password |
| POST/GET | `/api/v1/scans` | Start scan / list scans |
| GET | `/api/v1/scans/{id}` | Active or stored scan status |
| GET | `/api/v1/scans/{id}/events` | SSE progress stream |
| GET | `/api/v1/scans/{id}/report?format=...` | Download JSON, HTML, or SARIF report |
| GET | `/api/v1/grants/{engine}?mode=...` | Embedded least-privilege SQL |

### M5a acceptance tests

- Setup token is one-time, expires, and never stored raw.
- Passwords and tokens are stored only as hashes; bearer token is shown once.
- Login rate limit, CSRF rejection, cookie attributes, logout revocation, and
  audit events for login/target/scan/export are tested.
- Non-loopback listen without TLS cert+key is refused; TLS config requires a
  `0600` key file.
- Credential encryption uses AES-256-GCM; wrong key or AAD fails; no GET, log,
  audit, report, or error leaks a canary password.
- Allowlist cannot be changed through the API; out-of-scope and DNS-rebinding
  targets are rejected at save and scan time.
- Concurrent scans for the same target return `409`; worker limit is enforced.
- SSE progress ordering/replay and graceful shutdown are tested.
- API report bytes match CLI report behavior and digest for the same stored
  scan, and `roaguard report` output is byte-for-byte identical to the API
  download for the same scan and format. Report downloads carry
  `Content-Security-Policy: sandbox`. Existing store migrations and CLI tests
  stay green.

## M5b: Embedded React + Vite dark-mode console

### UI features

- **Setup/login:** one-time setup token screen, login form, rate-limit errors,
  CSRF handling from the session endpoint; no secrets in `localStorage`.
- **Posture dashboard:** pass/fail/manual/error/skipped totals, severity and
  domain cards, target health, recent scans, and scan launch controls.
- **Target/domain risk map:** accessible target-by-domain matrix/heatmap with
  severity/status colors and a table fallback; no external chart assets.
- **Live scan stream:** SSE-driven progress per target and check, reconnect
  with `Last-Event-ID`, and a link to the stored scan result.
- **Findings/remediation workbench:** filter/search by target, domain, status,
  and severity; detail drawer with redacted evidence, references, and copyable
  remediation SQL/commands; safe rendering with no `dangerouslySetInnerHTML`.
- **GRANT script viewer:** read-only embedded script selector
  (`mysql|percona|pxc|postgresql`, `default|full`) with copy button from
  `/api/v1/grants/...`.
- **Report export:** authenticated download buttons for HTML, JSON, and SARIF.
- **Read-only scope banner:** shows the loaded allowlist summary and states
  that it is managed on disk, not in the console.

Visual direction: modern dark operations console with high-contrast status
colors, dense but readable tables, local system/font stack (or bundled local
fonts), and inline SVG icons. No external CDN fonts, scripts, images, or style
assets.

### Air-gapped runtime and CSP

- All JavaScript, CSS, fonts, and icons are bundled into the Go binary and
  served from the same origin. No runtime network requests leave the origin.
- No inline scripts or inline event handlers. CSS is emitted as files so the
  strict CSP does not need `unsafe-inline` for scripts/styles. React escapes
  rendered data; evidence and remediation remain text/code blocks.
- External documentation links are `https://` links with
  `rel="noopener noreferrer"`; they are never loaded as assets.

### `go:embed` without breaking plain `go test ./...`

- Frontend source lives in `web/` (React + Vite + TypeScript); Vite outputs
  static files to `internal/webui/dist/`.
- Two small Go files define the embedded asset source:
  - `internal/webui/embed_assets.go` with `//go:build webui` and
    `//go:embed all:dist` for production binaries.
  - `internal/webui/embed_stub.go` with `//go:build !webui` that serves a
    minimal built-in message (or no console assets) and needs no `dist/`.
- Therefore a plain `go test ./...` or `go build` without Node compiles the
  stub and never invokes npm. A full console build uses
  `go build -tags webui ./cmd/roaguard` after Vite produces `dist/`. The
  Makefile release target runs `npm ci`, `npm run build`, then the tagged Go
  build and the existing ldflags injection. `internal/webui/dist/` is ignored
  by git and generated only by the frontend build.
- CI can run Go checks without Node, and a separate frontend/embed job builds
  the assets and tests/builds the `webui` tag. Missing `dist/` fails that job
  with a clear error, not in ordinary Go tests.
- **Stub guard (M5a):** `internal/version` carries a build marker
  (`ui=stub` without the `webui` tag, `ui=embedded` with it) printed by
  `roaguard version`. Release/CI pipelines must fail hard if a release binary
  reports `ui=stub`, so a stub-only binary can never ship by accident.

### Frontend build and CI strategy

- Commit `web/package-lock.json`; CI and local builds use `npm ci` (never
  floating `npm install`). Pin the Node major version in `.nvmrc` and
  `engines`.
- Frontend CI job: `npm ci`, `npm run lint`, frontend tests, `npm run build`,
  and `npm audit --audit-level=high`; fail on high/critical advisories and
  keep the lockfile updated. M5b must track licenses of bundled runtime npm
  dependencies in `THIRD_PARTY_NOTICES` (or a `NOTICE`-linked webui notices
  file) so the Apache-2.0 notices stay complete for shipped web assets; dev-
  only tooling dependencies are listed separately if at all. A separate embed
  job builds `dist/`, runs
  `go test -tags webui ./internal/webui/...`, and builds the tagged binary.
- M5b also adds a small embedded-asset test (index served, expected hashes,
  no external asset URLs) and an HTTP header test for the strict CSP.

### M5b acceptance tests

- Console loads with no network requests to external origins; HTML/CSS/JS/font
  assets are served locally from the binary.
- Plain `go test ./...` passes on a machine with no Node installed.
- Tagged build embeds the built console and serves it with the API CSP.
- Dashboard, risk map, SSE stream, findings workbench, GRANT viewer, and report
  export use only redacted API data and lockfile-pinned dependencies.

## Approval gates (approved with amendments)

All five gates are approved, with these binding amendments:

1. Default listen `127.0.0.1:8787` and CLI flag names approved, with the
   loopback cookie fix in "Authentication and sessions" (`__Host-` only under
   TLS; plain `roaguard_session` without `Secure` on HTTP loopback).
2. Single `admin` + hashed bearer tokens approved; PBKDF2-HMAC-SHA-256 pinned
   to >= 600,000 iterations in self-describing format; `X-Forwarded-For` /
   `Forwarded` / `X-Real-IP` ignored unconditionally (TCP peer only).
3. Key sources approved as amended: strict fail-closed checks whenever a key
   is configured or encrypted credentials exist in SQLite; otherwise `serve`
   may run without a local key in vault/env/read-only-report mode, rejecting
   encrypted-credential writes. Key rotation re-encryption is deferred to a
   future offline CLI subcommand.
4. `/api/v1` endpoints approved, plus `Content-Security-Policy: sandbox` on
   every report download.
5. `!webui` stub / `-tags webui` embed strategy approved, plus the
   `ui=stub|embedded` release guard in `internal/version` and M5b npm licence
   tracking in `THIRD_PARTY_NOTICES`.

`roaguard report` (SQLite-to-report CLI) is included in M5a scope.
