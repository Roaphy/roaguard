# Threat model for `roaguard`

## Assets

- Target database credentials and secret references
- Security findings (a map of target weaknesses)
- SQLite store and hash-chained audit log
- Exported HTML / JSON / SARIF reports
- GUI master encryption key (stored outside SQLite)
- GUI session/setup tokens
- Build artifacts and release provenance

## Trust boundaries

1. Operator <-> CLI / GUI
2. `roaguard` <-> Target database (targets are **untrusted for returned data**)
3. `roaguard` <-> Local SQLite store, allowlist, targets, and exported files
4. `roaguard` <-> Optional AI endpoint (M9)
5. CI/CD supply chain <-> Release binary

## Threats and mitigations

| # | Threat | Vector | Mitigation | Residual risk |
| --- | --- | --- | --- | --- |
| T1 | SSRF / network pivoting | Crafted target host or GUI edit targets internal/metadata services | Split admin-owned, read-only `allowlist.yaml` separate from `targets.yaml`; GUI cannot modify allowlist; port allowlist; post-resolution IP validation; hard deny set (`169.254.0.0/16`, `fe80::/10`, unspecified, multicast) | Overly broad CIDR configured by admin |
| T2 | DNS rebinding | DNS record flips from allowed IP to internal IP between check and dial | Resolve once, validate every IP, dial pinned IP with TLS `ServerName` kept as original hostname; re-validate on reconnect | None expected if pinned dialer is the only dial path (tested in M2) |
| T3 | Credential theft from storage/logs/reports | File disclosure or backup leak | No plaintext passwords in `targets.yaml`; GUI credentials write-only, encrypted under external key or vault reference only; `0600` file perms; canary-secret redaction test in CI | Host compromise with access to external master key |
| T4 | Password hash / PII exfiltration via evidence | Check projects `authentication_string`, `rolpassword`, or app table rows | Default zero-DDL grants exclude hash columns completely; Mode B views/function expose booleans/kind only; two-layer evidence filter (projection allowlist + runtime column/value denylist) | Custom check under Mode A if admin manually over-grants scanner |
| T5 | Malicious custom check YAML | Operator loads an untrusted YAML file | Disabled unless `--allow-custom-checks`; JSON-Schema validation; banner and audit event; identical read-only/redaction boundaries; GUI cannot upload checks | Hostile read-only SQL can still read what scanner account can access |
| T6 | Hostile target response | Oversized rows, HTML/XSS payloads, prompt-injection text | Hard row/byte/field caps; strict typed parsing; `html/template` and React escaping; strict CSP; AI treats DB strings as untrusted quoted data | Target can still lie about self-reported values (see T7) |
| T7 | Target lies about version/config | Compromised DB fakes `@@version` or GUCs | Reports note values are as reported by the server; cheap fingerprint cross-checks; optional local host collector | Inherent to remote auditing |
| T8 | Permission failure disguised as `PASS` | Missing privilege or empty result yields false compliance | Status algebra (`SKIPPED` -> `ERROR` -> `MANUAL` -> `FAIL` -> `PASS`); capability probe; missing privilege/error/unknown variable always yields `ERROR` | Check author bugs mitigated by PASS+FAIL integration matrix |
| T9 | GUI attacks (CSRF, XSS, brute force, fixation) | Browser or local network attack | `SameSite=Strict` + `HttpOnly` + `Secure` cookies, Origin/Host + custom CSRF header, strict CSP, 256-bit setup token, rate limiting with lockout audit event, session rotation | Local malware on operator host |
| T10 | Unencrypted remote GUI exposure | `--bind 0.0.0.0` without TLS | Refuse to start without `--tls-cert`/`--tls-key`; TLS 1.2+ minimum; proxy-auth mode trusts configured proxy IP only | Misconfigured reverse proxy |
| T11 | Scan disrupts target | Heavy queries, lock contention, account lockout | Read-only transactions, 5s statement timeout, max 2 connections, no automatic retries on auth failure | Scanner queries appear in DB audit logs |
| T12 | Tampering with results or audit log | Local SQLite modification | Hash-chained append-only `audit_log` (HMAC chain); report JSON carries `scan_digest_sha256` | Root compromise of host |
| T13 | Supply-chain compromise | Malicious dependency or CI action | Pinned Go/npm versions (`go.sum`, `package-lock.json`), SHA-pinned GitHub Actions, digest-pinned Docker images, `govulncheck`, `npm audit`, OSV-Scanner, SBOM/checksums | Zero-days |
| T14 | AI prompt injection / side effects | DB string steers LLM | AI package has zero DB/secret/write imports (enforced by test), cannot alter status/severity, outputs text only with human-review notice, endpoint allowlisted | Misleading text advice |
| T15 | Unauthorized scanning | Tool pointed at non-owned systems | Allowlist-only design, no discovery/port scanning, authorization notice in README and CLI banner | Social / misuse |
