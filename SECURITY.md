# Security policy

`roaguard` is a defensive, read-only security configuration auditor for
open-source databases. It is strictly not a penetration-testing or exploitation
tool. Because it inspects security configurations, connects to databases, and
will serve a local web GUI, security reports about `roaguard` itself are
welcome.

## Supported versions

| Version | Supported |
| --- | --- |
| Pre-release (`main`, M0 bootstrap) | Best effort |

Once `v0.1` is tagged, security fixes will go into the latest release line.

## Reporting a vulnerability

**Do not open a public issue, Discussion, or pull request for a security
problem.** Use GitHub Private Vulnerability Reporting only:

- Open <https://github.com/Roaphy/roaguard/security/advisories/new>, or go to
  this repository's **Security** tab and click **Report a vulnerability**.

Include the `roaguard` version/commit, database engine and version, OS,
minimal reproduction steps, and impact. Remove passwords, tokens, private keys,
connection strings, and real hostnames or customer data before submitting.

## Scope

In scope:

- SSRF, DNS-rebinding, or allowlist-bypass issues in target resolution or dialing;
- read-only session enforcement, scanner self-check, or privilege escalation in
  check execution;
- credential or password-hash leakage into logs, SQLite, evidence, or reports;
- custom check loading bypasses (`--allow-custom-checks`);
- GUI authentication, CSRF, CSP, TLS enforcement, rate limiting, or audit-log
  integrity (M6+);
- optional AI prompt-injection escape or unauthorized side effects (M9);
- CI, supply-chain, or release artifact integrity.

Out of scope:

- findings on targets scanned with `--insecure-skip-verify`, `--allow-custom-checks`,
  or explicitly widened allowlists when behaving as documented;
- a host that is already compromised at root or database-admin level;
- a GUI deliberately exposed behind a misconfigured reverse proxy.

## Safe harbour

We will not pursue legal action against researchers who act in good faith,
avoid privacy violations and data destruction, and allow reasonable time for a
fix before public disclosure.
