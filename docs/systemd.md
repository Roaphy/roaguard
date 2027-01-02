<!-- SPDX-License-Identifier: Apache-2.0 -->
# Running RoaGuard as a systemd service

RoaGuard's `serve` command is a loopback-only HTTP API/console. For
production use, run it under systemd as a dedicated unprivileged user with
the hardened unit shipped in `deploy/systemd/roaguard.service`: read-only
system filesystem, private home/tmp, no new privileges, restrictive umask,
and the only writable path is the state directory. Logs go to the journal.

## Layout

| Path | Contents |
|---|---|
| `/usr/local/bin/roaguard` | release binary (`-tags webui`) |
| `/etc/roaguard/` | allowlist, 32-byte secret key, password files (dir `0700`, files `0600`, owned by `roaguard`) |
| `/var/lib/roaguard/` | SQLite state database and reports (dir `0700`, files `0600`, owned by `roaguard`) |

## Install

```bash
# 1. Dedicated system user (no login shell, no home directory)
sudo useradd --system --no-create-home --shell /sbin/nologin roaguard

# 2. Directories and files (secret key: 32 random bytes, never committed)
sudo install -d -o roaguard -g roaguard -m 0700 /var/lib/roaguard /etc/roaguard /etc/roaguard/secrets
sudo install -o roaguard -g roaguard -m 0600 /dev/null /etc/roaguard/allowlist.yaml
# edit allowlist.yaml as needed (see `roaguard init` for a scaffold), then:
sudo sh -c 'head -c 32 /dev/urandom > /etc/roaguard/secret.key'
sudo chown roaguard:roaguard /etc/roaguard/secret.key && sudo chmod 0600 /etc/roaguard/secret.key

# 3. Unit + binary
sudo install -m 0644 deploy/systemd/roaguard.service /etc/systemd/system/roaguard.service
sudo install -m 0755 roaguard-linux-amd64 /usr/local/bin/roaguard

# 4. Enable and start
sudo systemctl daemon-reload
sudo systemctl enable --now roaguard.service
systemctl status roaguard.service
curl -s http://127.0.0.1:8766/healthz
```

Notes:

- The unit passes no `--listen` flag: `serve` defaults to
  `127.0.0.1:8766`. Keep it loopback-bound; for remote access, terminate
  TLS in a local reverse proxy rather than widening the bind.
- Password files referenced by targets (`password_file:`) live under
  `/etc/roaguard/secrets/` with mode `0600` owned by `roaguard`.
- Before upgrading the binary, stop the service and keep at most one
  `0600` backup of `/var/lib/roaguard/roaguard.db` (for example
  `roaguard.db.pre-vX.Y.Z.bak`); delete older backups.
- Logs: `journalctl -u roaguard.service`.
