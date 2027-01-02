# SPDX-License-Identifier: Apache-2.0
# roaguard least-privilege scanner ACL for Redis Sentinel 7.x/8.x and
# Valkey Sentinel 7.2/8.x/9.x. Mode B ("full") is an opt-in ADMIN tier:
# it adds +sentinel|config because Redis ACL cannot grant SENTINEL CONFIG
# GET without SET (one pipe level only). That credential can rewrite
# Sentinel configuration, so treat it like a break-glass admin account;
# the collector permits it only in full mode, and RG-SN-AUTH-002 flags it.
# Prefer the default tier (grants/sentinel-default.sql) unless the
# SENTINEL CONFIG GET checks (sentinel-user/pass, resolve/announce-
# hostnames) must be evaluated automatically instead of MANUAL.
# Define this user on the Sentinel process (sentinel.conf `user` directive
# or ACL persistence), replacing the password interactively; never commit
# real passwords. If applying via redis-cli instead, note that redis-cli
# does NOT treat # lines as comments on stdin: first filter them out
# (grep -v '^[[:space:]]*#' <this-file> | redis-cli -p 26379 ...).
#
# Security model:
#   - Scanner user has NO key patterns (resetchannels/resetkeys) and no
#     data-node commands of any kind.
#   - Only audit-read commands: PING, HELLO, INFO,
#     ACL|LIST, ACL|GETUSER, ACL|WHOAMI, CLIENT|SETINFO, and the read-only
#     SENTINEL subcommands (MASTERS, MASTER, REPLICAS,
#     GET-MASTER-ADDR-BY-NAME) plus SENTINEL|CONFIG for the admin tier
#     (which unavoidably includes CONFIG SET; see header).
#   - SENTINEL SET, SENTINEL CONFIG SET, FAILOVER, RESET, MONITOR,
#     REMOVE and FLUSHCONFIG are deliberately NOT granted: they reconfigure
#     monitoring/topology and must stay admin-only. A bare +sentinel grant
#     would include every write form; +sentinel|config (admin tier only)
#     includes CONFIG SET by necessity.
#   - sentinel-pass / sentinel-user (the credentials Sentinel itself
#     presents to masters/replicas) and requirepass values seen via
#     CONFIG GET are reduced to set/unset booleans inside the collector;
#     raw values are discarded immediately and never stored or logged.
#   - SENTINEL MASTERS output is projected the same way: auth-pass and
#     auth-user become set/unset booleans (auth_pass_set/auth_user_set).

ACL SETUSER roaguard_scan reset on >REPLACE_INTERACTIVELY resetkeys -@all +ping +hello +auth +info +acl|list +acl|getuser +acl|whoami +client|setinfo +sentinel|masters +sentinel|master +sentinel|replicas +sentinel|get-master-addr-by-name +sentinel|config

# Server-side hardening guidance (apply per deployment policy):
#
#   Authenticate Sentinel to masters with a dedicated master ACL user
#   (never the default user) and keep hostname resolution/announcement
#   deterministic:
# sentinel auth-user roaguard_sentinel
# sentinel auth-pass <SET_INTERACTIVELY>
# sentinel sentinel-user roaguard_sentinel
# sentinel sentinel-pass <SET_INTERACTIVELY>
# sentinel resolve-hostnames no
# sentinel announce-hostnames no
#
#   Protected mode on + loopback/private bind for network-exposed nodes:
# CONFIG SET protected-mode yes
# CONFIG SET bind 127.0.0.1
#
#   TLS-only Sentinel listener (26379 is the plaintext default port):
# CONFIG SET port 0
# CONFIG SET tls-port 26379
# CONFIG SET tls-auth-clients optional
# CONFIG SET tls-protocols "TLSv1.2 TLSv1.3"
