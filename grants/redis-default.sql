# SPDX-License-Identifier: Apache-2.0
# roaguard least-privilege scanner ACL for Redis Open Source 7.2+/8.x.
# Run against the target (admin credentials), replacing the password
# interactively. redis-cli does NOT treat # lines as comments when
# reading commands from stdin, so pipe the comment-filtered script:
#   grep -v '^[[:space:]]*#' <this-file> | redis-cli -a '<admin-password>'
# Alternatively paste the ACL SETUSER line directly, or save the user
# via the ACL file / ACL persistence mechanism.
#
# Security model:
#   - Scanner user has NO key patterns (resetchannels/resetkeys) and cannot
#     run GET/SCAN/KEYS/DUMP or any data command by construction.
#   - Only audit-read commands: PING, HELLO, INFO, CONFIG|GET (read-only
#     subcommand), ACL|LIST, ACL|GETUSER, ACL|WHOAMI, CLIENT|SETINFO.
#   - CONFIG GET of sensitive parameters (requirepass, masterauth) is
#     reduced to set/unset booleans inside the collector; raw values are
#     discarded immediately and never stored or logged.

ACL SETUSER roaguard_scan reset on >REPLACE_INTERACTIVELY resetkeys -@all +ping +hello +auth +info +config|get +acl|list +acl|getuser +acl|whoami +client|setinfo

# Server-side hardening guidance (apply per deployment policy):
#
#   If every account is a named ACL user, disable the default user instead
#   of relying on requirepass alone:
# ACL SETUSER default off
#
#   Protected mode on + loopback/private bind for network-exposed nodes:
# CONFIG SET protected-mode yes
# CONFIG SET bind 127.0.0.1
#
#   TLS-only listeners:
# CONFIG SET port 0
# CONFIG SET tls-port 6390
# CONFIG SET tls-auth-clients optional
# CONFIG SET tls-protocols TLSv1.2 TLSv1.3
#
#   Dangerous feature gates (defaults are already "no"; keep them there):
# CONFIG SET enable-debug-command no
# CONFIG SET enable-module-command no
# CONFIG SET enable-protected-configs no
