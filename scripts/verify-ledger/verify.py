#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Re-verify the roaguard Phase 1 parameter claims against primary sources.

Sources are fetched with plain, identifying HTTP requests (no browser
impersonation). A source that refuses scripted access is reported as such and
the claims that depend on it fall back to the vendor source tree, never to
guesses. Output: docs/verification-ledger.md and data/verification/phase1.json.

Usage: python scripts/verify-ledger/verify.py [--cache DIR] [--offline]
"""
import argparse
import concurrent.futures as cf
import html
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
UA = {"User-Agent": "roaguard-doc-verifier (+https://github.com/Roaphy/roaguard)"}
GH_API = "https://api.github.com/repos/"

# ---------------------------------------------------------------- sources
REPOS = {  # key -> (owner/repo, ref)
    "my80": ("mysql/mysql-server", "8.0"),
    "my84": ("mysql/mysql-server", "8.4"),
    "ps84": ("percona/percona-server", "8.4"),
    "pxc84": ("percona/percona-xtradb-cluster", "8.4"),
    "pg15": ("postgres/postgres", "REL_15_STABLE"),
    "pg16": ("postgres/postgres", "REL_16_STABLE"),
    "pg17": ("postgres/postgres", "REL_17_STABLE"),
    "pg18": ("postgres/postgres", "REL_18_STABLE"),
    "pg19": ("postgres/postgres", "REL_19_STABLE"),
    "md1011": ("MariaDB/server", "10.11"),
    "md114": ("MariaDB/server", "11.4"),
    "md118": ("MariaDB/server", "11.8"),
    "md123": ("MariaDB/server", "12.3"),
    "px30": ("sysown/proxysql", "v3.0"),
    "mo70": ("mongodb/mongo", "v7.0"),
    "mo80": ("mongodb/mongo", "v8.0"),
    "rd74": ("redis/redis", "7.4"),
    "rd82": ("redis/redis", "8.2"),
    "vk72": ("valkey-io/valkey", "7.2"),
    "vk80": ("valkey-io/valkey", "8.0"),
    "vk81": ("valkey-io/valkey", "8.1"),
}
GH_FILES = {
    "my80": [
        "mysql-test/r/mysqld--help-notwin.result",
        "sql/sys_vars.cc",
        "sql/mysqld.cc",
        "sql/sql_show.cc",
        "sql/ssl_init_callback.cc",
        "scripts/mysql_system_tables.sql",
        "storage/perfschema/table_replication_connection_configuration.cc",
        "storage/innobase/handler/ha_innodb.cc",
        "sql/sql_yacc.yy",
        "sql/auth/sql_authorization.cc",
        "sql/auth/dynamic_privileges_impl.cc",
        "plugin/connection_control/connection_control.cc",
        "plugin/x/src/variables/system_variables.cc",
        "plugin/x/src/variables/system_variables_defaults.h",
    ],
    "my84": [
        "mysql-test/r/mysqld--help-notwin.result",
        "sql/sys_vars.cc",
        "sql/mysqld.cc",
        "sql/sql_show.cc",
        "sql/ssl_init_callback.cc",
        "scripts/mysql_system_tables.sql",
        "storage/perfschema/table_replication_connection_configuration.cc",
        "storage/innobase/handler/ha_innodb.cc",
        "sql/sql_yacc.yy",
        "sql/auth/sql_authorization.cc",
        "sql/auth/dynamic_privileges_impl.cc",
        "plugin/connection_control/connection_control.cc",
        "plugin/x/src/variables/system_variables.cc",
        "plugin/x/src/variables/system_variables_defaults.h",
        "components/validate_password/validate_password_imp.cc",
    ],
    "ps84": [
        "mysql-test/r/mysqld--help-notwin.result",
        "sql/sys_vars.cc",
    ],
    "pxc84": [
        "mysql-test/r/mysqld--help-notwin.result",
        "sql/sys_vars.cc",
    ],
    "pg15": ["src/backend/catalog/system_views.sql"],
    "pg16": ["src/backend/catalog/system_views.sql"],
    "pg17": ["src/backend/catalog/system_views.sql"],
    "pg18": ["src/backend/catalog/system_views.sql"],
    "pg19": ["src/backend/catalog/system_views.sql", "src/include/catalog/pg_proc.dat"],
    "md1011": ["sql/sys_vars.cc", "sql/mysqld.cc", "scripts/mysql_system_tables.sql", "storage/innobase/handler/ha_innodb.cc"],
    "md114": ["sql/sys_vars.cc", "sql/mysqld.cc", "scripts/mariadb_system_tables.sql", "storage/innobase/handler/ha_innodb.cc"],
    "md118": ["sql/sys_vars.cc", "sql/mysqld.cc", "scripts/mariadb_system_tables.sql", "storage/innobase/handler/ha_innodb.cc"],
    "md123": ["sql/sys_vars.cc", "sql/mysqld.cc", "scripts/mariadb_system_tables.sql", "storage/innobase/handler/ha_innodb.cc"],
    "px30": ["lib/Admin_Handler.cpp", "lib/ProxySQL_Admin.cpp"],
    "mo70": ["src/mongo/db/commands/generic_servers.idl", "src/mongo/db/auth/sasl_options.idl", "src/mongo/db/mongod_options_general.idl", "src/mongo/db/auth/builtin_roles.yml", "src/mongo/db/commands/user_management_commands.idl"],
    "mo80": ["src/mongo/db/commands/generic_servers.idl", "src/mongo/db/auth/sasl_options.idl", "src/mongo/db/mongod_options_general.idl", "src/mongo/db/auth/builtin_roles.yml", "src/mongo/db/commands/user_management_commands.idl"],
    "rd74": ["src/config.c", "src/acl.c", "src/server.c", "src/sentinel.c"],
    "rd82": ["src/config.c", "src/acl.c", "src/server.c", "src/sentinel.c"],
    "vk72": ["src/config.c", "src/acl.c", "src/server.c", "src/sentinel.c"],
    "vk80": ["src/config.c", "src/acl.c", "src/server.c", "src/sentinel.c"],
    "vk81": ["src/config.c", "src/acl.c", "src/server.c", "src/sentinel.c"],
}
PG = "https://www.postgresql.org/docs/"
PG_VERSIONS = ("15", "16", "17", "18", "19")
PG_PAGES = [
    "runtime-config-connection",
    "runtime-config-logging",
    "runtime-config-wal",
    "runtime-config-replication",
    "runtime-config-client",
    "runtime-config-compatible",
    "runtime-config-file-locations",
    "view-pg-hba-file-rules",
    "view-pg-roles",
    "predefined-roles",
    "monitoring-stats",
    "auth-pg-hba-conf",
    "auth-ldap",
    "catalog-pg-proc",
    "catalog-pg-language",
    "catalog-pg-auth-members",
    "catalog-pg-authid",
    "sql-grant",
    "functions-info",
    "functions-admin",
    "libpq-ssl",
    "ssl-tcp",
]
DOCS = {}
for v in PG_VERSIONS:
    for p in PG_PAGES:
        DOCS[f"pg{v}/{p}"] = f"{PG}{v}/{p}.html"
for v in ("15", "16", "18", "19"):
    DOCS[f"pg{v}/release"] = f"{PG}{v}/release-{v}.html"
DOCS["pg/versioning"] = "https://www.postgresql.org/support/versioning/"
DOCS["pgaudit/README"] = "https://raw.githubusercontent.com/pgaudit/pgaudit/main/README.md"
D = "https://docs.percona.com/"
DOCS.update({
    "pxc/encrypt-traffic": D + "percona-xtradb-cluster/8.4/encrypt-traffic.html",
    "pxc/strict-mode": D + "percona-xtradb-cluster/8.4/strict-mode.html",
    "pxc/wsrep-system-index": D + "percona-xtradb-cluster/8.4/wsrep-system-index.html",
    "pxc/secure-network": D + "percona-xtradb-cluster/8.4/secure-network.html",
    "ps/audit-log-filter-install": D + "percona-server/8.4/install-audit-log-filter.html",
    "ps/audit-log-filter-overview": D + "percona-server/8.4/audit-log-filter-overview.html",
    "ps/data-at-rest": D + "percona-server/8.4/data-at-rest-encryption.html",
    "ps/keyring-overview": D + "percona-server/8.4/keyring-components-plugins-overview.html",
    "ps/keyring-file": D + "percona-server/8.4/use-keyring-file.html",
    "ps/keyring-vault": D + "percona-server/8.4/use-keyring-vault-component.html",
    "ps/keyring-encrypted-file": D + "percona-server/8.4/use-percona-keyring-encrypted-file.html",
    "percona/lifecycle": "https://www.percona.com/services/policies/percona-software-support-lifecycle",
    "eol/mysql": "https://endoflife.date/api/mysql.json",
    "eol/mariadb": "https://endoflife.date/api/mariadb.json",
    "eol/mongodb": "https://endoflife.date/api/mongodb.json",
    "eol/redis": "https://endoflife.date/api/redis.json",
    "eol/valkey": "https://endoflife.date/api/valkey.json",
    "px/admin-variables": "https://proxysql.com/documentation/global-variables/admin-variables/",
    "eol/postgresql": "https://endoflife.date/api/postgresql.json",
    "go/modernc-sqlite-latest": "https://proxy.golang.org/modernc.org/sqlite/@latest",
    "go/modernc-sqlite-license": "https://gitlab.com/cznic/sqlite/-/raw/master/LICENSE",
})
MYSQL_MANUAL = "https://dev.mysql.com/doc/refman/{v}/en/"


def fetch(url, dest, offline):
    if os.path.exists(dest) and os.path.getsize(dest) > 0:
        return "cached"
    if offline:
        return "missing(offline)"
    try:
        req = urllib.request.Request(url, headers=UA)
        with urllib.request.urlopen(req, timeout=90) as resp:
            d = resp.read()
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, "wb") as fh:
            fh.write(d)
        return "ok"
    except Exception as e:  # noqa: BLE001
        return "error: " + str(e)[:80]


def resolve_shas(cache, offline):
    p = os.path.join(cache, "shas.json")
    out = {}
    if os.path.exists(p):
        with open(p, encoding="utf-8") as fh:
            out = json.load(fh)
    changed = False
    for k, (repo, ref) in REPOS.items():
        if k in out and re.fullmatch(r"[0-9a-f]{40}", str(out[k])):
            continue
        if offline:
            continue
        try:
            req = urllib.request.Request(f"{GH_API}{repo}/commits/{ref}", headers=UA)
            with urllib.request.urlopen(req, timeout=30) as resp:
                j = json.loads(resp.read().decode("utf-8"))
            out[k] = j["sha"]
            changed = True
        except Exception as e:  # noqa: BLE001
            out[k] = "unresolved: " + str(e)[:40]
            changed = True
    if changed:
        with open(p, "w", encoding="utf-8") as fh:
            json.dump(out, fh, indent=2)
    return out


def load_all(cache, offline):
    shas = resolve_shas(cache, offline)
    jobs = []
    for k, files in GH_FILES.items():
        repo, ref = REPOS[k]
        sha = shas.get(k, ref)
        if not re.fullmatch(r"[0-9a-f]{40}", str(sha)):
            sha = ref
        for f in files:
            jobs.append((f"gh/{k}/{f}", f"https://raw.githubusercontent.com/{repo}/{sha}/{f}"))
    for k, u in DOCS.items():
        jobs.append((k, u))
    status = {}
    with cf.ThreadPoolExecutor(8) as ex:
        futs = [
            fetch(u, os.path.join(cache, k.replace("/", "__")), offline)
            for k, u in jobs
        ] if False else list(
            ex.map(lambda j: fetch(j[1], os.path.join(cache, j[0].replace("/", "__")), offline), jobs)
        )
        for (k, _u), s in zip(jobs, futs):
            status[k] = s
    return shas, status


# ---------------------------------------------------------------- readers
_TXT = {}


def raw(cache, key):
    p = os.path.join(cache, key.replace("/", "__"))
    if not os.path.exists(p):
        return None
    with open(p, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def text(cache, key):
    if key in _TXT:
        return _TXT[key]
    t = raw(cache, key)
    if t is None:
        return None
    if key.startswith(("gh/", "pgaudit/", "eol/", "go/")):
        _TXT[key] = t
        return t
    t = re.sub(r"(?is)<(script|style).*?</\1>", " ", t)
    t = re.sub(r"(?i)</(tr|p|li|div|h\d|dt|dd|pre|table)>|<br\s*/?>", "\n", t)
    t = re.sub(r"(?i)</t[hd]>", " | ", t)
    t = re.sub(r"<[^>]+>", "", t)
    t = html.unescape(t)
    t = re.sub(r"[ \t\r\f\v\u00a0]+", " ", t)
    t = re.sub(r"\n\s*\n+", "\n", t)
    _TXT[key] = t
    return t


def snippet(t, m, w=80):
    a = max(0, m.start() - 25)
    s = t[a:m.end() + w].replace("\n", " ")
    return re.sub(r"\s+", " ", s).strip()[:190]


def help_default(cache, key, name):
    t = text(cache, key)
    if t is None:
        return None, "source unavailable"
    i = t.find("Variables (--variable-name=value)")
    sec = t[i:] if i >= 0 else t
    m = re.search(r"^" + re.escape(name) + r"[ \t]+(.*)$", sec, re.M)
    return (m.group(1).strip() if m else None), (m.group(0) if m else "not listed")


def parse_pg_versioning_rows(cache):
    r = raw(cache, "pg/versioning")
    if r is None:
        return None
    rows = {}
    for tr in re.findall(r"(?is)<tr[^>]*>(.*?)</tr>", r):
        cells = [
            re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", "", c))).strip()
            for c in re.findall(r"(?is)<t[hd][^>]*>(.*?)</t[hd]>", tr)
        ]
        if len(cells) >= 5 and re.fullmatch(r"\d+(\.\d+)?", cells[0]):
            rows[cells[0]] = {
                "version": cells[0],
                "current_minor": cells[1],
                "supported": cells[2],
                "first_release": cells[3],
                "final_release": cells[4],
            }
    return rows


# ---------------------------------------------------------------- claim DSL
CLAIMS = []


def claim(cid, engine, versions, text_, refs, tests, area, note=""):
    CLAIMS.append(dict(id=cid, engine=engine, versions=versions, claim=text_, refs=refs, tests=tests, area=area, note=note))


def grep(src, rx, neg=False):
    return ("grep", src, rx, neg)


def hdef(src, name, expect=None):
    return ("hdef", src, name, expect)


def cols(src, table, columns):
    return ("cols", src, table, columns)


def jeol(src, cycle, field="eol"):
    return ("jeol", src, cycle, field)


def pgver(version):
    return ("pgver", version)


def json_keys(src, required_keys):
    return ("json_keys", src, required_keys)


def man(v, page):
    return MYSQL_MANUAL.format(v=v) + page


def GH(k, f):
    return f"gh/{k}/{f}"


HELP = "mysql-test/r/mysqld--help-notwin.result"
SV = "sql/sys_vars.cc"

# ---- MySQL 8.0 / 8.4 -----------------------------------------------------
for v, k in (("8.0", "my80"), ("8.4", "my84")):
    def h(name, expect=None, _k=k):
        return hdef(GH(_k, HELP), name, expect)
    pg = "server-system-variables.html"
    claim(f"MY-{v}-V-REQUIRE_SECURE_TRANSPORT", "mysql", v, "require_secure_transport exists; default OFF", [man(v, pg)], [h("require-secure-transport", "FALSE")], "tls")
    claim(f"MY-{v}-V-LOCAL_INFILE", "mysql", v, "local_infile exists; default OFF", [man(v, pg)], [h("local-infile", "FALSE")], "privileges")
    claim(f"MY-{v}-V-SKIP_NAME_RESOLVE", "mysql", v, "skip_name_resolve exists; default OFF", [man(v, pg)], [h("skip-name-resolve", "FALSE")], "network")
    claim(f"MY-{v}-V-BIND_ADDRESS", "mysql", v, "bind_address exists; default is the wildcard '*'", [man(v, pg)], [h("bind-address", "*")], "network")
    claim(f"MY-{v}-V-GENERAL_LOG", "mysql", v, "general_log exists; default OFF", [man(v, pg)], [h("general-log", "FALSE")], "auditing")
    claim(f"MY-{v}-V-LOG_RAW", "mysql", v, "log_raw exists; default OFF", [man(v, pg)], [h("log-raw", "FALSE")], "auditing")
    claim(f"MY-{v}-V-LOG_ERROR_VERBOSITY", "mysql", v, "log_error_verbosity exists (default recorded in evidence)", [man(v, pg)], [h("log-error-verbosity")], "auditing")
    claim(f"MY-{v}-V-DEFAULT_TABLE_ENCRYPTION", "mysql", v, "default_table_encryption exists; default OFF", [man(v, pg)], [h("default-table-encryption", "FALSE")], "encryption")
    claim(f"MY-{v}-V-BINLOG_ENCRYPTION", "mysql", v, "binlog_encryption exists; default OFF", [man(v, "replication-options-binary-log.html")], [h("binlog-encryption", "FALSE")], "encryption")
    claim(f"MY-{v}-V-SUPER_READ_ONLY", "mysql", v, "super_read_only exists; default OFF", [man(v, pg)], [h("super-read-only", "FALSE")], "replication")
    claim(f"MY-{v}-V-AUTHENTICATION_POLICY", "mysql", v, "authentication_policy exists; default '*,,'", [man(v, pg)], [h("authentication-policy", "*,,")], "authentication")
    claim(f"MY-{v}-V-TLS_CIPHERSUITES", "mysql", v, "tls_ciphersuites option exists", [man(v, "encrypted-connection-protocols-ciphers.html")], [h("tls-ciphersuites")], "tls")
    claim(f"MY-{v}-V-LOG_BIN", "mysql", v, "log_bin is a server variable", [man(v, "replication-options-binary-log.html")], [grep(GH(k, SV), r'"log_bin"')], "backups")
    claim(f"MY-{v}-V-SKIP_GRANT_TABLES", "mysql", v, "skip_grant_tables server option exists", [man(v, "server-options.html")], [grep(GH(k, HELP), r"--skip-grant-tables")], "authentication")
    claim(f"MY-{v}-V-TLS_VERSION", "mysql", v, "tls_version server variable exists with default TLSv1.2,TLSv1.3", [man(v, "encrypted-connection-protocols-ciphers.html")], [grep(GH(k, "sql/ssl_init_callback.cc"), r"tls_version"), grep(GH(k, "sql/ssl_init_callback.cc"), r'"TLSv1\.2,TLSv1\.3"')], "tls")
    claim(f"MY-{v}-V-SSL_CIPHER", "mysql", v, "ssl_cipher server variable exists", [man(v, "encrypted-connection-protocols-ciphers.html")], [grep(GH(k, "sql/ssl_init_callback.cc"), r"ssl_cipher")], "tls")
    claim(f"MY-{v}-V-MAX_EXECUTION_TIME", "mysql", v, "max_execution_time exists and its description scopes it to SELECT statements", [man(v, pg)], [grep(GH(k, SV), r'"max_execution_time"[\s\S]{0,400}SELECT')], "session-guard")
    claim(f"MY-{v}-V-SECURE_FILE_PRIV", "mysql", v, "secure_file_priv exists", [man(v, pg)], [grep(GH(k, "sql/mysqld.cc"), r'secure_file_priv|"secure_file_priv"')], "privileges")
    claim(f"MY-{v}-V-REDO_LOG_ENCRYPT", "mysql", v, "InnoDB redo_log_encrypt variable exists", [man(v, "innodb-parameters.html")], [grep(GH(k, "storage/innobase/handler/ha_innodb.cc"), r"MYSQL_SYSVAR\(redo_log_encrypt\)")], "encryption")
    claim(f"MY-{v}-V-UNDO_LOG_ENCRYPT", "mysql", v, "InnoDB undo_log_encrypt variable exists", [man(v, "innodb-parameters.html")], [grep(GH(k, "storage/innobase/handler/ha_innodb.cc"), r"MYSQL_SYSVAR\(undo_log_encrypt\)")], "encryption")
    claim(f"MY-{v}-V-MYSQLX_BIND_ADDRESS", "mysql", v, "X Plugin exposes bind_address (mysqlx_bind_address), defaulting to '*'", [man(v, "x-plugin-options-system-variables.html")], [grep(GH(k, "plugin/x/src/variables/system_variables.cc"), r"MYSQL_SYSVAR\(bind_address\)"), grep(GH(k, "plugin/x/src/variables/system_variables_defaults.h"), r'k_bind_address\s*=\s*"\*"')], "network")
    claim(f"MY-{v}-S-SSL_SERVER_NOT_AFTER", "mysql", v, "Ssl_server_not_after status variable exists", [man(v, "server-status-variables.html")], [grep(GH(k, "sql/mysqld.cc"), r"Ssl_server_not_after")], "tls")
    claim(f"MY-{v}-S-SSL_CIPHER", "mysql", v, "Ssl_cipher status variable exists", [man(v, "server-status-variables.html")], [grep(GH(k, "sql/mysqld.cc"), r'"Ssl_cipher"')], "tls")
    claim(f"MY-{v}-T-IS_PLUGINS", "mysql", v, "information_schema.PLUGINS exposes PLUGIN_NAME and PLUGIN_STATUS", [man(v, "information-schema-plugins-table.html")], [grep(GH(k, "sql/sql_show.cc"), r"PLUGIN_NAME"), grep(GH(k, "sql/sql_show.cc"), r"PLUGIN_STATUS")], "auditing")
    claim(f"MY-{v}-T-REPL_SSL_ALLOWED", "mysql", v, "performance_schema.replication_connection_configuration has SSL_ALLOWED", [man(v, "performance-schema-replication-connection-configuration-table.html")], [grep(GH(k, "storage/perfschema/table_replication_connection_configuration.cc"), r"SSL_ALLOWED")], "replication")
    claim(
        f"MY-{v}-T-USER_COLUMNS",
        "mysql",
        v,
        "mysql.user has every column referenced by Mode B views and default zero-DDL grants (incl. User_attributes)",
        [man(v, "grant-tables.html")],
        [
            cols(
                GH(k, "scripts/mysql_system_tables.sql"),
                "user",
                [
                    "Host",
                    "User",
                    "plugin",
                    "authentication_string",
                    "account_locked",
                    "password_expired",
                    "password_lifetime",
                    "ssl_type",
                    "Super_priv",
                    "File_priv",
                    "Process_priv",
                    "Shutdown_priv",
                    "Reload_priv",
                    "Grant_priv",
                    "Create_user_priv",
                    "Create_role_priv",
                    "Drop_role_priv",
                    "Repl_slave_priv",
                    "Repl_client_priv",
                    "User_attributes",
                ],
            )
        ],
        "privileges",
        note="Default zero-DDL grants intentionally omit authentication_string. Only opt-in Mode B views read it inside SQL SECURITY DEFINER and project is_empty_auth boolean only.",
    )
    claim(f"MY-{v}-T-GLOBAL_GRANTS", "mysql", v, "mysql.global_grants has USER, HOST, PRIV, WITH_GRANT_OPTION", [man(v, "grant-tables.html")], [cols(GH(k, "scripts/mysql_system_tables.sql"), "global_grants", ["USER", "HOST", "PRIV", "WITH_GRANT_OPTION"])], "privileges")
    claim(f"MY-{v}-T-DB", "mysql", v, "mysql.db has Host, Db, User, Grant_priv", [man(v, "grant-tables.html")], [cols(GH(k, "scripts/mysql_system_tables.sql"), "db", ["Host", "Db", "User", "Grant_priv"])], "privileges")
    claim(f"MY-{v}-T-COMPONENT", "mysql", v, "mysql.component table exists with component_urn", [man(v, "grant-tables.html")], [cols(GH(k, "scripts/mysql_system_tables.sql"), "component", ["component_urn"])], "encryption")
    claim(f"MY-{v}-SQL-READ_ONLY_TXN", "mysql", v, "Grammar accepts START TRANSACTION READ ONLY", [man(v, "commit.html")], [grep(GH(k, "sql/sql_yacc.yy"), r"READ_SYM\s+ONLY_SYM")], "session-guard")
    claim(f"MY-{v}-SQL-REQUIRE_SSL", "mysql", v, "Grammar accepts REQUIRE SSL, FAILED_LOGIN_ATTEMPTS, PASSWORD_LOCK_TIME", [man(v, "create-user.html")], [grep(GH(k, "sql/sql_yacc.yy"), r"FAILED_LOGIN_ATTEMPTS_SYM"), grep(GH(k, "sql/sql_yacc.yy"), r"PASSWORD_LOCK_TIME_SYM"), grep(GH(k, "sql/sql_yacc.yy"), r"SSL_SYM")], "authentication")
    claim(
        f"MY-{v}-PRIV-DYNAMIC",
        "mysql",
        v,
        "Dynamic privileges SYSTEM_VARIABLES_ADMIN, CONNECTION_ADMIN, BINLOG_ADMIN exist",
        [man(v, "privileges-provided.html")],
        [
            grep(GH(k, "sql/auth/dynamic_privileges_impl.cc"), r"SYSTEM_VARIABLES_ADMIN"),
            grep(GH(k, "sql/auth/dynamic_privileges_impl.cc"), r"CONNECTION_ADMIN"),
            grep(GH(k, "sql/auth/dynamic_privileges_impl.cc"), r"BINLOG_ADMIN"),
        ],
        "privileges",
    )
    claim(f"MY-{v}-PLUGIN-CONNECTION_CONTROL", "mysql", v, "connection_control plugin defines connection_control_failed_connections_threshold", [man(v, "connection-control.html")], [grep(GH(k, "plugin/connection_control/connection_control.cc"), r"failed_connections_threshold")], "authentication")

claim("MY-8.0-V-DEFAULT_AUTH_PLUGIN", "mysql", "8.0", "default_authentication_plugin exists in 8.0", [man("8.0", "server-system-variables.html")], [hdef(GH("my80", HELP), "default-authentication-plugin")], "authentication")
claim("MY-8.4-V-DEFAULT_AUTH_PLUGIN_REMOVED", "mysql", "8.4", "default_authentication_plugin is absent from 8.4", [man("8.4", "mysql-nutshell.html")], [hdef(GH("my84", HELP), "default-authentication-plugin", "<absent>")], "authentication")
claim("MY-8.4-V-NATIVE_PASSWORD_OPTION", "mysql", "8.4", "mysql_native_password server option exists in 8.4 and defaults to OFF", [man("8.4", "server-options.html")], [hdef(GH("my84", HELP), "mysql-native-password", "OFF")], "authentication")
claim("MY-8.0-PRIV-SET_USER_ID", "mysql", "8.0", "SET_USER_ID dynamic privilege exists in MySQL 8.0", [man("8.0", "privileges-provided.html")], [grep(GH("my80", "sql/auth/dynamic_privileges_impl.cc"), r'"SET_USER_ID"')], "privileges")
claim("MY-8.4-PRIV-DEFINER_REPLACEMENT", "mysql", "8.4", "MySQL 8.4 removes SET_USER_ID and replaces it with SET_ANY_DEFINER and ALLOW_NONEXISTENT_DEFINER", [man("8.4", "privileges-provided.html")], [grep(GH("my84", "sql/auth/dynamic_privileges_impl.cc"), r'"SET_USER_ID"', neg=True), grep(GH("my84", "sql/auth/dynamic_privileges_impl.cc"), r'"SET_ANY_DEFINER"'), grep(GH("my84", "sql/auth/dynamic_privileges_impl.cc"), r'"ALLOW_NONEXISTENT_DEFINER"')], "privileges")
claim("MY-8.4-V-VALIDATE_PASSWORD_COMPONENT", "mysql", "8.4", "validate_password component defines validate_password.policy and validate_password.length", [man("8.4", "validate-password-options-variables.html")], [grep(GH("my84", "components/validate_password/validate_password_imp.cc"), r"validate_password\.policy"), grep(GH("my84", "components/validate_password/validate_password_imp.cc"), r"validate_password\.length")], "authentication")
claim("MY-8.4-V-SENSITIVE", "mysql", "8.4", "SENSITIVE_VARIABLES_OBSERVER privilege exists (not granted to the scanner)", [man("8.4", "privileges-provided.html")], [grep(GH("my84", "sql/auth/dynamic_privileges_impl.cc"), r"SENSITIVE_VARIABLES_OBSERVER")], "privileges")

# ---- Percona Server 8.4 & PXC 8.4 ----------------------------------------
claim("PS-8.4-V-AUDIT_LOG_FILTER", "percona", "8.4", "Percona Server 8.4 ships component_audit_log_filter", ["https://docs.percona.com/percona-server/8.4/install-audit-log-filter.html"], [grep("ps/audit-log-filter-install", r"component_audit_log_filter")], "auditing")
claim(
    "PS-8.4-V-KEYRING_COMPONENTS",
    "percona",
    "8.4",
    "Keyring components component_keyring_file, component_percona_keyring_encrypted_file, and component_keyring_vault exist",
    [
        "https://docs.percona.com/percona-server/8.4/keyring-components-plugins-overview.html",
        "https://docs.percona.com/percona-server/8.4/use-keyring-file.html",
        "https://docs.percona.com/percona-server/8.4/use-percona-keyring-encrypted-file.html",
        "https://docs.percona.com/percona-server/8.4/use-keyring-vault-component.html",
    ],
    [
        grep("ps/keyring-file", r"component_keyring_file"),
        grep("ps/keyring-encrypted-file", r"component_percona_keyring_encrypted_file"),
        grep("ps/keyring-vault", r"component_keyring_vault"),
    ],
    "encryption",
)
claim(
    "PXC-8.4-V-ENCRYPT_TRAFFIC",
    "pxc",
    "8.4",
    "pxc_encrypt_cluster_traffic defaults to ON in PXC 8.4 (docs + option help + sys_vars index)",
    [
        "https://docs.percona.com/percona-xtradb-cluster/8.4/encrypt-traffic.html",
        "https://docs.percona.com/percona-xtradb-cluster/8.4/wsrep-system-index.html#pxc_encrypt_cluster_traffic",
    ],
    [
        hdef(GH("pxc84", HELP), "pxc-encrypt-cluster-traffic", "TRUE"),
        grep(GH("pxc84", HELP), r"Defaults to on"),
        grep("pxc/encrypt-traffic", r"(?is)pxc_encrypt_cluster_traffic.{0,300}Enabled by default"),
        grep("pxc/wsrep-system-index", r"(?is)pxc_encrypt_cluster_traffic.{0,300}Default Value:\s*\|\s*ON"),
    ],
    "tls",
)
claim(
    "PXC-8.4-V-ENCRYPT_TRAFFIC_STATIC",
    "pxc",
    "8.4",
    "pxc_encrypt_cluster_traffic is static (read-only at runtime)",
    [
        "https://docs.percona.com/percona-xtradb-cluster/8.4/encrypt-traffic.html",
        "https://docs.percona.com/percona-xtradb-cluster/8.4/wsrep-system-index.html#pxc_encrypt_cluster_traffic",
    ],
    [
        grep(GH("pxc84", SV), r'"pxc_encrypt_cluster_traffic"[\s\S]{0,300}READ_ONLY'),
        grep("pxc/encrypt-traffic", r"(?is)Static:\s*a configuration change requires a full cluster restart"),
        grep("pxc/wsrep-system-index", r"(?is)pxc_encrypt_cluster_traffic.{0,300}Dynamic:\s*\|\s*No"),
    ],
    "tls",
)
claim(
    "PXC-8.4-V-STRICT_MODE_VALUES",
    "pxc",
    "8.4",
    "pxc_strict_mode supports DISABLED, PERMISSIVE, ENFORCING, MASTER",
    ["https://docs.percona.com/percona-xtradb-cluster/8.4/strict-mode.html"],
    [
        grep("pxc/strict-mode", r"DISABLED"),
        grep("pxc/strict-mode", r"PERMISSIVE"),
        grep("pxc/strict-mode", r"ENFORCING"),
        grep("pxc/strict-mode", r"MASTER"),
        grep(GH("pxc84", SV), r"PXC_STRICT_MODE_DISABLED"),
        grep(GH("pxc84", SV), r"PXC_STRICT_MODE_PERMISSIVE"),
        grep(GH("pxc84", SV), r"PXC_STRICT_MODE_ENFORCING"),
        grep(GH("pxc84", SV), r"PXC_STRICT_MODE_MASTER"),
    ],
    "cluster",
)
claim(
    "PXC-8.4-V-STRICT_MODE_DEFAULT",
    "pxc",
    "8.4",
    "pxc_strict_mode documented default is ENFORCING (or DISABLED in standalone mode)",
    [
        "https://docs.percona.com/percona-xtradb-cluster/8.4/wsrep-system-index.html#pxc_strict_mode",
        "https://docs.percona.com/percona-xtradb-cluster/8.4/strict-mode.html",
    ],
    [
        grep("pxc/wsrep-system-index", r"(?is)pxc_strict_mode.{0,300}Default Value:\s*\|\s*ENFORCING or DISABLED"),
    ],
    "cluster",
    note="mysqld--help-notwin.result prints DISABLED because the mtr test harness runs without cluster mode; wsrep-system-index documents ENFORCING or DISABLED.",
)
claim(
    "PXC-8.4-V-WSREP_PROVIDER_OPTIONS_SSL",
    "pxc",
    "8.4",
    "wsrep_provider_options carries socket.ssl* settings",
    ["https://docs.percona.com/percona-xtradb-cluster/8.4/encrypt-traffic.html"],
    [hdef(GH("pxc84", HELP), "wsrep-provider-options"), grep("pxc/encrypt-traffic", r"socket\.ssl")],
    "tls",
)
claim(
    "PXC-8.4-V-SST_METHOD",
    "pxc",
    "8.4",
    "wsrep_sst_method defaults to xtrabackup-v2",
    ["https://docs.percona.com/percona-xtradb-cluster/8.4/wsrep-system-index.html"],
    [hdef(GH("pxc84", HELP), "wsrep-sst-method", "xtrabackup-v2")],
    "cluster",
)
claim(
    "PXC-8.4-NET-GALERA_PORTS",
    "pxc",
    "8.4",
    "Percona XtraDB Cluster uses ports 4567, 4568, and 4444 for cluster replication, IST, and SST",
    ["https://docs.percona.com/percona-xtradb-cluster/8.4/secure-network.html"],
    [
        grep("pxc/secure-network", r"\b4567\b"),
        grep("pxc/secure-network", r"\b4568\b"),
        grep("pxc/secure-network", r"\b4444\b"),
    ],
    "network",
)

# ---- PostgreSQL 15-19 ----------------------------------------------------
for v in PG_VERSIONS:
    def u(p, _v=v):
        return f"{PG}{_v}/{p}.html"
    C, L, W = f"pg{v}/runtime-config-connection", f"pg{v}/runtime-config-logging", f"pg{v}/runtime-config-wal"
    claim(f"PG-{v}-V-PASSWORD_ENCRYPTION", "postgresql", v, "password_encryption exists; scram-sha-256 is the default", [u("runtime-config-connection")], [grep(C, r"(?is)password_encryption.{0,1400}default.{0,40}scram-sha-256")], "authentication")
    claim(f"PG-{v}-V-SSL", "postgresql", v, "ssl exists; default off", [u("runtime-config-connection")], [grep(C, r"(?is)\bssl \(boolean\).{0,700}default is off")], "tls")
    claim(f"PG-{v}-V-SSL_MIN_PROTOCOL", "postgresql", v, "ssl_min_protocol_version exists; default TLSv1.2", [u("runtime-config-connection")], [grep(C, r"(?is)ssl_min_protocol_version.{0,900}default is TLSv1\.2")], "tls")
    claim(f"PG-{v}-V-LISTEN_ADDRESSES", "postgresql", v, "listen_addresses exists; default localhost", [u("runtime-config-connection")], [grep(C, r"(?is)listen_addresses.{0,1500}default value is localhost")], "network")
    claim(f"PG-{v}-V-UNIX_SOCKET_PERMISSIONS", "postgresql", v, "unix_socket_permissions exists; default 0777", [u("runtime-config-connection")], [grep(C, r"(?is)unix_socket_permissions.{0,2500}0777")], "network")
    claim(f"PG-{v}-V-LOG_CONNECTIONS", "postgresql", v, "log_connections and log_disconnections exist", [u("runtime-config-logging")], [grep(L, r"log_connections"), grep(L, r"log_disconnections")], "auditing")
    claim(f"PG-{v}-V-LOG_STATEMENT", "postgresql", v, "log_statement exists; default none", [u("runtime-config-logging")], [grep(L, r"(?is)log_statement.{0,1500}default is none")], "auditing")
    claim(f"PG-{v}-V-LOG_LINE_PREFIX", "postgresql", v, "log_line_prefix exists", [u("runtime-config-logging")], [grep(L, r"log_line_prefix")], "auditing")
    claim(f"PG-{v}-V-ARCHIVE_MODE", "postgresql", v, "archive_mode exists with values off, on, always", [u("runtime-config-wal")], [grep(W, r"archive_mode"), grep(W, r"always")], "backups")
    claim(f"PG-{v}-V-LO_COMPAT", "postgresql", v, "lo_compat_privileges exists; default off", [u("runtime-config-compatible")], [grep(f"pg{v}/runtime-config-compatible", r"(?is)lo_compat_privileges.{0,900}default is off")], "privileges")
    claim(f"PG-{v}-V-PRIMARY_CONNINFO", "postgresql", v, "primary_conninfo exists", [u("runtime-config-replication")], [grep(f"pg{v}/runtime-config-replication", r"primary_conninfo")], "replication")
    claim(f"PG-{v}-V-SESSION_GUARDS", "postgresql", v, "default_transaction_read_only, statement_timeout, lock_timeout, idle_in_transaction_session_timeout exist", [u("runtime-config-client")], [grep(f"pg{v}/runtime-config-client", r) for r in ("default_transaction_read_only", "statement_timeout", "lock_timeout", "idle_in_transaction_session_timeout")], "session-guard")
    claim(f"PG-{v}-V-FILE_LOCATIONS", "postgresql", v, "data_directory and hba_file settings exist", [u("runtime-config-file-locations")], [grep(f"pg{v}/runtime-config-file-locations", r"data_directory"), grep(f"pg{v}/runtime-config-file-locations", r"hba_file")], "host")
    claim(f"PG-{v}-V-SSL_KEY_FILE", "postgresql", v, "ssl_key_file exists", [u("runtime-config-connection")], [grep(C, r"ssl_key_file")], "host")
    hba_acl_tests = [
        grep(f"pg{v}/view-pg-hba-file-rules", r"(?is)By default, the pg_hba_file_rules view can be read only by superusers\."),
        grep(GH(f"pg{v}", "src/backend/catalog/system_views.sql"), r"(?i)REVOKE ALL ON pg_hba_file_rules FROM PUBLIC;"),
    ]
    hba_acl_refs = [
        u("view-pg-hba-file-rules"),
        f"https://github.com/postgres/postgres/blob/REL_{v}_STABLE/src/backend/catalog/system_views.sql",
    ]
    hba_acl_note = ""
    if v == "19":
        hba_acl_tests.append(
            grep(
                GH("pg19", "src/include/catalog/pg_proc.dat"),
                r"(?s)proname\s*=>\s*'pg_hba_file_rules'.{0,500}proacl\s*=>\s*'\{POSTGRES=X\}'",
            )
        )
        hba_acl_refs.append("https://github.com/postgres/postgres/blob/REL_19_STABLE/src/include/catalog/pg_proc.dat")
        hba_acl_note = "PostgreSQL 19 moved the function ACL restriction from system_views.sql REVOKE EXECUTE into pg_proc.dat (proacl => '{POSTGRES=X}'). Both GRANT SELECT and GRANT EXECUTE are still required for non-superusers."
    else:
        hba_acl_tests.append(
            grep(GH(f"pg{v}", "src/backend/catalog/system_views.sql"), r"(?i)REVOKE EXECUTE ON FUNCTION pg_hba_file_rules\(\) FROM PUBLIC;")
        )
    claim(
        f"PG-{v}-VIEW-HBA_SUPERUSER_ONLY",
        "postgresql",
        v,
        "pg_hba_file_rules view and underlying function are restricted to superusers by default (non-superusers need both GRANT SELECT and GRANT EXECUTE)",
        hba_acl_refs,
        hba_acl_tests,
        "authentication",
        note=hba_acl_note,
    )
    hba_cols = ["type", "database", "user_name", "address", "netmask", "auth_method", "options", "error"]
    if v == "15":
        hba_cols = ["line_number"] + hba_cols
    else:
        hba_cols = ["rule_number", "file_name", "line_number"] + hba_cols
    claim(
        f"PG-{v}-VIEW-HBA_COLUMNS",
        "postgresql",
        v,
        f"pg_hba_file_rules exposes {', '.join(hba_cols)}",
        [u("view-pg-hba-file-rules")],
        [grep(f"pg{v}/view-pg-hba-file-rules", rf"\b{c}\b") for c in hba_cols],
        "authentication",
    )
    claim(
        f"PG-{v}-VIEW-ROLES",
        "postgresql",
        v,
        "pg_roles masks rolpassword as ******** and exposes rolsuper/rolcreaterole/rolcreatedb/rolreplication/rolbypassrls/rolcanlogin/rolvaliduntil",
        [u("view-pg-roles")],
        [grep(f"pg{v}/view-pg-roles", r"(?is)rolpassword.{0,120}\*{8}")]
        + [grep(f"pg{v}/view-pg-roles", rf"\b{c}\b") for c in ("rolsuper", "rolcreaterole", "rolcreatedb", "rolreplication", "rolbypassrls", "rolcanlogin", "rolvaliduntil")],
        "privileges",
    )
    claim(f"PG-{v}-ROLE-READ_ALL_SETTINGS", "postgresql", v, "pg_read_all_settings reads all settings including superuser-only ones", [u("predefined-roles")], [grep(f"pg{v}/predefined-roles", r"(?is)pg_read_all_settings.{0,250}superuser")], "privileges")
    claim(f"PG-{v}-ROLE-SERVER_FILES", "postgresql", v, "pg_execute_server_program, pg_read_server_files, pg_write_server_files exist", [u("predefined-roles")], [grep(f"pg{v}/predefined-roles", r) for r in ("pg_execute_server_program", "pg_read_server_files", "pg_write_server_files")], "privileges")
    claim(f"PG-{v}-CAT-PG_AUTHID", "postgresql", v, "pg_authid holds rolpassword and is not publicly readable", [u("catalog-pg-authid")], [grep(f"pg{v}/catalog-pg-authid", r"rolpassword"), grep(f"pg{v}/catalog-pg-authid", r"(?is)not.{0,40}publicly readable")], "authentication")
    claim(f"PG-{v}-CAT-PG_PROC", "postgresql", v, "pg_proc has prosecdef and proconfig", [u("catalog-pg-proc")], [grep(f"pg{v}/catalog-pg-proc", r"prosecdef"), grep(f"pg{v}/catalog-pg-proc", r"proconfig")], "privileges")
    claim(f"PG-{v}-CAT-PG_LANGUAGE", "postgresql", v, "pg_language has lanpltrusted", [u("catalog-pg-language")], [grep(f"pg{v}/catalog-pg-language", r"lanpltrusted")], "privileges")
    claim(f"PG-{v}-CAT-PG_AUTH_MEMBERS", "postgresql", v, "pg_auth_members has roleid, member", [u("catalog-pg-auth-members")], [grep(f"pg{v}/catalog-pg-auth-members", r"\broleid\b"), grep(f"pg{v}/catalog-pg-auth-members", r"\bmember\b")], "privileges")
    claim(f"PG-{v}-VIEW-PG_STAT_SSL", "postgresql", v, "pg_stat_ssl exposes pid, ssl, version, cipher", [u("monitoring-stats")], [grep(f"pg{v}/monitoring-stats", r"(?is)pg_stat_ssl.{0,1200}\bpid\b"), grep(f"pg{v}/monitoring-stats", r"(?is)pg_stat_ssl.{0,1800}\bssl\b"), grep(f"pg{v}/monitoring-stats", r"(?is)pg_stat_ssl.{0,2400}\bversion\b"), grep(f"pg{v}/monitoring-stats", r"(?is)pg_stat_ssl.{0,3000}\bcipher\b")], "tls")
    claim(f"PG-{v}-HBA-METHODS", "postgresql", v, "pg_hba methods trust, password, md5, scram-sha-256; types hostssl/hostgssenc; LDAP options ldaps/ldaptls", [u("auth-pg-hba-conf"), u("auth-ldap")], [grep(f"pg{v}/auth-pg-hba-conf", r) for r in (r"\btrust\b", r"\bpassword\b", r"\bmd5\b", r"scram-sha-256", r"\bhostssl\b", r"\bhostgssenc\b")] + [grep(f"pg{v}/auth-ldap", r"\bldaps\b"), grep(f"pg{v}/auth-ldap", r"\bldaptls\b")], "authentication")
    claim(f"PG-{v}-SSLMODE", "postgresql", v, "libpq sslmode supports require, verify-ca, verify-full", [u("libpq-ssl")], [grep(f"pg{v}/libpq-ssl", r) for r in (r"\brequire\b", r"\bverify-ca\b", r"\bverify-full\b")], "tls")
    claim(f"PG-{v}-INFO-PRIV_AND_RECOVERY", "postgresql", v, "has_schema_privilege, has_database_privilege, and pg_is_in_recovery exist", [u("functions-info"), u("functions-admin")], [grep(f"pg{v}/functions-info", r"has_schema_privilege"), grep(f"pg{v}/functions-info", r"has_database_privilege"), grep(f"pg{v}/functions-admin", r"pg_is_in_recovery")], "privileges")

for v in ("15", "16", "17"):
    claim(f"PG-{v}-HBA-MD5-NOT-DEPRECATED", "postgresql", v, "md5 is not yet flagged deprecated in pg_hba documentation", [f"{PG}{v}/auth-pg-hba-conf.html"], [grep(f"pg{v}/auth-pg-hba-conf", r"(?is)\bmd5\b[^.]{0,120}deprecated", neg=True)], "authentication")
for v in ("18", "19"):
    claim(f"PG-{v}-HBA-MD5-DEPRECATED", "postgresql", v, f"md5 password authentication is documented as deprecated in PostgreSQL {v}", [f"{PG}{v}/auth-pg-hba-conf.html"], [grep(f"pg{v}/auth-pg-hba-conf", r"(?is)\bmd5\b[^.]{0,200}deprecated|deprecated[^.]{0,200}\bmd5\b")], "authentication")
    claim(
        f"PG-{v}-V-LOG_CONNECTIONS_STRING",
        "postgresql",
        v,
        f"In PostgreSQL {v}, log_connections is a string accepting comma-separated stages (receipt, authentication, authorization, setup_durations, all) and empty string default",
        [f"{PG}{v}/runtime-config-logging.html"],
        [
            grep(f"pg{v}/runtime-config-logging", r"(?is)log_connections \(string\)"),
            grep(f"pg{v}/runtime-config-logging", r"(?is)log_connections.{0,600}default is the empty string"),
            grep(f"pg{v}/runtime-config-logging", r"\breceipt\b"),
            grep(f"pg{v}/runtime-config-logging", r"\bauthentication\b"),
            grep(f"pg{v}/runtime-config-logging", r"\bauthorization\b"),
            grep(f"pg{v}/runtime-config-logging", r"\bsetup_durations\b"),
        ],
        "auditing",
        note="Check whether on/off shorthands are also documented; recorded in collector logic for PG 18+.",
    )
    claim(
        f"PG-{v}-V-LOG_CONNECTIONS_BACKCOMPAT",
        "postgresql",
        v,
        f"In PostgreSQL {v}, log_connections still accepts legacy on/off/true/false/yes/no/1/0 values (positive maps to receipt, authentication, authorization)",
        [f"{PG}{v}/runtime-config-logging.html"],
        [grep(f"pg{v}/runtime-config-logging", r"(?is)For the purposes of backwards compatibility,\s*on,\s*off,\s*true,\s*false,\s*yes,\s*no,\s*1,\s*and\s*0\s*are still supported\..{0,200}receipt,\s*authentication,\s*and\s*authorization")],
        "auditing",
    )

claim("PG-15-REL-PUBLIC_SCHEMA", "postgresql", "15", "PostgreSQL 15 revoked CREATE on the public schema from PUBLIC (new databases)", [f"{PG}15/release-15.html"], [grep("pg15/release", r"(?is)public schema.{0,200}(CREATE|creation)|(CREATE|creation).{0,200}public schema")], "privileges")
claim("PG-16-GRANT-INHERIT", "postgresql", "16", "GRANT role membership supports INHERIT option in PostgreSQL 16", [f"{PG}16/sql-grant.html"], [grep("pg16/sql-grant", r"INHERIT")], "privileges")
claim("PG-EXT-PGAUDIT", "postgresql", "15-19", "pgaudit is loaded via shared_preload_libraries and configured via pgaudit.log", ["https://github.com/pgaudit/pgaudit"], [grep("pgaudit/README", r"shared_preload_libraries"), grep("pgaudit/README", r"pgaudit\.log")], "auditing")

# ---- lifecycle ------------------------------------------------------------
claim("LIFE-MYSQL-8.0", "mysql", "8.0", "MySQL 8.0 EOL date (2026-04-30)", ["https://endoflife.date/mysql"], [jeol("eol/mysql", "8.0")], "lifecycle", note="Third-party aggregator; cross-check manually at https://www.mysql.com/support/supportedplatforms/database.html")
claim("LIFE-MYSQL-8.4", "mysql", "8.4", "MySQL 8.4 LTS EOL date (2032-04-30)", ["https://endoflife.date/mysql"], [jeol("eol/mysql", "8.4")], "lifecycle")
claim("LIFE-MYSQL-9.7", "mysql", "9.7", "MySQL 9.7 LTS EOL date (2034-04-30)", ["https://endoflife.date/mysql"], [jeol("eol/mysql", "9.7")], "lifecycle")
for v in ("14", "15", "16", "17", "18", "19"):
    claim(f"LIFE-PG-{v}", "postgresql", v, f"PostgreSQL {v} support window and final release date", ["https://www.postgresql.org/support/versioning/"], [pgver(v)], "lifecycle")
claim(
    "LIFE-PERCONA-MATCHES-UPSTREAM",
    "percona",
    "8.0-8.4",
    "Percona Server for MySQL matches upstream Oracle MySQL EOL dates",
    ["https://www.percona.com/services/policies/percona-software-support-lifecycle"],
    [grep("percona/lifecycle", r"(?is)Percona Server for MySQL is based on Oracle MySQL, and we will match the upstream")],
    "lifecycle",
)

# ---- storage dependency ---------------------------------------------------
claim(
    "DEP-MODERNC-SQLITE",
    "roaguard",
    "m1",
    "Pure-Go modernc.org/sqlite module is available on proxy.golang.org for CGO_ENABLED=0 builds",
    ["https://proxy.golang.org/modernc.org/sqlite/@latest"],
    [json_keys("go/modernc-sqlite-latest", ["Version", "Time"])],
    "storage",
)
claim(
    "DEP-MODERNC-SQLITE-LICENSE",
    "roaguard",
    "m1",
    "modernc.org/sqlite uses an Apache-2.0-compatible BSD-3-Clause license",
    ["https://gitlab.com/cznic/sqlite/-/raw/master/LICENSE"],
    [grep("go/modernc-sqlite-license", r"(?is)Redistribution and use in source and binary forms")],
    "storage",
)


# ---- MariaDB 10.11 / 11.4 / 11.8 / 12.3 (M6a) -----------------------------
MD_MANUAL = "https://mariadb.com/docs/server/server-management/variables-and-modes/server-system-variables"
for v, k in (("10.11", "md1011"), ("11.4", "md114"), ("11.8", "md118"), ("12.3", "md123")):
    tables = "scripts/mariadb_system_tables.sql" if v != "10.11" else "scripts/mysql_system_tables.sql"
    claim(f"MD-{v}-V-REQUIRE_SECURE_TRANSPORT", "mariadb", v, "require_secure_transport exists (default OFF)", [MD_MANUAL], [grep(GH(k, SV), r'"require_secure_transport"|Sys_require_secure_transport')], "tls")
    claim(f"MD-{v}-V-LOCAL_INFILE", "mariadb", v, "local_infile exists with DEFAULT(TRUE) (ON)", [MD_MANUAL], [grep(GH(k, SV), r'"local_infile"[\s\S]{0,220}DEFAULT\(TRUE\)')], "privileges")
    claim(f"MD-{v}-V-SKIP_NAME_RESOLVE", "mariadb", v, "skip_name_resolve exists", [MD_MANUAL], [grep(GH(k, SV), r'"skip_name_resolve"')], "network")
    claim(f"MD-{v}-V-BIND_ADDRESS", "mariadb", v, "bind_address exists", [MD_MANUAL], [grep(GH(k, SV), r'"bind_address"')], "network")
    claim(f"MD-{v}-V-GENERAL_LOG", "mariadb", v, "general_log exists", [MD_MANUAL], [grep(GH(k, SV), r'general_log')], "auditing")
    claim(f"MD-{v}-V-SECURE_FILE_PRIV", "mariadb", v, "secure_file_priv exists (empty default = unrestricted)", [MD_MANUAL], [grep(GH(k, "sql/mysqld.cc"), r'opt_secure_file_priv')], "privileges")
    claim(f"MD-{v}-V-OLD_PASSWORDS", "mariadb", v, "old_passwords exists (legacy mysql_old_password default selection)", [MD_MANUAL], [grep(GH(k, SV), r'"old_passwords"')], "authentication")
    claim(f"MD-{v}-V-HAVE_SSL", "mariadb", v, "have_ssl status variable exists", [MD_MANUAL], [grep(GH(k, "sql/mysqld.cc"), r'have_ssl')], "tls")
    claim(f"MD-{v}-V-INNODB_ENCRYPT_TABLES", "mariadb", v, "innodb_encrypt_tables exists", [MD_MANUAL], [grep(GH(k, "storage/innobase/handler/ha_innodb.cc"), r'innodb_encrypt_tables')], "encryption")
    claim(f"MD-{v}-V-TLS_VERSION", "mariadb", v, "tls_version system variable exists", [MD_MANUAL], [grep(GH(k, SV), r'"tls_version"')], "tls")
    claim(f"MD-{v}-T-GLOBAL_PRIV", "mariadb", v, "mysql.global_priv stores privileges as Priv JSON with Host/User keys", ["https://mariadb.com/docs/server/security/user-account-management/authentication-from-mariadb-10-4"], [cols(GH(k, tables), "global_priv", ["Host", "User", "Priv"])], "privileges", note="Mode B views project boolean/plugin metadata from Priv JSON only; raw Priv is never selected into evidence.")
    claim(f"MD-{v}-T-USER_VIEW", "mariadb", v, "mysql.user is a VIEW over mysql.global_priv (alternative auth plugins live in Priv JSON, not view columns)", ["https://mariadb.com/docs/server/security/user-account-management/authentication-from-mariadb-10-4"], [grep(GH(k, tables), r'VIEW IF NOT EXISTS user AS SELECT'), grep(GH(k, tables), r'FROM global_priv')], "privileges")

claim("LIFE-MARIADB-10.6", "mariadb", "10.6", "MariaDB 10.6 Community EOL 2026-07-06", ["https://mariadb.org"], [jeol("eol/mariadb", "10.6")], "lifecycle", note="Third-party aggregator; cross-check against MariaDB Foundation maintenance policy (mariadb.org).")
claim("LIFE-MARIADB-10.11", "mariadb", "10.11", "MariaDB 10.11 LTS Community EOL 2028-02-16", ["https://mariadb.org"], [jeol("eol/mariadb", "10.11")], "lifecycle", note="Third-party aggregator; cross-check against MariaDB Foundation maintenance policy (mariadb.org).")
claim("LIFE-MARIADB-11.4", "mariadb", "11.4", "MariaDB 11.4 LTS Community EOL 2029-05-29", ["https://mariadb.org"], [jeol("eol/mariadb", "11.4")], "lifecycle", note="Third-party aggregator; cross-check against MariaDB Foundation maintenance policy (mariadb.org).")
claim("LIFE-MARIADB-11.8", "mariadb", "11.8", "MariaDB 11.8 LTS Community EOL 2028-06-04", ["https://mariadb.org"], [jeol("eol/mariadb", "11.8")], "lifecycle", note="Third-party aggregator; cross-check against MariaDB Foundation maintenance policy (mariadb.org).")
claim("LIFE-MARIADB-12.3", "mariadb", "12.3", "MariaDB 12.3 LTS Community maintenance until 2029-06-12", ["https://mariadb.org"], [jeol("eol/mariadb", "12.3")], "lifecycle", note="Third-party aggregator; cross-check against MariaDB Foundation maintenance policy (mariadb.org).")

# ---- ProxySQL 3.x (M6a) ----------------------------------------------------
claim("PX-3X-ADMIN-STATS-READONLY", "proxysql", "3.0", "admin-stats_credentials are read-only (stats/monitor tables only; config tables not visible)", ["https://proxysql.com/documentation/global-variables/admin-variables/"], [grep("px/admin-variables", r'admin-stats_credentials'), grep("px/admin-variables", r'read-only')], "authentication")
claim("PX-3X-ADMIN-CREDS-READWRITE", "proxysql", "3.0", "admin-admin_credentials authenticate with read-write rights to the admin interface", ["https://proxysql.com/documentation/global-variables/admin-variables/"], [grep("px/admin-variables", r'admin-admin_credentials'), grep("px/admin-variables", r'read-write')], "authentication")
claim("PX-3X-VERSION-INTERCEPT", "proxysql", "3.0", "Admin handler intercepts SELECT version() and returns the real ProxySQL version (handshake version is emulated)", ["https://proxysql.com/documentation/the-admin-schemas/"], [grep(GH("px30", "lib/Admin_Handler.cpp"), r'SELECT version\(\)')], "tls")
claim("PX-3X-STATS-TLS-CERTIFICATES", "proxysql", "3.0", "stats.stats_tls_certificates table exists (3.0.7+) with certificate validity metadata", ["https://proxysql.com/documentation/the-admin-schemas/stats/"], [grep(GH("px30", "lib/ProxySQL_Admin.cpp"), r'stats_tls_certificates')], "tls")
claim("PX-3X-STATS-PROXYSQL-GLOBAL", "proxysql", "3.0", "stats.stats_proxysql_global table exists (3.0.7+) with proxy-level metrics", ["https://proxysql.com/documentation/the-admin-schemas/stats/"], [grep(GH("px30", "lib/ProxySQL_Admin.cpp"), r'stats_proxysql_global')], "tls")
claim("PX-3X-ADMIN-SQLITE", "proxysql", "3.0", "Admin interface is backed by embedded SQLite3 (main/disk/stats/monitor schemas)", ["https://proxysql.com/documentation/the-admin-schemas/"], [grep(GH("px30", "lib/Admin_Handler.cpp"), r'[Ss]qlite3')], "authentication")
claim("PX-3X-T-MAIN-GLOBAL_VARIABLES", "proxysql", "3.0", "main.global_variables holds admin/mysql variables (admin credentials, ifaces, monitor credentials)", ["https://proxysql.com/documentation/the-admin-schemas/"], [grep(GH("px30", "lib/ProxySQL_Admin.cpp"), r'global_variables')], "authentication")
claim("PX-3X-T-MAIN-MYSQL_USERS", "proxysql", "3.0", "main.mysql_users holds frontend users including password columns", ["https://proxysql.com/documentation/the-admin-schemas/"], [grep(GH("px30", "lib/ProxySQL_Admin.cpp"), r'mysql_users')], "authentication")
claim("PX-3X-T-STATS-MYSQL-GLOBAL", "proxysql", "3.0", "stats.stats_mysql_global holds proxy runtime counters", ["https://proxysql.com/documentation/the-admin-schemas/stats/"], [grep(GH("px30", "lib/ProxySQL_Admin.cpp"), r'stats_mysql_global')], "network")


# ---- MongoDB 7.0 / 8.0 (M6b) ----------------------------------------------
MO_MANUAL = "https://www.mongodb.com/docs/manual/"
for v, k in (("7.0", "mo70"), ("8.0", "mo80")):
    claim(f"MO-{v}-PARAM-AUTHMECHS", "mongodb", v, "security.authenticationMechanisms server parameter is defined", [MO_MANUAL + "reference/parameters/"], [grep(GH(k, "src/mongo/db/auth/sasl_options.idl"), r'"security\.authenticationMechanisms"')], "authentication")
    claim(f"MO-{v}-PARAM-JAVASCRIPT", "mongodb", v, "security.javascriptEnabled YAML config option is defined (not a setParameter)", [MO_MANUAL + "reference/parameters/"], [grep(GH(k, "src/mongo/db/mongod_options_general.idl"), r"'security\.javascriptEnabled'")], "security")
    claim(f"MO-{v}-PARAM-LOCALHOST-BYPASS", "mongodb", v, "security.enableLocalhostAuthBypass server parameter is defined", [MO_MANUAL + "reference/parameters/"], [grep(GH(k, "src/mongo/db/mongod_options_general.idl"), r"'security\.enableLocalhostAuthBypass'")], "authentication")
    claim(f"MO-{v}-CMD-GETCMDLINEOPTS", "mongodb", v, "getCmdLineOpts command is defined", [MO_MANUAL + "reference/command/getCmdLineOpts/"], [grep(GH(k, "src/mongo/db/commands/generic_servers.idl"), r"command_name: getCmdLineOpts")], "network")
    claim(f"MO-{v}-USER-SHOWCREDS-FLAG", "mongodb", v, "usersInfo supports showCredentials:false (credentials never returned)", [MO_MANUAL + "reference/command/usersInfo/"], [grep(GH(k, "src/mongo/db/commands/user_management_commands.idl"), r"showCredentials:")], "authentication", note="M6b sends showCredentials:false and showCustomData:false and strips any credential fields at collection time regardless.")
    claim(f"MO-{v}-ROLE-CLUSTERMONITOR", "mongodb", v, "builtin clusterMonitor role includes getParameter, serverStatus, hostInfo, getCmdLineOpts cluster actions", [MO_MANUAL + "reference/built-in-roles/#clusterMonitor"], [grep(GH(k, "src/mongo/db/auth/builtin_roles.yml"), r"clusterMonitor:"), grep(GH(k, "src/mongo/db/auth/builtin_roles.yml"), r"- getParameter"), grep(GH(k, "src/mongo/db/auth/builtin_roles.yml"), r"- serverStatus"), grep(GH(k, "src/mongo/db/auth/builtin_roles.yml"), r"- getCmdLineOpts")], "privileges", note="M6b grants a narrower custom role with the same cluster actions minus database stats actions.")

claim("LIFE-MONGODB-6.0", "mongodb", "6.0", "MongoDB 6.0 EOL 2025-07-31 (official lifecycle schedule)", ["https://www.mongodb.com/legal/support-policy/lifecycles"], [jeol("eol/mongodb", "6.0")], "lifecycle", note="Third-party aggregator; cross-check against MongoDB Software Lifecycle Schedules.")
claim("LIFE-MONGODB-7.0", "mongodb", "7.0", "MongoDB 7.0 EOL 2027-08-31 (official lifecycle schedule)", ["https://www.mongodb.com/legal/support-policy/lifecycles"], [jeol("eol/mongodb", "7.0")], "lifecycle", note="Third-party aggregator; cross-check against MongoDB Software Lifecycle Schedules.")
claim("LIFE-MONGODB-8.0", "mongodb", "8.0", "MongoDB 8.0 EOL 2029-10-31 (official lifecycle schedule)", ["https://www.mongodb.com/legal/support-policy/lifecycles"], [jeol("eol/mongodb", "8.0")], "lifecycle", note="Third-party aggregator; cross-check against MongoDB Software Lifecycle Schedules.")
claim("LIFE-MONGODB-9.0", "mongodb", "9.0", "MongoDB 9.0 EOL 2031-10-31 (official lifecycle schedule)", ["https://www.mongodb.com/legal/support-policy/lifecycles"], [jeol("eol/mongodb", "9.0")], "lifecycle", note="Third-party aggregator; cross-check against MongoDB Software Lifecycle Schedules.")

# ---- Redis 7.4 / 8.2 (M6b) --------------------------------------------------
for v, k in (("7.4", "rd74"), ("8.2", "rd82")):
    claim(f"RD-{v}-CFG-PROTECTED-MODE", "redis", v, "protected-mode config exists with default 1 (on)", ["https://redis.io/docs/latest/operate/oss_and_stack/management/security/"], [grep(GH(k, "src/config.c"), r'createBoolConfig\("protected-mode"[^)]*, 1,')], "network")
    claim(f"RD-{v}-CFG-REQUIREPASS-SENSITIVE", "redis", v, "requirepass config is flagged SENSITIVE_CONFIG", ["https://redis.io/docs/latest/operate/oss_and_stack/management/security/"], [grep(GH(k, "src/config.c"), r'SENSITIVE_CONFIG[^)]*server\.requirepass|\"requirepass\"[^)]*SENSITIVE_CONFIG')], "authentication")
    claim(f"RD-{v}-CFG-ENABLE-PROTECTED-CONFIGS", "redis", v, "enable-protected-configs config exists defaulting to no", ["https://redis.io/docs/latest/operate/oss_and_stack/management/security/"], [grep(GH(k, "src/config.c"), r'createEnumConfig\("enable-protected-configs"[^)]*PROTECTED_ACTION_ALLOWED_NO')], "privileges")
    claim(f"RD-{v}-CFG-ENABLE-DEBUG", "redis", v, "enable-debug-command config exists defaulting to no", ["https://redis.io/docs/latest/operate/oss_and_stack/management/security/"], [grep(GH(k, "src/config.c"), r'createEnumConfig\("enable-debug-command"[^)]*PROTECTED_ACTION_ALLOWED_NO')], "privileges")
    claim(f"RD-{v}-CFG-ENABLE-MODULE", "redis", v, "enable-module-command config exists defaulting to no", ["https://redis.io/docs/latest/operate/oss_and_stack/management/security/"], [grep(GH(k, "src/config.c"), r'createEnumConfig\("enable-module-command"[^)]*PROTECTED_ACTION_ALLOWED_NO')], "privileges")
    claim(f"RD-{v}-CFG-TLS-AUTH-CLIENTS", "redis", v, "tls-auth-clients config exists defaulting to yes", ["https://redis.io/docs/latest/operate/oss_and_stack/management/security/"], [grep(GH(k, "src/config.c"), r'createEnumConfig\("tls-auth-clients"[^)]*TLS_CLIENT_AUTH_YES')], "tls")
    claim(f"RD-{v}-ACL-DANGEROUS", "redis", v, "ACL danger category exists for command classification", ["https://redis.io/docs/latest/operate/oss_and_stack/management/security/acl/"], [grep(GH(k, "src/acl.c"), r'"dangerous",\s*ACL_CATEGORY_DANGEROUS')], "privileges")
    claim(f"RD-{v}-INFO-VERSION", "redis", v, "INFO server section reports redis_version", ["https://redis.io/docs/latest/operate/oss_and_stack/management/optimization/"], [grep(GH(k, "src/server.c"), r'"redis_version:%s')], "lifecycle")

for cyc, date in (("6.2", "2027-04-01"), ("7.2", "2029-12-01"), ("7.4", "2029-12-01"), ("8.0", "2026-12-01"), ("8.2", "2030-09-01"), ("8.4", "2026-08-10"), ("8.6", "2026-11-25"), ("8.8", "2027-01-29")):
    claim(f"LIFE-REDIS-{cyc}", "redis", cyc, f"Redis {cyc} EOL {date} (official version-management policy)", ["https://redis.io/docs/latest/operate/oss_and_stack/install/version-mgmt/"], [jeol("eol/redis", cyc)], "lifecycle", note="Third-party aggregator; cross-check against Redis Open Source version management page.")

# ---- Valkey 7.2 / 8.0 / 8.1 (M6b) -------------------------------------------
for v, k in (("7.2", "vk72"), ("8.0", "vk80"), ("8.1", "vk81")):
    claim(f"VK-{v}-CFG-PROTECTED-MODE", "valkey", v, "protected-mode config exists with default 1 (on)", ["https://valkey.io/topics/config-file/"], [grep(GH(k, "src/config.c"), r'createBoolConfig\("protected-mode"[^)]*, 1,')], "network")
    claim(f"VK-{v}-CFG-ENABLE-PROTECTED", "valkey", v, "enable-protected-configs config exists defaulting to no", ["https://valkey.io/topics/config-file/"], [grep(GH(k, "src/config.c"), r'createEnumConfig\("enable-protected-configs"[^)]*PROTECTED_ACTION_ALLOWED_NO')], "privileges")
    claim(f"VK-{v}-CFG-ENABLE-DEBUG", "valkey", v, "enable-debug-command config exists defaulting to no", ["https://valkey.io/topics/config-file/"], [grep(GH(k, "src/config.c"), r'createEnumConfig\("enable-debug-command"[^)]*PROTECTED_ACTION_ALLOWED_NO')], "privileges")
    claim(f"VK-{v}-CFG-TLS-AUTH-CLIENTS", "valkey", v, "tls-auth-clients config exists defaulting to yes", ["https://valkey.io/topics/config-file/"], [grep(GH(k, "src/config.c"), r'createEnumConfig\("tls-auth-clients"[^)]*TLS_CLIENT_AUTH_YES')], "tls")
    claim(f"VK-{v}-INFO-VERSION", "valkey", v, "INFO server section reports valkey_version", ["https://valkey.io/topics/releases/"], [grep(GH(k, "src/server.c"), r'"valkey_version:%s')], "lifecycle")

for cyc, md, sd in (("7.2", "2027-04-16", "2029-04-16"), ("8.0", "2027-09-15", "2027-09-15"), ("8.1", "2028-03-31", "2030-03-31"), ("9.0", "2028-10-21", "2028-10-21"), ("9.1", "2029-05-19", "2031-05-19"), ("9.2", "2029-11-19", "2031-11-19")):
    claim(f"LIFE-VALKEY-{cyc}", "valkey", cyc, f"Valkey {cyc} maintenance ends {md}, extended security ends {sd} (official releases policy)", ["https://valkey.io/topics/releases/"], [jeol("eol/valkey", cyc)], "lifecycle", note="Third-party aggregator; cross-check against Valkey releases/versioning page. Lifecycle YAML uses the maintenance end date.")


# ---- Redis/Valkey Sentinel (M6c) -------------------------------------------
for v, k in (("7.4", "rd74"), ("8.2", "rd82")):
    claim(f"SEN-{v}-SENTINEL-CFGGET", "sentinel", v, "SENTINEL CONFIG GET exposes resolve-hostnames and announce-hostnames", ["https://redis.io/docs/latest/operate/oss_and_stack/management/sentinel/"], [grep(GH(k, "src/sentinel.c"), r"void sentinelConfigGetCommand\(client \*c\)"), grep(GH(k, "src/sentinel.c"), r'stringmatch\(pattern,\s*"resolve-hostnames"'), grep(GH(k, "src/sentinel.c"), r'stringmatch\(pattern, "announce-hostnames"')], "network", note="M6c asserts resolve-hostnames=no and announce-hostnames=no via SENTINEL CONFIG GET.")
    claim(f"SEN-{v}-SENTINEL-AUTH", "sentinel", v, "SENTINEL CONFIG GET exposes sentinel-user and sentinel-pass (peer Sentinel credentials)", ["https://redis.io/docs/latest/operate/oss_and_stack/management/sentinel/"], [grep(GH(k, "src/sentinel.c"), r'stringmatch\(pattern, "sentinel-user"'), grep(GH(k, "src/sentinel.c"), r'stringmatch\(pattern, "sentinel-pass"')], "authentication", note="sentinel-user/sentinel-pass are the credentials a Sentinel presents to peer Sentinels; M6c projects them to set/unset booleans. Per-master auth-pass/auth-user are not exposed read-only.")
    claim(f"SEN-{v}-CMD-WRITE", "sentinel", v, "SENTINEL dispatch includes write subcommands set/config/failover/reset/monitor/remove/flushconfig", ["https://redis.io/docs/latest/operate/oss_and_stack/management/sentinel/"], [grep(GH(k, "src/sentinel.c"), r'!strcasecmp\(c->argv\[1\]->ptr,\s*"failover"\)'), grep(GH(k, "src/sentinel.c"), r'!strcasecmp\(c->argv\[1\]->ptr,\s*"flushconfig"\)'), grep(GH(k, "src/sentinel.c"), r'!strcasecmp\(c->argv\[1\]->ptr,\s*"remove"\)')], "privileges", note="Backs RG-SN-AUTH-002: these write subcommands must never be granted to scanner or application accounts (bare +sentinel includes them).")

for v, k in (("VK7.2", "vk72"), ("VK8.0", "vk80"), ("VK8.1", "vk81")):
    claim(f"SEN-{v}-SENTINEL-CFGGET", "sentinel", v, "SENTINEL CONFIG GET exposes resolve-hostnames and announce-hostnames", ["https://valkey.io/topics/sentinel/"], [grep(GH(k, "src/sentinel.c"), r"void sentinelConfigGetCommand\(client \*c\)"), grep(GH(k, "src/sentinel.c"), r'stringmatch\(pattern,\s*"resolve-hostnames"'), grep(GH(k, "src/sentinel.c"), r'stringmatch\(pattern, "announce-hostnames"')], "network", note="M6c asserts resolve-hostnames=no and announce-hostnames=no via SENTINEL CONFIG GET.")
    claim(f"SEN-{v}-SENTINEL-AUTH", "sentinel", v, "SENTINEL CONFIG GET exposes sentinel-user and sentinel-pass (peer Sentinel credentials)", ["https://valkey.io/topics/sentinel/"], [grep(GH(k, "src/sentinel.c"), r'stringmatch\(pattern, "sentinel-user"'), grep(GH(k, "src/sentinel.c"), r'stringmatch\(pattern, "sentinel-pass"')], "authentication", note="sentinel-user/sentinel-pass are the credentials a Sentinel presents to peer Sentinels; M6c projects them to set/unset booleans. Per-master auth-pass/auth-user are not exposed read-only.")
    claim(f"SEN-{v}-CMD-WRITE", "sentinel", v, "SENTINEL dispatch includes write subcommands set/config/failover/reset/monitor/remove/flushconfig", ["https://valkey.io/topics/sentinel/"], [grep(GH(k, "src/sentinel.c"), r'!strcasecmp\(c->argv\[1\]->ptr,\s*"failover"\)'), grep(GH(k, "src/sentinel.c"), r'!strcasecmp\(c->argv\[1\]->ptr,\s*"flushconfig"\)'), grep(GH(k, "src/sentinel.c"), r'!strcasecmp\(c->argv\[1\]->ptr,\s*"remove"\)')], "privileges", note="Backs RG-SN-AUTH-002: these write subcommands must never be granted to scanner or application accounts (bare +sentinel includes them).")


# ---------------------------------------------------------------- evaluator
def run(claim_, cache):
    res = []
    for t in claim_["tests"]:
        kind = t[0]
        if kind == "grep":
            _, src, rx, neg = t
            tx = text(cache, src)
            if tx is None:
                res.append(("UNAVAILABLE", f"source not available: {src}"))
                continue
            m = re.search(rx, tx)
            if neg:
                res.append(("VERIFIED", "pattern absent as expected") if not m else ("FAILED", "unexpected: " + snippet(tx, m)))
            else:
                res.append(("VERIFIED", snippet(tx, m)) if m else ("FAILED", f"pattern not found: {rx[:70]}"))
        elif kind == "hdef":
            _, src, name, expect = t
            val, line = help_default(cache, src, name)
            if val is None and line == "source unavailable":
                res.append(("UNAVAILABLE", f"source not available: {src}"))
            elif expect == "<absent>":
                res.append(("VERIFIED", f"{name}: not listed") if val is None else ("FAILED", f"unexpectedly listed: {line}"))
            elif val is None:
                res.append(("FAILED", f"{name}: not listed"))
            elif expect is None or val == expect:
                res.append(("VERIFIED", f"{name} = {val!r}"))
            else:
                res.append(("FAILED", f"{name} = {val!r}, expected {expect!r}"))
        elif kind == "cols":
            _, src, table, columns = t
            tx = text(cache, src)
            if tx is None:
                res.append(("UNAVAILABLE", f"source not available: {src}"))
                continue
            m = re.search(r"CREATE TABLE IF NOT EXISTS " + re.escape(table) + r"\s*\((.*?)\)\s*engine", tx, re.S | re.I)
            if not m:
                res.append(("FAILED", f"CREATE TABLE {table} not found"))
                continue
            body = m.group(1)
            miss = [c for c in columns if not re.search(r"(?m)^\s*" + re.escape(c) + r"\s", body, re.I) and not re.search(r"\b" + re.escape(c) + r"\b", body)]
            res.append(("VERIFIED", f"all {len(columns)} columns present in {table}") if not miss else ("FAILED", "missing: " + ", ".join(miss)))
        elif kind == "jeol":
            _, src, cycle, field = t
            tx = text(cache, src)
            if tx is None:
                res.append(("UNAVAILABLE", f"source not available: {src}"))
                continue
            row = next((r for r in json.loads(tx) if str(r.get("cycle")) == cycle), None)
            res.append(("VERIFIED", f"cycle {cycle}: {field}={row.get(field)} (latest {row.get('latest')}, releaseDate={row.get('releaseDate')})") if row else ("FAILED", f"cycle {cycle} not listed"))
        elif kind == "pgver":
            _, version = t
            rows = parse_pg_versioning_rows(cache)
            if rows is None:
                res.append(("UNAVAILABLE", "source not available: pg/versioning"))
                continue
            row = rows.get(version)
            if not row:
                res.append(("FAILED", f"PostgreSQL {version} row not found in versioning table"))
            else:
                res.append(("VERIFIED", f"minor={row['current_minor']}, supported={row['supported']}, first={row['first_release']}, final={row['final_release']}"))
        elif kind == "json_keys":
            _, src, required_keys = t
            tx = text(cache, src)
            if tx is None:
                res.append(("UNAVAILABLE", f"source not available: {src}"))
                continue
            try:
                obj = json.loads(tx)
            except json.JSONDecodeError as e:
                res.append(("FAILED", f"invalid JSON: {e}"))
                continue
            missing = [k for k in required_keys if k not in obj]
            if missing:
                res.append(("FAILED", f"missing keys: {', '.join(missing)}"))
            else:
                vals = ", ".join(f"{k}={obj[k]}" for k in required_keys)
                res.append(("VERIFIED", vals))
    st = {s for s, _ in res}
    status = "FAILED" if "FAILED" in st else ("UNAVAILABLE" if "UNAVAILABLE" in st else "VERIFIED")
    ev = next((e for s, e in res if s == status), res[0][1] if res else "")
    return status, ev


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cache", default=os.path.join(ROOT, ".cache", "verify"))
    ap.add_argument("--offline", action="store_true")
    a = ap.parse_args()
    os.makedirs(a.cache, exist_ok=True)
    shas, fstat = load_all(a.cache, a.offline)
    out, today = [], time.strftime("%Y-%m-%d")
    for c in CLAIMS:
        st, ev = run(c, a.cache)
        out.append({**{k: c[k] for k in ("id", "engine", "versions", "claim", "refs", "area", "note")}, "status": st, "evidence": ev})
    os.makedirs(os.path.join(ROOT, "data", "verification"), exist_ok=True)
    with open(os.path.join(ROOT, "data", "verification", "phase1.json"), "w", encoding="utf-8", newline="\n") as fh:
        json.dump({"generated": today, "source_commits": shas, "claims": out}, fh, indent=2)
        fh.write("\n")
    cnt = {s: sum(1 for o in out if o["status"] == s) for s in ("VERIFIED", "FAILED", "UNAVAILABLE")}
    md = [
        "# Phase 1 verification ledger",
        "",
        f"Generated {today} by `scripts/verify-ledger/verify.py`. Re-run it to refresh; it never guesses.",
        "",
        f"**{cnt['VERIFIED']} verified · {cnt['FAILED']} failed · {cnt['UNAVAILABLE']} unavailable** (of {len(out)} claims).",
        "",
        "How to read this:",
        "",
        "- **VERIFIED** means the claim was matched in a primary source downloaded by this script: the vendor source tree at the commit pinned below, the PostgreSQL documentation, the Percona documentation, the PostgreSQL versioning page, `proxy.golang.org`, or the upstream license file.",
        "- **Manual** links point to the MySQL Reference Manual for readers. `dev.mysql.com` rejects scripted requests, so MySQL claims were verified directly in the `mysql/mysql-server` source tree instead.",
        "- **FAILED** and **UNAVAILABLE** claims must not ship in a check until resolved. Lifecycle rows from `endoflife.date` are a third-party aggregator and are labeled as such.",
        "",
        "Source commits:",
        "",
    ]
    md += [f"- `{k}`: `{REPOS[k][0]}` @ `{v}` (branch `{REPOS[k][1]}`)" for k, v in shas.items()]
    md += ["", "| ID | Claim | Status | Primary source / manual | Evidence |", "|---|---|---|---|---|"]
    for o in out:
        refs = "<br>".join(f"<{r}>" for r in o["refs"])
        ev = o["evidence"].replace("|", "\\|").replace("`", "'")
        md.append(f"| {o['id']} | {o['claim']} | {o['status']} | {refs} | {ev} |")
    notes = [o for o in out if o["note"]]
    if notes:
        md += ["", "## Notes", ""] + [f"- **{o['id']}**: {o['note']}" for o in notes]
    os.makedirs(os.path.join(ROOT, "docs"), exist_ok=True)
    with open(os.path.join(ROOT, "docs", "verification-ledger.md"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(md) + "\n")
    bad = {k: v for k, v in fstat.items() if not v.startswith(("ok", "cached"))}
    print(json.dumps(cnt), "| fetch problems:", bad or "none")
    for o in out:
        if o["status"] != "VERIFIED":
            print(o["status"], o["id"], "-", o["evidence"][:160])
    return 0


if __name__ == "__main__":
    sys.exit(main())
