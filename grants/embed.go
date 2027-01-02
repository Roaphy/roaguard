// SPDX-License-Identifier: Apache-2.0

// Package grants embeds the least-privilege SQL setup scripts so the CLI can
// print them without reading files from disk.
package grants

import _ "embed"

// MySQLDefault is the zero-DDL default grant script for MySQL, Percona, and PXC.
//
//go:embed mysql-default.sql
var MySQLDefault string

// MySQLFullViews is the opt-in Mode B view script for MySQL, Percona, and PXC.
//
//go:embed mysql-full-views.sql
var MySQLFullViews string

// PostgreSQLDefault is the zero-DDL default grant script for PostgreSQL 15-19.
//
//go:embed postgresql-default.sql
var PostgreSQLDefault string

// PostgreSQLFullAuthState is the opt-in Mode B helper script for PostgreSQL.
//
//go:embed postgresql-full-auth-state.sql
var PostgreSQLFullAuthState string

// MariaDBDefault is the zero-DDL default grant script for MariaDB.
//
//go:embed mariadb-default.sql
var MariaDBDefault string

// MariaDBFullViews is the opt-in Mode B views script for MariaDB.
//
//go:embed mariadb-full-views.sql
var MariaDBFullViews string

// ProxySQLDefault is the stats-only (default tier) setup script for ProxySQL 3.x.
//
//go:embed proxysql-default.sql
var ProxySQLDefault string

// ProxySQLFullViews is the opt-in admin-credential (full tier) setup script
// for ProxySQL 3.x. Despite the name it contains admin-SQL guidance, not views:
// ProxySQL's admin interface has no SQL GRANT/view model for its config tier.
//
//go:embed proxysql-full-views.sql
var ProxySQLFullViews string

// MongoDBDefault is the least-privilege custom-role script for MongoDB.
//
//go:embed mongodb-default.sql
var MongoDBDefault string

// MongoDBFullViews is the Mode B script for MongoDB (the custom role is the
// full-mode setup; there is no separate view layer for MongoDB).
//
//go:embed mongodb-full-views.sql
var MongoDBFullViews string

// RedisDefault is the restricted-ACL scanner setup script for Redis.
//
//go:embed redis-default.sql
var RedisDefault string

// RedisFullViews is the Mode B script for Redis (identical restricted ACL;
// Redis has no read-write escalation tier in M6b).
//
//go:embed redis-full-views.sql
var RedisFullViews string

// ValkeyDefault is the restricted-ACL scanner setup script for Valkey.
//
//go:embed valkey-default.sql
var ValkeyDefault string

// ValkeyFullViews is the Mode B script for Valkey (identical restricted ACL).
//
//go:embed valkey-full-views.sql
var ValkeyFullViews string

// SentinelDefault is the restricted-ACL scanner setup script for
// Redis/Valkey Sentinel.

//go:embed sentinel-default.sql
var SentinelDefault string

// SentinelFullViews is the Mode B script for Sentinel (identical restricted
// ACL; Sentinel has no read-write escalation tier in M6c).

//go:embed sentinel-full-views.sql
var SentinelFullViews string
