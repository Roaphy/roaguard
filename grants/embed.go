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
