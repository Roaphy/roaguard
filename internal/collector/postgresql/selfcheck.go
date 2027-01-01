// SPDX-License-Identifier: Apache-2.0

package postgresql

import (
	"errors"
	"fmt"
)

// selfCheckSQL returns the current role's privileged attributes, membership
// in predefined roles that grant server-side file/program access, broad data
// access, or monitoring privileges, and direct SELECT access to pg_authid.
// pg_has_role(..., 'MEMBER') covers direct, inherited, and transitive
// memberships.
const selfCheckSQL = `SELECT
  r.rolsuper,
  r.rolcreaterole,
  r.rolcreatedb,
  r.rolreplication,
  r.rolbypassrls,
  pg_catalog.pg_has_role(current_user, 'pg_execute_server_program'::name, 'MEMBER'::text) AS pg_execute_server_program,
  pg_catalog.pg_has_role(current_user, 'pg_read_server_files'::name, 'MEMBER'::text) AS pg_read_server_files,
  pg_catalog.pg_has_role(current_user, 'pg_write_server_files'::name, 'MEMBER'::text) AS pg_write_server_files,
  pg_catalog.pg_has_role(current_user, 'pg_read_all_data'::name, 'MEMBER'::text) AS pg_read_all_data,
  pg_catalog.pg_has_role(current_user, 'pg_write_all_data'::name, 'MEMBER'::text) AS pg_write_all_data,
  pg_catalog.pg_has_role(current_user, 'pg_monitor'::name, 'MEMBER'::text) AS pg_monitor,
  pg_catalog.pg_has_role(current_user, 'pg_stat_scan_tables'::name, 'MEMBER'::text) AS pg_stat_scan_tables,
  pg_catalog.has_table_privilege(current_user, 'pg_catalog.pg_authid'::regclass, 'SELECT') AS pg_authid_select
FROM pg_catalog.pg_roles r
WHERE r.rolname = current_user`

var rejectedRoleFlags = []struct {
	column string
	label  string
}{
	{column: "rolsuper", label: "SUPERUSER"},
	{column: "rolcreaterole", label: "CREATEROLE"},
	{column: "rolcreatedb", label: "CREATEDB"},
	{column: "rolreplication", label: "REPLICATION"},
	{column: "rolbypassrls", label: "BYPASSRLS"},
	{column: "pg_execute_server_program", label: "pg_execute_server_program"},
	{column: "pg_read_server_files", label: "pg_read_server_files"},
	{column: "pg_write_server_files", label: "pg_write_server_files"},
	{column: "pg_read_all_data", label: "pg_read_all_data"},
	{column: "pg_write_all_data", label: "pg_write_all_data"},
	{column: "pg_monitor", label: "pg_monitor"},
	{column: "pg_stat_scan_tables", label: "pg_stat_scan_tables"},
	{column: "pg_authid_select", label: "SELECT on pg_authid"},
}

// checkRolePrivileges rejects scanner roles that hold superuser, role/database
// creation, replication, RLS bypass, server file/program execution, broad data
// access, monitoring, or pg_authid read privileges.
func checkRolePrivileges(row map[string]any) error {
	if len(row) == 0 {
		return errors.New("role privilege query returned no columns")
	}
	for _, flag := range rejectedRoleFlags {
		value, found := boolValue(row, flag.column)
		if !found {
			return fmt.Errorf("role privilege column %q is missing or not boolean", flag.column)
		}
		if value {
			return fmt.Errorf("scanner role holds disallowed privilege %s", flag.label)
		}
	}
	return nil
}
