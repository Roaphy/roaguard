// SPDX-License-Identifier: Apache-2.0

package postgresql

import (
	"errors"
	"fmt"
)

// selfCheckSQL returns the current role's privileged attributes and membership
// in the predefined roles capable of server-side file or program access.
const selfCheckSQL = `SELECT
  r.rolsuper,
  r.rolcreaterole,
  r.rolcreatedb,
  r.rolbypassrls,
  pg_catalog.pg_has_role(current_user, 'pg_execute_server_program'::name, 'MEMBER'::text) AS pg_execute_server_program,
  pg_catalog.pg_has_role(current_user, 'pg_read_server_files'::name, 'MEMBER'::text) AS pg_read_server_files,
  pg_catalog.pg_has_role(current_user, 'pg_write_server_files'::name, 'MEMBER'::text) AS pg_write_server_files
FROM pg_catalog.pg_roles r
WHERE r.rolname = current_user`

var rejectedRoleFlags = []struct {
	column string
	label  string
}{
	{column: "rolsuper", label: "SUPERUSER"},
	{column: "rolcreaterole", label: "CREATEROLE"},
	{column: "rolcreatedb", label: "CREATEDB"},
	{column: "rolbypassrls", label: "BYPASSRLS"},
	{column: "pg_execute_server_program", label: "pg_execute_server_program"},
	{column: "pg_read_server_files", label: "pg_read_server_files"},
	{column: "pg_write_server_files", label: "pg_write_server_files"},
}

// checkRolePrivileges rejects scanner roles that hold superuser, role/database
// creation, RLS bypass, or server file/program execution privileges.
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
