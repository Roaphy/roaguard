// SPDX-License-Identifier: Apache-2.0

package postgresql

import (
	"strings"
	"testing"
)

func leastPrivilegeRow() map[string]any {
	return map[string]any{
		"rolsuper":                  false,
		"rolcreaterole":             false,
		"rolcreatedb":               false,
		"rolbypassrls":              false,
		"pg_execute_server_program": false,
		"pg_read_server_files":      false,
		"pg_write_server_files":     false,
		"pg_read_all_data":          false,
		"pg_write_all_data":         false,
	}
}

func TestCheckRolePrivilegesAcceptsLeastPrivilegeRole(t *testing.T) {
	if err := checkRolePrivileges(leastPrivilegeRow()); err != nil {
		t.Fatalf("least-privilege role rejected: %v", err)
	}
}

func TestCheckRolePrivilegesRejectsPrivilegedRoles(t *testing.T) {
	tests := []struct {
		name   string
		column string
		want   string
	}{
		{name: "superuser", column: "rolsuper", want: "SUPERUSER"},
		{name: "createrole", column: "rolcreaterole", want: "CREATEROLE"},
		{name: "createdb", column: "rolcreatedb", want: "CREATEDB"},
		{name: "bypassrls", column: "rolbypassrls", want: "BYPASSRLS"},
		{name: "execute server program", column: "pg_execute_server_program", want: "pg_execute_server_program"},
		{name: "read server files", column: "pg_read_server_files", want: "pg_read_server_files"},
		{name: "write server files", column: "pg_write_server_files", want: "pg_write_server_files"},
		{name: "read all data", column: "pg_read_all_data", want: "pg_read_all_data"},
		{name: "write all data", column: "pg_write_all_data", want: "pg_write_all_data"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			row := leastPrivilegeRow()
			row[tc.column] = true
			err := checkRolePrivileges(row)
			if err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.want)
			}
		})
	}
}

func TestCheckRolePrivilegesRejectsMissingColumns(t *testing.T) {
	if err := checkRolePrivileges(nil); err == nil {
		t.Fatal("expected error for empty row")
	}
	row := map[string]any{
		"rolsuper":      false,
		"rolcreaterole": false,
		"rolcreatedb":   false,
		"rolbypassrls":  false,
	}
	if err := checkRolePrivileges(row); err == nil {
		t.Fatal("expected error for missing privilege columns")
	}
	for _, column := range []string{"rolsuper", "rolcreaterole", "rolcreatedb", "rolbypassrls", "pg_execute_server_program", "pg_read_server_files", "pg_write_server_files", "pg_read_all_data", "pg_write_all_data"} {
		if !strings.Contains(selfCheckSQL, column) {
			t.Fatalf("self-check query is missing %s", column)
		}
	}
	for _, role := range []string{"pg_execute_server_program", "pg_read_server_files", "pg_write_server_files", "pg_read_all_data", "pg_write_all_data"} {
		want := "pg_catalog.pg_has_role(current_user, '" + role + "'::name, 'MEMBER'::text)"
		if !strings.Contains(selfCheckSQL, want) {
			t.Fatalf("self-check query is missing transitive membership check %s", want)
		}
	}
}
