// SPDX-License-Identifier: Apache-2.0

package mysql

import (
	"strings"
	"testing"
)

func TestCheckGrantsAcceptsDefaultAndModeBGrants(t *testing.T) {
	grants := []string{
		"GRANT USAGE ON *.* TO `roaguard_scan`@`%`",
		"GRANT SELECT (`Host`, `User`, `plugin`, `account_locked`, `password_expired`, `password_lifetime`, `ssl_type`, `Super_priv`, `File_priv`, `Process_priv`, `Shutdown_priv`, `Reload_priv`, `Grant_priv`, `Create_user_priv`, `Create_role_priv`, `Drop_role_priv`, `Repl_slave_priv`, `Repl_client_priv`, `User_attributes`) ON `mysql`.`user` TO `roaguard_scan`@`%`",
		"GRANT SELECT ON `mysql`.`global_grants` TO `roaguard_scan`@`%`",
		"GRANT SELECT ON `mysql`.`db` TO `roaguard_scan`@`%`",
		"GRANT SELECT ON `mysql`.`component` TO `roaguard_scan`@`%`",
		"GRANT SELECT ON `performance_schema`.`replication_connection_configuration` TO `roaguard_scan`@`%`",
		"GRANT SELECT ON `performance_schema`.`keyring_component_status` TO `roaguard_scan`@`%`",
	}
	if err := checkGrants(grants); err != nil {
		t.Fatalf("default grants rejected: %v", err)
	}
	modeB := append(grants, "GRANT SELECT ON `roaguard_meta`.* TO `roaguard_scan`@`%`")
	if err := checkGrants(modeB); err != nil {
		t.Fatalf("Mode B grants rejected: %v", err)
	}
}

func TestCheckGrantsRejectsOverprivilegedAccounts(t *testing.T) {
	tests := []struct {
		name  string
		grant string
		want  string
	}{
		{name: "super", grant: "GRANT SUPER ON *.* TO `roaguard_scan`@`%`", want: "disallowed privilege"},
		{name: "select star", grant: "GRANT SELECT ON *.* TO `roaguard_scan`@`%`", want: "disallowed object"},
		{name: "system user", grant: "GRANT SYSTEM_USER ON *.* TO `roaguard_scan`@`%`", want: "disallowed privilege"},
		{name: "role admin", grant: "GRANT ROLE_ADMIN ON *.* TO `roaguard_scan`@`%`", want: "disallowed privilege"},
		{name: "set any definer", grant: "GRANT SET_ANY_DEFINER ON *.* TO `roaguard_scan`@`%`", want: "disallowed privilege"},
		{name: "all privileges", grant: "GRANT ALL PRIVILEGES ON *.* TO `roaguard_scan`@`%`", want: "disallowed privilege"},
		{name: "process", grant: "GRANT PROCESS ON *.* TO `roaguard_scan`@`%`", want: "disallowed privilege"},
		{name: "replication client", grant: "GRANT REPLICATION CLIENT ON *.* TO `roaguard_scan`@`%`", want: "disallowed privilege"},
		{name: "file", grant: "GRANT FILE ON *.* TO `roaguard_scan`@`%`", want: "disallowed privilege"},
		{name: "grant option", grant: "GRANT SELECT ON `mysql`.`db` TO `roaguard_scan`@`%` WITH GRANT OPTION", want: "WITH GRANT OPTION"},
		{name: "table-wide mysql.user", grant: "GRANT SELECT ON `mysql`.`user` TO `roaguard_scan`@`%`", want: "table-wide SELECT on mysql.user"},
		{name: "auth string column", grant: "GRANT SELECT (`User`, `authentication_string`) ON `mysql`.`user` TO `roaguard_scan`@`%`", want: "sensitive column"},
		{name: "app schema", grant: "GRANT SELECT ON `appdb`.* TO `roaguard_scan`@`%`", want: "disallowed object"},
		{name: "mysql wildcard", grant: "GRANT SELECT ON `mysql`.* TO `roaguard_scan`@`%`", want: "disallowed object"},
		{name: "write privilege", grant: "GRANT INSERT ON `roaguard_meta`.* TO `roaguard_scan`@`%`", want: "disallowed privilege"},
		{name: "role grant", grant: "GRANT `dba`@`%` TO `roaguard_scan`@`%`", want: "role or non-object grant"},
		{name: "column select on allowed table", grant: "GRANT SELECT (`User`) ON `mysql`.`global_grants` TO `roaguard_scan`@`%`", want: "unexpected column-level SELECT"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := checkGrants([]string{
				"GRANT USAGE ON *.* TO `roaguard_scan`@`%`",
				tc.grant,
			})
			if err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.want)
			}
		})
	}
}

func TestCheckGrantsRejectsMalformedAndEmpty(t *testing.T) {
	if err := checkGrants(nil); err == nil {
		t.Fatal("expected error for empty grant list")
	}
	bad := []string{
		"not a grant",
		"GRANT SELECT (`Host` ON `mysql`.`user` TO `roaguard_scan`@`%`",
		"GRANT SELECT ON `mysql`.`user`",
		"GRANT USAGE ON `mysql`.`db` TO `roaguard_scan`@`%`",
		"GRANT SELECT ON `mysql` TO `roaguard_scan`@`%`",
	}
	for _, line := range bad {
		if err := checkGrants([]string{line}); err == nil {
			t.Fatalf("expected error for malformed grant %q", line)
		}
	}
}
