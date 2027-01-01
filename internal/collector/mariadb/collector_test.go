// SPDX-License-Identifier: Apache-2.0

package mariadb

import (
	"context"
	"strings"
	"testing"

	"github.com/Roaphy/roaguard/internal/collector"
	"github.com/Roaphy/roaguard/internal/netguard"
	"github.com/Roaphy/roaguard/internal/secrets"
)

func testAllowlist(t *testing.T) *netguard.Allowlist {
	t.Helper()
	a := &netguard.Allowlist{SchemaVersion: 1, AllowedCIDRs: []string{"127.0.0.0/8"}, AllowedPorts: []int{3306}, AllowLoopback: true}
	if err := a.Compile(); err != nil {
		t.Fatal(err)
	}
	return a
}

func TestEngineAndWrongEngineGuard(t *testing.T) {
	c := New(testAllowlist(t), secrets.Resolver{})
	if c.Engine() != "mariadb" {
		t.Fatalf("Engine() = %q", c.Engine())
	}
	_, err := c.Connect(context.Background(), collector.TargetSpec{
		Name: "x", Engine: "mysql", Host: "127.0.0.1", Port: 3306,
		Auth: secrets.AuthSpec{Username: "u", PasswordEnv: "PW"},
	})
	if err == nil || !strings.Contains(err.Error(), "cannot scan engine") {
		t.Fatalf("expected engine guard error, got %v", err)
	}
}

func TestSessionGuardStatementsUseSeconds(t *testing.T) {
	// MariaDB max_statement_time is in SECONDS (unlike MySQL
	// max_execution_time in milliseconds): 5000ms must render as 5, not 5000.
	cases := []struct {
		ms   int
		lock int
		want []string
	}{
		{5000, 5, []string{"SET SESSION max_statement_time = 5", "SET SESSION lock_wait_timeout = 5"}},
		{1500, 3, []string{"SET SESSION max_statement_time = 1.5", "SET SESSION lock_wait_timeout = 3"}},
		{1, 1, []string{"SET SESSION max_statement_time = 0.001", "SET SESSION lock_wait_timeout = 1"}},
		{0, 0, []string{"SET SESSION max_statement_time = 0.001", "SET SESSION lock_wait_timeout = 0"}},
	}
	for _, tc := range cases {
		got := sessionGuardStatements(tc.ms, tc.lock)
		if len(got) != len(tc.want) {
			t.Fatalf("ms=%d: got %v, want %v", tc.ms, got, tc.want)
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Fatalf("ms=%d stmt %d: got %q, want %q", tc.ms, i, got[i], tc.want[i])
			}
		}
	}
}

func TestDetectFlavor(t *testing.T) {
	flavor, err := detectFlavor("MariaDB Server", "")
	if err != nil || flavor != "mariadb" {
		t.Fatalf("mariadb comment: %q err=%v", flavor, err)
	}
	if _, err := detectFlavor("MySQL Community Server", ""); err == nil {
		t.Fatal("MySQL comment accepted by MariaDB collector")
	}
}

func TestCheckGrantsMariaDB(t *testing.T) {
	good := []string{
		"GRANT USAGE ON *.* TO 'roaguard_scan'@'%' IDENTIFIED VIA mysql_native_password USING '$x'",
		"GRANT SELECT ON `mysql`.`user` TO 'roaguard_scan'@'%'",
		"GRANT SELECT ON `mysql`.`db` TO 'roaguard_scan'@'%'",
		"GRANT SELECT ON `roaguard_meta`.`v_accounts` TO 'roaguard_scan'@'%'",
	}
	if err := checkGrants(good); err != nil {
		t.Fatalf("documented MariaDB grants rejected: %v", err)
	}
	bad := [][]string{
		{"GRANT SELECT ON `mysql`.`global_priv` TO 'roaguard_scan'@'%'"},
		{"GRANT INSERT ON `mysql`.`user` TO 'roaguard_scan'@'%'"},
		{"GRANT SELECT ON *.* TO 'roaguard_scan'@'%'"},
		{"GRANT SELECT (authentication_string) ON `mysql`.`user` TO 'roaguard_scan'@'%'"},
		{"GRANT SELECT ON `mysql`.`user` TO 'roaguard_scan'@'%' WITH GRANT OPTION"},
	}
	for i, grants := range bad {
		if err := checkGrants(grants); err == nil {
			t.Fatalf("bad grant set %d accepted: %v", i, grants)
		}
	}
}
