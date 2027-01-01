// SPDX-License-Identifier: Apache-2.0

package proxysql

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
	a := &netguard.Allowlist{SchemaVersion: 1, AllowedCIDRs: []string{"127.0.0.0/8"}, AllowedPorts: []int{6032}, AllowLoopback: true}
	if err := a.Compile(); err != nil {
		t.Fatal(err)
	}
	return a
}

func TestEngineAndWrongEngineGuard(t *testing.T) {
	c := New(testAllowlist(t), secrets.Resolver{})
	if c.Engine() != "proxysql" {
		t.Fatalf("Engine() = %q", c.Engine())
	}
	_, err := c.Connect(context.Background(), collector.TargetSpec{
		Name: "x", Engine: "mysql", Host: "127.0.0.1", Port: 6032,
		Auth: secrets.AuthSpec{Username: "u", PasswordEnv: "PW"},
	})
	if err == nil || !strings.Contains(err.Error(), "cannot scan engine") {
		t.Fatalf("expected engine guard error, got %v", err)
	}
}

func TestQueryRejectsNonSelect(t *testing.T) {
	s := &session{queryTimeout: 1000000000, maxRows: 10}
	for _, sqlText := range []string{
		"UPDATE main.global_variables SET variable_value='x'",
		"LOAD ADMIN VARIABLES TO RUNTIME",
		"SAVE MYSQL USERS TO DISK",
		"SET SESSION max_execution_time = 1000",
		"START TRANSACTION READ ONLY",
		"DELETE FROM main.mysql_users",
	} {
		if _, _, err := s.query(context.Background(), sqlText, 0); err == nil {
			t.Fatalf("non-SELECT %q accepted", sqlText)
		}
	}
}

func TestIsFactoryDefaultOwnCredential(t *testing.T) {
	if !isFactoryDefaultOwnCredential("admin", "admin") {
		t.Fatal("admin:admin must be rejected as the scanner's own credential")
	}
	// A dedicated scanner admin entry is not the factory default, even when
	// admin:admin remains in the credential list (RG-PX-AUTH-001 reports
	// that residual entry as FAIL; the scan itself may proceed).
	if isFactoryDefaultOwnCredential("roaguard_admin", "harness-admin-weak") {
		t.Fatal("dedicated scanner admin entry must not be rejected")
	}
	if isFactoryDefaultOwnCredential("admin", "not-default") {
		t.Fatal("admin with a changed password must not be rejected")
	}
	if isFactoryDefaultOwnCredential("roaguard_admin", "admin") {
		t.Fatal("non-admin user with password admin is not the factory admin credential")
	}
}

func TestClassifyQueryError(t *testing.T) {
	if got := classifyQueryError(context.Background(), errString("no such table: main.foo")); got != "unknown_variable" {
		t.Fatalf("no such table class = %q", got)
	}
	if got := classifyQueryError(context.Background(), errString("permission denied for user")); got != "permission_denied" {
		t.Fatalf("permission class = %q", got)
	}
}

type errString string

func (e errString) Error() string { return string(e) }
