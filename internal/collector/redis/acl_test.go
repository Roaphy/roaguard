// SPDX-License-Identifier: Apache-2.0

package redis

import (
	"context"
	"strings"
	"testing"

	"github.com/Roaphy/roaguard/internal/collector"
	"github.com/Roaphy/roaguard/internal/netguard"
	"github.com/Roaphy/roaguard/internal/secrets"

	goredis "github.com/redis/go-redis/v9"
)

func testAllowlist(t *testing.T) *netguard.Allowlist {
	t.Helper()
	a := &netguard.Allowlist{SchemaVersion: 1, AllowedCIDRs: []string{"127.0.0.0/8"}, AllowedPorts: []int{6379, 6390}, AllowLoopback: true}
	if err := a.Compile(); err != nil {
		t.Fatal(err)
	}
	return a
}

func TestEngineGuard(t *testing.T) {
	if NewRedis(testAllowlist(t), secrets.Resolver{}).Engine() != "redis" {
		t.Fatal("NewRedis engine mismatch")
	}
	if NewValkey(testAllowlist(t), secrets.Resolver{}).Engine() != "valkey" {
		t.Fatal("NewValkey engine mismatch")
	}
	c := NewRedis(testAllowlist(t), secrets.Resolver{})
	_, err := c.Connect(context.Background(), collector.TargetSpec{
		Name: "x", Engine: "valkey", Host: "127.0.0.1", Port: 6379,
		Auth: secrets.AuthSpec{Username: "u", PasswordEnv: "PW"},
	})
	if err == nil || !strings.Contains(err.Error(), "cannot scan engine") {
		t.Fatalf("expected engine guard error, got %v", err)
	}
}

func TestParseACLEntryRestrictedUser(t *testing.T) {
	line := "user roaguard_scan on #abc123hash +ping +hello +info +config|get +acl|list +acl|getuser +acl|whoami resetkeys -@all"
	e := parseACLEntry(line)
	if e.User != "roaguard_scan" || !e.On || e.NoPass || !e.HasPassword || e.KeyPatterns != 0 || e.DangerousGrants {
		t.Fatalf("restricted entry misparsed: %+v", e)
	}
	for _, cmd := range e.Commands {
		if !allowedScannerCommand(cmd) {
			t.Fatalf("scanner command %q not in allowlist", cmd)
		}
	}
	row := e.row()
	if row["has_password"] != "true" || row["dangerous_grants"] != "false" || row["key_patterns"] != "0" {
		t.Fatalf("row projection wrong: %v", row)
	}
}

func TestParseACLEntryDefaultNopass(t *testing.T) {
	e := parseACLEntry("user default on nopass ~* +@all")
	if !e.On || !e.NoPass || e.HasPassword || e.KeyPatterns != 1 || !e.DangerousGrants {
		t.Fatalf("default nopass entry misparsed: %+v", e)
	}
	if e.row()["nopass_enabled"] != "true" {
		t.Fatalf("nopass_enabled must be true: %v", e.row())
	}
}

func TestParseACLGetUserDiscardsHashes(t *testing.T) {
	raw := &goredis.ACLUser{
		Flags:     []string{"on"},
		Passwords: []string{"#deadbeefcafe"},
		ACLSelector: goredis.ACLSelector{
			Commands: "+ping +info +config|get",
			Keys:     "",
		},
	}
	e := parseACLGetUser("roaguard_scan", raw)
	if !e.On || !e.HasPassword || e.KeyPatterns != 0 || e.DangerousGrants {
		t.Fatalf("getuser entry misparsed: %+v", e)
	}
}

func TestProjectConfigValue(t *testing.T) {
	if got := projectConfigValue("requirepass", "s3cret"); got != "set" {
		t.Fatalf("requirepass set: got %q", got)
	}
	if got := projectConfigValue("requirepass", ""); got != "unset" {
		t.Fatalf("requirepass unset: got %q", got)
	}
	if got := projectConfigValue("masterauth", "s3cret"); got != "set" {
		t.Fatalf("masterauth set: got %q", got)
	}
	if got := projectConfigValue("tls-protocols", ""); got != "TLSv1.0 TLSv1.1 TLSv1.2 TLSv1.3" {
		t.Fatalf("tls-protocols empty normalization: got %q", got)
	}
	if got := projectConfigValue("protected-mode", "yes"); got != "yes" {
		t.Fatalf("protected-mode passthrough: got %q", got)
	}
}
