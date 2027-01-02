// SPDX-License-Identifier: Apache-2.0

package sentinel

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Roaphy/roaguard/internal/collector"
	"github.com/Roaphy/roaguard/internal/netguard"
	"github.com/Roaphy/roaguard/internal/secrets"

	goredis "github.com/redis/go-redis/v9"
)

func testAllowlist(t *testing.T) *netguard.Allowlist {
	t.Helper()
	a := &netguard.Allowlist{SchemaVersion: 1, AllowedCIDRs: []string{"127.0.0.0/8"}, AllowedPorts: []int{26379}, AllowLoopback: true}
	if err := a.Compile(); err != nil {
		t.Fatal(err)
	}
	return a
}

func TestEngineGuard(t *testing.T) {
	if NewSentinel(testAllowlist(t), secrets.Resolver{}).Engine() != "sentinel" {
		t.Fatal("NewSentinel engine mismatch")
	}
	c := NewSentinel(testAllowlist(t), secrets.Resolver{})
	_, err := c.Connect(context.Background(), collector.TargetSpec{
		Name: "x", Engine: "redis", Host: "127.0.0.1", Port: 26379,
		Auth: secrets.AuthSpec{Username: "u", PasswordEnv: "PW"},
	})
	if err == nil || !strings.Contains(err.Error(), "cannot scan engine") {
		t.Fatalf("expected engine guard error, got %v", err)
	}
}

func TestDefaultPort(t *testing.T) {
	if DefaultPort != 26379 {
		t.Fatalf("sentinel default port = %d, want 26379", DefaultPort)
	}
}

func TestParseACLEntryRestrictedSentinelScanner(t *testing.T) {
	line := "user roaguard_scan on #abc123hash +ping +hello +info +config|get +acl|list +acl|getuser +acl|whoami +sentinel|masters +sentinel|master +sentinel|replicas +sentinel|get-master-addr-by-name resetkeys -@all"
	e := parseACLEntry(line)
	if e.User != "roaguard_scan" || !e.On || e.NoPass || !e.HasPassword || e.KeyPatterns != 0 || e.DangerousGrants {
		t.Fatalf("restricted entry misparsed: %+v", e)
	}
	for _, cmd := range e.Commands {
		if !allowedScannerCommand(cmd, e.DeniedCommands, false) {
			t.Fatalf("scanner command %q not in allowlist", cmd)
		}
	}
	// sentinel|config: rejected in default mode, permitted only as the
	// full-mode admin-tier exception or with the paired denial.
	if allowedScannerCommand("sentinel|config", nil, false) {
		t.Fatal("sentinel|config wrongly allowed in default mode")
	}
	if !allowedScannerCommand("sentinel|config", nil, true) {
		t.Fatal("sentinel|config should be allowed in full mode")
	}
	if !allowedScannerCommand("sentinel|config", []string{"sentinel|config|set"}, false) {
		t.Fatal("sentinel|config with paired denial should be allowed")
	}
	if row := e.row(); row["has_password"] != "true" || row["dangerous_grants"] != "false" || row["key_patterns"] != "0" {
		t.Fatalf("row projection wrong: %v", row)
	}
}

func TestParseACLEntryDangerousSentinelGrants(t *testing.T) {
	for _, line := range []string{
		"user bad on nopass ~* +@all",
		"user bad on >secret1234 +ping +sentinel",
		"user bad on >secret1234 +ping +sentinel|set",
		"user bad on >secret1234 +ping +sentinel|config",
		"user bad on >secret1234 +ping +sentinel|failover",
		"user bad on >secret1234 +ping +sentinel|reset",
		"user bad on >secret1234 +ping +sentinel|monitor",
		"user bad on >secret1234 +ping +sentinel|remove",
		"user bad on >secret1234 +ping +sentinel|flushconfig",
	} {
		e := parseACLEntry(line)
		if !e.DangerousGrants {
			t.Fatalf("dangerous grants not detected in %q: %+v", line, e)
		}
		// SelfCheck must also reject every one of these users.
		for _, cmd := range e.Commands {
			if cmd == "ping" {
				continue
			}
			if allowedScannerCommand(cmd, e.DeniedCommands, false) {
				t.Fatalf("dangerous command %q wrongly allowed (line %q)", cmd, line)
			}
		}
	}
}

func TestParseACLGetUserDiscardsHashes(t *testing.T) {
	raw := &goredis.ACLUser{
		Flags:     []string{"on"},
		Passwords: []string{"#deadbeefcafe"},
		ACLSelector: goredis.ACLSelector{
			Commands: "+ping +info +sentinel|masters +sentinel|config|get",
			Keys:     "",
		},
	}
	e := parseACLGetUser("roaguard_scan", raw)
	if !e.On || !e.HasPassword || e.KeyPatterns != 0 || e.DangerousGrants {
		t.Fatalf("getuser entry misparsed: %+v", e)
	}
}

func TestProjectConfigValue(t *testing.T) {
	cases := map[string]string{
		"sentinel-pass":     "set",
		"sentinel-user":     "set",
		"resolve-hostnames": "yes",
		"requirepass":       "set",
	}
	if got := projectConfigValue("sentinel-pass", "s3cret"); got != cases["sentinel-pass"] {
		t.Fatalf("sentinel-pass set: got %q", got)
	}
	if got := projectConfigValue("sentinel-pass", ""); got != "unset" {
		t.Fatalf("sentinel-pass unset: got %q", got)
	}
	if got := projectConfigValue("sentinel-user", "roaguard_sentinel"); got != "set" {
		t.Fatalf("sentinel-user set: got %q", got)
	}
	if got := projectConfigValue("resolve-hostnames", "yes"); got != "yes" {
		t.Fatalf("resolve-hostnames passthrough: got %q", got)
	}
	if got := projectConfigValue("requirepass", "s3cret"); got != "set" {
		t.Fatalf("requirepass set: got %q", got)
	}
	if got := projectConfigValue("tls-protocols", ""); got != "TLSv1.0,TLSv1.1,TLSv1.2,TLSv1.3" {
		t.Fatalf("tls-protocols empty normalization: got %q", got)
	}
}

func TestProjectMasterRedactsAuth(t *testing.T) {
	fields := map[string]interface{}{
		"name":                "mymaster",
		"ip":                  "127.0.0.1",
		"port":                int64(6391),
		"num-slaves":          int64(1),
		"num-other-sentinels": int64(0),
		"flags":               "master",
		"auth-pass":           "topsecretval",
		"auth-user":           "sentinelops",
		"runid":               "shouldbedropped",
	}
	row := projectMaster(fields)
	if row["auth_pass_set"] != "true" || row["auth_user_set"] != "true" {
		t.Fatalf("auth set booleans wrong: %v", row)
	}
	if row["name"] != "mymaster" || row["port"] != "6391" || row["num-slaves"] != "1" {
		t.Fatalf("master row wrong: %v", row)
	}
	for k, v := range row {
		if s, ok := v.(string); ok && (s == "topsecretval" || s == "sentinelops" || s == "shouldbedropped") {
			t.Fatalf("secret value leaked in row[%s]=%q", k, s)
		}
	}
	unset := projectMaster(map[string]interface{}{"name": "m", "auth-pass": ""})
	if unset["auth_pass_set"] != "false" || unset["auth_user_set"] != "false" {
		t.Fatalf("unset auth booleans wrong: %v", unset)
	}
}

func TestTLSHint(t *testing.T) {
	if got := tlsHint(nil); got != "" {
		t.Fatalf("nil error hint = %q, want empty", got)
	}
	if got := tlsHint(errEOF{}); !strings.Contains(got, "TLS/plaintext mismatch") {
		t.Fatalf("eof hint missing: %q", got)
	}
}

// TestFetchRejectsWildcardAndWriteStatements proves the Fetch allowlist
// executes SENTINEL CONFIG GET per-parameter only (never "*") and never
// executes write subcommands. Validation happens before any network I/O,
// so a nil client is safe here.
func TestFetchRejectsWildcardAndWriteStatements(t *testing.T) {
	s := &session{}
	for _, args := range [][]string{
		{"SENTINEL", "CONFIG", "GET", "*"},
		{"SENTINEL", "CONFIG", "GET", "requirepass"},
		{"SENTINEL", "CONFIG", "SET", "resolve-hostnames", "yes"},
		{"SENTINEL", "SET", "mymaster", "parallel-syncs", "1"},
		{"SENTINEL", "FAILOVER", "mymaster"},
		{"SENTINEL", "RESET", "*"},
		{"SENTINEL", "MONITOR", "mymaster", "127.0.0.1", "6391", "1"},
		{"SENTINEL", "REMOVE", "mymaster"},
		{"SENTINEL", "FLUSHCONFIG"},
		{"CONFIG", "GET", "*"},
		{"CONFIG", "SET", "protected-mode", "no"},
	} {
		raw, err := json.Marshal(args)
		if err != nil {
			t.Fatal(err)
		}
		res := s.Fetch(context.Background(), collector.StatementRef{SQL: string(raw)})
		if res.Err == nil {
			t.Fatalf("statement %v executed (rows=%v), want rejection", args, res.Rows)
		}
	}
}

func TestFlattenPairsRESP3MapShape(t *testing.T) {
	// RESP3 (go-redis Protocol 3) decodes SENTINEL replies as maps rather
	// than flat pair arrays; both shapes must project identically.
	m, ok := flattenPairs(map[interface{}]interface{}{"name": "mymaster", "auth-pass": "x", "port": int64(6391)})
	if !ok {
		t.Fatal("RESP3 map shape rejected")
	}
	row := projectMaster(m)
	if row["name"] != "mymaster" || row["auth_pass_set"] != "true" || row["port"] != "6391" {
		t.Fatalf("RESP3 master projection wrong: %v", row)
	}
}

type errEOF struct{}

func (errEOF) Error() string { return "ping: EOF" }
