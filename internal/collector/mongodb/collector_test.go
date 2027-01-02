// SPDX-License-Identifier: Apache-2.0

package mongodb

import (
	"context"
	"strings"
	"testing"

	"github.com/Roaphy/roaguard/internal/collector"
	"github.com/Roaphy/roaguard/internal/netguard"
	"github.com/Roaphy/roaguard/internal/secrets"

	"go.mongodb.org/mongo-driver/v2/bson"
)

func testAllowlist(t *testing.T) *netguard.Allowlist {
	t.Helper()
	a := &netguard.Allowlist{SchemaVersion: 1, AllowedCIDRs: []string{"127.0.0.0/8"}, AllowedPorts: []int{27017}, AllowLoopback: true}
	if err := a.Compile(); err != nil {
		t.Fatal(err)
	}
	return a
}

func TestEngineGuard(t *testing.T) {
	c := New(testAllowlist(t), secrets.Resolver{})
	if c.Engine() != "mongodb" {
		t.Fatalf("Engine() = %q", c.Engine())
	}
	_, err := c.Connect(context.Background(), collector.TargetSpec{
		Name: "x", Engine: "mysql", Host: "127.0.0.1", Port: 27017,
		Auth: secrets.AuthSpec{Username: "u", PasswordEnv: "PW"},
	})
	if err == nil || !strings.Contains(err.Error(), "cannot scan engine") {
		t.Fatalf("expected engine guard error, got %v", err)
	}
}

func TestEffectivePrivilegeViolation(t *testing.T) {
	clean := []bson.M{
		{"resource": bson.M{"cluster": true}, "actions": bson.A{"getParameter", "serverStatus", "viewUser"}},
		{"resource": bson.M{"db": "*", "collection": "*"}, "actions": bson.A{"viewUser"}},
	}
	if got := effectivePrivilegeViolation(clean); got != "" {
		t.Fatalf("clean privileges flagged: %q", got)
	}
	// Inherited read access (e.g. via readAnyDatabase or root) always
	// surfaces as the find action on some resource.
	inherited := []bson.M{
		{"resource": bson.M{"db": "app", "collection": ""}, "actions": bson.A{"find", "insert"}},
	}
	if got := effectivePrivilegeViolation(inherited); got != "find" {
		t.Fatalf("inherited find not detected: %q", got)
	}
	wildcard := []bson.M{{"resource": bson.M{"cluster": true}, "actions": bson.A{"*"}}}
	if got := effectivePrivilegeViolation(wildcard); got != "*" {
		t.Fatalf("wildcard action not detected: %q", got)
	}
}

func TestProjectUsersStripsCredentials(t *testing.T) {
	res := bson.M{"users": []any{
		bson.M{
			"user": "roaguard_scan", "db": "admin",
			"roles":       []any{bson.M{"role": "roaguardMonitor", "db": "admin"}},
			"mechanisms":  []any{"SCRAM-SHA-256"},
			"credentials": bson.M{"SCRAM-SHA-256": bson.M{"saltedPassword": "CANARY_SALTED", "storedKey": "CANARY_STORED"}},
			"customData":  bson.M{"note": "CANARY_CUSTOM"},
		},
	}}
	rows := projectUsers(res)
	if len(rows) != 1 {
		t.Fatalf("rows = %v", rows)
	}
	row := rows[0]
	if row["user"] != "roaguard_scan" || row["roles"] != "roaguardMonitor@admin" || row["mechanisms"] != "SCRAM-SHA-256" {
		t.Fatalf("projection wrong: %v", row)
	}
	for k := range row {
		if k == "credentials" || k == "customData" {
			t.Fatalf("credential field %q leaked into projection", k)
		}
	}
}

func TestDocListHandlesBsonD(t *testing.T) {
	// mongo-driver v2 may decode nested documents as bson.D (ordered)
	// rather than bson.M depending on the target type.
	res := bson.M{"users": []any{
		bson.D{{Key: "user", Value: "roaguard_scan"}, {Key: "db", Value: "admin"},
			{Key: "roles", Value: []any{bson.D{{Key: "role", Value: "roaguardMonitor"}, {Key: "db", Value: "admin"}}}}},
	}}
	rows := projectUsers(res)
	if len(rows) != 1 || rows[0]["roles"] != "roaguardMonitor@admin" {
		t.Fatalf("bson.D projection wrong: %v", rows)
	}
	if got := docList(res["users"]); len(got) != 1 || got[0]["user"] != "roaguard_scan" {
		t.Fatalf("docList bson.D: %v", got)
	}
	// Driver v2 decodes BSON arrays as named type bson.A, not []any.
	resA := bson.M{"users": bson.A{
		bson.D{{Key: "user", Value: "roaguard_scan"}, {Key: "db", Value: "admin"}},
	}}
	if got := docList(resA["users"]); len(got) != 1 || got[0]["user"] != "roaguard_scan" {
		t.Fatalf("docList bson.A: %v", got)
	}
	if got := stringList(bson.A{"SCRAM-SHA-256"}); len(got) != 1 || got[0] != "SCRAM-SHA-256" {
		t.Fatalf("stringList bson.A: %v", got)
	}
}

func TestProjectCmdLineOptsWhitelist(t *testing.T) {
	s := &session{version: "8.0.14"}
	res := bson.M{"parsedOptions": bson.M{
		"security": bson.M{
			"authorization":             "enabled",
			"enableLocalhostAuthBypass": true,
			"transitionToAuth":          false,
			"keyFile":                   "/etc/mongo-keyfile",
			"ldap":                      bson.M{"bindPassword": "CANARY_LDAP_PW"},
			"kmip":                      bson.M{"serverName": "kmip.example"},
		},
		"net": bson.M{"bindIp": "127.0.0.1", "tls": bson.M{"mode": "requireTLS"}},
	}}
	rows := s.projectCmdLineOpts(res, "")
	byName := map[string]any{}
	for _, r := range rows {
		byName[r["Variable_name"].(string)] = r["Value"]
	}
	blob := ""
	for k, v := range byName {
		blob += k + "=" + v.(string) + ";"
	}
	if strings.Contains(blob, "CANARY_LDAP_PW") || strings.Contains(blob, "bindPassword") || strings.Contains(blob, "/etc/mongo-keyfile") {
		t.Fatalf("secret config leaked into projection: %s", blob)
	}
	if byName["authorization"] != "enabled" || byName["tls_mode"] != "requireTLS" || byName["bind_ip"] != "127.0.0.1" || byName["enableLocalhostAuthBypass"] != "true" || byName["keyfile_configured"] != "true" {
		t.Fatalf("projection wrong: %s", blob)
	}
	parsedRes := bson.M{"parsed": bson.M{"security": bson.M{"authorization": "enabled"}, "net": bson.M{"tls": bson.M{"mode": "requireTLS"}}}}
	if got := s.projectCmdLineOpts(parsedRes, "authorization"); len(got) != 1 || got[0]["Value"] != "enabled" {
		t.Fatalf("parsed (8.0) authorization projection: %v", got)
	}
	boolRes := bson.M{"parsedOptions": bson.M{"security": bson.M{"authorization": true}}}
	if got := s.projectCmdLineOpts(boolRes, "authorization"); len(got) != 1 || got[0]["Value"] != "enabled" {
		t.Fatalf("boolean authorization projection: %v", got)
	}
	one := s.projectCmdLineOpts(res, "tls_mode")
	if len(one) != 1 || one[0]["Value"] != "requireTLS" {
		t.Fatalf("$select projection wrong: %v", one)
	}
}

func TestProjectGetParameter(t *testing.T) {
	s := &session{}
	res := bson.M{"authenticationMechanisms": []any{"SCRAM-SHA-256"}, "ok": float64(1)}
	rows := s.projectCommandResult("getParameter", res, "authenticationMechanisms")
	if len(rows) != 1 || rows[0]["Value"] != "SCRAM-SHA-256" {
		t.Fatalf("getParameter projection: %v", rows)
	}
	missing := s.projectCommandResult("getParameter", bson.M{"ok": float64(1)}, "javascriptEnabled")
	if len(missing) != 1 || missing[0]["Value"] != "" {
		t.Fatalf("missing parameter row: %v", missing)
	}
}
