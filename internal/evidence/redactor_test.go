// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSanitizeRowsStripsSensitiveColumnsEvenWhenAllowlisted(t *testing.T) {
	r := NewRedactor()
	rows := []map[string]any{
		{
			"account":               "app@%",
			"authentication_string": "$A$005$CANARY_MYSQL_HASH",
			"rolpassword":           "SCRAM-SHA-256$4096:CANARY_PG_HASH",
			"password":              "CANARY_PLAINTEXT_PW",
			"primary_conninfo":      "host=db user=repl password=CANARY_DSN sslmode=require",
			"api_token":             "CANARY_API_TOKEN",
			"private_key":           "-----BEGIN PRIVATE KEY-----\nCANARY\n-----END PRIVATE KEY-----",
			"unlisted_extra":        "should-drop",
			"is_empty_auth":         false,
			"has_password":          true,
			"password_encryption":   "scram-sha-256",
			"ssl_key_file":          "/etc/ssl/private/server.key",
		},
	}
	allowed := []string{
		"account",
		"authentication_string",
		"rolpassword",
		"password",
		"primary_conninfo",
		"api_token",
		"private_key",
		"is_empty_auth",
		"has_password",
		"password_encryption",
		"ssl_key_file",
	}
	res := r.SanitizeRows(rows, allowed)
	if len(res.Rows) != 1 {
		t.Fatalf("len(Rows) = %d, want 1", len(res.Rows))
	}
	got := res.Rows[0]
	for _, banned := range []string{"authentication_string", "rolpassword", "password", "primary_conninfo", "api_token", "private_key", "unlisted_extra"} {
		if _, exists := got[banned]; exists {
			t.Fatalf("sensitive or unlisted column %q leaked into sanitized row: %#v", banned, got)
		}
	}
	for _, safe := range []string{"account", "is_empty_auth", "has_password", "password_encryption", "ssl_key_file"} {
		if _, exists := got[safe]; !exists {
			t.Fatalf("expected safe metadata column %q to survive: %#v", safe, got)
		}
	}
	if len(ContainsSensitiveColumn(res.Rows)) != 0 {
		t.Fatalf("ContainsSensitiveColumn reported leftovers: %v", ContainsSensitiveColumn(res.Rows))
	}
	blob, err := json.Marshal(res.Rows)
	if err != nil {
		t.Fatal(err)
	}
	for _, canary := range []string{"CANARY_MYSQL_HASH", "CANARY_PG_HASH", "CANARY_PLAINTEXT_PW", "CANARY_DSN", "CANARY_API_TOKEN", "should-drop"} {
		if strings.Contains(string(blob), canary) {
			t.Fatalf("canary %q leaked into JSON: %s", canary, string(blob))
		}
	}
}

func TestSanitizeRowsStripsMariaDBPrivAndProxySQLCredentials(t *testing.T) {
	r := NewRedactor()
	rows := []map[string]any{
		{
			"account":                 "app@%",
			"Priv":                    `{"plugin":"mysql_native_password","authentication_string":"CANARY_PRIV_JSON"}`,
			"priv":                    "CANARY_PRIV",
			"global_priv":             "CANARY_GLOBAL_PRIV",
			"admin-admin_credentials": "admin:CANARY_ADMIN_PW",
			"admin-stats_credentials": "stats:CANARY_STATS_PW",
			"mysql-monitor_password":  "CANARY_MONITOR_PW",
			"variable_name":           "admin-admin_credentials",
			"variable_value":          "admin:CANARY_ADMIN_PW",
			"is_empty_auth":           true,
		},
	}
	allowed := []string{
		"account", "Priv", "priv", "global_priv",
		"admin-admin_credentials", "admin-stats_credentials", "mysql-monitor_password",
		"variable_name", "variable_value", "is_empty_auth",
	}
	res := r.SanitizeRows(rows, allowed)
	got := res.Rows[0]
	// Case-insensitive column denial: MariaDB returns the JSON column as "Priv".
	for _, banned := range []string{"Priv", "priv", "global_priv", "admin-admin_credentials", "admin-stats_credentials", "mysql-monitor_password"} {
		if _, exists := got[banned]; exists {
			t.Fatalf("sensitive column %q leaked: %#v", banned, got)
		}
	}
	blob, err := json.Marshal(res.Rows)
	if err != nil {
		t.Fatal(err)
	}
	for _, canary := range []string{"CANARY_PRIV_JSON", "CANARY_PRIV", "CANARY_GLOBAL_PRIV", "CANARY_ADMIN_PW", "CANARY_STATS_PW", "CANARY_MONITOR_PW"} {
		if strings.Contains(string(blob), canary) {
			t.Fatalf("canary %q leaked into JSON: %s", canary, blob)
		}
	}
	if _, exists := got["is_empty_auth"]; !exists {
		t.Fatalf("safe boolean metadata must survive: %#v", got)
	}
}

func TestSanitizeRowsStripsMongoAndRedisSecrets(t *testing.T) {
	r := NewRedactor()
	rows := []map[string]any{
		{
			"user":           "app",
			"credentials":    map[string]any{"SCRAM-SHA-256": map[string]any{"saltedPassword": "CANARY_SALTED", "storedKey": "CANARY_STORED"}},
			"saltedPassword": "CANARY_SALTED_PW",
			"storedKey":      "CANARY_STORED_KEY",
			"serverKey":      "CANARY_SERVER_KEY",
			"customData":     map[string]any{"note": "CANARY_CUSTOM"},
			"requirepass":    "CANARY_REQUIREPASS",
			"masterauth":     "CANARY_MASTERAUTH",
			"variable_name":  "masterauth",
			"variable_value": "CANARY_MASTERAUTH",
			"mechanisms":     "SCRAM-SHA-256",
			"has_password":   true,
		},
	}
	allowed := []string{
		"user", "credentials", "saltedPassword", "storedKey", "serverKey", "customData",
		"requirepass", "masterauth", "variable_name", "variable_value", "mechanisms", "has_password",
	}
	res := r.SanitizeRows(rows, allowed)
	got := res.Rows[0]
	for _, banned := range []string{"credentials", "saltedPassword", "storedKey", "serverKey", "customData", "requirepass", "masterauth"} {
		if _, exists := got[banned]; exists {
			t.Fatalf("sensitive column %q leaked: %#v", banned, got)
		}
	}
	blob, err := json.Marshal(res.Rows)
	if err != nil {
		t.Fatal(err)
	}
	for _, canary := range []string{"CANARY_SALTED", "CANARY_STORED", "CANARY_SERVER_KEY", "CANARY_CUSTOM", "CANARY_REQUIREPASS", "CANARY_MASTERAUTH"} {
		if strings.Contains(string(blob), canary) {
			t.Fatalf("canary %q leaked into JSON: %s", canary, blob)
		}
	}
	if _, exists := got["mechanisms"]; !exists {
		t.Fatalf("safe mechanism metadata must survive: %#v", got)
	}
}

func TestSanitizeRowsStripsSentinelSecrets(t *testing.T) {
	r := NewRedactor()
	rows := []map[string]any{
		{
			"variable_name":  "sentinel-pass",
			"value":          "CANARY_SENTINEL_PASS",
			"Variable_name":  "sentinel-pass",
			"Value":          "CANARY_SENTINEL_PASS",
			"auth-pass":      "CANARY_AUTH_PASS",
			"auth_pass_set":  "true",
			"sentinel-user":  "unset",
			"has_password":   true,
			"nopass_enabled": "false",
		},
	}
	allowed := []string{"variable_name", "value", "Variable_name", "Value", "auth-pass", "auth_pass_set", "sentinel-user", "has_password", "nopass_enabled"}
	res := r.SanitizeRows(rows, allowed)
	got := res.Rows[0]
	// Denylist columns are stripped even though allowlisted, and the
	// value cell of a sentinel-pass row never survives (defense in depth
	// behind the collector's set/unset projection).
	if _, exists := got["auth-pass"]; exists {
		t.Fatalf("auth-pass column leaked: %#v", got)
	}
	if v, exists := got["Value"]; exists && v == "CANARY_SENTINEL_PASS" {
		t.Fatalf("sentinel-pass value leaked: %#v", got)
	}
	if v, exists := got["value"]; exists && v == "CANARY_SENTINEL_PASS" {
		t.Fatalf("sentinel-pass value leaked (lowercase value): %#v", got)
	}
	// Projected booleans and safe metadata survive.
	if got["auth_pass_set"] != "true" || got["has_password"] != true {
		t.Fatalf("projected booleans must survive: %#v", got)
	}
	if !IsSensitiveColumn("sentinel-pass") || !IsSensitiveColumn("auth-pass") {
		t.Fatal("sentinel-pass/auth-pass must be classified sensitive")
	}
	if IsSensitiveColumn("auth_pass_set") {
		t.Fatal("auth_pass_set projection must not be classified sensitive")
	}
	blob, err := json.Marshal(res.Rows)
	if err != nil {
		t.Fatal(err)
	}
	for _, canary := range []string{"CANARY_SENTINEL_PASS", "CANARY_AUTH_PASS"} {
		if strings.Contains(string(blob), canary) {
			t.Fatalf("canary %q leaked into JSON: %s", canary, blob)
		}
	}
}

func TestRedactValuePatterns(t *testing.T) {
	r := NewRedactor()
	tests := []struct {
		name   string
		input  string
		canary string
	}{
		{name: "pg scram", input: "SCRAM-SHA-256$4096:YWJjZGVm$xyz123", canary: "YWJjZGVm"},
		{name: "pg md5", input: "md50123456789abcdef0123456789abcdef", canary: "0123456789abcdef0123456789abcdef"},
		{name: "mysql caching_sha2", input: "$A$005$saltvaluehashvalue", canary: "saltvaluehashvalue"},
		{name: "mysql sha256_password", input: "$5$salt$hashedbody", canary: "hashedbody"},
		{name: "mysql native hash", input: "*6BB4837EB74329105EE4568DDA7DC67ED2CA2AD9", canary: "6BB4837EB74329105EE4568DDA7DC67ED2CA2AD9"},
		{name: "pem block", input: "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAK\n-----END RSA PRIVATE KEY-----", canary: "MIIEowIBAAK"},
		{name: "uri creds", input: "postgres://scanner:SUPERSECRET@db.internal:5432/postgres", canary: "SUPERSECRET"},
		{name: "inline dsn password", input: "host=db sslmode=require password='TOPSECRETVALUE'", canary: "TOPSECRETVALUE"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := r.SanitizeRows([]map[string]any{{"note": tc.input}}, []string{"note"})
			got, ok := res.Rows[0]["note"].(string)
			if !ok {
				t.Fatalf("expected string value, got %T", res.Rows[0]["note"])
			}
			if strings.Contains(got, tc.canary) {
				t.Fatalf("canary %q leaked: %q", tc.canary, got)
			}
			if !strings.Contains(got, RedactedValue) {
				t.Fatalf("expected %s marker in %q", RedactedValue, got)
			}
		})
	}
}

func TestSanitizeCapsTruncateSafely(t *testing.T) {
	r := Redactor{MaxRows: 2, MaxFieldBytes: 8, MaxTotalBytes: 64}
	rows := []map[string]any{
		{"account": "abcdefghijklmnop"},
		{"account": "second"},
		{"account": "third"},
	}
	res := r.SanitizeRows(rows, []string{"account"})
	if !res.Truncated {
		t.Fatal("expected Truncated=true")
	}
	if len(res.Rows) > 2 {
		t.Fatalf("len(Rows) = %d, want <= 2", len(res.Rows))
	}
	if got := res.Rows[0]["account"].(string); len(got) > 8 {
		t.Fatalf("field length = %d, want <= 8 (%q)", len(got), got)
	}
}
