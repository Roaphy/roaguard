// SPDX-License-Identifier: Apache-2.0

package inventory

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Roaphy/roaguard/internal/core"
	"github.com/Roaphy/roaguard/internal/secrets"
)

const validTargetsYAML = `schema_version: 1
targets:
  - name: db1
    engine: mysql
    flavor: percona
    host: db1.internal
    port: 3306
    database: app
    mode: full
    tls:
      ca_file: /etc/ssl/ca.pem
    auth:
      username: roaguard_scan
      password_env: ROAGUARD_DB1_PASSWORD
    param_overrides:
      max_connections: 500
    labels:
      env: prod
  - name: db2
    engine: mysql
    host: 127.0.0.1
    port: 3307
    tls:
      verify: false
    auth:
      username: roaguard_scan
      password_file: db2.pass
`

func TestParseTargetsYAMLValid(t *testing.T) {
	targets, err := ParseTargetsYAML([]byte(validTargetsYAML))
	if err != nil {
		t.Fatalf("ParseTargetsYAML: %v", err)
	}
	if len(targets) != 2 {
		t.Fatalf("targets = %d, want 2", len(targets))
	}
	first := targets[0]
	if first.Mode != core.ModeFull || first.Flavor != "percona" || first.Database != "app" {
		t.Fatalf("unexpected first target: %+v", first)
	}
	spec := first.TargetSpec()
	if !spec.TLSVerified || !spec.TLS.Verify || spec.TLS.InsecureSkipVerify {
		t.Fatalf("default TLS verification should be enabled: %+v", spec.TLS)
	}
	if spec.Auth.PasswordEnv != "ROAGUARD_DB1_PASSWORD" || spec.ParamOverrides["max_connections"] != 500 {
		t.Fatalf("unexpected target spec: %+v", spec)
	}
	second := targets[1].TargetSpec()
	if second.TLSVerified || second.TLS.Verify {
		t.Fatalf("verify:false should disable TLS verification: %+v", second.TLS)
	}
	if second.Mode != core.ModeDefault {
		t.Fatalf("default mode = %q, want default", second.Mode)
	}
}

func TestParseTargetsYAMLRejectsBadDocuments(t *testing.T) {
	tests := []struct {
		name string
		doc  string
		want string
	}{
		{
			name: "unknown field",
			doc:  strings.Replace(validTargetsYAML, "database: app", "database: app\n    bogus: true", 1),
			want: "field bogus not found",
		},
		{
			name: "multiple documents",
			doc:  validTargetsYAML + "\n---\n" + validTargetsYAML,
			want: "multiple YAML documents",
		},
		{
			name: "plaintext password",
			doc:  strings.Replace(validTargetsYAML, "password_env: ROAGUARD_DB1_PASSWORD", "password: canary-plaintext", 1),
			want: "plaintext password is not allowed",
		},
		{
			name: "duplicate target names",
			doc: `schema_version: 1
targets:
  - name: dup
    engine: mysql
    host: h1
    port: 3306
    auth: {username: u, password_env: P1}
  - name: dup
    engine: mysql
    host: h2
    port: 3306
    auth: {username: u, password_env: P2}
`,
			want: "duplicate target name",
		},
		{
			name: "invalid engine",
			doc:  strings.Replace(validTargetsYAML, "engine: mysql", "engine: oracle", 1),
			want: "unsupported engine",
		},
		{
			name: "invalid flavor for engine",
			doc:  strings.Replace(validTargetsYAML, "flavor: percona", "flavor: postgresql", 1),
			want: "not valid for engine",
		},
		{
			name: "bad port",
			doc:  strings.Replace(validTargetsYAML, "port: 3306", "port: 70000", 1),
			want: "port 70000 is out of range",
		},
		{
			name: "missing auth source",
			doc:  strings.Replace(validTargetsYAML, "      password_env: ROAGUARD_DB1_PASSWORD\n", "", 1),
			want: "exactly one of",
		},
		{
			name: "conflicting tls verify options",
			doc:  strings.Replace(validTargetsYAML, "verify: false", "verify: true\n      insecure_skip_verify: true", 1),
			want: "conflicts",
		},
		{
			name: "client cert without key",
			doc:  strings.Replace(validTargetsYAML, "ca_file: /etc/ssl/ca.pem", "ca_file: /etc/ssl/ca.pem\n      client_cert_file: /etc/ssl/client.pem", 1),
			want: "must be set together",
		},
		{
			name: "wrong schema version",
			doc:  strings.Replace(validTargetsYAML, "schema_version: 1", "schema_version: 2", 1),
			want: "unsupported targets schema_version",
		},
		{
			name: "empty targets",
			doc:  "schema_version: 1\ntargets: []\n",
			want: "at least one target",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseTargetsYAML([]byte(tc.doc))
			if err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
			if tc.want != "" && !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.want)
			}
			if tc.name == "plaintext password" && !errors.Is(err, secrets.ErrPlaintextNotAllowed) {
				t.Fatalf("error %v does not wrap ErrPlaintextNotAllowed", err)
			}
		})
	}
}

func TestParseAllowlistDocumentYAMLAndJSON(t *testing.T) {
	yamlDoc := `schema_version: 1
allowed_cidrs:
  - 127.0.0.0/8
allowed_ports:
  - 3306
allow_loopback: true
`
	a, err := ParseAllowlistDocument([]byte(yamlDoc))
	if err != nil {
		t.Fatalf("YAML allowlist: %v", err)
	}
	if _, err := a.CheckHost("127.0.0.1", 3306); err != nil {
		t.Fatalf("loopback target rejected: %v", err)
	}
	jsonDoc := `{"schema_version":1,"allowed_cidrs":["8.8.8.0/24"],"allowed_ports":[3306]}`
	if _, err := ParseAllowlistDocument([]byte(jsonDoc)); err != nil {
		t.Fatalf("JSON allowlist: %v", err)
	}

	badDocs := []struct {
		name string
		doc  string
	}{
		{name: "unknown field", doc: yamlDoc + "extra: true\n"},
		{name: "multiple docs", doc: yamlDoc + "---\n" + yamlDoc},
		{name: "hard-denied cidr", doc: "schema_version: 1\nallowed_cidrs: [169.254.0.0/16]\nallowed_ports: [3306]\n"},
	}
	for _, tc := range badDocs {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseAllowlistDocument([]byte(tc.doc)); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestLoadFiles(t *testing.T) {
	dir := t.TempDir()
	targetsPath := filepath.Join(dir, "targets.yaml")
	allowlistPath := filepath.Join(dir, "allowlist.yaml")
	if err := os.WriteFile(targetsPath, []byte(validTargetsYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(allowlistPath, []byte("schema_version: 1\nallowed_cidrs: [127.0.0.0/8]\nallowed_ports: [3306]\nallow_loopback: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTargetsFile(targetsPath); err != nil {
		t.Fatalf("LoadTargetsFile: %v", err)
	}
	if _, err := LoadAllowlistFile(allowlistPath); err != nil {
		t.Fatalf("LoadAllowlistFile: %v", err)
	}
	if _, err := LoadTargetsFile(filepath.Join(dir, "missing.yaml")); err == nil {
		t.Fatal("expected error for missing targets file")
	}
}

func TestHarnessInventoryFilesParse(t *testing.T) {
	base := filepath.Join("..", "..", "deploy", "mysql-harness")
	if _, err := LoadAllowlistFile(filepath.Join(base, "allowlist.yaml")); err != nil {
		t.Fatalf("harness allowlist: %v", err)
	}
	for _, name := range []string{"targets-hardened.yaml", "targets-weak.yaml"} {
		targets, err := LoadTargetsFile(filepath.Join(base, name))
		if err != nil {
			t.Fatalf("harness %s: %v", name, err)
		}
		if len(targets) != 6 {
			t.Fatalf("harness %s targets = %d, want 6", name, len(targets))
		}
		for _, target := range targets {
			if target.Engine != "mysql" || (target.Mode != core.ModeDefault && target.Mode != core.ModeFull) {
				t.Fatalf("harness %s target = %+v", name, target)
			}
		}
	}
	for _, name := range []string{"targets-mysql80-hardened.yaml", "targets-mysql80-weak.yaml"} {
		targets, err := LoadTargetsFile(filepath.Join(base, name))
		if err != nil {
			t.Fatalf("mysql80 harness %s: %v", name, err)
		}
		if len(targets) != 2 {
			t.Fatalf("mysql80 harness %s targets = %d, want 2", name, len(targets))
		}
		for _, target := range targets {
			if target.Engine != "mysql" || target.Flavor != "mysql" || (target.Mode != core.ModeDefault && target.Mode != core.ModeFull) {
				t.Fatalf("mysql80 harness %s target = %+v", name, target)
			}
		}
	}
	pgBase := filepath.Join("..", "..", "deploy", "postgresql-harness")
	if _, err := LoadAllowlistFile(filepath.Join(pgBase, "allowlist.yaml")); err != nil {
		t.Fatalf("postgresql harness allowlist: %v", err)
	}
	for _, name := range []string{"targets-hardened.yaml", "targets-weak.yaml"} {
		targets, err := LoadTargetsFile(filepath.Join(pgBase, name))
		if err != nil {
			t.Fatalf("postgresql harness %s: %v", name, err)
		}
		if len(targets) != 6 {
			t.Fatalf("postgresql harness %s targets = %d, want 6", name, len(targets))
		}
		for _, target := range targets {
			if target.Engine != "postgresql" || (target.Mode != core.ModeDefault && target.Mode != core.ModeFull) {
				t.Fatalf("postgresql harness %s target = %+v", name, target)
			}
		}
	}
}
