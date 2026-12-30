// SPDX-License-Identifier: Apache-2.0

package checks

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

const validCheckYAML = `
- id: RG-TEST-YAML-001
  title: Sample YAML check
  engine: mysql
  version_range: ">=8.0.0"
  severity: high
  domain: tls
  query:
    type: variable
    statements:
      - id: var
        mode: any
        requires: []
        sql: "SHOW VARIABLES LIKE 'require_secure_transport'"
    projection: [Variable_name, Value]
  expected:
    eq: "ON"
  rationale: "Sample rationale text is long enough."
  remediation: "Sample remediation text is long enough."
  evidence: [Variable_name, Value]
  benchmark_ref: "CIS-SAMPLE"
  references:
    - "https://dev.mysql.com/doc/refman/8.4/en/server-system-variables.html"
  verified:
    status: verified
    source: "unit test"
    checked: "2026-12-29"
`

func TestLoadBuiltinChecks(t *testing.T) {
	reg, err := LoadBuiltin()
	if err != nil {
		t.Fatalf("LoadBuiltin: %v", err)
	}
	for _, id := range []string{"RG-MY-TLS-001", "RG-MY-NET-002"} {
		chk, ok := reg.Get(id)
		if !ok {
			t.Fatalf("built-in check %s missing", id)
		}
		if chk.Engine != "mysql" || chk.Query == nil || len(chk.Query.Statements) != 1 {
			t.Fatalf("unexpected built-in check %s: %+v", id, chk)
		}
		if chk.Verified.Status != "verified" {
			t.Fatalf("check %s verification status = %q", id, chk.Verified.Status)
		}
	}
	for _, id := range []string{"RG-PG-TLS-001", "RG-PG-AUTH-001", "RG-PG-AUTH-004"} {
		chk, ok := reg.Get(id)
		if !ok {
			t.Fatalf("built-in check %s missing", id)
		}
		if chk.Engine != "postgresql" || chk.Query == nil || len(chk.Query.Statements) != 1 {
			t.Fatalf("unexpected built-in check %s: %+v", id, chk)
		}
		if chk.Verified.Status != "verified" {
			t.Fatalf("check %s verification status = %q", id, chk.Verified.Status)
		}
	}
}

func TestLoadYAMLBytesStrict(t *testing.T) {
	reg, err := LoadYAMLBytes([]byte(validCheckYAML))
	if err != nil {
		t.Fatalf("LoadYAMLBytes: %v", err)
	}
	chk, ok := reg.Get("RG-TEST-YAML-001")
	if !ok {
		t.Fatal("decoded check missing")
	}
	if len(chk.BenchmarkRef) != 1 || chk.BenchmarkRef[0] != "CIS-SAMPLE" {
		t.Fatalf("benchmark_ref = %v, want [CIS-SAMPLE]", chk.BenchmarkRef)
	}
	if got := chk.Expected["eq"]; got != "ON" {
		t.Fatalf("expected.eq = %#v, want ON", got)
	}

	badCases := []struct {
		name string
		yaml string
		want string
	}{
		{
			name: "unknown field",
			yaml: strings.Replace(validCheckYAML, "  title: Sample YAML check", "  title: Sample YAML check\n  unexpected_field: true", 1),
			want: "unexpected_field",
		},
		{
			name: "malformed yaml",
			yaml: "id: [unclosed",
			want: "decode checks YAML",
		},
		{
			name: "multiple documents",
			yaml: validCheckYAML + "\n---\n" + validCheckYAML,
			want: "multiple YAML documents",
		},
		{
			name: "empty document",
			yaml: "",
			want: "empty",
		},
		{
			name: "invalid check rejected",
			yaml: strings.Replace(validCheckYAML, "  references:\n    - \"https://dev.mysql.com/doc/refman/8.4/en/server-system-variables.html\"\n", "", 1),
			want: "references",
		},
		{
			name: "benchmark ref list",
			yaml: strings.Replace(validCheckYAML, `benchmark_ref: "CIS-SAMPLE"`, "benchmark_ref: [CIS-A, CIS-B]", 1),
			want: "",
		},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			_, loadErr := LoadYAMLBytes([]byte(tc.yaml))
			if tc.want == "" {
				if loadErr != nil {
					t.Fatalf("unexpected error: %v", loadErr)
				}
				return
			}
			if loadErr == nil {
				t.Fatalf("expected error containing %q", tc.want)
			}
			if !strings.Contains(loadErr.Error(), tc.want) {
				t.Fatalf("error = %v, want substring %q", loadErr, tc.want)
			}
		})
	}
}

func TestLoadCustomYAMLGateAndFile(t *testing.T) {
	if _, err := LoadCustomYAMLBytes([]byte(validCheckYAML), LoadOptions{}); !errors.Is(err, ErrCustomChecksDisabled) {
		t.Fatalf("custom YAML without opt-in: got %v, want ErrCustomChecksDisabled", err)
	}
	reg, err := LoadCustomYAMLBytes([]byte(validCheckYAML), LoadOptions{AllowCustomChecks: true})
	if err != nil {
		t.Fatalf("custom YAML with opt-in: %v", err)
	}
	if _, ok := reg.Get("RG-TEST-YAML-001"); !ok {
		t.Fatal("custom check missing")
	}

	path := filepath.Join(t.TempDir(), "custom.yaml")
	if writeErr := os.WriteFile(path, []byte(validCheckYAML), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	if _, err := LoadCustomYAMLFile(path, LoadOptions{}); !errors.Is(err, ErrCustomChecksDisabled) {
		t.Fatalf("custom file without opt-in: got %v, want ErrCustomChecksDisabled", err)
	}
	if _, err := LoadCustomYAMLFile(path, LoadOptions{AllowCustomChecks: true}); err != nil {
		t.Fatalf("custom file with opt-in: %v", err)
	}
	if _, err := LoadCustomYAMLFile(filepath.Join(t.TempDir(), "missing.yaml"), LoadOptions{AllowCustomChecks: true}); err == nil {
		t.Fatal("missing custom file should fail")
	}
}

func TestLoadYAMLFSDuplicateAndGlob(t *testing.T) {
	fsys := fstest.MapFS{
		"a.yaml": &fstest.MapFile{Data: []byte(validCheckYAML)},
		"b.yaml": &fstest.MapFile{Data: []byte(validCheckYAML)},
	}
	if _, err := LoadYAMLFS(fsys, "*.yaml"); err == nil || !strings.Contains(err.Error(), "duplicate check id") {
		t.Fatalf("duplicate across files: got %v, want duplicate error", err)
	}
	if _, err := LoadYAMLFS(fsys, "*.missing"); err == nil {
		t.Fatal("no matching files should fail")
	}
	if _, err := LoadYAMLFS(fsys); err == nil {
		t.Fatal("no patterns should fail")
	}
}
