// SPDX-License-Identifier: Apache-2.0

package checks

import (
	"errors"
	"strings"
	"testing"

	"github.com/Roaphy/roaguard/internal/core"
)

func validConfigCheck() Check {
	return Check{
		ID:           "RG-MY-TLS-001",
		Title:        "Require encrypted client transport",
		Engine:       "mysql",
		Flavors:      []string{"mysql", "percona", "pxc"},
		VersionRange: ">=8.0.0 <9.0.0 || >=26.7.0",
		Severity:     core.SeverityHigh,
		Domain:       "tls",
		Kind:         core.KindConfig,
		Query: &QuerySpec{
			Type: "variable",
			Statements: []StatementSpec{
				{
					ID:       "var",
					Mode:     "any",
					Requires: []string{},
					SQL:      "SHOW VARIABLES LIKE 'require_secure_transport'",
				},
			},
			Projection: []string{"Variable_name", "Value"},
		},
		Expected:    map[string]any{"eq": "ON"},
		Rationale:   "Unencrypted connections expose credentials and queries in transit.",
		Remediation: "Enable require_secure_transport=ON in server configuration.",
		Evidence:    []string{"Variable_name", "Value"},
		References:  []string{"https://dev.mysql.com/doc/refman/8.4/en/server-system-variables.html"},
		Verified:    VerifiedMeta{Status: "verified", Source: "mysql/mysql-server", Checked: "2026-12-29"},
	}
}

func TestValidateCheckOmittedAndPresentBenchmarkRef(t *testing.T) {
	c := validConfigCheck()
	if err := ValidateCheck(c); err != nil {
		t.Fatalf("expected valid check without benchmark_ref, got: %v", err)
	}
	c.BenchmarkRef = BenchmarkRef{"CIS-1.1"}
	if err := ValidateCheck(c); err != nil {
		t.Fatalf("expected valid check with single benchmark_ref, got: %v", err)
	}
	c.BenchmarkRef = BenchmarkRef{"TODO-VERIFY"}
	if err := ValidateCheck(c); err == nil {
		t.Fatal("expected TODO-VERIFY benchmark_ref to fail validation")
	}
}

func TestValidateCheckErrors(t *testing.T) {
	trueVal := true
	tests := []struct {
		name   string
		mutate func(*Check)
		wantIn string
	}{
		{name: "bad id", mutate: func(c *Check) { c.ID = "BAD-1" }, wantIn: "id"},
		{name: "bad engine", mutate: func(c *Check) { c.Engine = "oracle" }, wantIn: "engine"},
		{name: "invalid calver range", mutate: func(c *Check) { c.VersionRange = ">=26.13.0" }, wantIn: "CalVer"},
		{name: "missing references", mutate: func(c *Check) { c.References = nil }, wantIn: "references"},
		{name: "http reference", mutate: func(c *Check) { c.References = []string{"http://example.com"} }, wantIn: "https://"},
		{name: "missing evidence", mutate: func(c *Check) { c.Evidence = nil }, wantIn: "evidence"},
		{
			name: "advisory fail_on_match forbidden",
			mutate: func(c *Check) {
				c.Kind = core.KindAdvisory
				c.AdvisoryLabel = core.AdvisoryLabel
				c.FailOnMatch = &trueVal
			},
			wantIn: "fail_on_match",
		},
		{
			name: "advisory wrong label",
			mutate: func(c *Check) {
				c.Kind = core.KindAdvisory
				c.AdvisoryLabel = "maybe"
			},
			wantIn: "advisory_label",
		},
		{
			name: "manual missing guidance",
			mutate: func(c *Check) {
				c.Kind = core.KindManual
				c.ManualGuidance = ""
			},
			wantIn: "manual_guidance",
		},
		{
			name:   "todo verify in source",
			mutate: func(c *Check) { c.Verified.Source = "TODO-VERIFY" },
			wantIn: "TODO-VERIFY",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := validConfigCheck()
			tc.mutate(&c)
			err := ValidateCheck(c)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantIn)
			}
			if !strings.Contains(err.Error(), tc.wantIn) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantIn)
			}
		})
	}
}

func TestLoadJSONStrictAndCustomGate(t *testing.T) {
	const unknownField = `[{"id":"RG-MY-TLS-001","extra":1}]`
	if _, err := LoadJSONBytes([]byte(unknownField)); err == nil {
		t.Fatal("expected unknown JSON field to be rejected")
	}

	const validArray = `[
		{
			"id": "RG-MY-TLS-001",
			"title": "Require encrypted client transport",
			"engine": "mysql",
			"version_range": ">=8.0.0",
			"severity": "high",
			"domain": "tls",
			"query": {
				"type": "variable",
				"statements": [{"id": "var", "requires": [], "sql": "SHOW VARIABLES LIKE 'require_secure_transport'"}],
				"projection": ["Variable_name", "Value"]
			},
			"expected": {"eq": "ON"},
			"rationale": "Plaintext transport exposes credentials and queries.",
			"remediation": "Set require_secure_transport=ON.",
			"evidence": ["Variable_name", "Value"],
			"benchmark_ref": "REF-1",
			"references": ["https://dev.mysql.com/doc/refman/8.4/en/server-system-variables.html"],
			"verified": {"status": "verified", "source": "mysql/mysql-server", "checked": "2026-12-29"}
		}
	]`
	if _, err := LoadCustomJSON([]byte(validArray), LoadOptions{AllowCustomChecks: false}); !errors.Is(err, ErrCustomChecksDisabled) {
		t.Fatalf("expected ErrCustomChecksDisabled, got %v", err)
	}
	reg, err := LoadCustomJSON([]byte(validArray), LoadOptions{AllowCustomChecks: true})
	if err != nil {
		t.Fatalf("LoadCustomJSON failed: %v", err)
	}
	if len(reg.Checks()) != 1 {
		t.Fatalf("len(Checks) = %d, want 1", len(reg.Checks()))
	}
	// Duplicate ID must fail.
	c := validConfigCheck()
	if _, dupErr := NewRegistry([]Check{c, c}); dupErr == nil {
		t.Fatal("expected duplicate check ID error")
	}
}

func TestStatementHashDeduplicationAndLint(t *testing.T) {
	h1 := ComputeStatementHash("mysql", "variable", "SHOW   VARIABLES\nLIKE 'x'")
	h2 := ComputeStatementHash("MYSQL", "VARIABLE", "SHOW VARIABLES LIKE 'x'")
	if h1 != h2 {
		t.Fatalf("expected identical normalized hashes, got %s vs %s", h1, h2)
	}
	c := validConfigCheck()
	c.Evidence = append(c.Evidence, "authentication_string")
	warnings := LintCheck(c)
	if len(warnings) != 1 || !strings.Contains(warnings[0], "authentication_string") {
		t.Fatalf("expected sensitive column warning, got %v", warnings)
	}
}
