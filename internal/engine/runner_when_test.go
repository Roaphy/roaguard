// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Roaphy/roaguard/internal/checks"
	"github.com/Roaphy/roaguard/internal/collector"
	"github.com/Roaphy/roaguard/internal/core"
	"github.com/Roaphy/roaguard/internal/evidence"
	"github.com/Roaphy/roaguard/internal/rules"
)

func TestRunnerEvaluatesWhenPrecondition(t *testing.T) {
	items := []checks.Check{
		{
			ID:           "RG-MY-WHEN-001",
			Title:        "Test when precondition behavior",
			Engine:       "mysql",
			VersionRange: ">=8.0.0",
			Severity:     core.SeverityLow,
			Domain:       "tls",
			Kind:         core.KindConfig,
			When:         map[string]any{"column": "Value", "eq": "ON"},
			Query: &checks.QuerySpec{
				Type: "variable",
				Statements: []checks.StatementSpec{
					{ID: "var", Mode: "any", Requires: []string{}, SQL: "SHOW VARIABLES LIKE 'when_flag'"},
				},
				Projection: []string{"Variable_name", "Value"},
			},
			Expected:    map[string]any{"eq": "ON"},
			Rationale:   "Exercises the when precondition in the engine runner.",
			Remediation: "Set the variable to ON when the precondition applies.",
			Evidence:    []string{"Variable_name", "Value"},
			References:  []string{"https://dev.mysql.com/doc/refman/8.4/en/server-system-variables.html"},
			Verified:    checks.VerifiedMeta{Status: "verified", Source: "unit test", Checked: "2026-12-30"},
		},
	}
	reg, err := checks.NewRegistry(items)
	if err != nil {
		t.Fatal(err)
	}

	col := collector.NewFakeCollector("mysql")
	col.Sessions["when-true"] = &collector.FakeSession{
		Info: collector.Fingerprint{Engine: "mysql", Flavor: "mysql", Version: "8.4.13", TLSVerified: true},
		BySQL: map[string]collector.FactResult{
			"SHOW VARIABLES LIKE 'when_flag'": {
				Rows: []map[string]any{{"Variable_name": "when_flag", "Value": "ON"}},
			},
		},
	}
	col.Sessions["when-false"] = &collector.FakeSession{
		Info: collector.Fingerprint{Engine: "mysql", Flavor: "mysql", Version: "8.4.13", TLSVerified: true},
		BySQL: map[string]collector.FactResult{
			"SHOW VARIABLES LIKE 'when_flag'": {
				Rows: []map[string]any{{"Variable_name": "when_flag", "Value": "OFF"}},
			},
		},
	}
	col.Sessions["when-error"] = &collector.FakeSession{
		Info: collector.Fingerprint{Engine: "mysql", Flavor: "mysql", Version: "8.4.13", TLSVerified: true},
		BySQL: map[string]collector.FactResult{
			"SHOW VARIABLES LIKE 'when_flag'": {
				Rows: []map[string]any{{"Variable_name": "when_flag"}},
			},
		},
	}
	col.Sessions["when-old"] = &collector.FakeSession{
		Info: collector.Fingerprint{Engine: "mysql", Flavor: "mysql", Version: "5.7.44", TLSVerified: true},
		BySQL: map[string]collector.FactResult{
			"SHOW VARIABLES LIKE 'when_flag'": {
				Rows: []map[string]any{{"Variable_name": "when_flag", "Value": "ON"}},
			},
		},
	}

	runner := &Runner{
		Version:    "0.0.0-dev",
		Registry:   reg,
		Collectors: map[string]collector.Collector{"mysql": col},
		Evaluator:  rules.NewEvaluator(),
		Redactor:   evidence.NewRedactor(),
		Now:        func() time.Time { return time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC) },
	}
	res, err := runner.Run(context.Background(), "scan-when", []collector.TargetSpec{
		{Name: "when-true", Engine: "mysql", Flavor: "mysql", Mode: core.ModeDefault, TLSVerified: true},
		{Name: "when-false", Engine: "mysql", Flavor: "mysql", Mode: core.ModeDefault, TLSVerified: true},
		{Name: "when-error", Engine: "mysql", Flavor: "mysql", Mode: core.ModeDefault, TLSVerified: true},
		{Name: "when-old", Engine: "mysql", Flavor: "mysql", Mode: core.ModeDefault, TLSVerified: true},
	})
	if err != nil {
		t.Fatalf("Runner.Run: %v", err)
	}
	byTarget := make(map[string]core.Finding, len(res.Findings))
	for _, f := range res.Findings {
		byTarget[f.Target] = f
	}

	if got := byTarget["when-true"]; got.Status != core.StatusPass {
		t.Fatalf("when-true status = %q, want PASS", got.Status)
	}
	if got := byTarget["when-false"]; got.Status != core.StatusSkipped || got.Reason != "when precondition not met" {
		t.Fatalf("when-false = %+v, want SKIPPED with precondition reason", got)
	}
	if got := byTarget["when-error"]; got.Status != core.StatusError || got.ErrorClass != core.ErrEvaluation {
		t.Fatalf("when-error = %+v, want ERROR/evaluation", got)
	}
	if got := byTarget["when-old"]; got.Status != core.StatusSkipped || !strings.Contains(got.Reason, "outside") {
		t.Fatalf("when-old = %+v, want SKIPPED for version outside range", got)
	}
	ref, ok := reg.StatementRef("RG-MY-WHEN-001", "var")
	if !ok {
		t.Fatal("statement ref missing from registry")
	}
	if got := col.Sessions["when-old"].CallCount(ref.Hash); got != 0 {
		t.Fatalf("when-old fetched statement %d times, want 0 (version gating before when)", got)
	}
}
