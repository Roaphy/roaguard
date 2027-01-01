// SPDX-License-Identifier: Apache-2.0

package sarifreport

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Roaphy/roaguard/internal/core"
)

func fixtureResult() core.ScanResult {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	return core.ScanResult{
		SchemaVersion:           1,
		RoaguardVersion:         "0.0.0-test",
		ScanID:                  "scan-sarif-test",
		StartedAt:               now,
		FinishedAt:              now.Add(2 * time.Second),
		TLSVerificationDisabled: true,
		Targets: []core.TargetInfo{
			{Name: "b-pg", Engine: "postgresql", Flavor: "postgresql", Mode: core.ModeDefault, Version: "18.7", TLSVerified: true},
			{Name: "a-my", Engine: "mysql", Flavor: "mysql", Mode: core.ModeFull, Version: "8.4.13", TLSVerified: true},
		},
		Findings: []core.Finding{
			{
				CheckID:  "RG-PG-LIFE-003",
				Target:   "b-pg",
				Title:    "Upstream advisories",
				Severity: core.SeverityInfo,
				Domain:   "lifecycle",
				Kind:     core.KindAdvisory,
				Status:   core.StatusFail, // must be coerced to MANUAL
				Reason:   "matched advisory",
				RedactedEvidence: []map[string]any{
					{
						"account":               "postgres",
						"rolpassword":           "SCRAM-SHA-256$4096:CANARY_SARIF_PG",
						"authentication_string": "$A$005$CANARY_SARIF_MY",
						"note":                  "password=CANARY_SARIF_PW",
					},
				},
				Remediation: "Review vendor packages.",
				References:  []string{"https://www.postgresql.org/support/security/"},
			},
			{
				CheckID:     "RG-MY-TLS-001",
				Target:      "a-my",
				Title:       "Require secure transport <script>alert(1)</script>",
				Severity:    core.SeverityHigh,
				Domain:      "tls",
				Kind:        core.KindConfig,
				Status:      core.StatusFail,
				Reason:      "OFF",
				Remediation: "Set require_secure_transport=ON.",
				References:  []string{"https://dev.mysql.com/doc/refman/8.4/en/server-system-variables.html"},
			},
			{
				CheckID:     "RG-MY-AUTH-002",
				Target:      "a-my",
				Title:       "No anonymous accounts",
				Severity:    core.SeverityMedium,
				Domain:      "authentication",
				Kind:        core.KindConfig,
				Status:      core.StatusPass,
				Reason:      "no rows",
				Remediation: "Remove anonymous accounts.",
			},
		},
	}
}

func TestSARIFMarshalDeterministicRedactedAndSchemaAligned(t *testing.T) {
	res := fixtureResult()
	b1, err := Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	res2 := res
	res2.Targets = []core.TargetInfo{res.Targets[1], res.Targets[0]}
	res2.Findings = []core.Finding{res.Findings[2], res.Findings[1], res.Findings[0]}
	b2, err := Marshal(res2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b1, b2) {
		t.Fatal("SARIF output must be deterministic across slice orderings")
	}
	raw := string(b1)
	for _, banned := range []string{
		"authentication_string", "rolpassword",
		"CANARY_SARIF_PG", "CANARY_SARIF_MY", "CANARY_SARIF_PW",
		"<script>",
	} {
		if strings.Contains(raw, banned) {
			t.Fatalf("sensitive or unescaped string %q leaked into SARIF report", banned)
		}
	}

	var doc struct {
		Schema  string `json:"$schema"`
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name    string `json:"name"`
					Version string `json:"version"`
					Rules   []struct {
						ID      string `json:"id"`
						HelpURI string `json:"helpUri"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Invocations []struct {
				ExecutionSuccessful bool `json:"executionSuccessful"`
			} `json:"invocations"`
			Results []struct {
				RuleID    string `json:"ruleId"`
				RuleIndex int    `json:"ruleIndex"`
				Kind      string `json:"kind"`
				Level     string `json:"level"`
				Message   struct {
					Text string `json:"text"`
				} `json:"message"`
				Properties struct {
					Status           string           `json:"status"`
					RedactedEvidence []map[string]any `json:"redacted_evidence"`
				} `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(b1, &doc); err != nil {
		t.Fatalf("SARIF is not valid JSON: %v", err)
	}
	if doc.Version != "2.1.0" {
		t.Fatalf("SARIF version = %q, want 2.1.0", doc.Version)
	}
	if doc.Schema == "" || len(doc.Runs) != 1 {
		t.Fatalf("unexpected SARIF envelope: schema=%q runs=%d", doc.Schema, len(doc.Runs))
	}
	run := doc.Runs[0]
	if run.Tool.Driver.Name != "RoaGuard" || len(run.Tool.Driver.Rules) != 3 {
		t.Fatalf("unexpected driver: %+v", run.Tool.Driver)
	}
	hasHelpURI := false
	for _, rule := range run.Tool.Driver.Rules {
		if rule.ID == "" {
			t.Fatalf("unexpected rule descriptor: %+v", rule)
		}
		if rule.HelpURI != "" {
			if !strings.HasPrefix(rule.HelpURI, "https://") {
				t.Fatalf("rule helpUri is not https: %+v", rule)
			}
			hasHelpURI = true
		}
	}
	if !hasHelpURI {
		t.Fatal("expected at least one rule helpUri from https reference")
	}
	if len(run.Results) != 3 {
		t.Fatalf("SARIF results = %d, want 3", len(run.Results))
	}
	if !run.Invocations[0].ExecutionSuccessful {
		t.Fatal("invocation should report executionSuccessful=true")
	}
	byRule := make(map[string]int, len(run.Results))
	for i, r := range run.Results {
		if r.RuleIndex < 0 || r.RuleIndex >= len(run.Tool.Driver.Rules) || run.Tool.Driver.Rules[r.RuleIndex].ID != r.RuleID {
			t.Fatalf("result %d ruleIndex mismatch: %+v", i, r)
		}
		byRule[r.RuleID] = i
	}
	advisory := run.Results[byRule["RG-PG-LIFE-003"]]
	if advisory.Kind != "review" || advisory.Properties.Status != "MANUAL" {
		t.Fatalf("advisory result = kind %q status %q, want review/MANUAL", advisory.Kind, advisory.Properties.Status)
	}
	if len(advisory.Properties.RedactedEvidence) != 1 {
		t.Fatalf("advisory evidence = %#v, want one sanitized row", advisory.Properties.RedactedEvidence)
	}
	row := advisory.Properties.RedactedEvidence[0]
	if row["account"] != "postgres" {
		t.Fatalf("advisory evidence lost safe field: %#v", row)
	}
	if _, leaked := row["rolpassword"]; leaked {
		t.Fatalf("advisory evidence kept sensitive column: %#v", row)
	}
	if _, leaked := row["authentication_string"]; leaked {
		t.Fatalf("advisory evidence kept sensitive column: %#v", row)
	}
	fail := run.Results[byRule["RG-MY-TLS-001"]]
	if fail.Kind != "fail" || fail.Level != "error" {
		t.Fatalf("fail result = kind %q level %q, want fail/error", fail.Kind, fail.Level)
	}
	pass := run.Results[byRule["RG-MY-AUTH-002"]]
	if pass.Kind != "pass" || pass.Level != "none" {
		t.Fatalf("pass result = kind %q level %q, want pass/none", pass.Kind, pass.Level)
	}
}

func TestSARIFWriteFileAtomic0600(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.sarif")
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	res := fixtureResult()
	if err := WriteFile(path, res); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want, err := Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, want) {
		t.Fatal("written SARIF report differs from Marshal output")
	}
	if runtime.GOOS != "windows" {
		info, statErr := os.Stat(path)
		if statErr != nil {
			t.Fatal(statErr)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("SARIF report mode = %04o, want 0600", info.Mode().Perm())
		}
	}
	matches, err := filepath.Glob(filepath.Join(filepath.Dir(path), ".roaguard-report-*.tmp"))
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 0 {
		t.Fatalf("temporary report files left behind: %v", matches)
	}
}
