// SPDX-License-Identifier: Apache-2.0

package jsonreport

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Roaphy/roaguard/internal/core"
)

var (
	checkIDRe = regexp.MustCompile(`^RG-[A-Z0-9]+-[A-Z0-9]+-[0-9]{3}$`)
	digestRe  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func TestMarshalDeterministicRedactedAndSchemaAligned(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	r1 := core.ScanResult{
		SchemaVersion:           1,
		RoaguardVersion:         "0.0.0-dev",
		ScanID:                  "scan-det",
		StartedAt:               now,
		FinishedAt:              now.Add(2 * time.Second),
		TLSVerificationDisabled: true,
		Targets: []core.TargetInfo{
			{Name: "b-pg", Engine: "postgresql", Flavor: "postgresql", Mode: core.ModeDefault, Version: "18.7", TLSVerified: false},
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
						"rolpassword":           "SCRAM-SHA-256$4096:CANARY_JSON_PG",
						"authentication_string": "$A$005$CANARY_JSON_MY",
						"note":                  "password=CANARY_JSON_PW",
					},
				},
				Remediation: "Review vendor packages.",
			},
			{
				CheckID:     "RG-MY-TLS-001",
				Target:      "a-my",
				Title:       "Require secure transport",
				Severity:    core.SeverityHigh,
				Domain:      "tls",
				Kind:        core.KindConfig,
				Status:      core.StatusPass,
				Reason:      "ON",
				Remediation: "Set require_secure_transport=ON.",
				References:  []string{"https://dev.mysql.com/doc/refman/8.4/en/server-system-variables.html"},
			},
		},
	}

	b1, err := Marshal(r1)
	if err != nil {
		t.Fatal(err)
	}
	// Reverse slices and verify identical output and digest.
	r2 := r1
	r2.Targets = []core.TargetInfo{r1.Targets[1], r1.Targets[0]}
	r2.Findings = []core.Finding{r1.Findings[1], r1.Findings[0]}
	b2, err := Marshal(r2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b1, b2) {
		t.Fatalf("expected deterministic output across slice orderings:\n%s\n---\n%s", string(b1), string(b2))
	}

	// Verify zero sensitive columns or canaries appear anywhere in raw JSON.
	raw := string(b1)
	for _, banned := range []string{"authentication_string", "rolpassword", "CANARY_JSON_PG", "CANARY_JSON_MY", "CANARY_JSON_PW"} {
		if strings.Contains(raw, banned) {
			t.Fatalf("sensitive string %q leaked into JSON report: %s", banned, raw)
		}
	}

	// Direct Go validation matching schemas/report.schema.json.
	var decoded core.ScanResult
	if err = json.Unmarshal(b1, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.SchemaVersion != 1 {
		t.Fatalf("schema_version = %d, want 1", decoded.SchemaVersion)
	}
	if !digestRe.MatchString(decoded.ScanDigestSHA256) {
		t.Fatalf("invalid scan_digest_sha256: %q", decoded.ScanDigestSHA256)
	}
	if !decoded.TLSVerificationDisabled {
		t.Fatal("expected tls_verification_disabled=true stamp")
	}
	for _, f := range decoded.Findings {
		if !checkIDRe.MatchString(f.CheckID) {
			t.Fatalf("invalid check_id: %q", f.CheckID)
		}
		if f.Kind == core.KindAdvisory {
			if f.Status == core.StatusFail {
				t.Fatalf("advisory %s emitted FAIL", f.CheckID)
			}
			if f.AdvisoryLabel != core.AdvisoryLabel {
				t.Fatalf("advisory %s missing label, got %q", f.CheckID, f.AdvisoryLabel)
			}
		}
	}
}

func TestWriteFile(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "report.json")
	res := core.ScanResult{
		RoaguardVersion: "0.0.0-dev",
		ScanID:          "scan-file",
		StartedAt:       now,
		FinishedAt:      now,
	}
	if err := WriteFile(path, res); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) == 0 || data[len(data)-1] != '\n' {
		t.Fatalf("expected non-empty newline-terminated JSON file")
	}
}
