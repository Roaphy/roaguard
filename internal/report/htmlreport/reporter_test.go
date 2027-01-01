// SPDX-License-Identifier: Apache-2.0

package htmlreport

import (
	"bytes"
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
		ScanID:                  "scan-html-test",
		StartedAt:               now,
		FinishedAt:              now.Add(2 * time.Second),
		TLSVerificationDisabled: true,
		Targets: []core.TargetInfo{
			{Name: "b-pg", Engine: "postgresql", Flavor: "postgresql", Mode: core.ModeDefault, Version: "18.7", TLSVerified: true},
			{Name: "a-my", Engine: "mysql", Flavor: "mysql", Mode: core.ModeFull, Version: "8.4.13", TLSVerified: false},
		},
		Findings: []core.Finding{
			{
				CheckID:  "RG-PG-LIFE-003",
				Target:   "b-pg",
				Title:    "Upstream advisories <img src=x onerror=alert(1)>",
				Severity: core.SeverityInfo,
				Domain:   "lifecycle",
				Kind:     core.KindAdvisory,
				Status:   core.StatusFail, // must be coerced to MANUAL
				Reason:   "matched advisory <script>alert('xss')</script>",
				RedactedEvidence: []map[string]any{
					{
						"account":               "postgres",
						"rolpassword":           "SCRAM-SHA-256$4096:CANARY_HTML_PG",
						"authentication_string": "$A$005$CANARY_HTML_MY",
						"note":                  "password=CANARY_HTML_PW",
					},
				},
				Remediation: "Review <b>vendor</b> packages.",
				References:  []string{"https://www.postgresql.org/support/security/", "javascript:alert(1)"},
			},
			{
				CheckID:     "RG-MY-TLS-001",
				Target:      "a-my",
				Title:       "Require secure transport",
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

func TestHTMLMarshalDeterministicEscapedAndRedacted(t *testing.T) {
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
		t.Fatal("HTML output must be deterministic across slice orderings")
	}
	out := string(b1)
	// Zero canary leakage: forbidden columns, hash canaries, and secret-pattern
	// canaries must never reach the rendered report.
	for _, banned := range []string{
		"authentication_string", "rolpassword",
		"CANARY_HTML_PG", "CANARY_HTML_MY", "CANARY_HTML_PW",
	} {
		if strings.Contains(out, banned) {
			t.Fatalf("sensitive string %q leaked into HTML report", banned)
		}
	}
	// Strict auto-escaping of hostile database values.
	if strings.Contains(out, "<script") || strings.Contains(out, "<img") {
		t.Fatalf("unescaped markup leaked into HTML report:\n%s", out)
	}
	if !strings.Contains(out, "&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;") {
		t.Fatal("expected escaped script payload in HTML report")
	}
	if !strings.Contains(out, "&lt;img src=x onerror=alert(1)&gt;") {
		t.Fatal("expected escaped img/onerror payload in HTML report")
	}
	if strings.Contains(out, `href="javascript:`) {
		t.Fatal("unsafe javascript: reference became a link")
	}
	// Self-contained and script-free.
	for _, banned := range []string{"<script", "<link", " src=\"", " src='", "@import", "url("} {
		if idx := strings.Index(out, banned); idx >= 0 {
			start := idx - 60
			if start < 0 {
				start = 0
			}
			end := idx + 60
			if end > len(out) {
				end = len(out)
			}
			t.Fatalf("HTML report must be self-contained without %q: %q", banned, out[start:end])
		}
	}
	if !strings.Contains(out, `http-equiv="Content-Security-Policy"`) {
		t.Fatal("missing Content-Security-Policy meta tag")
	}
	if !strings.Contains(out, "RG-PG-LIFE-003") || !strings.Contains(out, "MANUAL") {
		t.Fatal("advisory FAIL was not rendered as MANUAL")
	}
	if strings.Count(out, `class="badge st-fail">FAIL`) != 1 || !strings.Contains(out, `class="badge st-manual">MANUAL`) {
		t.Fatal("unexpected FAIL/MANUAL badge rendering")
	}
	if !strings.Contains(out, "TLS verification disabled") || !strings.Contains(out, "scan-html-test") {
		t.Fatal("missing report metadata")
	}
}

func TestHTMLWriteFileAtomic0600(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.html")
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
		t.Fatal("written HTML report differs from Marshal output")
	}
	if runtime.GOOS != "windows" {
		info, statErr := os.Stat(path)
		if statErr != nil {
			t.Fatal(statErr)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("HTML report mode = %04o, want 0600", info.Mode().Perm())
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
