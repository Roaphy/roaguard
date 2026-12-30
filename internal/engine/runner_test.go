// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Roaphy/roaguard/internal/checks"
	"github.com/Roaphy/roaguard/internal/collector"
	"github.com/Roaphy/roaguard/internal/core"
	"github.com/Roaphy/roaguard/internal/evidence"
	"github.com/Roaphy/roaguard/internal/lifecycle"
	"github.com/Roaphy/roaguard/internal/report/jsonreport"
	"github.com/Roaphy/roaguard/internal/rules"
	"github.com/Roaphy/roaguard/internal/store"
)

func boolPtr(b bool) *bool { return &b }

func buildTestRegistry(t *testing.T) *checks.Registry {
	t.Helper()
	falseVal := false
	items := []checks.Check{
		{
			ID:           "RG-MY-AUTH-001",
			Title:        "No enabled account with empty authentication string",
			Engine:       "mysql",
			VersionRange: ">=8.0.0 <9.0.0 || >=26.7.0",
			Severity:     core.SeverityCritical,
			Domain:       "authentication",
			Kind:         core.KindConfig,
			Query: &checks.QuerySpec{
				Type: "sql",
				Statements: []checks.StatementSpec{
					{ID: "meta", Mode: "full", Requires: []string{"roaguard_meta.v_accounts"}, SQL: "SELECT account, authentication_string FROM roaguard_meta.v_accounts WHERE is_empty_auth = 1"},
				},
				Projection: []string{"account"},
			},
			Expected:    map[string]any{"rows_none": true},
			Rationale:   "Empty passwords allow unauthorized access.",
			Remediation: "Set strong passwords or lock unused accounts.",
			Evidence:    []string{"account", "authentication_string"},
			References:  []string{"https://dev.mysql.com/doc/refman/8.4/en/grant-tables.html"},
			Verified:    checks.VerifiedMeta{Status: "verified", Source: "mysql/mysql-server", Checked: "2026-12-29"},
		},
		{
			ID:           "RG-MY-TLS-001",
			Title:        "Require secure transport",
			Engine:       "mysql",
			VersionRange: ">=8.0.0 <9.0.0 || >=26.7.0",
			Severity:     core.SeverityHigh,
			Domain:       "tls",
			Kind:         core.KindConfig,
			Query: &checks.QuerySpec{
				Type: "variable",
				Statements: []checks.StatementSpec{
					{ID: "var", Mode: "any", Requires: []string{}, SQL: "SHOW VARIABLES LIKE 'require_secure_transport'"},
				},
				Projection: []string{"Variable_name", "Value"},
			},
			Expected:    map[string]any{"eq": "ON"},
			Rationale:   "Unencrypted connections expose credentials in transit.",
			Remediation: "Enable require_secure_transport=ON.",
			Evidence:    []string{"Variable_name", "Value"},
			References:  []string{"https://dev.mysql.com/doc/refman/8.4/en/server-system-variables.html"},
			Verified:    checks.VerifiedMeta{Status: "verified", Source: "mysql/mysql-server", Checked: "2026-12-29"},
		},
		{
			ID:           "RG-MY-TLS-002",
			Title:        "Duplicate query shares cache",
			Engine:       "mysql",
			VersionRange: ">=8.0.0 <9.0.0 || >=26.7.0",
			Severity:     core.SeverityMedium,
			Domain:       "tls",
			Kind:         core.KindConfig,
			Query: &checks.QuerySpec{
				Type: "variable",
				Statements: []checks.StatementSpec{
					{ID: "var2", Mode: "any", Requires: []string{}, SQL: "SHOW   VARIABLES  LIKE 'require_secure_transport'"},
				},
				Projection: []string{"Variable_name", "Value"},
			},
			Expected:    map[string]any{"ne": "INVALID"},
			Rationale:   "Checks statement deduplication across identical normalized SQL.",
			Remediation: "Keep require_secure_transport configured explicitly.",
			Evidence:    []string{"Variable_name", "Value"},
			References:  []string{"https://dev.mysql.com/doc/refman/8.4/en/server-system-variables.html"},
			Verified:    checks.VerifiedMeta{Status: "verified", Source: "mysql/mysql-server", Checked: "2026-12-29"},
		},
		{
			ID:           "RG-MY-LIFE-001",
			Title:        "MySQL release line within support",
			Engine:       "mysql",
			VersionRange: ">=8.0.0",
			Severity:     core.SeverityHigh,
			Domain:       "lifecycle",
			Kind:         core.KindLifecycle,
			Expected:     map[string]any{"lifecycle": map[string]any{"eol_after_scan_date": true}},
			Rationale:    "Unsupported lines receive no security fixes.",
			Remediation:  "Upgrade to a supported LTS or current release line.",
			References:   []string{"https://endoflife.date/mysql"},
			Verified:     checks.VerifiedMeta{Status: "verified", Source: "endoflife.date", Checked: "2026-12-29"},
		},
		{
			ID:            "RG-MY-LIFE-003",
			Title:         "Upstream MySQL advisories",
			Engine:        "mysql",
			VersionRange:  ">=8.0.0",
			Severity:      core.SeverityInfo,
			Domain:        "lifecycle",
			Kind:          core.KindAdvisory,
			AdvisoryLabel: core.AdvisoryLabel,
			FailOnMatch:   &falseVal,
			Expected:      map[string]any{"advisory": true},
			Rationale:     "Advisories highlight upstream fixes without assuming distro backports.",
			Remediation:   "Verify installed OS/distro package changelogs.",
			Verified:      checks.VerifiedMeta{Status: "verified", Source: "endoflife.date", Checked: "2026-12-29"},
		},
		{
			ID:           "RG-PG-AUTH-002",
			Title:        "No login role stores an MD5 hash",
			Engine:       "postgresql",
			VersionRange: ">=15.0",
			Severity:     core.SeverityMedium,
			Domain:       "authentication",
			Kind:         core.KindConfig,
			Query: &checks.QuerySpec{
				Type: "sql",
				Statements: []checks.StatementSpec{
					{ID: "fn", Mode: "full", Requires: []string{"roaguard_meta.role_auth_state"}, SQL: "SELECT rolname, rolpassword FROM roaguard_meta.role_auth_state() WHERE auth_kind = 'md5'"},
				},
				Projection: []string{"rolname"},
			},
			Expected:    map[string]any{"rows_none": true},
			Rationale:   "MD5 password storage is deprecated in PostgreSQL 18+.",
			Remediation: "Migrate login roles to scram-sha-256.",
			Evidence:    []string{"rolname", "rolpassword"},
			References:  []string{"https://www.postgresql.org/docs/18/auth-pg-hba-conf.html"},
			Verified:    checks.VerifiedMeta{Status: "verified", Source: "postgresql.org", Checked: "2026-12-29"},
		},
		{
			ID:           "RG-PG-LIFE-001",
			Title:        "PostgreSQL major version within support",
			Engine:       "postgresql",
			VersionRange: ">=15.0",
			Severity:     core.SeverityHigh,
			Domain:       "lifecycle",
			Kind:         core.KindLifecycle,
			Expected:     map[string]any{"lifecycle": map[string]any{"eol_after_scan_date": true}},
			Rationale:    "Unsupported majors receive no security updates.",
			Remediation:  "Upgrade to a supported PostgreSQL major version.",
			References:   []string{"https://www.postgresql.org/support/versioning/"},
			Verified:     checks.VerifiedMeta{Status: "verified", Source: "postgresql.org", Checked: "2026-12-29"},
		},
	}
	reg, err := checks.NewRegistry(items)
	if err != nil {
		t.Fatal(err)
	}
	return reg
}

func buildTestLifecycle(t *testing.T) *lifecycle.Catalog {
	t.Helper()
	cat, err := lifecycle.NewCatalog(
		lifecycle.Dataset{
			Engine:         "mysql",
			AsOf:           "2026-12-29",
			Source:         "https://endoflife.date/mysql",
			StaleAfterDays: 180,
			Lines: []lifecycle.Line{
				{Cycle: "8.4", LTS: true, EOLDate: "2032-04-30", LatestKnownMinor: "8.4.13"},
				{Cycle: "26.7", Supported: boolPtr(false), EOLDate: "2026-10-20", LatestKnownMinor: "26.7.1"},
				{Cycle: "26.10", Supported: boolPtr(true), LatestKnownMinor: "26.10.0"},
			},
		},
		lifecycle.Dataset{
			Engine:         "postgresql",
			AsOf:           "2026-12-29",
			Source:         "https://www.postgresql.org/support/versioning/",
			StaleAfterDays: 180,
			Lines: []lifecycle.Line{
				{Cycle: "18", Supported: boolPtr(true), EOLDate: "2030-11-14", LatestKnownMinor: "18.7"},
			},
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	return cat
}

func TestRowsNonePassAndFailThroughJSONReporter(t *testing.T) {
	const sqlText = "SELECT line_number, auth_method FROM trust_rules"
	reg, err := checks.NewRegistry([]checks.Check{{
		ID:           "RG-MY-TST-001",
		Title:        "Rows-none evidence probe",
		Engine:       "mysql",
		VersionRange: ">=8.0.0",
		Severity:     core.SeverityHigh,
		Domain:       "authentication",
		Kind:         core.KindConfig,
		Query: &checks.QuerySpec{
			Type: "sql",
			Statements: []checks.StatementSpec{{
				ID: "rows", Mode: "any", Requires: []string{}, SQL: sqlText,
			}},
			Projection: []string{"line_number", "auth_method"},
		},
		Expected:    map[string]any{"rows_none": true},
		Rationale:   "A clean zero-row result must still carry positive PASS evidence.",
		Remediation: "Remove matching rows and rescan the target.",
		Evidence:    []string{"line_number", "auth_method"},
		References:  []string{"https://dev.mysql.com/doc/refman/8.4/en/grant-tables.html"},
		Verified:    checks.VerifiedMeta{Status: "verified", Source: "unit test", Checked: "2026-12-30"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	col := collector.NewFakeCollector("mysql")
	col.Sessions["rows-none-pass"] = &collector.FakeSession{
		Info: collector.Fingerprint{Engine: "mysql", Flavor: "mysql", Version: "8.4.13", TLSVerified: true},
		BySQL: map[string]collector.FactResult{
			sqlText: {Columns: []string{"line_number", "auth_method"}, Rows: nil},
		},
	}
	col.Sessions["rows-none-fail"] = &collector.FakeSession{
		Info: collector.Fingerprint{Engine: "mysql", Flavor: "mysql", Version: "8.4.13", TLSVerified: true},
		BySQL: map[string]collector.FactResult{
			sqlText: {
				Columns: []string{"line_number", "auth_method", "rolpassword"},
				Rows: []map[string]any{
					{"line_number": 42, "auth_method": "trust", "rolpassword": "SCRAM-SHA-256$4096:CANARY_ROWS_NONE"},
				},
			},
		},
	}
	runner := &Runner{
		Version:    "0.0.0-dev",
		Registry:   reg,
		Collectors: map[string]collector.Collector{"mysql": col},
		Evaluator:  rules.NewEvaluator(),
		Redactor:   evidence.NewRedactor(),
		Now:        func() time.Time { return time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC) },
	}
	res, err := runner.Run(context.Background(), "scan-rows-none", []collector.TargetSpec{
		{Name: "rows-none-pass", Engine: "mysql", Mode: core.ModeDefault, TLSVerified: true},
		{Name: "rows-none-fail", Engine: "mysql", Mode: core.ModeDefault, TLSVerified: true},
	})
	if err != nil {
		t.Fatalf("Runner.Run: %v", err)
	}
	blob, err := jsonreport.Marshal(res)
	if err != nil {
		t.Fatalf("jsonreport.Marshal: %v", err)
	}
	if strings.Contains(string(blob), "CANARY_ROWS_NONE") || strings.Contains(string(blob), "rolpassword") {
		t.Fatalf("sensitive column leaked into report: %s", blob)
	}
	var decoded core.ScanResult
	if err := json.Unmarshal(blob, &decoded); err != nil {
		t.Fatal(err)
	}
	byTarget := make(map[string]core.Finding, len(decoded.Findings))
	for _, f := range decoded.Findings {
		byTarget[f.Target] = f
	}
	pass := byTarget["rows-none-pass"]
	if pass.Status != core.StatusPass {
		t.Fatalf("rows_none PASS reported as %q (%s), want PASS", pass.Status, pass.Reason)
	}
	if len(pass.RedactedEvidence) != 1 || pass.RedactedEvidence[0]["matched_rows"] != float64(0) || len(pass.RedactedEvidence[0]) != 1 {
		t.Fatalf("rows_none PASS evidence = %#v, want exactly matched_rows: 0", pass.RedactedEvidence)
	}
	fail := byTarget["rows-none-fail"]
	if fail.Status != core.StatusFail {
		t.Fatalf("rows_none FAIL reported as %q, want FAIL", fail.Status)
	}
	if len(fail.RedactedEvidence) != 1 {
		t.Fatalf("rows_none FAIL evidence rows = %#v, want one offending row", fail.RedactedEvidence)
	}
	row := fail.RedactedEvidence[0]
	if row["auth_method"] != "trust" || row["line_number"] != float64(42) {
		t.Fatalf("rows_none FAIL evidence = %#v, want offending rule metadata", row)
	}
	if _, leaked := row["rolpassword"]; leaked {
		t.Fatalf("rows_none FAIL evidence kept sensitive column: %#v", row)
	}
}

func TestRunnerEndToEndDedupCalVerAndRedaction(t *testing.T) {
	reg := buildTestRegistry(t)
	cat := buildTestLifecycle(t)
	st := store.NewMemStore([]byte("e2e-hmac"))
	myCol := collector.NewFakeCollector("mysql")
	pgCol := collector.NewFakeCollector("postgresql")

	// MySQL 8.4 in default zero-DDL mode: hash check => MANUAL, shared query deduped.
	myDefault := &collector.FakeSession{
		Info: collector.Fingerprint{Engine: "mysql", Flavor: "mysql", Version: "8.4.13", TLSVerified: true},
		Caps: collector.Capabilities{},
		BySQL: map[string]collector.FactResult{
			"SHOW VARIABLES LIKE 'require_secure_transport'": {
				Rows: []map[string]any{{"Variable_name": "require_secure_transport", "Value": "ON"}},
			},
		},
	}
	// MySQL 26.7.1 (CalVer EOL => FAIL) in full mode with canary secrets.
	myCalverEOL := &collector.FakeSession{
		Info: collector.Fingerprint{Engine: "mysql", Flavor: "mysql", Version: "26.7.1", TLSVerified: true},
		Caps: collector.Capabilities{"roaguard_meta.v_accounts": true},
		BySQL: map[string]collector.FactResult{
			"SELECT account, authentication_string FROM roaguard_meta.v_accounts WHERE is_empty_auth = 1": {
				Rows: []map[string]any{
					{
						"account":               "weak@% CANARY_SECRET_999",
						"authentication_string": "$A$005$CANARY_E2E_MYSQL_HASH",
					},
				},
			},
			"SHOW VARIABLES LIKE 'require_secure_transport'": {
				Rows: []map[string]any{{"Variable_name": "require_secure_transport", "Value": "OFF"}},
			},
		},
	}
	// MySQL 26.10.0 (CalVer supported => PASS)
	myCalverOK := &collector.FakeSession{
		Info: collector.Fingerprint{Engine: "mysql", Flavor: "mysql", Version: "26.10.0", TLSVerified: true},
		Caps: collector.Capabilities{},
		BySQL: map[string]collector.FactResult{
			"SHOW VARIABLES LIKE 'require_secure_transport'": {
				Rows: []map[string]any{{"Variable_name": "require_secure_transport", "Value": "ON"}},
			},
		},
	}
	// Over-privileged scanner account => ERROR (scanner_overprivileged).
	myOverpriv := &collector.FakeSession{
		SelfCheckErr: errors.New("account holds SUPER"),
	}
	// PostgreSQL 18.7 in full mode returning rolpassword canary.
	pgFull := &collector.FakeSession{
		Info: collector.Fingerprint{Engine: "postgresql", Flavor: "postgresql", Version: "18.7", TLSVerified: true},
		Caps: collector.Capabilities{"roaguard_meta.role_auth_state": true},
		BySQL: map[string]collector.FactResult{
			"SELECT rolname, rolpassword FROM roaguard_meta.role_auth_state() WHERE auth_kind = 'md5'": {
				Rows: []map[string]any{
					{
						"rolname":     "legacy_app",
						"rolpassword": "SCRAM-SHA-256$4096:CANARY_E2E_PG_HASH",
					},
				},
			},
		},
	}
	myCol.Sessions["my-84-default"] = myDefault
	myCol.Sessions["my-267-eol"] = myCalverEOL
	myCol.Sessions["my-2610-ok"] = myCalverOK
	myCol.Sessions["my-overpriv"] = myOverpriv
	pgCol.Sessions["pg-18-full"] = pgFull

	runner := &Runner{
		Version:    "0.0.0-dev",
		Registry:   reg,
		Collectors: map[string]collector.Collector{"mysql": myCol, "postgresql": pgCol},
		Evaluator:  rules.NewEvaluator(),
		Redactor:   evidence.NewRedactor(),
		Lifecycle:  cat,
		Advisories: []lifecycle.Advisory{
			{
				ID:           "CVE-TEST-267",
				Engine:       "mysql",
				VersionRange: "26.7.x",
				FixedVersion: "26.10.0",
				Summary:      "Test advisory",
				Reference:    "https://example.com/cve",
			},
		},
		Store: st,
		Now:   func() time.Time { return time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC) },
	}

	res, err := runner.Run(context.Background(), "scan-e2e", []collector.TargetSpec{
		{Name: "my-84-default", Engine: "mysql", Flavor: "mysql", Mode: core.ModeDefault, TLSVerified: true},
		{Name: "my-267-eol", Engine: "mysql", Flavor: "mysql", Mode: core.ModeFull, TLSVerified: true},
		{Name: "my-2610-ok", Engine: "mysql", Flavor: "mysql", Mode: core.ModeDefault, TLSVerified: true},
		{Name: "my-overpriv", Engine: "mysql", Flavor: "mysql", Mode: core.ModeDefault, TLSVerified: true},
		{Name: "pg-18-full", Engine: "postgresql", Flavor: "postgresql", Mode: core.ModeFull, TLSVerified: true},
	})
	if err != nil {
		t.Fatalf("Runner.Run failed: %v", err)
	}

	byKey := make(map[string]core.Finding, len(res.Findings))
	for _, f := range res.Findings {
		byKey[f.Target+"/"+f.CheckID] = f
	}

	// Default mode hash check returns MANUAL.
	if got := byKey["my-84-default/RG-MY-AUTH-001"].Status; got != core.StatusManual {
		t.Fatalf("my-84-default AUTH-001 = %q, want MANUAL", got)
	}
	// Normalized SQL deduplication: RG-MY-TLS-001 and RG-MY-TLS-002 share one fetch.
	ref, _ := reg.StatementRef("RG-MY-TLS-001", "var")
	if calls := myDefault.CallCount(ref.Hash); calls != 1 {
		t.Fatalf("expected 1 deduplicated fetch for %s, got %d", ref.Hash, calls)
	}
	// CalVer EOL and supported checks.
	if got := byKey["my-267-eol/RG-MY-LIFE-001"].Status; got != core.StatusFail {
		t.Fatalf("my-267-eol LIFE-001 = %q, want FAIL", got)
	}
	if got := byKey["my-2610-ok/RG-MY-LIFE-001"].Status; got != core.StatusPass {
		t.Fatalf("my-2610-ok LIFE-001 = %q, want PASS", got)
	}
	// Advisory match emits MANUAL (never FAIL) with mandatory label.
	adv := byKey["my-267-eol/RG-MY-LIFE-003"]
	if adv.Status != core.StatusManual || adv.AdvisoryLabel != core.AdvisoryLabel {
		t.Fatalf("advisory finding = %+v, want MANUAL with advisory label", adv)
	}
	// Over-privileged self-check aborts target with ERROR (scanner_overprivileged).
	ov := byKey["my-overpriv/RG-MY-TLS-001"]
	if ov.Status != core.StatusError || ov.ErrorClass != core.ErrScannerOverprivileged {
		t.Fatalf("overpriv finding = %+v, want ERROR/scanner_overprivileged", ov)
	}
	// Every fake session closed.
	for name, s := range myCol.Sessions {
		if !s.IsClosed() {
			t.Fatalf("session %s not closed", name)
		}
	}

	// Verify canary hashes and sensitive column names are stripped from BOTH store AND JSON report.
	stored, err := st.ListFindings(context.Background(), "scan-e2e")
	if err != nil {
		t.Fatal(err)
	}
	storedJSON, err := json.Marshal(stored)
	if err != nil {
		t.Fatal(err)
	}
	reportJSON, err := jsonreport.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	for label, blob := range map[string]string{"store": string(storedJSON), "report": string(reportJSON)} {
		for _, banned := range []string{"authentication_string", "rolpassword", "CANARY_E2E_MYSQL_HASH", "CANARY_E2E_PG_HASH"} {
			if strings.Contains(blob, banned) {
				t.Fatalf("%s leaked sensitive token %q:\n%s", label, banned, blob)
			}
		}
	}
	if err = st.VerifyAuditChain(context.Background()); err != nil {
		t.Fatalf("VerifyAuditChain failed: %v", err)
	}
}
