// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Roaphy/roaguard/internal/checks"
	"github.com/Roaphy/roaguard/internal/collector"
	"github.com/Roaphy/roaguard/internal/core"
	"github.com/Roaphy/roaguard/internal/evidence"
	"github.com/Roaphy/roaguard/internal/lifecycle"
	"github.com/Roaphy/roaguard/internal/rules"
)

type pgFixture struct {
	passRows []map[string]any
	failRows []map[string]any
}

func pgValueFixture(pass, fail string) pgFixture {
	return pgFixture{
		passRows: []map[string]any{{"Variable_name": "x", "Value": pass}},
		failRows: []map[string]any{{"Variable_name": "x", "Value": fail}},
	}
}

func pgScalarFixture(column string, pass, fail any) pgFixture {
	return pgFixture{
		passRows: []map[string]any{{column: pass}},
		failRows: []map[string]any{{column: fail}},
	}
}

func pgRowsNoneFixture(failRow map[string]any) pgFixture {
	return pgFixture{failRows: []map[string]any{failRow}}
}

func pgHBAFailRow(authMethod string) map[string]any {
	return map[string]any{
		"line_number": int64(1),
		"type":        "host",
		"database":    "all",
		"user_name":   "all",
		"address":     "all",
		"auth_method": authMethod,
	}
}

func postgreSQLCatalogFixtures() map[string]pgFixture {
	return map[string]pgFixture{
		"RG-PG-AUTH-001": pgValueFixture("scram-sha-256", "md5"),
		"RG-PG-AUTH-002": pgRowsNoneFixture(map[string]any{"rolname": "weak_md5"}),
		"RG-PG-AUTH-003": pgRowsNoneFixture(map[string]any{"rolname": "weak_nopass"}),
		"RG-PG-AUTH-004": pgRowsNoneFixture(pgHBAFailRow("trust")),
		"RG-PG-AUTH-005": pgRowsNoneFixture(pgHBAFailRow("password")),
		"RG-PG-AUTH-006": pgRowsNoneFixture(pgHBAFailRow("md5")),
		"RG-PG-AUTH-007": pgRowsNoneFixture(pgHBAFailRow("ldap")),
		"RG-PG-AUTH-008": pgRowsNoneFixture(pgHBAFailRow("scram-sha-256")),
		"RG-PG-PRIV-001": pgScalarFixture("superusers", "postgres", "postgres,weak_super"),
		"RG-PG-PRIV-002": pgScalarFixture("privileged_roles", "postgres", "postgres,weak_privileged"),
		"RG-PG-PRIV-003": pgScalarFixture("privileged_members", "", "weak_file"),
		"RG-PG-PRIV-004": {
			passRows: []map[string]any{{"database": "postgres", "public_create": false}},
			failRows: []map[string]any{{"database": "postgres", "public_create": true}},
		},
		"RG-PG-PRIV-005": pgRowsNoneFixture(map[string]any{"database": "postgres"}),
		"RG-PG-PRIV-006": pgRowsNoneFixture(map[string]any{"function_name": "weak_definer"}),
		"RG-PG-PRIV-007": pgRowsNoneFixture(map[string]any{"language_name": "weak_pl"}),
		"RG-PG-PRIV-008": pgValueFixture("off", "on"),
		"RG-PG-NET-001":  pgValueFixture("localhost", "0.0.0.0"),
		"RG-PG-NET-002": pgRowsNoneFixture(map[string]any{
			"line_number": int64(1), "type": "host", "database": "all", "user_name": "all",
			"address": "all", "netmask": "", "auth_method": "trust",
		}),
		"RG-PG-NET-003": pgValueFixture("0770", "0777"),
		"RG-PG-TLS-001": pgValueFixture("on", "off"),
		"RG-PG-TLS-002": pgValueFixture("TLSv1.2", "TLSv1.1"),
		"RG-PG-TLS-003": pgRowsNoneFixture(pgHBAFailRow("trust")),
		"RG-PG-TLS-004": {
			passRows: []map[string]any{{"ssl": true, "version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384"}},
			failRows: []map[string]any{{"ssl": false, "version": "", "cipher": ""}},
		},
		"RG-PG-TLS-005": pgScalarFixture("conninfo_sslmode", "ok", "violation"),
		"RG-PG-AUD-001": pgScalarFixture("pgaudit_state", "ok", "violation"),
		"RG-PG-AUD-002": {
			passRows: []map[string]any{{"log_connections_enabled": true, "log_connections_type": "bool"}},
			failRows: []map[string]any{{"log_connections_enabled": false, "log_connections_type": "bool"}},
		},
		"RG-PG-AUD-003": pgValueFixture("on", "off"),
		"RG-PG-AUD-004": pgValueFixture("ddl", "none"),
		"RG-PG-AUD-005": pgScalarFixture("log_line_prefix_state", "ok", "violation"),
		"RG-PG-REPL-001": pgRowsNoneFixture(map[string]any{
			"line_number": int64(1), "type": "host", "database": "replication", "user_name": "all",
			"address": "192.0.2.0/24", "auth_method": "trust",
		}),
		"RG-PG-REPL-002": pgScalarFixture("conninfo_password", "ok", "violation"),
		"RG-PG-BKP-001":  pgValueFixture("on", "off"),
	}
}

func postgreSQLAllCaps() collector.Capabilities {
	return collector.Capabilities{
		"pg_catalog.pg_settings":        true,
		"pg_catalog.pg_hba_file_rules":  true,
		"pg_catalog.pg_stat_ssl":        true,
		"pg_catalog.pg_roles":           true,
		"pg_catalog.pg_database":        true,
		"pg_catalog.pg_proc":            true,
		"pg_catalog.pg_language":        true,
		"pg_catalog.pg_auth_members":    true,
		"roaguard_meta.role_auth_state": true,
	}
}

func runPostgreSQLCatalog(
	t *testing.T,
	reg *checks.Registry,
	cat *lifecycle.Catalog,
	advisories []lifecycle.Advisory,
	version string,
	mode core.ScanMode,
	fixtures map[string]pgFixture,
	pass bool,
	now time.Time,
) map[string]core.Finding {
	t.Helper()
	sess := &collector.FakeSession{
		Info:     collector.Fingerprint{Engine: "postgresql", Flavor: "postgresql", Version: version, TLSVerified: true},
		Caps:     postgreSQLAllCaps(),
		ByStmtID: make(map[string]collector.FactResult),
	}
	for _, chk := range reg.Checks() {
		if chk.Engine != "postgresql" || chk.Query == nil {
			continue
		}
		fixture, ok := fixtures[chk.ID]
		if !ok {
			continue
		}
		rows := fixture.passRows
		if !pass {
			rows = fixture.failRows
		}
		fact := collector.FactResult{Columns: append([]string(nil), chk.Query.Projection...), Rows: rows}
		for _, stmt := range chk.Query.Statements {
			sess.ByStmtID[chk.ID+":"+stmt.ID] = fact
		}
	}
	col := collector.NewFakeCollector("postgresql")
	col.Sessions["target"] = sess
	runner := &Runner{
		Version:    "0.0.0-dev",
		Registry:   reg,
		Collectors: map[string]collector.Collector{"postgresql": col},
		Evaluator:  rules.NewEvaluator(),
		Redactor:   evidence.NewRedactor(),
		Lifecycle:  cat,
		Advisories: advisories,
		Now:        func() time.Time { return now },
	}
	res, err := runner.Run(context.Background(), "scan-pg-catalog", []collector.TargetSpec{{
		Name: "target", Engine: "postgresql", Flavor: "postgresql", Mode: mode, TLSVerified: true,
	}})
	if err != nil {
		t.Fatalf("Runner.Run: %v", err)
	}
	out := make(map[string]core.Finding, len(res.Findings))
	for _, f := range res.Findings {
		out[f.CheckID] = f
	}
	return out
}

func loadPostgreSQLCatalog(t *testing.T) (*checks.Registry, *lifecycle.Catalog, []checks.Check) {
	t.Helper()
	reg, err := checks.LoadBuiltin()
	if err != nil {
		t.Fatalf("LoadBuiltin: %v", err)
	}
	cat, err := lifecycle.LoadEmbedded()
	if err != nil {
		t.Fatalf("LoadEmbedded: %v", err)
	}
	var pgChecks []checks.Check
	for _, chk := range reg.Checks() {
		if chk.Engine == "postgresql" {
			pgChecks = append(pgChecks, chk)
		}
	}
	if len(pgChecks) != 40 {
		t.Fatalf("built-in PostgreSQL checks = %d, want 40", len(pgChecks))
	}
	return reg, cat, pgChecks
}

func TestPostgreSQLCatalogEveryAutomatedCheckPassAndFail(t *testing.T) {
	reg, cat, pgChecks := loadPostgreSQLCatalog(t)
	fixtures := postgreSQLCatalogFixtures()
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	for _, mode := range []core.ScanMode{core.ModeDefault, core.ModeFull} {
		for _, pass := range []bool{true, false} {
			findings := runPostgreSQLCatalog(t, reg, cat, nil, "18.7", mode, fixtures, pass, now)
			for _, chk := range pgChecks {
				f := findings[chk.ID]
				switch chk.EffectiveKind() {
				case core.KindManual, core.KindHost:
					if f.Status != core.StatusManual {
						t.Errorf("mode=%s pass=%t %s kind=%s status=%s, want MANUAL", mode, pass, chk.ID, chk.EffectiveKind(), f.Status)
					}
					continue
				case core.KindLifecycle:
					if f.Status != core.StatusPass {
						t.Errorf("mode=%s pass=%t %s lifecycle status=%s (%s), want PASS", mode, pass, chk.ID, f.Status, f.Reason)
					}
					continue
				case core.KindAdvisory:
					if f.Status != core.StatusPass || f.AdvisoryLabel != core.AdvisoryLabel {
						t.Errorf("mode=%s pass=%t %s advisory status=%s label=%q, want PASS + advisory label", mode, pass, chk.ID, f.Status, f.AdvisoryLabel)
					}
					continue
				}
				if chk.ID == "RG-PG-AUTH-002" || chk.ID == "RG-PG-AUTH-003" {
					if mode == core.ModeDefault {
						if f.Status != core.StatusManual || !strings.Contains(f.Reason, "Mode B") {
							t.Errorf("%s default mode status=%s reason=%q, want MANUAL Mode B gating", chk.ID, f.Status, f.Reason)
						}
						continue
					}
				}
				want := core.StatusPass
				if !pass {
					want = core.StatusFail
				}
				if f.Status != want {
					t.Errorf("mode=%s pass=%t %s status=%s reason=%q, want %s", mode, pass, chk.ID, f.Status, f.Reason, want)
					continue
				}
				if len(f.RedactedEvidence) == 0 {
					t.Errorf("mode=%s pass=%t %s has no positive evidence", mode, pass, chk.ID)
				}
			}
		}
	}
}

func TestPostgreSQLCatalogVersionSpecificBehaviors(t *testing.T) {
	reg, cat, _ := loadPostgreSQLCatalog(t)
	fixtures := postgreSQLCatalogFixtures()
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	// pg_hba_file_rules differs between PG 15 and 16+, so catalog queries must
	// only use columns present on both layouts.
	for _, chk := range reg.Checks() {
		if chk.Engine != "postgresql" || chk.Query == nil {
			continue
		}
		for _, stmt := range chk.Query.Statements {
			if strings.Contains(stmt.SQL, "rule_number") || strings.Contains(stmt.SQL, "file_name") {
				t.Errorf("%s/%s references PG 16+ pg_hba_file_rules columns: %s", chk.ID, stmt.ID, stmt.SQL)
			}
			if strings.Contains(stmt.SQL, "TODO-VERIFY") {
				t.Errorf("%s/%s contains TODO-VERIFY", chk.ID, stmt.ID)
			}
		}
	}

	// md5 authentication is only in scope as a deprecated method on PG 18+.
	for _, version := range []string{"15.20", "17.12"} {
		for _, pass := range []bool{true, false} {
			findings := runPostgreSQLCatalog(t, reg, cat, nil, version, core.ModeFull, fixtures, pass, now)
			if got := findings["RG-PG-AUTH-006"].Status; got != core.StatusSkipped {
				t.Errorf("version=%s pass=%t AUTH-006 status=%s, want SKIPPED", version, pass, got)
			}
		}
	}
	for _, pass := range []bool{true, false} {
		findings := runPostgreSQLCatalog(t, reg, cat, nil, "18.7", core.ModeFull, fixtures, pass, now)
		want := core.StatusPass
		if !pass {
			want = core.StatusFail
		}
		if got := findings["RG-PG-AUTH-006"].Status; got != want {
			t.Errorf("version=18.7 pass=%t AUTH-006 status=%s, want %s", pass, got, want)
		}
	}

	// log_connections is boolean on PG 15-17 and a stage string on PG 18+.
	stringFixtures := postgreSQLCatalogFixtures()
	stringFixtures["RG-PG-AUD-002"] = pgFixture{
		passRows: []map[string]any{{"log_connections_enabled": true, "log_connections_type": "string"}},
		failRows: []map[string]any{{"log_connections_enabled": false, "log_connections_type": "string"}},
	}
	for _, pass := range []bool{true, false} {
		findings := runPostgreSQLCatalog(t, reg, cat, nil, "18.7", core.ModeFull, stringFixtures, pass, now)
		want := core.StatusPass
		if !pass {
			want = core.StatusFail
		}
		f := findings["RG-PG-AUD-002"]
		if f.Status != want {
			t.Errorf("string log_connections pass=%t AUD-002 status=%s, want %s", pass, f.Status, want)
		}
		if got := f.RedactedEvidence[0]["log_connections_type"]; got != "string" {
			t.Errorf("string log_connections evidence type=%v, want string", got)
		}
	}

	// Mode B helper gating and default zero-DDL MANUAL behavior.
	for _, version := range []string{"15.20", "17.12", "18.7"} {
		defaultFindings := runPostgreSQLCatalog(t, reg, cat, nil, version, core.ModeDefault, fixtures, true, now)
		for _, id := range []string{"RG-PG-AUTH-002", "RG-PG-AUTH-003"} {
			f := defaultFindings[id]
			if f.Status != core.StatusManual || !strings.Contains(f.Reason, "Mode B") {
				t.Errorf("version=%s %s default status=%s reason=%q, want MANUAL Mode B", version, id, f.Status, f.Reason)
			}
		}
		fullFindings := runPostgreSQLCatalog(t, reg, cat, nil, version, core.ModeFull, fixtures, false, now)
		for _, id := range []string{"RG-PG-AUTH-002", "RG-PG-AUTH-003"} {
			if got := fullFindings[id].Status; got != core.StatusFail {
				t.Errorf("version=%s %s full weak status=%s, want FAIL", version, id, got)
			}
		}
	}

	// Lifecycle EOL FAIL is covered with a non-stale catalog dated after PG 15
	// reaches EOL; the embedded dataset would be stale by then and return
	// MANUAL. The advisory latest-minor check is MANUAL when behind, never FAIL.
	eolCatalog, err := lifecycle.NewCatalog(lifecycle.Dataset{
		Engine:         "postgresql",
		AsOf:           "2027-12-01",
		Source:         "https://www.postgresql.org/support/versioning/",
		StaleAfterDays: 180,
		Lines:          []lifecycle.Line{{Cycle: "15", EOLDate: "2027-11-11", LatestKnownMinor: "15.20"}},
	})
	if err != nil {
		t.Fatalf("NewCatalog: %v", err)
	}
	afterPG15EOL := time.Date(2027, 12, 2, 12, 0, 0, 0, time.UTC)
	expired := runPostgreSQLCatalog(t, reg, eolCatalog, nil, "15.20", core.ModeFull, fixtures, true, afterPG15EOL)
	if got := expired["RG-PG-LIFE-001"].Status; got != core.StatusFail {
		t.Errorf("PG 15 after EOL LIFE-001 status=%s, want FAIL", got)
	}
	behind := runPostgreSQLCatalog(t, reg, cat, nil, "18.0", core.ModeFull, fixtures, true, now)
	if f := behind["RG-PG-LIFE-002"]; f.Status != core.StatusManual || f.AdvisoryLabel != core.AdvisoryLabel {
		t.Errorf("behind-latest-minor LIFE-002 status=%s label=%q, want MANUAL + advisory label", f.Status, f.AdvisoryLabel)
	}
	advisories := []lifecycle.Advisory{{
		ID:           "TEST-PG-ADV-1",
		Engine:       "postgresql",
		VersionRange: ">=15.0 <19.0",
		FixedVersion: "18.8",
		Summary:      "fixture advisory",
		Reference:    "https://example.test/pg-advisory",
	}}
	withAdvisory := runPostgreSQLCatalog(t, reg, cat, advisories, "18.7", core.ModeFull, fixtures, true, now)
	if f := withAdvisory["RG-PG-LIFE-003"]; f.Status != core.StatusManual || f.AdvisoryLabel != core.AdvisoryLabel {
		t.Errorf("advisory LIFE-003 status=%s label=%q, want MANUAL + advisory label", f.Status, f.AdvisoryLabel)
	}
}

func TestPostgreSQLCatalogLedgerBacking(t *testing.T) {
	_, _, pgChecks := loadPostgreSQLCatalog(t)
	ledgerPath := filepath.Join("..", "..", "data", "verification", "phase1.json")
	data, err := os.ReadFile(ledgerPath)
	if err != nil {
		t.Fatalf("read verification ledger: %v", err)
	}
	var ledger struct {
		Claims []struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"claims"`
	}
	if err := json.Unmarshal(data, &ledger); err != nil {
		t.Fatalf("decode verification ledger: %v", err)
	}
	verified := make(map[string]bool, len(ledger.Claims))
	for _, claim := range ledger.Claims {
		if claim.Status == "VERIFIED" {
			verified[claim.ID] = true
		}
	}
	for _, chk := range pgChecks {
		if chk.Verified.Status != "verified" {
			t.Errorf("%s verified.status=%q, want verified", chk.ID, chk.Verified.Status)
		}
		if chk.EffectiveKind() == core.KindConfig && len(chk.LedgerIDs) == 0 {
			t.Errorf("%s config check has no ledger_ids", chk.ID)
		}
		for _, id := range chk.LedgerIDs {
			if !verified[id] {
				t.Errorf("%s cites non-verified ledger ID %q", chk.ID, id)
			}
		}
	}
}
