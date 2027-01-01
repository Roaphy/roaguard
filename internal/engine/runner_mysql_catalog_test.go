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
	"github.com/Roaphy/roaguard/internal/lifecycle"
	"github.com/Roaphy/roaguard/internal/rules"
)

type mysqlFixture struct {
	passRows []map[string]any
	failRows []map[string]any
}

func valueFixture(column, pass, fail string) mysqlFixture {
	return mysqlFixture{
		passRows: []map[string]any{{"Variable_name": column, "Value": pass}},
		failRows: []map[string]any{{"Variable_name": column, "Value": fail}},
	}
}

func scalarFixture(column string, pass, fail any) mysqlFixture {
	return mysqlFixture{
		passRows: []map[string]any{{column: pass}},
		failRows: []map[string]any{{column: fail}},
	}
}

func rowsNoneFixture(failRow map[string]any) mysqlFixture {
	return mysqlFixture{failRows: []map[string]any{failRow}}
}

func mysqlCatalogFixtures() map[string]mysqlFixture {
	return map[string]mysqlFixture{
		"RG-MY-AUTH-001": rowsNoneFixture(map[string]any{"account": "empty@localhost"}),
		"RG-MY-AUTH-002": rowsNoneFixture(map[string]any{"account": "''@'%'"}),
		"RG-MY-AUTH-003": scalarFixture("skip_grant_tables", "OFF", "ON"),
		"RG-MY-AUTH-004": rowsNoneFixture(map[string]any{"account": "native@%", "plugin": "mysql_native_password"}),
		"RG-MY-AUTH-005": valueFixture("authentication_policy", "caching_sha2_password,,", "mysql_native_password,,"),
		"RG-MY-AUTH-006": valueFixture("default_authentication_plugin", "caching_sha2_password", "mysql_native_password"),
		"RG-MY-AUTH-007": rowsNoneFixture(map[string]any{"policy": "LOW", "min_length": "8"}),
		"RG-MY-AUTH-008": rowsNoneFixture(map[string]any{"account": "root@localhost"}),
		"RG-MY-ACCT-001": rowsNoneFixture(map[string]any{"account": "root@%"}),
		"RG-MY-ACCT-002": scalarFixture("wildcard_accounts", "", "weak@%"),
		"RG-MY-ACCT-003": rowsNoneFixture(map[string]any{"account": "weak@%", "schema_name": "test"}),
		"RG-MY-PRIV-001": scalarFixture("privileged_accounts", "root@localhost", "root@localhost,weak_super@%"),
		"RG-MY-PRIV-002": scalarFixture("privileged_accounts", "root@localhost", "root@localhost,weak_file@%"),
		"RG-MY-PRIV-003": scalarFixture("privileged_accounts", "root@localhost", "root@localhost,weak_admin@%"),
		"RG-MY-PRIV-004": scalarFixture("privileged_accounts", "root@localhost", "root@localhost,weak_definer@%"),
		"RG-MY-PRIV-005": rowsNoneFixture(map[string]any{"account": "weak@%", "schema_name": "mysql"}),
		"RG-MY-PRIV-006": valueFixture("local_infile", "OFF", "ON"),
		"RG-MY-PRIV-007": valueFixture("secure_file_priv", "/var/lib/mysql-files", ""),
		"RG-MY-NET-001":  valueFixture("bind_address", "127.0.0.1", "0.0.0.0"),
		"RG-MY-NET-002":  valueFixture("skip_name_resolve", "ON", "OFF"),
		"RG-MY-NET-003":  rowsNoneFixture(map[string]any{"mysqlx_bind_address": "*"}),
		"RG-MY-TLS-001":  valueFixture("require_secure_transport", "ON", "OFF"),
		"RG-MY-TLS-002":  valueFixture("tls_version", "TLSv1.2,TLSv1.3", "TLSv1.0,TLSv1.1"),
		"RG-MY-TLS-003":  rowsNoneFixture(map[string]any{"setting": "ssl_cipher", "value": "RC4-SHA"}),
		"RG-MY-TLS-004":  scalarFixture("days_until_expiry", int64(365), int64(5)),
		"RG-MY-TLS-005":  rowsNoneFixture(map[string]any{"account": "weak@%", "host_name": "%"}),
		"RG-MY-TLS-006":  valueFixture("Ssl_cipher", "TLS_AES_256_GCM_SHA384", ""),
		"RG-MY-ENC-001":  valueFixture("default_table_encryption", "ON", "OFF"),
		"RG-MY-ENC-002":  scalarFixture("keyring_status", "Active", "none"),
		"RG-MY-ENC-003":  rowsNoneFixture(map[string]any{"setting": "binlog_encryption", "value": "OFF"}),
		"RG-MY-ENC-004":  rowsNoneFixture(map[string]any{"setting": "innodb_redo_log_encrypt", "value": "OFF"}),
		"RG-MY-AUD-001":  scalarFixture("active_audit_mechanisms", int64(1), int64(0)),
		"RG-MY-AUD-002":  valueFixture("general_log", "OFF", "ON"),
		"RG-MY-AUD-003":  valueFixture("log_raw", "OFF", "ON"),
		"RG-MY-AUD-004":  valueFixture("log_error_verbosity", "2", "1"),
		"RG-MY-REPL-001": {failRows: []map[string]any{{"SSL_ALLOWED": "NO"}}},
		"RG-MY-REPL-002": scalarFixture("violating_replication_accounts", "root@localhost", "root@localhost,repl@%"),
		"RG-MY-REPL-003": scalarFixture("replica_read_only_state", "ok", "violation"),
		"RG-MY-PXC-001":  valueFixture("pxc_encrypt_cluster_traffic", "ON", "OFF"),
		"RG-MY-PXC-002":  valueFixture("pxc_strict_mode", "ENFORCING", "PERMISSIVE"),
		"RG-MY-PXC-003": {
			passRows: []map[string]any{{"Variable_name": "wsrep_provider_options", "Value": "socket.ssl=yes; dhparams=1024"}},
			failRows: []map[string]any{{"Variable_name": "wsrep_provider_options", "Value": "socket.ssl=no; dhparams=1024"}},
		},
		"RG-MY-BKP-001": valueFixture("log_bin", "ON", "OFF"),
	}
}

func mysqlAllCaps() collector.Capabilities {
	return collector.Capabilities{
		"mysql.user":                    true,
		"mysql.global_grants":           true,
		"mysql.db":                      true,
		"mysql.component":               true,
		"roaguard_meta.v_accounts":      true,
		"roaguard_meta.v_global_grants": true,
		"roaguard_meta.v_schema_grants": true,
		"roaguard_meta.v_components":    true,
		"performance_schema.replication_connection_configuration": true,
	}
}

func runMySQLCatalog(
	t *testing.T,
	reg *checks.Registry,
	cat *lifecycle.Catalog,
	advisories []lifecycle.Advisory,
	flavor, version string,
	mode core.ScanMode,
	fixtures map[string]mysqlFixture,
	pass bool,
) map[string]core.Finding {
	t.Helper()
	sess := &collector.FakeSession{
		Info:     collector.Fingerprint{Engine: "mysql", Flavor: flavor, Version: version, TLSVerified: true},
		Caps:     mysqlAllCaps(),
		ByStmtID: make(map[string]collector.FactResult),
	}
	for _, chk := range reg.Checks() {
		if chk.Query == nil {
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
	col := collector.NewFakeCollector("mysql")
	col.Sessions["target"] = sess
	runner := &Runner{
		Version:    "0.0.0-dev",
		Registry:   reg,
		Collectors: map[string]collector.Collector{"mysql": col},
		Evaluator:  rules.NewEvaluator(),
		Redactor:   evidence.NewRedactor(),
		Lifecycle:  cat,
		Advisories: advisories,
		Now:        func() time.Time { return time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC) },
	}
	res, err := runner.Run(context.Background(), "scan-mysql-catalog", []collector.TargetSpec{{
		Name: "target", Engine: "mysql", Flavor: flavor, Mode: mode, TLSVerified: true,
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

func TestMySQLCatalogEveryAutomatedCheckPassAndFail(t *testing.T) {
	reg, err := checks.LoadBuiltin()
	if err != nil {
		t.Fatalf("LoadBuiltin: %v", err)
	}
	cat, err := lifecycle.LoadEmbedded()
	if err != nil {
		t.Fatalf("LoadEmbedded: %v", err)
	}
	fixtures := mysqlCatalogFixtures()

	var mysqlChecks []checks.Check
	for _, chk := range reg.Checks() {
		if chk.Engine == "mysql" {
			mysqlChecks = append(mysqlChecks, chk)
		}
	}
	if len(mysqlChecks) != 51 {
		t.Fatalf("built-in MySQL checks = %d, want 51", len(mysqlChecks))
	}

	for _, mode := range []core.ScanMode{core.ModeDefault, core.ModeFull} {
		for _, pass := range []bool{true, false} {
			findings := runMySQLCatalog(t, reg, cat, nil, "pxc", "8.4.13", mode, fixtures, pass)
			for _, chk := range mysqlChecks {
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
					if chk.ID == "RG-MY-LIFE-002" {
						if f.Status != core.StatusManual {
							t.Errorf("mode=%s pass=%t %s expected MANUAL for percona lifecycle data, got %s", mode, pass, chk.ID, f.Status)
						}
					} else if f.Status != core.StatusPass {
						t.Errorf("mode=%s pass=%t %s advisory status=%s, want PASS", mode, pass, chk.ID, f.Status)
					}
					continue
				}
				if chk.ID == "RG-MY-AUTH-006" {
					if f.Status != core.StatusSkipped {
						t.Errorf("mode=%s pass=%t %s version-gated status=%s, want SKIPPED", mode, pass, chk.ID, f.Status)
					}
					continue
				}
				if chk.ID == "RG-MY-AUTH-001" && mode == core.ModeDefault {
					if f.Status != core.StatusManual || !strings.Contains(f.Reason, "Mode B") {
						t.Errorf("AUTH-001 default mode status=%s reason=%q, want MANUAL Mode B gating", f.Status, f.Reason)
					}
					continue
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

	// AUTH-006 remains present for MySQL 8.0 and must pass/fail there.
	for _, pass := range []bool{true, false} {
		for _, mode := range []core.ScanMode{core.ModeDefault, core.ModeFull} {
			findings := runMySQLCatalog(t, reg, cat, nil, "mysql", "8.0.46", mode, fixtures, pass)
			want := core.StatusPass
			if !pass {
				want = core.StatusFail
			}
			if got := findings["RG-MY-AUTH-006"].Status; got != want {
				t.Errorf("AUTH-006 mode=%s pass=%t status=%s, want %s", mode, pass, got, want)
			}
		}
	}
}

func TestMySQLCatalogLifecycleAdvisoryAndManualOutcomes(t *testing.T) {
	reg, err := checks.LoadBuiltin()
	if err != nil {
		t.Fatalf("LoadBuiltin: %v", err)
	}
	cat, err := lifecycle.LoadEmbedded()
	if err != nil {
		t.Fatalf("LoadEmbedded: %v", err)
	}
	fixtures := mysqlCatalogFixtures()

	run := func(flavor, version string, ads []lifecycle.Advisory) map[string]core.Finding {
		return runMySQLCatalog(t, reg, cat, ads, flavor, version, core.ModeFull, fixtures, true)
	}

	mysql84 := run("mysql", "8.4.13", nil)
	if mysql84["RG-MY-LIFE-001"].Status != core.StatusPass {
		t.Errorf("MySQL 8.4 LIFE-001 = %s, want PASS", mysql84["RG-MY-LIFE-001"].Status)
	}
	if mysql84["RG-MY-LIFE-002"].Status != core.StatusPass {
		t.Errorf("MySQL 8.4 LIFE-002 = %s, want PASS", mysql84["RG-MY-LIFE-002"].Status)
	}
	if mysql84["RG-MY-LIFE-003"].Status != core.StatusPass {
		t.Errorf("MySQL 8.4 LIFE-003 = %s, want PASS", mysql84["RG-MY-LIFE-003"].Status)
	}

	mysql80 := run("mysql", "8.0.46", nil)
	if mysql80["RG-MY-LIFE-001"].Status != core.StatusFail {
		t.Errorf("MySQL 8.0 LIFE-001 = %s, want FAIL (EOL)", mysql80["RG-MY-LIFE-001"].Status)
	}
	if mysql80["RG-MY-LIFE-002"].Status != core.StatusPass {
		t.Errorf("MySQL 8.0.46 LIFE-002 = %s, want PASS (latest known minor)", mysql80["RG-MY-LIFE-002"].Status)
	}

	oldMinor := run("mysql", "8.4.0", nil)
	if oldMinor["RG-MY-LIFE-002"].Status != core.StatusManual {
		t.Errorf("MySQL 8.4.0 LIFE-002 = %s, want MANUAL (behind latest known minor)", oldMinor["RG-MY-LIFE-002"].Status)
	}

	ads := []lifecycle.Advisory{{
		ID:           "TEST-ADV-1",
		Engine:       "mysql",
		VersionRange: ">=8.4.0 <8.4.14",
		FixedVersion: "8.4.14",
		Reference:    "https://example.test/advisory",
	}}
	withAdvisory := run("mysql", "8.4.13", ads)
	f := withAdvisory["RG-MY-LIFE-003"]
	if f.Status != core.StatusManual || f.AdvisoryLabel != core.AdvisoryLabel {
		t.Errorf("LIFE-003 with matching advisory status=%s label=%q, want MANUAL + advisory label", f.Status, f.AdvisoryLabel)
	}

	for _, id := range []string{"RG-MY-BKP-002", "RG-MY-HOST-001", "RG-MY-HOST-002", "RG-MY-HOST-003", "RG-MY-HOST-004"} {
		if got := mysql84[id].Status; got != core.StatusManual {
			t.Errorf("%s status=%s, want MANUAL", id, got)
		}
	}
	pxc84 := run("pxc", "8.4.13", nil)
	if got := pxc84["RG-MY-PXC-004"].Status; got != core.StatusManual {
		t.Errorf("RG-MY-PXC-004 status=%s, want MANUAL", got)
	}
}
