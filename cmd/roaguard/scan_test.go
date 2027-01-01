// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Roaphy/roaguard/internal/checks"
	"github.com/Roaphy/roaguard/internal/collector"
	"github.com/Roaphy/roaguard/internal/core"
	"github.com/Roaphy/roaguard/internal/netguard"
	"github.com/Roaphy/roaguard/internal/secrets"
	"github.com/Roaphy/roaguard/internal/store"
	"github.com/Roaphy/roaguard/internal/store/sqlite"
)

const testAllowlistYAML = `schema_version: 1
allowed_cidrs:
  - 127.0.0.0/8
allowed_ports:
  - 3306
allow_loopback: true
`

const testTargetsYAML = `schema_version: 1
targets:
  - name: my-target
    engine: mysql
    flavor: mysql
    host: 127.0.0.1
    port: 3306
    auth:
      username: roaguard_scan
      password_env: ROAGUARD_TEST_PASSWORD
`

type cliFixture struct {
	dir       string
	allowlist string
	targets   string
	db        string
	report    string
}

// retryTempDir is like t.TempDir but cleans up with bounded retries. On
// Windows, a newly created SQLite DB/report file can be transiently locked
// for a few hundred ms by real-time AV/indexing after the store pools are
// already closed (verified: -wal/-shm are gone immediately after runScan
// returns; the DB simply obtained a transient handle), which makes
// t.TempDir's single RemoveAll occasionally fail with "directory not empty".
func retryTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "roaguard-cli-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		var rmErr error
		for attempt := 0; attempt < 20; attempt++ {
			if rmErr = os.RemoveAll(dir); rmErr == nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Errorf("cleanup %s: %v", dir, rmErr)
	})
	return dir
}

func newCLIFixture(t *testing.T) cliFixture {
	t.Helper()
	dir := retryTempDir(t)
	f := cliFixture{
		dir:       dir,
		allowlist: filepath.Join(dir, "allowlist.yaml"),
		targets:   filepath.Join(dir, "targets.yaml"),
		db:        filepath.Join(dir, "roaguard.db"),
		report:    filepath.Join(dir, "report.json"),
	}
	if err := os.WriteFile(f.allowlist, []byte(testAllowlistYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.targets, []byte(testTargetsYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func scanArgs(f cliFixture, extra ...string) []string {
	args := []string{"--allowlist", f.allowlist, "--targets", f.targets, "--db", f.db}
	return append(args, extra...)
}

func mysqlCLIPassRows() map[string][]map[string]any {
	value := func(col, val string) []map[string]any {
		return []map[string]any{{"Variable_name": col, "Value": val}}
	}
	scalar := func(col string, val any) []map[string]any {
		return []map[string]any{{col: val}}
	}
	return map[string][]map[string]any{
		"RG-MY-AUTH-002": {},
		"RG-MY-AUTH-003": scalar("skip_grant_tables", "OFF"),
		"RG-MY-AUTH-004": {},
		"RG-MY-AUTH-005": value("authentication_policy", "caching_sha2_password,,"),
		"RG-MY-AUTH-007": {},
		"RG-MY-AUTH-008": {},
		"RG-MY-ACCT-001": {},
		"RG-MY-ACCT-002": scalar("wildcard_accounts", ""),
		"RG-MY-ACCT-003": {},
		"RG-MY-PRIV-001": scalar("privileged_accounts", "root@localhost"),
		"RG-MY-PRIV-002": scalar("privileged_accounts", "root@localhost"),
		"RG-MY-PRIV-003": scalar("privileged_accounts", "root@localhost"),
		"RG-MY-PRIV-004": scalar("privileged_accounts", "root@localhost"),
		"RG-MY-PRIV-005": {},
		"RG-MY-PRIV-006": value("local_infile", "OFF"),
		"RG-MY-PRIV-007": value("secure_file_priv", "/var/lib/mysql-files"),
		"RG-MY-NET-001":  value("bind_address", "127.0.0.1"),
		"RG-MY-NET-003":  {},
		"RG-MY-TLS-002":  value("tls_version", "TLSv1.2,TLSv1.3"),
		"RG-MY-TLS-003":  {},
		"RG-MY-TLS-004":  scalar("days_until_expiry", int64(365)),
		"RG-MY-TLS-005":  {},
		"RG-MY-TLS-006":  value("Ssl_cipher", "TLS_AES_256_GCM_SHA384"),
		"RG-MY-ENC-001":  value("default_table_encryption", "ON"),
		"RG-MY-ENC-002":  scalar("keyring_status", "Active"),
		"RG-MY-ENC-003":  {},
		"RG-MY-ENC-004":  {},
		"RG-MY-AUD-002":  value("general_log", "OFF"),
		"RG-MY-AUD-003":  value("log_raw", "OFF"),
		"RG-MY-AUD-004":  value("log_error_verbosity", "2"),
		"RG-MY-REPL-001": {},
		"RG-MY-REPL-002": scalar("violating_replication_accounts", "root@localhost"),
		"RG-MY-REPL-003": scalar("replica_read_only_state", "ok"),
		"RG-MY-BKP-001":  value("log_bin", "ON"),
	}
}

func newFakeMySQL(t *testing.T, secureTransport, skipNameResolve string) *collector.FakeCollector {
	t.Helper()
	reg, err := checks.LoadBuiltin()
	if err != nil {
		t.Fatal(err)
	}
	sess := &collector.FakeSession{
		Info: collector.Fingerprint{Engine: "mysql", Flavor: "mysql", Version: "8.4.13", TLSVerified: true},
		Caps: collector.Capabilities{
			"mysql.user": true, "mysql.global_grants": true, "mysql.db": true, "mysql.component": true,
			"roaguard_meta.v_accounts": true, "roaguard_meta.v_global_grants": true,
			"roaguard_meta.v_schema_grants": true, "roaguard_meta.v_components": true,
			"performance_schema.replication_connection_configuration": true,
		},
		BySQL: map[string]collector.FactResult{
			"SHOW VARIABLES LIKE 'require_secure_transport'": {
				Rows: []map[string]any{{"Variable_name": "require_secure_transport", "Value": secureTransport}},
			},
			"SHOW VARIABLES LIKE 'skip_name_resolve'": {
				Rows: []map[string]any{{"Variable_name": "skip_name_resolve", "Value": skipNameResolve}},
			},
		},
		ByStmtID: make(map[string]collector.FactResult),
	}
	rowsByCheck := mysqlCLIPassRows()
	for _, chk := range reg.Checks() {
		if chk.Engine != "mysql" || chk.Query == nil {
			continue
		}
		rows, ok := rowsByCheck[chk.ID]
		if !ok {
			continue
		}
		fact := collector.FactResult{Columns: append([]string(nil), chk.Query.Projection...), Rows: rows}
		for _, stmt := range chk.Query.Statements {
			sess.ByStmtID[chk.ID+":"+stmt.ID] = fact
		}
	}
	col := collector.NewFakeCollector("mysql")
	col.Sessions["my-target"] = sess
	return col
}

func testScanDeps(col collector.Collector) scanDeps {
	return scanDeps{
		now:       func() time.Time { return time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC) },
		newScanID: func(time.Time) string { return "scan-cli-test" },
		buildCollectors: func(*netguard.Allowlist, secrets.Resolver) map[string]collector.Collector {
			return map[string]collector.Collector{"mysql": col}
		},
	}
}

func TestScanPassPersistsAndWritesReport(t *testing.T) {
	f := newCLIFixture(t)
	col := newFakeMySQL(t, "ON", "ON")
	var stdout, stderr bytes.Buffer
	code := runScanWith(scanArgs(f, "--report", f.report), &stdout, &stderr, testScanDeps(col))
	if code != exitOK {
		t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "scan scan-cli-test completed") || !strings.Contains(stdout.String(), "fail=0") {
		t.Fatalf("unexpected summary: %q", stdout.String())
	}
	data, err := os.ReadFile(f.report)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		info, statErr := os.Stat(f.report)
		if statErr != nil {
			t.Fatal(statErr)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("report mode = %04o, want 0600", info.Mode().Perm())
		}
	}
	var result core.ScanResult
	if err = json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	if result.ScanID != "scan-cli-test" || len(result.Targets) != 1 || len(result.Findings) != 51 {
		t.Fatalf("unexpected report envelope: %+v", result)
	}
	if result.ScanDigestSHA256 == "" {
		t.Fatal("report digest is empty")
	}
	if !result.Targets[0].TLSVerified || result.TLSVerificationDisabled {
		t.Fatalf("unexpected TLS flags: target=%+v disabled=%t", result.Targets[0], result.TLSVerificationDisabled)
	}
	for _, finding := range result.Findings {
		if finding.Status != core.StatusPass && finding.Status != core.StatusManual && finding.Status != core.StatusSkipped {
			t.Fatalf("finding %s status = %q, want PASS/MANUAL/SKIPPED", finding.CheckID, finding.Status)
		}
	}

	ctx := context.Background()
	st, err := sqlite.Open(f.db, nil)
	if err != nil {
		t.Fatalf("open persisted DB: %v", err)
	}
	defer func() { _ = st.Close() }()
	scan, err := st.GetScan(ctx, "scan-cli-test")
	if err != nil {
		t.Fatalf("GetScan: %v", err)
	}
	if len(scan.Targets) != 1 || scan.Targets[0].Name != "my-target" {
		t.Fatalf("persisted scan targets mismatch: %+v", scan.Targets)
	}
	storedFindings, err := st.ListFindings(ctx, "scan-cli-test")
	if err != nil {
		t.Fatal(err)
	}
	if len(storedFindings) != 51 {
		t.Fatalf("stored findings = %d, want 51", len(storedFindings))
	}
	targets, err := st.ListTargets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 1 || targets[0].Name != "my-target" || targets[0].Mode != core.ModeDefault {
		t.Fatalf("stored targets mismatch: %+v", targets)
	}
	events, err := st.ListAuditEvents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	actions := make(map[string]bool)
	for _, ev := range events {
		actions[ev.Action] = true
	}
	if !actions["scan.started"] || !actions["scan.completed"] {
		t.Fatalf("audit actions = %v, want scan.started and scan.completed", actions)
	}
	if err = st.VerifyAuditChain(ctx); err != nil {
		t.Fatalf("VerifyAuditChain: %v", err)
	}
}

func TestScanFailExitCodeAndStdoutReport(t *testing.T) {
	f := newCLIFixture(t)
	col := newFakeMySQL(t, "OFF", "ON")
	var stdout, stderr bytes.Buffer
	code := runScanWith(scanArgs(f), &stdout, &stderr, testScanDeps(col))
	if code != exitFindings {
		t.Fatalf("exit code = %d, want %d (stderr=%q)", code, exitFindings, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected stderr = %q", stderr.String())
	}
	var result core.ScanResult
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatalf("stdout is not JSON: %v", err)
	}
	byID := make(map[string]core.Finding, len(result.Findings))
	for _, finding := range result.Findings {
		byID[finding.CheckID] = finding
	}
	if byID["RG-MY-TLS-001"].Status != core.StatusFail {
		t.Fatalf("RG-MY-TLS-001 = %+v, want FAIL", byID["RG-MY-TLS-001"])
	}
	if byID["RG-MY-NET-002"].Status != core.StatusPass {
		t.Fatalf("RG-MY-NET-002 = %+v, want PASS", byID["RG-MY-NET-002"])
	}
}

func TestScanActiveWaiversYieldExitZeroAndExpireToFail(t *testing.T) {
	f := newCLIFixture(t)
	col := newFakeMySQL(t, "OFF", "ON")
	clock := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	deps := testScanDeps(col)
	deps.now = func() time.Time { return clock }

	// Baseline scan discovers the failing check IDs (persisted FAIL findings).
	var stdout, stderr bytes.Buffer
	if code := runScanWith(scanArgs(f), &stdout, &stderr, deps); code != exitFindings {
		t.Fatalf("baseline exit code = %d, want %d (stderr=%q)", code, exitFindings, stderr.String())
	}
	var baseline core.ScanResult
	if err := json.Unmarshal(stdout.Bytes(), &baseline); err != nil {
		t.Fatal(err)
	}
	var failedChecks []string
	for _, finding := range baseline.Findings {
		if finding.Status == core.StatusFail {
			failedChecks = append(failedChecks, finding.CheckID)
		}
	}
	if len(failedChecks) == 0 {
		t.Fatal("baseline scan produced no FAIL findings")
	}

	// Store active waivers for every FAIL check ID in SQLite.
	ctx := context.Background()
	st, openErr := sqlite.Open(f.db, nil)
	if openErr != nil {
		t.Fatal(openErr)
	}
	for i, checkID := range failedChecks {
		if err := st.CreateWaiver(ctx, store.WaiverRecord{
			ID: fmt.Sprintf("waiver-cli-%d", i), Target: "my-target", CheckID: checkID,
			Owner: "dba-team", Reason: "tracked in CHG-42",
			ExpiresAt: clock.Add(24 * time.Hour), CreatedAt: clock, CreatedBy: "test",
		}); err != nil {
			_ = st.Close()
			t.Fatal(err)
		}
	}
	if closeErr := st.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}

	// Only FAIL findings are waived now: exit 0 and the report shows WAIVED.
	stdout.Reset()
	stderr.Reset()
	code := runScanWith(scanArgs(f, "--report", f.report), &stdout, &stderr, deps)
	if code != exitOK {
		t.Fatalf("waived scan exit code = %d, want %d (stderr=%q stdout=%q)", code, exitOK, stderr.String(), stdout.String())
	}
	if !strings.Contains(stdout.String(), fmt.Sprintf("waived=%d ", len(failedChecks))) {
		t.Fatalf("waived scan summary missing waived count: %q", stdout.String())
	}
	data, readErr := os.ReadFile(f.report)
	if readErr != nil {
		t.Fatal(readErr)
	}
	var waivedResult core.ScanResult
	if err := json.Unmarshal(data, &waivedResult); err != nil {
		t.Fatal(err)
	}
	waivedCount := 0
	for _, finding := range waivedResult.Findings {
		if finding.Status == core.StatusWaived {
			waivedCount++
			if finding.Waiver == nil || finding.Waiver.Owner != "dba-team" {
				t.Fatalf("waived finding missing annotation: %+v", finding)
			}
		}
		if finding.Status == core.StatusFail {
			t.Fatalf("unwaived FAIL finding in waived report: %+v", finding)
		}
	}
	if waivedCount != len(failedChecks) {
		t.Fatalf("waived findings = %d, want %d", waivedCount, len(failedChecks))
	}
	// Stored findings remain FAIL so expiry restores FAIL automatically.
	reopened, reopenErr := sqlite.Open(f.db, nil)
	if reopenErr != nil {
		t.Fatal(reopenErr)
	}
	stored, listErr := reopened.ListFindings(ctx, "scan-cli-test")
	if listErr != nil {
		_ = reopened.Close()
		t.Fatal(listErr)
	}
	if closeErr := reopened.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	storedFail := 0
	for _, finding := range stored {
		if finding.Status == core.StatusFail {
			storedFail++
		}
	}
	if storedFail != len(failedChecks) {
		t.Fatalf("stored FAIL findings = %d, want %d (waivers must not rewrite stored findings)", storedFail, len(failedChecks))
	}

	// After expiry the same waivers no longer suppress FAIL: exit 1 again.
	deps.now = func() time.Time { return clock.Add(48 * time.Hour) }
	stdout.Reset()
	stderr.Reset()
	code = runScanWith(scanArgs(f, "--report", f.report), &stdout, &stderr, deps)
	if code != exitFindings {
		t.Fatalf("expired-waiver scan exit code = %d, want %d (stderr=%q)", code, exitFindings, stderr.String())
	}
	data, readErr = os.ReadFile(f.report)
	if readErr != nil {
		t.Fatal(readErr)
	}
	var expiredResult core.ScanResult
	if err := json.Unmarshal(data, &expiredResult); err != nil {
		t.Fatal(err)
	}
	for _, finding := range expiredResult.Findings {
		if finding.Status == core.StatusWaived || finding.Waiver != nil {
			t.Fatalf("expired waiver still annotated: %+v", finding)
		}
	}
}

func TestScanErrorExitCode(t *testing.T) {
	f := newCLIFixture(t)
	col := newFakeMySQL(t, "ON", "ON")
	col.Sessions["my-target"].SelfCheckErr = errors.New("account holds SUPER")
	var stdout, stderr bytes.Buffer
	code := runScanWith(scanArgs(f), &stdout, &stderr, testScanDeps(col))
	if code != exitScanErrors {
		t.Fatalf("exit code = %d, want %d (stderr=%q)", code, exitScanErrors, stderr.String())
	}
	var result core.ScanResult
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) == 0 {
		t.Fatal("expected findings for overprivileged self-check")
	}
	for _, finding := range result.Findings {
		if finding.Status != core.StatusError || finding.ErrorClass != core.ErrScannerOverprivileged {
			t.Fatalf("finding = %+v, want ERROR/scanner_overprivileged", finding)
		}
	}
}

func TestScanConfigErrors(t *testing.T) {
	t.Run("missing required flags", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runScanWith(nil, &stdout, &stderr, testScanDeps(newFakeMySQL(t, "ON", "ON")))
		if code != exitUsage || !strings.Contains(stderr.String(), "missing required flag") {
			t.Fatalf("code=%d stderr=%q", code, stderr.String())
		}
	})
	t.Run("unknown flag", func(t *testing.T) {
		f := newCLIFixture(t)
		var stdout, stderr bytes.Buffer
		code := runScanWith(scanArgs(f, "--bogus"), &stdout, &stderr, testScanDeps(newFakeMySQL(t, "ON", "ON")))
		if code != exitUsage {
			t.Fatalf("code=%d, want %d", code, exitUsage)
		}
	})
	t.Run("custom checks without opt-in", func(t *testing.T) {
		f := newCLIFixture(t)
		checksPath := filepath.Join(f.dir, "custom.yaml")
		if err := os.WriteFile(checksPath, []byte("[]\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		code := runScanWith(scanArgs(f, "--checks", checksPath), &stdout, &stderr, testScanDeps(newFakeMySQL(t, "ON", "ON")))
		if code != exitUsage || !strings.Contains(stderr.String(), "custom checks require explicit") {
			t.Fatalf("code=%d stderr=%q", code, stderr.String())
		}
	})
	t.Run("plaintext password rejected", func(t *testing.T) {
		f := newCLIFixture(t)
		badTargets := strings.Replace(testTargetsYAML, "password_env: ROAGUARD_TEST_PASSWORD", "password: plaintext-secret", 1)
		if err := os.WriteFile(f.targets, []byte(badTargets), 0o600); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		code := runScanWith(scanArgs(f), &stdout, &stderr, testScanDeps(newFakeMySQL(t, "ON", "ON")))
		if code != exitUsage || !strings.Contains(stderr.String(), "plaintext password is not allowed") {
			t.Fatalf("code=%d stderr=%q", code, stderr.String())
		}
	})
	t.Run("unknown allowlist field", func(t *testing.T) {
		f := newCLIFixture(t)
		if err := os.WriteFile(f.allowlist, []byte(testAllowlistYAML+"unexpected: true\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		code := runScanWith(scanArgs(f), &stdout, &stderr, testScanDeps(newFakeMySQL(t, "ON", "ON")))
		if code != exitUsage {
			t.Fatalf("code=%d, want %d", code, exitUsage)
		}
	})
	t.Run("no collector for engine", func(t *testing.T) {
		f := newCLIFixture(t)
		pgTargets := `schema_version: 1
targets:
  - name: pg-target
    engine: postgresql
    host: 127.0.0.1
    port: 3306
    auth:
      username: roaguard_scan
      password_env: ROAGUARD_TEST_PASSWORD
`
		if err := os.WriteFile(f.targets, []byte(pgTargets), 0o600); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		code := runScanWith(scanArgs(f), &stdout, &stderr, testScanDeps(newFakeMySQL(t, "ON", "ON")))
		if code != exitUsage || !strings.Contains(stderr.String(), "no collector available") {
			t.Fatalf("code=%d stderr=%q", code, stderr.String())
		}
	})
}

func TestScanCustomChecksOptIn(t *testing.T) {
	f := newCLIFixture(t)
	custom := `- id: RG-MY-TLS-009
  title: Custom secure transport check
  engine: mysql
  version_range: ">=8.0.0"
  severity: high
  domain: tls
  kind: config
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
  rationale: "Custom check used by the CLI test to prove opt-in loading."
  remediation: "Set require_secure_transport=ON."
  evidence: [Variable_name, Value]
  references:
    - "https://dev.mysql.com/doc/refman/8.4/en/server-system-variables.html"
  verified:
    status: verified
    source: "unit test"
    checked: "2026-12-30"
`
	checksPath := filepath.Join(f.dir, "custom.yaml")
	if err := os.WriteFile(checksPath, []byte(custom), 0o600); err != nil {
		t.Fatal(err)
	}
	col := newFakeMySQL(t, "ON", "ON")
	var stdout, stderr bytes.Buffer
	code := runScanWith(scanArgs(f, "--checks", checksPath, "--allow-custom-checks", "--report", f.report),
		&stdout, &stderr, testScanDeps(col))
	if code != exitOK {
		t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, stderr.String())
	}
	data, err := os.ReadFile(f.report)
	if err != nil {
		t.Fatal(err)
	}
	var result core.ScanResult
	if err = json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	if !result.CustomChecksEnabled {
		t.Fatal("report should mark custom_checks_enabled=true")
	}
	foundCustom := false
	for _, finding := range result.Findings {
		if finding.CheckID == "RG-MY-TLS-009" {
			foundCustom = true
		}
	}
	if !foundCustom {
		t.Fatalf("custom check finding missing: %+v", result.Findings)
	}

	ctx := context.Background()
	st, err := sqlite.Open(f.db, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	events, err := st.ListAuditEvents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	foundAudit := false
	for _, ev := range events {
		if ev.Action == "checks.custom_loaded" {
			foundAudit = true
		}
	}
	if !foundAudit {
		t.Fatal("audit log missing checks.custom_loaded event")
	}
}
