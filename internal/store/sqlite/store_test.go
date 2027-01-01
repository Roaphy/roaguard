// SPDX-License-Identifier: Apache-2.0

package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Roaphy/roaguard/internal/core"
	"github.com/Roaphy/roaguard/internal/store"
)

func removeTempDirWithRetry(t *testing.T, dir string) {
	t.Helper()
	for attempt := 0; attempt < 40; attempt++ {
		err := os.RemoveAll(dir)
		if err == nil || errors.Is(err, os.ErrNotExist) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Logf("warning: could not remove temp dir %s", dir)
}

func tempSQLiteDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "roaguard-sqlite-test-*")
	if err != nil {
		t.Fatalf("create temp dir: %v", err)
	}
	t.Cleanup(func() { removeTempDirWithRetry(t, dir) })
	return dir
}

func openTestStore(t *testing.T, key []byte) (*Store, string) {
	t.Helper()
	path := filepath.Join(tempSQLiteDir(t), "roaguard.db")
	st, err := Open(path, key)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st, path
}

func queryInt(t *testing.T, db *sql.DB, query string) int {
	t.Helper()
	var v int
	if err := db.QueryRow(query).Scan(&v); err != nil {
		t.Fatalf("query %q: %v", query, err)
	}
	return v
}

func queryString(t *testing.T, db *sql.DB, query string) string {
	t.Helper()
	var v string
	if err := db.QueryRow(query).Scan(&v); err != nil {
		t.Fatalf("query %q: %v", query, err)
	}
	return v
}

func queryIntConn(t *testing.T, conn *sql.Conn, query string) int {
	t.Helper()
	var v int
	if err := conn.QueryRowContext(context.Background(), query).Scan(&v); err != nil {
		t.Fatalf("query %q: %v", query, err)
	}
	return v
}

func queryStringConn(t *testing.T, conn *sql.Conn, query string) string {
	t.Helper()
	var v string
	if err := conn.QueryRowContext(context.Background(), query).Scan(&v); err != nil {
		t.Fatalf("query %q: %v", query, err)
	}
	return v
}

func assertRestrictedFiles(t *testing.T, path string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		info, err := os.Stat(path + suffix)
		if err != nil {
			t.Fatalf("stat %s: %v", path+suffix, err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("database file %s mode = %04o, want 0600", path+suffix, perm)
		}
	}
}

func TestDSNsSetSafetyPragmas(t *testing.T) {
	w := writerDSN("/tmp/example.db")
	for _, want := range []string{"_busy_timeout=5000", "_foreign_keys=1", "_journal_mode=WAL", "_synchronous=NORMAL", "_txlock=immediate"} {
		if !strings.Contains(w, want) {
			t.Fatalf("writer DSN %q missing %q", w, want)
		}
	}
	r := readerDSN("/tmp/example.db")
	for _, want := range []string{"_busy_timeout=5000", "_foreign_keys=1", "_query_only=1"} {
		if !strings.Contains(r, want) {
			t.Fatalf("reader DSN %q missing %q", r, want)
		}
	}
	if strings.Contains(r, "_txlock=immediate") {
		t.Fatalf("reader DSN %q should not force immediate transactions", r)
	}
}

func TestOpenPragmasPoolsAndPermissions(t *testing.T) {
	ctx := context.Background()
	st, path := openTestStore(t, []byte("pragma-key"))

	if got := st.writer.Stats().MaxOpenConnections; got != 1 {
		t.Fatalf("writer MaxOpenConnections = %d, want 1", got)
	}
	if got := st.reader.Stats().MaxOpenConnections; got != readerMaxConns {
		t.Fatalf("reader MaxOpenConnections = %d, want %d", got, readerMaxConns)
	}

	if got := queryString(t, st.writer, "PRAGMA journal_mode"); !strings.EqualFold(got, "wal") {
		t.Fatalf("writer journal_mode = %q, want wal", got)
	}
	if got := queryInt(t, st.writer, "PRAGMA busy_timeout"); got != busyTimeoutMS {
		t.Fatalf("writer busy_timeout = %d, want %d", got, busyTimeoutMS)
	}
	if got := queryInt(t, st.writer, "PRAGMA foreign_keys"); got != 1 {
		t.Fatalf("writer foreign_keys = %d, want 1", got)
	}
	if got := queryInt(t, st.writer, "PRAGMA synchronous"); got != 1 {
		t.Fatalf("writer synchronous = %d, want 1 (NORMAL)", got)
	}
	if got := queryInt(t, st.writer, "PRAGMA query_only"); got != 0 {
		t.Fatalf("writer query_only = %d, want 0", got)
	}
	if got := queryInt(t, st.reader, "PRAGMA query_only"); got != 1 {
		t.Fatalf("reader query_only = %d, want 1", got)
	}
	if got := queryInt(t, st.reader, "PRAGMA busy_timeout"); got != busyTimeoutMS {
		t.Fatalf("reader busy_timeout = %d, want %d", got, busyTimeoutMS)
	}
	if got := queryInt(t, st.reader, "PRAGMA foreign_keys"); got != 1 {
		t.Fatalf("reader foreign_keys = %d, want 1", got)
	}

	// The read pool must not be able to write.
	if _, err := st.reader.ExecContext(context.Background(),
		`INSERT INTO targets(name, engine, flavor, host, port, mode) VALUES ('x','mysql','','h',3306,'default')`); err == nil {
		t.Fatal("reader pool accepted a write")
	}

	// Force a write so SQLite creates WAL/SHM files, then check all file modes.
	if writeErr := st.UpsertTarget(ctx, store.TargetRecord{
		Name: "perm-target", Engine: "mysql", Host: "db1.internal", Port: 3306, Mode: core.ModeDefault,
	}); writeErr != nil {
		t.Fatal(writeErr)
	}
	assertRestrictedFiles(t, path)

	// Foreign keys are enforced on the writer connection.
	if _, fkErr := st.writer.ExecContext(ctx,
		`INSERT INTO findings(scan_id, idx, check_id, target, title, severity, domain, kind, status, remediation)
		 VALUES ('missing-scan', 0, 'c', 't', 't', 'low', 'd', 'config', 'FAIL', 'r')`); fkErr == nil {
		t.Fatal("foreign_keys=ON not enforced: insert with missing scan succeeded")
	}
}

func TestPragmasApplyToEveryPooledConnection(t *testing.T) {
	ctx := context.Background()
	st, _ := openTestStore(t, []byte("pooled-pragmas"))

	// Hold every reader connection open at once so the pool must create
	// distinct physical connections, then verify pragmas on each one.
	conns := make([]*sql.Conn, readerMaxConns)
	for i := range conns {
		conn, connErr := st.reader.Conn(ctx)
		if connErr != nil {
			t.Fatalf("acquire reader conn %d: %v", i, connErr)
		}
		conns[i] = conn
	}
	if got := st.reader.Stats().OpenConnections; got != readerMaxConns {
		t.Fatalf("reader open connections = %d, want %d", got, readerMaxConns)
	}
	for i, conn := range conns {
		if got := queryIntConn(t, conn, "PRAGMA query_only"); got != 1 {
			t.Fatalf("reader conn %d query_only = %d, want 1", i, got)
		}
		if got := queryIntConn(t, conn, "PRAGMA busy_timeout"); got != busyTimeoutMS {
			t.Fatalf("reader conn %d busy_timeout = %d, want %d", i, got, busyTimeoutMS)
		}
		if got := queryIntConn(t, conn, "PRAGMA foreign_keys"); got != 1 {
			t.Fatalf("reader conn %d foreign_keys = %d, want 1", i, got)
		}
		if got := queryStringConn(t, conn, "PRAGMA journal_mode"); !strings.EqualFold(got, "wal") {
			t.Fatalf("reader conn %d journal_mode = %q, want wal", i, got)
		}
		if _, writeErr := conn.ExecContext(ctx,
			`INSERT INTO targets(name, engine, flavor, host, port, mode) VALUES ('ro','mysql','','h',3306,'default')`); writeErr == nil {
			t.Fatalf("reader conn %d accepted a write", i)
		}
	}
	for _, conn := range conns {
		if closeErr := conn.Close(); closeErr != nil {
			t.Fatalf("close reader conn: %v", closeErr)
		}
	}

	// The single writer connection must carry the write-side pragmas too.
	writerConn, connErr := st.writer.Conn(ctx)
	if connErr != nil {
		t.Fatalf("acquire writer conn: %v", connErr)
	}
	defer func() { _ = writerConn.Close() }()
	if got := queryIntConn(t, writerConn, "PRAGMA query_only"); got != 0 {
		t.Fatalf("writer query_only = %d, want 0", got)
	}
	if got := queryIntConn(t, writerConn, "PRAGMA busy_timeout"); got != busyTimeoutMS {
		t.Fatalf("writer busy_timeout = %d, want %d", got, busyTimeoutMS)
	}
	if got := queryIntConn(t, writerConn, "PRAGMA foreign_keys"); got != 1 {
		t.Fatalf("writer foreign_keys = %d, want 1", got)
	}
	if got := queryIntConn(t, writerConn, "PRAGMA synchronous"); got != 1 {
		t.Fatalf("writer synchronous = %d, want 1 (NORMAL)", got)
	}
}

func TestSchemaVersionRecordedAndNewerVersionRejected(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(tempSQLiteDir(t), "schema.db")
	st, openErr := Open(path, nil)
	if openErr != nil {
		t.Fatal(openErr)
	}
	if got := queryInt(t, st.writer, "PRAGMA user_version"); got != schemaVersion {
		t.Fatalf("user_version = %d, want %d", got, schemaVersion)
	}
	if got := queryString(t, st.writer, "SELECT value FROM schema_meta WHERE key = 'schema_version'"); got != "3" {
		t.Fatalf("schema_meta schema_version = %q, want 3", got)
	}
	if _, execErr := st.writer.ExecContext(ctx, `PRAGMA user_version = 99`); execErr != nil {
		t.Fatal(execErr)
	}
	if closeErr := st.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if _, err := Open(path, nil); err == nil || !strings.Contains(err.Error(), "newer than supported") {
		t.Fatalf("Open with future schema version: got %v, want newer-than-supported error", err)
	}
}

func TestStoreRoundTripRedactionAndAudit(t *testing.T) {
	ctx := context.Background()
	st, path := openTestStore(t, []byte("sqlite-hmac-key"))
	now := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)

	// Targets: upsert semantics and stable ordering.
	if err := st.UpsertTarget(ctx, store.TargetRecord{Name: "db2", Engine: "postgresql", Host: "db2.internal", Port: 5432, Mode: core.ModeDefault}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertTarget(ctx, store.TargetRecord{Name: "db1", Engine: "mysql", Host: "db1.internal", Port: 3306, Mode: core.ModeDefault}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertTarget(ctx, store.TargetRecord{Name: "db1", Engine: "mysql", Flavor: "pxc", Host: "db1.internal", Port: 3307, Mode: core.ModeFull}); err != nil {
		t.Fatal(err)
	}
	targets, err := st.ListTargets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 2 || targets[0].Name != "db1" || targets[0].Port != 3307 || targets[0].Mode != core.ModeFull || targets[1].Name != "db2" {
		t.Fatalf("unexpected targets: %+v", targets)
	}

	// Scans: upsert, get, ordering.
	scan1 := store.ScanRecord{
		ScanID:          "scan-1",
		RoaguardVersion: "0.0.0-dev",
		StartedAt:       now,
		FinishedAt:      now.Add(time.Minute),
		Targets:         []core.TargetInfo{{Name: "db1", Engine: "mysql", Mode: core.ModeDefault, Version: "8.4.13", TLSVerified: true}},
	}
	scan2 := store.ScanRecord{
		ScanID:                  "scan-2",
		RoaguardVersion:         "0.0.0-dev",
		StartedAt:               now.Add(time.Hour),
		FinishedAt:              now.Add(2 * time.Hour),
		TLSVerificationDisabled: true,
		CustomChecksEnabled:     true,
		ScanDigestSHA256:        strings.Repeat("a", 64),
	}
	if saveErr := st.SaveScan(ctx, scan1); saveErr != nil {
		t.Fatal(saveErr)
	}
	if saveErr := st.SaveScan(ctx, scan2); saveErr != nil {
		t.Fatal(saveErr)
	}
	gotScan, err := st.GetScan(ctx, "scan-2")
	if err != nil {
		t.Fatal(err)
	}
	if !gotScan.TLSVerificationDisabled || !gotScan.CustomChecksEnabled || gotScan.ScanDigestSHA256 != scan2.ScanDigestSHA256 {
		t.Fatalf("scan round trip mismatch: %+v", gotScan)
	}
	scans, err := st.ListScans(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(scans) != 2 || scans[0].ScanID != "scan-2" || scans[1].ScanID != "scan-1" {
		t.Fatalf("unexpected scan order: %+v", scans)
	}

	// Findings: canary secrets and sensitive columns must be stripped before storage.
	findings := []core.Finding{
		{
			CheckID:  "RG-MY-AUTH-001",
			Target:   "db1",
			Title:    "No empty password",
			Severity: core.SeverityCritical,
			Domain:   "authentication",
			Kind:     core.KindConfig,
			Status:   core.StatusFail,
			RedactedEvidence: []map[string]any{
				{
					"account":               "root@%",
					"authentication_string": "$A$005$CANARY_SQLITE_MYSQL",
					"rolpassword":           "SCRAM-SHA-256$4096:CANARY_SQLITE_PG",
					"api_token":             "CANARY_SQLITE_TOKEN",
					"note":                  "postgres://user:CANARY_SQLITE_URI@host/db",
				},
			},
			Remediation:  "Set a strong password.",
			References:   []string{"https://dev.mysql.com/doc/refman/8.4/en/grant-tables.html"},
			BenchmarkRef: []string{"CIS-SAMPLE"},
		},
		{
			CheckID:       "RG-MY-AUTH-002",
			Target:        "db1",
			Title:         "No anonymous accounts",
			Severity:      core.SeverityHigh,
			Domain:        "authentication",
			Kind:          core.KindConfig,
			Status:        core.StatusPass,
			ErrorClass:    core.ErrEvaluation,
			Remediation:   "Remove anonymous accounts.",
			AdvisoryLabel: "bad label that should be rebuilt",
		},
	}
	if err = st.SaveFindings(ctx, "scan-1", findings); err != nil {
		t.Fatal(err)
	}
	gotFindings, err := st.ListFindings(ctx, "scan-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(gotFindings) != 2 {
		t.Fatalf("findings count = %d, want 2", len(gotFindings))
	}
	if gotFindings[0].CheckID != "RG-MY-AUTH-001" || gotFindings[0].Status != core.StatusFail {
		t.Fatalf("unexpected first finding: %+v", gotFindings[0])
	}
	if len(gotFindings[0].References) != 1 || len(gotFindings[0].BenchmarkRef) != 1 {
		t.Fatalf("references/benchmark refs lost: %+v", gotFindings[0])
	}
	// Invariant enforcement: PASS with an error class must become ERROR.
	if gotFindings[1].Status != core.StatusError {
		t.Fatalf("PASS with error class = %q, want ERROR", gotFindings[1].Status)
	}

	// Replacing findings removes old rows.
	if err = st.SaveFindings(ctx, "scan-1", findings[:1]); err != nil {
		t.Fatal(err)
	}
	gotFindings, err = st.ListFindings(ctx, "scan-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(gotFindings) != 1 {
		t.Fatalf("replaced findings count = %d, want 1", len(gotFindings))
	}

	if err = st.SaveReportMeta(ctx, store.ReportRecord{ReportID: "rep-1", ScanID: "scan-1", Format: "json", Path: "report.json", Digest: "digest", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}

	// Audit chain: append, verify, tamper detection.
	ev1, err := st.AppendAuditEvent(ctx, store.AuditEvent{Timestamp: now, Actor: "cli", Action: "scan.start", SourceIP: "127.0.0.1", Detail: "scan-1"})
	if err != nil {
		t.Fatal(err)
	}
	if ev1.Seq != 1 || ev1.PrevHash != "" || ev1.EventHash == "" {
		t.Fatalf("unexpected first audit event: %+v", ev1)
	}
	ev2, err := st.AppendAuditEvent(ctx, store.AuditEvent{Timestamp: now.Add(time.Second), Actor: "cli", Action: "scan.finish", SourceIP: "127.0.0.1", Detail: "scan-1"})
	if err != nil {
		t.Fatal(err)
	}
	if ev2.Seq != 2 || ev2.PrevHash != ev1.EventHash {
		t.Fatalf("unexpected second audit event: %+v", ev2)
	}
	if chainErr := st.VerifyAuditChain(ctx); chainErr != nil {
		t.Fatalf("VerifyAuditChain on clean log: %v", chainErr)
	}
	events, err := st.ListAuditEvents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || events[0].Seq != 1 || events[1].Seq != 2 {
		t.Fatalf("unexpected audit events: %+v", events)
	}
	if _, err = st.writer.ExecContext(ctx, `UPDATE audit_log SET detail = 'tampered' WHERE seq = 1`); err != nil {
		t.Fatal(err)
	}
	if chainErr := st.VerifyAuditChain(ctx); chainErr == nil {
		t.Fatal("expected VerifyAuditChain to detect tampering")
	}

	// JSON representation must not contain sensitive columns or canaries.
	blob, err := json.Marshal(gotFindings)
	if err != nil {
		t.Fatal(err)
	}
	banned := []string{
		"authentication_string", "rolpassword", "api_token",
		"CANARY_SQLITE_MYSQL", "CANARY_SQLITE_PG", "CANARY_SQLITE_TOKEN", "CANARY_SQLITE_URI",
	}
	for _, token := range banned {
		if strings.Contains(string(blob), token) {
			t.Fatalf("sensitive token %q present in findings JSON: %s", token, string(blob))
		}
	}

	// WAL and SHM files are still 0600 after writes.
	assertRestrictedFiles(t, path)

	// Raw database files (main, WAL, SHM) must not contain any canary either.
	if closeErr := st.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		raw, readErr := os.ReadFile(path + suffix)
		if readErr != nil {
			if errors.Is(readErr, os.ErrNotExist) {
				continue
			}
			t.Fatal(readErr)
		}
		// Raw scan checks canary values only: column/table names (e.g. the
		// M5a api_tokens schema) legitimately appear in sqlite_master.
		for _, token := range []string{"CANARY_SQLITE_MYSQL", "CANARY_SQLITE_PG", "CANARY_SQLITE_TOKEN", "CANARY_SQLITE_URI"} {
			if strings.Contains(string(raw), token) {
				t.Fatalf("sensitive token %q present in raw SQLite file %s", token, path+suffix)
			}
		}
	}

	// Reopen and confirm persistence and audit integrity survive a restart.
	reopened, reopenErr := Open(path, []byte("sqlite-hmac-key"))
	if reopenErr != nil {
		t.Fatalf("reopen: %v", reopenErr)
	}
	defer func() { _ = reopened.Close() }()
	persisted, err := reopened.ListFindings(ctx, "scan-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(persisted) != 1 || persisted[0].CheckID != "RG-MY-AUTH-001" {
		t.Fatalf("persisted findings mismatch: %+v", persisted)
	}
	if chainErr := reopened.VerifyAuditChain(ctx); chainErr == nil {
		t.Fatal("expected tampered audit chain to stay invalid after reopen")
	}
}

func TestStoreValidationAndErrors(t *testing.T) {
	ctx := context.Background()
	st, _ := openTestStore(t, nil)

	if err := st.UpsertTarget(ctx, store.TargetRecord{Name: "", Engine: "mysql"}); err == nil {
		t.Fatal("empty target name should fail")
	}
	if err := st.SaveScan(ctx, store.ScanRecord{ScanID: ""}); err == nil {
		t.Fatal("empty scan id should fail")
	}
	if err := st.SaveReportMeta(ctx, store.ReportRecord{ReportID: ""}); err == nil {
		t.Fatal("empty report id should fail")
	}
	if _, err := st.GetScan(ctx, "missing"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing scan: got %v, want ErrNotFound", err)
	}
	if err := st.SaveFindings(ctx, "missing", nil); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("findings for missing scan: got %v, want ErrNotFound", err)
	}
	if err := st.SaveFindings(ctx, "", nil); err == nil {
		t.Fatal("empty scan id for findings should fail")
	}
	empty, err := st.ListFindings(ctx, "missing")
	if err != nil {
		t.Fatal(err)
	}
	if len(empty) != 0 {
		t.Fatalf("findings for unknown scan = %v, want empty", empty)
	}
	if _, openErr := Open("", nil); openErr == nil {
		t.Fatal("empty path should fail")
	}
	if _, openErr := Open(filepath.Join(t.TempDir(), "bad?name.db"), nil); openErr == nil {
		t.Fatal("path containing '?' should fail")
	}

	// No scans yet: audit list is empty.
	events, err := st.ListAuditEvents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 0 {
		t.Fatalf("expected no audit events, got %d", len(events))
	}
	var nilStore *Store
	if err := nilStore.Close(); err != nil {
		t.Fatalf("nil Close: %v", err)
	}
}

func TestStoreConcurrency(t *testing.T) {
	ctx := context.Background()
	st, path := openTestStore(t, []byte("concurrency-key"))
	var wg sync.WaitGroup
	errCh := make(chan error, 32)

	const writers = 4
	const reads = 8
	const iterations = 30
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				scanID := fmt.Sprintf("w%d-%d", id, i)
				if saveErr := st.SaveScan(ctx, store.ScanRecord{
					ScanID:     scanID,
					StartedAt:  time.Now().UTC(),
					FinishedAt: time.Now().UTC(),
					Targets:    []core.TargetInfo{{Name: scanID, Engine: "mysql", Mode: core.ModeDefault, Version: "8.4.13", TLSVerified: true}},
				}); saveErr != nil {
					errCh <- fmt.Errorf("save scan %s: %w", scanID, saveErr)
					return
				}
				if saveErr := st.SaveFindings(ctx, scanID, []core.Finding{{
					CheckID:  "RG-MY-TLS-001",
					Target:   scanID,
					Title:    "Require secure transport",
					Severity: core.SeverityHigh,
					Domain:   "tls",
					Kind:     core.KindConfig,
					Status:   core.StatusPass,
					RedactedEvidence: []map[string]any{
						{"Variable_name": "require_secure_transport", "Value": "ON", "token": "CANARY_CONCURRENT"},
					},
					Remediation: "Enable secure transport.",
				}}); saveErr != nil {
					errCh <- fmt.Errorf("save findings %s: %w", scanID, saveErr)
					return
				}
				if _, auditErr := st.AppendAuditEvent(ctx, store.AuditEvent{
					Timestamp: time.Now().UTC(),
					Actor:     "worker",
					Action:    "write",
					Detail:    scanID,
				}); auditErr != nil {
					errCh <- fmt.Errorf("append audit %s: %w", scanID, auditErr)
					return
				}
			}
		}(w)
	}
	for r := 0; r < reads; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				if _, listErr := st.ListScans(ctx); listErr != nil {
					errCh <- fmt.Errorf("list scans: %w", listErr)
					return
				}
				if _, listErr := st.ListAuditEvents(ctx); listErr != nil {
					errCh <- fmt.Errorf("list audit: %w", listErr)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for runErr := range errCh {
		t.Fatalf("concurrent store error: %v", runErr)
	}
	assertRestrictedFiles(t, path)
	if chainErr := st.VerifyAuditChain(ctx); chainErr != nil {
		t.Fatalf("VerifyAuditChain after concurrency: %v", chainErr)
	}
	events, err := st.ListAuditEvents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != writers*iterations {
		t.Fatalf("audit events = %d, want %d", len(events), writers*iterations)
	}
	for i, ev := range events {
		if ev.Seq != int64(i+1) {
			t.Fatalf("audit seq gap at index %d: seq=%d", i, ev.Seq)
		}
	}
	scans, err := st.ListScans(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(scans) != writers*iterations {
		t.Fatalf("scans = %d, want %d", len(scans), writers*iterations)
	}
}
