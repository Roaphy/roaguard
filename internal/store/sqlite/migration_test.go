// SPDX-License-Identifier: Apache-2.0

package sqlite

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/Roaphy/roaguard/internal/core"
	"github.com/Roaphy/roaguard/internal/store"
)

// seedV1Database builds a schema-version-1 database by hand (v1 DDL only),
// with a target, a completed scan + finding, and a two-event audit chain.
func seedV1Database(t *testing.T, path string) {
	t.Helper()
	db, err := sql.Open("sqlite", path+"?_busy_timeout=5000")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	for _, stmt := range migrations[0].stmts {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			t.Fatalf("v1 stmt: %v", err)
		}
	}
	now := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
	targetsJSON := `[{"name":"db1","engine":"mysql","flavor":"","mode":"default","version":"8.0.36","tls_verified":true}]`
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO targets(name, engine, flavor, host, port, mode) VALUES ('db1','mysql','','127.0.0.1',3306,'default')`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO scans(scan_id, roaguard_version, started_at, finished_at, tls_verification_disabled, custom_checks_enabled, scan_digest_sha256, targets_json)
		 VALUES ('scan-v1-1','0.0.0-dev',?, ?,0,0,'',?)`,
		formatTime(now), formatTime(now.Add(time.Minute)), targetsJSON); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO findings(scan_id, idx, check_id, target, title, severity, domain, kind, status, reason, remediation)
		 VALUES ('scan-v1-1',0,'RG-MY-TLS-001','db1','Require secure transport','high','tls','config','PASS','ON','Enable TLS.')`); err != nil {
		t.Fatal(err)
	}
	prev := ""
	for i, ev := range []store.AuditEvent{
		{Seq: 1, Timestamp: now, Actor: "cli", Action: "scan.started", Detail: "scan=scan-v1-1"},
		{Seq: 2, Timestamp: now.Add(time.Minute), Actor: "engine", Action: "scan.completed", Detail: "scan=scan-v1-1 targets=1 findings=1"},
	} {
		ev.PrevHash = prev
		ev.EventHash = store.ComputeAuditHash(nil, prev, ev)
		_ = i
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO audit_log(seq, timestamp, actor, action, source_ip, detail, prev_hash, event_hash)
			 VALUES (?,?,?,?,'',?,?,?)`,
			ev.Seq, formatTime(ev.Timestamp), ev.Actor, ev.Action, ev.Detail, ev.PrevHash, ev.EventHash); err != nil {
			t.Fatal(err)
		}
		prev = ev.EventHash
	}
	if _, err := tx.ExecContext(ctx, `PRAGMA user_version = 1`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO schema_meta(key, value) VALUES ('schema_version','1')`); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// TestV1ToCurrentMigrationPreservesDataAndAuditChain upgrades a seeded v1
// database under the current schema (v3: M5a console state + M5d waivers):
// scans, findings, targets, and the audit hash chain must survive intact.
// (Fail-closed behaviour for a newer-than-supported schema is covered by
// TestSchemaVersionRecordedAndNewerVersionRejected.)
func TestV1ToCurrentMigrationPreservesDataAndAuditChain(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(tempSQLiteDir(t), "v1.db")
	seedV1Database(t, path)

	st, err := Open(path, nil)
	if err != nil {
		t.Fatalf("open v1 db under v2 code: %v", err)
	}
	defer func() { _ = st.Close() }()

	if got := queryInt(t, st.writer, "PRAGMA user_version"); got != schemaVersion {
		t.Fatalf("user_version = %d, want %d after migration", got, schemaVersion)
	}
	if got := queryString(t, st.writer, "SELECT value FROM schema_meta WHERE key = 'schema_version'"); got != "3" {
		t.Fatalf("schema_meta schema_version = %q, want 3", got)
	}

	scan, err := st.GetScan(ctx, "scan-v1-1")
	if err != nil {
		t.Fatalf("get migrated scan: %v", err)
	}
	if scan.RoaguardVersion != "0.0.0-dev" || len(scan.Targets) != 1 || scan.Targets[0].Name != "db1" {
		t.Fatalf("migrated scan = %+v", scan)
	}
	findings, err := st.ListFindings(ctx, "scan-v1-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].CheckID != "RG-MY-TLS-001" || findings[0].Status != core.StatusPass {
		t.Fatalf("migrated findings = %+v", findings)
	}
	targets, err := st.ListTargets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 1 || targets[0].Name != "db1" || targets[0].CredentialMode != "" {
		t.Fatalf("migrated targets = %+v", targets)
	}
	if err := st.VerifyAuditChain(ctx); err != nil {
		t.Fatalf("audit chain broken after migration: %v", err)
	}
	// Appending still works on the migrated chain.
	if _, err := st.AppendAuditEvent(ctx, store.AuditEvent{
		Timestamp: time.Now().UTC(), Actor: "test", Action: "post.migration", Detail: "ok",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.VerifyAuditChain(ctx); err != nil {
		t.Fatalf("audit chain broken after post-migration append: %v", err)
	}
}
