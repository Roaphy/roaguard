// SPDX-License-Identifier: Apache-2.0

package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"path/filepath"
	"strings"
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

// seedV2Database builds a schema-version-2 database by hand (v1 + v2 DDL
// only), with a target including M5a columns, an encrypted credential, an
// admin, a session, an API token, a scan + findings, and an HMAC audit chain.
func seedV2Database(t *testing.T, path string, hmacKey []byte) {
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
	for _, m := range migrations[:2] {
		for _, stmt := range m.stmts {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				t.Fatalf("v%d stmt: %v", m.version, err)
			}
		}
	}
	now := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
	targetsJSON := `[{"name":"db1","engine":"mysql","flavor":"percona","mode":"default","version":"8.0.36","tls_verified":true}]`
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO targets(name, engine, flavor, host, port, mode, database_name, username, tls_json, labels_json, params_json, credential_mode, credential_ref)
		 VALUES ('db1','mysql','percona','127.0.0.1',3306,'default','appdb','scanner','{"verify":true}','{"env":"prod"}','{"max_rows":5}','stored','')`); err != nil {
		t.Fatal(err)
	}
	nonce := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}
	ciphertext := []byte("encrypted-credential-canary-v2")
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO target_credentials(target_name, key_id, nonce, ciphertext, updated_at) VALUES ('db1','key-v2',?,?,?)`,
		nonce, ciphertext, formatTime(now)); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO web_admins(username, password_hash, created_at) VALUES ('admin','pbkdf2-sha256$1000$salt$hash',?)`,
		formatTime(now)); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO web_sessions(session_hash, admin, csrf_hash, created_at, expires_at, last_seen_at)
		 VALUES ('session-hash-v2','admin','csrf-hash-v2',?,?,?)`,
		formatTime(now), formatTime(now.Add(12*time.Hour)), formatTime(now.Add(time.Minute))); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO api_tokens(id, label, token_hash, prefix, created_at, last_used_at, revoked)
		 VALUES ('token-v2','ci','token-hash-v2','roa_abc',?,?,0)`,
		formatTime(now), formatTime(now.Add(2*time.Minute))); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO scans(scan_id, roaguard_version, started_at, finished_at, tls_verification_disabled, custom_checks_enabled, scan_digest_sha256, targets_json)
		 VALUES ('scan-v2-1','0.0.0-v2',?, ?,0,0,?,?)`,
		formatTime(now), formatTime(now.Add(time.Minute)), strings.Repeat("b", 64), targetsJSON); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO findings(scan_id, idx, check_id, target, title, severity, domain, kind, status, reason, remediation)
		 VALUES ('scan-v2-1',0,'RG-MY-TLS-001','db1','Require secure transport','high','tls','config','FAIL','OFF','Enable TLS.'),
		        ('scan-v2-1',1,'RG-MY-AUTH-002','db1','No anonymous accounts','high','authentication','config','PASS','none','Remove anonymous users.')`); err != nil {
		t.Fatal(err)
	}
	prev := ""
	for _, ev := range []store.AuditEvent{
		{Seq: 1, Timestamp: now, Actor: "cli", Action: "scan.started", Detail: "scan=scan-v2-1"},
		{Seq: 2, Timestamp: now.Add(time.Minute), Actor: "engine", Action: "scan.completed", Detail: "scan=scan-v2-1 targets=1 findings=2"},
	} {
		ev.PrevHash = prev
		ev.EventHash = store.ComputeAuditHash(hmacKey, prev, ev)
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO audit_log(seq, timestamp, actor, action, source_ip, detail, prev_hash, event_hash)
			 VALUES (?,?,?,?,'',?,?,?)`,
			ev.Seq, formatTime(ev.Timestamp), ev.Actor, ev.Action, ev.Detail, ev.PrevHash, ev.EventHash); err != nil {
			t.Fatal(err)
		}
		prev = ev.EventHash
	}
	if _, err := tx.ExecContext(ctx, `PRAGMA user_version = 2`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO schema_meta(key, value) VALUES ('schema_version','2')`); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// TestV2ToV3MigrationPreservesConsoleStateAndAuditChain upgrades a seeded v2
// database to v3 and proves targets, encrypted credentials, admin/session/API
// token state, scans, findings, and the HMAC audit hash chain survive intact.
func TestV2ToV3MigrationPreservesConsoleStateAndAuditChain(t *testing.T) {
	ctx := context.Background()
	hmacKey := []byte("v2-migration-hmac-key")
	path := filepath.Join(tempSQLiteDir(t), "v2.db")
	seedV2Database(t, path, hmacKey)

	rawDB, rawErr := sql.Open("sqlite", path+"?_busy_timeout=5000")
	if rawErr != nil {
		t.Fatal(rawErr)
	}
	if got := queryInt(t, rawDB, "PRAGMA user_version"); got != 2 {
		_ = rawDB.Close()
		t.Fatalf("seeded user_version = %d, want 2", got)
	}
	if closeErr := rawDB.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}

	st, openErr := Open(path, hmacKey)
	if openErr != nil {
		t.Fatalf("open v2 db under current code: %v", openErr)
	}
	defer func() { _ = st.Close() }()

	if got := queryInt(t, st.writer, "PRAGMA user_version"); got != schemaVersion {
		t.Fatalf("user_version = %d, want %d after migration", got, schemaVersion)
	}
	if got := queryString(t, st.writer, "SELECT value FROM schema_meta WHERE key = 'schema_version'"); got != "3" {
		t.Fatalf("schema_meta schema_version = %q, want 3", got)
	}
	waivers, listErr := st.ListWaivers(ctx)
	if listErr != nil {
		t.Fatalf("list waivers after migration: %v", listErr)
	}
	if len(waivers) != 0 {
		t.Fatalf("waivers after migration = %d, want 0", len(waivers))
	}
	now := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
	if err := st.CreateWaiver(ctx, store.WaiverRecord{
		ID: "waiver-v3", Target: "db1", CheckID: "RG-MY-TLS-001", Owner: "dba-team",
		Reason: "post migration", ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}); err != nil {
		t.Fatalf("create waiver after migration: %v", err)
	}
	waivers, listErr = st.ListWaivers(ctx)
	if listErr != nil || len(waivers) != 1 || waivers[0].ID != "waiver-v3" {
		t.Fatalf("waivers after create = %+v err=%v", waivers, listErr)
	}

	targets, targetsErr := st.ListTargets(ctx)
	if targetsErr != nil {
		t.Fatal(targetsErr)
	}
	if len(targets) != 1 {
		t.Fatalf("targets after migration = %+v, want 1", targets)
	}
	gotTarget := targets[0]
	if gotTarget.Name != "db1" || gotTarget.Engine != "mysql" || gotTarget.Flavor != "percona" ||
		gotTarget.Host != "127.0.0.1" || gotTarget.Port != 3306 || gotTarget.Mode != core.ModeDefault ||
		gotTarget.Database != "appdb" || gotTarget.Username != "scanner" ||
		gotTarget.TLSJSON != `{"verify":true}` || gotTarget.LabelsJSON != `{"env":"prod"}` ||
		gotTarget.ParamsJSON != `{"max_rows":5}` || gotTarget.CredentialMode != "stored" || gotTarget.CredentialRef != "" {
		t.Fatalf("migrated target = %+v", gotTarget)
	}
	cred, credErr := st.GetCredential(ctx, "db1")
	if credErr != nil {
		t.Fatalf("get migrated credential: %v", credErr)
	}
	if cred.KeyID != "key-v2" || !bytes.Equal(cred.Nonce, []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}) ||
		!bytes.Equal(cred.Ciphertext, []byte("encrypted-credential-canary-v2")) || !cred.UpdatedAt.Equal(now) {
		t.Fatalf("migrated credential = %+v", cred)
	}
	admin, adminErr := st.GetAdmin(ctx, "admin")
	if adminErr != nil {
		t.Fatalf("get migrated admin: %v", adminErr)
	}
	if admin.PasswordHash != "pbkdf2-sha256$1000$salt$hash" || !admin.CreatedAt.Equal(now) {
		t.Fatalf("migrated admin = %+v", admin)
	}
	sess, sessErr := st.GetSession(ctx, "session-hash-v2")
	if sessErr != nil {
		t.Fatalf("get migrated session: %v", sessErr)
	}
	if sess.Admin != "admin" || sess.CSRFHash != "csrf-hash-v2" || !sess.CreatedAt.Equal(now) ||
		!sess.ExpiresAt.Equal(now.Add(12*time.Hour)) || !sess.LastSeenAt.Equal(now.Add(time.Minute)) {
		t.Fatalf("migrated session = %+v", sess)
	}
	tok, tokErr := st.GetAPITokenByHash(ctx, "token-hash-v2")
	if tokErr != nil {
		t.Fatalf("get migrated api token: %v", tokErr)
	}
	if tok.ID != "token-v2" || tok.Label != "ci" || tok.Prefix != "roa_abc" || tok.Revoked ||
		!tok.CreatedAt.Equal(now) || !tok.LastUsedAt.Equal(now.Add(2*time.Minute)) {
		t.Fatalf("migrated api token = %+v", tok)
	}
	scan, scanErr := st.GetScan(ctx, "scan-v2-1")
	if scanErr != nil {
		t.Fatalf("get migrated scan: %v", scanErr)
	}
	if scan.RoaguardVersion != "0.0.0-v2" || scan.ScanDigestSHA256 != strings.Repeat("b", 64) ||
		len(scan.Targets) != 1 || scan.Targets[0].Name != "db1" {
		t.Fatalf("migrated scan = %+v", scan)
	}
	findings, findingsErr := st.ListFindings(ctx, "scan-v2-1")
	if findingsErr != nil {
		t.Fatal(findingsErr)
	}
	if len(findings) != 2 || findings[0].CheckID != "RG-MY-TLS-001" || findings[0].Status != core.StatusFail ||
		findings[1].CheckID != "RG-MY-AUTH-002" || findings[1].Status != core.StatusPass {
		t.Fatalf("migrated findings = %+v", findings)
	}
	if err := st.VerifyAuditChain(ctx); err != nil {
		t.Fatalf("audit chain broken after migration: %v", err)
	}
	events, eventsErr := st.ListAuditEvents(ctx)
	if eventsErr != nil {
		t.Fatal(eventsErr)
	}
	if len(events) != 2 || events[0].Seq != 1 || events[1].Seq != 2 || events[1].PrevHash != events[0].EventHash {
		t.Fatalf("migrated audit events = %+v", events)
	}
	if _, err := st.AppendAuditEvent(ctx, store.AuditEvent{
		Timestamp: now.Add(2 * time.Minute), Actor: "test", Action: "post.migration", Detail: "ok",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.VerifyAuditChain(ctx); err != nil {
		t.Fatalf("audit chain broken after post-migration append: %v", err)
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
		t.Fatalf("open v1 db under current code: %v", err)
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
