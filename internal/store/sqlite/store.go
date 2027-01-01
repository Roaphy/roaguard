// SPDX-License-Identifier: Apache-2.0

// Package sqlite implements the roaguard persistence Repository with the
// pure-Go modernc.org/sqlite driver so release builds stay CGO-free.
//
// The store opens two pools against one database file:
//   - a single-connection writer pool (SetMaxOpenConns(1)) using
//     BEGIN IMMEDIATE transactions and the WAL journal;
//   - a separate read-only pool (query_only=ON) for list/get queries.
//
// Both pools set busy_timeout=5000, foreign_keys=ON, and synchronous=NORMAL.
package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite" // registers the "sqlite" database/sql driver

	"github.com/Roaphy/roaguard/internal/core"
	"github.com/Roaphy/roaguard/internal/evidence"
	"github.com/Roaphy/roaguard/internal/store"
)

const (
	readerMaxConns = 4
	busyTimeoutMS  = 5000
	schemaVersion  = 3
)

// migration is one ordered schema change. Each migration runs in its own
// transaction and records its version in PRAGMA user_version and schema_meta.
type migration struct {
	version int
	stmts   []string
}

var migrations = []migration{
	{
		version: 1,
		stmts: []string{
			`CREATE TABLE IF NOT EXISTS schema_meta (
				key TEXT PRIMARY KEY,
				value TEXT NOT NULL
			)`,
			`CREATE TABLE IF NOT EXISTS targets (
				name TEXT PRIMARY KEY,
				engine TEXT NOT NULL,
				flavor TEXT NOT NULL DEFAULT '',
				host TEXT NOT NULL,
				port INTEGER NOT NULL,
				mode TEXT NOT NULL
			)`,
			`CREATE TABLE IF NOT EXISTS scans (
				scan_id TEXT PRIMARY KEY,
				roaguard_version TEXT NOT NULL,
				started_at TEXT NOT NULL,
				finished_at TEXT NOT NULL,
				tls_verification_disabled INTEGER NOT NULL,
				custom_checks_enabled INTEGER NOT NULL,
				scan_digest_sha256 TEXT NOT NULL DEFAULT '',
				targets_json TEXT NOT NULL
			)`,
			`CREATE TABLE IF NOT EXISTS findings (
				scan_id TEXT NOT NULL,
				idx INTEGER NOT NULL,
				check_id TEXT NOT NULL,
				target TEXT NOT NULL,
				title TEXT NOT NULL,
				severity TEXT NOT NULL,
				domain TEXT NOT NULL,
				kind TEXT NOT NULL,
				status TEXT NOT NULL,
				reason TEXT NOT NULL DEFAULT '',
				error_class TEXT NOT NULL DEFAULT '',
				advisory_label TEXT NOT NULL DEFAULT '',
				redacted_evidence_json TEXT NOT NULL DEFAULT '',
				remediation TEXT NOT NULL,
				references_json TEXT NOT NULL DEFAULT '',
				benchmark_ref_json TEXT NOT NULL DEFAULT '',
				PRIMARY KEY (scan_id, idx),
				FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
			)`,
			`CREATE TABLE IF NOT EXISTS report_meta (
				report_id TEXT PRIMARY KEY,
				scan_id TEXT NOT NULL,
				format TEXT NOT NULL,
				path TEXT NOT NULL,
				digest TEXT NOT NULL,
				created_at TEXT NOT NULL
			)`,
			`CREATE TABLE IF NOT EXISTS audit_log (
				seq INTEGER PRIMARY KEY,
				timestamp TEXT NOT NULL,
				actor TEXT NOT NULL,
				action TEXT NOT NULL,
				source_ip TEXT NOT NULL,
				detail TEXT NOT NULL,
				prev_hash TEXT NOT NULL,
				event_hash TEXT NOT NULL
			)`,
		},
	},
	{
		// M5a console: single admin, hashed sessions/tokens, encrypted
		// credentials, and non-secret target extensions. Existing CLI tables
		// stay compatible; new target columns default to empty.
		version: 2,
		stmts: []string{
			`CREATE TABLE IF NOT EXISTS web_admins (
				username TEXT PRIMARY KEY,
				password_hash TEXT NOT NULL,
				created_at TEXT NOT NULL
			)`,
			`CREATE TABLE IF NOT EXISTS web_sessions (
				session_hash TEXT PRIMARY KEY,
				admin TEXT NOT NULL,
				csrf_hash TEXT NOT NULL,
				created_at TEXT NOT NULL,
				expires_at TEXT NOT NULL,
				last_seen_at TEXT NOT NULL
			)`,
			`CREATE TABLE IF NOT EXISTS api_tokens (
				id TEXT PRIMARY KEY,
				label TEXT NOT NULL DEFAULT '',
				token_hash TEXT NOT NULL,
				prefix TEXT NOT NULL DEFAULT '',
				created_at TEXT NOT NULL,
				last_used_at TEXT NOT NULL DEFAULT '',
				revoked INTEGER NOT NULL DEFAULT 0
			)`,
			`CREATE UNIQUE INDEX IF NOT EXISTS api_tokens_hash_idx ON api_tokens(token_hash)`,
			`CREATE TABLE IF NOT EXISTS target_credentials (
				target_name TEXT PRIMARY KEY,
				key_id TEXT NOT NULL,
				nonce BLOB NOT NULL,
				ciphertext BLOB NOT NULL,
				updated_at TEXT NOT NULL
			)`,
			`ALTER TABLE targets ADD COLUMN database_name TEXT NOT NULL DEFAULT ''`,
			`ALTER TABLE targets ADD COLUMN username TEXT NOT NULL DEFAULT ''`,
			`ALTER TABLE targets ADD COLUMN tls_json TEXT NOT NULL DEFAULT '{}'`,
			`ALTER TABLE targets ADD COLUMN labels_json TEXT NOT NULL DEFAULT '{}'`,
			`ALTER TABLE targets ADD COLUMN params_json TEXT NOT NULL DEFAULT '{}'`,
			`ALTER TABLE targets ADD COLUMN credential_mode TEXT NOT NULL DEFAULT ''`,
			`ALTER TABLE targets ADD COLUMN credential_ref TEXT NOT NULL DEFAULT ''`,
		},
	},
	{
		// M5d finding waivers: explicit, auditable, expiring acceptance of one
		// target + check ID. Expiry is evaluated at read time, never baked into
		// stored findings, so expired waivers automatically report FAIL again.
		version: 3,
		stmts: []string{
			`CREATE TABLE IF NOT EXISTS waivers (
				id TEXT PRIMARY KEY,
				target TEXT NOT NULL,
				check_id TEXT NOT NULL,
				owner TEXT NOT NULL,
				reason TEXT NOT NULL,
				expires_at TEXT NOT NULL,
				created_at TEXT NOT NULL,
				created_by TEXT NOT NULL DEFAULT ''
			)`,
			`CREATE INDEX IF NOT EXISTS waivers_target_check_idx ON waivers(target, check_id)`,
		},
	},
}

var _ store.Repository = (*Store)(nil)

// Store is a SQLite-backed store.Repository.
type Store struct {
	path     string
	writer   *sql.DB
	reader   *sql.DB
	hmacKey  []byte
	redactor evidence.Redactor
}

// Open creates or opens the SQLite database at path, applies the safety
// pragmas, and creates the schema if needed. A non-empty hmacKey makes the
// audit log chain use HMAC-SHA256; otherwise SHA-256 is used.
func Open(path string, hmacKey []byte) (*Store, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("sqlite database path is required")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve sqlite path: %w", err)
	}
	if strings.ContainsAny(abs, "?#") {
		return nil, fmt.Errorf("sqlite path %q must not contain '?' or '#'", abs)
	}
	if mkErr := os.MkdirAll(filepath.Dir(abs), 0o700); mkErr != nil {
		return nil, fmt.Errorf("create sqlite directory: %w", mkErr)
	}
	// Pre-create the database file with 0600 so SQLite never creates it with
	// a permissive default mode on Unix-like systems.
	pre, preErr := os.OpenFile(abs, os.O_RDWR|os.O_CREATE, 0o600)
	if preErr != nil {
		return nil, fmt.Errorf("create sqlite file: %w", preErr)
	}
	if closeErr := pre.Close(); closeErr != nil {
		return nil, fmt.Errorf("close sqlite file after create: %w", closeErr)
	}

	writer, writerErr := sql.Open("sqlite", writerDSN(abs))
	if writerErr != nil {
		return nil, fmt.Errorf("open sqlite writer: %w", writerErr)
	}
	writer.SetMaxOpenConns(1)
	writer.SetMaxIdleConns(1)
	reader, readerErr := sql.Open("sqlite", readerDSN(abs))
	if readerErr != nil {
		_ = writer.Close()
		return nil, fmt.Errorf("open sqlite reader: %w", readerErr)
	}
	reader.SetMaxOpenConns(readerMaxConns)
	reader.SetMaxIdleConns(readerMaxConns)

	keyCopy := append([]byte(nil), hmacKey...)
	s := &Store{
		path:     abs,
		writer:   writer,
		reader:   reader,
		hmacKey:  keyCopy,
		redactor: evidence.NewRedactor(),
	}

	ctx := context.Background()
	if pingErr := writer.PingContext(ctx); pingErr != nil {
		_ = s.Close()
		return nil, fmt.Errorf("ping sqlite writer: %w", pingErr)
	}
	if pingErr := reader.PingContext(ctx); pingErr != nil {
		_ = s.Close()
		return nil, fmt.Errorf("ping sqlite reader: %w", pingErr)
	}
	if migErr := s.migrate(ctx); migErr != nil {
		_ = s.Close()
		return nil, migErr
	}
	if permErr := s.restrictFilePerms(); permErr != nil {
		_ = s.Close()
		return nil, permErr
	}
	return s, nil
}

func writerDSN(abs string) string {
	return fmt.Sprintf("%s?_busy_timeout=%d&_foreign_keys=1&_journal_mode=WAL&_synchronous=NORMAL&_txlock=immediate", abs, busyTimeoutMS)
}

func readerDSN(abs string) string {
	return fmt.Sprintf("%s?_busy_timeout=%d&_foreign_keys=1&_journal_mode=WAL&_synchronous=NORMAL&_query_only=1", abs, busyTimeoutMS)
}

func (s *Store) restrictFilePerms() error {
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		p := s.path + suffix
		if err := os.Chmod(p, 0o600); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("restrict sqlite file permissions %s: %w", p, err)
		}
	}
	return nil
}

func (s *Store) migrate(ctx context.Context) error {
	tx, txErr := s.writer.BeginTx(ctx, nil)
	if txErr != nil {
		return fmt.Errorf("begin sqlite migration: %w", txErr)
	}
	defer func() { _ = tx.Rollback() }()
	var current int
	if curErr := tx.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&current); curErr != nil {
		return fmt.Errorf("read sqlite schema version: %w", curErr)
	}
	if current > schemaVersion {
		return fmt.Errorf("sqlite schema version %d is newer than supported %d", current, schemaVersion)
	}
	for _, m := range migrations {
		if m.version <= current {
			continue
		}
		for _, stmt := range m.stmts {
			if _, execErr := tx.ExecContext(ctx, stmt); execErr != nil {
				return fmt.Errorf("apply sqlite schema version %d: %w", m.version, execErr)
			}
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf(`PRAGMA user_version = %d`, m.version)); err != nil {
			return fmt.Errorf("set sqlite schema version %d: %w", m.version, err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO schema_meta(key, value) VALUES ('schema_version', ?)
			 ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
			strconv.Itoa(m.version),
		); err != nil {
			return fmt.Errorf("record sqlite schema version %d: %w", m.version, err)
		}
		current = m.version
	}
	if commitErr := tx.Commit(); commitErr != nil {
		return fmt.Errorf("commit sqlite schema: %w", commitErr)
	}
	return nil
}

// UpsertTarget inserts or updates target metadata by Name.
func (s *Store) UpsertTarget(ctx context.Context, target store.TargetRecord) error {
	if target.Name == "" {
		return errors.New("target name is required")
	}
	_, execErr := s.writer.ExecContext(ctx,
		`INSERT INTO targets(name, engine, flavor, host, port, mode, database_name, username, tls_json, labels_json, params_json, credential_mode, credential_ref)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(name) DO UPDATE SET
		   engine = excluded.engine,
		   flavor = excluded.flavor,
		   host = excluded.host,
		   port = excluded.port,
		   mode = excluded.mode,
		   database_name = excluded.database_name,
		   username = excluded.username,
		   tls_json = excluded.tls_json,
		   labels_json = excluded.labels_json,
		   params_json = excluded.params_json,
		   credential_mode = excluded.credential_mode,
		   credential_ref = excluded.credential_ref`,
		target.Name, target.Engine, target.Flavor, target.Host, target.Port, string(target.Mode),
		target.Database, target.Username, jsonOrEmpty(target.TLSJSON), jsonOrEmpty(target.LabelsJSON), jsonOrEmpty(target.ParamsJSON),
		target.CredentialMode, target.CredentialRef,
	)
	if execErr != nil {
		return fmt.Errorf("upsert target: %w", execErr)
	}
	return nil
}

// DeleteTarget removes target metadata by Name.
func (s *Store) DeleteTarget(ctx context.Context, name string) error {
	_, err := s.writer.ExecContext(ctx, `DELETE FROM targets WHERE name = ?`, name)
	if err != nil {
		return fmt.Errorf("delete target: %w", err)
	}
	return nil
}

// ListTargets returns all targets sorted by Name.
func (s *Store) ListTargets(ctx context.Context) ([]store.TargetRecord, error) {
	rows, queryErr := s.reader.QueryContext(ctx,
		`SELECT name, engine, flavor, host, port, mode, database_name, username, tls_json, labels_json, params_json, credential_mode, credential_ref FROM targets ORDER BY name ASC`)
	if queryErr != nil {
		return nil, fmt.Errorf("list targets: %w", queryErr)
	}
	defer func() { _ = rows.Close() }()
	out := make([]store.TargetRecord, 0)
	for rows.Next() {
		var rec store.TargetRecord
		var mode string
		if scanErr := rows.Scan(&rec.Name, &rec.Engine, &rec.Flavor, &rec.Host, &rec.Port, &mode,
			&rec.Database, &rec.Username, &rec.TLSJSON, &rec.LabelsJSON, &rec.ParamsJSON, &rec.CredentialMode, &rec.CredentialRef); scanErr != nil {
			return nil, fmt.Errorf("scan target row: %w", scanErr)
		}
		rec.Mode = core.ScanMode(mode)
		out = append(out, rec)
	}
	if rowsErr := rows.Err(); rowsErr != nil {
		return nil, fmt.Errorf("list targets rows: %w", rowsErr)
	}
	return out, nil
}

// SaveScan stores or replaces scan metadata keyed by ScanID.
func (s *Store) SaveScan(ctx context.Context, scan store.ScanRecord) error {
	if scan.ScanID == "" {
		return errors.New("scan id is required")
	}
	targetsJSON, marshalErr := json.Marshal(scan.Targets)
	if marshalErr != nil {
		return fmt.Errorf("marshal scan targets: %w", marshalErr)
	}
	customFlag := 0
	if scan.CustomChecksEnabled {
		customFlag = 1
	}
	tlsFlag := 0
	if scan.TLSVerificationDisabled {
		tlsFlag = 1
	}
	_, execErr := s.writer.ExecContext(ctx,
		`INSERT INTO scans(scan_id, roaguard_version, started_at, finished_at,
			tls_verification_disabled, custom_checks_enabled, scan_digest_sha256, targets_json)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(scan_id) DO UPDATE SET
		   roaguard_version = excluded.roaguard_version,
		   started_at = excluded.started_at,
		   finished_at = excluded.finished_at,
		   tls_verification_disabled = excluded.tls_verification_disabled,
		   custom_checks_enabled = excluded.custom_checks_enabled,
		   scan_digest_sha256 = excluded.scan_digest_sha256,
		   targets_json = excluded.targets_json`,
		scan.ScanID, scan.RoaguardVersion, formatTime(scan.StartedAt), formatTime(scan.FinishedAt),
		tlsFlag, customFlag, scan.ScanDigestSHA256, string(targetsJSON),
	)
	if execErr != nil {
		return fmt.Errorf("save scan: %w", execErr)
	}
	return nil
}

// GetScan returns the scan record for scanID or store.ErrNotFound.
func (s *Store) GetScan(ctx context.Context, scanID string) (store.ScanRecord, error) {
	row := s.reader.QueryRowContext(ctx,
		`SELECT scan_id, roaguard_version, started_at, finished_at,
			tls_verification_disabled, custom_checks_enabled, scan_digest_sha256, targets_json
		 FROM scans WHERE scan_id = ?`, scanID)
	rec, scanErr := scanScanRecord(row)
	if errors.Is(scanErr, sql.ErrNoRows) {
		return store.ScanRecord{}, store.ErrNotFound
	}
	if scanErr != nil {
		return store.ScanRecord{}, fmt.Errorf("get scan: %w", scanErr)
	}
	return rec, nil
}

// ListScans returns all stored scans sorted by StartedAt descending, then ScanID.
func (s *Store) ListScans(ctx context.Context) ([]store.ScanRecord, error) {
	rows, queryErr := s.reader.QueryContext(ctx,
		`SELECT scan_id, roaguard_version, started_at, finished_at,
			tls_verification_disabled, custom_checks_enabled, scan_digest_sha256, targets_json
		 FROM scans`)
	if queryErr != nil {
		return nil, fmt.Errorf("list scans: %w", queryErr)
	}
	defer func() { _ = rows.Close() }()
	out := make([]store.ScanRecord, 0)
	for rows.Next() {
		rec, scanErr := scanScanRecord(rows)
		if scanErr != nil {
			return nil, fmt.Errorf("scan scan row: %w", scanErr)
		}
		out = append(out, rec)
	}
	if rowsErr := rows.Err(); rowsErr != nil {
		return nil, fmt.Errorf("list scans rows: %w", rowsErr)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].StartedAt.Equal(out[j].StartedAt) {
			return out[i].StartedAt.After(out[j].StartedAt)
		}
		return out[i].ScanID < out[j].ScanID
	})
	return out, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanScanRecord(sc rowScanner) (store.ScanRecord, error) {
	var (
		rec        store.ScanRecord
		startedRaw string
		finished   string
		tlsFlag    int
		customFlag int
		targetsRaw string
	)
	if err := sc.Scan(&rec.ScanID, &rec.RoaguardVersion, &startedRaw, &finished,
		&tlsFlag, &customFlag, &rec.ScanDigestSHA256, &targetsRaw); err != nil {
		return store.ScanRecord{}, err
	}
	startedAt, parseErr := parseTime(startedRaw)
	if parseErr != nil {
		return store.ScanRecord{}, fmt.Errorf("parse started_at: %w", parseErr)
	}
	finishedAt, finishErr := parseTime(finished)
	if finishErr != nil {
		return store.ScanRecord{}, fmt.Errorf("parse finished_at: %w", finishErr)
	}
	rec.StartedAt = startedAt
	rec.FinishedAt = finishedAt
	rec.TLSVerificationDisabled = tlsFlag != 0
	rec.CustomChecksEnabled = customFlag != 0
	if targetsRaw != "" && targetsRaw != "null" {
		if unmarshalErr := json.Unmarshal([]byte(targetsRaw), &rec.Targets); unmarshalErr != nil {
			return store.ScanRecord{}, fmt.Errorf("unmarshal scan targets: %w", unmarshalErr)
		}
	}
	return rec, nil
}

// SaveFindings replaces findings for an existing scan after applying Layer-2
// redaction and deterministic status invariants.
func (s *Store) SaveFindings(ctx context.Context, scanID string, findings []core.Finding) error {
	if scanID == "" {
		return errors.New("scan id is required")
	}
	clean := store.PrepareFindings(findings, s.redactor)

	tx, txErr := s.writer.BeginTx(ctx, nil)
	if txErr != nil {
		return fmt.Errorf("begin save findings: %w", txErr)
	}
	defer func() { _ = tx.Rollback() }()

	var exists int
	if existsErr := tx.QueryRowContext(ctx, `SELECT 1 FROM scans WHERE scan_id = ?`, scanID).Scan(&exists); existsErr != nil {
		if errors.Is(existsErr, sql.ErrNoRows) {
			return fmt.Errorf("%w: scan %q", store.ErrNotFound, scanID)
		}
		return fmt.Errorf("check scan exists: %w", existsErr)
	}
	if _, delErr := tx.ExecContext(ctx, `DELETE FROM findings WHERE scan_id = ?`, scanID); delErr != nil {
		return fmt.Errorf("clear prior findings: %w", delErr)
	}
	for idx, f := range clean {
		evidenceJSON, marshalErr := marshalEvidence(f.RedactedEvidence)
		if marshalErr != nil {
			return marshalErr
		}
		refsJSON, refsErr := marshalStrings(f.References)
		if refsErr != nil {
			return refsErr
		}
		benchJSON, benchErr := marshalStrings(f.BenchmarkRef)
		if benchErr != nil {
			return benchErr
		}
		if _, insertErr := tx.ExecContext(ctx,
			`INSERT INTO findings(scan_id, idx, check_id, target, title, severity, domain, kind, status,
				reason, error_class, advisory_label, redacted_evidence_json, remediation, references_json, benchmark_ref_json)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			scanID, idx, f.CheckID, f.Target, f.Title, string(f.Severity), f.Domain, string(f.Kind), string(f.Status),
			f.Reason, string(f.ErrorClass), f.AdvisoryLabel, evidenceJSON, f.Remediation, refsJSON, benchJSON,
		); insertErr != nil {
			return fmt.Errorf("insert finding %d: %w", idx, insertErr)
		}
	}
	if commitErr := tx.Commit(); commitErr != nil {
		return fmt.Errorf("commit findings: %w", commitErr)
	}
	return nil
}

// ListFindings returns findings stored for scanID in original order.
func (s *Store) ListFindings(ctx context.Context, scanID string) ([]core.Finding, error) {
	rows, queryErr := s.reader.QueryContext(ctx,
		`SELECT check_id, target, title, severity, domain, kind, status,
			reason, error_class, advisory_label, redacted_evidence_json, remediation,
			references_json, benchmark_ref_json
		 FROM findings WHERE scan_id = ? ORDER BY idx ASC`, scanID)
	if queryErr != nil {
		return nil, fmt.Errorf("list findings: %w", queryErr)
	}
	defer func() { _ = rows.Close() }()
	out := make([]core.Finding, 0)
	for rows.Next() {
		var (
			f            core.Finding
			severity     string
			kind         string
			status       string
			errorClass   string
			evidenceJSON string
			refsJSON     string
			benchJSON    string
		)
		if scanErr := rows.Scan(&f.CheckID, &f.Target, &f.Title, &severity, &f.Domain, &kind, &status,
			&f.Reason, &errorClass, &f.AdvisoryLabel, &evidenceJSON, &f.Remediation,
			&refsJSON, &benchJSON); scanErr != nil {
			return nil, fmt.Errorf("scan finding row: %w", scanErr)
		}
		f.Severity = core.Severity(severity)
		f.Kind = core.CheckKind(kind)
		f.Status = core.Status(status)
		f.ErrorClass = core.ErrorClass(errorClass)
		evRows, evErr := unmarshalEvidence(evidenceJSON)
		if evErr != nil {
			return nil, evErr
		}
		f.RedactedEvidence = evRows
		refs, refsErr := unmarshalStrings(refsJSON)
		if refsErr != nil {
			return nil, refsErr
		}
		f.References = refs
		bench, benchErr := unmarshalStrings(benchJSON)
		if benchErr != nil {
			return nil, benchErr
		}
		f.BenchmarkRef = coreBenchmarkRef(bench)
		out = append(out, f)
	}
	if rowsErr := rows.Err(); rowsErr != nil {
		return nil, fmt.Errorf("list findings rows: %w", rowsErr)
	}
	return out, nil
}

// SaveReportMeta records metadata for an exported report.
func (s *Store) SaveReportMeta(ctx context.Context, rec store.ReportRecord) error {
	if rec.ReportID == "" {
		return errors.New("report id is required")
	}
	_, execErr := s.writer.ExecContext(ctx,
		`INSERT INTO report_meta(report_id, scan_id, format, path, digest, created_at)
		 VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT(report_id) DO UPDATE SET
		   scan_id = excluded.scan_id,
		   format = excluded.format,
		   path = excluded.path,
		   digest = excluded.digest,
		   created_at = excluded.created_at`,
		rec.ReportID, rec.ScanID, rec.Format, rec.Path, rec.Digest, formatTime(rec.CreatedAt),
	)
	if execErr != nil {
		return fmt.Errorf("save report metadata: %w", execErr)
	}
	return nil
}

// AppendAuditEvent appends ev to the hash-chained audit log inside a BEGIN
// IMMEDIATE transaction so concurrent writers cannot fork the chain.
func (s *Store) AppendAuditEvent(ctx context.Context, ev store.AuditEvent) (store.AuditEvent, error) {
	tx, txErr := s.writer.BeginTx(ctx, nil)
	if txErr != nil {
		return store.AuditEvent{}, fmt.Errorf("begin append audit event: %w", txErr)
	}
	defer func() { _ = tx.Rollback() }()

	var (
		lastSeq  int64
		lastHash string
	)
	rowErr := tx.QueryRowContext(ctx, `SELECT seq, event_hash FROM audit_log ORDER BY seq DESC LIMIT 1`).Scan(&lastSeq, &lastHash)
	switch {
	case errors.Is(rowErr, sql.ErrNoRows):
		ev.Seq = 1
		ev.PrevHash = ""
	case rowErr != nil:
		return store.AuditEvent{}, fmt.Errorf("read audit chain head: %w", rowErr)
	default:
		ev.Seq = lastSeq + 1
		ev.PrevHash = lastHash
	}
	ev.EventHash = store.ComputeAuditHash(s.hmacKey, ev.PrevHash, ev)
	if _, insertErr := tx.ExecContext(ctx,
		`INSERT INTO audit_log(seq, timestamp, actor, action, source_ip, detail, prev_hash, event_hash)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		ev.Seq, formatTime(ev.Timestamp), ev.Actor, ev.Action, ev.SourceIP, ev.Detail, ev.PrevHash, ev.EventHash,
	); insertErr != nil {
		return store.AuditEvent{}, fmt.Errorf("insert audit event: %w", insertErr)
	}
	if commitErr := tx.Commit(); commitErr != nil {
		return store.AuditEvent{}, fmt.Errorf("commit audit event: %w", commitErr)
	}
	return ev, nil
}

// ListAuditEvents returns all audit events in sequence order.
func (s *Store) ListAuditEvents(ctx context.Context) ([]store.AuditEvent, error) {
	rows, queryErr := s.reader.QueryContext(ctx,
		`SELECT seq, timestamp, actor, action, source_ip, detail, prev_hash, event_hash
		 FROM audit_log ORDER BY seq ASC`)
	if queryErr != nil {
		return nil, fmt.Errorf("list audit events: %w", queryErr)
	}
	defer func() { _ = rows.Close() }()
	out := make([]store.AuditEvent, 0)
	for rows.Next() {
		var (
			ev        store.AuditEvent
			timestamp string
		)
		if scanErr := rows.Scan(&ev.Seq, &timestamp, &ev.Actor, &ev.Action, &ev.SourceIP, &ev.Detail, &ev.PrevHash, &ev.EventHash); scanErr != nil {
			return nil, fmt.Errorf("scan audit row: %w", scanErr)
		}
		parsed, parseErr := parseTime(timestamp)
		if parseErr != nil {
			return nil, fmt.Errorf("parse audit timestamp: %w", parseErr)
		}
		ev.Timestamp = parsed
		out = append(out, ev)
	}
	if rowsErr := rows.Err(); rowsErr != nil {
		return nil, fmt.Errorf("list audit rows: %w", rowsErr)
	}
	return out, nil
}

// VerifyAuditChain verifies sequential linkage and hash integrity.
func (s *Store) VerifyAuditChain(ctx context.Context) error {
	events, err := s.ListAuditEvents(ctx)
	if err != nil {
		return err
	}
	if verifyErr := store.VerifyAuditEvents(s.hmacKey, events); verifyErr != nil {
		return fmt.Errorf("verify audit chain: %w", verifyErr)
	}
	return nil
}

// Close closes the reader and writer pools.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	var errs []error
	if s.reader != nil {
		if err := s.reader.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close sqlite reader: %w", err))
		}
	}
	if s.writer != nil {
		if err := s.writer.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close sqlite writer: %w", err))
		}
	}
	return errors.Join(errs...)
}

func jsonOrEmpty(s string) string {
	if s == "" {
		return "{}"
	}
	return s
}

func formatTime(t time.Time) string {
	return t.UTC().Format(time.RFC3339Nano)
}

func parseTime(raw string) (time.Time, error) {
	parsed, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse timestamp %q: %w", raw, err)
	}
	return parsed, nil
}

func marshalStrings(items []string) (string, error) {
	if len(items) == 0 {
		return "", nil
	}
	encoded, err := json.Marshal(items)
	if err != nil {
		return "", fmt.Errorf("marshal string list: %w", err)
	}
	return string(encoded), nil
}

func unmarshalStrings(raw string) ([]string, error) {
	if raw == "" || raw == "null" {
		return nil, nil
	}
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, fmt.Errorf("unmarshal string list: %w", err)
	}
	return out, nil
}

func marshalEvidence(rows []map[string]any) (string, error) {
	if len(rows) == 0 {
		return "", nil
	}
	encoded, err := json.Marshal(rows)
	if err != nil {
		return "", fmt.Errorf("marshal redacted evidence: %w", err)
	}
	return string(encoded), nil
}

func unmarshalEvidence(raw string) ([]map[string]any, error) {
	if raw == "" || raw == "null" {
		return nil, nil
	}
	var rows []map[string]any
	if err := json.Unmarshal([]byte(raw), &rows); err != nil {
		return nil, fmt.Errorf("unmarshal redacted evidence: %w", err)
	}
	return rows, nil
}

// coreBenchmarkRef keeps the finding field type unchanged while avoiding a
// package-level conversion helper in the hot path.
func coreBenchmarkRef(items []string) []string {
	if items == nil {
		return nil
	}
	return append([]string(nil), items...)
}
