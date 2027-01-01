// SPDX-License-Identifier: Apache-2.0

package postgresql

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Roaphy/roaguard/internal/collector"
	"github.com/Roaphy/roaguard/internal/core"
	"github.com/Roaphy/roaguard/internal/secrets"
)

type session struct {
	target       collector.TargetSpec
	conn         *pgx.Conn
	password     secrets.Value
	queryTimeout time.Duration
	maxRows      int
	verifyTLS    bool
	closed       bool
}

type queryResult struct {
	Columns []string
	Rows    []map[string]any
}

func timeoutMillis(d time.Duration) int {
	ms := int(d.Milliseconds())
	if ms < 1 {
		return 1
	}
	return ms
}

func sessionGuardStatements(ms int) []string {
	return []string{
		fmt.Sprintf("SET statement_timeout = %d", ms),
		fmt.Sprintf("SET lock_timeout = %d", ms),
		fmt.Sprintf("SET idle_in_transaction_session_timeout = %d", 2*ms),
		"SET default_transaction_read_only = on",
		"SET search_path = pg_catalog",
	}
}

func transactionGuardStatements(ms int) []string {
	return []string{
		fmt.Sprintf("SET LOCAL statement_timeout = %d", ms),
		fmt.Sprintf("SET LOCAL lock_timeout = %d", ms),
	}
}

func (s *session) applySessionGuards(ctx context.Context) error {
	for _, stmt := range sessionGuardStatements(timeoutMillis(s.queryTimeout)) {
		if _, err := s.conn.Exec(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

func (s *session) scrub(err error) error {
	if err == nil {
		return nil
	}
	msg := secrets.Scrub(err.Error(), s.password)
	if msg == err.Error() {
		return err
	}
	return errors.New(msg)
}

// query runs one statement inside an explicit READ ONLY transaction with a
// bounded context and row cap. pgx renders TxOptions{AccessMode: ReadOnly} as
// "begin read only". The result and error class are returned separately so
// Fetch can pass deterministic classes to the evaluator.
func (s *session) query(ctx context.Context, sqlText string, maxRows int) (queryResult, core.ErrorClass, error) {
	if s.closed {
		return queryResult{}, core.ErrConnection, errors.New("postgresql session is closed")
	}
	if strings.TrimSpace(sqlText) == "" {
		return queryResult{}, core.ErrEvaluation, errors.New("empty query")
	}
	if maxRows <= 0 {
		maxRows = s.maxRows
	}
	qctx, cancel := context.WithTimeout(ctx, s.queryTimeout)
	defer cancel()

	tx, err := s.conn.BeginTx(qctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		class := classifyQueryError(qctx, err)
		return queryResult{}, class, s.scrub(fmt.Errorf("begin read-only transaction: %w", err))
	}
	defer func() {
		rctx, rcancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer rcancel()
		_ = tx.Rollback(rctx)
	}()

	for _, stmt := range transactionGuardStatements(timeoutMillis(s.queryTimeout)) {
		if _, guardErr := tx.Exec(qctx, stmt); guardErr != nil {
			class := classifyQueryError(qctx, guardErr)
			return queryResult{}, class, s.scrub(fmt.Errorf("apply transaction guards: %w", guardErr))
		}
	}

	rows, err := tx.Query(qctx, sqlText)
	if err != nil {
		class := classifyQueryError(qctx, err)
		return queryResult{}, class, s.scrub(fmt.Errorf("query failed: %w", err))
	}
	defer rows.Close()

	fields := rows.FieldDescriptions()
	cols := make([]string, len(fields))
	for i, f := range fields {
		cols[i] = string(f.Name)
	}
	out := make([]map[string]any, 0)
	for rows.Next() {
		if len(out) >= maxRows {
			return queryResult{}, core.ErrLimitExceeded, fmt.Errorf("result exceeded row cap %d", maxRows)
		}
		vals, valsErr := rows.Values()
		if valsErr != nil {
			class := classifyQueryError(qctx, valsErr)
			return queryResult{}, class, s.scrub(fmt.Errorf("read row: %w", valsErr))
		}
		if len(vals) != len(cols) {
			return queryResult{}, core.ErrEvaluation, fmt.Errorf("column/value count mismatch: %d columns, %d values", len(cols), len(vals))
		}
		row := make(map[string]any, len(cols))
		for i, col := range cols {
			row[col] = normalizeValue(vals[i])
		}
		out = append(out, row)
	}
	if rowsErr := rows.Err(); rowsErr != nil {
		class := classifyQueryError(qctx, rowsErr)
		return queryResult{}, class, s.scrub(fmt.Errorf("read rows: %w", rowsErr))
	}
	return queryResult{Columns: cols, Rows: out}, "", nil
}

func normalizeValue(v any) any {
	switch tv := v.(type) {
	case []byte:
		return string(tv)
	case time.Time:
		return tv.UTC().Format(time.RFC3339Nano)
	default:
		return v
	}
}

func valueString(row map[string]any, key string) string {
	for k, v := range row {
		if !strings.EqualFold(k, key) || v == nil {
			continue
		}
		if raw, ok := v.([]byte); ok {
			return strings.TrimSpace(string(raw))
		}
		return strings.TrimSpace(fmt.Sprint(v))
	}
	return ""
}

func boolValue(row map[string]any, key string) (bool, bool) {
	for k, v := range row {
		if !strings.EqualFold(k, key) || v == nil {
			continue
		}
		switch tv := v.(type) {
		case bool:
			return tv, true
		case int64:
			return tv != 0, true
		case int32:
			return tv != 0, true
		case int:
			return tv != 0, true
		case uint64:
			return tv != 0, true
		default:
			norm := strings.ToLower(strings.TrimSpace(fmt.Sprint(v)))
			switch norm {
			case "1", "on", "yes", "true", "t":
				return true, true
			case "0", "off", "no", "false", "f":
				return false, true
			default:
				return false, false
			}
		}
	}
	return false, false
}

// SelfCheck queries the current role's privilege flags and refuses roles that
// have privileges beyond the documented least-privilege scanner role.
func (s *session) SelfCheck(ctx context.Context) error {
	res, _, err := s.query(ctx, selfCheckSQL, 4)
	if err != nil {
		return fmt.Errorf("read own role privileges: %w", err)
	}
	if len(res.Rows) == 0 {
		return errors.New("role privilege query returned no rows")
	}
	return checkRolePrivileges(res.Rows[0])
}

// Fingerprint reads the server version, role, and TLS state.
func (s *session) Fingerprint(ctx context.Context) (collector.Fingerprint, error) {
	res, _, err := s.query(ctx,
		"SELECT pg_catalog.current_setting('server_version') AS version, pg_catalog.pg_is_in_recovery() AS in_recovery",
		4)
	if err != nil {
		return collector.Fingerprint{}, fmt.Errorf("fingerprint query: %w", err)
	}
	if len(res.Rows) == 0 {
		return collector.Fingerprint{}, errors.New("fingerprint query returned no rows")
	}
	row := res.Rows[0]
	version := valueString(row, "version")
	if version == "" {
		return collector.Fingerprint{}, errors.New("server returned an empty version")
	}
	inRecovery, found := boolValue(row, "in_recovery")
	if !found {
		return collector.Fingerprint{}, errors.New("fingerprint query did not return in_recovery")
	}
	role := "primary"
	if inRecovery {
		role = "replica"
	}
	return collector.Fingerprint{
		Engine:      "postgresql",
		Flavor:      "postgresql",
		Version:     version,
		Role:        role,
		TLSVerified: s.verifyTLS && s.tlsNegotiated(),
	}, nil
}

func (s *session) tlsNegotiated() bool {
	if s.conn == nil {
		return false
	}
	tlsConn, ok := s.conn.PgConn().Conn().(*tls.Conn)
	if !ok {
		return false
	}
	return tlsConn.ConnectionState().HandshakeComplete
}

var capabilityProbes = []struct {
	name  string
	query string
}{
	{name: "pg_catalog.pg_settings", query: "SELECT 1 FROM pg_catalog.pg_settings LIMIT 0"},
	{name: "pg_catalog.pg_hba_file_rules", query: "SELECT 1 FROM pg_catalog.pg_hba_file_rules LIMIT 0"},
	{name: "pg_catalog.pg_stat_ssl", query: "SELECT 1 FROM pg_catalog.pg_stat_ssl LIMIT 0"},
	{name: "pg_catalog.pg_roles", query: "SELECT 1 FROM pg_catalog.pg_roles LIMIT 0"},
	{name: "pg_catalog.pg_database", query: "SELECT 1 FROM pg_catalog.pg_database LIMIT 0"},
	{name: "pg_catalog.pg_proc", query: "SELECT 1 FROM pg_catalog.pg_proc LIMIT 0"},
	{name: "pg_catalog.pg_language", query: "SELECT 1 FROM pg_catalog.pg_language LIMIT 0"},
	{name: "pg_catalog.pg_auth_members", query: "SELECT 1 FROM pg_catalog.pg_auth_members LIMIT 0"},
	{name: "roaguard_meta.role_auth_state", query: "SELECT 1 FROM roaguard_meta.role_auth_state() LIMIT 0"},
}

// Capabilities probes readable metadata objects. Permission and missing-object
// errors mark a capability false; timeouts and transport failures propagate.
func (s *session) Capabilities(ctx context.Context) (collector.Capabilities, error) {
	caps := make(collector.Capabilities)
	for _, probe := range capabilityProbes {
		_, class, err := s.query(ctx, probe.query, 4)
		if err == nil {
			caps[probe.name] = true
			continue
		}
		switch class {
		case core.ErrPermissionDenied, core.ErrUnknownVariable:
			continue
		default:
			return nil, fmt.Errorf("capability probe %s: %w", probe.name, err)
		}
	}
	return caps, nil
}

// Fetch executes one registry statement in a read-only transaction and
// returns normalized rows. Only registry-supplied SQL reaches this method.
func (s *session) Fetch(ctx context.Context, ref collector.StatementRef) collector.FactResult {
	if strings.TrimSpace(ref.SQL) == "" {
		return collector.FactResult{ErrorClass: core.ErrEvaluation, Err: errors.New("empty statement SQL")}
	}
	res, class, err := s.query(ctx, ref.SQL, s.maxRows)
	if err != nil {
		return collector.FactResult{ErrorClass: class, Err: err}
	}
	return collector.FactResult{Columns: res.Columns, Rows: res.Rows}
}

// Close releases the dedicated PostgreSQL connection.
func (s *session) Close() error {
	if s.closed {
		return nil
	}
	s.closed = true
	if s.conn == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := s.conn.Close(ctx); err != nil {
		return fmt.Errorf("close postgresql connection: %w", err)
	}
	return nil
}
