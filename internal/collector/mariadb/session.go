// SPDX-License-Identifier: Apache-2.0

package mariadb

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Roaphy/roaguard/internal/collector"
	"github.com/Roaphy/roaguard/internal/core"
	"github.com/Roaphy/roaguard/internal/secrets"
)

type session struct {
	target       collector.TargetSpec
	db           *sql.DB
	conn         *sql.Conn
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

// sessionGuardStatements builds the MariaDB session guard SQL. MariaDB has
// no max_execution_time (MySQL-only, milliseconds); its equivalent is
// max_statement_time in SECONDS (double). Verified against MariaDB server
// sources for 10.11 and 11.4 (sql/sys_vars.cc).
func sessionGuardStatements(maxExecutionTimeMS, lockWaitTimeoutSec int) []string {
	maxStatementSeconds := float64(maxExecutionTimeMS) / 1000.0
	if maxStatementSeconds < 0.001 {
		maxStatementSeconds = 0.001
	}
	return []string{
		fmt.Sprintf("SET SESSION max_statement_time = %g", maxStatementSeconds),
		fmt.Sprintf("SET SESSION lock_wait_timeout = %d", lockWaitTimeoutSec),
	}
}

func (s *session) applySessionGuards(ctx context.Context, maxExecutionTimeMS, lockWaitTimeoutSec int) error {
	for _, stmt := range sessionGuardStatements(maxExecutionTimeMS, lockWaitTimeoutSec) {
		if _, err := s.conn.ExecContext(ctx, stmt); err != nil {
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

// query runs one statement inside a read-only transaction with a bounded
// context and row cap. The result and error class are returned separately so
// Fetch can pass deterministic classes to the evaluator.
func (s *session) query(ctx context.Context, sqlText string, maxRows int) (queryResult, core.ErrorClass, error) {
	if s.closed {
		return queryResult{}, core.ErrConnection, errors.New("mariadb session is closed")
	}
	if strings.TrimSpace(sqlText) == "" {
		return queryResult{}, core.ErrEvaluation, errors.New("empty query")
	}
	if maxRows <= 0 {
		maxRows = s.maxRows
	}
	qctx, cancel := context.WithTimeout(ctx, s.queryTimeout)
	defer cancel()

	tx, err := s.conn.BeginTx(qctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		class := classifyQueryError(qctx, err)
		return queryResult{}, class, s.scrub(fmt.Errorf("begin read-only transaction: %w", err))
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := tx.QueryContext(qctx, sqlText)
	if err != nil {
		class := classifyQueryError(qctx, err)
		return queryResult{}, class, s.scrub(fmt.Errorf("query failed: %w", err))
	}
	defer func() { _ = rows.Close() }()

	cols, err := rows.Columns()
	if err != nil {
		class := classifyQueryError(qctx, err)
		return queryResult{}, class, s.scrub(fmt.Errorf("read columns: %w", err))
	}
	out := make([]map[string]any, 0)
	for rows.Next() {
		if len(out) >= maxRows {
			return queryResult{}, core.ErrLimitExceeded, fmt.Errorf("result exceeded row cap %d", maxRows)
		}
		raw := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range raw {
			ptrs[i] = &raw[i]
		}
		if scanErr := rows.Scan(ptrs...); scanErr != nil {
			class := classifyQueryError(qctx, scanErr)
			return queryResult{}, class, s.scrub(fmt.Errorf("scan row: %w", scanErr))
		}
		row := make(map[string]any, len(cols))
		for i, col := range cols {
			row[col] = normalizeValue(raw[i])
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

func valueTruthy(row map[string]any, key string) bool {
	for k, v := range row {
		if !strings.EqualFold(k, key) || v == nil {
			continue
		}
		switch tv := v.(type) {
		case bool:
			return tv
		case int64:
			return tv != 0
		case uint64:
			return tv != 0
		case int:
			return tv != 0
		default:
			norm := strings.ToLower(strings.TrimSpace(fmt.Sprint(v)))
			return norm == "1" || norm == "on" || norm == "yes" || norm == "true"
		}
	}
	return false
}

// SelfCheck reads SHOW GRANTS and refuses accounts that have privileges beyond
// the documented least-privilege scanner grants.
func (s *session) SelfCheck(ctx context.Context) error {
	res, _, err := s.query(ctx, "SHOW GRANTS", 100)
	if err != nil {
		return fmt.Errorf("read own grants: %w", err)
	}
	if len(res.Rows) == 0 {
		return errors.New("SHOW GRANTS returned no rows")
	}
	grants := make([]string, 0, len(res.Rows))
	for _, row := range res.Rows {
		if len(res.Columns) == 0 {
			return errors.New("SHOW GRANTS returned no columns")
		}
		grants = append(grants, valueString(row, res.Columns[0]))
	}
	if err := checkGrants(grants); err != nil {
		return err
	}
	return nil
}

// Fingerprint reads the server version, flavor, role, and TLS cipher state.
func (s *session) Fingerprint(ctx context.Context) (collector.Fingerprint, error) {
	// MariaDB has no super_read_only variable (MySQL-only); role derives
	// from read_only alone.
	res, _, err := s.query(ctx,
		"SELECT VERSION() AS version, @@version_comment AS version_comment, @@read_only AS read_only",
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
	comment := valueString(row, "version_comment")
	flavor, err := detectFlavor(comment, s.target.Flavor)
	if err != nil {
		return collector.Fingerprint{}, err
	}
	role := "primary"
	if valueTruthy(row, "read_only") {
		role = "replica"
	}
	// Best-effort: cipher status naming varies by build; a missing status
	// variable must not fail fingerprinting (checks use variables, not this).
	cipher := ""
	if tlsRes, _, tlsErr := s.query(ctx, "SHOW SESSION STATUS LIKE 'Ssl_cipher'", 4); tlsErr == nil && len(tlsRes.Rows) > 0 {
		cipher = valueString(tlsRes.Rows[0], "Value")
	}
	return collector.Fingerprint{
		Engine:      "mariadb",
		Flavor:      flavor,
		Version:     version,
		Role:        role,
		TLSVerified: s.verifyTLS && cipher != "",
	}, nil
}

func detectFlavor(versionComment, configured string) (string, error) {
	lower := strings.ToLower(versionComment)
	switch {
	case strings.Contains(lower, "mariadb"):
		return "mariadb", nil
	case strings.Contains(lower, "percona"):
		return "", errors.New("server reports Percona Server; use the MySQL collector")
	case strings.Contains(lower, "mysql"):
		return "", errors.New("server reports MySQL; use the MySQL collector")
	}
	if configured != "" {
		return configured, nil
	}
	return "mariadb", nil
}

// capabilityProbes are MariaDB-specific: the mysql.user VIEW over
// global_priv and the Mode B
// roaguard_meta views. Names must match `requires` in checks/mariadb.yaml.
var capabilityProbes = []struct {
	name  string
	query string
}{
	{name: "mariadb.mysql_user_view", query: "SELECT Host FROM mysql.user LIMIT 0"},
	{name: "mariadb.db_table", query: "SELECT Db FROM mysql.db LIMIT 0"},
	{name: "mariadb.tables_priv", query: "SELECT Db FROM mysql.tables_priv LIMIT 0"},
	{name: "mariadb.global_priv", query: "SELECT Host FROM mysql.global_priv LIMIT 0"},
	{name: "roaguard_meta.v_accounts", query: "SELECT 1 FROM roaguard_meta.v_accounts LIMIT 0"},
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

// Close releases the dedicated connection and DB handle.
func (s *session) Close() error {
	if s.closed {
		return nil
	}
	s.closed = true
	var errs []error
	if s.conn != nil {
		if err := s.conn.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close mariadb connection: %w", err))
		}
	}
	if s.db != nil {
		if err := s.db.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close mariadb db: %w", err))
		}
	}
	return errors.Join(errs...)
}
