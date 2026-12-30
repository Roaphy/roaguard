// SPDX-License-Identifier: Apache-2.0

package mysql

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

func (s *session) applySessionGuards(ctx context.Context, maxExecutionTimeMS, lockWaitTimeoutSec int) error {
	guards := []string{
		fmt.Sprintf("SET SESSION max_execution_time = %d", maxExecutionTimeMS),
		fmt.Sprintf("SET SESSION lock_wait_timeout = %d", lockWaitTimeoutSec),
	}
	for _, stmt := range guards {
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
		return queryResult{}, core.ErrConnection, errors.New("mysql session is closed")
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
	res, _, err := s.query(ctx,
		"SELECT VERSION() AS version, @@version_comment AS version_comment, @@read_only AS read_only, @@super_read_only AS super_read_only",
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
	if valueTruthy(row, "read_only") || valueTruthy(row, "super_read_only") {
		role = "replica"
	}
	tlsRes, _, tlsErr := s.query(ctx, "SHOW SESSION STATUS LIKE 'Ssl_cipher'", 4)
	if tlsErr != nil {
		return collector.Fingerprint{}, fmt.Errorf("read tls status: %w", tlsErr)
	}
	cipher := ""
	if len(tlsRes.Rows) > 0 {
		cipher = valueString(tlsRes.Rows[0], "Value")
	}
	return collector.Fingerprint{
		Engine:      "mysql",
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
		return "", errors.New("server reports MariaDB; use a MariaDB collector when available")
	case strings.Contains(lower, "percona xtradb cluster"):
		return "pxc", nil
	case strings.Contains(lower, "percona server"):
		return "percona", nil
	case strings.Contains(lower, "mysql"):
		return "mysql", nil
	}
	if configured != "" {
		return configured, nil
	}
	return "mysql", nil
}

var capabilityProbes = []struct {
	name  string
	query string
}{
	{name: "mysql.user", query: "SELECT Host FROM mysql.user LIMIT 0"},
	{name: "mysql.global_grants", query: "SELECT USER FROM mysql.global_grants LIMIT 0"},
	{name: "mysql.db", query: "SELECT Db FROM mysql.db LIMIT 0"},
	{name: "mysql.component", query: "SELECT component_urn FROM mysql.component LIMIT 0"},
	{name: "performance_schema.replication_connection_configuration", query: "SELECT 1 FROM performance_schema.replication_connection_configuration LIMIT 0"},
	{name: "roaguard_meta.v_accounts", query: "SELECT 1 FROM roaguard_meta.v_accounts LIMIT 0"},
	{name: "roaguard_meta.v_global_grants", query: "SELECT 1 FROM roaguard_meta.v_global_grants LIMIT 0"},
	{name: "roaguard_meta.v_schema_grants", query: "SELECT 1 FROM roaguard_meta.v_schema_grants LIMIT 0"},
	{name: "roaguard_meta.v_components", query: "SELECT 1 FROM roaguard_meta.v_components LIMIT 0"},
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
			errs = append(errs, fmt.Errorf("close mysql connection: %w", err))
		}
	}
	if s.db != nil {
		if err := s.db.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close mysql db: %w", err))
		}
	}
	return errors.Join(errs...)
}
