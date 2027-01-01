// SPDX-License-Identifier: Apache-2.0

// Package proxysql implements the M6a ProxySQL 3.x collector against the
// SQLite-backed admin interface (port 6032). It is deliberately isolated
// from the MySQL collector: no SET SESSION guards, no read-only transaction
// (the admin SQLite parser does not support MySQL transaction/session
// syntax), and no information_schema/mysql.* probes. Safety comes from
// context timeouts, row caps, and registry-curated SELECT statements only.
//
// Two credential tiers (Option B):
//   - default: admin-stats_credentials (read-only stats/monitor scope).
//     Self-check additionally proves main.* config tables are NOT readable.
//   - full: admin-admin_credentials (read-write). Requires explicit target
//     mode=full opt-in and a non-default credential (enforced in
//     SelfCheck); reports are stamped with a read-write warning by the
//     engine. Only boolean-projection statements ship for this tier.
package proxysql

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"

	"github.com/Roaphy/roaguard/internal/collector"
	"github.com/Roaphy/roaguard/internal/core"
	"github.com/Roaphy/roaguard/internal/netguard"
	"github.com/Roaphy/roaguard/internal/secrets"
)

const (
	defaultDialTimeout  = 10 * time.Second
	defaultQueryTimeout = 5 * time.Second
	defaultMaxRows      = 1000
)

// Collector opens read-only-by-construction ProxySQL admin sessions.
type Collector struct {
	Allowlist    *netguard.Allowlist
	Resolver     secrets.Resolver
	DialTimeout  time.Duration
	QueryTimeout time.Duration
	MaxRows      int
}

// New returns a ProxySQL collector bound to allowlist and resolver.
func New(allowlist *netguard.Allowlist, resolver secrets.Resolver) *Collector {
	return &Collector{
		Allowlist:    allowlist,
		Resolver:     resolver,
		DialTimeout:  defaultDialTimeout,
		QueryTimeout: defaultQueryTimeout,
		MaxRows:      defaultMaxRows,
	}
}

// Engine returns "proxysql".
func (c *Collector) Engine() string { return "proxysql" }

func (c *Collector) dialTimeout() time.Duration {
	if c.DialTimeout > 0 {
		return c.DialTimeout
	}
	return defaultDialTimeout
}

func (c *Collector) queryTimeout() time.Duration {
	if c.QueryTimeout > 0 {
		return c.QueryTimeout
	}
	return defaultQueryTimeout
}

func (c *Collector) maxRows() int {
	if c.MaxRows > 0 {
		return c.MaxRows
	}
	return defaultMaxRows
}

// Connect opens one admin connection. No session state is mutated: the
// ProxySQL admin interface must never receive SET/LOAD/SAVE from roaguard.
func (c *Collector) Connect(ctx context.Context, target collector.TargetSpec) (collector.Session, error) {
	if target.Engine != "" && !strings.EqualFold(target.Engine, "proxysql") {
		return nil, fmt.Errorf("proxysql collector cannot scan engine %q", target.Engine)
	}
	if c.Allowlist == nil {
		return nil, errors.New("proxysql collector: allowlist is required")
	}
	if strings.TrimSpace(target.Host) == "" {
		return nil, errors.New("proxysql collector: target host is required")
	}
	port := target.Port
	if port == 0 {
		port = 6032
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("proxysql collector: invalid port %d", port)
	}
	creds, err := c.Resolver.Resolve(ctx, target.Auth)
	if err != nil {
		return nil, fmt.Errorf("proxysql target %q: resolve credentials: %w", target.Name, err)
	}
	cfg, err := c.driverConfig(target, port, creds)
	if err != nil {
		return nil, fmt.Errorf("proxysql target %q: %s", target.Name, secrets.Scrub(err.Error(), creds.Password))
	}
	connector, err := mysqldriver.NewConnector(cfg)
	if err != nil {
		return nil, fmt.Errorf("proxysql target %q: build connector: %s", target.Name, secrets.Scrub(err.Error(), creds.Password))
	}
	db := sql.OpenDB(connector)
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	connectCtx, cancel := context.WithTimeout(ctx, c.dialTimeout()+c.queryTimeout())
	defer cancel()
	conn, err := db.Conn(connectCtx)
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("proxysql target %q: connect %s:%d: %s", target.Name, target.Host, port, secrets.Scrub(err.Error(), creds.Password))
	}
	sess := &session{
		target:       target,
		db:           db,
		conn:         conn,
		password:     creds.Password,
		queryTimeout: c.queryTimeout(),
		maxRows:      c.maxRows(),
		fullMode:     target.Mode == core.ModeFull,
	}
	return sess, nil
}

func (c *Collector) driverConfig(target collector.TargetSpec, port int, creds secrets.Credentials) (*mysqldriver.Config, error) {
	// ProxySQL's admin listener (6032) is plaintext MySQL protocol: it does
	// not offer a TLS upgrade like a database server. Only request TLS when
	// the target explicitly configured certificate material; otherwise the
	// driver stays on plaintext (the admin interface is expected to be
	// loopback/firewalled per the network checks).
	var tlsCfg *tls.Config
	if target.TLS.CAFile != "" || target.TLS.ClientCertFile != "" || target.TLS.ClientKeyFile != "" {
		var err error
		tlsCfg, err = buildTLSConfig(target)
		if err != nil {
			return nil, err
		}
	}
	dialer := netguard.NewDialer(c.Allowlist)
	dialer.DialTimeout = c.dialTimeout()
	cfg := mysqldriver.NewConfig()
	cfg.User = creds.Username
	cfg.Passwd = creds.Password.Reveal()
	cfg.Net = "tcp"
	cfg.Addr = net.JoinHostPort(target.Host, strconv.Itoa(port))
	cfg.Loc = time.UTC
	cfg.Timeout = c.dialTimeout()
	cfg.ReadTimeout = c.queryTimeout() + 5*time.Second
	cfg.WriteTimeout = c.dialTimeout()
	cfg.TLS = tlsCfg
	cfg.DialFunc = dialer.DialContext
	cfg.Logger = log.New(io.Discard, "", 0)
	cfg.MultiStatements = false
	cfg.AllowAllFiles = false
	cfg.AllowCleartextPasswords = false
	cfg.AllowOldPasswords = false
	cfg.AllowFallbackToPlaintext = false
	// ProxySQL admin has limited prepared-statement support; interpolation
	// keeps every query on the simple text protocol.
	cfg.InterpolateParams = true
	cfg.AllowNativePasswords = true
	return cfg, nil
}

func buildTLSConfig(target collector.TargetSpec) (*tls.Config, error) {
	verify := target.TLS.Verify && !target.TLS.InsecureSkipVerify
	base := &tls.Config{
		MinVersion: tls.VersionTLS12,
		// #nosec G402 -- verification disabled only by explicit inventory opt-in (stamped in reports).
		InsecureSkipVerify: !verify,
	}
	if strings.TrimSpace(target.TLS.CAFile) != "" {
		pemData, readErr := os.ReadFile(target.TLS.CAFile)
		if readErr != nil {
			return nil, fmt.Errorf("read tls ca_file: %w", readErr)
		}
		pool := x509.NewCertPool()
		if ok := pool.AppendCertsFromPEM(pemData); !ok {
			return nil, fmt.Errorf("tls ca_file %q contains no valid PEM certificates", target.TLS.CAFile)
		}
		base.RootCAs = pool
	}
	if target.TLS.ClientCertFile != "" || target.TLS.ClientKeyFile != "" {
		if target.TLS.ClientCertFile == "" || target.TLS.ClientKeyFile == "" {
			return nil, errors.New("tls client certificate and key must be set together")
		}
		cert, certErr := tls.LoadX509KeyPair(target.TLS.ClientCertFile, target.TLS.ClientKeyFile)
		if certErr != nil {
			return nil, fmt.Errorf("load tls client certificate: %w", certErr)
		}
		base.Certificates = []tls.Certificate{cert}
	}
	return netguard.TLSConfigForHost(target.Host, base)
}

type session struct {
	target       collector.TargetSpec
	db           *sql.DB
	conn         *sql.Conn
	password     secrets.Value
	queryTimeout time.Duration
	maxRows      int
	fullMode     bool
	closed       bool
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

type queryResult struct {
	Columns []string
	Rows    []map[string]any
}

// query runs one curated SELECT with a bounded context and row cap. There is
// deliberately no transaction wrapper: the ProxySQL admin SQLite parser does
// not implement MySQL transaction syntax.
func (s *session) query(ctx context.Context, sqlText string, maxRows int) (queryResult, core.ErrorClass, error) {
	if s.closed {
		return queryResult{}, core.ErrConnection, errors.New("proxysql session is closed")
	}
	trimmed := strings.TrimSpace(sqlText)
	if trimmed == "" {
		return queryResult{}, core.ErrEvaluation, errors.New("empty query")
	}
	if !strings.HasPrefix(strings.ToUpper(trimmed), "SELECT") {
		return queryResult{}, core.ErrEvaluation, errors.New("proxysql collector only executes SELECT statements")
	}
	if maxRows <= 0 {
		maxRows = s.maxRows
	}
	qctx, cancel := context.WithTimeout(ctx, s.queryTimeout)
	defer cancel()

	rows, err := s.conn.QueryContext(qctx, sqlText)
	if err != nil {
		return queryResult{}, classifyQueryError(qctx, err), s.scrub(fmt.Errorf("query failed: %w", err))
	}
	defer func() { _ = rows.Close() }()
	cols, err := rows.Columns()
	if err != nil {
		return queryResult{}, classifyQueryError(qctx, err), s.scrub(fmt.Errorf("read columns: %w", err))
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
			return queryResult{}, classifyQueryError(qctx, scanErr), s.scrub(fmt.Errorf("scan row: %w", scanErr))
		}
		row := make(map[string]any, len(cols))
		for i, col := range cols {
			row[col] = normalizeValue(raw[i])
		}
		out = append(out, row)
	}
	if rowsErr := rows.Err(); rowsErr != nil {
		return queryResult{}, classifyQueryError(qctx, rowsErr), s.scrub(fmt.Errorf("read rows: %w", rowsErr))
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

// Fingerprint reads the real ProxySQL version via the admin handler's
// version() interception (the handshake version is emulated MySQL 5.5).
func (s *session) Fingerprint(ctx context.Context) (collector.Fingerprint, error) {
	res, _, err := s.query(ctx, "SELECT version() AS version", 4)
	if err != nil {
		return collector.Fingerprint{}, fmt.Errorf("fingerprint query: %w", err)
	}
	if len(res.Rows) == 0 {
		return collector.Fingerprint{}, errors.New("fingerprint query returned no rows")
	}
	// The admin version() intercept rewrites the whole statement to
	// SELECT '<ver>' AS 'version()', discarding any SELECT alias, so the
	// result column is literally named "version()".
	version := valueString(res.Rows[0], "version")
	if version == "" {
		version = valueString(res.Rows[0], "version()")
	}
	if version == "" {
		for _, v := range res.Rows[0] {
			version = strings.TrimSpace(fmt.Sprint(v))
			break
		}
	}
	// version() may include codename/enterprise suffixes; keep the leading
	// numeric token for range/lifecycle evaluation.
	if fields := strings.Fields(version); len(fields) > 0 {
		version = fields[0]
	}
	if version == "" {
		return collector.Fingerprint{}, errors.New("server returned an empty version")
	}
	return collector.Fingerprint{
		Engine:  "proxysql",
		Flavor:  "proxysql",
		Version: version,
		Role:    "proxy",
	}, nil
}

// SelfCheck enforces the two-tier credential boundary:
//   - default mode: stats schema readable AND main config NOT readable.
//   - full mode: main readable AND the admin credential is not the factory
//     default (boolean projection only; the credential value itself is
//     never selected).
//
// isFactoryDefaultOwnCredential reports whether the scanner's OWN login
// pair is the factory default. Rejection is scoped to the scanner's own
// credential: a dedicated scanner admin entry may coexist with a residual
// admin:admin entry in the list, which RG-PX-AUTH-001 then reports as FAIL
// instead of aborting the scan.
func isFactoryDefaultOwnCredential(username, password string) bool {
	return username == "admin" && password == "admin"
}

func (s *session) SelfCheck(ctx context.Context) error {
	if s.fullMode {
		if isFactoryDefaultOwnCredential(s.target.Auth.Username, s.password.Reveal()) {
			return errors.New("refusing to scan with the factory-default admin:admin credential; set a dedicated non-default admin credential")
		}
		res, _, err := s.query(ctx,
			"SELECT CASE WHEN variable_value = 'admin:admin' THEN 1 ELSE 0 END AS is_default_admin FROM main.global_variables WHERE variable_name = 'admin-admin_credentials'", 4)
		if err != nil {
			return fmt.Errorf("full-mode self-check requires admin credentials that can read main.global_variables: %w", err)
		}
		if len(res.Rows) == 0 {
			return errors.New("full-mode self-check requires admin credentials (admin-admin_credentials row not readable: stats-tier credential cannot read main config; use mode=default or supply admin credentials)")
		}
		if valueString(res.Rows[0], "is_default_admin") == "1" {
			return errors.New("refusing to scan with the factory-default admin:admin credential; set a dedicated non-default admin credential")
		}
		return nil
	}
	if _, _, err := s.query(ctx, "SELECT Variable_Name FROM stats.stats_mysql_global LIMIT 0", 4); err != nil {
		return fmt.Errorf("default-mode self-check requires stats credentials that can read stats.stats_mysql_global: %w", err)
	}
	// Stats sessions execute against a separate statsdb that also contains a
	// compatibility global_variables shim table, so "no error" on
	// main.global_variables does NOT imply admin tier. The distinguishing
	// probe is the existence of the admin-admin_credentials row itself
	// (name only; its value is never selected).
	res, _, err := s.query(ctx, "SELECT variable_name FROM main.global_variables WHERE variable_name = 'admin-admin_credentials' LIMIT 1", 4)
	if err == nil && len(res.Rows) > 0 {
		return errors.New("default mode requires stats-only credentials (admin config readable: account is admin-tier; use mode=full explicitly)")
	}
	return nil
}

var capabilityProbes = []struct {
	name  string
	query string
}{
	{name: "proxysql.stats_mysql_global", query: "SELECT Variable_Name FROM stats.stats_mysql_global LIMIT 0"},
	{name: "proxysql.stats_proxysql_global", query: "SELECT Variable_Name FROM stats.stats_proxysql_global LIMIT 0"},
	{name: "proxysql.stats_tls_certificates", query: "SELECT cert_type FROM stats.stats_tls_certificates LIMIT 0"},
	// Row-existence probe: stats sessions see a global_variables shim
	// without config rows, so LIMIT 0 would falsely report admin-tier access.
	{name: "proxysql.main_global_variables", query: "SELECT variable_name FROM main.global_variables WHERE variable_name = 'admin-admin_credentials' LIMIT 1"},
	{name: "proxysql.main_mysql_users", query: "SELECT username FROM main.mysql_users LIMIT 0"},
	{name: "proxysql.main_mysql_servers", query: "SELECT hostgroup FROM main.mysql_servers LIMIT 0"},
	{name: "proxysql.main_mysql_query_rules", query: "SELECT rule_id FROM main.mysql_query_rules LIMIT 0"},
	{name: "proxysql.monitor_connect_log", query: "SELECT * FROM monitor.mysql_server_connect_log LIMIT 0"},
}

// Capabilities probes readable ProxySQL schemas. Permission errors mark the
// capability false (the common stats-tier case for main.*); transport and
// timeout failures propagate.
func (s *session) Capabilities(ctx context.Context) (collector.Capabilities, error) {
	caps := make(collector.Capabilities)
	for _, probe := range capabilityProbes {
		res, class, err := s.query(ctx, probe.query, 4)
		if err == nil {
			// main_global_variables is an existence probe (see SelfCheck):
			// stats sessions query a shim table with no config rows.
			if probe.name == "proxysql.main_global_variables" && len(res.Rows) == 0 {
				continue
			}
			caps[probe.name] = true
			continue
		}
		switch class {
		case core.ErrPermissionDenied, core.ErrUnknownVariable, core.ErrEvaluation:
			continue
		default:
			return nil, fmt.Errorf("capability probe %s: %w", probe.name, err)
		}
	}
	return caps, nil
}

// Fetch executes one registry statement. Only SELECT statements ever reach
// the admin interface from roaguard.
func (s *session) Fetch(ctx context.Context, ref collector.StatementRef) collector.FactResult {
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
			errs = append(errs, fmt.Errorf("close proxysql connection: %w", err))
		}
	}
	if s.db != nil {
		if err := s.db.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close proxysql db: %w", err))
		}
	}
	return errors.Join(errs...)
}

func classifyQueryError(ctx context.Context, err error) core.ErrorClass {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return core.ErrTimeout
	}
	var mysqlErr *mysqldriver.MySQLError
	if errors.As(err, &mysqlErr) {
		switch mysqlErr.Number {
		case 1044, 1045, 1142, 1143, 1227, 1370:
			return core.ErrPermissionDenied
		case 1146, 1054, 1193:
			return core.ErrUnknownVariable
		case 1317, 3024, 1205:
			return core.ErrTimeout
		default:
			return core.ErrEvaluation
		}
	}
	// ProxySQL admin surfaces many SQLite/parser failures as generic driver
	// errors; permission-shaped messages still classify deterministically.
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "permission") || strings.Contains(msg, "denied") || strings.Contains(msg, "not authorized") || strings.Contains(msg, "readonly") || strings.Contains(msg, "read-only") {
		return core.ErrPermissionDenied
	}
	if strings.Contains(msg, "no such table") || strings.Contains(msg, "no such column") || strings.Contains(msg, "unknown") {
		return core.ErrUnknownVariable
	}
	return core.ErrEvaluation
}
