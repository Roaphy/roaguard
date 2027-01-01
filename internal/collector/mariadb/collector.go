// SPDX-License-Identifier: Apache-2.0

// Package mariadb implements the M6a MariaDB collector (10.11/11.4/11.8/12.3 LTS). It is intentionally separate from the MySQL collector: MariaDB SHOW GRANTS output, the mysql.user view over mysql.global_priv, flavor detection, and capability probes differ.
// Connections go through netguard's allowlist-enforcing, DNS-pinning dialer;
// TLS certificate hostname verification uses the original target hostname.
// Every query batch runs inside a read-only transaction with statement and
// lock timeouts, and the scanner account's own grants are self-checked before
// any check runs.
package mariadb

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
	defaultDialTimeout        = 10 * time.Second
	defaultQueryTimeout       = 5 * time.Second
	defaultMaxExecutionTimeMS = 5000
	defaultLockWaitTimeoutSec = 5
	defaultMaxRows            = 1000
)

// Collector opens read-only MariaDB audit sessions.
type Collector struct {
	Allowlist          *netguard.Allowlist
	Resolver           secrets.Resolver
	DialTimeout        time.Duration
	QueryTimeout       time.Duration
	MaxExecutionTimeMS int
	LockWaitTimeoutSec int
	MaxRows            int
}

// New returns a MariaDB collector bound to allowlist and resolver.
func New(allowlist *netguard.Allowlist, resolver secrets.Resolver) *Collector {
	return &Collector{
		Allowlist:          allowlist,
		Resolver:           resolver,
		DialTimeout:        defaultDialTimeout,
		QueryTimeout:       defaultQueryTimeout,
		MaxExecutionTimeMS: defaultMaxExecutionTimeMS,
		LockWaitTimeoutSec: defaultLockWaitTimeoutSec,
		MaxRows:            defaultMaxRows,
	}
}

// Engine returns "mariadb".
func (c *Collector) Engine() string { return "mariadb" }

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

func (c *Collector) maxExecutionTimeMS() int {
	if c.MaxExecutionTimeMS > 0 {
		return c.MaxExecutionTimeMS
	}
	return defaultMaxExecutionTimeMS
}

func (c *Collector) lockWaitTimeoutSec() int {
	if c.LockWaitTimeoutSec > 0 {
		return c.LockWaitTimeoutSec
	}
	return defaultLockWaitTimeoutSec
}

func (c *Collector) maxRows() int {
	if c.MaxRows > 0 {
		return c.MaxRows
	}
	return defaultMaxRows
}

// Connect resolves the target's secret reference, opens one pinned connection,
// and installs MariaDB session guards.
func (c *Collector) Connect(ctx context.Context, target collector.TargetSpec) (collector.Session, error) {
	if target.Engine != "" && !strings.EqualFold(target.Engine, "mariadb") {
		return nil, fmt.Errorf("mariadb collector cannot scan engine %q", target.Engine)
	}
	if c.Allowlist == nil {
		return nil, errors.New("mariadb collector: allowlist is required")
	}
	if strings.TrimSpace(target.Host) == "" {
		return nil, errors.New("mariadb collector: target host is required")
	}
	port := target.Port
	if port == 0 {
		port = 3306
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("mariadb collector: invalid port %d", port)
	}
	creds, err := c.Resolver.Resolve(ctx, target.Auth)
	if err != nil {
		return nil, fmt.Errorf("mariadb target %q: resolve credentials: %w", target.Name, err)
	}
	cfg, err := c.driverConfig(target, port, creds)
	if err != nil {
		return nil, fmt.Errorf("mariadb target %q: %s", target.Name, secrets.Scrub(err.Error(), creds.Password))
	}
	connector, err := mysqldriver.NewConnector(cfg)
	if err != nil {
		return nil, fmt.Errorf("mariadb target %q: build connector: %s", target.Name, secrets.Scrub(err.Error(), creds.Password))
	}
	db := sql.OpenDB(connector)
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	connectCtx, cancel := context.WithTimeout(ctx, c.dialTimeout()+defaultQueryTimeout)
	defer cancel()
	conn, err := db.Conn(connectCtx)
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("mariadb target %q: connect %s:%d: %s", target.Name, target.Host, port, secrets.Scrub(err.Error(), creds.Password))
	}
	sess := &session{
		target:       target,
		db:           db,
		conn:         conn,
		password:     creds.Password,
		queryTimeout: c.queryTimeout(),
		maxRows:      c.maxRows(),
		verifyTLS:    cfg.TLS != nil && !cfg.TLS.InsecureSkipVerify,
	}
	if guardErr := sess.applySessionGuards(connectCtx, c.maxExecutionTimeMS(), c.lockWaitTimeoutSec()); guardErr != nil {
		_ = sess.Close()
		return nil, fmt.Errorf("mariadb target %q: apply session guards: %s", target.Name, secrets.Scrub(guardErr.Error(), creds.Password))
	}
	return sess, nil
}

func (c *Collector) driverConfig(target collector.TargetSpec, port int, creds secrets.Credentials) (*mysqldriver.Config, error) {
	// MariaDB servers without TLS configured do not offer a TLS upgrade at
	// all (unlike MySQL's auto-CA). An explicit tls.verify=false (with no
	// insecure-skip opt-in and no certificate material) means plaintext by
	// inventory intent; every other shape requests TLS as before.
	var tlsCfg *tls.Config
	if target.TLS.Verify || target.TLS.InsecureSkipVerify || target.TLS.CAFile != "" || target.TLS.ClientCertFile != "" || target.TLS.ClientKeyFile != "" {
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
	cfg.DBName = target.Database
	cfg.Loc = time.UTC
	cfg.Timeout = c.dialTimeout()
	cfg.ReadTimeout = c.queryTimeout() + 5*time.Second
	cfg.WriteTimeout = c.dialTimeout()
	cfg.TLS = tlsCfg
	cfg.DialFunc = dialer.DialContext
	// Keep driver diagnostics out of stderr; deterministic errors are returned
	// through findings instead of printed as a side effect.
	cfg.Logger = log.New(io.Discard, "", 0)
	// Keep the driver on the narrowest protocol surface: no multi-statements,
	// no local file reads, no cleartext/old auth fallbacks, no plaintext TLS
	// fallback.
	cfg.MultiStatements = false
	cfg.AllowAllFiles = false
	cfg.AllowCleartextPasswords = false
	cfg.AllowOldPasswords = false
	cfg.AllowFallbackToPlaintext = false
	cfg.InterpolateParams = false
	// MariaDB's default account plugin is mysql_native_password; the driver
	// refuses it unless explicitly allowed. Legacy mysql_old_password stays
	// refused above.
	cfg.AllowNativePasswords = true
	return cfg, nil
}

func buildTLSConfig(target collector.TargetSpec) (*tls.Config, error) {
	verify := target.TLS.Verify && !target.TLS.InsecureSkipVerify
	base := &tls.Config{
		MinVersion: tls.VersionTLS12,
		// MariaDB servers built against wolfSSL have a history of TLS 1.3
		// handshake interop failures with Go clients ("invalid connection");
		// TLS 1.2 remains fully strong with modern cipher suites.
		MaxVersion: tls.VersionTLS12,
		// #nosec G402 -- verification is disabled only by explicit target
		// inventory opt-in, and the report stamps tls_verification_disabled.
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
	cfg, err := netguard.TLSConfigForHost(target.Host, base)
	if err != nil {
		return nil, fmt.Errorf("build tls config: %w", err)
	}
	return cfg, nil
}

// classifyQueryError maps driver and context errors to deterministic classes.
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
		case 1044, 1045, 1142, 1143, 1227:
			return core.ErrPermissionDenied
		case 1146, 1054, 1193:
			return core.ErrUnknownVariable
		case 1317, 3024:
			return core.ErrTimeout
		case 1040, 1205: // too many connections, lock wait timeout
			return core.ErrTimeout
		default:
			return core.ErrEvaluation
		}
	}
	return core.ErrEvaluation
}
