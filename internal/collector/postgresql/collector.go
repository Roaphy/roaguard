// SPDX-License-Identifier: Apache-2.0

// Package postgresql implements the Phase 1 PostgreSQL 15+ collector.
// Connections go through netguard's allowlist-enforcing, DNS-pinning dialer;
// TLS certificate hostname verification uses the original target hostname.
// pgx's own host resolver is bypassed so netguard performs the only DNS lookup
// and pins the validated address. Every query runs inside an explicit READ ONLY
// transaction with statement/lock/context timeouts and a row cap, and the
// scanner role's own privileges are self-checked before any check runs.
package postgresql

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Roaphy/roaguard/internal/collector"
	"github.com/Roaphy/roaguard/internal/core"
	"github.com/Roaphy/roaguard/internal/netguard"
	"github.com/Roaphy/roaguard/internal/secrets"
)

const (
	defaultDialTimeout  = 10 * time.Second
	defaultQueryTimeout = 5 * time.Second
	defaultMaxRows      = 1000
	defaultPort         = 5432
)

// Collector opens read-only PostgreSQL audit sessions.
type Collector struct {
	Allowlist    *netguard.Allowlist
	Resolver     secrets.Resolver
	DialTimeout  time.Duration
	QueryTimeout time.Duration
	MaxRows      int
}

// New returns a PostgreSQL collector bound to allowlist and resolver.
func New(allowlist *netguard.Allowlist, resolver secrets.Resolver) *Collector {
	return &Collector{
		Allowlist:    allowlist,
		Resolver:     resolver,
		DialTimeout:  defaultDialTimeout,
		QueryTimeout: defaultQueryTimeout,
		MaxRows:      defaultMaxRows,
	}
}

// Engine returns "postgresql".
func (c *Collector) Engine() string { return "postgresql" }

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

// Connect resolves the target's secret reference, opens one pinned TLS
// connection, and installs PostgreSQL session guards.
func (c *Collector) Connect(ctx context.Context, target collector.TargetSpec) (collector.Session, error) {
	if target.Engine != "" && !strings.EqualFold(target.Engine, "postgresql") {
		return nil, fmt.Errorf("postgresql collector cannot scan engine %q", target.Engine)
	}
	if c.Allowlist == nil {
		return nil, errors.New("postgresql collector: allowlist is required")
	}
	host := strings.TrimSpace(target.Host)
	if host == "" {
		return nil, errors.New("postgresql collector: target host is required")
	}
	if strings.HasPrefix(host, "/") || strings.HasPrefix(host, "\\") {
		return nil, errors.New("postgresql collector: unix socket paths are not supported")
	}
	port := target.Port
	if port == 0 {
		port = defaultPort
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("postgresql collector: invalid port %d", port)
	}
	creds, err := c.Resolver.Resolve(ctx, target.Auth)
	if err != nil {
		return nil, fmt.Errorf("postgresql target %q: resolve credentials: %w", target.Name, err)
	}
	cfg, err := c.driverConfig(target, host, port, creds)
	if err != nil {
		return nil, fmt.Errorf("postgresql target %q: %s", target.Name, secrets.Scrub(err.Error(), creds.Password))
	}

	connectCtx, cancel := context.WithTimeout(ctx, c.dialTimeout()+c.queryTimeout())
	defer cancel()
	conn, err := pgx.ConnectConfig(connectCtx, cfg)
	if err != nil {
		return nil, fmt.Errorf("postgresql target %q: connect %s:%d: %s", target.Name, host, port, secrets.Scrub(err.Error(), creds.Password))
	}
	sess := &session{
		target:       target,
		conn:         conn,
		password:     creds.Password,
		queryTimeout: c.queryTimeout(),
		maxRows:      c.maxRows(),
		verifyTLS:    cfg.TLSConfig != nil && !cfg.TLSConfig.InsecureSkipVerify,
	}
	if guardErr := sess.applySessionGuards(connectCtx); guardErr != nil {
		_ = sess.Close()
		return nil, fmt.Errorf("postgresql target %q: apply session guards: %s", target.Name, secrets.Scrub(guardErr.Error(), creds.Password))
	}
	return sess, nil
}

func (c *Collector) driverConfig(target collector.TargetSpec, host string, port int, creds secrets.Credentials) (*pgx.ConnConfig, error) {
	tlsCfg, err := buildTLSConfig(target, host)
	if err != nil {
		return nil, err
	}
	// pgx requires a config produced by ParseConfig. The static DSN carries no
	// secret and forces sslmode=disable only during parsing; every security-
	// relevant field is overwritten below, including TLS and fallbacks.
	cfg, err := pgx.ParseConfig("host=localhost port=5432 dbname=postgres user=roaguard_scan sslmode=disable")
	if err != nil {
		return nil, fmt.Errorf("prepare pgx config: %w", err)
	}
	dialer := netguard.NewDialer(c.Allowlist)
	dialer.DialTimeout = c.dialTimeout()

	database := strings.TrimSpace(target.Database)
	if database == "" {
		database = "postgres"
	}
	cfg.Host = host
	cfg.Port = uint16(port)
	cfg.Database = database
	cfg.User = creds.Username
	cfg.Password = creds.Password.Reveal()
	cfg.ConnectTimeout = c.dialTimeout()
	cfg.DialFunc = dialer.DialContext
	// Return the hostname unchanged so pgconn does not resolve DNS itself
	// before netguard validates and pins the address inside DialFunc.
	cfg.LookupFunc = passThroughLookup
	cfg.TLSConfig = tlsCfg
	cfg.Fallbacks = nil
	cfg.RuntimeParams = map[string]string{"application_name": "roaguard"}
	cfg.SSLCertMode = "allow"
	cfg.SSLNegotiation = "postgres"
	cfg.RequireAuth = ""
	cfg.ChannelBinding = "prefer"
	cfg.OAuthTokenProvider = nil
	return cfg, nil
}

// passThroughLookup makes pgconn hand the original hostname to DialFunc
// instead of resolving it with the system resolver. netguard.DialContext then
// performs the single validated, pinned resolution.
func passThroughLookup(_ context.Context, host string) ([]string, error) {
	return []string{host}, nil
}

func buildTLSConfig(target collector.TargetSpec, host string) (*tls.Config, error) {
	verify := target.TLS.Verify && !target.TLS.InsecureSkipVerify
	base := &tls.Config{
		MinVersion: tls.VersionTLS12,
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
	cfg, err := netguard.TLSConfigForHost(host, base)
	if err != nil {
		return nil, fmt.Errorf("build tls config: %w", err)
	}
	return cfg, nil
}

// classifyQueryError maps pgx/pgconn and context errors to deterministic classes.
func classifyQueryError(ctx context.Context, err error) core.ErrorClass {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return core.ErrTimeout
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "42501", "28P01", "28000":
			return core.ErrPermissionDenied
		case "42P01", "42703", "42883", "3F000":
			return core.ErrUnknownVariable
		case "57014", "55P03", "25P03":
			return core.ErrTimeout
		default:
			return core.ErrEvaluation
		}
	}
	return core.ErrEvaluation
}
