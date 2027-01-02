// SPDX-License-Identifier: Apache-2.0

// Package redis implements the M6b Redis 7.2+/8.x and Valkey 7.2+/8.x/9.x
// collector. One shared implementation serves both engines; the flavor is
// detected from INFO (valkey_version vs redis_version) and must match the
// configured target engine.
//
// Security model: the scanner account is a restricted ACL user with no
// keyspace access (no key patterns, no data commands). CONFIG GET results
// for sensitive parameters are reduced to set/unset booleans inside the
// collector and the raw values are discarded immediately; ACL LIST output
// is parsed structurally and password material never leaves the collector.
package redis

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	goredis "github.com/redis/go-redis/v9"

	"github.com/Roaphy/roaguard/internal/collector"
	"github.com/Roaphy/roaguard/internal/netguard"
	"github.com/Roaphy/roaguard/internal/secrets"
)

const (
	defaultDialTimeout  = 10 * time.Second
	defaultQueryTimeout = 5 * time.Second
	defaultMaxRows      = 1000
)

// Collector opens restricted Redis/Valkey audit sessions.
type Collector struct {
	Allowlist    *netguard.Allowlist
	Resolver     secrets.Resolver
	EngineName   string
	DialTimeout  time.Duration
	QueryTimeout time.Duration
	MaxRows      int
}

// NewRedis returns a collector for engine "redis".
func NewRedis(allowlist *netguard.Allowlist, resolver secrets.Resolver) *Collector {
	return New(allowlist, resolver, "redis")
}

// NewValkey returns a collector for engine "valkey".
func NewValkey(allowlist *netguard.Allowlist, resolver secrets.Resolver) *Collector {
	return New(allowlist, resolver, "valkey")
}

// New returns a collector bound to allowlist, resolver, and engine name.
func New(allowlist *netguard.Allowlist, resolver secrets.Resolver, engine string) *Collector {
	return &Collector{
		Allowlist:    allowlist,
		Resolver:     resolver,
		EngineName:   engine,
		DialTimeout:  defaultDialTimeout,
		QueryTimeout: defaultQueryTimeout,
		MaxRows:      defaultMaxRows,
	}
}

// Engine returns the configured engine name.
func (c *Collector) Engine() string {
	if c.EngineName != "" {
		return c.EngineName
	}
	return "redis"
}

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

// Connect resolves credentials, builds dialer (netguard + in-dialer TLS), and
// establishes one authenticated connection.
func (c *Collector) Connect(ctx context.Context, target collector.TargetSpec) (collector.Session, error) {
	engine := c.Engine()
	if target.Engine != "" && !strings.EqualFold(target.Engine, engine) {
		return nil, fmt.Errorf("redis collector cannot scan engine %q", target.Engine)
	}
	if c.Allowlist == nil {
		return nil, errors.New("redis collector: allowlist is required")
	}
	if strings.TrimSpace(target.Host) == "" {
		return nil, errors.New("redis collector: target host is required")
	}
	port := target.Port
	if port == 0 {
		if engine == "valkey" {
			port = 6379
		} else {
			port = 6379
		}
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("redis collector: invalid port %d", port)
	}
	creds, err := c.Resolver.Resolve(ctx, target.Auth)
	if err != nil {
		return nil, fmt.Errorf("redis target %q: resolve credentials: %w", target.Name, err)
	}

	dialer := netguard.NewDialer(c.Allowlist)
	dialer.DialTimeout = c.dialTimeout()

	// TLS policy mirrors the other collectors: only an explicit
	// tls.verify=false with no insecure opt-in and no certificate material
	// means plaintext; every other shape requests TLS.
	var baseTLS *tls.Config
	tlsRequested := target.TLS.Verify || target.TLS.InsecureSkipVerify ||
		target.TLS.CAFile != "" || target.TLS.ClientCertFile != "" || target.TLS.ClientKeyFile != ""
	if tlsRequested {
		baseTLS, err = buildTLSConfig(target)
		if err != nil {
			return nil, fmt.Errorf("redis target %q: %s", target.Name, secrets.Scrub(err.Error(), creds.Password))
		}
	}

	// go-redis: a custom Dialer overrides the library's own TLS wrapping, so
	// the TLS handshake MUST happen inside our dialer (pinned netguard TCP
	// dial, then tls.Client + HandshakeContext with a per-address
	// ServerName from netguard.TLSConfigForHost). Options.TLSConfig stays
	// nil, otherwise the library would double-wrap.
	dialFn := func(dialCtx context.Context, network, addr string) (net.Conn, error) {
		conn, dialErr := dialer.DialContext(dialCtx, network, addr)
		if dialErr != nil || baseTLS == nil {
			return conn, dialErr
		}
		host, _, splitErr := net.SplitHostPort(addr)
		if splitErr != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("redis dialer: %w", splitErr)
		}
		cfg, cfgErr := netguard.TLSConfigForHost(host, baseTLS)
		if cfgErr != nil {
			_ = conn.Close()
			return nil, cfgErr
		}
		tlsConn := tls.Client(conn, cfg)
		if hsErr := tlsConn.HandshakeContext(dialCtx); hsErr != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("redis TLS handshake with %s: %w", netguard.NormalizeHost(host), hsErr)
		}
		return tlsConn, nil
	}

	opts := &goredis.Options{
		Addr:         net.JoinHostPort(target.Host, strconv.Itoa(port)),
		Username:     creds.Username,
		Password:     creds.Password.Reveal(),
		DB:           0,
		Protocol:     3,
		Dialer:       dialFn,
		DialTimeout:  c.dialTimeout(),
		ReadTimeout:  c.queryTimeout(),
		WriteTimeout: c.dialTimeout(),
		MaxRetries:   -1,
		PoolSize:     1,
	}
	client := goredis.NewClient(opts)

	connectCtx, cancel := context.WithTimeout(ctx, c.dialTimeout()+c.queryTimeout())
	defer cancel()
	if err := client.Ping(connectCtx).Err(); err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("redis target %q: connect %s:%d: %s", target.Name, target.Host, port, secrets.Scrub(err.Error(), creds.Password))
	}
	sess := &session{
		target:       target,
		engine:       engine,
		client:       client,
		password:     creds.Password,
		queryTimeout: c.queryTimeout(),
		maxRows:      c.maxRows(),
		verifyTLS:    baseTLS != nil && !baseTLS.InsecureSkipVerify,
	}
	return sess, nil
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
	return base, nil
}
