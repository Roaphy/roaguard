// SPDX-License-Identifier: Apache-2.0

// Package sentinel implements the M6c Redis Sentinel 7.x/8.x and Valkey
// Sentinel 7.2/8.x/9.x collector. It is a separate engine from the data-node
// Redis/Valkey collector: a Sentinel process speaks the same RESP protocol
// but exposes SENTINEL CONFIG GET / SENTINEL MASTERS instead of keyspace
// commands, and its ACL surface is different (client users vs the
// sentinel-user/sentinel-pass credentials Sentinel presents to masters).
//
// Security model: the scanner account is a restricted Sentinel ACL user
// with no key patterns and only read-only commands. SENTINEL SET,
// FAILOVER, RESET, MONITOR and REMOVE are always rejected by SelfCheck,
// as is SENTINEL CONFIG (which ACL cannot separate into GET-only) in
// default mode; full mode is the documented admin-tier exception for
// CONFIG. Sensitive values (sentinel-pass, master
// auth-pass/auth-user) are reduced to set/unset booleans in memory and the
// raw values never leave the collector.
package sentinel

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
	// DefaultPort is the IANA-assigned Redis/Valkey Sentinel port.
	DefaultPort = 26379
)

// Collector opens restricted Sentinel audit sessions.
type Collector struct {
	Allowlist    *netguard.Allowlist
	Resolver     secrets.Resolver
	DialTimeout  time.Duration
	QueryTimeout time.Duration
	MaxRows      int
}

// NewSentinel returns a collector for engine "sentinel".
func NewSentinel(allowlist *netguard.Allowlist, resolver secrets.Resolver) *Collector {
	return &Collector{
		Allowlist:    allowlist,
		Resolver:     resolver,
		DialTimeout:  defaultDialTimeout,
		QueryTimeout: defaultQueryTimeout,
		MaxRows:      defaultMaxRows,
	}
}

// Engine returns the collector engine name.
func (c *Collector) Engine() string { return "sentinel" }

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

// tlsHint appends a diagnostic hint when a connection failure looks like a
// plaintext-vs-TLS mismatch (the server closed the connection during the
// initial handshake). The secure-by-default TLS policy is unchanged; the
// hint only helps operators align the target tls settings with the server
// listener (for example tls.verify=false for a plaintext loopback port).
func tlsHint(err error) string {
	if err == nil {
		return ""
	}
	msg := strings.ToLower(err.Error())
	for _, marker := range []string{
		"eof", "handshake", "first record does not look like a tls handshake",
		"server selected protocol version", "tls: failed to verify certificate",
	} {
		if strings.Contains(msg, marker) {
			return " (hint: this looks like a TLS/plaintext mismatch — check the target tls settings against the server listener)"
		}
	}
	return ""
}

// Connect resolves credentials, builds the netguard dialer (with in-dialer
// TLS handshake when TLS is requested), and establishes one connection.
func (c *Collector) Connect(ctx context.Context, target collector.TargetSpec) (collector.Session, error) {
	if target.Engine != "" && !strings.EqualFold(target.Engine, "sentinel") {
		return nil, fmt.Errorf("sentinel collector cannot scan engine %q", target.Engine)
	}
	if c.Allowlist == nil {
		return nil, errors.New("sentinel collector: allowlist is required")
	}
	if strings.TrimSpace(target.Host) == "" {
		return nil, errors.New("sentinel collector: target host is required")
	}
	port := target.Port
	if port == 0 {
		port = DefaultPort
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("sentinel collector: invalid port %d", port)
	}
	creds, err := c.Resolver.Resolve(ctx, target.Auth)
	if err != nil {
		return nil, fmt.Errorf("sentinel target %q: resolve credentials: %w", target.Name, err)
	}

	dialer := netguard.NewDialer(c.Allowlist)
	dialer.DialTimeout = c.dialTimeout()

	// TLS policy mirrors the other collectors: only an explicit
	// tls.verify=false with no insecure opt-in and no certificate material
	// means plaintext; every other shape requests TLS (the inventory
	// default). go-redis uses the custom Dialer as-is, so the TLS
	// handshake MUST happen inside our dialer.
	var baseTLS *tls.Config
	tlsRequested := target.TLS.Verify || target.TLS.InsecureSkipVerify ||
		target.TLS.CAFile != "" || target.TLS.ClientCertFile != "" || target.TLS.ClientKeyFile != ""
	if tlsRequested {
		baseTLS, err = buildTLSConfig(target)
		if err != nil {
			return nil, fmt.Errorf("sentinel target %q: %s", target.Name, secrets.Scrub(err.Error(), creds.Password))
		}
	}

	dialFn := func(dialCtx context.Context, network, addr string) (net.Conn, error) {
		conn, dialErr := dialer.DialContext(dialCtx, network, addr)
		if dialErr != nil || baseTLS == nil {
			return conn, dialErr
		}
		host, _, splitErr := net.SplitHostPort(addr)
		if splitErr != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("sentinel dialer: %w", splitErr)
		}
		cfg, cfgErr := netguard.TLSConfigForHost(host, baseTLS)
		if cfgErr != nil {
			_ = conn.Close()
			return nil, cfgErr
		}
		tlsConn := tls.Client(conn, cfg)
		if hsErr := tlsConn.HandshakeContext(dialCtx); hsErr != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("sentinel TLS handshake with %s: %w", netguard.NormalizeHost(host), hsErr)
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
		return nil, fmt.Errorf("sentinel target %q: connect %s:%d: %s%s", target.Name, target.Host, port, secrets.Scrub(err.Error(), creds.Password), tlsHint(err))
	}
	sess := &session{
		target:       target,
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
