// SPDX-License-Identifier: Apache-2.0

// Package mongodb implements the M6b MongoDB 6.0/7.0/8.0/9.0 collector.
//
// Security model: direct connections only (SetDirect) so the driver never
// dials undiscovered replica-set members; every dial goes through
// netguard's DNS-pinning dialer. The scanner custom role carries cluster
// monitor actions plus usersInfo (forAllDBs) and NO find privileges.
// usersInfo is requested with showCredentials:false/showCustomData:false
// and credential fields are additionally stripped at collection time;
// getCmdLineOpts is projected to an explicit non-secret field allowlist
// (raw config blobs may contain LDAP/KMIP passwords and are never stored).
package mongodb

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

	"github.com/Roaphy/roaguard/internal/collector"
	"github.com/Roaphy/roaguard/internal/netguard"
	"github.com/Roaphy/roaguard/internal/secrets"

	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/readpref"
)

const (
	defaultDialTimeout  = 10 * time.Second
	defaultQueryTimeout = 5 * time.Second
	defaultMaxRows      = 1000
)

// Collector opens direct, read-only MongoDB audit sessions.
type Collector struct {
	Allowlist    *netguard.Allowlist
	Resolver     secrets.Resolver
	DialTimeout  time.Duration
	QueryTimeout time.Duration
	MaxRows      int
}

// New returns a MongoDB collector bound to allowlist and resolver.
func New(allowlist *netguard.Allowlist, resolver secrets.Resolver) *Collector {
	return &Collector{
		Allowlist:    allowlist,
		Resolver:     resolver,
		DialTimeout:  defaultDialTimeout,
		QueryTimeout: defaultQueryTimeout,
		MaxRows:      defaultMaxRows,
	}
}

// Engine returns "mongodb".
func (c *Collector) Engine() string { return "mongodb" }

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

// Connect builds a direct connection through netguard and pings the target.
func (c *Collector) Connect(ctx context.Context, target collector.TargetSpec) (collector.Session, error) {
	if target.Engine != "" && !strings.EqualFold(target.Engine, "mongodb") {
		return nil, fmt.Errorf("mongodb collector cannot scan engine %q", target.Engine)
	}
	if c.Allowlist == nil {
		return nil, errors.New("mongodb collector: allowlist is required")
	}
	if strings.TrimSpace(target.Host) == "" {
		return nil, errors.New("mongodb collector: target host is required")
	}
	port := target.Port
	if port == 0 {
		port = 27017
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("mongodb collector: invalid port %d", port)
	}
	creds, err := c.Resolver.Resolve(ctx, target.Auth)
	if err != nil {
		return nil, fmt.Errorf("mongodb target %q: resolve credentials: %w", target.Name, err)
	}

	dialer := netguard.NewDialer(c.Allowlist)
	dialer.DialTimeout = c.dialTimeout()

	authDB := target.Database
	if authDB == "" {
		authDB = "admin"
	}
	opts := options.Client().
		SetHosts([]string{net.JoinHostPort(target.Host, strconv.Itoa(port))}).
		SetDirect(true).
		SetDialer(dialer).
		SetConnectTimeout(c.dialTimeout()).
		SetServerSelectionTimeout(c.dialTimeout() + c.queryTimeout()).
		SetTimeout(c.queryTimeout()).
		SetAuth(options.Credential{Username: creds.Username, Password: creds.Password.Reveal(), AuthSource: authDB}).
		SetReadPreference(readpref.Primary())

	// TLS policy mirrors the other collectors: explicit verify=false with
	// no insecure opt-in and no certificate material means plaintext.
	tlsRequested := target.TLS.Verify || target.TLS.InsecureSkipVerify ||
		target.TLS.CAFile != "" || target.TLS.ClientCertFile != "" || target.TLS.ClientKeyFile != ""
	var tlsCfg *tls.Config
	if tlsRequested {
		tlsCfg, err = buildTLSConfig(target)
		if err != nil {
			return nil, fmt.Errorf("mongodb target %q: %s", target.Name, secrets.Scrub(err.Error(), creds.Password))
		}
		opts.SetTLSConfig(tlsCfg)
	}

	client, err := mongo.Connect(opts)
	if err != nil {
		return nil, fmt.Errorf("mongodb target %q: build client: %s", target.Name, secrets.Scrub(err.Error(), creds.Password))
	}
	connectCtx, cancel := context.WithTimeout(ctx, c.dialTimeout()+c.queryTimeout())
	defer cancel()
	if err := client.Ping(connectCtx, readpref.Primary()); err != nil {
		_ = client.Disconnect(context.Background())
		return nil, fmt.Errorf("mongodb target %q: connect %s:%d: %s%s", target.Name, target.Host, port, secrets.Scrub(err.Error(), creds.Password), tlsMismatchHint(err))
	}
	return &session{
		target:       target,
		client:       client,
		password:     creds.Password,
		queryTimeout: c.queryTimeout(),
		maxRows:      c.maxRows(),
		dialTimeout:  c.dialTimeout(),
		verifyTLS:    tlsCfg != nil && !tlsCfg.InsecureSkipVerify,
	}, nil
}

// tlsMismatchHint appends a diagnostic hint when a connection failure
// looks like a plaintext-vs-TLS mismatch (the server closed the
// connection during the initial handshake). The secure-by-default TLS
// policy is unchanged; the hint only helps operators align the target tls
// settings with the server listener (for example tls.verify=false for a
// plaintext loopback mongod).
func tlsMismatchHint(err error) string {
	if err == nil {
		return ""
	}
	msg := strings.ToLower(err.Error())
	for _, marker := range []string{"eof", "handshake", "tls"} {
		if strings.Contains(msg, marker) {
			return " (hint: this looks like a TLS/plaintext mismatch — check the target tls settings against the server listener)"
		}
	}
	return ""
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
	cfg, err := netguard.TLSConfigForHost(target.Host, base)
	if err != nil {
		return nil, err
	}
	return cfg, nil
}
