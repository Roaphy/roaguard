// SPDX-License-Identifier: Apache-2.0

package postgresql

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Roaphy/roaguard/internal/collector"
	"github.com/Roaphy/roaguard/internal/core"
	"github.com/Roaphy/roaguard/internal/netguard"
	"github.com/Roaphy/roaguard/internal/secrets"
)

const testAllowlist = `{"schema_version":1,"allowed_cidrs":["127.0.0.0/8"],"allowed_hosts":["db.example.test"],"allowed_ports":[5432],"allow_loopback":true}`

func testAllowlistGuard(t *testing.T) *netguard.Allowlist {
	t.Helper()
	allowlist, err := netguard.ParseAllowlist(strings.NewReader(testAllowlist))
	if err != nil {
		t.Fatalf("ParseAllowlist: %v", err)
	}
	return allowlist
}

func TestBuildTLSConfigPreservesServerName(t *testing.T) {
	target := collector.TargetSpec{
		Host: "DB.Example.test",
		TLS:  collector.TLSOptions{Verify: true},
	}
	cfg, verify, err := tlsConfigForTest(target)
	if err != nil {
		t.Fatalf("buildTLSConfig: %v", err)
	}
	if !verify {
		t.Fatal("expected verification enabled")
	}
	if cfg.ServerName != "db.example.test" {
		t.Fatalf("ServerName = %q, want db.example.test", cfg.ServerName)
	}
	if cfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("MinVersion = %x, want TLS 1.2", cfg.MinVersion)
	}
	if cfg.InsecureSkipVerify {
		t.Fatal("InsecureSkipVerify should be false when verification is enabled")
	}

	target.TLS = collector.TLSOptions{Verify: true, InsecureSkipVerify: true}
	cfg, verify, err = tlsConfigForTest(target)
	if err != nil {
		t.Fatal(err)
	}
	if verify || !cfg.InsecureSkipVerify || cfg.ServerName != "db.example.test" {
		t.Fatalf("skip-verify config mismatch: verify=%t insecure=%t server=%q", verify, cfg.InsecureSkipVerify, cfg.ServerName)
	}

	target.TLS = collector.TLSOptions{Verify: false}
	cfg, verify, err = tlsConfigForTest(target)
	if err != nil {
		t.Fatal(err)
	}
	if verify || !cfg.InsecureSkipVerify {
		t.Fatalf("verify:false config mismatch: verify=%t insecure=%t", verify, cfg.InsecureSkipVerify)
	}
}

func tlsConfigForTest(target collector.TargetSpec) (*tls.Config, bool, error) {
	cfg, err := buildTLSConfig(target, target.Host)
	if err != nil {
		return nil, false, err
	}
	return cfg, !cfg.InsecureSkipVerify, nil
}

func TestBuildTLSConfigRejectsBadFiles(t *testing.T) {
	target := collector.TargetSpec{
		Host: "db.example.test",
		TLS:  collector.TLSOptions{Verify: true, CAFile: filepath.Join(t.TempDir(), "missing-ca.pem")},
	}
	if _, err := buildTLSConfig(target, target.Host); err == nil {
		t.Fatal("expected error for missing CA file")
	}
	invalidCA := filepath.Join(t.TempDir(), "bad-ca.pem")
	if err := os.WriteFile(invalidCA, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	target.TLS.CAFile = invalidCA
	if _, err := buildTLSConfig(target, target.Host); err == nil {
		t.Fatal("expected error for invalid CA PEM")
	}
	target.TLS.CAFile = ""
	target.TLS.ClientCertFile = "client.pem"
	if _, err := buildTLSConfig(target, target.Host); err == nil {
		t.Fatal("expected error for client cert without key")
	}
}

func TestDriverConfigUsesPinnedDialerAndTLS(t *testing.T) {
	c := New(testAllowlistGuard(t), secrets.Resolver{})
	target := collector.TargetSpec{
		Name: "db1",
		Host: "db.example.test",
		Port: 5432,
		TLS:  collector.TLSOptions{Verify: true},
	}
	creds := secrets.Credentials{Username: "roaguard_scan", Password: secrets.NewValue("canary-connect-secret")}
	cfg, err := c.driverConfig(target, target.Host, 5432, creds)
	if err != nil {
		t.Fatalf("driverConfig: %v", err)
	}
	if cfg.Host != "db.example.test" || cfg.Port != 5432 || cfg.Database != "postgres" || cfg.User != "roaguard_scan" {
		t.Fatalf("unexpected connection identity: host=%q port=%d db=%q user=%q", cfg.Host, cfg.Port, cfg.Database, cfg.User)
	}
	if cfg.Password == "" {
		t.Fatal("password was not propagated")
	}
	if cfg.DialFunc == nil {
		t.Fatal("DialFunc must be set to the netguard pinned dialer")
	}
	if cfg.LookupFunc == nil {
		t.Fatal("LookupFunc must be set to the pass-through lookup")
	}
	addrs, lookupErr := cfg.LookupFunc(context.Background(), "db.example.test")
	if lookupErr != nil || len(addrs) != 1 || addrs[0] != "db.example.test" {
		t.Fatalf("pass-through lookup returned %v, err=%v", addrs, lookupErr)
	}
	if cfg.TLSConfig == nil || cfg.TLSConfig.ServerName != "db.example.test" || cfg.TLSConfig.InsecureSkipVerify {
		t.Fatal("unexpected driver TLS config")
	}
	if cfg.TLSConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("TLS MinVersion = %x, want TLS 1.2", cfg.TLSConfig.MinVersion)
	}
	if cfg.Fallbacks != nil {
		t.Fatalf("Fallbacks must be nil so TLS cannot fall back to plaintext, got %d", len(cfg.Fallbacks))
	}
	if cfg.ConnectTimeout <= 0 {
		t.Fatalf("ConnectTimeout must be set, got %v", cfg.ConnectTimeout)
	}
	if cfg.SSLNegotiation != "postgres" {
		t.Fatalf("SSLNegotiation = %q, want postgres", cfg.SSLNegotiation)
	}

	// The dial function must refuse a host outside the allowlist before dialing.
	deniedCfg, err := c.driverConfig(collector.TargetSpec{
		Name: "denied",
		Host: "169.254.169.254",
		Port: 5432,
		TLS:  collector.TLSOptions{Verify: true},
	}, "169.254.169.254", 5432, creds)
	if err != nil {
		t.Fatal(err)
	}
	if _, dialErr := deniedCfg.DialFunc(context.Background(), "tcp", "169.254.169.254:5432"); !errors.Is(dialErr, netguard.ErrNotAllowed) {
		t.Fatalf("dial of metadata IP: got %v, want ErrNotAllowed", dialErr)
	}
	if _, dialErr := cfg.DialFunc(context.Background(), "tcp", "other.example.test:5432"); !errors.Is(dialErr, netguard.ErrNotAllowed) {
		t.Fatalf("dial of non-allowlisted host: got %v, want ErrNotAllowed", dialErr)
	}
	if _, dialErr := cfg.DialFunc(context.Background(), "unix", "/tmp/.s.PGSQL.5432"); !errors.Is(dialErr, netguard.ErrNotAllowed) {
		t.Fatalf("dial over unix socket: got %v, want ErrNotAllowed", dialErr)
	}
}

func TestTLSFailureDoesNotFallBackToPlaintext(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	allowDoc := fmt.Sprintf(`{"schema_version":1,"allowed_cidrs":["127.0.0.0/8"],"allowed_ports":[%d],"allow_loopback":true}`, port)
	allowlist, err := netguard.ParseAllowlist(strings.NewReader(allowDoc))
	if err != nil {
		t.Fatalf("ParseAllowlist: %v", err)
	}
	bytesAfterRefusal := make(chan int, 1)
	go func() {
		defer ln.Close()
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			bytesAfterRefusal <- -1
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		sslRequest := make([]byte, 8)
		if _, readErr := io.ReadFull(conn, sslRequest); readErr != nil || sslRequest[4] != 0x04 || sslRequest[5] != 0xd2 || sslRequest[6] != 0x16 || sslRequest[7] != 0x2f {
			bytesAfterRefusal <- -1
			return
		}
		// PostgreSQL refuses SSL with a single 'N' byte.
		_, _ = conn.Write([]byte{'N'})
		_ = conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
		extra, _ := io.ReadAll(io.LimitReader(conn, 256))
		bytesAfterRefusal <- len(extra)
	}()

	c := New(allowlist, secrets.Resolver{})
	target := collector.TargetSpec{Name: "no-tls", Host: "127.0.0.1", Port: port, TLS: collector.TLSOptions{Verify: true}}
	creds := secrets.Credentials{Username: "roaguard_scan", Password: secrets.NewValue("canary-tls-secret")}
	cfg, err := c.driverConfig(target, target.Host, port, creds)
	if err != nil {
		t.Fatalf("driverConfig: %v", err)
	}
	if cfg.Fallbacks != nil {
		t.Fatalf("Fallbacks must be nil, got %d entries", len(cfg.Fallbacks))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, connectErr := pgx.ConnectConfig(ctx, cfg); connectErr == nil {
		t.Fatal("expected TLS connection to fail when server refuses SSL")
	}
	if got := <-bytesAfterRefusal; got != 0 {
		t.Fatalf("client sent %d bytes after TLS refusal, want 0 (plaintext fallback)", got)
	}
}

func TestSessionAndTransactionGuards(t *testing.T) {
	sessionGuards := strings.Join(sessionGuardStatements(5000), "\n")
	for _, want := range []string{
		"SET statement_timeout = 5000",
		"SET lock_timeout = 5000",
		"SET idle_in_transaction_session_timeout = 10000",
		"SET default_transaction_read_only = on",
		"SET search_path = pg_catalog",
	} {
		if !strings.Contains(sessionGuards, want) {
			t.Fatalf("session guards missing %q:\n%s", want, sessionGuards)
		}
	}
	txGuards := strings.Join(transactionGuardStatements(5000), "\n")
	for _, want := range []string{
		"SET LOCAL statement_timeout = 5000",
		"SET LOCAL lock_timeout = 5000",
	} {
		if !strings.Contains(txGuards, want) {
			t.Fatalf("transaction guards missing %q:\n%s", want, txGuards)
		}
	}
	if got := timeoutMillis(0); got != 1 {
		t.Fatalf("timeoutMillis(0) = %d, want 1", got)
	}
}

func TestDriverConfigsAreIsolatedAcrossConcurrentScans(t *testing.T) {
	const allowlistB = `{"schema_version":1,"allowed_cidrs":["10.0.0.0/8"],"allowed_hosts":["db-b.example.test"],"allowed_ports":[5433],"allow_private_rfc1918":true}`
	guardA := testAllowlistGuard(t)
	guardB, err := netguard.ParseAllowlist(strings.NewReader(allowlistB))
	if err != nil {
		t.Fatalf("ParseAllowlist B: %v", err)
	}
	cA := New(guardA, secrets.Resolver{})
	cB := New(guardB, secrets.Resolver{})
	creds := secrets.Credentials{Username: "roaguard_scan", Password: secrets.NewValue("canary-concurrent-secret")}
	targetA := collector.TargetSpec{Name: "a", Host: "db.example.test", Port: 5432, TLS: collector.TLSOptions{Verify: true}}
	targetB := collector.TargetSpec{Name: "b", Host: "db-b.example.test", Port: 5433, TLS: collector.TLSOptions{Verify: false}}

	type result struct {
		cfg *pgx.ConnConfig
		err error
	}
	results := make([]result, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		cfg, cfgErr := cA.driverConfig(targetA, targetA.Host, 5432, creds)
		results[0] = result{cfg: cfg, err: cfgErr}
	}()
	go func() {
		defer wg.Done()
		cfg, cfgErr := cB.driverConfig(targetB, targetB.Host, 5433, creds)
		results[1] = result{cfg: cfg, err: cfgErr}
	}()
	wg.Wait()
	for i, res := range results {
		if res.err != nil {
			t.Fatalf("driverConfig[%d]: %v", i, res.err)
		}
	}
	cfgA, cfgB := results[0].cfg, results[1].cfg
	if cfgA == cfgB {
		t.Fatal("concurrent scans must not share config state")
	}
	if cfgA.TLSConfig == nil || cfgB.TLSConfig == nil || cfgA.TLSConfig == cfgB.TLSConfig {
		t.Fatal("concurrent scans must not share TLS state")
	}
	if cfgA.TLSConfig.ServerName != "db.example.test" || cfgB.TLSConfig.ServerName != "db-b.example.test" {
		t.Fatalf("TLS ServerName crossed scans: A=%q B=%q", cfgA.TLSConfig.ServerName, cfgB.TLSConfig.ServerName)
	}
	if cfgA.TLSConfig.InsecureSkipVerify || !cfgB.TLSConfig.InsecureSkipVerify {
		t.Fatalf("TLS verify state crossed scans: A=%t B=%t", cfgA.TLSConfig.InsecureSkipVerify, cfgB.TLSConfig.InsecureSkipVerify)
	}
	if _, dialErr := cfgA.DialFunc(context.Background(), "tcp", "db-b.example.test:5433"); !errors.Is(dialErr, netguard.ErrNotAllowed) {
		t.Fatalf("allowlist A dialed B's target: got %v, want ErrNotAllowed", dialErr)
	}
	if _, dialErr := cfgB.DialFunc(context.Background(), "tcp", "db.example.test:5432"); !errors.Is(dialErr, netguard.ErrNotAllowed) {
		t.Fatalf("allowlist B dialed A's target: got %v, want ErrNotAllowed", dialErr)
	}
}

func TestConnectRequiresAllowlistAndRejectsSocketPath(t *testing.T) {
	c := &Collector{Resolver: secrets.Resolver{}}
	if _, err := c.Connect(context.Background(), collector.TargetSpec{Name: "x", Host: "db.example.test", Port: 5432}); err == nil {
		t.Fatal("expected error when allowlist is nil")
	}
	c = New(testAllowlistGuard(t), secrets.Resolver{})
	if _, err := c.Connect(context.Background(), collector.TargetSpec{Name: "x", Host: "/var/run/postgresql", Port: 5432}); err == nil {
		t.Fatal("expected error for unix socket host path")
	}
	if _, err := c.Connect(context.Background(), collector.TargetSpec{Name: "x", Host: "db.example.test", Port: 5432, Engine: "mysql"}); err == nil {
		t.Fatal("expected error for wrong engine")
	}
}

func TestClassifyQueryError(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name string
		err  error
		want core.ErrorClass
	}{
		{name: "insufficient privilege", err: &pgconn.PgError{Code: "42501", Message: "permission denied"}, want: core.ErrPermissionDenied},
		{name: "invalid password", err: &pgconn.PgError{Code: "28P01", Message: "password authentication failed"}, want: core.ErrPermissionDenied},
		{name: "undefined table", err: &pgconn.PgError{Code: "42P01", Message: "relation does not exist"}, want: core.ErrUnknownVariable},
		{name: "undefined column", err: &pgconn.PgError{Code: "42703", Message: "column does not exist"}, want: core.ErrUnknownVariable},
		{name: "undefined function", err: &pgconn.PgError{Code: "42883", Message: "function does not exist"}, want: core.ErrUnknownVariable},
		{name: "invalid schema", err: &pgconn.PgError{Code: "3F000", Message: "schema does not exist"}, want: core.ErrUnknownVariable},
		{name: "statement timeout", err: &pgconn.PgError{Code: "57014", Message: "canceling statement"}, want: core.ErrTimeout},
		{name: "lock timeout", err: &pgconn.PgError{Code: "55P03", Message: "lock not available"}, want: core.ErrTimeout},
		{name: "idle in transaction timeout", err: &pgconn.PgError{Code: "25P03", Message: "terminating connection"}, want: core.ErrTimeout},
		{name: "generic pg error", err: &pgconn.PgError{Code: "42601", Message: "syntax error"}, want: core.ErrEvaluation},
		{name: "deadline", err: context.DeadlineExceeded, want: core.ErrTimeout},
		{name: "other", err: errors.New("boom"), want: core.ErrEvaluation},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyQueryError(ctx, tc.err); got != tc.want {
				t.Fatalf("classifyQueryError(%v) = %q, want %q", tc.err, got, tc.want)
			}
		})
	}
	if got := classifyQueryError(ctx, nil); got != "" {
		t.Fatalf("classifyQueryError(nil) = %q, want empty", got)
	}
	expired, cancel := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer cancel()
	if got := classifyQueryError(expired, errors.New("query failed")); got != core.ErrTimeout {
		t.Fatalf("expired ctx classification = %q, want timeout", got)
	}
}

func TestValueHelpersAndNormalize(t *testing.T) {
	if got := normalizeValue([]byte("on")); got != "on" {
		t.Fatalf("normalizeValue([]byte) = %v, want on", got)
	}
	ts := time.Date(2026, 12, 30, 1, 2, 3, 0, time.UTC)
	if got := normalizeValue(ts); got != "2026-12-30T01:02:03Z" {
		t.Fatalf("normalizeValue(time) = %v", got)
	}
	if got := normalizeValue(int64(7)); got != int64(7) {
		t.Fatalf("normalizeValue(int64) = %v", got)
	}
	row := map[string]any{
		"version":     []byte("  17.12  "),
		"in_recovery": true,
		"off_flag":    int64(0),
		"text_bool":   "off",
		"missing_col": int64(1),
	}
	if got := valueString(row, "version"); got != "17.12" {
		t.Fatalf("valueString = %q, want 17.12", got)
	}
	if v, ok := boolValue(row, "in_recovery"); !ok || !v {
		t.Fatalf("boolValue(in_recovery) = %t,%t, want true,true", v, ok)
	}
	if v, ok := boolValue(row, "off_flag"); !ok || v {
		t.Fatalf("boolValue(off_flag) = %t,%t, want false,true", v, ok)
	}
	if v, ok := boolValue(row, "text_bool"); !ok || v {
		t.Fatalf("boolValue(text_bool) = %t,%t, want false,true", v, ok)
	}
	if _, ok := boolValue(row, "no_such_column"); ok {
		t.Fatal("boolValue must report missing column as not found")
	}
}
