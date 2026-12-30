// SPDX-License-Identifier: Apache-2.0

package mysql

import (
	"context"
	"crypto/tls"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"

	"github.com/Roaphy/roaguard/internal/collector"
	"github.com/Roaphy/roaguard/internal/core"
	"github.com/Roaphy/roaguard/internal/netguard"
	"github.com/Roaphy/roaguard/internal/secrets"
)

const testAllowlist = `{"schema_version":1,"allowed_cidrs":["127.0.0.0/8"],"allowed_hosts":["db.example.test"],"allowed_ports":[3306],"allow_loopback":true}`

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
		t.Fatalf("skip-verify config mismatch: verify=%t cfg=%+v", verify, cfg)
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
	cfg, err := buildTLSConfig(target)
	if err != nil {
		return nil, false, err
	}
	return cfg, cfg.InsecureSkipVerify == false, nil
}

func TestBuildTLSConfigRejectsBadFiles(t *testing.T) {
	target := collector.TargetSpec{
		Host: "db.example.test",
		TLS:  collector.TLSOptions{Verify: true, CAFile: filepath.Join(t.TempDir(), "missing-ca.pem")},
	}
	if _, err := buildTLSConfig(target); err == nil {
		t.Fatal("expected error for missing CA file")
	}
	invalidCA := filepath.Join(t.TempDir(), "bad-ca.pem")
	if err := os.WriteFile(invalidCA, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	target.TLS.CAFile = invalidCA
	if _, err := buildTLSConfig(target); err == nil {
		t.Fatal("expected error for invalid CA PEM")
	}
	target.TLS.CAFile = ""
	target.TLS.ClientCertFile = "client.pem"
	if _, err := buildTLSConfig(target); err == nil {
		t.Fatal("expected error for client cert without key")
	}
}

func TestDriverConfigUsesPinnedDialerAndSafeFlags(t *testing.T) {
	c := New(testAllowlistGuard(t), secrets.Resolver{})
	target := collector.TargetSpec{
		Name: "db1",
		Host: "db.example.test",
		Port: 3306,
		TLS:  collector.TLSOptions{Verify: true},
	}
	creds := secrets.Credentials{Username: "roaguard_scan", Password: secrets.NewValue("canary-connect-secret")}
	cfg, err := c.driverConfig(target, 3306, creds)
	if err != nil {
		t.Fatalf("driverConfig: %v", err)
	}
	if cfg.Addr != "db.example.test:3306" {
		t.Fatalf("Addr = %q, want db.example.test:3306", cfg.Addr)
	}
	if cfg.DialFunc == nil {
		t.Fatal("DialFunc must be set to the netguard pinned dialer")
	}
	if cfg.TLS == nil || cfg.TLS.ServerName != "db.example.test" || cfg.TLS.InsecureSkipVerify {
		t.Fatalf("unexpected driver TLS config: %+v", cfg.TLS)
	}
	if cfg.MultiStatements || cfg.AllowAllFiles || cfg.AllowCleartextPasswords || cfg.AllowOldPasswords || cfg.AllowFallbackToPlaintext {
		t.Fatalf("unsafe driver flags enabled: multi=%t files=%t cleartext=%t old=%t plaintext=%t",
			cfg.MultiStatements, cfg.AllowAllFiles, cfg.AllowCleartextPasswords, cfg.AllowOldPasswords, cfg.AllowFallbackToPlaintext)
	}
	if cfg.Timeout <= 0 || cfg.ReadTimeout <= 0 || cfg.WriteTimeout <= 0 {
		t.Fatalf("timeouts must be set: %v %v %v", cfg.Timeout, cfg.ReadTimeout, cfg.WriteTimeout)
	}

	// The dial function must refuse a host outside the allowlist before dialing.
	denied := collector.TargetSpec{
		Name: "denied",
		Host: "169.254.169.254",
		Port: 3306,
		TLS:  collector.TLSOptions{Verify: true},
	}
	deniedCfg, err := c.driverConfig(denied, 3306, creds)
	if err != nil {
		t.Fatal(err)
	}
	if _, dialErr := deniedCfg.DialFunc(context.Background(), "tcp", deniedCfg.Addr); !errors.Is(dialErr, netguard.ErrNotAllowed) {
		t.Fatalf("dial of metadata IP: got %v, want ErrNotAllowed", dialErr)
	}
}

func TestDriverConfigsAreIsolatedAcrossConcurrentScans(t *testing.T) {
	const allowlistB = `{"schema_version":1,"allowed_cidrs":["10.0.0.0/8"],"allowed_hosts":["db-b.example.test"],"allowed_ports":[3307],"allow_private_rfc1918":true}`
	guardA := testAllowlistGuard(t)
	guardB, err := netguard.ParseAllowlist(strings.NewReader(allowlistB))
	if err != nil {
		t.Fatalf("ParseAllowlist B: %v", err)
	}
	cA := New(guardA, secrets.Resolver{})
	cB := New(guardB, secrets.Resolver{})
	creds := secrets.Credentials{Username: "roaguard_scan", Password: secrets.NewValue("canary-concurrent-secret")}
	targetA := collector.TargetSpec{Name: "a", Host: "db.example.test", Port: 3306, TLS: collector.TLSOptions{Verify: true}}
	targetB := collector.TargetSpec{Name: "b", Host: "db-b.example.test", Port: 3307, TLS: collector.TLSOptions{Verify: false}}

	type result struct {
		cfg *mysqldriver.Config
		err error
	}
	results := make([]result, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		cfg, cfgErr := cA.driverConfig(targetA, 3306, creds)
		results[0] = result{cfg: cfg, err: cfgErr}
	}()
	go func() {
		defer wg.Done()
		cfg, cfgErr := cB.driverConfig(targetB, 3307, creds)
		results[1] = result{cfg: cfg, err: cfgErr}
	}()
	wg.Wait()
	for i, res := range results {
		if res.err != nil {
			t.Fatalf("driverConfig[%d]: %v", i, res.err)
		}
	}
	cfgA, cfgB := results[0].cfg, results[1].cfg
	if cfgA == cfgB || cfgA.TLS == cfgB.TLS {
		t.Fatal("concurrent scans must not share config or TLS state")
	}
	if cfgA.TLS.ServerName != "db.example.test" || cfgB.TLS.ServerName != "db-b.example.test" {
		t.Fatalf("TLS ServerName crossed scans: A=%q B=%q", cfgA.TLS.ServerName, cfgB.TLS.ServerName)
	}
	if cfgA.TLS.InsecureSkipVerify || !cfgB.TLS.InsecureSkipVerify {
		t.Fatalf("TLS verify state crossed scans: A=%t B=%t", cfgA.TLS.InsecureSkipVerify, cfgB.TLS.InsecureSkipVerify)
	}
	if _, dialErr := cfgA.DialFunc(context.Background(), "tcp", "db-b.example.test:3307"); !errors.Is(dialErr, netguard.ErrNotAllowed) {
		t.Fatalf("allowlist A dialed B's target: got %v, want ErrNotAllowed", dialErr)
	}
	if _, dialErr := cfgB.DialFunc(context.Background(), "tcp", "db.example.test:3306"); !errors.Is(dialErr, netguard.ErrNotAllowed) {
		t.Fatalf("allowlist B dialed A's target: got %v, want ErrNotAllowed", dialErr)
	}
}

func TestConnectRequiresAllowlist(t *testing.T) {
	c := &Collector{Resolver: secrets.Resolver{}}
	if _, err := c.Connect(context.Background(), collector.TargetSpec{Name: "x", Host: "db.example.test", Port: 3306}); err == nil {
		t.Fatal("expected error when allowlist is nil")
	}
}

func TestDetectFlavor(t *testing.T) {
	tests := []struct {
		comment    string
		configured string
		want       string
		wantErr    bool
	}{
		{comment: "MySQL Community Server - GPL", want: "mysql"},
		{comment: "Percona Server (GPL), Release 7, Revision abc", want: "percona"},
		{comment: "Percona XtraDB Cluster (GPL), Release rel26, Revision abc", want: "pxc"},
		{comment: "MariaDB Server", wantErr: true},
		{comment: "", configured: "percona", want: "percona"},
		{comment: "", want: "mysql"},
	}
	for _, tc := range tests {
		got, err := detectFlavor(tc.comment, tc.configured)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("detectFlavor(%q): expected error", tc.comment)
			}
			continue
		}
		if err != nil {
			t.Fatalf("detectFlavor(%q): %v", tc.comment, err)
		}
		if got != tc.want {
			t.Fatalf("detectFlavor(%q) = %q, want %q", tc.comment, got, tc.want)
		}
	}
}

func TestClassifyQueryError(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name string
		err  error
		want core.ErrorClass
	}{
		{name: "permission denied", err: &mysqldriver.MySQLError{Number: 1142, Message: "denied"}, want: core.ErrPermissionDenied},
		{name: "access denied", err: &mysqldriver.MySQLError{Number: 1045, Message: "access denied"}, want: core.ErrPermissionDenied},
		{name: "unknown table", err: &mysqldriver.MySQLError{Number: 1146, Message: "unknown table"}, want: core.ErrUnknownVariable},
		{name: "unknown variable", err: &mysqldriver.MySQLError{Number: 1193, Message: "unknown variable"}, want: core.ErrUnknownVariable},
		{name: "max execution time", err: &mysqldriver.MySQLError{Number: 3024, Message: "interrupted"}, want: core.ErrTimeout},
		{name: "lock wait", err: &mysqldriver.MySQLError{Number: 1205, Message: "lock wait"}, want: core.ErrTimeout},
		{name: "generic mysql error", err: &mysqldriver.MySQLError{Number: 1064, Message: "syntax"}, want: core.ErrEvaluation},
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
	if got := normalizeValue([]byte("ON")); got != "ON" {
		t.Fatalf("normalizeValue([]byte) = %v, want ON", got)
	}
	ts := time.Date(2026, 12, 30, 1, 2, 3, 0, time.UTC)
	if got := normalizeValue(ts); got != "2026-12-30T01:02:03Z" {
		t.Fatalf("normalizeValue(time) = %v", got)
	}
	if got := normalizeValue(int64(7)); got != int64(7) {
		t.Fatalf("normalizeValue(int64) = %v", got)
	}
	row := map[string]any{"Value": []byte("  ON  "), "read_only": int64(1), "n": int64(0)}
	if got := valueString(row, "value"); got != "ON" {
		t.Fatalf("valueString = %q, want ON", got)
	}
	if !valueTruthy(row, "read_only") || valueTruthy(row, "n") || valueTruthy(row, "missing") {
		t.Fatal("valueTruthy mismatch")
	}
}
