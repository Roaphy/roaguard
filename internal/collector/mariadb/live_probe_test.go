// SPDX-License-Identifier: Apache-2.0

package mariadb

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"log"
	"os"
	"testing"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"
)

// TestLiveTLSProbe is an opt-in diagnostic (ROAGUARD_MARIADB_LIVE=1) used by
// the Docker harness to surface the real driver/TLS error when connecting
// to a MariaDB 11.4+ server. It tries several TLS shapes against the same
// target and logs each outcome; it asserts nothing.
func TestLiveTLSProbe(t *testing.T) {
	if os.Getenv("ROAGUARD_MARIADB_LIVE") == "" {
		t.Skip("set ROAGUARD_MARIADB_LIVE=1 to run the live MariaDB TLS probe")
	}
	host := os.Getenv("ROAGUARD_MARIADB_HOST")
	port := os.Getenv("ROAGUARD_MARIADB_PORT")
	user := os.Getenv("ROAGUARD_MARIADB_USER")
	pass := os.Getenv("ROAGUARD_MARIADB_PASSWORD")
	caFile := os.Getenv("ROAGUARD_MARIADB_CA")
	if host == "" || port == "" || user == "" {
		t.Skip("ROAGUARD_MARIADB_HOST/PORT/USER required")
	}
	addr := host + ":" + port

	try := func(name string, tlsCfg *tls.Config) {
		cfg := mysqldriver.NewConfig()
		cfg.User = user
		cfg.Passwd = pass
		cfg.Net = "tcp"
		cfg.Addr = addr
		cfg.Timeout = 5 * time.Second
		cfg.ReadTimeout = 5 * time.Second
		cfg.WriteTimeout = 5 * time.Second
		cfg.TLS = tlsCfg
		cfg.AllowNativePasswords = true
		cfg.Logger = log.New(os.Stderr, "driver: ", 0)
		connector, err := mysqldriver.NewConnector(cfg)
		if err != nil {
			t.Logf("probe %-28s connector err: %v", name, err)
			return
		}
		db := sql.OpenDB(connector)
		defer func() { _ = db.Close() }()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		var version string
		err = db.QueryRowContext(ctx, "SELECT VERSION()").Scan(&version)
		t.Logf("probe %-28s err=%v version=%q", name, err, version)
	}

	caPEM, _ := os.ReadFile(caFile)
	pool := func() *tls.Config {
		c := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
		if len(caPEM) > 0 {
			p := x509.NewCertPool()
			p.AppendCertsFromPEM(caPEM)
			c.RootCAs = p
		}
		return c
	}

	try("plaintext", nil)
	c1 := pool()
	try("tls-verify-default", c1)
	c2 := pool()
	c2.InsecureSkipVerify = true
	try("tls-skip-verify", c2)
	c3 := pool()
	c3.MaxVersion = tls.VersionTLS12
	try("tls-verify-max12", c3)
	c4 := pool()
	c4.InsecureSkipVerify = true
	c4.MaxVersion = tls.VersionTLS12
	try("tls-skip-max12", c4)
	c5 := pool()
	c5.MinVersion = tls.VersionTLS13
	try("tls-verify-min13", c5)
}
