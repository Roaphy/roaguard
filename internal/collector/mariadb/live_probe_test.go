// SPDX-License-Identifier: Apache-2.0

package mariadb

import (
	"context"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"log"
	"os"
	"testing"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"
)

// probeNativePlugin replicates mysql_native_password but logs and acks any
// continuation packet (MariaDB 11.4 zero-config shared-secret hypothesis).
type probeNativePlugin struct{}

func (probeNativePlugin) InitAuth(_ context.Context, authData []byte, auth *mysqldriver.AuthContext) ([]byte, error) {
	password := auth.Password()
	if password == "" || len(authData) < 20 {
		return nil, nil
	}
	seed := authData[:20]
	stage1 := sha1.Sum([]byte(password))
	inner := sha1.New()
	inner.Write(stage1[:])
	scramble := sha1.Sum(append(append([]byte{}, seed...), inner.Sum(nil)...))
	out := make([]byte, len(scramble))
	for i := range scramble {
		out[i] = scramble[i] ^ stage1[i]
	}
	return out, nil
}

func (probeNativePlugin) ContinuationAuth(_ context.Context, packet, _authData []byte, _auth *mysqldriver.AuthContext) ([]byte, error) {
	preview := packet
	if len(preview) > 16 {
		preview = preview[:16]
	}
	log.Printf("probe continuation: len=%d head=%s", len(packet), hex.EncodeToString(preview))
	return []byte{0x01}, nil
}

func init() {
	mysqldriver.RegisterAuthPlugin("mysql_native_password", func() mysqldriver.AuthPlugin { return probeNativePlugin{} })
}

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
