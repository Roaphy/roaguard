// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGrantsMariaDBAndProxySQL(t *testing.T) {
	for _, engine := range []string{"mariadb", "proxysql"} {
		for _, mode := range []string{"default", "full"} {
			var stdout, stderr bytes.Buffer
			if code := runGrants([]string{engine, "--mode", mode}, &stdout, &stderr); code != exitOK {
				t.Fatalf("grants %s %s code=%d stderr=%q", engine, mode, code, stderr.String())
			}
			if stdout.Len() == 0 {
				t.Fatalf("grants %s %s produced no output", engine, mode)
			}
		}
	}
}

func TestScanRejectsCustomChecksWithProxySQLFull(t *testing.T) {
	dir := retryTempDir(t)
	allowlistPath := filepath.Join(dir, "allowlist.yaml")
	targetsPath := filepath.Join(dir, "targets.yaml")
	checksPath := filepath.Join(dir, "custom.yaml")
	dbPath := filepath.Join(dir, "roaguard.db")
	if err := os.WriteFile(allowlistPath, []byte("schema_version: 1\nallowed_cidrs: [127.0.0.0/8]\nallowed_ports: [6032]\nallow_loopback: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(targetsPath, []byte(`schema_version: 1
targets:
  - name: proxy-full
    engine: proxysql
    host: 127.0.0.1
    port: 6032
    mode: full
    auth:
      username: roaguard_admin
      password_env: ROAGUARD_PROXYSQL_ADMIN_PASSWORD
`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(checksPath, []byte("checks: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := runScan([]string{
		"--allowlist", allowlistPath,
		"--targets", targetsPath,
		"--db", dbPath,
		"--checks", checksPath,
		"--allow-custom-checks",
	}, &stdout, &stderr)
	if code != exitUsage {
		t.Fatalf("code=%d, want usage rejection; stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "refusing --allow-custom-checks with ProxySQL full-mode") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestScanRejectsCustomChecksWithSentinelFull(t *testing.T) {
	dir := retryTempDir(t)
	allowlistPath := filepath.Join(dir, "allowlist.yaml")
	targetsPath := filepath.Join(dir, "targets.yaml")
	checksPath := filepath.Join(dir, "custom.yaml")
	dbPath := filepath.Join(dir, "roaguard.db")
	if err := os.WriteFile(allowlistPath, []byte("schema_version: 1\nallowed_cidrs: [127.0.0.0/8]\nallowed_ports: [26379]\nallow_loopback: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(targetsPath, []byte(`schema_version: 1
targets:
  - name: sentinel-full
    engine: sentinel
    flavor: redis
    host: 127.0.0.1
    port: 26379
    mode: full
    auth:
      username: roaguard_scan_full
      password_env: ROAGUARD_SENTINEL_SCAN_PASSWORD
`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(checksPath, []byte("checks: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := runScan([]string{
		"--allowlist", allowlistPath,
		"--targets", targetsPath,
		"--db", dbPath,
		"--checks", checksPath,
		"--allow-custom-checks",
	}, &stdout, &stderr)
	if code != exitUsage {
		t.Fatalf("code=%d, want usage rejection; stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "refusing --allow-custom-checks with Sentinel full-mode") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}
