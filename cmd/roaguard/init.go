// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const exampleAllowlistYAML = `# SPDX-License-Identifier: Apache-2.0
# Admin-owned, read-only network allowlist. Keep this file separate from
# targets.yaml so target edits cannot widen scan scope.
schema_version: 1
allowed_cidrs:
  - 127.0.0.0/8
allowed_ports:
  - 3306
  - 5432
  - 6032
  - 27017
  - 6379
  - 6379
  - 26379
allow_loopback: true
`

const exampleTargetsYAML = `# SPDX-License-Identifier: Apache-2.0
# Target inventory with secret references only. Never put plaintext passwords
# in this file. Set the referenced environment variables before scanning.
schema_version: 1
targets:
  - name: mysql-example
    engine: mysql
    flavor: mysql
    host: 127.0.0.1
    port: 3306
    mode: default
    auth:
      username: roaguard_scan
      password_env: ROAGUARD_MYSQL_SCAN_PASSWORD
  - name: postgresql-example
    engine: postgresql
    flavor: postgresql
    host: 127.0.0.1
    port: 5432
    mode: default
    auth:
      username: roaguard_scan
      password_env: ROAGUARD_POSTGRESQL_SCAN_PASSWORD
  - name: mariadb-example
    engine: mariadb
    flavor: mariadb
    host: 127.0.0.1
    port: 3306
    mode: default
    auth:
      username: roaguard_scan
      password_env: ROAGUARD_MARIADB_SCAN_PASSWORD
  - name: proxysql-example
    engine: proxysql
    host: 127.0.0.1
    port: 6032
    mode: default
    auth:
      username: roaguard_stats
      password_env: ROAGUARD_PROXYSQL_STATS_PASSWORD
  - name: mongodb-example
    engine: mongodb
    flavor: mongodb
    host: 127.0.0.1
    port: 27017
    mode: default
    auth:
      username: roaguard_scan
      password_env: ROAGUARD_MONGODB_SCAN_PASSWORD
  - name: redis-example
    engine: redis
    flavor: redis
    host: 127.0.0.1
    port: 6379
    mode: default
    auth:
      username: roaguard_scan
      password_env: ROAGUARD_REDIS_SCAN_PASSWORD
  - name: valkey-example
    engine: valkey
    flavor: valkey
    host: 127.0.0.1
    port: 6379
    mode: default
    auth:
      username: roaguard_scan
      password_env: ROAGUARD_VALKEY_SCAN_PASSWORD
  - name: sentinel-example
    engine: sentinel
    flavor: redis
    host: 127.0.0.1
    port: 26379
    mode: default
    auth:
      username: roaguard_scan
      password_env: ROAGUARD_SENTINEL_SCAN_PASSWORD
`

func runInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("roaguard init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := "."
	force := false
	fs.StringVar(&dir, "dir", ".", "directory for allowlist.yaml and targets.yaml")
	fs.BoolVar(&force, "force", false, "overwrite existing scaffold files")
	fs.Usage = func() { printInitUsage(stderr) }
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintf(stderr, "roaguard init: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return exitUsage
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		_, _ = fmt.Fprintf(stderr, "roaguard init: create directory: %v\n", err)
		return exitUsage
	}
	allowlistPath := filepath.Join(dir, "allowlist.yaml")
	targetsPath := filepath.Join(dir, "targets.yaml")
	if !force {
		for _, path := range []string{allowlistPath, targetsPath} {
			if _, err := os.Stat(path); err == nil {
				_, _ = fmt.Fprintf(stderr, "roaguard init: refusing to overwrite existing %s (use --force)\n", path)
				return exitUsage
			} else if !errors.Is(err, os.ErrNotExist) {
				_, _ = fmt.Fprintf(stderr, "roaguard init: stat %s: %v\n", path, err)
				return exitUsage
			}
		}
	}
	created := make([]string, 0, 2)
	for _, item := range []struct {
		path string
		data string
	}{
		{allowlistPath, exampleAllowlistYAML},
		{targetsPath, exampleTargetsYAML},
	} {
		if err := writeScaffoldFile(item.path, []byte(item.data), force); err != nil {
			for _, path := range created {
				_ = os.Remove(path)
			}
			_, _ = fmt.Fprintf(stderr, "roaguard init: write %s: %v\n", item.path, err)
			return exitUsage
		}
		created = append(created, item.path)
		if info, err := os.Stat(item.path); err == nil {
			_ = os.Chmod(item.path, info.Mode().Perm()&0o600)
		}
	}
	_, _ = fmt.Fprintf(stdout, "created %s\ncreated %s\n", allowlistPath, targetsPath)
	return exitOK
}

func writeScaffoldFile(path string, data []byte, force bool) error {
	dir := filepath.Dir(path)
	if !force {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			_ = os.Remove(path)
			return err
		}
		return f.Close()
	}
	tmp, err := os.CreateTemp(dir, ".roaguard-init-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		cleanup()
		return err
	}
	return nil
}

func printInitUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage:")
	_, _ = fmt.Fprintln(w, "  roaguard init [--dir DIR] [--force]")
	_, _ = fmt.Fprintln(w, "")
	_, _ = fmt.Fprintln(w, "Scaffolds example split allowlist.yaml and targets.yaml files.")
	_, _ = fmt.Fprintln(w, "Targets contain secret references only; plaintext passwords are never written.")
	_, _ = fmt.Fprintln(w, "  --dir DIR   Directory for scaffold files (default \".\")")
	_, _ = fmt.Fprintln(w, "  --force     Overwrite existing scaffold files")
}
