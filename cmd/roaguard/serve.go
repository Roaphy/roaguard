// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/Roaphy/roaguard/internal/checks"
	"github.com/Roaphy/roaguard/internal/collector"
	mariadbcollector "github.com/Roaphy/roaguard/internal/collector/mariadb"
	mongodbcollector "github.com/Roaphy/roaguard/internal/collector/mongodb"
	mysqlcollector "github.com/Roaphy/roaguard/internal/collector/mysql"
	postgresqlcollector "github.com/Roaphy/roaguard/internal/collector/postgresql"
	proxysqlcollector "github.com/Roaphy/roaguard/internal/collector/proxysql"
	rediscollector "github.com/Roaphy/roaguard/internal/collector/redis"
	sentinelcollector "github.com/Roaphy/roaguard/internal/collector/sentinel"
	"github.com/Roaphy/roaguard/internal/inventory"
	"github.com/Roaphy/roaguard/internal/lifecycle"
	"github.com/Roaphy/roaguard/internal/secrets"
	"github.com/Roaphy/roaguard/internal/store/sqlite"
	"github.com/Roaphy/roaguard/internal/version"
	"github.com/Roaphy/roaguard/internal/webapi"
	"github.com/Roaphy/roaguard/internal/webui"
)

type serveOptions struct {
	DBPath            string
	Allowlist         string
	Listen            string
	TLSCert           string
	TLSKey            string
	SecretKeyFile     string
	SecretKeyVaultRef string
	SecretsDir        string
	MaxConcurrent     int
	ShutdownTimeout   time.Duration
}

func isLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	host = strings.ToLower(strings.TrimSpace(strings.Trim(host, "[]")))
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsLoopback()
}

func validateServeOptions(opts serveOptions) error {
	if strings.TrimSpace(opts.Allowlist) == "" {
		return fmt.Errorf("missing required flag(s): --allowlist")
	}
	if strings.TrimSpace(opts.DBPath) == "" {
		return fmt.Errorf("missing required flag(s): --db")
	}
	if opts.MaxConcurrent < 1 || opts.MaxConcurrent > 8 {
		return fmt.Errorf("--max-concurrent-targets must be between 1 and 8")
	}
	hasCert := strings.TrimSpace(opts.TLSCert) != ""
	hasKey := strings.TrimSpace(opts.TLSKey) != ""
	if hasCert != hasKey {
		return fmt.Errorf("--tls-cert and --tls-key must be supplied together")
	}
	if !isLoopbackListen(opts.Listen) && !hasCert {
		return fmt.Errorf("non-loopback listen %q requires --tls-cert and --tls-key", opts.Listen)
	}
	if hasKey && runtime.GOOS != "windows" {
		info, err := os.Stat(opts.TLSKey)
		if err != nil {
			return fmt.Errorf("stat TLS key file: %w", err)
		}
		if info.Mode().Perm() != 0o600 {
			return fmt.Errorf("TLS key file %q must have mode 0600, got %04o", opts.TLSKey, info.Mode().Perm())
		}
	}
	return nil
}

func runServe(args []string, stdout, stderr io.Writer) int {
	return runServeWith(args, stdout, stderr, signal.NotifyContext)
}

func runServeWith(args []string, stdout, stderr io.Writer, notify func(ctx context.Context, sig ...os.Signal) (context.Context, context.CancelFunc)) int {
	var opts serveOptions
	fs := flag.NewFlagSet("roaguard serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&opts.DBPath, "db", "", "SQLite database path (required)")
	fs.StringVar(&opts.Allowlist, "allowlist", "", "admin-owned allowlist YAML/JSON file (required, read-only)")
	fs.StringVar(&opts.Listen, "listen", "127.0.0.1:8766", "listen address")
	fs.StringVar(&opts.TLSCert, "tls-cert", "", "TLS certificate file (required for non-loopback)")
	fs.StringVar(&opts.TLSKey, "tls-key", "", "TLS private key file, mode 0600 (required for non-loopback)")
	fs.StringVar(&opts.SecretKeyFile, "secret-key-file", "", "32-byte credential-encryption key file (0600); or ROAGUARD_SECRET_KEY_FILE / ROAGUARD_SECRET_KEY")
	fs.StringVar(&opts.SecretKeyVaultRef, "secret-key-vault-ref", "", "vault:// reference for the credential-encryption key; or ROAGUARD_SECRET_KEY_VAULT_REF")
	fs.StringVar(&opts.SecretsDir, "secrets-dir", "", "root directory for password_file secret references")
	fs.IntVar(&opts.MaxConcurrent, "max-concurrent-targets", 2, "bounded concurrent scan workers (1-8)")
	fs.DurationVar(&opts.ShutdownTimeout, "shutdown-timeout", 15*time.Second, "graceful shutdown timeout")
	fs.Usage = func() { printServeUsage(stderr) }
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintf(stderr, "roaguard serve: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return exitUsage
	}
	if err := validateServeOptions(opts); err != nil {
		_, _ = fmt.Fprintf(stderr, "roaguard serve: %v\n", err)
		return exitUsage
	}

	allowlist, err := inventory.LoadAllowlistFile(opts.Allowlist)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "roaguard serve: %v\n", err)
		return exitUsage
	}
	registry, err := checks.LoadBuiltin()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "roaguard serve: %v\n", err)
		return exitUsage
	}
	lifecycleCatalog, err := lifecycle.LoadEmbedded()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "roaguard serve: %v\n", err)
		return exitUsage
	}

	st, err := sqlite.Open(opts.DBPath, nil)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "roaguard serve: open database: %v\n", err)
		return exitUsage
	}
	defer func() { _ = st.Close() }()

	key, configured, keyErr := webapi.ResolveSecretKey(opts.SecretKeyFile, opts.SecretKeyVaultRef, os.LookupEnv)
	if keyErr != nil && !errors.Is(keyErr, webapi.ErrNoKeyConfigured) {
		_, _ = fmt.Fprintf(stderr, "roaguard serve: secret key: %v\n", keyErr)
		return exitUsage
	}
	var vault *webapi.Vault
	if configured {
		vault, err = webapi.NewVault(key)
		for i := range key {
			key[i] = 0
		}
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "roaguard serve: secret key: %v\n", err)
			return exitUsage
		}
		defer vault.Wipe()
	} else {
		// No local key: fail closed only if encrypted credentials exist.
		has, hasErr := st.HasCredentials(context.Background())
		if hasErr != nil {
			_, _ = fmt.Fprintf(stderr, "roaguard serve: check credentials: %v\n", hasErr)
			return exitUsage
		}
		if has {
			_, _ = fmt.Fprintln(stderr, "roaguard serve: database contains encrypted credentials but no secret key is configured; refusing to start")
			return exitUsage
		}
		_, _ = fmt.Fprintln(stderr, "roaguard serve: no secret key configured; running without stored-credential writes (vault/env/read-only-report mode)")
	}

	resolver := secrets.Resolver{
		Env:   secrets.EnvProvider{},
		Files: secrets.FileProvider{Root: opts.SecretsDir},
	}
	collectors := map[string]collector.Collector{
		"mysql":      mysqlcollector.New(allowlist, resolver),
		"postgresql": postgresqlcollector.New(allowlist, resolver),
		"mariadb":    mariadbcollector.New(allowlist, resolver),
		"proxysql":   proxysqlcollector.New(allowlist, resolver),
		"mongodb":    mongodbcollector.New(allowlist, resolver),
		"redis":      rediscollector.NewRedis(allowlist, resolver),
		"valkey":     rediscollector.NewValkey(allowlist, resolver),
		"sentinel":   sentinelcollector.NewSentinel(allowlist, resolver),
	}
	srv, err := webapi.New(webapi.Config{
		WebUI: webui.Handler(),
		Store: st, Allowlist: allowlist, Vault: vault,
		Collectors:    collectors,
		Registry:      registry,
		Lifecycle:     lifecycleCatalog,
		TLSEnabled:    opts.TLSCert != "",
		Version:       version.Version,
		MaxConcurrent: opts.MaxConcurrent,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "roaguard serve: %v\n", err)
		return exitUsage
	}
	defer srv.Close()

	if token, ok := srv.SetupToken(); ok {
		_, _ = fmt.Fprintf(stderr, "roaguard serve: first-run setup token (valid 15 minutes): %s\n", token)
	}

	server := &http.Server{
		Addr:              opts.Listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		// WriteTimeout bounds non-streaming responses. The SSE handler
		// explicitly clears its write deadline (see handleScanEvents), so
		// long-running scan streams are never killed by this timeout.
		WriteTimeout: 60 * time.Second,
		IdleTimeout:  2 * time.Minute,
	}
	if opts.TLSCert != "" {
		server.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}

	ctx, stop := notify(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errCh := make(chan error, 1)
	go func() {
		var serveErr error
		if opts.TLSCert != "" {
			serveErr = server.ListenAndServeTLS(opts.TLSCert, opts.TLSKey)
		} else {
			serveErr = server.ListenAndServe()
		}
		if errors.Is(serveErr, http.ErrServerClosed) {
			serveErr = nil
		}
		errCh <- serveErr
	}()

	_, _ = fmt.Fprintf(stdout, "roaguard serve listening on %s (ui=%s)\n", opts.Listen, version.UI)
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), opts.ShutdownTimeout)
		defer cancel()
		srv.Close()
		_ = server.Shutdown(shutdownCtx)
		return exitOK
	case serveErr := <-errCh:
		if serveErr != nil {
			_, _ = fmt.Fprintf(stderr, "roaguard serve: %v\n", serveErr)
			return exitUsage
		}
		return exitOK
	}
}

func printServeUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage:")
	_, _ = fmt.Fprintln(w, "  roaguard serve --db FILE --allowlist FILE [options]")
	_, _ = fmt.Fprintln(w, "  --listen ADDR                 Listen address (default 127.0.0.1:8766)")
	_, _ = fmt.Fprintln(w, "  --tls-cert/--tls-key FILE     Required for non-loopback; key must be 0600")
	_, _ = fmt.Fprintln(w, "  --secret-key-file FILE        32-byte credential key file (0600)")
	_, _ = fmt.Fprintln(w, "  --max-concurrent-targets N    Bounded scan workers, 1-8 (default 2)")
	_, _ = fmt.Fprintln(w, "  --shutdown-timeout DUR        Graceful shutdown timeout (default 15s)")
}
