// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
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
	"github.com/Roaphy/roaguard/internal/core"
	"github.com/Roaphy/roaguard/internal/engine"
	"github.com/Roaphy/roaguard/internal/evidence"
	"github.com/Roaphy/roaguard/internal/inventory"
	"github.com/Roaphy/roaguard/internal/lifecycle"
	"github.com/Roaphy/roaguard/internal/netguard"
	"github.com/Roaphy/roaguard/internal/report/reportutil"
	"github.com/Roaphy/roaguard/internal/reportload"
	"github.com/Roaphy/roaguard/internal/rules"
	"github.com/Roaphy/roaguard/internal/secrets"
	"github.com/Roaphy/roaguard/internal/store"
	"github.com/Roaphy/roaguard/internal/store/sqlite"
	"github.com/Roaphy/roaguard/internal/version"
)

const (
	exitOK         = 0
	exitFindings   = 1
	exitUsage      = 2
	exitScanErrors = 3
)

type scanOptions struct {
	Allowlist          string
	Targets            string
	DBPath             string
	ReportPath         string
	Format             string
	ChecksPath         string
	AllowCustomChecks  bool
	SecretsDir         string
	InsecureSkipVerify bool
}

type scanDeps struct {
	now             func() time.Time
	newScanID       func(time.Time) string
	buildCollectors func(*netguard.Allowlist, secrets.Resolver) map[string]collector.Collector
}

func defaultScanDeps() scanDeps {
	return scanDeps{
		now:       time.Now,
		newScanID: generateScanID,
		buildCollectors: func(allowlist *netguard.Allowlist, resolver secrets.Resolver) map[string]collector.Collector {
			return map[string]collector.Collector{
				"mysql":      mysqlcollector.New(allowlist, resolver),
				"postgresql": postgresqlcollector.New(allowlist, resolver),
				"mariadb":    mariadbcollector.New(allowlist, resolver),
				"proxysql":   proxysqlcollector.New(allowlist, resolver),
				"mongodb":    mongodbcollector.New(allowlist, resolver),
				"redis":      rediscollector.NewRedis(allowlist, resolver),
				"valkey":     rediscollector.NewValkey(allowlist, resolver),
				"sentinel":   sentinelcollector.NewSentinel(allowlist, resolver),
			}
		},
	}
}

func generateScanID(now time.Time) string {
	var buf [6]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "scan-" + now.UTC().Format("20060102T150405Z")
	}
	return "scan-" + now.UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(buf[:])
}

func runScan(args []string, stdout, stderr io.Writer) int {
	return runScanWith(args, stdout, stderr, defaultScanDeps())
}

func runScanWith(args []string, stdout, stderr io.Writer, deps scanDeps) int {
	var opts scanOptions
	fs := flag.NewFlagSet("roaguard scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&opts.Allowlist, "allowlist", "", "admin-owned allowlist YAML/JSON file (required)")
	fs.StringVar(&opts.Targets, "targets", "", "target inventory YAML/JSON file (required)")
	fs.StringVar(&opts.DBPath, "db", "", "SQLite database path for persistence (required)")
	fs.StringVar(&opts.ReportPath, "report", "", "write report to this file (0600); omit or '-' for stdout")
	fs.StringVar(&opts.Format, "format", "json", "report format: json, html, or sarif")
	fs.StringVar(&opts.ChecksPath, "checks", "", "external custom checks YAML file (requires --allow-custom-checks)")
	fs.BoolVar(&opts.AllowCustomChecks, "allow-custom-checks", false, "explicitly allow loading external check YAML")
	fs.StringVar(&opts.SecretsDir, "secrets-dir", "", "root directory for password_file secret references")
	fs.BoolVar(&opts.InsecureSkipVerify, "insecure-skip-verify", false, "disable target TLS certificate verification (stamped in report)")
	fs.Usage = func() { printScanUsage(stderr) }
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintf(stderr, "roaguard scan: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return exitUsage
	}
	opts.Format = strings.ToLower(strings.TrimSpace(opts.Format))
	if err := validateScanOptions(opts); err != nil {
		_, _ = fmt.Fprintf(stderr, "roaguard scan: %v\n", err)
		return exitUsage
	}
	if deps.now == nil {
		deps.now = time.Now
	}
	if deps.newScanID == nil {
		deps.newScanID = generateScanID
	}
	if deps.buildCollectors == nil {
		deps.buildCollectors = defaultScanDeps().buildCollectors
	}

	allowlist, err := inventory.LoadAllowlistFile(opts.Allowlist)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "roaguard scan: %v\n", err)
		return exitUsage
	}
	targets, err := inventory.LoadTargetsFile(opts.Targets)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "roaguard scan: %v\n", err)
		return exitUsage
	}
	resolver := secrets.Resolver{
		Env:   secrets.EnvProvider{},
		Files: secrets.FileProvider{Root: opts.SecretsDir},
	}
	collectors := deps.buildCollectors(allowlist, resolver)
	for _, t := range targets {
		if _, ok := collectors[t.Engine]; !ok {
			_, _ = fmt.Fprintf(stderr, "roaguard scan: no collector available for engine %q (target %q)\n", t.Engine, t.Name)
			return exitUsage
		}
	}
	// M6a/M6c guardrail: never combine untrusted custom-check YAML with
	// read-write credentials (ProxySQL admin or Sentinel SENTINEL CONFIG,
	// both full mode).
	if opts.AllowCustomChecks {
		for _, t := range targets {
			if t.Mode != core.ModeFull {
				continue
			}
			switch t.Engine {
			case "proxysql":
				_, _ = fmt.Fprintf(stderr, "roaguard scan: refusing --allow-custom-checks with ProxySQL full-mode (admin credential) target %q\n", t.Name)
				return exitUsage
			case "sentinel":
				_, _ = fmt.Fprintf(stderr, "roaguard scan: refusing --allow-custom-checks with Sentinel full-mode (admin credential) target %q\n", t.Name)
				return exitUsage
			}
		}
	}

	registry, err := loadRegistry(opts)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "roaguard scan: %v\n", err)
		return exitUsage
	}
	customEnabled := opts.ChecksPath != "" && opts.AllowCustomChecks
	lifecycleCatalog, err := lifecycle.LoadEmbedded()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "roaguard scan: load lifecycle data: %v\n", err)
		return exitUsage
	}
	st, err := sqlite.Open(opts.DBPath, nil)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "roaguard scan: open database: %v\n", err)
		return exitUsage
	}
	defer func() { _ = st.Close() }()

	ctx := context.Background()
	for _, t := range targets {
		if saveErr := st.UpsertTarget(ctx, store.TargetRecord{
			Name: t.Name, Engine: t.Engine, Flavor: t.Flavor, Host: t.Host, Port: t.Port, Mode: t.Mode,
		}); saveErr != nil {
			_, _ = fmt.Fprintf(stderr, "roaguard scan: persist target %q: %v\n", t.Name, saveErr)
			return exitUsage
		}
	}

	now := deps.now().UTC()
	scanID := deps.newScanID(now)
	if strings.TrimSpace(scanID) == "" {
		_, _ = fmt.Fprintln(stderr, "roaguard scan: generated scan id is empty")
		return exitUsage
	}
	if _, auditErr := st.AppendAuditEvent(ctx, store.AuditEvent{
		Timestamp: now,
		Actor:     "cli",
		Action:    "scan.started",
		Detail:    fmt.Sprintf("scan=%s targets=%d custom_checks=%t", scanID, len(targets), customEnabled),
	}); auditErr != nil {
		_, _ = fmt.Fprintf(stderr, "roaguard scan: append audit event: %v\n", auditErr)
		return exitUsage
	}
	if customEnabled {
		if _, auditErr := st.AppendAuditEvent(ctx, store.AuditEvent{
			Timestamp: now,
			Actor:     "cli",
			Action:    "checks.custom_loaded",
			Detail:    fmt.Sprintf("scan=%s checks_file=%s", scanID, opts.ChecksPath),
		}); auditErr != nil {
			_, _ = fmt.Fprintf(stderr, "roaguard scan: append audit event: %v\n", auditErr)
			return exitUsage
		}
	}

	specs := make([]collector.TargetSpec, 0, len(targets))
	for _, t := range targets {
		spec := t.TargetSpec()
		if opts.InsecureSkipVerify {
			spec.TLSVerified = false
			spec.TLS.Verify = false
			spec.TLS.InsecureSkipVerify = true
		}
		specs = append(specs, spec)
	}

	runner := &engine.Runner{
		Version:             version.Version,
		Registry:            registry,
		Collectors:          collectors,
		Evaluator:           rules.NewEvaluator(),
		Redactor:            evidence.NewRedactor(),
		Lifecycle:           lifecycleCatalog,
		Store:               st,
		CustomChecksEnabled: customEnabled,
		Now:                 deps.now,
	}
	result, err := runner.Run(ctx, scanID, specs)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "roaguard scan: %v\n", err)
		return exitUsage
	}

	// Evaluate active waivers stored in the same SQLite database before
	// rendering and exit-code counting: waived FAIL findings stay visible as
	// WAIVED and do not count as FAIL while the waiver is unexpired.
	waivers, waiverErr := st.ListWaivers(ctx)
	if waiverErr != nil {
		_, _ = fmt.Fprintf(stderr, "roaguard scan: load waivers: %v\n", waiverErr)
		return exitUsage
	}
	evalAt := result.FinishedAt
	if evalAt.IsZero() {
		evalAt = deps.now().UTC()
	}
	result.Findings = reportload.ApplyWaivers(result.Findings, waivers, evalAt)

	reportData, reportDigest, err := renderReport(opts.Format, result)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "roaguard scan: render report: %v\n", err)
		return exitUsage
	}

	pass, fail, manual, skipped, waived, scanErrors := countStatuses(result.Findings)
	if opts.ReportPath == "" || opts.ReportPath == "-" {
		if _, err := stdout.Write(reportData); err != nil {
			_, _ = fmt.Fprintf(stderr, "roaguard scan: write report to stdout: %v\n", err)
			return exitUsage
		}
	} else {
		if err := reportutil.WriteFileAtomic(opts.ReportPath, reportData); err != nil {
			_, _ = fmt.Fprintf(stderr, "roaguard scan: write report: %v\n", err)
			return exitUsage
		}
		if err := st.SaveReportMeta(ctx, store.ReportRecord{
			ReportID:  scanID + "-" + opts.Format,
			ScanID:    scanID,
			Format:    opts.Format,
			Path:      opts.ReportPath,
			Digest:    reportDigest,
			CreatedAt: result.FinishedAt,
		}); err != nil {
			_, _ = fmt.Fprintf(stderr, "roaguard scan: persist report metadata: %v\n", err)
			return exitUsage
		}
		_, _ = fmt.Fprintf(stdout, "scan %s completed: targets=%d findings=%d pass=%d fail=%d waived=%d manual=%d skipped=%d error=%d\nreport: %s\n",
			scanID, len(result.Targets), len(result.Findings), pass, fail, waived, manual, skipped, scanErrors, opts.ReportPath)
	}
	if fail > 0 {
		return exitFindings
	}
	if scanErrors > 0 {
		return exitScanErrors
	}
	return exitOK
}

func validateScanOptions(opts scanOptions) error {
	var missing []string
	if strings.TrimSpace(opts.Allowlist) == "" {
		missing = append(missing, "--allowlist")
	}
	if strings.TrimSpace(opts.Targets) == "" {
		missing = append(missing, "--targets")
	}
	if strings.TrimSpace(opts.DBPath) == "" {
		missing = append(missing, "--db")
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing required flag(s): %s", strings.Join(missing, ", "))
	}
	if opts.ChecksPath != "" && !opts.AllowCustomChecks {
		return checks.ErrCustomChecksDisabled
	}
	if opts.Format != "json" && opts.Format != "html" && opts.Format != "sarif" {
		return fmt.Errorf("unsupported --format %q (want json, html, or sarif)", opts.Format)
	}
	return nil
}

func loadRegistry(opts scanOptions) (*checks.Registry, error) {
	builtin, err := checks.LoadBuiltin()
	if err != nil {
		return nil, fmt.Errorf("load built-in checks: %w", err)
	}
	if opts.ChecksPath == "" {
		return builtin, nil
	}
	custom, err := checks.LoadCustomYAMLFile(opts.ChecksPath, checks.LoadOptions{AllowCustomChecks: opts.AllowCustomChecks})
	if err != nil {
		return nil, fmt.Errorf("load custom checks: %w", err)
	}
	items := append(builtin.Checks(), custom.Checks()...)
	merged, err := checks.NewRegistry(items)
	if err != nil {
		return nil, fmt.Errorf("merge checks: %w", err)
	}
	return merged, nil
}

func countStatuses(findings []core.Finding) (pass, fail, manual, skipped, waived, scanErrors int) {
	for _, f := range findings {
		switch f.Status {
		case core.StatusPass:
			pass++
		case core.StatusFail:
			fail++
		case core.StatusWaived:
			waived++
		case core.StatusManual:
			manual++
		case core.StatusSkipped:
			skipped++
		case core.StatusError:
			scanErrors++
		}
	}
	return pass, fail, manual, skipped, waived, scanErrors
}

func printScanUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage:")
	_, _ = fmt.Fprintln(w, "  roaguard scan --allowlist FILE --targets FILE --db FILE [options]")
	_, _ = fmt.Fprintln(w, "")
	_, _ = fmt.Fprintln(w, "Options:")
	_, _ = fmt.Fprintln(w, "  --allowlist FILE          Admin-owned allowlist YAML/JSON (required)")
	_, _ = fmt.Fprintln(w, "  --targets FILE            Target inventory YAML/JSON (required)")
	_, _ = fmt.Fprintln(w, "  --db FILE                 SQLite database path (required)")
	_, _ = fmt.Fprintln(w, "  --report FILE             Write report to FILE (0600); omit or '-' for stdout")
	_, _ = fmt.Fprintln(w, "  --format FORMAT           Report format: json (default), html, or sarif")
	_, _ = fmt.Fprintln(w, "  --checks FILE             External check YAML file (needs --allow-custom-checks)")
	_, _ = fmt.Fprintln(w, "  --allow-custom-checks     Allow loading external check YAML")
	_, _ = fmt.Fprintln(w, "  --secrets-dir DIR         Root directory for password_file references")
	_, _ = fmt.Fprintln(w, "  --insecure-skip-verify    Disable TLS certificate verification (stamped in report)")
	_, _ = fmt.Fprintln(w, "")
	_, _ = fmt.Fprintln(w, "Exit codes:")
	_, _ = fmt.Fprintln(w, "  0  scan completed with no unwaived FAIL or ERROR findings")
	_, _ = fmt.Fprintln(w, "  1  scan completed with at least one unwaived FAIL finding")
	_, _ = fmt.Fprintln(w, "  2  usage, configuration, input, or storage error")
	_, _ = fmt.Fprintln(w, "  3  scan completed with no unwaived FAIL but at least one ERROR finding")
	_, _ = fmt.Fprintln(w, "")
	_, _ = fmt.Fprintln(w, "Active waivers stored in --db are evaluated when the scan completes: a FAIL")
	_, _ = fmt.Fprintln(w, "finding covered by an unexpired waiver is reported as WAIVED and does not")
	_, _ = fmt.Fprintln(w, "trigger exit code 1. Expired waivers count as FAIL again.")
}
