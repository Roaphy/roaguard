// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/Roaphy/roaguard/internal/report/reportutil"
	"github.com/Roaphy/roaguard/internal/reportload"
	"github.com/Roaphy/roaguard/internal/store"
	"github.com/Roaphy/roaguard/internal/store/sqlite"
)

type reportOptions struct {
	DBPath string
	ScanID string
	Format string
	Out    string
}

func runReport(args []string, stdout, stderr io.Writer) int {
	var opts reportOptions
	fs := flag.NewFlagSet("roaguard report", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&opts.DBPath, "db", "", "SQLite database path (required)")
	fs.StringVar(&opts.ScanID, "scan-id", "", "stored scan ID (required)")
	fs.StringVar(&opts.Format, "format", "json", "report format: json, html, or sarif")
	fs.StringVar(&opts.Out, "out", "", "write report to this file (0600); omit or '-' for stdout")
	fs.Usage = func() { printReportUsage(stderr) }
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintf(stderr, "roaguard report: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return exitUsage
	}
	opts.Format = strings.ToLower(strings.TrimSpace(opts.Format))
	if strings.TrimSpace(opts.DBPath) == "" || strings.TrimSpace(opts.ScanID) == "" {
		_, _ = fmt.Fprintln(stderr, "roaguard report: missing required flag(s): --db and --scan-id are required")
		return exitUsage
	}
	switch opts.Format {
	case "json", "html", "sarif":
	default:
		_, _ = fmt.Fprintf(stderr, "roaguard report: unsupported --format %q (want json, html, or sarif)\n", opts.Format)
		return exitUsage
	}

	st, err := sqlite.Open(opts.DBPath, nil)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "roaguard report: open database: %v\n", err)
		return exitUsage
	}
	defer func() { _ = st.Close() }()

	data, _, err := reportload.RenderStored(context.Background(), st, opts.ScanID, opts.Format)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			_, _ = fmt.Fprintf(stderr, "roaguard report: scan %q not found\n", opts.ScanID)
			return exitUsage
		}
		_, _ = fmt.Fprintf(stderr, "roaguard report: %v\n", err)
		return exitUsage
	}
	if opts.Out == "" || opts.Out == "-" {
		if _, err := stdout.Write(data); err != nil {
			_, _ = fmt.Fprintf(stderr, "roaguard report: write to stdout: %v\n", err)
			return exitUsage
		}
		return exitOK
	}
	if err := reportutil.WriteFileAtomic(opts.Out, data); err != nil {
		_, _ = fmt.Fprintf(stderr, "roaguard report: write report: %v\n", err)
		return exitUsage
	}
	return exitOK
}

func printReportUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage:")
	_, _ = fmt.Fprintln(w, "  roaguard report --db FILE --scan-id ID [--format json|html|sarif] [--out FILE]")
	_, _ = fmt.Fprintln(w, "Renders a stored scan from SQLite (same loader/renderer as the HTTP download).")
}
