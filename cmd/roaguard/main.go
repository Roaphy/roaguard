// SPDX-License-Identifier: Apache-2.0

// Command roaguard is a defensive, read-only security configuration auditor
// for open-source databases.
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/Roaphy/roaguard/internal/version"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printUsage(stdout)
		return 0
	}
	switch args[0] {
	case "version", "--version", "-v":
		_, _ = fmt.Fprintln(stdout, version.String())
		return 0
	case "scan":
		return runScan(args[1:], stdout, stderr)
	case "serve":
		return runServe(args[1:], stdout, stderr)
	case "report":
		return runReport(args[1:], stdout, stderr)
	case "grants":
		return runGrants(args[1:], stdout, stderr)
	case "init":
		return runInit(args[1:], stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "roaguard: unknown command %q\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "RoaGuard - defensive, read-only database security configuration auditor")
	_, _ = fmt.Fprintln(w, "")
	_, _ = fmt.Fprintln(w, "Usage:")
	_, _ = fmt.Fprintln(w, "  roaguard scan      Scan targets using allowlist and targets files")
	_, _ = fmt.Fprintln(w, "  roaguard serve     Run the local loopback HTTP console API (M5a)")
	_, _ = fmt.Fprintln(w, "  roaguard report    Render a stored scan report from SQLite")
	_, _ = fmt.Fprintln(w, "  roaguard grants    Print embedded least-privilege SQL grant scripts")
	_, _ = fmt.Fprintln(w, "  roaguard init      Scaffold example allowlist.yaml and targets.yaml")
	_, _ = fmt.Fprintln(w, "  roaguard version   Print build version information")
	_, _ = fmt.Fprintln(w, "  roaguard help      Show this help text")
	_, _ = fmt.Fprintln(w, "")
	_, _ = fmt.Fprintln(w, "Run 'roaguard scan --help' for scan options and exit codes.")
}
