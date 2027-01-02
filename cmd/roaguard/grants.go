// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/Roaphy/roaguard/grants"
)

func runGrants(args []string, stdout, stderr io.Writer) int {
	var engine, mode string
	mode = "default"
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-h" || arg == "--help" || arg == "help":
			printGrantsUsage(stdout)
			return exitOK
		case arg == "--mode" || arg == "-mode":
			if i+1 >= len(args) {
				_, _ = fmt.Fprintln(stderr, "roaguard grants: --mode requires default or full")
				return exitUsage
			}
			i++
			mode = args[i]
		case strings.HasPrefix(arg, "--mode="):
			mode = strings.TrimPrefix(arg, "--mode=")
		case strings.HasPrefix(arg, "-"):
			_, _ = fmt.Fprintf(stderr, "roaguard grants: unknown flag %q\n", arg)
			printGrantsUsage(stderr)
			return exitUsage
		default:
			if engine != "" {
				_, _ = fmt.Fprintf(stderr, "roaguard grants: unexpected argument %q\n", arg)
				printGrantsUsage(stderr)
				return exitUsage
			}
			engine = arg
		}
	}
	engine = strings.ToLower(strings.TrimSpace(engine))
	mode = strings.ToLower(strings.TrimSpace(mode))
	if engine == "" {
		_, _ = fmt.Fprintln(stderr, "roaguard grants: missing engine (mysql, percona, pxc, postgresql, mariadb, proxysql, mongodb, redis, valkey, or sentinel)")
		printGrantsUsage(stderr)
		return exitUsage
	}
	var script string
	switch engine {
	case "mysql", "percona", "pxc":
		switch mode {
		case "default":
			script = grants.MySQLDefault
		case "full":
			script = grants.MySQLFullViews
		default:
			_, _ = fmt.Fprintf(stderr, "roaguard grants: invalid mode %q (want default or full)\n", mode)
			return exitUsage
		}
	case "postgresql":
		switch mode {
		case "default":
			script = grants.PostgreSQLDefault
		case "full":
			script = grants.PostgreSQLFullAuthState
		default:
			_, _ = fmt.Fprintf(stderr, "roaguard grants: invalid mode %q (want default or full)\n", mode)
			return exitUsage
		}
	case "mariadb":
		switch mode {
		case "default":
			script = grants.MariaDBDefault
		case "full":
			script = grants.MariaDBFullViews
		default:
			_, _ = fmt.Fprintf(stderr, "roaguard grants: invalid mode %q (want default or full)\n", mode)
			return exitUsage
		}
	case "proxysql":
		switch mode {
		case "default":
			script = grants.ProxySQLDefault
		case "full":
			script = grants.ProxySQLFullViews
		default:
			_, _ = fmt.Fprintf(stderr, "roaguard grants: invalid mode %q (want default or full)\n", mode)
			return exitUsage
		}
	case "mongodb":
		switch mode {
		case "default":
			script = grants.MongoDBDefault
		case "full":
			script = grants.MongoDBFullViews
		default:
			_, _ = fmt.Fprintf(stderr, "roaguard grants: invalid mode %q (want default or full)\n", mode)
			return exitUsage
		}
	case "redis":
		switch mode {
		case "default":
			script = grants.RedisDefault
		case "full":
			script = grants.RedisFullViews
		default:
			_, _ = fmt.Fprintf(stderr, "roaguard grants: invalid mode %q (want default or full)\n", mode)
			return exitUsage
		}
	case "valkey":
		switch mode {
		case "default":
			script = grants.ValkeyDefault
		case "full":
			script = grants.ValkeyFullViews
		default:
			_, _ = fmt.Fprintf(stderr, "roaguard grants: invalid mode %q (want default or full)\n", mode)
			return exitUsage
		}
	case "sentinel":
		switch mode {
		case "default":
			script = grants.SentinelDefault
		case "full":
			script = grants.SentinelFullViews
		default:
			_, _ = fmt.Fprintf(stderr, "roaguard grants: invalid mode %q (want default or full)\n", mode)
			return exitUsage
		}
	default:
		_, _ = fmt.Fprintf(stderr, "roaguard grants: unknown engine %q (want mysql, percona, pxc, postgresql, mariadb, proxysql, mongodb, redis, valkey, or sentinel)\n", engine)
		return exitUsage
	}
	if _, err := io.WriteString(stdout, script); err != nil {
		_, _ = fmt.Fprintf(stderr, "roaguard grants: write output: %v\n", err)
		return exitUsage
	}
	return exitOK
}

func printGrantsUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage:")
	_, _ = fmt.Fprintln(w, "  roaguard grants <mysql|percona|pxc|postgresql|mariadb|proxysql|mongodb|redis|valkey|sentinel> [--mode default|full]")
	_, _ = fmt.Fprintln(w, "")
	_, _ = fmt.Fprintln(w, "Prints the embedded least-privilege SQL setup script for the engine.")
	_, _ = fmt.Fprintln(w, "  --mode default   Zero-DDL default grants (default)")
	_, _ = fmt.Fprintln(w, "  --mode full      Opt-in Mode B views/helper grants")
}
