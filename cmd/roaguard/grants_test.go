// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Roaphy/roaguard/grants"
)

func TestRunGrantsPrintsEmbeddedScripts(t *testing.T) {
	cases := []struct {
		engine string
		mode   string
		want   string
		marker string
	}{
		{"mysql", "default", grants.MySQLDefault, "roaguard_scan"},
		{"mysql", "full", grants.MySQLFullViews, "roaguard_meta.v_accounts"},
		{"percona", "default", grants.MySQLDefault, "performance_schema.keyring_component_status"},
		{"pxc", "full", grants.MySQLFullViews, "CREATE SQL SECURITY DEFINER VIEW"},
		{"postgresql", "default", grants.PostgreSQLDefault, "pg_hba_file_rules"},
		{"postgresql", "full", grants.PostgreSQLFullAuthState, "role_auth_state"},
	}
	for _, tc := range cases {
		t.Run(tc.engine+"/"+tc.mode, func(t *testing.T) {
			for _, args := range [][]string{
				{"grants", tc.engine, "--mode", tc.mode},
				{"grants", "--mode", tc.mode, tc.engine},
				{"grants", tc.engine, "--mode=" + tc.mode},
			} {
				var stdout, stderr bytes.Buffer
				code := run(args, &stdout, &stderr)
				if code != exitOK {
					t.Fatalf("run(%v) exit code = %d, want 0 (stderr=%q)", args, code, stderr.String())
				}
				if stderr.Len() != 0 {
					t.Fatalf("run(%v) unexpected stderr = %q", args, stderr.String())
				}
				if stdout.String() != tc.want {
					t.Fatalf("run(%v) output does not match embedded script", args)
				}
				if !strings.Contains(stdout.String(), tc.marker) {
					t.Fatalf("run(%v) output missing marker %q", args, tc.marker)
				}
			}
		})
	}
}

func TestRunGrantsValidation(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"missing engine", []string{"grants"}, "missing engine"},
		{"unknown engine", []string{"grants", "oracle"}, "unknown engine"},
		{"invalid mode", []string{"grants", "mysql", "--mode", "bogus"}, "invalid mode"},
		{"missing mode value", []string{"grants", "mysql", "--mode"}, "--mode requires"},
		{"unknown flag", []string{"grants", "mysql", "--bogus"}, "unknown flag"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(tc.args, &stdout, &stderr)
			if code != exitUsage {
				t.Fatalf("exit code = %d, want %d", code, exitUsage)
			}
			if !strings.Contains(stderr.String(), tc.want) {
				t.Fatalf("stderr = %q, want substring %q", stderr.String(), tc.want)
			}
		})
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"grants", "--help"}, &stdout, &stderr); code != exitOK {
		t.Fatalf("grants --help exit code = %d, want 0", code)
	}
	if !strings.Contains(stdout.String(), "Usage:") {
		t.Fatalf("grants --help stdout = %q", stdout.String())
	}
}
