// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestScanReportFormats(t *testing.T) {
	for _, format := range []string{"json", "html", "sarif"} {
		t.Run(format+" file", func(t *testing.T) {
			f := newCLIFixture(t)
			reportPath := filepath.Join(f.dir, "report."+format)
			var stdout, stderr bytes.Buffer
			code := runScanWith(scanArgs(f, "--format", format, "--report", reportPath), &stdout, &stderr, testScanDeps(newFakeMySQL(t, "ON", "ON")))
			if code != exitOK {
				t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, stderr.String())
			}
			if !strings.Contains(stdout.String(), "scan scan-cli-test completed") {
				t.Fatalf("unexpected summary: %q", stdout.String())
			}
			data, err := os.ReadFile(reportPath)
			if err != nil {
				t.Fatal(err)
			}
			switch format {
			case "json", "sarif":
				var decoded map[string]any
				if unmarshalErr := json.Unmarshal(data, &decoded); unmarshalErr != nil {
					t.Fatalf("%s report is not valid JSON: %v", format, unmarshalErr)
				}
				if format == "sarif" && decoded["version"] != "2.1.0" {
					t.Fatalf("SARIF version = %v, want 2.1.0", decoded["version"])
				}
			case "html":
				if !strings.HasPrefix(string(data), "<!doctype html>") || !strings.Contains(string(data), "RoaGuard scan report") {
					t.Fatalf("HTML report missing expected content")
				}
				if strings.Contains(string(data), "<script") || strings.Contains(string(data), "src=") {
					t.Fatalf("HTML report is not self-contained/script-free")
				}
			}
			if runtime.GOOS != "windows" {
				info, statErr := os.Stat(reportPath)
				if statErr != nil {
					t.Fatal(statErr)
				}
				if info.Mode().Perm() != 0o600 {
					t.Fatalf("%s report mode = %04o, want 0600", format, info.Mode().Perm())
				}
			}
			matches, err := filepath.Glob(filepath.Join(f.dir, ".roaguard-report-*.tmp"))
			if err != nil {
				t.Fatal(err)
			}
			if len(matches) != 0 {
				t.Fatalf("temporary report files left behind: %v", matches)
			}
		})
	}

	t.Run("sarif stdout", func(t *testing.T) {
		f := newCLIFixture(t)
		var stdout, stderr bytes.Buffer
		code := runScanWith(scanArgs(f, "--format", "sarif"), &stdout, &stderr, testScanDeps(newFakeMySQL(t, "ON", "ON")))
		if code != exitOK {
			t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, stderr.String())
		}
		var decoded map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &decoded); err != nil {
			t.Fatalf("SARIF stdout is not JSON: %v", err)
		}
		if decoded["version"] != "2.1.0" {
			t.Fatalf("SARIF stdout version = %v", decoded["version"])
		}
	})

	t.Run("invalid format", func(t *testing.T) {
		f := newCLIFixture(t)
		var stdout, stderr bytes.Buffer
		code := runScanWith(scanArgs(f, "--format", "xml"), &stdout, &stderr, testScanDeps(newFakeMySQL(t, "ON", "ON")))
		if code != exitUsage || !strings.Contains(stderr.String(), "unsupported --format") {
			t.Fatalf("code=%d stderr=%q", code, stderr.String())
		}
	})
}
