// SPDX-License-Identifier: Apache-2.0

package lifecycle

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/Roaphy/roaguard/internal/checks"
	"github.com/Roaphy/roaguard/internal/core"
)

const sampleLifecycleYAML = `
engine: mysql
as_of: "2026-12-29"
source: "https://example.invalid/lifecycle"
stale_after_days: 180
lines:
  - cycle: "8.4"
    lts: true
    eol_date: "2032-04-30"
    latest_known_minor: "8.4.13"
`

func TestLoadEmbeddedYAML(t *testing.T) {
	cat, err := LoadEmbedded()
	if err != nil {
		t.Fatalf("LoadEmbedded: %v", err)
	}
	scanTime := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		engine  string
		flavor  string
		version string
		want    core.Status
	}{
		{engine: "mysql", flavor: "mysql", version: "8.4.13", want: core.StatusPass},
		{engine: "mysql", flavor: "mysql", version: "8.0.46", want: core.StatusFail},
		{engine: "mysql", flavor: "mysql", version: "26.7.1", want: core.StatusFail},
		{engine: "mysql", flavor: "mysql", version: "26.10.0", want: core.StatusPass},
		{engine: "percona", flavor: "percona", version: "8.4.10", want: core.StatusPass},
		{engine: "percona", flavor: "pxc", version: "8.4.10", want: core.StatusPass},
		{engine: "postgresql", flavor: "postgresql", version: "14.25", want: core.StatusFail},
		{engine: "postgresql", flavor: "postgresql", version: "15.20", want: core.StatusPass},
		{engine: "postgresql", flavor: "postgresql", version: "18.7", want: core.StatusPass},
	}
	for _, tc := range tests {
		t.Run(tc.engine+"/"+tc.flavor+"/"+tc.version, func(t *testing.T) {
			ver, parseErr := checks.ParseVersion(tc.engine, tc.version)
			if parseErr != nil {
				t.Fatalf("ParseVersion: %v", parseErr)
			}
			out := cat.EvaluateEOL(tc.engine, tc.flavor, ver, scanTime)
			if out.Status != tc.want {
				t.Fatalf("EvaluateEOL = %q (%s), want %q", out.Status, out.Reason, tc.want)
			}
		})
	}
}

func TestLoadYAMLBytesStrict(t *testing.T) {
	cat, err := LoadYAMLBytes([]byte(sampleLifecycleYAML))
	if err != nil {
		t.Fatalf("LoadYAMLBytes: %v", err)
	}
	ver, parseErr := checks.ParseVersion("mysql", "8.4.13")
	if parseErr != nil {
		t.Fatal(parseErr)
	}
	out := cat.EvaluateEOL("mysql", "mysql", ver, time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC))
	if out.Status != core.StatusPass {
		t.Fatalf("sample dataset EOL status = %q, want PASS", out.Status)
	}

	badCases := []struct {
		name string
		yaml string
		want string
	}{
		{
			name: "unknown field",
			yaml: sampleLifecycleYAML + "\nunknown_key: true\n",
			want: "unknown_key",
		},
		{
			name: "multiple documents",
			yaml: sampleLifecycleYAML + "\n---\n" + sampleLifecycleYAML,
			want: "multiple YAML documents",
		},
		{
			name: "empty document",
			yaml: "",
			want: "empty",
		},
		{
			name: "invalid as_of rejected",
			yaml: strings.Replace(sampleLifecycleYAML, `as_of: "2026-12-29"`, `as_of: "not-a-date"`, 1),
			want: "as_of",
		},
		{
			name: "missing engine rejected",
			yaml: strings.Replace(sampleLifecycleYAML, "engine: mysql\n", "", 1),
			want: "missing engine",
		},
		{
			name: "malformed yaml",
			yaml: "lines: [unclosed",
			want: "decode lifecycle YAML",
		},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			_, loadErr := LoadYAMLBytes([]byte(tc.yaml))
			if loadErr == nil {
				t.Fatalf("expected error containing %q", tc.want)
			}
			if !strings.Contains(loadErr.Error(), tc.want) {
				t.Fatalf("error = %v, want substring %q", loadErr, tc.want)
			}
		})
	}
}

func TestLoadYAMLFileAndFS(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mysql.yaml")
	if writeErr := os.WriteFile(path, []byte(sampleLifecycleYAML), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	if _, err := LoadYAMLFile(path); err != nil {
		t.Fatalf("LoadYAMLFile: %v", err)
	}
	if _, err := LoadYAMLFile(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Fatal("missing file should fail")
	}

	fsys := fstest.MapFS{
		"a/mysql.yaml": &fstest.MapFile{Data: []byte(sampleLifecycleYAML)},
	}
	cat, err := LoadYAMLFS(fsys, "a/*.yaml")
	if err != nil {
		t.Fatalf("LoadYAMLFS: %v", err)
	}
	if cat == nil {
		t.Fatal("LoadYAMLFS returned nil catalog")
	}
	if _, err := LoadYAMLFS(fsys, "b/*.yaml"); err == nil {
		t.Fatal("glob without matches should fail")
	}
	if _, err := LoadYAMLFS(fsys); err == nil {
		t.Fatal("no patterns should fail")
	}
}
