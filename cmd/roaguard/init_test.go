// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Roaphy/roaguard/internal/inventory"
)

func TestRunInitScaffoldsValidSplitFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "scan-config")
	var stdout, stderr bytes.Buffer
	code := run([]string{"init", "--dir", dir}, &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("init exit code = %d, want 0 (stderr=%q)", code, stderr.String())
	}
	allowlistPath := filepath.Join(dir, "allowlist.yaml")
	targetsPath := filepath.Join(dir, "targets.yaml")
	if !strings.Contains(stdout.String(), "created "+allowlistPath) || !strings.Contains(stdout.String(), "created "+targetsPath) {
		t.Fatalf("unexpected stdout = %q", stdout.String())
	}
	if _, err := inventory.LoadAllowlistFile(allowlistPath); err != nil {
		t.Fatalf("scaffolded allowlist does not parse: %v", err)
	}
	targets, err := inventory.LoadTargetsFile(targetsPath)
	if err != nil {
		t.Fatalf("scaffolded targets do not parse: %v", err)
	}
	if len(targets) != 7 {
		t.Fatalf("scaffolded targets = %d, want 7", len(targets))
	}
	for _, target := range targets {
		if target.Auth.Password != "" || target.Auth.PasswordEnv == "" {
			t.Fatalf("scaffolded target %q must use a secret reference only: %+v", target.Name, target.Auth)
		}
	}
	targetsText, err := os.ReadFile(targetsPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(targetsText), "password:") {
		t.Fatalf("scaffolded targets contain a plaintext password key:\n%s", targetsText)
	}
	if !strings.Contains(string(targetsText), "password_env:") {
		t.Fatal("scaffolded targets must contain password_env secret references")
	}
	if runtime.GOOS != "windows" {
		for _, path := range []string{allowlistPath, targetsPath} {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("%s mode = %04o, want 0600", path, info.Mode().Perm())
			}
		}
	}

	// Existing files are protected unless --force is given.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"init", "--dir", dir}, &stdout, &stderr); code != exitUsage {
		t.Fatalf("second init exit code = %d, want %d", code, exitUsage)
	}
	if !strings.Contains(stderr.String(), "refusing to overwrite") {
		t.Fatalf("second init stderr = %q", stderr.String())
	}

	if err := os.WriteFile(targetsPath, []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"init", "--dir", dir, "--force"}, &stdout, &stderr); code != exitOK {
		t.Fatalf("forced init exit code = %d, want 0 (stderr=%q)", code, stderr.String())
	}
	if _, err := inventory.LoadTargetsFile(targetsPath); err != nil {
		t.Fatalf("forced init targets do not parse: %v", err)
	}
}

func TestRunInitRefusesPartialExistingFilesWithoutForce(t *testing.T) {
	for _, existing := range []string{"allowlist.yaml", "targets.yaml"} {
		t.Run(existing, func(t *testing.T) {
			dir := t.TempDir()
			existingPath := filepath.Join(dir, existing)
			const sentinel = "keep: me\n"
			if writeErr := os.WriteFile(existingPath, []byte(sentinel), 0o600); writeErr != nil {
				t.Fatal(writeErr)
			}
			var stdout, stderr bytes.Buffer
			code := run([]string{"init", "--dir", dir}, &stdout, &stderr)
			if code != exitUsage || !strings.Contains(stderr.String(), "refusing to overwrite") {
				t.Fatalf("code=%d stderr=%q, want refusal", code, stderr.String())
			}
			got, readErr := os.ReadFile(existingPath)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if string(got) != sentinel {
				t.Fatalf("existing %s was modified: %q", existing, got)
			}
			other := "targets.yaml"
			if existing == "targets.yaml" {
				other = "allowlist.yaml"
			}
			if _, statErr := os.Stat(filepath.Join(dir, other)); !os.IsNotExist(statErr) {
				t.Fatalf("partial init created %s: statErr=%v", other, statErr)
			}
		})
	}
}
