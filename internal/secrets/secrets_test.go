// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const canary = "CANARY_SECRET_VALUE_123456"

func TestValueMasksInFormattingAndJSON(t *testing.T) {
	v := NewValue(canary)
	if v.Reveal() != canary {
		t.Fatal("Reveal must return the raw secret")
	}
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	logger.Info("connect", "password", v)
	if lv := v.LogValue(); lv.Kind() != slog.KindString || lv.String() != Redacted {
		t.Fatalf("LogValue = %v (%v), want %q", lv, lv.Kind(), Redacted)
	}
	surfaces := []string{
		v.String(),
		v.GoString(),
		fmt.Sprintf("%s|%v|%#v", v, v, v),
		logBuf.String(),
	}
	encoded, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	surfaces = append(surfaces, string(encoded))
	creds := Credentials{Username: "scanner", Password: v}
	credsJSON, credsErr := json.Marshal(creds)
	if credsErr != nil {
		t.Fatal(credsErr)
	}
	surfaces = append(surfaces, fmt.Sprintf("%+v", creds), string(credsJSON))
	for _, s := range surfaces {
		if strings.Contains(s, canary) {
			t.Fatalf("secret leaked in %q", s)
		}
	}
}

func TestScrubReplacesSecrets(t *testing.T) {
	v := NewValue(canary)
	msg := "connect failed for user=scanner password=" + canary
	got := Scrub(msg, v)
	if strings.Contains(got, canary) {
		t.Fatalf("Scrub leaked secret: %q", got)
	}
	if !strings.Contains(got, Redacted) {
		t.Fatalf("Scrub result missing placeholder: %q", got)
	}
	short := NewValue("abc")
	if got := Scrub("abcdef", short); got != "abcdef" {
		t.Fatalf("short secrets must not be scrubbed, got %q", got)
	}
}

func TestParseAuthJSON(t *testing.T) {
	tests := []struct {
		name    string
		doc     string
		wantErr error
		wantRef string
	}{
		{name: "env", doc: `{"username":"scanner","password_env":"ROAGUARD_DB_PASSWORD"}`, wantRef: "env:ROAGUARD_DB_PASSWORD"},
		{name: "vault", doc: `{"username":"scanner","vault_ref":"vault://secret/roaguard/db"}`, wantRef: "vault://secret/roaguard/db"},
		{name: "file", doc: `{"username":"scanner","password_file":"db.password"}`, wantRef: "file:db.password"},
		{name: "plaintext rejected", doc: `{"username":"scanner","password":"` + canary + `"}`, wantErr: ErrPlaintextNotAllowed},
		{name: "two sources rejected", doc: `{"username":"scanner","password_env":"A_VAR","password_file":"db.password"}`, wantErr: ErrInvalidRef},
		{name: "no source rejected", doc: `{"username":"scanner"}`, wantErr: ErrInvalidRef},
		{name: "bad env name", doc: `{"username":"scanner","password_env":"lower-case"}`, wantErr: ErrInvalidRef},
		{name: "bad vault prefix", doc: `{"username":"scanner","vault_ref":"secret/roaguard"}`, wantErr: ErrInvalidRef},
		{name: "unknown field", doc: `{"username":"scanner","password_env":"A_VAR","hash":"x"}`, wantErr: nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			spec, err := ParseAuthJSON([]byte(tc.doc))
			if tc.name == "unknown field" {
				if err == nil {
					t.Fatal("unknown field must be rejected")
				}
				return
			}
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
				if strings.Contains(err.Error(), canary) {
					t.Fatalf("error leaked the plaintext password: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			ref, refErr := spec.Ref()
			if refErr != nil {
				t.Fatalf("Ref: %v", refErr)
			}
			if ref.String() != tc.wantRef {
				t.Fatalf("ref = %q, want %q", ref.String(), tc.wantRef)
			}
		})
	}
}

func TestEnvProvider(t *testing.T) {
	env := map[string]string{
		"ROAGUARD_DB_PASSWORD": canary,
		"EMPTY_VAR":            "",
	}
	p := EnvProvider{Lookup: func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	}}

	val, err := p.Resolve(context.Background(), Ref{Kind: KindEnv, Target: "ROAGUARD_DB_PASSWORD"})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if val.Reveal() != canary {
		t.Fatal("wrong secret value")
	}
	if _, err := p.Resolve(context.Background(), Ref{Kind: KindEnv, Target: "MISSING_VAR"}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("missing var: got %v, want ErrUnavailable", err)
	}
	if _, err := p.Resolve(context.Background(), Ref{Kind: KindEnv, Target: "EMPTY_VAR"}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("empty var: got %v, want ErrUnavailable", err)
	}
	if _, err := p.Resolve(context.Background(), Ref{Kind: KindEnv, Target: "bad-name"}); !errors.Is(err, ErrInvalidRef) {
		t.Fatalf("bad name: got %v, want ErrInvalidRef", err)
	}
	if _, err := p.Resolve(context.Background(), Ref{Kind: KindFile, Target: "x"}); !errors.Is(err, ErrInvalidRef) {
		t.Fatalf("wrong kind: got %v, want ErrInvalidRef", err)
	}
}

func writeSecretFile(t *testing.T, dir, name, content string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestFileProvider(t *testing.T) {
	dir := t.TempDir()
	writeSecretFile(t, dir, "db.password", canary+"\r\n", 0o600)
	writeSecretFile(t, dir, "lf.password", canary+"\n", 0o600)
	writeSecretFile(t, dir, "empty.password", "\n", 0o600)
	writeSecretFile(t, dir, "big.password", strings.Repeat("x", 5000), 0o600)

	p := FileProvider{Root: dir}
	ctx := context.Background()

	val, err := p.Resolve(ctx, Ref{Kind: KindFile, Target: "db.password"})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if val.Reveal() != canary {
		t.Fatalf("secret not trimmed correctly: %q", val.Reveal())
	}
	lfVal, lfErr := p.Resolve(ctx, Ref{Kind: KindFile, Target: "lf.password"})
	if lfErr != nil {
		t.Fatalf("Resolve LF file: %v", lfErr)
	}
	if lfVal.Reveal() != canary {
		t.Fatalf("LF secret not trimmed correctly: %q", lfVal.Reveal())
	}

	if _, err := p.Resolve(ctx, Ref{Kind: KindFile, Target: "missing.password"}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("missing file: got %v, want ErrUnavailable", err)
	}
	if _, err := p.Resolve(ctx, Ref{Kind: KindFile, Target: "empty.password"}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("empty file: got %v, want ErrUnavailable", err)
	}
	if _, err := p.Resolve(ctx, Ref{Kind: KindFile, Target: "big.password"}); !errors.Is(err, ErrInvalidRef) {
		t.Fatalf("oversized file: got %v, want ErrInvalidRef", err)
	}
	for _, bad := range []string{"..", ".", "../escape", "sub/dir", `sub\\dir`, "C:drive"} {
		if _, badErr := p.Resolve(ctx, Ref{Kind: KindFile, Target: bad}); !errors.Is(badErr, ErrInvalidRef) {
			t.Fatalf("bad ref %q: got %v, want ErrInvalidRef", bad, badErr)
		}
	}
	if _, err := (FileProvider{}).Resolve(ctx, Ref{Kind: KindFile, Target: "db.password"}); !errors.Is(err, ErrInvalidRef) {
		t.Fatalf("missing root: got %v, want ErrInvalidRef", err)
	}
	if _, err := p.Resolve(ctx, Ref{Kind: KindEnv, Target: "X"}); !errors.Is(err, ErrInvalidRef) {
		t.Fatalf("wrong kind: got %v, want ErrInvalidRef", err)
	}
}

func TestFileProviderRefusesSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs elevated privileges on Windows")
	}
	dir := t.TempDir()
	writeSecretFile(t, dir, "real.password", canary, 0o600)
	if err := os.Symlink(filepath.Join(dir, "real.password"), filepath.Join(dir, "link.password")); err != nil {
		t.Skipf("cannot create symlink: %v", err)
	}
	p := FileProvider{Root: dir}
	if _, err := p.Resolve(context.Background(), Ref{Kind: KindFile, Target: "link.password"}); !errors.Is(err, ErrInvalidRef) {
		t.Fatalf("symlink: got %v, want ErrInvalidRef", err)
	}
}

func TestFileProviderRefusesOpenPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits are not enforced on Windows")
	}
	dir := t.TempDir()
	writeSecretFile(t, dir, "wide.password", canary, 0o644)
	writeSecretFile(t, dir, "group.password", canary, 0o640)
	p := FileProvider{Root: dir}
	for _, name := range []string{"wide.password", "group.password"} {
		if _, err := p.Resolve(context.Background(), Ref{Kind: KindFile, Target: name}); !errors.Is(err, ErrInvalidRef) {
			t.Fatalf("permissive file %s: got %v, want ErrInvalidRef", name, err)
		}
	}
}

type fakeVault struct {
	name  string
	val   string
	err   error
	calls int
}

func (f *fakeVault) Name() string { return f.name }

func (f *fakeVault) Read(_ context.Context, _ string) (Value, error) {
	f.calls++
	if f.err != nil {
		return Value{}, f.err
	}
	return NewValue(f.val), nil
}

func TestVaultProvider(t *testing.T) {
	ctx := context.Background()
	ref := Ref{Kind: KindVault, Target: "secret/roaguard/db"}

	unconfigured := VaultProvider{}
	if _, err := unconfigured.Resolve(ctx, ref); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("nil backend: got %v, want ErrUnavailable", err)
	}
	if _, err := unconfigured.Resolve(ctx, Ref{Kind: KindVault, Target: "bad path"}); !errors.Is(err, ErrInvalidRef) {
		t.Fatalf("bad target: got %v, want ErrInvalidRef", err)
	}

	backend := &fakeVault{name: "test-vault", val: canary}
	p := VaultProvider{Backend: backend}
	val, err := p.Resolve(ctx, ref)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if val.Reveal() != canary || backend.calls != 1 {
		t.Fatalf("unexpected vault result calls=%d", backend.calls)
	}

	failing := VaultProvider{Backend: &fakeVault{name: "test-vault", err: errors.New("denied")}}
	if _, err := failing.Resolve(ctx, ref); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("backend failure: got %v, want ErrUnavailable", err)
	}
}

func TestResolverRoutesByReference(t *testing.T) {
	dir := t.TempDir()
	writeSecretFile(t, dir, "db.password", canary, 0o600)
	vaultBackend := &fakeVault{name: "fake", val: canary}

	r := Resolver{
		Env:   EnvProvider{Lookup: func(string) (string, bool) { return canary, true }},
		Files: FileProvider{Root: dir},
		Vault: VaultProvider{Backend: vaultBackend},
	}
	ctx := context.Background()

	tests := []struct {
		name string
		auth AuthSpec
	}{
		{name: "env", auth: AuthSpec{Username: "scanner", PasswordEnv: "ROAGUARD_DB_PASSWORD"}},
		{name: "file", auth: AuthSpec{Username: "scanner", PasswordFile: "db.password"}},
		{name: "vault", auth: AuthSpec{Username: "scanner", VaultRef: "vault://secret/roaguard/db"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			creds, err := r.Resolve(ctx, tc.auth)
			if err != nil {
				t.Fatalf("Resolve: %v", err)
			}
			if creds.Username != "scanner" || creds.Password.Reveal() != canary {
				t.Fatal("wrong credentials")
			}
			out := fmt.Sprintf("%+v", creds)
			if strings.Contains(out, canary) {
				t.Fatalf("credentials leaked secret in %q", out)
			}
		})
	}

	if _, err := r.Resolve(ctx, AuthSpec{Username: "", PasswordEnv: "X_Y"}); !errors.Is(err, ErrInvalidRef) {
		t.Fatalf("missing username: got %v, want ErrInvalidRef", err)
	}
	if _, err := r.Resolve(ctx, AuthSpec{Username: "scanner"}); !errors.Is(err, ErrInvalidRef) {
		t.Fatalf("no ref: got %v, want ErrInvalidRef", err)
	}
	r.Env = EnvProvider{Lookup: func(string) (string, bool) { return "", false }}
	if _, err := r.Resolve(ctx, AuthSpec{Username: "scanner", PasswordEnv: "MISSING"}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("missing env: got %v, want ErrUnavailable", err)
	}
	if !IsUnavailable(fmt.Errorf("wrapped: %w", ErrUnavailable)) {
		t.Fatal("IsUnavailable must see wrapped errors")
	}
	if IsUnavailable(ErrInvalidRef) {
		t.Fatal("IsUnavailable must be false for invalid refs")
	}
}
