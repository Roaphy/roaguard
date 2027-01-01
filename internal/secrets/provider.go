// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// DefaultMaxFileSecretBytes bounds a secret file read.
const DefaultMaxFileSecretBytes = 4096

// Provider is the common secret-provider interface.
type Provider interface {
	// Kind identifies the provider type.
	Kind() RefKind
	// Resolve returns the secret for ref or an error wrapping ErrUnavailable.
	Resolve(ctx context.Context, ref Ref) (Value, error)
}

// EnvProvider reads secrets from process environment variables. Lookup is
// injectable for tests; nil uses os.LookupEnv.
type EnvProvider struct {
	Lookup func(string) (string, bool)
}

// Kind returns KindEnv.
func (EnvProvider) Kind() RefKind { return KindEnv }

// Resolve reads the environment variable named by ref.Target.
func (p EnvProvider) Resolve(_ context.Context, ref Ref) (Value, error) {
	if ref.Kind != KindEnv {
		return Value{}, fmt.Errorf("%w: env provider cannot resolve %s reference", ErrInvalidRef, ref.Kind)
	}
	if !envRefRe.MatchString(ref.Target) {
		return Value{}, fmt.Errorf("%w: invalid environment variable name %q", ErrInvalidRef, ref.Target)
	}
	lookup := p.Lookup
	if lookup == nil {
		lookup = os.LookupEnv
	}
	raw, ok := lookup(ref.Target)
	if !ok {
		return Value{}, fmt.Errorf("%w: environment variable %s is not set", ErrUnavailable, ref.Target)
	}
	if raw == "" {
		return Value{}, fmt.Errorf("%w: environment variable %s is empty", ErrUnavailable, ref.Target)
	}
	return NewValue(raw), nil
}

// FileProvider reads secrets from a restricted directory. Root is required.
// The referenced name must be a single relative file name below Root; symlinks
// are refused and, on non-Windows systems, group/other permission bits must be
// clear (file mode 0600 or 0400).
type FileProvider struct {
	Root     string
	MaxBytes int64
}

// Kind returns KindFile.
func (FileProvider) Kind() RefKind { return KindFile }

// Resolve reads the secret file named by ref.Target under Root.
func (p FileProvider) Resolve(_ context.Context, ref Ref) (Value, error) {
	if ref.Kind != KindFile {
		return Value{}, fmt.Errorf("%w: file provider cannot resolve %s reference", ErrInvalidRef, ref.Kind)
	}
	if strings.TrimSpace(p.Root) == "" {
		return Value{}, fmt.Errorf("%w: secret file root is not configured", ErrInvalidRef)
	}
	if err := validateFileRef(ref.Target); err != nil {
		return Value{}, err
	}
	rootAbs, err := filepath.Abs(p.Root)
	if err != nil {
		return Value{}, fmt.Errorf("resolve secret file root: %w", err)
	}
	full := filepath.Join(rootAbs, ref.Target)
	rel, relErr := filepath.Rel(rootAbs, full)
	if relErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return Value{}, fmt.Errorf("%w: secret file escapes the configured root", ErrInvalidRef)
	}
	info, statErr := os.Lstat(full)
	if statErr != nil {
		return Value{}, fmt.Errorf("%w: read secret file %s: %w", ErrUnavailable, ref.Target, statErr)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return Value{}, fmt.Errorf("%w: secret file %s must not be a symlink", ErrInvalidRef, ref.Target)
	}
	if !info.Mode().IsRegular() {
		return Value{}, fmt.Errorf("%w: secret file %s must be a regular file", ErrInvalidRef, ref.Target)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return Value{}, fmt.Errorf("%w: secret file %s permissions %04o are too open (want 0400 or 0600)", ErrInvalidRef, ref.Target, info.Mode().Perm())
	}
	maxBytes := p.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxFileSecretBytes
	}
	if info.Size() > maxBytes {
		return Value{}, fmt.Errorf("%w: secret file %s exceeds %d bytes", ErrInvalidRef, ref.Target, maxBytes)
	}
	f, openErr := os.Open(full)
	if openErr != nil {
		return Value{}, fmt.Errorf("%w: open secret file %s: %w", ErrUnavailable, ref.Target, openErr)
	}
	defer func() { _ = f.Close() }()
	data, readErr := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if readErr != nil {
		return Value{}, fmt.Errorf("%w: read secret file %s: %w", ErrUnavailable, ref.Target, readErr)
	}
	if int64(len(data)) > maxBytes {
		return Value{}, fmt.Errorf("%w: secret file %s exceeds %d bytes", ErrInvalidRef, ref.Target, maxBytes)
	}
	raw := strings.TrimRight(string(data), "\r\n")
	if raw == "" {
		return Value{}, fmt.Errorf("%w: secret file %s is empty", ErrUnavailable, ref.Target)
	}
	return NewValue(raw), nil
}

// VaultProvider delegates secret reads to an external vault implementation.
// This package does not ship a vault client; an operator or a later milestone
// supplies a backend. With no backend configured, every vault reference
// returns ErrUnavailable and never falls back to environment or files.
type VaultProvider struct {
	Backend VaultBackend
}

// VaultBackend is implemented by a concrete vault client.
type VaultBackend interface {
	// Name identifies the backend for diagnostics without leaking secrets.
	Name() string
	// Read returns the secret stored at path (the text after "vault://").
	Read(ctx context.Context, path string) (Value, error)
}

// Kind returns KindVault.
func (VaultProvider) Kind() RefKind { return KindVault }

// Resolve reads the vault secret named by ref.Target.
func (p VaultProvider) Resolve(ctx context.Context, ref Ref) (Value, error) {
	if ref.Kind != KindVault {
		return Value{}, fmt.Errorf("%w: vault provider cannot resolve %s reference", ErrInvalidRef, ref.Kind)
	}
	if strings.TrimSpace(ref.Target) == "" || strings.ContainsAny(ref.Target, " \t\r\n") {
		return Value{}, fmt.Errorf("%w: invalid vault secret path", ErrInvalidRef)
	}
	if p.Backend == nil {
		return Value{}, fmt.Errorf("%w: no vault backend is configured for vault://%s", ErrUnavailable, ref.Target)
	}
	val, err := p.Backend.Read(ctx, ref.Target)
	if err != nil {
		return Value{}, fmt.Errorf("%w: vault backend %s: %w", ErrUnavailable, p.Backend.Name(), err)
	}
	if val.IsEmpty() {
		return Value{}, fmt.Errorf("%w: vault secret vault://%s is empty", ErrUnavailable, ref.Target)
	}
	return val, nil
}

// Credentials is the resolved authentication pair for a target. The password
// Value masks itself in logs and JSON.
type Credentials struct {
	Username string
	Password Value
}

// Resolver routes auth blocks to the configured providers.
type Resolver struct {
	Env   EnvProvider
	Files FileProvider
	Vault VaultProvider
}

// Resolve validates auth, picks the provider for its single reference, and
// returns the credentials. Errors wrap ErrInvalidRef or ErrUnavailable.
func (r Resolver) Resolve(ctx context.Context, auth AuthSpec) (Credentials, error) {
	if strings.TrimSpace(auth.Username) == "" {
		return Credentials{}, fmt.Errorf("%w: auth username is required", ErrInvalidRef)
	}
	ref, err := auth.Ref()
	if err != nil {
		return Credentials{}, err
	}
	if ref.Kind == KindStored {
		if auth.storedPassword == "" {
			return Credentials{}, fmt.Errorf("%w: stored credential is empty", ErrUnavailable)
		}
		return Credentials{Username: auth.Username, Password: NewValue(auth.storedPassword)}, nil
	}
	var (
		val Value
		res error
	)
	switch ref.Kind {
	case KindEnv:
		val, res = r.Env.Resolve(ctx, ref)
	case KindFile:
		val, res = r.Files.Resolve(ctx, ref)
	case KindVault:
		val, res = r.Vault.Resolve(ctx, ref)
	default:
		return Credentials{}, fmt.Errorf("%w: unsupported secret reference kind %q", ErrInvalidRef, ref.Kind)
	}
	if res != nil {
		return Credentials{}, res
	}
	if val.IsEmpty() {
		return Credentials{}, fmt.Errorf("%w: resolved secret for %s reference is empty", ErrUnavailable, ref.Kind)
	}
	return Credentials{Username: auth.Username, Password: val}, nil
}

// IsUnavailable reports whether err is a missing or unreadable secret.
func IsUnavailable(err error) bool {
	return errors.Is(err, ErrUnavailable)
}
