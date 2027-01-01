// SPDX-License-Identifier: Apache-2.0

// Package secrets defines roaguard's secret-provider boundary. Credentials are
// referenced by name and resolved on demand. No provider writes secret values
// to logs, SQLite, evidence, or reports; a secret Value masks itself in
// formatting and JSON output.
package secrets

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
)

// Redacted is the placeholder used whenever a secret value is masked.
const Redacted = "[REDACTED]"

var (
	// ErrUnavailable means the referenced secret could not be read.
	ErrUnavailable = errors.New("secret unavailable")
	// ErrInvalidRef means the secret reference is malformed or not permitted.
	ErrInvalidRef = errors.New("invalid secret reference")
	// ErrPlaintextNotAllowed means a credential document contains an inline
	// password field instead of a secret reference.
	ErrPlaintextNotAllowed = errors.New("plaintext password is not allowed")
)

var (
	envRefRe    = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)
	fileRefRe   = regexp.MustCompile(`^[A-Za-z0-9_.-][^:/\\]*$`)
	vaultPrefix = "vault://"
)

// Value wraps a secret string. Formatting, JSON marshaling, and slog
// structured logging return the redaction placeholder; Reveal is the only way
// to obtain the raw value.
type Value struct {
	raw string
}

var (
	_ fmt.Stringer   = Value{}
	_ fmt.GoStringer = Value{}
	_ json.Marshaler = Value{}
	_ slog.LogValuer = Value{}
)

// NewValue wraps raw as a secret Value.
func NewValue(raw string) Value {
	return Value{raw: raw}
}

// Reveal returns the raw secret. Callers must not log, persist, or report it.
func (v Value) Reveal() string {
	return v.raw
}

// IsEmpty reports whether the secret has no bytes.
func (v Value) IsEmpty() bool {
	return v.raw == ""
}

// String masks the secret for fmt and log output.
func (v Value) String() string {
	return Redacted
}

// GoString masks the secret for %#v formatting.
func (v Value) GoString() string {
	return "secrets.Value(" + Redacted + ")"
}

// MarshalJSON always emits the placeholder, never the secret bytes.
func (v Value) MarshalJSON() ([]byte, error) {
	return json.Marshal(Redacted)
}

// LogValue masks the secret in slog structured logs.
func (v Value) LogValue() slog.Value {
	return slog.StringValue(Redacted)
}

// Scrub replaces every non-trivial secret in s with the placeholder. Secrets
// shorter than four bytes are ignored to avoid masking unrelated characters.
func Scrub(s string, values ...Value) string {
	out := s
	for _, v := range values {
		if len(v.raw) < 4 {
			continue
		}
		out = strings.ReplaceAll(out, v.raw, Redacted)
	}
	return out
}

// RefKind identifies the kind of secret source.
type RefKind string

const (
	// KindStored carries a password decrypted in-process by the scan
	// coordinator from the encrypted credential vault; it is never persisted
	// through this type and cannot be expressed in inventory files.
	KindStored RefKind = "stored"
	// KindEnv reads a secret from an environment variable.
	KindEnv RefKind = "env"
	// KindFile reads a secret from a restricted local file.
	KindFile RefKind = "file"
	// KindVault delegates to an external vault backend.
	KindVault RefKind = "vault"
)

// Ref is a parsed secret reference.
type Ref struct {
	Kind   RefKind
	Target string
}

// String renders the reference without any secret value.
func (r Ref) String() string {
	if r.Kind == KindVault {
		return vaultPrefix + r.Target
	}
	return string(r.Kind) + ":" + r.Target
}

// authConfig mirrors the "auth" object in schemas/targets.schema.json.
type authConfig struct {
	Username     string `json:"username"`
	Password     string `json:"password"`
	PasswordEnv  string `json:"password_env"`
	VaultRef     string `json:"vault_ref"`
	PasswordFile string `json:"password_file"`
}

// AuthSpec is an auth block with no inline password field.
type AuthSpec struct {
	Username     string
	PasswordEnv  string
	VaultRef     string
	PasswordFile string

	storedPassword string
}

// NewStoredAuthSpec builds an AuthSpec carrying a password decrypted in
// process (e.g. from the encrypted credential vault by the scan coordinator).
// The password is only reachable via Reveal through the Resolver and masks
// itself in logs/JSON like any other secret value.
func NewStoredAuthSpec(username, password string) AuthSpec {
	return AuthSpec{Username: username, storedPassword: password}
}

// ParseAuthJSON decodes an auth object from targets.yaml/targets JSON. A
// "password" field is rejected with ErrPlaintextNotAllowed.
func ParseAuthJSON(raw []byte) (AuthSpec, error) {
	var cfg authConfig
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return AuthSpec{}, fmt.Errorf("decode auth block: %w", err)
	}
	if cfg.Password != "" {
		return AuthSpec{}, ErrPlaintextNotAllowed
	}
	spec := AuthSpec{
		Username:     cfg.Username,
		PasswordEnv:  cfg.PasswordEnv,
		VaultRef:     cfg.VaultRef,
		PasswordFile: cfg.PasswordFile,
	}
	if _, refErr := spec.Ref(); refErr != nil {
		return AuthSpec{}, refErr
	}
	return spec, nil
}

// Ref validates that exactly one secret source is set and returns its Ref.
func (a AuthSpec) Ref() (Ref, error) {
	if a.PasswordEnv != "" || a.VaultRef != "" || a.PasswordFile != "" {
		if a.storedPassword != "" {
			return Ref{}, fmt.Errorf("%w: auth must set exactly one credential source", ErrInvalidRef)
		}
	} else if a.storedPassword != "" {
		return Ref{Kind: KindStored, Target: a.Username}, nil
	}
	count := 0
	var ref Ref
	if a.PasswordEnv != "" {
		count++
		if !envRefRe.MatchString(a.PasswordEnv) {
			return Ref{}, fmt.Errorf("%w: password_env %q is not a valid environment variable name", ErrInvalidRef, a.PasswordEnv)
		}
		ref = Ref{Kind: KindEnv, Target: a.PasswordEnv}
	}
	if a.VaultRef != "" {
		count++
		target, ok := strings.CutPrefix(a.VaultRef, vaultPrefix)
		if !ok || target == "" || strings.ContainsAny(target, " \t\r\n") {
			return Ref{}, fmt.Errorf("%w: vault_ref %q must start with %s and name a secret path", ErrInvalidRef, a.VaultRef, vaultPrefix)
		}
		ref = Ref{Kind: KindVault, Target: target}
	}
	if a.PasswordFile != "" {
		count++
		ref = Ref{Kind: KindFile, Target: a.PasswordFile}
	}
	if count != 1 {
		return Ref{}, fmt.Errorf("%w: auth must set exactly one of password_env, vault_ref, or password_file", ErrInvalidRef)
	}
	return ref, nil
}

// ValidateFileRef checks that a file reference is a single relative path
// component when used with a FileProvider root.
func validateFileRef(path string) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("%w: empty secret file path", ErrInvalidRef)
	}
	if strings.ContainsRune(path, 0) {
		return fmt.Errorf("%w: secret file path contains a NUL byte", ErrInvalidRef)
	}
	if path == "." || path == ".." {
		return fmt.Errorf("%w: secret file reference must name a file, not a directory", ErrInvalidRef)
	}
	if !fileRefRe.MatchString(path) {
		return fmt.Errorf("%w: secret file reference must be a single relative file name", ErrInvalidRef)
	}
	return nil
}
