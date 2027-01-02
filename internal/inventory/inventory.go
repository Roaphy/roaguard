// SPDX-License-Identifier: Apache-2.0

// Package inventory loads the admin-owned allowlist and the target inventory.
// Files are strict YAML (JSON is accepted because YAML is a superset), reject
// unknown fields and multiple documents, and reject plaintext passwords.
package inventory

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/Roaphy/roaguard/internal/collector"
	"github.com/Roaphy/roaguard/internal/core"
	"github.com/Roaphy/roaguard/internal/secrets"
)

// MaxFileBytes bounds one inventory YAML file.
const MaxFileBytes = 1 << 20

var targetNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

var allowedEngines = map[string]bool{
	"mysql": true, "postgresql": true, "mariadb": true, "proxysql": true,
	"mongodb": true, "redis": true, "valkey": true, "sentinel": true, "opensearch": true, "clickhouse": true,
	"cassandra": true,
}

var allowedFlavors = map[string]map[string]bool{
	"mysql":      {"mysql": true, "percona": true, "pxc": true},
	"postgresql": {"postgresql": true},
	"mariadb":    {"mariadb": true},
	"proxysql":   {},
	"mongodb":    {"mongodb": true},
	"redis":      {"redis": true},
	"valkey":     {"valkey": true},
	"sentinel":   {"redis": true, "valkey": true},
}

// TLSConfig mirrors the tls block in schemas/targets.schema.json.
type TLSConfig struct {
	Verify             *bool  `yaml:"verify"`
	CAFile             string `yaml:"ca_file"`
	ClientCertFile     string `yaml:"client_cert_file"`
	ClientKeyFile      string `yaml:"client_key_file"`
	InsecureSkipVerify bool   `yaml:"insecure_skip_verify"`
}

// EffectiveVerify reports whether certificate verification is enabled.
func (t TLSConfig) EffectiveVerify() bool {
	if t.InsecureSkipVerify {
		return false
	}
	if t.Verify != nil {
		return *t.Verify
	}
	return true
}

// AuthSpec mirrors the auth block in schemas/targets.schema.json. Password is
// decoded only so plaintext credentials can be rejected explicitly.
type AuthSpec struct {
	Username     string `yaml:"username"`
	Password     string `yaml:"password"`
	PasswordEnv  string `yaml:"password_env"`
	VaultRef     string `yaml:"vault_ref"`
	PasswordFile string `yaml:"password_file"`
}

// Target is one validated inventory entry.
type Target struct {
	Name           string            `yaml:"name"`
	Engine         string            `yaml:"engine"`
	Flavor         string            `yaml:"flavor"`
	Host           string            `yaml:"host"`
	Port           int               `yaml:"port"`
	Database       string            `yaml:"database"`
	Mode           core.ScanMode     `yaml:"mode"`
	TLS            TLSConfig         `yaml:"tls"`
	Auth           AuthSpec          `yaml:"auth"`
	ParamOverrides map[string]any    `yaml:"param_overrides"`
	Labels         map[string]string `yaml:"labels"`

	secretAuth secrets.AuthSpec
}

// TargetsDocument is a decoded target inventory file.
type TargetsDocument struct {
	SchemaVersion int      `yaml:"schema_version"`
	Targets       []Target `yaml:"targets"`
}

// LoadTargetsFile reads and validates a targets YAML file.
func LoadTargetsFile(path string) ([]Target, error) {
	data, err := readBoundedFile(path)
	if err != nil {
		return nil, fmt.Errorf("read targets file: %w", err)
	}
	return ParseTargetsYAML(data)
}

// ParseTargetsYAML strictly decodes a single targets document and validates
// every target.
func ParseTargetsYAML(data []byte) ([]Target, error) {
	if len(data) > MaxFileBytes {
		return nil, fmt.Errorf("targets file exceeds %d bytes", MaxFileBytes)
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var doc TargetsDocument
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("decode targets YAML: document is empty")
		}
		return nil, fmt.Errorf("decode targets YAML: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("decode targets YAML: multiple YAML documents are not allowed")
	}
	if doc.SchemaVersion != 1 {
		return nil, fmt.Errorf("unsupported targets schema_version %d", doc.SchemaVersion)
	}
	if len(doc.Targets) == 0 {
		return nil, errors.New("targets file must define at least one target")
	}
	seen := make(map[string]bool, len(doc.Targets))
	for i := range doc.Targets {
		t := &doc.Targets[i]
		if err := validateTarget(t); err != nil {
			return nil, fmt.Errorf("target %d (%q): %w", i, t.Name, err)
		}
		if seen[t.Name] {
			return nil, fmt.Errorf("duplicate target name %q", t.Name)
		}
		seen[t.Name] = true
	}
	return doc.Targets, nil
}

func validateTarget(t *Target) error {
	if !targetNameRe.MatchString(t.Name) {
		return fmt.Errorf("invalid name %q", t.Name)
	}
	t.Engine = strings.ToLower(strings.TrimSpace(t.Engine))
	if !allowedEngines[t.Engine] {
		return fmt.Errorf("unsupported engine %q", t.Engine)
	}
	if t.Flavor != "" {
		flavors, ok := allowedFlavors[t.Engine]
		if !ok || !flavors[t.Flavor] {
			return fmt.Errorf("flavor %q is not valid for engine %q", t.Flavor, t.Engine)
		}
	}
	if strings.TrimSpace(t.Host) == "" {
		return errors.New("host is required")
	}
	if t.Port < 1 || t.Port > 65535 {
		return fmt.Errorf("port %d is out of range", t.Port)
	}
	if t.Mode == "" {
		t.Mode = core.ModeDefault
	}
	if t.Mode != core.ModeDefault && t.Mode != core.ModeFull {
		return fmt.Errorf("mode %q must be default or full", t.Mode)
	}
	if t.Auth.Password != "" {
		return secrets.ErrPlaintextNotAllowed
	}
	spec := secrets.AuthSpec{
		Username:     t.Auth.Username,
		PasswordEnv:  t.Auth.PasswordEnv,
		VaultRef:     t.Auth.VaultRef,
		PasswordFile: t.Auth.PasswordFile,
	}
	if _, err := spec.Ref(); err != nil {
		return err
	}
	t.secretAuth = spec
	if t.TLS.Verify != nil && *t.TLS.Verify && t.TLS.InsecureSkipVerify {
		return errors.New("tls.verify=true conflicts with tls.insecure_skip_verify=true")
	}
	if (t.TLS.ClientCertFile == "") != (t.TLS.ClientKeyFile == "") {
		return errors.New("tls.client_cert_file and tls.client_key_file must be set together")
	}
	return nil
}

// TargetSpec converts a validated target to the collector input type.
func (t Target) TargetSpec() collector.TargetSpec {
	return collector.TargetSpec{
		Name:        t.Name,
		Engine:      t.Engine,
		Flavor:      t.Flavor,
		Host:        t.Host,
		Port:        t.Port,
		Database:    t.Database,
		Mode:        t.Mode,
		TLSVerified: t.TLS.EffectiveVerify(),
		TLS: collector.TLSOptions{
			Verify:             t.TLS.EffectiveVerify(),
			InsecureSkipVerify: t.TLS.InsecureSkipVerify,
			CAFile:             t.TLS.CAFile,
			ClientCertFile:     t.TLS.ClientCertFile,
			ClientKeyFile:      t.TLS.ClientKeyFile,
		},
		Auth:           t.secretAuth,
		ParamOverrides: t.ParamOverrides,
	}
}

func readBoundedFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, readErr := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
	if readErr != nil {
		return nil, readErr
	}
	if len(data) > MaxFileBytes {
		return nil, fmt.Errorf("file exceeds %d bytes", MaxFileBytes)
	}
	return data, nil
}
