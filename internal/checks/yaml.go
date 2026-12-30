// SPDX-License-Identifier: Apache-2.0

package checks

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sort"

	"go.yaml.in/yaml/v3"
)

// MaxYAMLBytes bounds a check YAML document or file.
const MaxYAMLBytes = 4 << 20

// LoadYAMLBytes strictly decodes a YAML list of built-in checks and validates
// every check. Unknown fields are rejected to mirror schemas/check.schema.json.
func LoadYAMLBytes(data []byte) (*Registry, error) {
	items, err := decodeChecksYAML(data)
	if err != nil {
		return nil, err
	}
	return NewRegistry(items)
}

// LoadCustomYAMLBytes decodes custom checks only when opts.AllowCustomChecks
// is true.
func LoadCustomYAMLBytes(data []byte, opts LoadOptions) (*Registry, error) {
	if !opts.AllowCustomChecks {
		return nil, ErrCustomChecksDisabled
	}
	return LoadYAMLBytes(data)
}

// LoadCustomYAMLFile reads and decodes an external check YAML file. It requires
// opts.AllowCustomChecks and enforces the MaxYAMLBytes size bound.
func LoadCustomYAMLFile(path string, opts LoadOptions) (*Registry, error) {
	if !opts.AllowCustomChecks {
		return nil, ErrCustomChecksDisabled
	}
	f, openErr := os.Open(path)
	if openErr != nil {
		return nil, fmt.Errorf("open custom checks file: %w", openErr)
	}
	defer func() { _ = f.Close() }()
	data, readErr := io.ReadAll(io.LimitReader(f, MaxYAMLBytes+1))
	if readErr != nil {
		return nil, fmt.Errorf("read custom checks file: %w", readErr)
	}
	if len(data) > MaxYAMLBytes {
		return nil, fmt.Errorf("custom checks file exceeds %d bytes", MaxYAMLBytes)
	}
	return LoadYAMLBytes(data)
}

// LoadYAMLFS decodes all YAML check files matching patterns in fsys into one
// registry. Duplicate check IDs across files fail. At least one file must match.
func LoadYAMLFS(fsys fs.FS, patterns ...string) (*Registry, error) {
	if len(patterns) == 0 {
		return nil, errors.New("at least one YAML pattern is required")
	}
	seen := make(map[string]bool)
	var names []string
	for _, pattern := range patterns {
		matches, err := fs.Glob(fsys, pattern)
		if err != nil {
			return nil, fmt.Errorf("glob check files %q: %w", pattern, err)
		}
		for _, name := range matches {
			if !seen[name] {
				seen[name] = true
				names = append(names, name)
			}
		}
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("no check YAML files matched %v", patterns)
	}
	sort.Strings(names)
	var items []Check
	for _, name := range names {
		data, readErr := fs.ReadFile(fsys, name)
		if readErr != nil {
			return nil, fmt.Errorf("read check file %s: %w", name, readErr)
		}
		if len(data) > MaxYAMLBytes {
			return nil, fmt.Errorf("check file %s exceeds %d bytes", name, MaxYAMLBytes)
		}
		decoded, decErr := decodeChecksYAML(data)
		if decErr != nil {
			return nil, fmt.Errorf("%s: %w", name, decErr)
		}
		items = append(items, decoded...)
	}
	return NewRegistry(items)
}

func decodeChecksYAML(data []byte) ([]Check, error) {
	if len(data) > MaxYAMLBytes {
		return nil, fmt.Errorf("check YAML exceeds %d bytes", MaxYAMLBytes)
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var items []Check
	if err := dec.Decode(&items); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("decode checks YAML: document is empty")
		}
		return nil, fmt.Errorf("decode checks YAML: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("decode checks YAML: multiple YAML documents are not allowed")
	}
	return items, nil
}
