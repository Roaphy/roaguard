// SPDX-License-Identifier: Apache-2.0

package lifecycle

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sort"

	"go.yaml.in/yaml/v3"

	lifecycledata "github.com/Roaphy/roaguard/data/lifecycle"
)

// MaxYAMLBytes bounds one lifecycle YAML file or document.
const MaxYAMLBytes = 1 << 20

// LoadEmbedded loads all lifecycle datasets embedded in the binary from
// data/lifecycle/*.yaml.
func LoadEmbedded() (*Catalog, error) {
	return LoadYAMLFS(lifecycledata.FS, "*.yaml")
}

// LoadYAMLBytes strictly decodes a single lifecycle dataset YAML document into
// a Catalog. Unknown fields and multiple YAML documents are rejected.
func LoadYAMLBytes(data []byte) (*Catalog, error) {
	ds, err := decodeDatasetYAML(data)
	if err != nil {
		return nil, err
	}
	return NewCatalog(ds)
}

// LoadYAMLFile reads and decodes one lifecycle dataset YAML file.
func LoadYAMLFile(path string) (*Catalog, error) {
	f, openErr := os.Open(path)
	if openErr != nil {
		return nil, fmt.Errorf("open lifecycle YAML: %w", openErr)
	}
	defer func() { _ = f.Close() }()
	data, readErr := io.ReadAll(io.LimitReader(f, MaxYAMLBytes+1))
	if readErr != nil {
		return nil, fmt.Errorf("read lifecycle YAML: %w", readErr)
	}
	if len(data) > MaxYAMLBytes {
		return nil, fmt.Errorf("lifecycle YAML exceeds %d bytes", MaxYAMLBytes)
	}
	return LoadYAMLBytes(data)
}

// LoadYAMLFS decodes all lifecycle datasets matching patterns in fsys into one
// Catalog. At least one file must match.
func LoadYAMLFS(fsys fs.FS, patterns ...string) (*Catalog, error) {
	if len(patterns) == 0 {
		return nil, errors.New("at least one YAML pattern is required")
	}
	seen := make(map[string]bool)
	var names []string
	for _, pattern := range patterns {
		matches, err := fs.Glob(fsys, pattern)
		if err != nil {
			return nil, fmt.Errorf("glob lifecycle files %q: %w", pattern, err)
		}
		for _, name := range matches {
			if !seen[name] {
				seen[name] = true
				names = append(names, name)
			}
		}
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("no lifecycle YAML files matched %v", patterns)
	}
	sort.Strings(names)
	var datasets []Dataset
	for _, name := range names {
		data, readErr := fs.ReadFile(fsys, name)
		if readErr != nil {
			return nil, fmt.Errorf("read lifecycle file %s: %w", name, readErr)
		}
		if len(data) > MaxYAMLBytes {
			return nil, fmt.Errorf("lifecycle file %s exceeds %d bytes", name, MaxYAMLBytes)
		}
		ds, decErr := decodeDatasetYAML(data)
		if decErr != nil {
			return nil, fmt.Errorf("%s: %w", name, decErr)
		}
		datasets = append(datasets, ds)
	}
	return NewCatalog(datasets...)
}

func decodeDatasetYAML(data []byte) (Dataset, error) {
	if len(data) > MaxYAMLBytes {
		return Dataset{}, fmt.Errorf("lifecycle YAML exceeds %d bytes", MaxYAMLBytes)
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var ds Dataset
	if err := dec.Decode(&ds); err != nil {
		if errors.Is(err, io.EOF) {
			return Dataset{}, errors.New("decode lifecycle YAML: document is empty")
		}
		return Dataset{}, fmt.Errorf("decode lifecycle YAML: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return Dataset{}, errors.New("decode lifecycle YAML: multiple YAML documents are not allowed")
	}
	return ds, nil
}
