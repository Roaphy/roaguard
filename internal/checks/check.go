// SPDX-License-Identifier: Apache-2.0

package checks

import (
	"encoding/json"
	"fmt"

	"go.yaml.in/yaml/v3"

	"github.com/Roaphy/roaguard/internal/core"
)

// BenchmarkRef holds zero or more optional external benchmark control IDs.
// It accepts either a single string or a list of strings in JSON and YAML.
type BenchmarkRef []string

// UnmarshalJSON decodes either a JSON string or a JSON string array.
func (b *BenchmarkRef) UnmarshalJSON(data []byte) error {
	if len(data) == 0 || string(data) == "null" {
		*b = nil
		return nil
	}
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*b = BenchmarkRef{single}
		return nil
	}
	var list []string
	if err := json.Unmarshal(data, &list); err == nil {
		*b = BenchmarkRef(list)
		return nil
	}
	return fmt.Errorf("benchmark_ref must be a string or array of strings")
}

// UnmarshalYAML decodes either a YAML scalar string or a YAML sequence of
// strings, matching the JSON representation.
func (b *BenchmarkRef) UnmarshalYAML(value *yaml.Node) error {
	if value == nil || value.Kind == 0 || value.Tag == "!!null" {
		*b = nil
		return nil
	}
	if value.Kind == yaml.ScalarNode {
		var single string
		if err := value.Decode(&single); err != nil {
			return fmt.Errorf("benchmark_ref must be a string or list of strings: %w", err)
		}
		*b = BenchmarkRef{single}
		return nil
	}
	if value.Kind == yaml.SequenceNode {
		var list []string
		if err := value.Decode(&list); err != nil {
			return fmt.Errorf("benchmark_ref must be a string or list of strings: %w", err)
		}
		*b = BenchmarkRef(list)
		return nil
	}
	return fmt.Errorf("benchmark_ref must be a string or list of strings")
}

// VerifiedMeta records primary-source verification status for a check.
type VerifiedMeta struct {
	Status  string `json:"status" yaml:"status"`
	Source  string `json:"source" yaml:"source"`
	Checked string `json:"checked" yaml:"checked"`
}

// StatementSpec defines one static query option under a check's query block.
type StatementSpec struct {
	ID       string   `json:"id" yaml:"id"`
	Mode     string   `json:"mode,omitempty" yaml:"mode,omitempty"`
	Requires []string `json:"requires" yaml:"requires"`
	SQL      string   `json:"sql" yaml:"sql"`
}

// QuerySpec describes how facts for a check are collected.
type QuerySpec struct {
	Type       string          `json:"type" yaml:"type"`
	Statements []StatementSpec `json:"statements,omitempty" yaml:"statements,omitempty"`
	Projection []string        `json:"projection,omitempty" yaml:"projection,omitempty"`
}

// Check mirrors schemas/check.schema.json for declarative security checks.
type Check struct {
	ID             string         `json:"id" yaml:"id"`
	Title          string         `json:"title" yaml:"title"`
	Engine         string         `json:"engine" yaml:"engine"`
	Flavors        []string       `json:"flavors,omitempty" yaml:"flavors,omitempty"`
	VersionRange   string         `json:"version_range" yaml:"version_range"`
	Severity       core.Severity  `json:"severity" yaml:"severity"`
	Domain         string         `json:"domain" yaml:"domain"`
	Kind           core.CheckKind `json:"kind,omitempty" yaml:"kind,omitempty"`
	When           map[string]any `json:"when,omitempty" yaml:"when,omitempty"`
	Query          *QuerySpec     `json:"query,omitempty" yaml:"query,omitempty"`
	Expected       map[string]any `json:"expected" yaml:"expected"`
	Params         map[string]any `json:"params,omitempty" yaml:"params,omitempty"`
	Rationale      string         `json:"rationale" yaml:"rationale"`
	Remediation    string         `json:"remediation" yaml:"remediation"`
	BenchmarkRef   BenchmarkRef   `json:"benchmark_ref,omitempty" yaml:"benchmark_ref,omitempty"`
	Requires       []string       `json:"requires,omitempty" yaml:"requires,omitempty"`
	Evidence       []string       `json:"evidence,omitempty" yaml:"evidence,omitempty"`
	ManualGuidance string         `json:"manual_guidance,omitempty" yaml:"manual_guidance,omitempty"`
	AdvisoryLabel  string         `json:"advisory_label,omitempty" yaml:"advisory_label,omitempty"`
	FailOnMatch    *bool          `json:"fail_on_match,omitempty" yaml:"fail_on_match,omitempty"`
	References     []string       `json:"references,omitempty" yaml:"references,omitempty"`
	LedgerIDs      []string       `json:"ledger_ids,omitempty" yaml:"ledger_ids,omitempty"`
	Verified       VerifiedMeta   `json:"verified" yaml:"verified"`
}

// EffectiveKind returns c.Kind, defaulting to core.KindConfig when unset.
func (c Check) EffectiveKind() core.CheckKind {
	if c.Kind == "" {
		return core.KindConfig
	}
	return c.Kind
}

// MatchesFlavor reports whether c applies to flavor.
func (c Check) MatchesFlavor(flavor string) bool {
	if len(c.Flavors) == 0 {
		return true
	}
	for _, f := range c.Flavors {
		if f == flavor {
			return true
		}
	}
	return false
}
