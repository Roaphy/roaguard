// SPDX-License-Identifier: Apache-2.0

package checks

import (
	"encoding/json"
	"fmt"

	"github.com/Roaphy/roaguard/internal/core"
)

// BenchmarkRef holds zero or more optional external benchmark control IDs.
// It accepts either a single JSON string or an array of JSON strings.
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

// VerifiedMeta records primary-source verification status for a check.
type VerifiedMeta struct {
	Status  string `json:"status"`
	Source  string `json:"source"`
	Checked string `json:"checked"`
}

// StatementSpec defines one static query option under a check's query block.
type StatementSpec struct {
	ID       string   `json:"id"`
	Mode     string   `json:"mode,omitempty"`
	Requires []string `json:"requires"`
	SQL      string   `json:"sql"`
}

// QuerySpec describes how facts for a check are collected.
type QuerySpec struct {
	Type       string          `json:"type"`
	Statements []StatementSpec `json:"statements,omitempty"`
	Projection []string        `json:"projection,omitempty"`
}

// Check mirrors schemas/check.schema.json for declarative security checks.
type Check struct {
	ID             string         `json:"id"`
	Title          string         `json:"title"`
	Engine         string         `json:"engine"`
	Flavors        []string       `json:"flavors,omitempty"`
	VersionRange   string         `json:"version_range"`
	Severity       core.Severity  `json:"severity"`
	Domain         string         `json:"domain"`
	Kind           core.CheckKind `json:"kind,omitempty"`
	When           map[string]any `json:"when,omitempty"`
	Query          *QuerySpec     `json:"query,omitempty"`
	Expected       map[string]any `json:"expected"`
	Params         map[string]any `json:"params,omitempty"`
	Rationale      string         `json:"rationale"`
	Remediation    string         `json:"remediation"`
	BenchmarkRef   BenchmarkRef   `json:"benchmark_ref,omitempty"`
	Requires       []string       `json:"requires,omitempty"`
	Evidence       []string       `json:"evidence,omitempty"`
	ManualGuidance string         `json:"manual_guidance,omitempty"`
	AdvisoryLabel  string         `json:"advisory_label,omitempty"`
	FailOnMatch    *bool          `json:"fail_on_match,omitempty"`
	References     []string       `json:"references,omitempty"`
	LedgerIDs      []string       `json:"ledger_ids,omitempty"`
	Verified       VerifiedMeta   `json:"verified"`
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
