// SPDX-License-Identifier: Apache-2.0

package checks

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/Roaphy/roaguard/internal/collector"
	"github.com/Roaphy/roaguard/internal/evidence"
)

// ErrCustomChecksDisabled is returned when custom checks are loaded without
// explicit opt-in.
var ErrCustomChecksDisabled = errors.New("custom checks require explicit AllowCustomChecks opt-in")

// LoadOptions controls external/custom check loading.
type LoadOptions struct {
	AllowCustomChecks bool
}

// Registry holds validated, immutable check definitions indexed by ID.
type Registry struct {
	checks   []Check
	byID     map[string]Check
	ranges   map[string]VersionRange
	stmtRefs map[string]collector.StatementRef
}

// NewRegistry validates and indexes a slice of checks. Duplicate IDs fail.
func NewRegistry(items []Check) (*Registry, error) {
	r := &Registry{
		checks:   make([]Check, 0, len(items)),
		byID:     make(map[string]Check, len(items)),
		ranges:   make(map[string]VersionRange, len(items)),
		stmtRefs: make(map[string]collector.StatementRef),
	}
	for _, c := range items {
		if err := ValidateCheck(c); err != nil {
			return nil, err
		}
		if _, dup := r.byID[c.ID]; dup {
			return nil, fmt.Errorf("duplicate check id %q", c.ID)
		}
		vr, err := ParseRange(c.Engine, c.VersionRange)
		if err != nil {
			return nil, err
		}
		r.checks = append(r.checks, c)
		r.byID[c.ID] = c
		r.ranges[c.ID] = vr
		if c.Query != nil {
			for _, st := range c.Query.Statements {
				ref := collector.StatementRef{
					CheckID:     c.ID,
					StatementID: st.ID,
					Hash:        ComputeStatementHash(c.Engine, c.Query.Type, st.SQL),
					QueryType:   c.Query.Type,
					Mode:        st.Mode,
					Requires:    append([]string(nil), st.Requires...),
					SQL:         st.SQL,
					Projection:  append([]string(nil), c.Query.Projection...),
				}
				r.stmtRefs[c.ID+":"+st.ID] = ref
			}
		}
	}
	sort.Slice(r.checks, func(i, j int) bool {
		return r.checks[i].ID < r.checks[j].ID
	})
	return r, nil
}

// LoadJSONBytes strictly decodes a JSON array of checks (rejecting unknown
// fields to mirror schemas/check.schema.json additionalProperties: false) and
// validates every check.
func LoadJSONBytes(data []byte) (*Registry, error) {
	items, err := decodeChecksJSON(data)
	if err != nil {
		return nil, err
	}
	return NewRegistry(items)
}

// LoadCustomJSON decodes custom checks only when opts.AllowCustomChecks is true.
func LoadCustomJSON(data []byte, opts LoadOptions) (*Registry, error) {
	if !opts.AllowCustomChecks {
		return nil, ErrCustomChecksDisabled
	}
	return LoadJSONBytes(data)
}

func decodeChecksJSON(data []byte) ([]Check, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var items []Check
	if err := dec.Decode(&items); err != nil {
		return nil, fmt.Errorf("decode checks JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("unexpected trailing JSON content")
	}
	return items, nil
}

// Checks returns a copy of all registered checks sorted by ID.
func (r *Registry) Checks() []Check {
	out := make([]Check, len(r.checks))
	copy(out, r.checks)
	return out
}

// Get returns a check by ID.
func (r *Registry) Get(id string) (Check, bool) {
	c, ok := r.byID[id]
	return c, ok
}

// Range returns the pre-parsed VersionRange for check id.
func (r *Registry) Range(id string) (VersionRange, bool) {
	vr, ok := r.ranges[id]
	return vr, ok
}

// StatementRef returns the registry-issued StatementRef for checkID/stmtID.
func (r *Registry) StatementRef(checkID, stmtID string) (collector.StatementRef, bool) {
	ref, ok := r.stmtRefs[checkID+":"+stmtID]
	return ref, ok
}

// ComputeStatementHash returns the deterministic SHA-256 hex digest for
// engine, queryType, and whitespace-normalized SQL.
func ComputeStatementHash(engine, queryType, sql string) string {
	normSQL := strings.Join(strings.Fields(sql), " ")
	sum := sha256.Sum256([]byte(strings.ToLower(engine) + "|" + strings.ToLower(queryType) + "|" + normSQL))
	return hex.EncodeToString(sum[:])
}

// LintCheck is a non-security reviewer aid flagging sensitive column names
// declared in evidence or projection lists.
func LintCheck(c Check) []string {
	var warnings []string
	for _, col := range c.Evidence {
		if evidence.IsSensitiveColumn(col) {
			warnings = append(warnings, fmt.Sprintf("evidence column %q is sensitive and will be stripped at runtime", col))
		}
	}
	if c.Query != nil {
		for _, col := range c.Query.Projection {
			if evidence.IsSensitiveColumn(col) {
				warnings = append(warnings, fmt.Sprintf("projection column %q is sensitive and must not be persisted", col))
			}
		}
	}
	return warnings
}
