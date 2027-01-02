// SPDX-License-Identifier: Apache-2.0

package checks

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/Roaphy/roaguard/internal/core"
)

var (
	checkIDRe = regexp.MustCompile(`^RG-[A-Z0-9]+-[A-Z0-9]+-[0-9]{3}$`)

	validEngines = map[string]bool{
		"mysql": true, "postgresql": true, "mariadb": true, "proxysql": true,
		"mongodb": true, "redis": true, "valkey": true, "sentinel": true, "opensearch": true, "clickhouse": true, "cassandra": true,
	}
	validSeverities = map[core.Severity]bool{
		core.SeverityCritical: true, core.SeverityHigh: true, core.SeverityMedium: true,
		core.SeverityLow: true, core.SeverityInfo: true,
	}
	validDomains = map[string]bool{
		"authentication": true, "accounts": true, "privileges": true, "network": true,
		"tls": true, "encryption": true, "auditing": true, "lifecycle": true,
		"replication": true, "backups": true, "cluster": true, "host": true,
	}
	validKinds = map[core.CheckKind]bool{
		core.KindConfig: true, core.KindLifecycle: true, core.KindAdvisory: true,
		core.KindManual: true, core.KindHost: true,
	}
	validQueryTypes = map[string]bool{
		"sql": true, "variable": true, "status": true, "lifecycle": true, "host": true, "none": true,
	}
	validStmtModes = map[string]bool{
		"": true, "default": true, "full": true, "any": true,
	}
)

// ValidateCheck enforces every rule from schemas/check.schema.json directly in
// Go without external JSON Schema libraries.
func ValidateCheck(c Check) error {
	var errs []string
	addErr := func(msg string) { errs = append(errs, msg) }

	if !checkIDRe.MatchString(c.ID) {
		addErr(fmt.Sprintf("id %q must match %s", c.ID, checkIDRe.String()))
	}
	if len(c.Title) < 5 || len(c.Title) > 200 {
		addErr("title length must be between 5 and 200 characters")
	}
	if !validEngines[c.Engine] {
		addErr(fmt.Sprintf("unsupported engine %q", c.Engine))
	}
	if err := validateUniqueNonEmpty("flavors", c.Flavors); err != nil {
		addErr(err.Error())
	}
	if strings.TrimSpace(c.VersionRange) == "" {
		addErr("version_range is required")
	} else if validEngines[c.Engine] {
		if _, err := ParseRange(c.Engine, c.VersionRange); err != nil {
			addErr(err.Error())
		}
	}
	if !validSeverities[c.Severity] {
		addErr(fmt.Sprintf("invalid severity %q", c.Severity))
	}
	if !validDomains[c.Domain] {
		addErr(fmt.Sprintf("invalid domain %q", c.Domain))
	}
	kind := c.EffectiveKind()
	if !validKinds[kind] {
		addErr(fmt.Sprintf("invalid kind %q", c.Kind))
	}
	if c.When != nil && len(c.When) == 0 {
		addErr("when must not be empty when specified")
	}
	if len(c.Expected) == 0 {
		addErr("expected must be a non-empty object")
	}
	if len(c.Rationale) < 10 {
		addErr("rationale must be at least 10 characters")
	}
	if len(c.Remediation) < 10 {
		addErr("remediation must be at least 10 characters")
	}

	// benchmark_ref is optional; reject empty items or TODO-VERIFY only.
	if len(c.BenchmarkRef) > 0 {
		seen := make(map[string]bool, len(c.BenchmarkRef))
		for _, ref := range c.BenchmarkRef {
			if strings.TrimSpace(ref) == "" {
				addErr("benchmark_ref entries must be non-empty")
			}
			if strings.Contains(ref, "TODO-VERIFY") {
				addErr("benchmark_ref must not contain TODO-VERIFY")
			}
			if seen[ref] {
				addErr(fmt.Sprintf("duplicate benchmark_ref %q", ref))
			}
			seen[ref] = true
		}
	}

	if err := validateUniqueNonEmpty("requires", c.Requires); err != nil {
		addErr(err.Error())
	}
	if err := validateUniqueNonEmpty("ledger_ids", c.LedgerIDs); err != nil {
		addErr(err.Error())
	}

	if c.Verified.Status != "verified" && c.Verified.Status != "unverified" {
		addErr(fmt.Sprintf("verified.status must be verified or unverified (got %q)", c.Verified.Status))
	}
	if strings.Contains(c.Verified.Source, "TODO-VERIFY") {
		addErr("verified.source must not contain TODO-VERIFY")
	}

	if kind == core.KindAdvisory {
		if c.AdvisoryLabel != core.AdvisoryLabel {
			addErr(fmt.Sprintf("advisory checks require advisory_label %q", core.AdvisoryLabel))
		}
		if c.FailOnMatch != nil && *c.FailOnMatch {
			addErr("advisory checks must not set fail_on_match to true")
		}
	}

	if kind == core.KindConfig || kind == core.KindLifecycle {
		if len(c.References) == 0 {
			addErr("config and lifecycle checks require non-empty references")
		} else {
			seenRef := make(map[string]bool, len(c.References))
			for _, ref := range c.References {
				if !strings.HasPrefix(ref, "https://") {
					addErr(fmt.Sprintf("reference %q must start with https://", ref))
				}
				if seenRef[ref] {
					addErr(fmt.Sprintf("duplicate reference %q", ref))
				}
				seenRef[ref] = true
			}
		}
	}

	if kind == core.KindConfig {
		if c.Query == nil {
			addErr("config checks require query")
		} else {
			validateQuerySpec(c.Query, addErr)
		}
		if len(c.Evidence) == 0 {
			addErr("config checks require non-empty evidence allowlist")
		} else if err := validateUniqueNonEmpty("evidence", c.Evidence); err != nil {
			addErr(err.Error())
		}
	} else if c.Query != nil {
		validateQuerySpec(c.Query, addErr)
	}

	if kind == core.KindManual || kind == core.KindHost {
		if len(c.ManualGuidance) < 10 {
			addErr("manual and host checks require manual_guidance of at least 10 characters")
		}
	}

	if len(errs) > 0 {
		return fmt.Errorf("check %q validation failed: %s", c.ID, strings.Join(errs, "; "))
	}
	return nil
}

func validateQuerySpec(q *QuerySpec, addErr func(string)) {
	if !validQueryTypes[q.Type] {
		addErr(fmt.Sprintf("invalid query.type %q", q.Type))
	}
	if err := validateUniqueNonEmpty("query.projection", q.Projection); err != nil {
		addErr(err.Error())
	}
	if q.Type == "sql" || q.Type == "variable" || q.Type == "status" {
		if len(q.Statements) == 0 {
			addErr(fmt.Sprintf("query.type %q requires at least one statement", q.Type))
			return
		}
	}
	seenID := make(map[string]bool, len(q.Statements))
	for _, st := range q.Statements {
		if strings.TrimSpace(st.ID) == "" {
			addErr("statement id must be non-empty")
		}
		if seenID[st.ID] {
			addErr(fmt.Sprintf("duplicate statement id %q", st.ID))
		}
		seenID[st.ID] = true
		if !validStmtModes[st.Mode] {
			addErr(fmt.Sprintf("invalid statement mode %q", st.Mode))
		}
		if strings.TrimSpace(st.SQL) == "" {
			addErr(fmt.Sprintf("statement %q sql must be non-empty", st.ID))
		}
		if st.Requires == nil {
			addErr(fmt.Sprintf("statement %q requires must be present (may be empty slice)", st.ID))
		} else if err := validateUniqueNonEmpty("statement.requires", st.Requires); err != nil {
			addErr(err.Error())
		}
	}
}

func validateUniqueNonEmpty(field string, items []string) error {
	seen := make(map[string]bool, len(items))
	for _, item := range items {
		if strings.TrimSpace(item) == "" {
			return fmt.Errorf("%s entries must be non-empty", field)
		}
		if seen[item] {
			return fmt.Errorf("duplicate %s entry %q", field, item)
		}
		seen[item] = true
	}
	return nil
}
