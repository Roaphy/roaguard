// SPDX-License-Identifier: Apache-2.0

// Package checks parses database versions (SemVer and MySQL post-9.7 CalVer),
// validates declarative security checks in Go against schemas/check.schema.json,
// and manages the immutable check registry.
package checks

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Version represents a normalized database server version.
// For MySQL, Percona Server, and PXC versions with Major >= 26, IsCalVer is
// true and Minor encodes the calendar month (1..12).
type Version struct {
	Major      int
	Minor      int
	Patch      int
	HasPatch   bool
	IsCalVer   bool
	PreRelease string
	Suffix     string
	Raw        string
}

var (
	// Matches leading numeric version 2 or 3 components, optional pre-release
	// or vendor packaging suffix, ignoring trailing parenthesized distro text.
	versionPrefixRe = regexp.MustCompile(`^v?(\d+)\.(\d+)(?:\.(\d+))?(?:-([A-Za-z0-9._-]+))?`)
	preReleaseRe    = regexp.MustCompile(`(?i)^(alpha|beta|rc|m\d+|preview|dev)(?:[._-]?(\d+))?$`)
)

func isMySQLCalVerEngine(engine string) bool {
	switch strings.ToLower(strings.TrimSpace(engine)) {
	case "mysql", "percona", "pxc":
		return true
	default:
		return false
	}
}

// ParseVersion parses a database version string for the given engine.
// It supports standard SemVer (e.g. "8.0.46", "8.4.13", "9.7.4"), Percona and
// distro suffixes (e.g. "8.4.10-10.1", "8.0.46-0ubuntu0.24.04.1"), PostgreSQL
// two-part versions (e.g. "15.20", "18.7", "17.12 (Debian 17.12-1)"), and
// MySQL post-9.7 CalVer (YY.M and YY.M.P, e.g. "26.7", "26.7.1", "26.10.0").
func ParseVersion(engine, raw string) (Version, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return Version{}, fmt.Errorf("empty version string")
	}
	// Trim trailing parenthetical/space comments (e.g., "17.12 (Debian 17.12-1)").
	head := trimmed
	if idx := strings.IndexAny(head, " \t("); idx >= 0 {
		head = head[:idx]
	}
	m := versionPrefixRe.FindStringSubmatch(head)
	if m == nil {
		return Version{}, fmt.Errorf("invalid version %q for engine %q", raw, engine)
	}
	// Ensure no unparsed junk follows (other than vendor +build metadata).
	rest := head[len(m[0]):]
	if rest != "" && !strings.HasPrefix(rest, "+") {
		return Version{}, fmt.Errorf("invalid trailing version text %q in %q", rest, raw)
	}

	major, err := strconv.Atoi(m[1])
	if err != nil {
		return Version{}, fmt.Errorf("invalid major version in %q: %w", raw, err)
	}
	minor, err := strconv.Atoi(m[2])
	if err != nil {
		return Version{}, fmt.Errorf("invalid minor version in %q: %w", raw, err)
	}
	patch := 0
	hasPatch := false
	if m[3] != "" {
		patch, err = strconv.Atoi(m[3])
		if err != nil {
			return Version{}, fmt.Errorf("invalid patch version in %q: %w", raw, err)
		}
		hasPatch = true
	}

	v := Version{
		Major:    major,
		Minor:    minor,
		Patch:    patch,
		HasPatch: hasPatch,
		Raw:      raw,
	}

	if isMySQLCalVerEngine(engine) && major >= 26 {
		if minor < 1 || minor > 12 {
			return Version{}, fmt.Errorf("invalid MySQL CalVer month %d in %q (expected 1..12)", minor, raw)
		}
		v.IsCalVer = true
	}

	if tag := m[4]; tag != "" {
		if preReleaseRe.MatchString(tag) {
			v.PreRelease = strings.ToLower(tag)
		} else {
			v.Suffix = tag
		}
	}
	return v, nil
}

// Cycle returns the lifecycle release cycle identifier for v.
// PostgreSQL >= 10 uses "Major" (e.g., "15", "18", "19"); MySQL/Percona/PXC
// use "Major.Minor" (e.g., "8.4", "9.7", "26.7", "26.10").
func (v Version) Cycle(engine string) string {
	if strings.EqualFold(strings.TrimSpace(engine), "postgresql") && v.Major >= 10 {
		return strconv.Itoa(v.Major)
	}
	return fmt.Sprintf("%d.%d", v.Major, v.Minor)
}

// String formats the normalized numeric version (preserving pre-release).
func (v Version) String() string {
	base := fmt.Sprintf("%d.%d", v.Major, v.Minor)
	if v.HasPatch {
		base = fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
	}
	if v.PreRelease != "" {
		return base + "-" + v.PreRelease
	}
	return base
}

// Compare compares two normalized versions numerically by (Major, Minor, Patch),
// treating missing patch as 0 and ordering pre-release tokens before final
// releases. Vendor packaging suffixes (e.g. "-10", "-0ubuntu0.24.04.1") do not
// downgrade a release.
func Compare(a, b Version) int {
	if a.Major != b.Major {
		return cmpInt(a.Major, b.Major)
	}
	if a.Minor != b.Minor {
		return cmpInt(a.Minor, b.Minor)
	}
	if a.Patch != b.Patch {
		return cmpInt(a.Patch, b.Patch)
	}
	return comparePreRelease(a.PreRelease, b.PreRelease)
}

func cmpInt(a, b int) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func comparePreRelease(a, b string) int {
	if a == b {
		return 0
	}
	if a == "" {
		return 1 // final release sorts after pre-release
	}
	if b == "" {
		return -1
	}
	am := preReleaseRe.FindStringSubmatch(a)
	bm := preReleaseRe.FindStringSubmatch(b)
	if am != nil && bm != nil {
		ar := preReleaseRank(am[1])
		br := preReleaseRank(bm[1])
		if ar != br {
			return cmpInt(ar, br)
		}
		if am[1] != bm[1] {
			return strings.Compare(am[1], bm[1])
		}
		an, _ := strconv.Atoi(am[2])
		bn, _ := strconv.Atoi(bm[2])
		return cmpInt(an, bn)
	}
	return strings.Compare(a, b)
}

func preReleaseRank(tok string) int {
	switch {
	case tok == "dev":
		return 1
	case tok == "alpha":
		return 2
	case tok == "beta":
		return 3
	case strings.HasPrefix(tok, "m"):
		return 4
	case tok == "preview":
		return 5
	case tok == "rc":
		return 6
	default:
		return 0
	}
}

// VersionRange matches versions against OR-ed groups of AND-ed constraints.
type VersionRange struct {
	Raw    string
	groups [][]versionClause
}

type versionClause struct {
	op       string
	ver      Version
	wildcard bool
	wildKind string // "any" | "major" | "minor"
}

// ParseRange parses a version constraint expression such as:
//   - ">=8.0.0 <9.0.0"
//   - ">=8.4.0 <9.0.0 || >=26.7.0"
//   - "26.7.x" or "26.*" or "*"
//   - ">=15.0"
func ParseRange(engine, expr string) (VersionRange, error) {
	trimmed := strings.TrimSpace(expr)
	if trimmed == "" {
		return VersionRange{}, fmt.Errorf("empty version_range")
	}
	rawGroups := strings.Split(trimmed, "||")
	groups := make([][]versionClause, 0, len(rawGroups))
	for _, rg := range rawGroups {
		g := strings.TrimSpace(rg)
		if g == "" {
			return VersionRange{}, fmt.Errorf("empty OR branch in version_range %q", expr)
		}
		tokens := splitRangeTokens(g)
		if len(tokens) == 0 {
			return VersionRange{}, fmt.Errorf("empty constraint group in version_range %q", expr)
		}
		clauses := make([]versionClause, 0, len(tokens))
		for _, tok := range tokens {
			clause, err := parseClause(engine, tok)
			if err != nil {
				return VersionRange{}, fmt.Errorf("invalid version_range %q: %w", expr, err)
			}
			clauses = append(clauses, clause)
		}
		groups = append(groups, clauses)
	}
	return VersionRange{Raw: trimmed, groups: groups}, nil
}

// Matches reports whether v satisfies at least one AND-group in r.
func (r VersionRange) Matches(v Version) bool {
	for _, group := range r.groups {
		allMatch := true
		for _, clause := range group {
			if !clause.matches(v) {
				allMatch = false
				break
			}
		}
		if allMatch {
			return true
		}
	}
	return false
}

func (c versionClause) matches(v Version) bool {
	if c.wildcard {
		switch c.wildKind {
		case "any":
			return true
		case "major":
			return v.Major == c.ver.Major
		case "minor":
			return v.Major == c.ver.Major && v.Minor == c.ver.Minor
		default:
			return false
		}
	}
	cmp := Compare(v, c.ver)
	switch c.op {
	case ">=":
		return cmp >= 0
	case "<=":
		return cmp <= 0
	case ">":
		return cmp > 0
	case "<":
		return cmp < 0
	case "=", "==":
		return cmp == 0
	case "!=":
		return cmp != 0
	default:
		return false
	}
}

func splitRangeTokens(group string) []string {
	// Normalize commas to spaces, and detach standalone operators like ">= 8.4".
	repl := strings.ReplaceAll(group, ",", " ")
	fields := strings.Fields(repl)
	tokens := make([]string, 0, len(fields))
	for i := 0; i < len(fields); i++ {
		f := fields[i]
		if (f == ">=" || f == "<=" || f == ">" || f == "<" || f == "=" || f == "==" || f == "!=") && i+1 < len(fields) {
			tokens = append(tokens, f+fields[i+1])
			i++
			continue
		}
		tokens = append(tokens, f)
	}
	return tokens
}

func parseClause(engine, tok string) (versionClause, error) {
	if tok == "*" || strings.EqualFold(tok, "x") {
		return versionClause{wildcard: true, wildKind: "any"}, nil
	}
	op := "="
	rest := tok
	for _, prefix := range []string{">=", "<=", "==", "!=", ">", "<", "="} {
		if strings.HasPrefix(tok, prefix) {
			op = prefix
			rest = strings.TrimPrefix(tok, prefix)
			break
		}
	}
	if rest == "" {
		return versionClause{}, fmt.Errorf("missing version in clause %q", tok)
	}
	if strings.ContainsAny(rest, "xX*") {
		if op != "=" && op != "==" {
			return versionClause{}, fmt.Errorf("wildcard not allowed with operator %q in %q", op, tok)
		}
		return parseWildcard(engine, rest)
	}
	ver, err := ParseVersion(engine, rest)
	if err != nil {
		return versionClause{}, err
	}
	return versionClause{op: op, ver: ver}, nil
}

func parseWildcard(engine, raw string) (versionClause, error) {
	parts := strings.Split(strings.ToLower(raw), ".")
	if len(parts) < 2 || len(parts) > 3 {
		return versionClause{}, fmt.Errorf("invalid wildcard version %q", raw)
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil {
		return versionClause{}, fmt.Errorf("invalid major version in wildcard %q: %w", raw, err)
	}
	if parts[1] == "x" || parts[1] == "*" {
		return versionClause{
			wildcard: true,
			wildKind: "major",
			ver:      Version{Major: major, Raw: raw},
		}, nil
	}
	minor, err := strconv.Atoi(parts[1])
	if err != nil {
		return versionClause{}, fmt.Errorf("invalid minor version in wildcard %q: %w", raw, err)
	}
	if isMySQLCalVerEngine(engine) && major >= 26 && (minor < 1 || minor > 12) {
		return versionClause{}, fmt.Errorf("invalid MySQL CalVer month %d in wildcard %q (expected 1..12)", minor, raw)
	}
	if len(parts) == 3 && (parts[2] == "x" || parts[2] == "*") {
		return versionClause{
			wildcard: true,
			wildKind: "minor",
			ver:      Version{Major: major, Minor: minor, IsCalVer: isMySQLCalVerEngine(engine) && major >= 26, Raw: raw},
		}, nil
	}
	return versionClause{}, fmt.Errorf("invalid wildcard version %q", raw)
}
