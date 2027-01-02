// SPDX-License-Identifier: Apache-2.0

// Package evidence implements roaguard's two-layer redaction filter:
// a per-check column allowlist plus a hard runtime denylist on sensitive
// column names and credential/hash value patterns.
package evidence

import (
	"encoding/json"
	"regexp"
	"strings"
)

const (
	// RedactedValue replaces secret or hash substrings inside allowed fields.
	RedactedValue = "[REDACTED]"
	// DefaultMaxRows bounds persisted evidence rows per finding.
	DefaultMaxRows = 200
	// DefaultMaxFieldBytes bounds individual string values.
	DefaultMaxFieldBytes = 1024
	// DefaultMaxTotalBytes bounds total JSON-serialized evidence size per finding.
	DefaultMaxTotalBytes = 65536
)

var (
	// Exact normalized lowercase column names that are ALWAYS stripped.
	exactDeniedColumns = map[string]bool{
		"authentication_string": true,
		"rolpassword":           true,
		"password":              true,
		"passwd":                true,
		"pwd":                   true,
		"secret":                true,
		"token":                 true,
		"api_key":               true,
		"apikey":                true,
		"private_key":           true,
		"privkey":               true,
		"ssl_key":               true,
		"key_data":              true,
		"credential":            true,
		"credentials":           true,
		"auth_string":           true,
		"primary_conninfo":      true,
		"master_password":       true,
		"source_password":       true,
		"repl_password":         true,
		"password_hash":         true,
		"hash":                  true,
		"salt":                  true,
		// MariaDB global_priv contains the raw Priv JSON (hashes + auth
		// plugin configuration); it must never reach evidence.
		"priv":        true,
		"global_priv": true,
		// ProxySQL admin credential material (M6a two-tier collector).
		"admin-admin_credentials": true,
		"admin-stats_credentials": true,
		"admin_credentials":       true,
		"stats_credentials":       true,
		"mysql-monitor_password":  true,
		"monitor_password":        true,
		"mysql-monitor_username":  true,
		// MongoDB user documents and Redis config values (M6b): SCRAM
		// credential material and auth secrets must never reach evidence.
		"customdata":        true,
		"saltedpassword":    true,
		"storedkey":         true,
		"serverkey":         true,
		"masterauth":        true,
		"primaryauth":       true,
		"tls-key-file-pass": true,
		"requirepass":       true,
		// Sentinel credentials (M6c): SENTINEL CONFIG GET sentinel-pass
		// and per-master auth-pass values. The collector projects these
		// to set/unset booleans; the denylist is defense in depth. The
		// projected boolean column auth_pass_set is intentionally NOT
		// denied (exact-match only, no underscore substring).
		"sentinel-pass": true,
		"auth-pass":     true,
		"sentinelpass":  true,
		"authpass":      true,
	}

	// Substrings that trigger column removal unless explicitly listed in safeMetadataColumns.
	deniedSubstrings = []string{
		"authentication_string",
		"rolpassword",
		"password",
		"passwd",
		"secret",
		"token",
		"private_key",
		"credential",
		"auth_string",
		"conninfo",
		"monitor_password",
		"priv_json",
		"global_priv",
		"masterauth",
		"primaryauth",
		"requirepass",
		"saltedpassword",
		"storedkey",
		"serverkey",
	}

	// Verified non-secret metadata/boolean columns exempt from substring denial.
	safeMetadataColumns = map[string]bool{
		"is_empty_auth":        true,
		"has_password":         true,
		"password_expired":     true,
		"is_password_expired":  true,
		"password_lifetime":    true,
		"password_encryption":  true,
		"has_password_locking": true,
		"auth_kind":            true,
		"auth_method":          true,
		"ssl_key_file":         true,
		"no_tls_required":      true,
	}

	// Value-level secret/hash patterns redacted inside every surviving string.
	valuePatterns = []*regexp.Regexp{
		regexp.MustCompile(`SCRAM-SHA-256\$\d+:[^\s'"]+`),
		regexp.MustCompile(`\bmd5[0-9a-fA-F]{32}\b`),
		regexp.MustCompile(`\$A\$005\$[^\s'"]+`),
		regexp.MustCompile(`\$5\$[^\s'"]+`),
		regexp.MustCompile(`\*[0-9A-Fa-f]{40}\b`),
		regexp.MustCompile(`-----BEGIN [A-Z0-9 ]+-----[\s\S]*?(?:-----END [A-Z0-9 ]+-----|$)`),
		regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:[^/\s@]+@`),
		regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|token)\s*=\s*('[^']*'|"[^"]*"|\S+)`),
	}
)

// Redactor enforces column allowlisting, sensitive column stripping, value
// pattern redaction, and size bounds before evidence reaches storage/reports.
type Redactor struct {
	MaxRows       int
	MaxFieldBytes int
	MaxTotalBytes int
}

// NewRedactor returns a Redactor initialized with safe default caps.
func NewRedactor() Redactor {
	return Redactor{
		MaxRows:       DefaultMaxRows,
		MaxFieldBytes: DefaultMaxFieldBytes,
		MaxTotalBytes: DefaultMaxTotalBytes,
	}
}

// SanitizeResult summarizes redacted evidence and any defensive removals.
type SanitizeResult struct {
	Rows            []map[string]any
	StrippedColumns []string
	RedactedValues  int
	Truncated       bool
}

// IsSensitiveColumn reports whether col must always be stripped from evidence.
func IsSensitiveColumn(col string) bool {
	norm := strings.ToLower(strings.TrimSpace(col))
	if norm == "" {
		return true
	}
	if safeMetadataColumns[norm] {
		return false
	}
	if exactDeniedColumns[norm] {
		return true
	}
	for _, sub := range deniedSubstrings {
		if strings.Contains(norm, sub) {
			return true
		}
	}
	return false
}

// ContainsSensitiveColumn returns any sensitive column names found in rows.
func ContainsSensitiveColumn(rows []map[string]any) []string {
	seen := make(map[string]bool)
	var found []string
	for _, row := range rows {
		for k := range row {
			if IsSensitiveColumn(k) && !seen[k] {
				seen[k] = true
				found = append(found, k)
			}
		}
	}
	return found
}

// SanitizeRows applies Layer 1 (column allowlist) and Layer 2 (hard runtime
// denylist + value pattern redaction + caps). Even if allowedColumns names a
// sensitive column, Layer 2 strips it.
func (r Redactor) SanitizeRows(rows []map[string]any, allowedColumns []string) SanitizeResult {
	allow := make(map[string]string, len(allowedColumns))
	for _, col := range allowedColumns {
		norm := strings.ToLower(strings.TrimSpace(col))
		if norm != "" {
			allow[norm] = col
		}
	}
	return r.sanitize(rows, allow, true)
}

// SanitizePreservingAllowed applies Layer 2 only (hard runtime denylist, value
// pattern redaction, and caps) as a defense-in-depth gate before persistence
// or report serialization.
func (r Redactor) SanitizePreservingAllowed(rows []map[string]any) SanitizeResult {
	return r.sanitize(rows, nil, false)
}

func (r Redactor) sanitize(rows []map[string]any, allow map[string]string, enforceAllowlist bool) SanitizeResult {
	maxRows := r.MaxRows
	if maxRows <= 0 {
		maxRows = DefaultMaxRows
	}
	maxField := r.MaxFieldBytes
	if maxField <= 0 {
		maxField = DefaultMaxFieldBytes
	}
	maxTotal := r.MaxTotalBytes
	if maxTotal <= 0 {
		maxTotal = DefaultMaxTotalBytes
	}

	var res SanitizeResult
	if len(rows) == 0 {
		return res
	}
	strippedSeen := make(map[string]bool)
	totalBytes := 0

	for _, row := range rows {
		if len(res.Rows) >= maxRows {
			res.Truncated = true
			break
		}
		clean := make(map[string]any)
		// Row-level safeguard for key/value shaped rows (e.g. ProxySQL
		// global_variables): when the row names a credential variable, its
		// value cell must never survive into evidence.
		sensitiveValueRow := false
		for k, v := range row {
			norm := strings.ToLower(strings.TrimSpace(k))
			if norm == "variable_name" || norm == "name" {
				if s, ok := v.(string); ok && IsSensitiveColumn(s) {
					sensitiveValueRow = true
				}
			}
		}
		for k, v := range row {
			norm := strings.ToLower(strings.TrimSpace(k))
			outKey := k
			if enforceAllowlist {
				canon, ok := allow[norm]
				if !ok {
					continue
				}
				outKey = canon
			}
			if sensitiveValueRow && (norm == "variable_value" || norm == "value") {
				if !strippedSeen[k] {
					strippedSeen[k] = true
					res.StrippedColumns = append(res.StrippedColumns, k)
				}
				continue
			}
			if IsSensitiveColumn(norm) {
				if !strippedSeen[k] {
					strippedSeen[k] = true
					res.StrippedColumns = append(res.StrippedColumns, k)
				}
				continue
			}
			cv, count, fieldTrunc := sanitizeValue(v, maxField)
			res.RedactedValues += count
			if fieldTrunc {
				res.Truncated = true
			}
			clean[outKey] = cv
		}
		encoded, err := json.Marshal(clean)
		if err != nil {
			res.Truncated = true
			continue
		}
		if totalBytes+len(encoded) > maxTotal {
			res.Truncated = true
			break
		}
		totalBytes += len(encoded)
		res.Rows = append(res.Rows, clean)
	}
	return res
}

func sanitizeValue(val any, maxField int) (any, int, bool) {
	switch tv := val.(type) {
	case string:
		redacted, count := RedactString(tv)
		truncated := false
		if len(redacted) > maxField {
			redacted = redacted[:maxField]
			truncated = true
		}
		return redacted, count, truncated
	case []string:
		out := make([]string, len(tv))
		total := 0
		trunc := false
		for i, item := range tv {
			s, c := RedactString(item)
			total += c
			if len(s) > maxField {
				s = s[:maxField]
				trunc = true
			}
			out[i] = s
		}
		return out, total, trunc
	case []any:
		out := make([]any, len(tv))
		total := 0
		trunc := false
		for i, item := range tv {
			cv, c, tr := sanitizeValue(item, maxField)
			out[i] = cv
			total += c
			if tr {
				trunc = true
			}
		}
		return out, total, trunc
	case map[string]any:
		out := make(map[string]any)
		total := 0
		trunc := false
		for k, item := range tv {
			if IsSensitiveColumn(k) {
				total++
				continue
			}
			cv, c, tr := sanitizeValue(item, maxField)
			out[k] = cv
			total += c
			if tr {
				trunc = true
			}
		}
		return out, total, trunc
	default:
		return val, 0, false
	}
}

// RedactString replaces sensitive hashes, PEM blocks, URI credentials, and
// inline DSN secrets in s with RedactedValue.
func RedactString(s string) (string, int) {
	out := s
	count := 0
	for _, re := range valuePatterns {
		matches := re.FindAllStringIndex(out, -1)
		if len(matches) == 0 {
			continue
		}
		count += len(matches)
		out = re.ReplaceAllString(out, RedactedValue)
	}
	return out, count
}
