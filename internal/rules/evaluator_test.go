// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"errors"
	"strings"
	"testing"

	"github.com/Roaphy/roaguard/internal/checks"
	"github.com/Roaphy/roaguard/internal/collector"
	"github.com/Roaphy/roaguard/internal/core"
)

func baseCheck(engine string, expected, params map[string]any) checks.Check {
	return checks.Check{
		ID:       "RG-MY-TST-001",
		Engine:   engine,
		Expected: expected,
		Params:   params,
	}
}

func TestScalarAndRowsetOperators(t *testing.T) {
	ev := NewEvaluator()
	tests := []struct {
		name      string
		engine    string
		expected  map[string]any
		params    map[string]any
		overrides map[string]any
		fact      collector.FactResult
		want      core.Status
		wantErr   core.ErrorClass
	}{
		{
			name:     "eq pass",
			engine:   "mysql",
			expected: map[string]any{"eq": "ON"},
			fact:     collector.FactResult{Rows: []map[string]any{{"Variable_name": "require_secure_transport", "Value": "ON"}}},
			want:     core.StatusPass,
		},
		{
			name:     "eq fail",
			engine:   "mysql",
			expected: map[string]any{"eq": "ON"},
			fact:     collector.FactResult{Rows: []map[string]any{{"Variable_name": "require_secure_transport", "Value": "OFF"}}},
			want:     core.StatusFail,
		},
		{
			name:     "ne pass",
			engine:   "mysql",
			expected: map[string]any{"ne": ""},
			fact:     collector.FactResult{Rows: []map[string]any{{"Value": "/var/lib/mysql-files"}}},
			want:     core.StatusPass,
		},
		{
			name:     "in pass",
			engine:   "postgresql",
			expected: map[string]any{"in": []string{"on", "always"}},
			fact:     collector.FactResult{Rows: []map[string]any{{"setting": "always"}}},
			want:     core.StatusPass,
		},
		{
			name:     "not_in fail",
			engine:   "mysql",
			expected: map[string]any{"not_in": []string{"*", "0.0.0.0", "::"}},
			fact:     collector.FactResult{Rows: []map[string]any{{"Value": "0.0.0.0"}}},
			want:     core.StatusFail,
		},
		{
			name:      "gte with param override",
			engine:    "mysql",
			expected:  map[string]any{"gte": "${params.min_length}"},
			params:    map[string]any{"min_length": 12},
			overrides: map[string]any{"min_length": 16},
			fact:      collector.FactResult{Rows: []map[string]any{{"Value": 14}}},
			want:      core.StatusFail,
		},
		{
			name:     "lte pass",
			engine:   "postgresql",
			expected: map[string]any{"lte": 770},
			fact:     collector.FactResult{Rows: []map[string]any{{"setting": "750"}}},
			want:     core.StatusPass,
		},
		{
			name:     "version_gte calver pass",
			engine:   "mysql",
			expected: map[string]any{"version_gte": "26.7.1"},
			fact:     collector.FactResult{Rows: []map[string]any{{"Value": "26.10.0"}}},
			want:     core.StatusPass,
		},
		{
			name:     "version_gte semver to calver pass",
			engine:   "mysql",
			expected: map[string]any{"version_gte": "9.7.4"},
			fact:     collector.FactResult{Rows: []map[string]any{{"Value": "26.7.1"}}},
			want:     core.StatusPass,
		},
		{
			name:     "subset_of pass",
			engine:   "mysql",
			expected: map[string]any{"subset_of": []string{"TLSv1.2", "TLSv1.3"}},
			fact:     collector.FactResult{Rows: []map[string]any{{"Value": "TLSv1.2,TLSv1.3"}}},
			want:     core.StatusPass,
		},
		{
			name:     "subset_of fail",
			engine:   "mysql",
			expected: map[string]any{"subset_of": []string{"TLSv1.2", "TLSv1.3"}},
			fact:     collector.FactResult{Rows: []map[string]any{{"Value": "TLSv1.1,TLSv1.2"}}},
			want:     core.StatusFail,
		},
		{
			name:     "contains_all pass",
			engine:   "postgresql",
			expected: map[string]any{"contains_all": []string{"receipt", "authentication"}},
			fact:     collector.FactResult{Rows: []map[string]any{{"setting": "receipt,authentication,authorization"}}},
			want:     core.StatusPass,
		},
		{
			name:     "matches negated fail",
			engine:   "mysql",
			expected: map[string]any{"matches": "(?i)(NULL|RC4|MD5)", "negate": true},
			fact:     collector.FactResult{Rows: []map[string]any{{"Value": "AES256-SHA:RC4-SHA"}}},
			want:     core.StatusFail,
		},
		{
			name:     "not_matches pass",
			engine:   "mysql",
			expected: map[string]any{"not_matches": "(?i)(NULL|RC4|MD5)"},
			fact:     collector.FactResult{Rows: []map[string]any{{"Value": "TLS_AES_256_GCM_SHA384"}}},
			want:     core.StatusPass,
		},
		{
			name:     "rows_none pass",
			engine:   "mysql",
			expected: map[string]any{"rows_none": true},
			fact:     collector.FactResult{Rows: nil},
			want:     core.StatusPass,
		},
		{
			name:     "rows_all pass",
			engine:   "mysql",
			expected: map[string]any{"rows_all": map[string]any{"column": "SSL_ALLOWED", "eq": "Yes"}},
			fact:     collector.FactResult{Rows: []map[string]any{{"SSL_ALLOWED": "Yes"}}},
			want:     core.StatusPass,
		},
		{
			name:     "count_eq pass",
			engine:   "mysql",
			expected: map[string]any{"count_eq": 2},
			fact:     collector.FactResult{Rows: []map[string]any{{"a": 1}, {"a": 2}}},
			want:     core.StatusPass,
		},
		{
			name:     "count_lte fail",
			engine:   "mysql",
			expected: map[string]any{"count_lte": 1},
			fact:     collector.FactResult{Rows: []map[string]any{{"a": 1}, {"a": 2}}},
			want:     core.StatusFail,
		},
		{
			name:     "row_where fail returns offending row",
			engine:   "postgresql",
			expected: map[string]any{"row_where": map[string]any{"column": "auth_method", "eq": "trust"}},
			fact:     collector.FactResult{Rows: []map[string]any{{"auth_method": "scram-sha-256"}, {"auth_method": "trust"}}},
			want:     core.StatusFail,
		},
		{
			name:     "scalar on zero rows is ERROR never PASS",
			engine:   "mysql",
			expected: map[string]any{"eq": "ON"},
			fact:     collector.FactResult{Rows: nil},
			want:     core.StatusError,
			wantErr:  core.ErrEmptyRequiredResult,
		},
		{
			name:     "fetch error propagates as ERROR",
			engine:   "mysql",
			expected: map[string]any{"rows_none": true},
			fact:     collector.FactResult{ErrorClass: core.ErrPermissionDenied, Err: errors.New("SELECT command denied")},
			want:     core.StatusError,
			wantErr:  core.ErrPermissionDenied,
		},
		{
			name:     "unknown operator returns ERROR",
			engine:   "mysql",
			expected: map[string]any{"eval_js": "true"},
			fact:     collector.FactResult{Rows: []map[string]any{{"Value": "ON"}}},
			want:     core.StatusError,
			wantErr:  core.ErrEvaluation,
		},
		{
			name:     "invalid regex returns ERROR",
			engine:   "mysql",
			expected: map[string]any{"matches": "[unclosed"},
			fact:     collector.FactResult{Rows: []map[string]any{{"Value": "ON"}}},
			want:     core.StatusError,
			wantErr:  core.ErrEvaluation,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out := ev.EvaluateCheck(baseCheck(tc.engine, tc.expected, tc.params), tc.fact, tc.overrides)
			if out.Status != tc.want {
				t.Fatalf("status = %q (err=%q reason=%q), want %q", out.Status, out.ErrorClass, out.Reason, tc.want)
			}
			if tc.wantErr != "" && out.ErrorClass != tc.wantErr {
				t.Fatalf("errorClass = %q, want %q", out.ErrorClass, tc.wantErr)
			}
		})
	}
}

func TestRowsNoneEmitsSummaryEvidenceOnPassAndOffendingRowsOnFail(t *testing.T) {
	ev := NewEvaluator()
	chk := baseCheck("postgresql", map[string]any{"rows_none": true}, nil)
	pass := ev.EvaluateCheck(chk, collector.FactResult{Rows: nil}, nil)
	if pass.Status != core.StatusPass {
		t.Fatalf("PASS status = %q, want PASS", pass.Status)
	}
	if len(pass.EvidenceRows) != 1 || pass.EvidenceRows[0]["matched_rows"] != 0 || len(pass.EvidenceRows[0]) != 1 {
		t.Fatalf("PASS evidence = %#v, want exactly matched_rows: 0", pass.EvidenceRows)
	}

	offending := []map[string]any{{"line_number": 42, "auth_method": "trust"}}
	fail := ev.EvaluateCheck(chk, collector.FactResult{Rows: offending}, nil)
	if fail.Status != core.StatusFail {
		t.Fatalf("FAIL status = %q, want FAIL", fail.Status)
	}
	if len(fail.EvidenceRows) != 1 || fail.EvidenceRows[0]["auth_method"] != "trust" || fail.EvidenceRows[0]["line_number"] != 42 {
		t.Fatalf("FAIL evidence = %#v, want offending rule row", fail.EvidenceRows)
	}
}

func TestExtractDoesNotLeakRawConninfoOrPaths(t *testing.T) {
	ev := NewEvaluator()
	// Semicolon-delimited wsrep_provider_options
	pxcCheck := baseCheck("mysql", map[string]any{
		"extract": map[string]any{
			"format": "semicolon",
			"key":    "socket.ssl",
			"in":     []string{"yes", "1", "true"},
		},
	}, nil)
	pxcFact := collector.FactResult{
		Rows: []map[string]any{
			{"Value": "socket.ssl=yes; socket.ssl_key=/etc/mysql/certs/SECRET_PATH.pem"},
		},
	}
	out := ev.EvaluateCheck(pxcCheck, pxcFact, nil)
	if out.Status != core.StatusPass {
		t.Fatalf("wsrep extract status = %q (%s), want PASS", out.Status, out.Reason)
	}
	if strings.Contains(out.EvidenceRows[0]["key"].(string), "SECRET_PATH") || len(out.EvidenceRows[0]) != 3 {
		t.Fatalf("unexpected evidence row: %#v", out.EvidenceRows[0])
	}

	// Space-delimited primary_conninfo password absence check
	pgCheck := baseCheck("postgresql", map[string]any{
		"extract": map[string]any{
			"format": "space",
			"key":    "password",
			"absent": true,
		},
	}, nil)
	pgFact := collector.FactResult{
		Rows: []map[string]any{
			{"setting": "host=primary.internal port=5432 sslmode=require password='CANARY_CONNINFO_SECRET'"},
		},
	}
	pgOut := ev.EvaluateCheck(pgCheck, pgFact, nil)
	if pgOut.Status != core.StatusFail {
		t.Fatalf("primary_conninfo password check = %q, want FAIL", pgOut.Status)
	}
	for _, v := range pgOut.EvidenceRows[0] {
		if strings.Contains(strings.ToUpper(strings.TrimSpace(toString(v))), "CANARY_CONNINFO_SECRET") {
			t.Fatalf("raw password leaked from extract evidence: %#v", pgOut.EvidenceRows[0])
		}
	}
}

func toString(v any) string {
	s, _ := v.(string)
	return s
}
