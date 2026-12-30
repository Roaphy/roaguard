// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"

	"github.com/Roaphy/roaguard/internal/checks"
	"github.com/Roaphy/roaguard/internal/collector"
	"github.com/Roaphy/roaguard/internal/core"
)

// EvalOutcome is the raw evaluation result before evidence redaction.
type EvalOutcome struct {
	Status              core.Status
	ErrorClass          core.ErrorClass
	Reason              string
	HasPositiveEvidence bool
	EvidenceRows        []map[string]any
}

// Evaluator evaluates declarative check assertions deterministically.
type Evaluator struct{}

// NewEvaluator creates a rule evaluator.
func NewEvaluator() Evaluator {
	return Evaluator{}
}

// MergeParams merges check default params with per-target overrides.
func MergeParams(defaults, overrides map[string]any) map[string]any {
	out := make(map[string]any, len(defaults)+len(overrides))
	for k, v := range defaults {
		out[k] = v
	}
	for k, v := range overrides {
		out[k] = v
	}
	return out
}

// EvaluateCheck evaluates c against factRes using params merged from c.Params
// and targetOverrides. Errors and missing required data always return ERROR.
func (e Evaluator) EvaluateCheck(c checks.Check, factRes collector.FactResult, targetOverrides map[string]any) EvalOutcome {
	if factRes.ErrorClass != "" || factRes.Err != nil {
		cls := factRes.ErrorClass
		if cls == "" {
			cls = core.ErrEvaluation
		}
		msg := "query failed"
		if factRes.Err != nil {
			msg = factRes.Err.Error()
		}
		return EvalOutcome{Status: core.StatusError, ErrorClass: cls, Reason: msg}
	}
	params := MergeParams(c.Params, targetOverrides)
	exp := resolveParams(c.Expected, params)
	expMap, ok := exp.(map[string]any)
	if !ok || len(expMap) == 0 {
		return EvalOutcome{Status: core.StatusError, ErrorClass: core.ErrEvaluation, Reason: "expected assertion must be a non-empty object"}
	}

	if extractRaw, hasExtract := expMap["extract"]; hasExtract {
		return evalExtract(c.Engine, factRes.Rows, extractRaw)
	}
	if _, has := expMap["rows_none"]; has {
		wantNone, okBool := asBool(expMap["rows_none"])
		if !okBool {
			return errOutcome("rows_none requires boolean")
		}
		if (len(factRes.Rows) == 0) == wantNone {
			if len(factRes.Rows) == 0 {
				return EvalOutcome{Status: core.StatusPass, HasPositiveEvidence: true, EvidenceRows: []map[string]any{{"matched_rows": 0}}}
			}
			return EvalOutcome{Status: core.StatusPass, HasPositiveEvidence: true, EvidenceRows: factRes.Rows}
		}
		return EvalOutcome{Status: core.StatusFail, HasPositiveEvidence: true, EvidenceRows: factRes.Rows}
	}
	if _, has := expMap["rows_all"]; has {
		condMap, okMap := expMap["rows_all"].(map[string]any)
		if !okMap {
			return errOutcome("rows_all requires assertion object")
		}
		if len(factRes.Rows) == 0 {
			return EvalOutcome{Status: core.StatusError, ErrorClass: core.ErrEmptyRequiredResult, Reason: "rows_all requires at least one row"}
		}
		col, colOK := asString(condMap["column"])
		if !colOK || col == "" {
			return errOutcome("rows_all requires column")
		}
		opMap := withoutKey(condMap, "column")
		var failing []map[string]any
		for _, row := range factRes.Rows {
			val, found := lookupColumn(row, col)
			if !found {
				return EvalOutcome{Status: core.StatusError, ErrorClass: core.ErrEmptyRequiredResult, Reason: fmt.Sprintf("column %q missing from result", col)}
			}
			okMatch, mErr := evalScalar(c.Engine, val, opMap)
			if mErr != nil {
				return errOutcome(mErr.Error())
			}
			if !okMatch {
				failing = append(failing, row)
			}
		}
		if len(failing) == 0 {
			return EvalOutcome{Status: core.StatusPass, HasPositiveEvidence: true, EvidenceRows: factRes.Rows}
		}
		return EvalOutcome{Status: core.StatusFail, HasPositiveEvidence: true, EvidenceRows: failing}
	}
	if rwRaw, has := expMap["row_where"]; has {
		return evalRowWhere(c.Engine, factRes.Rows, rwRaw)
	}
	if raw, has := expMap["count_eq"]; has {
		want, numOK := asFloat(raw)
		if !numOK {
			return errOutcome("count_eq requires numeric value")
		}
		if float64(len(factRes.Rows)) == want {
			return EvalOutcome{Status: core.StatusPass, HasPositiveEvidence: true, EvidenceRows: factRes.Rows}
		}
		return EvalOutcome{Status: core.StatusFail, HasPositiveEvidence: true, EvidenceRows: factRes.Rows}
	}
	if raw, has := expMap["count_lte"]; has {
		want, numOK := asFloat(raw)
		if !numOK {
			return errOutcome("count_lte requires numeric value")
		}
		if float64(len(factRes.Rows)) <= want {
			return EvalOutcome{Status: core.StatusPass, HasPositiveEvidence: true, EvidenceRows: factRes.Rows}
		}
		return EvalOutcome{Status: core.StatusFail, HasPositiveEvidence: true, EvidenceRows: factRes.Rows}
	}

	// Scalar assertion on first row (requires positive evidence: >=1 row).
	if len(factRes.Rows) == 0 {
		return EvalOutcome{Status: core.StatusError, ErrorClass: core.ErrEmptyRequiredResult, Reason: "scalar assertion requires at least one row"}
	}
	row := factRes.Rows[0]
	col := ""
	if explicit, okStr := asString(expMap["column"]); okStr && explicit != "" {
		col = explicit
	} else {
		col = inferScalarColumn(row)
	}
	if col == "" {
		return EvalOutcome{Status: core.StatusError, ErrorClass: core.ErrEmptyRequiredResult, Reason: "cannot infer value column from result row"}
	}
	val, found := lookupColumn(row, col)
	if !found {
		return EvalOutcome{Status: core.StatusError, ErrorClass: core.ErrEmptyRequiredResult, Reason: fmt.Sprintf("column %q missing from result row", col)}
	}
	opMap := withoutKey(expMap, "column")
	okMatch, mErr := evalScalar(c.Engine, val, opMap)
	if mErr != nil {
		return errOutcome(mErr.Error())
	}
	if okMatch {
		return EvalOutcome{Status: core.StatusPass, HasPositiveEvidence: true, EvidenceRows: []map[string]any{row}}
	}
	return EvalOutcome{Status: core.StatusFail, HasPositiveEvidence: true, EvidenceRows: []map[string]any{row}}
}

// EvalWhen evaluates a check's `when` precondition against cached fact rows.
func (e Evaluator) EvalWhen(engine string, when map[string]any, rows []map[string]any) (bool, error) {
	if len(when) == 0 {
		return true, nil
	}
	if len(rows) == 0 {
		return false, fmt.Errorf("missing fact rows for when precondition")
	}
	row := rows[0]
	col, _ := asString(when["column"])
	if col == "" {
		col = inferScalarColumn(row)
	}
	val, found := lookupColumn(row, col)
	if !found {
		return false, fmt.Errorf("when column %q missing", col)
	}
	return evalScalar(engine, val, withoutKey(when, "column"))
}

func evalRowWhere(engine string, rows []map[string]any, raw any) EvalOutcome {
	rwMap, ok := raw.(map[string]any)
	if !ok {
		return errOutcome("row_where requires object")
	}
	col, colOK := asString(rwMap["column"])
	if !colOK || col == "" {
		return errOutcome("row_where requires column")
	}
	opMap := withoutKey(rwMap, "column")
	var matched []map[string]any
	for _, row := range rows {
		val, found := lookupColumn(row, col)
		if !found {
			return EvalOutcome{Status: core.StatusError, ErrorClass: core.ErrEmptyRequiredResult, Reason: fmt.Sprintf("column %q missing from row", col)}
		}
		hit, mErr := evalScalar(engine, val, opMap)
		if mErr != nil {
			return errOutcome(mErr.Error())
		}
		if hit {
			matched = append(matched, row)
		}
	}
	if len(matched) == 0 {
		return EvalOutcome{Status: core.StatusPass, HasPositiveEvidence: true, EvidenceRows: []map[string]any{{"matched_rows": 0}}}
	}
	return EvalOutcome{Status: core.StatusFail, HasPositiveEvidence: true, EvidenceRows: matched}
}

func evalExtract(engine string, rows []map[string]any, raw any) EvalOutcome {
	spec, ok := raw.(map[string]any)
	if !ok {
		return errOutcome("extract requires object")
	}
	if len(rows) == 0 {
		return EvalOutcome{Status: core.StatusError, ErrorClass: core.ErrEmptyRequiredResult, Reason: "extract requires at least one row"}
	}
	format, _ := asString(spec["format"])
	key, keyOK := asString(spec["key"])
	if !keyOK || strings.TrimSpace(key) == "" {
		return errOutcome("extract requires key")
	}
	col, _ := asString(spec["column"])
	if col == "" {
		col = inferScalarColumn(rows[0])
	}
	rawVal, found := lookupColumn(rows[0], col)
	if !found {
		return EvalOutcome{Status: core.StatusError, ErrorClass: core.ErrEmptyRequiredResult, Reason: fmt.Sprintf("extract column %q missing", col)}
	}
	kv, err := ParseKV(format, fmt.Sprint(rawVal))
	if err != nil {
		return errOutcome(err.Error())
	}
	normKey := strings.ToLower(strings.TrimSpace(key))
	extractedVal, present := kv[normKey]

	// Emit ONLY safe boolean/metadata projection (never raw input string or paths).
	safeRow := map[string]any{
		"key":     normKey,
		"present": present,
	}
	if spec["absent"] != nil {
		wantAbsent, boolOK := asBool(spec["absent"])
		if !boolOK {
			return errOutcome("extract.absent requires boolean")
		}
		if (!present) == wantAbsent {
			return EvalOutcome{Status: core.StatusPass, HasPositiveEvidence: true, EvidenceRows: []map[string]any{safeRow}}
		}
		return EvalOutcome{Status: core.StatusFail, HasPositiveEvidence: true, EvidenceRows: []map[string]any{safeRow}}
	}
	if spec["has_key"] != nil {
		wantPresent, boolOK := asBool(spec["has_key"])
		if !boolOK {
			return errOutcome("extract.has_key requires boolean")
		}
		if present == wantPresent {
			return EvalOutcome{Status: core.StatusPass, HasPositiveEvidence: true, EvidenceRows: []map[string]any{safeRow}}
		}
		return EvalOutcome{Status: core.StatusFail, HasPositiveEvidence: true, EvidenceRows: []map[string]any{safeRow}}
	}
	if b, isBool := parseBoolish(extractedVal); present && isBool {
		safeRow["enabled"] = b
	}
	if !present {
		return EvalOutcome{Status: core.StatusFail, HasPositiveEvidence: true, EvidenceRows: []map[string]any{safeRow}}
	}
	assertion := make(map[string]any)
	for k, v := range spec {
		switch k {
		case "format", "key", "column", "has_key", "absent", "emit_value":
			continue
		default:
			assertion[k] = v
		}
	}
	if emitVal, okEmit := asBool(spec["emit_value"]); okEmit && emitVal {
		safeRow["value"] = extractedVal
	}
	okMatch, mErr := evalScalar(engine, extractedVal, assertion)
	if mErr != nil {
		return errOutcome(mErr.Error())
	}
	if okMatch {
		return EvalOutcome{Status: core.StatusPass, HasPositiveEvidence: true, EvidenceRows: []map[string]any{safeRow}}
	}
	return EvalOutcome{Status: core.StatusFail, HasPositiveEvidence: true, EvidenceRows: []map[string]any{safeRow}}
}

func evalScalar(engine string, actual any, ops map[string]any) (bool, error) {
	if len(ops) == 0 {
		return false, fmt.Errorf("empty scalar assertion")
	}
	negate, _ := asBool(ops["negate"])
	matchedAny := false
	for op, expected := range ops {
		if op == "negate" {
			continue
		}
		matchedAny = true
		ok, err := applyOp(engine, op, actual, expected)
		if err != nil {
			return false, err
		}
		if negate {
			ok = !ok
		}
		if !ok {
			return false, nil
		}
	}
	if !matchedAny {
		return false, fmt.Errorf("no operator specified in scalar assertion")
	}
	return true, nil
}

func applyOp(engine, op string, actual, expected any) (bool, error) {
	switch op {
	case "eq":
		return scalarEqual(actual, expected), nil
	case "ne":
		return !scalarEqual(actual, expected), nil
	case "in":
		list, err := asStringSlice(expected)
		if err != nil {
			return false, fmt.Errorf("in: %w", err)
		}
		act := normalizeScalar(actual)
		for _, item := range list {
			if strings.EqualFold(act, strings.TrimSpace(item)) {
				return true, nil
			}
		}
		return false, nil
	case "not_in":
		list, err := asStringSlice(expected)
		if err != nil {
			return false, fmt.Errorf("not_in: %w", err)
		}
		act := normalizeScalar(actual)
		for _, item := range list {
			if strings.EqualFold(act, strings.TrimSpace(item)) {
				return false, nil
			}
		}
		return true, nil
	case "gte":
		af, aOK := asFloat(actual)
		ef, eOK := asFloat(expected)
		if !aOK || !eOK {
			return false, fmt.Errorf("gte requires numeric values (got %v, %v)", actual, expected)
		}
		return af >= ef, nil
	case "lte":
		af, aOK := asFloat(actual)
		ef, eOK := asFloat(expected)
		if !aOK || !eOK {
			return false, fmt.Errorf("lte requires numeric values (got %v, %v)", actual, expected)
		}
		return af <= ef, nil
	case "version_gte":
		av, err := checks.ParseVersion(engine, fmt.Sprint(actual))
		if err != nil {
			return false, fmt.Errorf("version_gte actual: %w", err)
		}
		ev, err := checks.ParseVersion(engine, fmt.Sprint(expected))
		if err != nil {
			return false, fmt.Errorf("version_gte expected: %w", err)
		}
		return checks.Compare(av, ev) >= 0, nil
	case "subset_of":
		allow, err := asStringSlice(expected)
		if err != nil {
			return false, fmt.Errorf("subset_of: %w", err)
		}
		items := splitSetValue(actual)
		allowSet := make(map[string]bool, len(allow))
		for _, a := range allow {
			allowSet[strings.ToLower(strings.TrimSpace(a))] = true
		}
		for _, item := range items {
			if !allowSet[strings.ToLower(item)] {
				return false, nil
			}
		}
		return true, nil
	case "contains_all":
		req, err := asStringSlice(expected)
		if err != nil {
			return false, fmt.Errorf("contains_all: %w", err)
		}
		haveSet := make(map[string]bool)
		for _, item := range splitSetValue(actual) {
			haveSet[strings.ToLower(item)] = true
		}
		for _, item := range req {
			if !haveSet[strings.ToLower(strings.TrimSpace(item))] {
				return false, nil
			}
		}
		return true, nil
	case "matches":
		pattern, ok := asString(expected)
		if !ok {
			return false, fmt.Errorf("matches requires string pattern")
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			return false, fmt.Errorf("invalid regex %q: %w", pattern, err)
		}
		return re.MatchString(fmt.Sprint(actual)), nil
	case "not_matches":
		pattern, ok := asString(expected)
		if !ok {
			return false, fmt.Errorf("not_matches requires string pattern")
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			return false, fmt.Errorf("invalid regex %q: %w", pattern, err)
		}
		return !re.MatchString(fmt.Sprint(actual)), nil
	default:
		return false, fmt.Errorf("unknown operator %q", op)
	}
}

func resolveParams(v any, params map[string]any) any {
	switch tv := v.(type) {
	case string:
		if strings.HasPrefix(tv, "${params.") && strings.HasSuffix(tv, "}") {
			key := strings.TrimSuffix(strings.TrimPrefix(tv, "${params."), "}")
			if replacement, ok := params[key]; ok {
				return replacement
			}
		}
		return tv
	case map[string]any:
		out := make(map[string]any, len(tv))
		for k, val := range tv {
			out[k] = resolveParams(val, params)
		}
		return out
	case []any:
		out := make([]any, len(tv))
		for i, val := range tv {
			out[i] = resolveParams(val, params)
		}
		return out
	default:
		return v
	}
}

func inferScalarColumn(row map[string]any) string {
	for _, candidate := range []string{"Value", "value", "setting", "val"} {
		if _, ok := row[candidate]; ok {
			return candidate
		}
	}
	if len(row) == 1 {
		for k := range row {
			return k
		}
	}
	return ""
}

func lookupColumn(row map[string]any, col string) (any, bool) {
	if v, ok := row[col]; ok {
		return v, true
	}
	for k, v := range row {
		if strings.EqualFold(k, col) {
			return v, true
		}
	}
	return nil, false
}

func withoutKey(m map[string]any, drop string) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		if k != drop {
			out[k] = v
		}
	}
	return out
}

func scalarEqual(a, b any) bool {
	if af, aOK := asFloat(a); aOK {
		if bf, bOK := asFloat(b); bOK {
			return math.Abs(af-bf) < 1e-9
		}
	}
	if ab, aOK := asBool(a); aOK {
		if bb, bOK := asBool(b); bOK {
			return ab == bb
		}
	}
	return strings.EqualFold(normalizeScalar(a), normalizeScalar(b))
}

func normalizeScalar(v any) string {
	if v == nil {
		return ""
	}
	return strings.TrimSpace(fmt.Sprint(v))
}

func asBool(v any) (bool, bool) {
	switch tv := v.(type) {
	case bool:
		return tv, true
	case string:
		return parseBoolish(tv)
	default:
		return false, false
	}
}

func asString(v any) (string, bool) {
	s, ok := v.(string)
	return s, ok
}

func asFloat(v any) (float64, bool) {
	switch tv := v.(type) {
	case int:
		return float64(tv), true
	case int64:
		return float64(tv), true
	case float64:
		return tv, true
	case float32:
		return float64(tv), true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(tv), 64)
		return f, err == nil
	default:
		return 0, false
	}
}

func asStringSlice(v any) ([]string, error) {
	switch tv := v.(type) {
	case []string:
		return tv, nil
	case []any:
		out := make([]string, len(tv))
		for i, item := range tv {
			out[i] = fmt.Sprint(item)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("expected array value, got %T", v)
	}
}

func splitSetValue(v any) []string {
	switch tv := v.(type) {
	case []string:
		var out []string
		for _, s := range tv {
			if tr := strings.TrimSpace(s); tr != "" {
				out = append(out, tr)
			}
		}
		return out
	case []any:
		var out []string
		for _, item := range tv {
			if tr := strings.TrimSpace(fmt.Sprint(item)); tr != "" {
				out = append(out, tr)
			}
		}
		return out
	default:
		raw := strings.TrimSpace(fmt.Sprint(v))
		if raw == "" {
			return nil
		}
		var out []string
		for _, part := range strings.Split(raw, ",") {
			if tr := strings.TrimSpace(part); tr != "" {
				out = append(out, tr)
			}
		}
		return out
	}
}

func errOutcome(reason string) EvalOutcome {
	return EvalOutcome{
		Status:     core.StatusError,
		ErrorClass: core.ErrEvaluation,
		Reason:     reason,
	}
}
