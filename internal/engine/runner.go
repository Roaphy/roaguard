// SPDX-License-Identifier: Apache-2.0

// Package engine orchestrates read-only scans across collectors, the check
// registry, the rule evaluator, lifecycle data, the evidence redactor, and
// optional persistence.
package engine

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/Roaphy/roaguard/internal/checks"
	"github.com/Roaphy/roaguard/internal/collector"
	"github.com/Roaphy/roaguard/internal/core"
	"github.com/Roaphy/roaguard/internal/evidence"
	"github.com/Roaphy/roaguard/internal/lifecycle"
	"github.com/Roaphy/roaguard/internal/rules"
	"github.com/Roaphy/roaguard/internal/store"
)

// Progress phases reported through Runner.Progress.
const (
	PhaseTargetStarted   = "target_started"
	PhaseTargetCompleted = "target_completed"
	PhaseCheckCompleted  = "check_completed"
)

// ProgressEvent describes scan progress for live consumers (e.g. the M5a
// SSE coordinator). It carries only identifiers and statuses, never evidence.
type ProgressEvent struct {
	ScanID  string
	Target  string
	CheckID string
	Phase   string
	Status  core.Status
}

// Runner coordinates deterministic scan execution across one or more targets.
type Runner struct {
	Version             string
	Registry            *checks.Registry
	Collectors          map[string]collector.Collector
	Evaluator           rules.Evaluator
	Redactor            evidence.Redactor
	Lifecycle           *lifecycle.Catalog
	Advisories          []lifecycle.Advisory
	Store               store.Repository
	CustomChecksEnabled bool
	Now                 func() time.Time
	// Progress, when non-nil, receives per-target and per-check progress.
	Progress func(ProgressEvent)
}

// Run executes a scan for targets and returns a redacted ScanResult.
func (r *Runner) Run(ctx context.Context, scanID string, targets []collector.TargetSpec) (core.ScanResult, error) {
	nowFn := r.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	started := nowFn().UTC()
	redactor := r.Redactor
	if redactor.MaxRows <= 0 {
		redactor = evidence.NewRedactor()
	}

	result := core.ScanResult{
		SchemaVersion:       core.SchemaVersion,
		RoaguardVersion:     r.Version,
		ScanID:              scanID,
		StartedAt:           started,
		CustomChecksEnabled: r.CustomChecksEnabled,
	}
	if result.RoaguardVersion == "" {
		result.RoaguardVersion = "0.0.0-dev"
	}

	for _, target := range targets {
		if !target.TLSVerified {
			result.TLSVerificationDisabled = true
		}
		if strings.EqualFold(target.Engine, "proxysql") && target.Mode == core.ModeFull {
			result.ReadWriteCredentialWarning = core.ReadWriteCredentialWarningText
		}
		r.reportProgress(ProgressEvent{ScanID: scanID, Target: target.Name, Phase: PhaseTargetStarted})
		tInfo, findings := r.scanTarget(ctx, scanID, target, redactor, started)
		r.reportProgress(ProgressEvent{ScanID: scanID, Target: target.Name, Phase: PhaseTargetCompleted})
		result.Targets = append(result.Targets, tInfo)
		result.Findings = append(result.Findings, findings...)
	}
	result.FinishedAt = nowFn().UTC()

	if r.Store != nil {
		if err := r.Store.SaveScan(ctx, store.ScanRecord{
			ScanID:                  result.ScanID,
			RoaguardVersion:         result.RoaguardVersion,
			StartedAt:               result.StartedAt,
			FinishedAt:              result.FinishedAt,
			TLSVerificationDisabled: result.TLSVerificationDisabled,
			CustomChecksEnabled:     result.CustomChecksEnabled,
			Targets:                 result.Targets,
		}); err != nil {
			return result, fmt.Errorf("save scan: %w", err)
		}
		if err := r.Store.SaveFindings(ctx, result.ScanID, result.Findings); err != nil {
			return result, fmt.Errorf("save findings: %w", err)
		}
		if _, err := r.Store.AppendAuditEvent(ctx, store.AuditEvent{
			Timestamp: result.FinishedAt,
			Actor:     "engine",
			Action:    "scan.completed",
			Detail:    fmt.Sprintf("scan=%s targets=%d findings=%d", result.ScanID, len(result.Targets), len(result.Findings)),
		}); err != nil {
			return result, fmt.Errorf("append audit event: %w", err)
		}
	}
	return result, nil
}

func (r *Runner) scanTarget(ctx context.Context, scanID string, target collector.TargetSpec, redactor evidence.Redactor, scanTime time.Time) (core.TargetInfo, []core.Finding) {
	mode := target.Mode
	if mode == "" {
		mode = core.ModeDefault
	}
	tInfo := core.TargetInfo{
		Name:   target.Name,
		Engine: target.Engine,
		Flavor: target.Flavor,
		Mode:   mode,
	}

	col, ok := r.Collectors[target.Engine]
	if !ok {
		return tInfo, r.targetErrorFindings(target, core.ErrConnection, fmt.Sprintf("no collector registered for engine %q", target.Engine))
	}
	sess, err := col.Connect(ctx, target)
	if err != nil {
		return tInfo, r.targetErrorFindings(target, core.ErrConnection, err.Error())
	}
	defer func() {
		_ = sess.Close()
	}()

	if selfErr := sess.SelfCheck(ctx); selfErr != nil {
		return tInfo, r.targetErrorFindings(target, core.ErrScannerOverprivileged, selfErr.Error())
	}

	fp, err := sess.Fingerprint(ctx)
	if err != nil {
		return tInfo, r.targetErrorFindings(target, core.ErrConnection, err.Error())
	}
	tInfo.Version = fp.Version
	tInfo.Role = fp.Role
	tInfo.TLSVerified = fp.TLSVerified
	if fp.Flavor != "" {
		tInfo.Flavor = fp.Flavor
	}

	parsedVer, err := checks.ParseVersion(target.Engine, fp.Version)
	if err != nil {
		return tInfo, r.targetErrorFindings(target, core.ErrEvaluation, fmt.Sprintf("parse server version: %v", err))
	}

	caps, err := sess.Capabilities(ctx)
	if err != nil {
		return tInfo, r.targetErrorFindings(target, core.ErrPermissionDenied, err.Error())
	}

	// Cache fetched facts by normalized statement hash within this target scan.
	factCache := make(map[string]collector.FactResult)
	var findings []core.Finding

	for _, chk := range r.Registry.Checks() {
		if !strings.EqualFold(chk.Engine, target.Engine) {
			continue
		}
		f := r.evaluateOne(ctx, target, mode, tInfo.Flavor, parsedVer, caps, sess, factCache, chk, redactor, scanTime)
		r.reportProgress(ProgressEvent{ScanID: scanID, Target: target.Name, CheckID: chk.ID, Phase: PhaseCheckCompleted, Status: f.Status})
		findings = append(findings, f)
	}
	return tInfo, findings
}

func (r *Runner) evaluateOne(
	ctx context.Context,
	target collector.TargetSpec,
	mode core.ScanMode,
	flavor string,
	ver checks.Version,
	caps collector.Capabilities,
	sess collector.Session,
	factCache map[string]collector.FactResult,
	chk checks.Check,
	redactor evidence.Redactor,
	scanTime time.Time,
) core.Finding {
	kind := chk.EffectiveKind()
	f := core.Finding{
		CheckID:      chk.ID,
		Target:       target.Name,
		Title:        chk.Title,
		Severity:     chk.Severity,
		Domain:       chk.Domain,
		Kind:         kind,
		Remediation:  chk.Remediation,
		References:   append([]string(nil), chk.References...),
		BenchmarkRef: append([]string(nil), chk.BenchmarkRef...),
	}
	finalize := func(status core.Status, errClass core.ErrorClass, reason string, hasPositive bool, rawRows []map[string]any, allowed []string) core.Finding {
		st, ec, rsn, label := core.EnforceInvariants(kind, status, hasPositive, errClass, reason)
		f.Status = st
		f.ErrorClass = ec
		f.Reason = rsn
		f.AdvisoryLabel = label
		if len(rawRows) > 0 {
			if len(allowed) > 0 {
				f.RedactedEvidence = redactor.SanitizeRows(rawRows, allowed).Rows
			} else {
				f.RedactedEvidence = redactor.SanitizePreservingAllowed(rawRows).Rows
			}
		}
		return f
	}

	if !chk.MatchesFlavor(flavor) {
		return finalize(core.StatusSkipped, "", fmt.Sprintf("flavor %q not in check scope", flavor), false, nil, nil)
	}
	vr, ok := r.Registry.Range(chk.ID)
	if !ok {
		return finalize(core.StatusError, core.ErrEvaluation, "missing parsed version_range in registry", false, nil, nil)
	}
	if !vr.Matches(ver) {
		return finalize(core.StatusSkipped, "", fmt.Sprintf("version %s outside %s", ver.String(), chk.VersionRange), false, nil, nil)
	}

	switch kind {
	case core.KindManual, core.KindHost:
		return finalize(core.StatusManual, "", "manual or host verification required", false, nil, nil)
	case core.KindLifecycle:
		if r.Lifecycle == nil {
			return finalize(core.StatusManual, "", "lifecycle catalog not configured", false, nil, nil)
		}
		out := r.Lifecycle.EvaluateEOL(target.Engine, flavor, ver, scanTime)
		return finalize(out.Status, "", out.Reason, out.Status == core.StatusPass || out.Status == core.StatusFail, out.Evidence, nil)
	case core.KindAdvisory:
		if _, isLatest := chk.Expected["latest_minor"]; isLatest {
			if r.Lifecycle == nil {
				return finalize(core.StatusManual, "", "lifecycle catalog not configured", false, nil, nil)
			}
			out := r.Lifecycle.EvaluateLatestMinor(target.Engine, flavor, ver, scanTime)
			return finalize(out.Status, "", out.Reason, out.Status == core.StatusPass, out.Evidence, nil)
		}
		out := lifecycle.EvaluateAdvisories(target.Engine, r.Advisories, ver)
		return finalize(out.Status, "", out.Reason, out.Status == core.StatusPass, out.Evidence, nil)
	}

	// Config check: choose the first matching statement permitted by mode + caps.
	if chk.Query == nil || len(chk.Query.Statements) == 0 {
		return finalize(core.StatusError, core.ErrEvaluation, "config check has no query statements", false, nil, nil)
	}
	chosen, foundStmt, needsFull := selectStatement(chk.Query.Statements, mode, caps)
	if !foundStmt {
		if needsFull && mode == core.ModeDefault {
			return finalize(core.StatusManual, "", "requires opt-in Mode B (full) grant view/function", false, nil, nil)
		}
		return finalize(core.StatusError, core.ErrPermissionDenied, "scanner account lacks required capability for this check", false, nil, nil)
	}
	ref, ok := r.Registry.StatementRef(chk.ID, chosen.ID)
	if !ok {
		return finalize(core.StatusError, core.ErrEvaluation, "statement missing from registry", false, nil, nil)
	}
	fact, cached := factCache[ref.Hash]
	if !cached {
		fact = sess.Fetch(ctx, ref)
		factCache[ref.Hash] = fact
	}
	if len(chk.When) > 0 && fact.ErrorClass == "" && fact.Err == nil {
		whenOK, whenErr := r.Evaluator.EvalWhen(target.Engine, chk.When, fact.Rows)
		if whenErr != nil {
			return finalize(core.StatusError, core.ErrEvaluation, fmt.Sprintf("when precondition: %v", whenErr), false, nil, nil)
		}
		if !whenOK {
			return finalize(core.StatusSkipped, "", "when precondition not met", false, nil, nil)
		}
	}
	out := r.Evaluator.EvaluateCheck(chk, fact, target.ParamOverrides)
	allowedCols := chk.Evidence
	if _, isExtract := chk.Expected["extract"]; isExtract {
		allowedCols = []string{"key", "present", "enabled", "value"}
	}
	if _, hasRowsNone := chk.Expected["rows_none"]; hasRowsNone {
		allowedCols = append(append([]string(nil), allowedCols...), "matched_rows")
	}
	if _, hasRowWhere := chk.Expected["row_where"]; hasRowWhere {
		allowedCols = append(append([]string(nil), allowedCols...), "matched_rows")
	}
	return finalize(out.Status, out.ErrorClass, out.Reason, out.HasPositiveEvidence, out.EvidenceRows, allowedCols)
}

func selectStatement(stmts []checks.StatementSpec, mode core.ScanMode, caps collector.Capabilities) (checks.StatementSpec, bool, bool) {
	sawFullOnly := false
	for _, st := range stmts {
		stMode := st.Mode
		if stMode == "" {
			stMode = "any"
		}
		if stMode == "full" && mode != core.ModeFull {
			sawFullOnly = true
			continue
		}
		if caps.HasAll(st.Requires) {
			return st, true, sawFullOnly
		}
	}
	return checks.StatementSpec{}, false, sawFullOnly
}

func (r *Runner) targetErrorFindings(target collector.TargetSpec, errClass core.ErrorClass, reason string) []core.Finding {
	var out []core.Finding
	for _, chk := range r.Registry.Checks() {
		if !strings.EqualFold(chk.Engine, target.Engine) {
			continue
		}
		out = append(out, core.Finding{
			CheckID:       chk.ID,
			Target:        target.Name,
			Title:         chk.Title,
			Severity:      chk.Severity,
			Domain:        chk.Domain,
			Kind:          chk.EffectiveKind(),
			Status:        core.StatusError,
			ErrorClass:    errClass,
			Reason:        reason,
			AdvisoryLabel: advisoryLabelIfNeeded(chk.EffectiveKind()),
			Remediation:   chk.Remediation,
			References:    append([]string(nil), chk.References...),
			BenchmarkRef:  append([]string(nil), chk.BenchmarkRef...),
		})
	}
	return out
}

func advisoryLabelIfNeeded(kind core.CheckKind) string {
	if kind == core.KindAdvisory {
		return core.AdvisoryLabel
	}
	return ""
}

func (r *Runner) reportProgress(ev ProgressEvent) {
	if r.Progress != nil {
		r.Progress(ev)
	}
}
