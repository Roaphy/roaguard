// SPDX-License-Identifier: Apache-2.0

package store

import (
	"github.com/Roaphy/roaguard/internal/core"
	"github.com/Roaphy/roaguard/internal/evidence"
)

// PrepareFindings applies defense-in-depth Layer-2 redaction to evidence and
// enforces the deterministic status invariants before any backend persists a
// finding. It returns deep-enough copies so callers cannot mutate stored data.
func PrepareFindings(findings []core.Finding, redactor evidence.Redactor) []core.Finding {
	clean := make([]core.Finding, len(findings))
	for i, f := range findings {
		copied := f
		if len(f.RedactedEvidence) > 0 {
			san := redactor.SanitizePreservingAllowed(f.RedactedEvidence)
			copied.RedactedEvidence = san.Rows
		}
		hasEvidence := copied.Status != core.StatusPass || len(copied.RedactedEvidence) > 0 || copied.Kind == core.KindLifecycle || copied.Kind == core.KindAdvisory || copied.Kind == core.KindManual || copied.Kind == core.KindHost || copied.Reason != ""
		st, ec, reason, label := core.EnforceInvariants(copied.Kind, copied.Status, hasEvidence, copied.ErrorClass, copied.Reason)
		copied.Status = st
		copied.ErrorClass = ec
		copied.Reason = reason
		copied.AdvisoryLabel = label
		copied.References = append([]string(nil), f.References...)
		copied.BenchmarkRef = append([]string(nil), f.BenchmarkRef...)
		if f.Waiver != nil {
			w := *f.Waiver
			copied.Waiver = &w
		} else {
			copied.Waiver = nil
		}
		clean[i] = copied
	}
	return clean
}
