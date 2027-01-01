// SPDX-License-Identifier: Apache-2.0

package core

// Precedence returns the deterministic combination rank for a status.
// Higher values dominate: SKIPPED > ERROR > MANUAL > FAIL > PASS > WAIVED.
func Precedence(s Status) int {
	switch s {
	case StatusSkipped:
		return 5
	case StatusError:
		return 4
	case StatusManual:
		return 3
	case StatusFail:
		return 2
	case StatusPass:
		return 1
	case StatusWaived:
		return 0
	default:
		// Unknown statuses are treated as errors, never PASS.
		return 4
	}
}

// CombineStatuses reduces multiple statuses using strict precedence:
// SKIPPED > ERROR > MANUAL > FAIL > PASS. An empty slice yields ERROR.
func CombineStatuses(statuses ...Status) Status {
	if len(statuses) == 0 {
		return StatusError
	}
	best := statuses[0]
	if !IsValidStatus(best) {
		best = StatusError
	}
	bestRank := Precedence(best)
	for _, s := range statuses[1:] {
		candidate := s
		if !IsValidStatus(candidate) {
			candidate = StatusError
		}
		if r := Precedence(candidate); r > bestRank {
			best = candidate
			bestRank = r
		}
	}
	return best
}

// IsValidStatus reports whether s is one of the six canonical statuses.
func IsValidStatus(s Status) bool {
	switch s {
	case StatusPass, StatusFail, StatusManual, StatusSkipped, StatusError, StatusWaived:
		return true
	default:
		return false
	}
}

// EnforceInvariants enforces roaguard's safety rules on a check outcome:
//   - Any non-empty errClass forces ERROR (never PASS).
//   - PASS without positive evidence becomes ERROR (empty_required_result).
//   - Advisory checks can never emit FAIL; FAIL is coerced to MANUAL with
//     AdvisoryLabel.
//   - Advisory checks always carry AdvisoryLabel.
func EnforceInvariants(kind CheckKind, status Status, hasPositiveEvidence bool, errClass ErrorClass, reason string) (Status, ErrorClass, string, string) {
	label := ""
	if kind == KindAdvisory {
		label = AdvisoryLabel
	}
	if !IsValidStatus(status) {
		return StatusError, ErrEvaluation, reasonOrDefault(reason, "invalid status value"), label
	}
	if errClass != "" {
		return StatusError, errClass, reason, label
	}
	if status == StatusError {
		return StatusError, ErrEvaluation, reason, label
	}
	if status == StatusPass && !hasPositiveEvidence {
		return StatusError, ErrEmptyRequiredResult, reasonOrDefault(reason, "positive evidence is required for PASS"), label
	}
	if kind == KindAdvisory && status == StatusFail {
		return StatusManual, "", reasonOrDefault(reason, "advisory check coerced from FAIL to MANUAL"), AdvisoryLabel
	}
	return status, "", reason, label
}

func reasonOrDefault(reason, fallback string) string {
	if reason != "" {
		return reason
	}
	return fallback
}
